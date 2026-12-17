//! A connection over a stream the caller already secured, authenticated by
//! the caller, and raw exchanges of frontend and backend messages on it.
//!
//! The caller owns TLS and every authentication exchange; the library frames
//! the startup and authentication messages, keeps the connection's message
//! order, bounds each backend message by `RawConfig::max_message` and what
//! the startup keeps by `RawConfig::max_retained` and
//! `RawConfig::max_parameters`.
use crate::codec::{BackendMessage, BackendMessages, FrontendMessage, read_error};
use crate::config::{SslMode, SslNegotiation};
use crate::error::{
    DbError, ProtocolVersionUnsupported, StartupTooLarge, StartupTooManyParameters,
};
use crate::maybe_tls_stream::MaybeTlsStream;
use crate::raw_wire::{RawWire, Wire};
use crate::tls::NoTlsStream;
use crate::{Client, Connection, Error};
use bytes::{Bytes, BytesMut};
use fallible_iterator::FallibleIterator;
use futures_channel::mpsc;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use postgres_protocol::message::backend::{Message, NoticeResponseBody, ParameterStatusBody};
use postgres_protocol::message::frontend;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};

/// Parameter to the response channel for a progress-observed raw exchange.
/// Its single sender has one additional slot.
pub const RESPONSE_BUFFER: usize = 32;

/// A raw event. Clones share the received frame.
#[derive(Clone)]
pub struct RawEvent(pub(crate) Arc<Message>);

impl RawEvent {
    /// The decoded view, while this event keeps its original frame backing.
    pub fn message(&self) -> &Message {
        &self.0
    }
}

impl std::fmt::Debug for RawEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RawEvent")
    }
}

/// Wire facts of one raw exchange, surviving loss of its writer.
#[derive(Clone, Default)]
pub struct WriteProgress(Arc<AtomicU8>);

impl WriteProgress {
    /// At least one byte was accepted by the transport.
    pub fn wrote(&self) -> bool {
        self.0.load(Ordering::Acquire) & 1 != 0
    }
    /// The caller's designated last message was written and flushed.
    pub fn flushed(&self) -> bool {
        self.0.load(Ordering::Acquire) & 2 != 0
    }
    pub(crate) fn started(&self) {
        self.0.fetch_or(1, Ordering::Release);
    }
    pub(crate) fn final_flushed(&self) {
        self.0.fetch_or(2, Ordering::Release);
    }
    pub(crate) fn boundary_written(&self) -> bool {
        self.0.load(Ordering::Acquire) & 4 != 0
    }
    pub(crate) fn mark_boundary_written(&self) {
        self.0.fetch_or(4, Ordering::Release);
    }
}

/// What a raw connection's startup sends and how it bounds what it reads.
#[derive(Debug, Clone)]
pub struct RawConfig {
    /// Startup parameters, sent as given after `client_encoding=UTF8`.
    pub parameters: Vec<(String, String)>,
    /// The minor version of protocol 3 the startup message requests.
    pub minor_version: u16,
    /// Allow one option-free 3.0 offer before authentication on a 3.2 startup.
    pub negotiate_3_0: bool,
    /// The longest backend message accepted, its type byte included.
    pub max_message: usize,
    /// The most bytes of notice fields and parameter statuses the startup
    /// keeps; past it the startup fails with [`StartupTooLarge`].
    pub max_retained: usize,
    /// The most ParameterStatus messages the startup keeps, each counted
    /// even when its name and value are empty; past it the startup fails
    /// with [`StartupTooManyParameters`].
    pub max_parameters: usize,
}

/// An authentication request of the server's, as the caller answers it.
#[derive(Debug)]
pub enum AuthenticationRequest<'a> {
    /// AuthenticationOk: the server accepted the client. The caller confirms
    /// that every exchange it began has completed.
    Ok,
    /// AuthenticationCleartextPassword.
    CleartextPassword,
    /// AuthenticationMD5Password.
    Md5Password {
        /// The salt.
        salt: [u8; 4],
    },
    /// AuthenticationSASL.
    Sasl {
        /// The mechanisms the server offers, in its order.
        mechanisms: Vec<&'a str>,
    },
    /// AuthenticationSASLContinue.
    SaslContinue {
        /// The server's challenge.
        data: &'a [u8],
    },
    /// AuthenticationSASLFinal.
    SaslFinal {
        /// The server's additional data.
        data: &'a [u8],
    },
    /// A request this module does not frame an answer to.
    Unsupported {
        /// `kerberos_v5`, `scm_credential`, `gss`, `sspi` or `gss_continue`.
        method: &'static str,
    },
}

/// The caller's answer to an authentication request, which the library frames.
pub enum AuthenticationResponse {
    /// Nothing is sent.
    None,
    /// A PasswordMessage carrying these bytes.
    Password(Bytes),
    /// A SASLInitialResponse.
    SaslInitial {
        /// The chosen mechanism.
        mechanism: String,
        /// The client's first message.
        data: Bytes,
    },
    /// A SASLResponse.
    Sasl(Bytes),
}

/// A boxed error an authenticator returns.
pub type BoxError = Box<dyn std::error::Error + Sync + Send>;

/// Answers the server's authentication requests.
pub trait Authenticate: Send {
    /// Answers `request`; an error ends the connection with an
    /// authentication error whose cause it is.
    fn authenticate<'a>(
        &'a mut self,
        request: AuthenticationRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticationResponse, BoxError>> + Send + 'a>>;
}

/// What the server reported while the connection started.
#[derive(Debug)]
pub struct Startup {
    /// Transaction status from the initial ReadyForQuery.
    pub transaction_status: u8,
    /// Protocol 3 minor version in effect after negotiation.
    pub minor_version: u16,
    /// The backend's process ID.
    pub process_id: i32,
    /// The whole cancel key: 4 bytes under protocol 3.0, up to 256 under 3.2.
    pub secret_key: Vec<u8>,
    /// Each ParameterStatus, in order.
    pub parameters: Vec<(String, String)>,
    /// Each NoticeResponse, in order.
    pub notices: Vec<DbError>,
}

/// A startup that failed, with what the server reported before it failed.
/// The cancel key is not kept.
#[derive(Debug)]
pub struct StartupFailure {
    /// Protocol 3 minor version in effect before this failure.
    pub minor_version: u16,
    /// Why the startup failed.
    pub error: Error,
    /// Each ParameterStatus kept before the failure, in order.
    pub parameters: Vec<(String, String)>,
    /// Each NoticeResponse kept before the failure, in order.
    pub notices: Vec<DbError>,
}

/// The startup's reader. Upstream's `StartupStream` yields `io::Result`,
/// which its callers classify as I/O; this one keeps a malformed message a
/// parse error, as the connection's reads do through `read_error`.
struct Reader<S> {
    inner: Wire<MaybeTlsStream<S, NoTlsStream>>,
    buf: BackendMessages,
}

impl<S> Reader<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn next(&mut self) -> Result<Message, Error> {
        loop {
            if let Some(message) = self.buf.next().map_err(Error::parse)? {
                return Ok(message);
            }
            match self.inner.next().await {
                Some(Ok(BackendMessage::Normal { messages, .. }))
                | Some(Ok(BackendMessage::Informational(messages))) => self.buf = messages,
                Some(Ok(BackendMessage::Async(message))) => return Ok(message),
                Some(Err(e)) => return Err(read_error(e)),
                None => return Err(Error::closed()),
            }
        }
    }

    async fn send(&mut self, buf: BytesMut) -> Result<(), Error> {
        self.inner
            .send(FrontendMessage::Raw(buf.freeze()))
            .await
            .map_err(Error::io)
    }
}

/// Starts a connection on `stream`, which the caller has already secured, on
/// one-frame reads and direct writes: sends the startup message, has
/// `authenticate` answer every authentication request and reads the server's
/// report through its first ReadyForQuery. The user name is whatever
/// `config.parameters` gives; none is derived. The server's reported client
/// encoding must stay UTF8 throughout startup and the session. A failure
/// keeps the parameters and notices read before it.
pub async fn connect_raw_frames_utf8<S>(
    stream: S,
    config: &RawConfig,
    authenticate: &mut dyn Authenticate,
) -> Result<(Client, Connection<S, NoTlsStream>, Startup), StartupFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let wire = Wire::Raw(RawWire::new(
        MaybeTlsStream::Raw(stream),
        config.max_message,
        true,
    ));
    connect_raw_inner(wire, config, authenticate).await
}

async fn connect_raw_inner<S>(
    wire: Wire<MaybeTlsStream<S, NoTlsStream>>,
    config: &RawConfig,
    authenticate: &mut dyn Authenticate,
) -> Result<(Client, Connection<S, NoTlsStream>, Startup), StartupFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut notices = Vec::new();
    let mut retained = Retained {
        minor_version: config.minor_version,
        bytes: 0,
        maximum: config.max_retained,
        parameters: Vec::new(),
        max_parameters: config.max_parameters,
        raw: matches!(&wire, Wire::Raw(_)),
    };
    match start(wire, config, authenticate, &mut retained, &mut notices).await {
        Ok((client, connection, process_id, secret_key, transaction_status)) => Ok((
            client,
            connection,
            Startup {
                transaction_status,
                minor_version: retained.minor_version,
                process_id,
                secret_key,
                parameters: retained.parameters,
                notices,
            },
        )),
        Err(error) => Err(StartupFailure {
            minor_version: retained.minor_version,
            error,
            parameters: retained.parameters,
            notices,
        }),
    }
}

/// Startup keeps what it reads in `retained` and
/// `notices`, which outlive its failure.
async fn start<S>(
    wire: Wire<MaybeTlsStream<S, NoTlsStream>>,
    config: &RawConfig,
    authenticate: &mut dyn Authenticate,
    retained: &mut Retained,
    notices: &mut Vec<DbError>,
) -> Result<(Client, Connection<S, NoTlsStream>, i32, Vec<u8>, u8), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = Reader {
        inner: wire,
        buf: BackendMessages::empty(),
    };
    let client_encoding = ("client_encoding", "UTF8");
    let parameters = || {
        std::iter::once(client_encoding).chain(
            config
                .parameters
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
    };
    // Length word, version, each NUL-terminated pair, and final NUL.
    let startup_bytes = parameters()
        .try_fold(9usize, |bytes, (name, value)| {
            bytes
                .checked_add(name.len())?
                .checked_add(value.len())?
                .checked_add(2)
        })
        .filter(|bytes| i32::try_from(*bytes).is_ok())
        .ok_or_else(|| {
            Error::encode(io::Error::new(
                io::ErrorKind::InvalidInput,
                "startup packet length exceeds the wire limit",
            ))
        })?;
    let mut buf = BytesMut::with_capacity(startup_bytes);
    frontend::startup_message_with_version(config.minor_version, parameters(), &mut buf)
        .map_err(Error::encode)?;
    reader.send(buf).await?;

    let mut may_negotiate = true;
    loop {
        let message = reader.next().await?;
        let request = match &message {
            Message::AuthenticationOk => AuthenticationRequest::Ok,
            Message::AuthenticationCleartextPassword => AuthenticationRequest::CleartextPassword,
            Message::AuthenticationMd5Password(body) => {
                AuthenticationRequest::Md5Password { salt: body.salt() }
            }
            Message::AuthenticationSasl(body) => {
                let count = body.mechanisms().count().map_err(Error::parse)?;
                let mut list = Vec::with_capacity(count);
                let mut source = body.mechanisms();
                while let Some(mechanism) = source.next().map_err(Error::parse)? {
                    list.push(mechanism);
                }
                AuthenticationRequest::Sasl { mechanisms: list }
            }
            Message::AuthenticationSaslContinue(body) => {
                AuthenticationRequest::SaslContinue { data: body.data() }
            }
            Message::AuthenticationSaslFinal(body) => {
                AuthenticationRequest::SaslFinal { data: body.data() }
            }
            Message::AuthenticationKerberosV5 => AuthenticationRequest::Unsupported {
                method: "kerberos_v5",
            },
            Message::AuthenticationScmCredential => AuthenticationRequest::Unsupported {
                method: "scm_credential",
            },
            Message::AuthenticationGss => AuthenticationRequest::Unsupported { method: "gss" },
            Message::AuthenticationSspi => AuthenticationRequest::Unsupported { method: "sspi" },
            Message::AuthenticationGssContinue(_) => AuthenticationRequest::Unsupported {
                method: "gss_continue",
            },
            Message::NegotiateProtocolVersion(body) => {
                if !may_negotiate {
                    return Err(Error::unexpected_message());
                }
                let mut options = body.options();
                let mut count = 0usize;
                let mut bytes = 0usize;
                while let Some(option) = options.next().map_err(Error::parse)? {
                    count += 1;
                    bytes = bytes.saturating_add(option.len());
                }
                if config.negotiate_3_0
                    && config.minor_version == 2
                    && body.newest_minor_version() == 0
                    && count == 0
                {
                    retained.minor_version = 0;
                    may_negotiate = false;
                    continue;
                }
                if retained.raw {
                    let Message::NegotiateProtocolVersion(body) = message else {
                        unreachable!("startup message matched above");
                    };
                    return Err(Error::raw_protocol_version(body, count, bytes));
                }
                let mut options = Vec::with_capacity(count);
                let mut source = body.options();
                while let Some(option) = source.next().map_err(Error::parse)? {
                    options.push(option.to_owned());
                }
                return Err(Error::protocol_version(ProtocolVersionUnsupported {
                    newest_minor_version: body.newest_minor_version(),
                    options,
                }));
            }
            Message::NoticeResponse(body) => {
                retained.notice(body, notices)?;
                continue;
            }
            Message::ErrorResponse(_) => {
                let Message::ErrorResponse(body) = message else {
                    unreachable!()
                };
                return Err(retained.error(body));
            }
            _ => return Err(Error::unexpected_message()),
        };
        may_negotiate = false;
        let accepted = matches!(request, AuthenticationRequest::Ok);
        let response = authenticate
            .authenticate(request)
            .await
            .map_err(Error::authentication)?;
        let response_bytes = match &response {
            AuthenticationResponse::None => 0,
            AuthenticationResponse::Password(password) => password.len().saturating_add(6),
            AuthenticationResponse::SaslInitial { mechanism, data } => mechanism
                .len()
                .saturating_add(data.len())
                .saturating_add(10),
            AuthenticationResponse::Sasl(data) => data.len().saturating_add(5),
        };
        let mut buf = BytesMut::with_capacity(response_bytes);
        match response {
            AuthenticationResponse::None => {}
            AuthenticationResponse::Password(password) => {
                frontend::password_message(&password, &mut buf).map_err(Error::encode)?
            }
            AuthenticationResponse::SaslInitial { mechanism, data } => {
                frontend::sasl_initial_response(&mechanism, &data, &mut buf)
                    .map_err(Error::encode)?
            }
            AuthenticationResponse::Sasl(data) => {
                frontend::sasl_response(&data, &mut buf).map_err(Error::encode)?
            }
        }
        if !buf.is_empty() {
            reader.send(buf).await?;
        }
        if accepted {
            break;
        }
    }

    let mut process_id = 0;
    let mut secret_key = Vec::new();
    let transaction_status = loop {
        match reader.next().await? {
            Message::BackendKeyData(body) => {
                if retained.minor_version == 0 && body.secret_key_bytes().len() != 4 {
                    return Err(Error::parse(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "protocol 3.0 requires a four-byte cancel key",
                    )));
                }
                process_id = body.process_id();
                secret_key = body.secret_key_bytes().to_vec();
            }
            Message::ParameterStatus(body) => retained.parameter(&body)?,
            Message::NoticeResponse(body) => retained.notice(&body, notices)?,
            Message::ReadyForQuery(body) => break body.status(),
            Message::ErrorResponse(body) => return Err(retained.error(body)),
            _ => return Err(Error::unexpected_message()),
        }
    };

    let (sender, receiver) = mpsc::unbounded();
    let first_word = secret_key
        .get(..4)
        .map_or(0, |key| i32::from_be_bytes(key.try_into().unwrap()));
    let client = Client::new(
        sender,
        SslMode::Disable,
        SslNegotiation::Postgres,
        process_id,
        first_word,
    );
    // The codec ends a batch at ReadyForQuery, so nothing read is left over.
    let connection = Connection::new(reader.inner, VecDeque::new(), None, receiver);
    Ok((
        client,
        connection,
        process_id,
        secret_key,
        transaction_status,
    ))
}

/// The bytes a startup keeps and the parameters it keeps, and their bounds.
/// Parameters are added only through [`Retained::parameter`].
struct Retained {
    minor_version: u16,
    bytes: usize,
    maximum: usize,
    parameters: Vec<(String, String)>,
    max_parameters: usize,
    raw: bool,
}

impl Retained {
    fn error(&self, body: postgres_protocol::message::backend::ErrorResponseBody) -> Error {
        if self.raw {
            Error::raw_db(body)
        } else {
            Error::db(body)
        }
    }
    fn keep(&mut self, bytes: usize) -> Result<(), Error> {
        let retained = self.bytes.saturating_add(bytes);
        if retained > self.maximum {
            return Err(Error::parse(io::Error::new(
                io::ErrorKind::InvalidData,
                StartupTooLarge {
                    retained,
                    maximum: self.maximum,
                },
            )));
        }
        self.bytes = retained;
        Ok(())
    }

    /// Keeps a ParameterStatus once its entry and its bytes fit.
    fn parameter(&mut self, body: &ParameterStatusBody) -> Result<(), Error> {
        // Preserve malformed-body precedence before count/byte retention.
        let name = body.name().map_err(Error::parse)?;
        let value = body.value().map_err(Error::parse)?;
        if self.parameters.len() >= self.max_parameters {
            return Err(Error::parse(io::Error::new(
                io::ErrorKind::InvalidData,
                StartupTooManyParameters {
                    count: self.parameters.len() + 1,
                    maximum: self.max_parameters,
                },
            )));
        }
        self.keep(name.len() + value.len())?;
        self.parameters.push((name.to_owned(), value.to_owned()));
        Ok(())
    }

    fn notice(
        &mut self,
        body: &NoticeResponseBody,
        notices: &mut Vec<DbError>,
    ) -> Result<(), Error> {
        let bytes = report_bytes(body.fields())?;
        self.keep(bytes)?;
        let parsed = DbError::parse(&mut body.fields()).map_err(Error::parse)?;
        if self.raw {
            let slot_bytes = std::mem::size_of::<DbError>();
            let max_slots = (self.maximum / slot_bytes).max(1);
            if notices.len() == max_slots {
                return Err(Error::parse(io::Error::new(
                    io::ErrorKind::InvalidData,
                    StartupTooLarge {
                        retained: (notices.len() + 1).saturating_mul(slot_bytes),
                        maximum: max_slots * slot_bytes,
                    },
                )));
            }
            if notices.len() == notices.capacity() {
                let next = notices.len().saturating_mul(2).clamp(1, max_slots);
                notices.reserve_exact(next - notices.len());
            }
        }
        notices.push(parsed);
        Ok(())
    }
}

fn report_bytes(
    mut fields: postgres_protocol::message::backend::ErrorFields<'_>,
) -> Result<usize, Error> {
    let mut bytes = 0usize;
    while let Some(field) = fields.next().map_err(Error::parse)? {
        bytes = bytes.saturating_add(1 + field.value_bytes().len());
    }
    Ok(bytes)
}

/// Where a checked raw exchange writes its Query or Sync boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadyBoundary {
    /// The boundary ends the initial message batch.
    Initial,
    /// The owner sends a subsequent boundary through RawWriter::send_boundary.
    Deferred,
}

pub(crate) fn writer(
    initial: Bytes,
    progress: Option<WriteProgress>,
    boundary: Option<ReadyBoundary>,
) -> (RawWriter, RawReceiver) {
    let (sender, rest) = mpsc::channel(0);
    let ready_progress = boundary.and(progress.clone());
    (
        RawWriter {
            sender,
            progress: progress.clone(),
        },
        RawReceiver {
            initial: Some(match progress {
                Some(progress) => FrontendMessage::Tracked(
                    initial,
                    progress,
                    false,
                    boundary == Some(ReadyBoundary::Initial),
                ),
                None => FrontendMessage::Raw(initial),
            }),
            rest,
            ready_progress,
        },
    )
}

/// Writes what follows a raw exchange's initial messages: CopyData,
/// CopyDone, CopyFail or Sync. Each waits until the connection takes it.
pub struct RawWriter {
    sender: mpsc::Sender<FrontendMessage>,
    progress: Option<WriteProgress>,
}

impl RawWriter {
    /// Writes `messages`, one or more frontend messages.
    pub async fn send(&mut self, messages: Bytes) -> Result<(), Error> {
        self.send_final(messages, false).await
    }

    /// Mark the write whose flush confirms a caller's completed send.
    pub async fn send_final(&mut self, messages: Bytes, final_write: bool) -> Result<(), Error> {
        self.send_marked(messages, final_write, false).await
    }

    /// Writes the sole Sync after an exchange whose initial messages used Flush.
    pub async fn send_boundary(&mut self, messages: Bytes, final_write: bool) -> Result<(), Error> {
        self.send_marked(messages, final_write, true).await
    }

    async fn send_marked(
        &mut self,
        messages: Bytes,
        final_write: bool,
        boundary: bool,
    ) -> Result<(), Error> {
        let messages = match &self.progress {
            Some(progress) => {
                FrontendMessage::Tracked(messages, progress.clone(), final_write, boundary)
            }
            None => FrontendMessage::Raw(messages),
        };
        // Cancellation while waiting for capacity must leave the writer
        // unadmitted. A ready send crosses the channel exactly once.
        std::future::poll_fn(|cx| Pin::new(&mut self.sender).poll_ready(cx))
            .await
            .map_err(|_| Error::closed())?;
        Pin::new(&mut self.sender)
            .start_send(messages)
            .map_err(|_| Error::closed())
    }
}

/// The connection's side of a [`RawWriter`].
#[doc(hidden)]
pub struct RawReceiver {
    initial: Option<FrontendMessage>,
    rest: mpsc::Receiver<FrontendMessage>,
    pub(crate) ready_progress: Option<WriteProgress>,
}

impl Stream for RawReceiver {
    type Item = FrontendMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrontendMessage>> {
        if let Some(initial) = self.initial.take() {
            return Poll::Ready(Some(initial));
        }
        self.rest.poll_next_unpin(cx)
    }
}

/// The backend messages answering a raw exchange, ErrorResponse included,
/// through its ReadyForQuery.
pub struct RawResponses {
    receiver: mpsc::Receiver<BackendMessages>,
    cur: BackendMessages,
    done: bool,
}

impl RawResponses {
    pub(crate) fn new(receiver: mpsc::Receiver<BackendMessages>) -> RawResponses {
        RawResponses {
            receiver,
            cur: BackendMessages::empty(),
            done: false,
        }
    }

    /// The next message, or `None` after ReadyForQuery. A connection that
    /// ends first answers [`Error::closed`]-kind; its own error is the
    /// connection's.
    pub async fn next(&mut self) -> Result<Option<Message>, Error> {
        self.next_with_len()
            .await
            .map(|next| next.map(|(message, _)| message))
    }

    /// Read a message with its complete wire length, type byte included.
    /// On a connection opened by [`connect_raw_frames_utf8`], each message
    /// that retains its frame retains exactly one frame of this size.
    pub async fn next_with_len(&mut self) -> Result<Option<(Message, usize)>, Error> {
        if self.done {
            return Ok(None);
        }
        loop {
            if let Some((message, length)) = self.cur.next_with_len().map_err(Error::parse)? {
                self.done = matches!(message, Message::ReadyForQuery(_));
                return Ok(Some((message, length)));
            }
            match self.receiver.next().await {
                Some(messages) => self.cur = messages,
                None => return Err(Error::closed()),
            }
        }
    }
}
