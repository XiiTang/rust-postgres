use crate::Error;
use crate::error::{
    IncompatibleClientEncoding, InvalidParameterStatus, MessageTooLarge, PrematureReadyForQuery,
};
use bytes::{Buf, Bytes, BytesMut};
use fallible_iterator::FallibleIterator;
use postgres_protocol::message::backend;
use postgres_protocol::message::frontend::CopyData;
use std::fmt;
use std::io;
use tokio_util::codec::{Decoder, Encoder};

pub enum FrontendMessage {
    Raw(Bytes),
    Tracked(Bytes, crate::raw::WriteProgress, bool, bool),
    CopyData(CopyData<Box<dyn Buf + Send>>),
}

pub enum BackendMessage {
    Normal {
        messages: BackendMessages,
        request_complete: bool,
    },
    /// One NoticeResponse or ParameterStatus, which follows a raw exchange in
    /// flight and is otherwise asynchronous.
    Informational(BackendMessages),
    Async(backend::Message),
}

#[derive(Clone)]
pub struct BackendMessages(Bytes);

impl BackendMessages {
    pub fn empty() -> BackendMessages {
        BackendMessages(Bytes::new())
    }

    /// The first message, leaving these messages as they are.
    pub fn peek(&self) -> io::Result<Option<backend::Message>> {
        self.clone().next()
    }

    pub(crate) fn next_with_len(&mut self) -> io::Result<Option<(backend::Message, usize)>> {
        let Some(header) = backend::Header::parse(&self.0)? else {
            return Ok(None);
        };
        let length = header.len() as usize + 1;
        if length > self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete frame group",
            ));
        }
        backend::Message::parse_frame(self.0.split_to(length))
            .map(|message| Some((message, length)))
    }
}

impl FallibleIterator for BackendMessages {
    type Item = backend::Message;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<backend::Message>> {
        self.next_with_len()
            .map(|next| next.map(|(message, _)| message))
    }
}

/// A backend message whose header the codec could not read.
#[derive(Debug)]
struct InvalidMessage(io::Error);

impl fmt::Display for InvalidMessage {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(fmt)
    }
}

impl std::error::Error for InvalidMessage {}

/// The error of reading from a framed stream: what the codec refused is a
/// parse error, and anything else the stream's own.
pub fn read_error(e: io::Error) -> Error {
    if e.get_ref().is_some_and(|inner| {
        inner.is::<MessageTooLarge>()
            || inner.is::<InvalidMessage>()
            || inner.is::<PrematureReadyForQuery>()
            || inner.is::<IncompatibleClientEncoding>()
            || inner.is::<InvalidParameterStatus>()
            || inner.is::<backend::InvalidReadyForQuery>()
    }) {
        Error::parse(e)
    } else {
        Error::io(e)
    }
}

pub struct PostgresCodec {
    max_message: usize,
}

impl PostgresCodec {
    /// A codec refusing a backend message longer than `max_message` bytes,
    /// its type byte included, before buffering it.
    pub fn new(max_message: usize) -> PostgresCodec {
        PostgresCodec { max_message }
    }
}

impl Encoder<FrontendMessage> for PostgresCodec {
    type Error = io::Error;

    fn encode(&mut self, item: FrontendMessage, dst: &mut BytesMut) -> io::Result<()> {
        match item {
            FrontendMessage::Raw(buf) | FrontendMessage::Tracked(buf, _, _, _) => {
                dst.extend_from_slice(&buf)
            }
            FrontendMessage::CopyData(data) => data.write(dst),
        }

        Ok(())
    }
}

impl Decoder for PostgresCodec {
    type Item = BackendMessage;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BackendMessage>, io::Error> {
        let mut idx = 0;
        let mut request_complete = false;

        while let Some(header) = backend::Header::parse(&src[idx..])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, InvalidMessage(e)))?
        {
            let len = header.len() as usize + 1;
            if len > self.max_message {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    MessageTooLarge {
                        length: len,
                        maximum: self.max_message,
                    },
                ));
            }
            if src[idx..].len() < len {
                break;
            }

            match header.tag() {
                backend::NOTICE_RESPONSE_TAG | backend::PARAMETER_STATUS_TAG => {
                    if idx == 0 {
                        return Ok(Some(BackendMessage::Informational(BackendMessages(
                            src.split_to(len).freeze(),
                        ))));
                    } else {
                        break;
                    }
                }
                backend::NOTIFICATION_RESPONSE_TAG => {
                    if idx == 0 {
                        let message = backend::Message::parse(src)?.unwrap();
                        return Ok(Some(BackendMessage::Async(message)));
                    } else {
                        break;
                    }
                }
                _ => {}
            }

            idx += len;

            if header.tag() == backend::READY_FOR_QUERY_TAG {
                request_complete = true;
                break;
            }
        }

        if idx == 0 {
            Ok(None)
        } else {
            Ok(Some(BackendMessage::Normal {
                messages: BackendMessages(src.split_to(idx).freeze()),
                request_complete,
            }))
        }
    }
}

/// Turn one fully read frame into the same routing categories used by the
/// decoder. Keeping a view never detaches its allocation owner.
pub(crate) fn raw_frame(header: &backend::Header, bytes: Bytes) -> io::Result<BackendMessage> {
    match header.tag() {
        backend::NOTICE_RESPONSE_TAG | backend::PARAMETER_STATUS_TAG => {
            Ok(BackendMessage::Informational(BackendMessages(bytes)))
        }
        backend::NOTIFICATION_RESPONSE_TAG => {
            backend::Message::parse_frame(bytes).map(BackendMessage::Async)
        }
        _ => Ok(BackendMessage::Normal {
            messages: BackendMessages(bytes),
            request_complete: header.tag() == backend::READY_FOR_QUERY_TAG,
        }),
    }
}

pub(crate) fn raw_header(header: &[u8; 5], maximum: usize) -> io::Result<backend::Header> {
    let header = backend::Header::parse(header)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, InvalidMessage(error)))?
        .expect("five bytes hold the header");
    let length = header.len() as usize + 1;
    if length > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            MessageTooLarge { length, maximum },
        ));
    }
    Ok(header)
}
