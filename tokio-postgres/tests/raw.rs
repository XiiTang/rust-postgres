//! The raw connection over a scripted backend: no server is needed.
use bytes::{BufMut, Bytes, BytesMut};
use postgres_protocol::message::backend::Message;
use std::error::Error as _;
use std::future::Future;
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_postgres::error::{
    ErrorKind, MessageTooLarge, StartupTooLarge, StartupTooManyParameters,
};
use tokio_postgres::raw::{
    Authenticate, AuthenticationRequest, AuthenticationResponse, BoxError, RawConfig,
    WriteProgress, connect_raw_frames_utf8,
};
use tokio_postgres::{AsyncMessage, Connection};

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut buf = vec![tag];
    buf.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    buf.extend_from_slice(body);
    buf
}

fn cstr(value: &str) -> Vec<u8> {
    let mut buf = value.as_bytes().to_vec();
    buf.push(0);
    buf
}

fn ready() -> Vec<u8> {
    message(b'Z', b"I")
}

fn notice(text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', "NOTICE"),
        (b'V', "NOTICE"),
        (b'C', "00000"),
        (b'M', text),
    ] {
        body.push(field);
        body.extend(cstr(value));
    }
    body.push(0);
    message(b'N', &body)
}

fn parameter(name: &str, value: &str) -> Vec<u8> {
    let mut body = cstr(name);
    body.extend(cstr(value));
    message(b'S', &body)
}

async fn read_startup(peer: &mut DuplexStream) -> Vec<u8> {
    let length = peer.read_u32().await.unwrap() as usize;
    let mut body = vec![0; length - 4];
    peer.read_exact(&mut body).await.unwrap();
    body
}

async fn read_message(peer: &mut DuplexStream) -> (u8, Vec<u8>) {
    let tag = peer.read_u8().await.unwrap();
    let length = peer.read_u32().await.unwrap() as usize;
    let mut body = vec![0; length - 4];
    peer.read_exact(&mut body).await.unwrap();
    (tag, body)
}

/// Answers an MD5 request with a fixed digest, and records each request.
#[derive(Default)]
struct Recorder {
    requests: Vec<String>,
}

impl Authenticate for Recorder {
    fn authenticate<'a>(
        &'a mut self,
        request: AuthenticationRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticationResponse, BoxError>> + Send + 'a>> {
        Box::pin(async move {
            self.requests.push(format!("{request:?}"));
            Ok(match request {
                AuthenticationRequest::Md5Password { .. } => {
                    AuthenticationResponse::Password(Bytes::from_static(b"md5digest"))
                }
                _ => AuthenticationResponse::None,
            })
        })
    }
}

fn config(minor_version: u16, max_message: usize) -> RawConfig {
    RawConfig {
        parameters: vec![("user".into(), "alice".into())],
        minor_version,
        negotiate_3_0: false,
        max_message,
        max_retained: 1 << 16,
        max_parameters: 16,
    }
}

async fn started(
    authenticate: &mut Recorder,
) -> (
    tokio_postgres::Client,
    Connection<DuplexStream, tokio_postgres::tls::NoTlsStream>,
    DuplexStream,
) {
    let (client_side, mut peer) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        read_startup(&mut peer).await;
        let mut reply = message(b'R', &0i32.to_be_bytes());
        reply.extend(message(b'K', &[&7i32.to_be_bytes()[..], &[1; 4]].concat()));
        reply.extend(ready());
        peer.write_all(&reply).await.unwrap();
        peer
    });
    let (client, connection, _) =
        connect_raw_frames_utf8(client_side, &config(0, 1 << 16), authenticate)
            .await
            .unwrap();
    (client, connection, server.await.unwrap())
}

#[tokio::test]
async fn startup_requests_the_minor_version_and_reports_the_whole_key() {
    let (client_side, mut peer) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let startup = read_startup(&mut peer).await;
        assert_eq!(&startup[..4], &[0, 3, 0, 2]);
        assert_eq!(&startup[4..], b"client_encoding\0UTF8\0user\0alice\0\0");
        let mut salt = 5i32.to_be_bytes().to_vec();
        salt.extend_from_slice(b"salt");
        peer.write_all(&message(b'R', &salt)).await.unwrap();
        let (tag, body) = read_message(&mut peer).await;
        assert_eq!((tag, body.as_slice()), (b'p', &b"md5digest\0"[..]));
        let mut reply = message(b'R', &0i32.to_be_bytes());
        reply.extend(message(b'K', &[&9i32.to_be_bytes()[..], &[3; 32]].concat()));
        reply.extend(parameter("server_version", "18.6"));
        reply.extend(notice("welcome"));
        reply.extend(message(b'Z', b"T"));
        peer.write_all(&reply).await.unwrap();
        peer
    });
    let mut recorder = Recorder::default();
    let (_client, connection, startup) =
        connect_raw_frames_utf8(client_side, &config(2, 1 << 16), &mut recorder)
            .await
            .unwrap();
    // The caller keeps the parameters; the connection keeps none.
    assert_eq!(connection.parameter("server_version"), None);
    server.await.unwrap();
    assert_eq!(
        recorder.requests,
        ["Md5Password { salt: [115, 97, 108, 116] }", "Ok"]
    );
    assert_eq!(startup.minor_version, 2);
    assert_eq!(startup.transaction_status, b'T');
    assert_eq!(startup.process_id, 9);
    assert_eq!(startup.secret_key, [3; 32]);
    assert_eq!(
        startup.parameters,
        [("server_version".to_owned(), "18.6".to_owned())]
    );
    assert_eq!(startup.notices[0].message(), "welcome");
}

#[tokio::test]
async fn one_frame_startup_keeps_the_raw_version_facts() {
    for option in [None, Some("_pq_.unsupported")] {
        let (client, mut peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            read_startup(&mut peer).await;
            let mut body = (3u32 << 16).to_be_bytes().to_vec();
            body.extend_from_slice(&i32::from(option.is_some()).to_be_bytes());
            if let Some(option) = option {
                body.extend(cstr(option));
            }
            peer.write_all(&message(b'v', &body)).await.unwrap();
        });
        let failed = connect_raw_frames_utf8(client, &config(2, 4096), &mut Recorder::default())
            .await
            .err()
            .unwrap();
        server.await.unwrap();
        assert_eq!(failed.error.kind(), ErrorKind::ProtocolVersion);
        let version = failed.error.as_raw_protocol_version().unwrap();
        assert_eq!(version.body().newest_minor_version(), 0);
        assert_eq!(version.option_count, usize::from(option.is_some()));
        assert_eq!(version.option_bytes, option.map_or(0, str::len));
        use fallible_iterator::FallibleIterator;
        assert_eq!(version.body().options().next().unwrap(), option);
    }
}

#[tokio::test]
async fn a_message_longer_than_the_maximum_is_refused_from_its_header() {
    let (client_side, mut peer) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        read_startup(&mut peer).await;
        // Only the header: the body is never sent, so a codec that waited
        // for it would hang.
        let mut header = vec![b'R'];
        header.extend_from_slice(&(1u32 << 20).to_be_bytes());
        peer.write_all(&header).await.unwrap();
        peer
    });
    let error = connect_raw_frames_utf8(client_side, &config(0, 1024), &mut Recorder::default())
        .await
        .err()
        .unwrap()
        .error;
    let _peer = server.await.unwrap();
    assert_eq!(error.kind(), ErrorKind::Parse);
    let io = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .unwrap();
    assert_eq!(
        io.get_ref().unwrap().downcast_ref::<MessageTooLarge>(),
        Some(&MessageTooLarge {
            length: (1 << 20) + 1,
            maximum: 1024
        })
    );
}

#[tokio::test]
async fn startup_notices_and_parameters_past_the_maximum_end_the_startup() {
    let (client_side, mut peer) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        read_startup(&mut peer).await;
        let mut reply = message(b'R', &0i32.to_be_bytes());
        // 1 + 6, 1 + 6, 1 + 5 and 1 + 7 bytes of fields: 28.
        reply.extend(notice("welcome"));
        // 14 + 4 bytes: 46 in all, past 40.
        reply.extend(parameter("server_version", "18.6"));
        reply.extend(ready());
        peer.write_all(&reply).await.unwrap();
        peer
    });
    let mut config = config(0, 1 << 16);
    config.max_retained = 40;
    let failed = connect_raw_frames_utf8(client_side, &config, &mut Recorder::default())
        .await
        .err()
        .unwrap();
    let _peer = server.await.unwrap();
    // The notice within the maximum is kept; the parameter past it is not.
    assert_eq!(failed.notices.len(), 1);
    assert_eq!(failed.notices[0].message(), "welcome");
    assert!(failed.parameters.is_empty());
    let error = failed.error;
    assert_eq!(error.kind(), ErrorKind::Parse);
    let io = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<std::io::Error>()
        .unwrap();
    assert_eq!(
        io.get_ref().unwrap().downcast_ref::<StartupTooLarge>(),
        Some(&StartupTooLarge {
            retained: 46,
            maximum: 40
        })
    );
}

#[tokio::test]
async fn one_frame_startup_bounds_notice_slots_and_keeps_the_first() {
    let slot = std::mem::size_of::<tokio_postgres::error::DbError>();
    let mut config = config(0, 4096);
    config.max_retained = 64;
    assert!(config.max_retained < slot);

    for second in [false, true] {
        let (client, mut peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            read_startup(&mut peer).await;
            let mut reply = message(b'R', &0i32.to_be_bytes());
            reply.extend(notice("one"));
            if second {
                reply.extend(notice("two"));
            }
            reply.extend(ready());
            peer.write_all(&reply).await.unwrap();
        });
        let started = connect_raw_frames_utf8(client, &config, &mut Recorder::default()).await;
        server.await.unwrap();
        if second {
            let failed = started.err().unwrap();
            assert_eq!(failed.notices.len(), 1);
            assert_eq!(failed.notices[0].message(), "one");
            let cause = std::error::Error::source(&failed.error)
                .unwrap()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .get_ref()
                .unwrap();
            assert_eq!(failed.error.kind(), ErrorKind::Parse);
            assert_eq!(
                cause.downcast_ref::<StartupTooLarge>(),
                Some(&StartupTooLarge {
                    retained: 2 * slot,
                    maximum: slot
                })
            );
        } else {
            let (_, _, started) = started.unwrap();
            assert_eq!(started.notices.len(), 1);
            assert_eq!(started.notices[0].message(), "one");
        }
    }
}

/// Every occurrence counts, including repeated empty pairs. Hold ReadyForQuery
/// at the exact maximum: no successful Startup may precede that real boundary.
async fn startup_with_parameters(
    count: usize,
    pair: (&'static str, &'static str),
    config: &RawConfig,
) -> Result<Vec<(String, String)>, tokio_postgres::Error> {
    let (client_side, mut peer) = tokio::io::duplex(1 << 16);
    let (parameters, received) = tokio::sync::oneshot::channel();
    let (ready_gate, ready_allowed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        read_startup(&mut peer).await;
        let mut reply = message(b'R', &0i32.to_be_bytes());
        for _ in 0..count {
            reply.extend(parameter(pair.0, pair.1));
        }
        peer.write_all(&reply).await.unwrap();
        parameters.send(()).unwrap();
        if ready_allowed.await.is_ok() {
            peer.write_all(&ready()).await.unwrap();
        }
        peer
    });
    let mut recorder = Recorder::default();
    let mut started = Box::pin(connect_raw_frames_utf8(client_side, config, &mut recorder));
    if count <= config.max_parameters {
        tokio::select! { biased;
            _ = &mut started => panic!("startup escaped before ReadyForQuery"),
            _ = received => {},
        }
        assert!(futures_util::poll!(&mut started).is_pending());
        ready_gate.send(()).unwrap();
    } else {
        drop(ready_gate);
    }
    let started = started.await;
    let _peer = server.await.unwrap();
    started
        .map(|(_, _, startup)| startup.parameters)
        .map_err(|failed| failed.error)
}

#[tokio::test]
async fn empty_and_duplicate_startup_parameters_hit_count() {
    let mut config = config(0, 1 << 16);
    config.max_parameters = 3;
    for pair in [("", ""), ("same", "value")] {
        assert_eq!(
            startup_with_parameters(3, pair, &config).await.unwrap(),
            vec![(pair.0.to_owned(), pair.1.to_owned()); 3]
        );
        let error = startup_with_parameters(4, pair, &config)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Parse);
        let io = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap();
        assert_eq!(
            io.get_ref()
                .unwrap()
                .downcast_ref::<StartupTooManyParameters>(),
            Some(&StartupTooManyParameters {
                count: 4,
                maximum: 3
            })
        );
    }
}

#[tokio::test]
async fn malformed_startup_parameter_keeps_parse_precedence() {
    for body in [b"\xff\0value\0".as_slice(), b"name\0\xff\0".as_slice()] {
        let (client_side, mut peer) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            read_startup(&mut peer).await;
            let mut reply = message(b'R', &0i32.to_be_bytes());
            reply.extend(parameter("", ""));
            reply.extend(message(b'S', body));
            peer.write_all(&reply).await.unwrap();
            peer
        });
        let mut config = config(0, 1 << 16);
        config.max_parameters = 1;
        let error = connect_raw_frames_utf8(client_side, &config, &mut Recorder::default())
            .await
            .err()
            .unwrap()
            .error;
        let _peer = server.await.unwrap();
        assert_eq!(error.kind(), ErrorKind::Parse);
        let io = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap();
        assert!(
            io.get_ref()
                .unwrap()
                .downcast_ref::<tokio_postgres::error::InvalidParameterStatus>()
                .is_some()
        );
    }
}

/// A startup the server fails, by an ErrorResponse or by ending the
/// connection, keeps the parameter statuses and notices it read before.
#[tokio::test]
async fn a_failed_startup_keeps_what_it_read() {
    for eof in [false, true] {
        let (client_side, mut peer) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            read_startup(&mut peer).await;
            let mut reply = message(b'R', &0i32.to_be_bytes());
            reply.extend(parameter("server_version", "18.6"));
            reply.extend(notice("welcome"));
            reply.extend(parameter("application_name", "a"));
            if !eof {
                let mut body = Vec::new();
                for (field, value) in [
                    (b'S', "FATAL"),
                    (b'V', "FATAL"),
                    (b'C', "53300"),
                    (b'M', "too many connections"),
                ] {
                    body.push(field);
                    body.extend(cstr(value));
                }
                body.push(0);
                reply.extend(message(b'E', &body));
            }
            peer.write_all(&reply).await.unwrap();
        });
        let failed =
            connect_raw_frames_utf8(client_side, &config(0, 1 << 16), &mut Recorder::default())
                .await
                .err()
                .unwrap();
        server.await.unwrap();
        assert_eq!(
            failed.parameters,
            [
                ("server_version".to_owned(), "18.6".to_owned()),
                ("application_name".to_owned(), "a".to_owned()),
            ]
        );
        assert_eq!(failed.notices.len(), 1);
        assert_eq!(failed.notices[0].message(), "welcome");
        if eof {
            assert_eq!(failed.error.kind(), ErrorKind::Closed);
        } else {
            assert_eq!(failed.error.kind(), ErrorKind::Db);
            use fallible_iterator::FallibleIterator;
            let code = failed
                .error
                .as_raw_db_error()
                .unwrap()
                .fields()
                .find(|field| Ok(field.type_() == b'C'))
                .unwrap()
                .unwrap();
            assert_eq!(code.value_bytes(), b"53300");
        }
    }
}

fn query(sql: &str) -> Bytes {
    let mut buf = BytesMut::new();
    postgres_protocol::message::frontend::query(sql, &mut buf).unwrap();
    buf.freeze()
}

#[tokio::test]
async fn one_frame_exchange_reports_the_size_and_write_progress() {
    let (client, mut peer) = tokio::io::duplex(4096);
    let row = message(b'D', b"\0\x01\0\0\0\x01x");
    let row_len = row.len();
    let server = tokio::spawn(async move {
        read_startup(&mut peer).await;
        peer.write_all(&[message(b'R', &0i32.to_be_bytes()), ready()].concat())
            .await
            .unwrap();
        assert_eq!(read_message(&mut peer).await.0, b'Q');
        assert_eq!(read_message(&mut peer).await.0, b'S');
        peer.write_all(&[row, ready()].concat()).await.unwrap();
        assert_eq!(read_message(&mut peer).await.0, b'X');
    });
    let (client, connection, _) =
        connect_raw_frames_utf8(client, &config(0, 4096), &mut Recorder::default())
            .await
            .unwrap();
    let connection = tokio::spawn(connection);
    let progress = WriteProgress::default();
    let (mut writer, mut responses) = client
        .exchange_with_progress(query("SELECT 1"), progress.clone())
        .unwrap();
    writer
        .send_final(Bytes::from_static(b"S\0\0\0\x04"), true)
        .await
        .unwrap();
    drop(writer);
    let (row, bytes) = responses.next_with_len().await.unwrap().unwrap();
    assert!(matches!(row, Message::DataRow(_)));
    assert!(row.retains_frame());
    assert_eq!(bytes, row_len);
    let (ready, bytes) = responses.next_with_len().await.unwrap().unwrap();
    assert!(matches!(ready, Message::ReadyForQuery(_)));
    assert!(!ready.retains_frame());
    assert_eq!(bytes, 6);
    assert!(progress.wrote());
    assert!(progress.flushed());
    assert!(responses.next().await.unwrap().is_none());
    drop(client);
    server.await.unwrap();
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn an_exchange_reads_its_notices_and_errors_in_order_and_holds_the_writer() {
    let mut recorder = Recorder::default();
    let (client, mut connection, mut peer) = started(&mut recorder).await;
    let driver = tokio::spawn(async move {
        let mut received = Vec::new();
        while let Some(message) =
            futures_util::future::poll_fn(|cx| connection.poll_message(cx)).await
        {
            if let AsyncMessage::Raw(event) = message.unwrap() {
                match event.message() {
                    Message::ParameterStatus(status) => received.push(format!(
                        "{}={}",
                        status.name().unwrap(),
                        status.value().unwrap()
                    )),
                    Message::NoticeResponse(_) => received.push("notice".to_owned()),
                    _ => {}
                }
            }
        }
        received
    });
    let (mut writer, mut responses) = client.exchange(query("COPY t FROM STDIN")).unwrap();
    let (second, mut second_responses) = client.exchange(query("SELECT 2")).unwrap();
    let (tag, _) = read_message(&mut peer).await;
    assert_eq!(tag, b'Q');
    let mut reply = parameter("TimeZone", "UTC");
    reply.extend(notice("first"));
    reply.extend(message(b'G', &[0, 0, 0]));
    peer.write_all(&reply).await.unwrap();
    // The second exchange waits while the first one's writer is held: its
    // query follows the writer's CopyDone.
    writer
        .send(Bytes::from_static(b"c\0\0\0\x04"))
        .await
        .unwrap();
    let (tag, _) = read_message(&mut peer).await;
    assert_eq!(tag, b'c');
    drop(writer);
    let (tag, _) = read_message(&mut peer).await;
    assert_eq!(tag, b'Q');
    let mut reply = message(b'E', b"SERROR\0C22000\0Mbad\0\0");
    reply.extend(ready());
    reply.extend(message(b'C', b"SELECT 0\0"));
    reply.extend(ready());
    reply.extend(parameter("application_name", "idle"));
    peer.write_all(&reply).await.unwrap();

    let mut kinds = Vec::new();
    while let Some(message) = responses.next().await.unwrap() {
        kinds.push(match message {
            Message::ParameterStatus(_) => "parameter",
            Message::NoticeResponse(_) => "notice",
            Message::CopyInResponse(_) => "copy_in",
            Message::ErrorResponse(_) => "error",
            Message::ReadyForQuery(_) => "ready",
            _ => "other",
        });
    }
    assert_eq!(kinds, ["parameter", "notice", "copy_in", "error", "ready"]);
    assert!(matches!(
        second_responses.next().await.unwrap(),
        Some(Message::CommandComplete(_))
    ));
    assert!(matches!(
        second_responses.next().await.unwrap(),
        Some(Message::ReadyForQuery(_))
    ));
    drop((client, second));
    let mut end = BytesMut::new();
    end.put_u8(b'X');
    let (tag, _) = read_message(&mut peer).await;
    assert_eq!(tag, end[0]);
    drop(peer);
    assert_eq!(driver.await.unwrap(), ["application_name=idle"]);
}

#[tokio::test]
async fn ready_type_byte_latches_the_original_write_proof() {
    use futures_util::FutureExt as _;
    use tokio_postgres::error::PrematureReadyForQuery;
    use tokio_postgres::raw::ReadyBoundary;

    let (stream, mut peer) = tokio::io::duplex(4096);
    let options = config(0, 4096);
    let mut recorder = Recorder::default();
    let (connected, ()) = tokio::join!(
        connect_raw_frames_utf8(stream, &options, &mut recorder),
        async {
            read_startup(&mut peer).await;
            peer.write_all(&[message(b'R', &0i32.to_be_bytes()), ready()].concat())
                .await
                .unwrap();
        }
    );
    let (client, mut connection, _) = connected.unwrap();
    let progress = WriteProgress::default();
    let (mut writer, _responses) = client
        .exchange_checked(
            Bytes::from_static(b"H\0\0\0\x04"),
            progress,
            ReadyBoundary::Deferred,
        )
        .unwrap();
    assert!(
        futures_util::future::poll_fn(|cx| connection.poll_message(cx))
            .now_or_never()
            .is_none()
    );
    assert_eq!(read_message(&mut peer).await.0, b'H');

    let marker = ready();
    peer.write_all(&marker[..1]).await.unwrap();
    assert!(
        futures_util::future::poll_fn(|cx| connection.poll_message(cx))
            .now_or_never()
            .is_none()
    );
    writer
        .send_boundary(Bytes::from_static(b"S\0\0\0\x04"), false)
        .await
        .unwrap();
    assert!(
        futures_util::future::poll_fn(|cx| connection.poll_message(cx))
            .now_or_never()
            .is_none()
    );
    assert!(peer.read_u8().now_or_never().is_none());
    peer.write_all(&marker[1..]).await.unwrap();
    let error = futures_util::future::poll_fn(|cx| connection.poll_message(cx))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .get_ref()
            .unwrap()
            .is::<PrematureReadyForQuery>()
    );
    assert!(peer.read_u8().now_or_never().is_none());
}

#[tokio::test]
async fn incompatible_encoding_at_intake_precedes_any_queued_sql() {
    use futures_util::FutureExt as _;
    use tokio_postgres::error::IncompatibleClientEncoding;
    use tokio_postgres::raw::{ReadyBoundary, connect_raw_frames_utf8};

    for during_startup in [true, false] {
        let (stream, mut peer) = tokio::io::duplex(4096);
        let options = config(0, 4096);
        let mut recorder = Recorder::default();
        let (connected, ()) = tokio::join!(
            connect_raw_frames_utf8(stream, &options, &mut recorder),
            async {
                read_startup(&mut peer).await;
                let setting = if during_startup { "LATIN1" } else { "UTF8" };
                peer.write_all(
                    &[
                        message(b'R', &0i32.to_be_bytes()),
                        parameter("client_encoding", setting),
                        ready(),
                    ]
                    .concat(),
                )
                .await
                .unwrap();
            }
        );
        let error = match connected {
            Ok((client, mut connection, _)) => {
                assert!(!during_startup);
                peer.write_all(&parameter("client_encoding", "LATIN1"))
                    .await
                    .unwrap();
                let _exchange = client
                    .exchange_checked(
                        query("SELECT 1"),
                        WriteProgress::default(),
                        ReadyBoundary::Initial,
                    )
                    .unwrap();
                let error = futures_util::future::poll_fn(|cx| connection.poll_message(cx))
                    .await
                    .unwrap()
                    .unwrap_err();
                assert!(peer.read_u8().now_or_never().is_none());
                error
            }
            Err(failed) => {
                assert!(during_startup);
                failed.error
            }
        };
        let cause = error
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .get_ref()
            .unwrap();
        assert_eq!(
            cause
                .downcast_ref::<IncompatibleClientEncoding>()
                .unwrap()
                .value(),
            "LATIN1"
        );
    }
}

#[tokio::test]
async fn optional_minor_continues_one_startup_and_uses_the_selected_key_format() {
    for case in [
        "accept",
        "minor only",
        "long key",
        "duplicate",
        "negative count",
        "options",
    ] {
        let (client, mut peer) = tokio::io::duplex(4096);
        let version = if case == "minor only" { 0 } else { 3u32 << 16 };
        let mut offer = version.to_be_bytes().to_vec();
        let count = match case {
            "negative count" => -1i32,
            "options" => 1,
            _ => 0,
        };
        offer.extend(count.to_be_bytes());
        if case == "options" {
            offer.extend(cstr("_pq_.unsupported"));
        }
        let mut frames = message(b'v', &offer);
        if case == "duplicate" {
            frames.extend(message(b'v', &offer));
        }
        frames.extend(message(b'R', &0i32.to_be_bytes()));
        let key = if case == "long key" { 5 } else { 4 };
        frames.extend(message(b'K', &vec![7; key + 4]));
        frames.extend(ready());
        peer.write_all(&frames).await.unwrap();
        let mut options = config(2, 4096);
        options.negotiate_3_0 = true;
        let mut auth = Recorder::default();
        let result = connect_raw_frames_utf8(client, &options, &mut auth).await;
        assert_eq!(&read_startup(&mut peer).await[..4], &[0, 3, 0, 2]);
        if matches!(case, "accept" | "minor only") {
            let (_, _, startup) = result.unwrap();
            assert_eq!(startup.minor_version, 0);
            assert_eq!(startup.secret_key, [7; 4]);
            assert_eq!(auth.requests, ["Ok"]);
        } else {
            let failure = result.err().expect("invalid startup");
            if case == "long key" {
                assert_eq!(auth.requests, ["Ok"]);
                assert_eq!(failure.minor_version, 0);
            } else {
                assert!(auth.requests.is_empty());
            }
        }
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }
}

#[test]
fn internal_diagnostics_are_independent_of_the_selected_cursor() {
    use tokio_postgres::error::{DbError, ErrorPosition};
    for (positions, original, internal) in [
        ("", None, None),
        ("P3\0p8\0", Some(3), Some(8)),
        ("p8\0", None, Some(8)),
    ] {
        let fields = format!("SERROR\0C42703\0Mmissing\0{positions}qSELECT missing\0\0");
        let Message::ErrorResponse(body) =
            Message::parse_frame(message(b'E', fields.as_bytes()).into()).unwrap()
        else {
            panic!("expected ErrorResponse")
        };
        let error = DbError::parse(&mut body.fields()).unwrap();
        assert_eq!(error.internal_query(), Some("SELECT missing"));
        assert_eq!(error.internal_position(), internal);
        assert_eq!(
            error.position().cloned(),
            original
                .map(ErrorPosition::Original)
                .or_else(|| internal.map(|position| ErrorPosition::Internal {
                    position,
                    query: "SELECT missing".into()
                }))
        );
    }
}
