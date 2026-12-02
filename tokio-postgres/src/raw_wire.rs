//! The raw connection checks each frame header before allocating its body.
//! Standard tokio-postgres clients keep Framed.
use crate::codec::{BackendMessage, FrontendMessage, PostgresCodec, raw_frame, raw_header};
use crate::error::{IncompatibleClientEncoding, InvalidParameterStatus, PrematureReadyForQuery};
use crate::raw::WriteProgress;
use bytes::Bytes;
use futures_util::{Sink, Stream};
use postgres_protocol::message::backend::{Message, PARAMETER_STATUS_TAG, READY_FOR_QUERY_TAG};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::codec::Framed;

pub(crate) enum Wire<S> {
    Standard(Framed<S, PostgresCodec>),
    Raw(RawWire<S>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream for Wire<S> {
    type Item = io::Result<BackendMessage>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.read_response(cx, true)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Wire<S> {
    pub(crate) fn read_response(
        &mut self,
        cx: &mut Context<'_>,
        ready_allowed: bool,
    ) -> Poll<Option<io::Result<BackendMessage>>> {
        match self {
            Self::Standard(wire) => Pin::new(wire).poll_next(cx),
            Self::Raw(wire) => wire.read(cx, ready_allowed),
        }
    }

    pub(crate) fn waits_for_premature_ready(&self) -> bool {
        matches!(self, Self::Raw(wire) if wire.premature_ready)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Sink<FrontendMessage> for Wire<S> {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Standard(wire) => Pin::new(wire).poll_ready(cx),
            Self::Raw(wire) => {
                if wire.write.is_none() {
                    Poll::Ready(Ok(()))
                } else {
                    wire.flush(cx)
                }
            }
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: FrontendMessage) -> io::Result<()> {
        match &mut *self {
            Self::Standard(wire) => Pin::new(wire).start_send(item),
            Self::Raw(wire) => {
                assert!(wire.write.is_none());
                let (data, progress) = match item {
                    FrontendMessage::Raw(data) => (data, None),
                    FrontendMessage::Tracked(data, progress, final_write, boundary) => {
                        (data, Some((progress, final_write, boundary)))
                    }
                    FrontendMessage::CopyData(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "use the raw COPY writer",
                        ));
                    }
                };
                wire.write = Some(Write {
                    data,
                    offset: 0,
                    progress,
                });
                Ok(())
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Standard(wire) => Pin::new(wire).poll_flush(cx),
            Self::Raw(wire) => wire.flush(cx),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Standard(wire) => Pin::new(wire).poll_close(cx),
            Self::Raw(wire) => {
                ready!(wire.flush(cx))?;
                Pin::new(&mut wire.stream).poll_shutdown(cx)
            }
        }
    }
}

struct Write {
    data: Bytes,
    offset: usize,
    progress: Option<(WriteProgress, bool, bool)>,
}

pub(crate) struct RawWire<S> {
    maximum: usize,
    require_utf8: bool,
    stream: S,
    header: [u8; 5],
    read: usize,
    premature_ready: bool,
    frame: Option<Box<[u8]>>,
    write: Option<Write>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RawWire<S> {
    pub(crate) fn new(stream: S, maximum: usize, require_utf8: bool) -> Self {
        Self {
            maximum,
            require_utf8,
            stream,
            header: [0; 5],
            read: 0,
            premature_ready: false,
            frame: None,
            write: None,
        }
    }

    fn read(
        &mut self,
        cx: &mut Context<'_>,
        ready_allowed: bool,
    ) -> Poll<Option<io::Result<BackendMessage>>> {
        while self.read < self.header.len() {
            let mut dst = ReadBuf::new(&mut self.header[self.read..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut dst))?;
            let length = dst.filled().len();
            if length == 0 {
                return Poll::Ready(if self.read == 0 {
                    None
                } else {
                    Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "partial frame header",
                    )))
                });
            }
            if self.read == 0 {
                self.premature_ready = self.header[0] == READY_FOR_QUERY_TAG && !ready_allowed;
            }
            self.read += length;
        }
        let header = raw_header(&self.header, self.maximum)?;
        let length = header.len() as usize + 1;
        if self.frame.is_none() {
            let mut bytes = vec![0; length].into_boxed_slice();
            bytes[..self.header.len()].copy_from_slice(&self.header);
            self.frame = Some(bytes);
        }
        let frame = self
            .frame
            .as_mut()
            .expect("header validated before allocation");
        while self.read < length {
            let mut dst = ReadBuf::new(&mut frame[self.read..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut dst))?;
            let bytes = dst.filled().len();
            if bytes == 0 {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "partial frame body",
                ))));
            }
            self.read += bytes;
        }
        self.read = 0;
        let bytes = Bytes::from(self.frame.take().expect("frame was fully read"));
        if header.tag() == READY_FOR_QUERY_TAG {
            Message::parse_frame(bytes.clone()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    postgres_protocol::message::backend::InvalidReadyForQuery,
                )
            })?;
            if self.premature_ready {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    PrematureReadyForQuery,
                ))));
            }
        }
        if self.require_utf8 && header.tag() == PARAMETER_STATUS_TAG {
            let invalid = || io::Error::new(io::ErrorKind::InvalidData, InvalidParameterStatus);
            let Message::ParameterStatus(status) =
                Message::parse_frame(bytes.clone()).map_err(|_| invalid())?
            else {
                unreachable!("the checked frame type is ParameterStatus");
            };
            let name = status.name().map_err(|_| invalid())?;
            let value = status.value().map_err(|_| invalid())?;
            if name == "client_encoding" && value != "UTF8" {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    IncompatibleClientEncoding(status),
                ))));
            }
        }
        Poll::Ready(Some(raw_frame(&header, bytes)))
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(write) = &mut self.write {
            while write.offset != write.data.len() {
                let count =
                    ready!(Pin::new(&mut self.stream).poll_write(cx, &write.data[write.offset..]))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                write.offset += count;
                if let Some((progress, _, boundary)) = &write.progress {
                    progress.started();
                    if *boundary && write.offset == write.data.len() {
                        progress.mark_boundary_written();
                    }
                }
            }
        }
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        if let Some(write) = self.write.take()
            && let Some((progress, true, _)) = write.progress
        {
            progress.final_flushed();
        }
        Poll::Ready(Ok(()))
    }
}
