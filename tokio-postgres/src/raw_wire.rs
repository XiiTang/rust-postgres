//! Raw exchanges admit a frame before allocating its backing. The application
//! still owns policy. Normal tokio-postgres clients keep Framed.
use crate::codec::{BackendMessage, FrontendMessage, PostgresCodec, raw_frame, raw_header};
use crate::raw::{Budget, FrameCharge, WriteProgress};
use bytes::Bytes;
use futures_util::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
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
        match &mut *self {
            Self::Standard(wire) => Pin::new(wire).poll_next(cx),
            Self::Raw(wire) => wire.read(cx),
        }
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
                    FrontendMessage::Tracked(data, progress, final_write) => {
                        (data, Some((progress, final_write)))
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

struct Backing {
    bytes: Box<[u8]>,
    _charge: Box<dyn FrameCharge>,
}

impl AsRef<[u8]> for Backing {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct Write {
    data: Bytes,
    offset: usize,
    progress: Option<(WriteProgress, bool)>,
}

pub(crate) struct RawWire<S> {
    budget: Arc<dyn Budget>,
    maximum: usize,
    stream: S,
    header: [u8; 5],
    read: usize,
    frame: Option<Backing>,
    write: Option<Write>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RawWire<S> {
    pub(crate) fn new(stream: S, maximum: usize, budget: Arc<dyn Budget>) -> Self {
        Self {
            budget,
            maximum,
            stream,
            header: [0; 5],
            read: 0,
            frame: None,
            write: None,
        }
    }

    fn read(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<BackendMessage>>> {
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
            self.read += length;
        }
        let header = raw_header(&self.header, self.maximum)?;
        let length = header.len() as usize + 1;
        if self.frame.is_none() {
            // Bytes::from_owner adds a small allocation for the shared owner.
            // Its checked allowance stays with the frame until the last view.
            let mut charge = self.budget.reserve(length + 128)?;
            let mut bytes = vec![0; length].into_boxed_slice();
            bytes[..self.header.len()].copy_from_slice(&self.header);
            charge.allocated();
            self.frame = Some(Backing {
                bytes,
                _charge: charge,
            });
        }
        let frame = self
            .frame
            .as_mut()
            .expect("the frame has an admitted backing");
        while self.read < length {
            let mut dst = ReadBuf::new(&mut frame.bytes[self.read..]);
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
        let bytes = Bytes::from_owner(self.frame.take().expect("retained admitted frame"));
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
                if let Some((progress, _)) = &write.progress {
                    progress.started();
                }
            }
        }
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        if let Some(write) = self.write.take()
            && let Some((progress, true)) = write.progress
        {
            progress.final_flushed();
        }
        Poll::Ready(Ok(()))
    }
}
