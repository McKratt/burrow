//! An I/O wrapper that fails a connection once it has been silent for too long.
//!
//! Any bytes moved, read or written, restart the clock, so a long transfer that
//! keeps making progress is never cut, while a connection that moves nothing is.
//! The wrapper sits above TLS: only application bytes count, so TLS housekeeping
//! (key updates, alerts) cannot keep a connection alive.

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep},
};

pub struct IdleTimeout<S> {
    inner: S,
    timeout: Duration,
    deadline: Pin<Box<Sleep>>,
}

impl<S> IdleTimeout<S> {
    #[must_use]
    pub fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: Box::pin(sleep(timeout)),
        }
    }

    /// Restart the clock when `poll` made progress; fail when it is pending past the deadline.
    fn watch<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<T>>,
        progressed: bool,
    ) -> Poll<io::Result<T>> {
        match poll {
            Poll::Ready(result) => {
                if progressed {
                    self.deadline.as_mut().reset(Instant::now() + self.timeout);
                }
                Poll::Ready(result)
            }
            Poll::Pending if self.deadline.as_mut().poll(cx).is_ready() => Poll::Ready(Err(
                io::Error::new(io::ErrorKind::TimedOut, "connection idle for too long"),
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeout<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        let progressed = buf.filled().len() > before;
        this.watch(cx, poll, progressed)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeout<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let poll = Pin::new(&mut this.inner).poll_write(cx, data);
        let progressed = matches!(poll, Poll::Ready(Ok(written)) if written > 0);
        this.watch(cx, poll, progressed)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        this.watch(cx, poll, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let poll = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.watch(cx, poll, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const TIMEOUT: Duration = Duration::from_millis(300);

    #[tokio::test]
    async fn a_silent_connection_times_out() {
        let (ours, _peer) = duplex(64);
        let mut io = IdleTimeout::new(ours, TIMEOUT);
        let started = Instant::now();
        let err = io.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= TIMEOUT, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn traffic_resets_the_timer_in_either_direction() {
        let (ours, mut peer) = duplex(64);
        let mut io = IdleTimeout::new(ours, TIMEOUT);
        let started = Instant::now();
        // Total time is well beyond the timeout, but no gap is.
        for _ in 0..6 {
            tokio::time::sleep(TIMEOUT / 3).await;
            peer.write_all(b"x").await.unwrap();
            assert_eq!(io.read(&mut [0u8; 8]).await.unwrap(), 1);
            tokio::time::sleep(TIMEOUT / 3).await;
            io.write_all(b"y").await.unwrap();
            io.flush().await.unwrap();
        }
        assert!(started.elapsed() > TIMEOUT * 2);
        // And once the traffic stops, the timer fires again.
        let err = io.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_peer_that_never_reads_times_out_the_writer() {
        let (ours, _peer) = duplex(4);
        let mut io = IdleTimeout::new(ours, TIMEOUT);
        let err = io.write_all(&[0u8; 64]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn end_of_stream_and_shutdown_pass_through() {
        let (ours, mut peer) = duplex(64);
        let mut io = IdleTimeout::new(ours, TIMEOUT);
        peer.shutdown().await.unwrap();
        assert_eq!(io.read(&mut [0u8; 8]).await.unwrap(), 0);
        io.shutdown().await.unwrap();
    }
}
