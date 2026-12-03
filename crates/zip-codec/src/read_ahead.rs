use std::{
    io::{self, SeekFrom},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncSeek, BufReader, ReadBuf, Take};

const WINDOW_BYTES: usize = 128 * 1024;

/// Retains a bounded window over the local records during extraction.
/// Local header and descriptor checks can seek back before reading a payload.
pub(crate) struct ReadAhead<R> {
    inner: BufReader<Take<R>>,
    end: u64,
    position: u64,
    source_state: SourceState,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SourceState {
    Unpositioned,
    Seeking,
    Positioned,
}

impl<R: AsyncRead + AsyncSeek + Unpin> ReadAhead<R> {
    pub(crate) fn new(inner: R, end: u64) -> Self {
        Self {
            inner: BufReader::with_capacity(end.min(WINDOW_BYTES as u64) as usize, inner.take(0)),
            end,
            position: 0,
            source_state: SourceState::Unpositioned,
        }
    }

    fn source_position(&self) -> Option<u64> {
        // After a seek, Take's remaining limit tracks the inner cursor.
        (self.source_state == SourceState::Positioned)
            .then(|| self.end - self.inner.get_ref().limit())
    }

    fn poll_finish_seek(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.source_state == SourceState::Seeking {
            let bounded = self.inner.get_mut();
            let result = ready!(Pin::new(bounded.get_mut()).poll_complete(context));
            self.source_state = SourceState::Unpositioned;
            result?;
            bounded.set_limit(self.end - self.position);
            self.source_state = SourceState::Positioned;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_refill(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.source_state != SourceState::Seeking
            && self.source_position() != Some(self.position)
        {
            let mut inner = Pin::new(self.inner.get_mut().get_mut());
            // The caller may have left a seek pending before extraction.
            ready!(inner.as_mut().poll_complete(context))?;
            inner.start_seek(SeekFrom::Start(self.position))?;
            self.source_state = SourceState::Seeking;
        }

        // Consume only when replacing the window, so earlier bytes stay
        // available for backwards seeks.
        let buffered = self.inner.buffer().len();
        Pin::new(&mut self.inner).consume(buffered);
        ready!(self.poll_finish_seek(context))?;
        ready!(Pin::new(&mut self.inner).poll_fill_buf(context))?;
        Poll::Ready(Ok(()))
    }
}

impl<R: AsyncRead + AsyncSeek + Unpin> AsyncRead for ReadAhead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let reader = self.get_mut();
        if output.remaining() == 0 || reader.position >= reader.end {
            return Poll::Ready(Ok(()));
        }

        let window = reader
            .source_position()
            .map(|end| end - reader.inner.buffer().len() as u64..end);
        let offset = if let Some(window) = window
            && window.contains(&reader.position)
        {
            (reader.position - window.start) as usize
        } else {
            ready!(reader.poll_refill(context))?;
            0
        };
        let bytes = &reader.inner.buffer()[offset..];
        let length = bytes.len().min(output.remaining());
        output.put_slice(&bytes[..length]);
        reader.position += length as u64;
        Poll::Ready(Ok(()))
    }
}

impl<R: AsyncRead + AsyncSeek + Unpin> AsyncSeek for ReadAhead<R> {
    fn start_seek(self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
        let reader = self.get_mut();
        if reader.source_state == SourceState::Seeking {
            return Err(io::Error::other("ZIP source seek in progress"));
        }
        reader.position = match position {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(offset) => reader.position.checked_add_signed(offset),
            SeekFrom::End(offset) => reader.end.checked_add_signed(offset),
        }
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(())
    }

    fn poll_complete(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<u64>> {
        let reader = self.get_mut();
        ready!(reader.poll_finish_seek(context))?;
        Poll::Ready(Ok(reader.position))
    }
}
