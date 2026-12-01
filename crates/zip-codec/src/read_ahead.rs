use std::{
    io::{self, SeekFrom},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};

const WINDOW_BYTES: usize = 128 * 1024;

/// A bounded seekable window over the local records during extraction.
/// Local header and descriptor checks can seek back before reading a payload.
pub(crate) struct ReadAhead<R> {
    inner: R,
    end: u64,
    position: u64,
    window: Vec<u8>,
    window_start: Option<u64>,
    window_length: usize,
    seeking: bool,
}

impl<R> ReadAhead<R> {
    pub(crate) fn new(inner: R, end: u64) -> Self {
        Self {
            inner,
            end,
            position: 0,
            window: vec![0; end.min(WINDOW_BYTES as u64) as usize],
            window_start: None,
            window_length: 0,
            seeking: false,
        }
    }

    fn copy_window(&mut self, offset: usize, output: &mut ReadBuf<'_>) {
        let length = (self.window_length - offset).min(output.remaining());
        output.put_slice(&self.window[offset..offset + length]);
        self.position += length as u64;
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
        if let Some(start) = reader.window_start
            && let Some(offset) = reader.position.checked_sub(start)
            && offset < reader.window_length as u64
        {
            reader.copy_window(offset as usize, output);
            return Poll::Ready(Ok(()));
        }

        // The inner cursor sits at the end of the window. Logical seeks only
        // reach the source if a subsequent read misses that window.
        let window_end = reader
            .window_start
            .map(|start| start + reader.window_length as u64);
        let mut inner = Pin::new(&mut reader.inner);
        if !reader.seeking && window_end != Some(reader.position) {
            ready!(inner.as_mut().poll_complete(context))?;
            inner
                .as_mut()
                .start_seek(SeekFrom::Start(reader.position))?;
            reader.seeking = true;
        }
        if reader.seeking {
            ready!(inner.as_mut().poll_complete(context))?;
            reader.seeking = false;
        }

        // Establish an empty window at the inner cursor so a pending read
        // resumes at the same position without starting another seek.
        let length = (reader.end - reader.position).min(reader.window.len() as u64) as usize;
        reader.window_start = Some(reader.position);
        reader.window_length = 0;
        let mut window = ReadBuf::new(&mut reader.window[..length]);
        ready!(inner.poll_read(context, &mut window))?;
        reader.window_length = window.filled().len();
        reader.copy_window(0, output);
        Poll::Ready(Ok(()))
    }
}

impl<R: Unpin> AsyncSeek for ReadAhead<R> {
    fn start_seek(self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
        let reader = self.get_mut();
        reader.position = match position {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(offset) => reader.position.checked_add_signed(offset),
            SeekFrom::End(offset) => reader.end.checked_add_signed(offset),
        }
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(())
    }

    fn poll_complete(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Ok(self.position))
    }
}
