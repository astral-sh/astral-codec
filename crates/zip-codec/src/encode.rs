//! Streaming ZIP64 encoding.
//!
//! ## Compatibility notes
//!
//! - The decoder rejects archives with multiple apparent end-of-central-directory
//!   records. Encoding can finish successfully and still produce an archive that
//!   [`ZipArchive::open`](crate::ZipArchive::open) rejects if bytes in a member look
//!   like a second end record. [`CompressionMethod::Stored`] copies member bytes
//!   verbatim, and the default DEFLATE encoder can also preserve those bytes in
//!   uncompressed blocks.

use std::{
    collections::VecDeque,
    io::{self, SeekFrom},
    iter, mem,
};

use archive_trait::{
    ArchiveBuilder, BuildError, EntryMetadata, FilePayload, builder::BuildFailure,
};
use flate2::{Compress, Compression, Crc, FlushCompress, Status};
use thiserror::Error;
use tokio::{
    io::{AsyncSeek, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    runtime::Handle,
    task::JoinHandle,
};
use zip_framing::{
    Budget, BudgetError, CompressionMethod, LimitExceeded, Limits,
    constants::size,
    write::{EntryKind, PendingMember, end_records},
};

use crate::payload::{CHUNK_SIZE, update_crc};

/// Options for one regular ZIP file.
///
/// Construct from [`EntryMetadata`] to set format-neutral file metadata.
/// Default options inherit the method configured by [`ZipEncoder::with_compression`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ZipFileOptions {
    metadata: EntryMetadata,
    compression: Option<CompressionMethod>,
}

impl ZipFileOptions {
    /// Selects the compression method for this file.
    ///
    /// Empty files are always stored, regardless of this setting.
    pub fn compression(mut self, method: CompressionMethod) -> Self {
        self.compression = Some(method);
        self
    }

    fn resolve(self, default: CompressionMethod, size: u64) -> (CompressionMethod, EntryKind) {
        let method = if size == 0 {
            CompressionMethod::Stored
        } else {
            self.compression.unwrap_or(default)
        };
        let kind = EntryKind::File {
            executable: self.metadata.is_executable(),
        };
        (method, kind)
    }
}

impl From<EntryMetadata> for ZipFileOptions {
    fn from(metadata: EntryMetadata) -> Self {
        Self {
            metadata,
            compression: None,
        }
    }
}

/// Resource limits for [`ZipEncoder`].
#[derive(Clone, Copy, Debug)]
pub struct EncodeLimits {
    /// Maximum number of members (default: 100,000).
    pub entries: usize,
    /// Maximum bytes in local headers, central headers, and the ZIP64 end record
    /// (default: 64 MiB).
    pub metadata_size: u64,
    /// Maximum uncompressed input size of one member (default: 8 GiB).
    pub member_size: u64,
    /// Maximum sum of uncompressed member sizes (default: 64 GiB).
    pub total_size: u64,
}

impl Default for EncodeLimits {
    fn default() -> Self {
        let Limits {
            entries,
            metadata_size,
            member_size,
            total_size,
            ..
        } = Limits::default();
        Self {
            entries,
            metadata_size,
            member_size,
            total_size,
        }
    }
}

impl EncodeLimits {
    fn budget_limits(self) -> Limits {
        Limits {
            entries: self.entries,
            metadata_size: self.metadata_size,
            member_size: self.member_size,
            total_size: self.total_size,
            archive_size: u64::MAX,
        }
    }
}

/// A streaming UTF-8 ZIP64 writer for [`ArchiveBuilder::builder`].
///
/// The output must be empty and positioned at byte zero. The encoder may seek
/// back to overwrite a local header, so append mode (`O_APPEND`) is unsupported.
pub struct ZipEncoder<W> {
    writer: W,
    method: CompressionMethod,
    deflate_level: Compression,
    parallelism: usize,
    budget: Budget,
    position: u64,
    count: usize,
    directory: Vec<u8>,
    buffer: Vec<u8>,
    finished: bool,
}

impl<W> ZipEncoder<W> {
    /// Creates a DEFLATE encoder with default resource budgets.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            method: CompressionMethod::default(),
            deflate_level: Compression::default(),
            parallelism: 1,
            budget: Budget::new(EncodeLimits::default().budget_limits()),
            position: 0,
            count: 0,
            directory: Vec::new(),
            buffer: Vec::new(),
            finished: false,
        }
    }

    /// Selects the default compression method for nonempty regular files.
    ///
    /// Individual files can override this with [`ZipFileOptions::compression`].
    pub fn with_compression(mut self, method: CompressionMethod) -> Self {
        self.method = method;
        self
    }

    /// Sets the DEFLATE level (0–9, default 6). Level 0 writes uncompressed
    /// DEFLATE blocks. Stored members are unaffected.
    pub fn with_deflate_level(mut self, level: u32) -> Result<Self, InvalidDeflateLevel> {
        if level > 9 {
            return Err(InvalidDeflateLevel(level));
        }
        self.deflate_level = Compression::new(level);
        Ok(self)
    }

    /// Limits concurrent DEFLATE jobs in [`archive_trait::Builder::add_files`]
    /// and [`archive_trait::Builder::add_directory_all`].
    ///
    /// Encoding is serial by default, when `files` is 0 or 1, or outside a
    /// Tokio runtime. For buffered groups, the encoder copies up to `files`
    /// inputs to Tokio's blocking pool and writes results in input order.
    /// Stored files and [`archive_trait::Builder::add_file`] use the calling task.
    ///
    /// When polling with another executor such as `futures_lite::future::block_on`,
    /// keep a [`tokio::runtime::Runtime::enter`] guard alive on the polling thread
    /// to enable parallel compression. Filesystem traversal itself requires Tokio.
    pub fn with_parallelism(mut self, files: usize) -> Self {
        self.parallelism = files;
        self
    }

    /// Sets entry-count, metadata, per-member input, and total input limits.
    pub fn with_limits(mut self, limits: EncodeLimits) -> Self {
        self.budget.set_limits(limits.budget_limits());
        self
    }

    /// Returns the output without finalizing an unfinished archive.
    ///
    /// Use [`archive_trait::Builder::finish_into_inner`] before calling this
    /// method to obtain a completed archive.
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: AsyncWrite + AsyncSeek + Unpin> ZipEncoder<W> {
    // Queued members count against the limits before they have offsets.
    // After reservation, a write failure poisons the builder.
    fn reserve_member<'a>(
        &mut self,
        path: &'a str,
        method: CompressionMethod,
        kind: EntryKind,
        size: u64,
    ) -> Result<PendingMember<'a>, EncodeError> {
        let header = PendingMember::new(path, method, kind)?;
        if self.finished {
            return Err(EncodeError::Finished);
        }

        let mut pending_budget = self.budget;
        pending_budget.check_entry_count(self.count as u64 + 1)?;
        pending_budget.charge_metadata(
            header.local_header_size() as u64 + header.central_header_size() as u64,
        )?;
        pending_budget.charge_member(size)?;
        check_end_metadata(pending_budget)?;

        self.budget = pending_budget;
        self.count += 1;
        Ok(header)
    }

    async fn add_member(
        &mut self,
        path: &str,
        method: CompressionMethod,
        kind: EntryKind,
        payload: &mut FilePayload<'_>,
    ) -> Result<(), BuildFailure<EncodeError>> {
        let header = self
            .reserve_member(path, method, kind, payload.size())
            .map_err(BuildFailure::recoverable)?;

        self.write_member(header, payload)
            .await
            .map_err(BuildFailure::poisoned)
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .position
            .checked_add(bytes.len() as u64)
            .ok_or(EncodeError::Overflow)?;

        self.writer.write_all(bytes).await?;
        self.position = end;

        Ok(())
    }

    async fn compress_chunk(
        &mut self,
        compressor: &mut Compress,
        mut input: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> Result<(), EncodeError> {
        loop {
            if output.remaining() == 0 {
                self.write_bytes(output.filled()).await?;
                output.clear();
            }
            if compress_step(compressor, &mut input, output)? {
                return Ok(());
            }
            tokio::task::consume_budget().await;
        }
    }

    async fn write_member(
        &mut self,
        header: PendingMember<'_>,
        payload: &mut FilePayload<'_>,
    ) -> Result<(), BuildError<EncodeError>> {
        let size = payload.size();
        let offset = self.position;
        let header_size = header.local_header_size();
        let mut crc = Crc::new();
        let mut compressor = match header.method() {
            CompressionMethod::Stored => None,
            CompressionMethod::Deflate => Some(Compress::new(self.deflate_level, false)),
            _ => return Err(EncodeError::Compression.into()),
        };
        let mut buffer = mem::take(&mut self.buffer);
        let stream_stored = compressor.is_none() && size > (CHUNK_SIZE - header_size) as u64;
        let capacity = if compressor.is_some() {
            CHUNK_SIZE
        } else if stream_stored {
            header_size
        } else {
            header_size + size as usize
        };
        if buffer.len() < capacity {
            buffer.resize(capacity, 0);
        }
        let mut output = ReadBuf::new(&mut buffer[..capacity]);
        output.advance(header_size);
        output.filled_mut().fill(0);

        if stream_stored {
            self.write_bytes(output.filled()).await?;
            output.clear();
        }

        while let Some(chunk) = payload.next_chunk().await? {
            for chunk in chunk.chunks(CHUNK_SIZE) {
                update_crc(&mut crc, chunk);
                if let Some(compressor) = &mut compressor {
                    self.compress_chunk(compressor, chunk, &mut output).await?;
                } else if stream_stored {
                    self.write_bytes(chunk).await?;
                } else {
                    output.put_slice(chunk);
                }

                tokio::task::consume_budget().await;
            }
        }

        if let Some(compressor) = &mut compressor {
            self.compress_chunk(compressor, &[], &mut output).await?;
        }

        // The header is still in the buffer if no chunk has been written.
        if self.position == offset {
            self.write_buffered_member(header, size, crc.sum(), output.filled_mut())
                .await?;
        } else {
            self.write_bytes(output.filled()).await?;
            let compressed_size = self.position - offset - header_size as u64;
            let member = header
                .finish(crc.sum(), compressed_size, size, offset)
                .map_err(EncodeError::Framing)?;
            // Rewriting the reserved header does not advance the archive's end.
            self.writer
                .seek(SeekFrom::Start(offset))
                .await
                .map_err(EncodeError::Io)?;
            self.writer
                .write_all(&member.local_header())
                .await
                .map_err(EncodeError::Io)?;
            self.writer
                .seek(SeekFrom::Start(self.position))
                .await
                .map_err(EncodeError::Io)?;
            member.append_central_header(&mut self.directory);
        }
        self.buffer = buffer;

        Ok(())
    }

    async fn write_buffered_member(
        &mut self,
        header: PendingMember<'_>,
        size: u64,
        crc: u32,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        let header_size = header.local_header_size();
        let member = header.finish(crc, (bytes.len() - header_size) as u64, size, self.position)?;
        bytes[..header_size].copy_from_slice(&member.local_header());
        self.write_bytes(bytes).await?;
        member.append_central_header(&mut self.directory);
        Ok(())
    }

    async fn write_parallel(
        &mut self,
        files: &mut [(&str, FilePayload<'_>, ZipFileOptions)],
        runtime: &Handle,
    ) -> Result<(), BuildError<EncodeError>> {
        let mut pending = VecDeque::new();
        let mut files = files.iter_mut();
        let mut validation = Ok(());
        loop {
            while pending.len() < self.parallelism
                && validation.is_ok()
                && let Some((path, payload, options)) = files.next()
            {
                let size = payload.size();
                let (method, kind) = options.resolve(self.method, size);
                let header = match self.reserve_member(path, method, kind, size) {
                    Ok(header) => header,
                    Err(error) => {
                        // Earlier writes must finish and their errors take precedence.
                        validation = Err(error.into());
                        break;
                    }
                };
                let task = if method == CompressionMethod::Deflate {
                    let mut data = Vec::new();
                    while let Some(chunk) = payload.next_chunk().await? {
                        data.extend_from_slice(chunk);
                    }
                    Some(DeflateTask::start(
                        runtime,
                        data,
                        header.local_header_size(),
                        self.deflate_level,
                    ))
                } else {
                    // Stored members retain their borrowed inputs until their turn.
                    None
                };
                pending.push_back((header, payload, task));
            }

            let Some((header, payload, task)) = pending.pop_front() else {
                return validation;
            };
            if let Some(mut task) = task {
                let (crc, mut bytes) = (&mut task.0).await??;
                self.write_buffered_member(header, payload.size(), crc, &mut bytes)
                    .await?;
            } else {
                self.write_member(header, payload).await?;
            }
        }
    }

    fn prepare_end(&self) -> Result<(Vec<u8>, u64), EncodeError> {
        if self.finished {
            return Err(EncodeError::Finished);
        }

        check_end_metadata(self.budget)?;
        let end = end_records(
            self.count as u64,
            self.position,
            self.directory.len() as u64,
        )?;

        let position = self
            .position
            .checked_add(self.directory.len() as u64)
            .and_then(|position| position.checked_add(end.len() as u64))
            .ok_or(EncodeError::Overflow)?;
        Ok((end, position))
    }

    async fn write_end(&mut self, end: &[u8], position: u64) -> Result<(), EncodeError> {
        self.writer.write_all(&self.directory).await?;
        self.writer.write_all(end).await?;
        self.writer.flush().await?;

        self.position = position;
        self.finished = true;

        Ok(())
    }
}

impl<W: AsyncWrite + AsyncSeek + Unpin> ArchiveBuilder for ZipEncoder<W> {
    type Error = EncodeError;
    type FileOptions = ZipFileOptions;

    async fn finish_archive(&mut self) -> Result<(), BuildFailure<Self::Error>> {
        let (end, position) = self.prepare_end().map_err(BuildFailure::recoverable)?;

        self.write_end(&end, position)
            .await
            .map_err(BuildFailure::poisoned)
    }

    async fn write_file_members(
        &mut self,
        files: &mut [(&str, FilePayload<'_>, Self::FileOptions)],
    ) -> Result<(), BuildFailure<Self::Error>> {
        if self.parallelism > 1
            && files.len() > 1
            && let Ok(runtime) = Handle::try_current()
        {
            let count = self.count;
            return self.write_parallel(files, &runtime).await.map_err(|error| {
                if self.count == count {
                    BuildFailure::recoverable(error)
                } else {
                    BuildFailure::poisoned(error)
                }
            });
        }
        for (path, payload, options) in files {
            let (method, kind) = options.resolve(self.method, payload.size());
            self.add_member(path, method, kind, payload).await?;
        }
        Ok(())
    }

    async fn write_directory_member(
        &mut self,
        path: &str,
    ) -> Result<(), BuildFailure<Self::Error>> {
        let path = if path.ends_with('/') {
            path.to_owned()
        } else {
            format!("{path}/")
        };
        self.add_member(
            &path,
            CompressionMethod::Stored,
            EntryKind::Directory,
            &mut FilePayload::from(&b""[..]),
        )
        .await
    }

    async fn write_symbolic_link_member(
        &mut self,
        path: &str,
        target: &str,
    ) -> Result<(), BuildFailure<Self::Error>> {
        if target.is_empty() || target.len() > usize::from(u16::MAX) || target.contains('\0') {
            return Err(BuildFailure::recoverable(EncodeError::InvalidLink));
        }

        // Store the target in the member payload: readers such as libarchive do not
        // read symbolic-link targets from the PKWARE UNIX extra field (0x000d).
        self.add_member(
            path,
            CompressionMethod::Stored,
            EntryKind::SymbolicLink,
            &mut FilePayload::from(target.as_bytes()),
        )
        .await
    }
}

/// Returns true when the input is consumed or the final flush completes.
/// Pass an empty slice to flush.
fn compress_step(
    compressor: &mut Compress,
    input: &mut &[u8],
    output: &mut ReadBuf<'_>,
) -> Result<bool, EncodeError> {
    let finish = input.is_empty();
    let before_input = compressor.total_in();
    let before_output = compressor.total_out();
    let status = compressor
        .compress(
            input,
            output.initialize_unfilled(),
            if finish {
                FlushCompress::Finish
            } else {
                FlushCompress::None
            },
        )
        .map_err(|_| EncodeError::Compression)?;

    let consumed = (compressor.total_in() - before_input) as usize;
    let produced = (compressor.total_out() - before_output) as usize;
    *input = &input[consumed..];
    output.advance(produced);

    if status == Status::StreamEnd || (!finish && input.is_empty()) {
        return Ok(true);
    }

    if consumed == 0 && produced == 0 {
        return Err(EncodeError::Compression);
    }

    Ok(false)
}

struct DeflateTask(JoinHandle<Result<(u32, Vec<u8>), EncodeError>>);

impl DeflateTask {
    fn start(runtime: &Handle, data: Vec<u8>, header_size: usize, level: Compression) -> Self {
        let job = move || {
            let mut crc = Crc::new();
            let mut compressor = Compress::new(level, false);
            // Keep the same chunk boundaries as serial encoding. At level 0
            // the size of the output buffer affects DEFLATE block lengths.
            let mut bytes = vec![0; CHUNK_SIZE];
            let mut used = header_size;
            for mut input in data.chunks(CHUNK_SIZE).chain(iter::once(&[][..])) {
                update_crc(&mut crc, input);
                loop {
                    if used == bytes.len() {
                        bytes.resize(used + CHUNK_SIZE, 0);
                    }
                    let mut output = ReadBuf::new(&mut bytes[used..]);
                    let done = compress_step(&mut compressor, &mut input, &mut output)?;
                    used += output.filled().len();
                    if done {
                        break;
                    }
                }
            }
            bytes.truncate(used);
            Ok((crc.sum(), bytes))
        };
        #[cfg(test)]
        let job = tests::observe(job);
        Self(runtime.spawn_blocking(job))
    }
}

impl Drop for DeflateTask {
    fn drop(&mut self) {
        // Only queued jobs can be aborted. Running jobs can't access the writer.
        self.0.abort();
    }
}

/// Check a copy so successive members reserve the same end record.
fn check_end_metadata(mut budget: Budget) -> Result<(), BudgetError> {
    budget.charge_metadata(size::ZIP64_END as u64)
}

/// A DEFLATE compression level outside the range 0 through 9.
#[derive(Debug, Error)]
#[error("invalid DEFLATE level {0} (expected 0 through 9)")]
pub struct InvalidDeflateLevel(u32);

/// A failure while encoding ZIP records or payloads.
#[derive(Debug, Error)]
pub enum EncodeError {
    /// Metadata could not be represented in ZIP.
    #[error(transparent)]
    Framing(#[from] zip_framing::Error),
    /// Writing, seeking, or flushing the output failed.
    #[error("ZIP output I/O failed: {0}")]
    Io(#[from] io::Error),
    /// A compressor failed or made no progress.
    #[error("DEFLATE compression failed")]
    Compression,
    /// Output arithmetic exceeded the ZIP64 range.
    #[error("ZIP output size overflow")]
    Overflow,
    /// A symbolic-link target cannot be represented safely.
    #[error("empty, oversized, or NUL-containing symbolic-link target")]
    InvalidLink,
    /// A resource budget was exceeded.
    #[error(transparent)]
    Limit(#[from] LimitExceeded),
    /// The writer has already emitted its directory and terminators.
    #[error("ZIP writer is already finalized")]
    Finished,
}

impl From<EncodeError> for BuildError<EncodeError> {
    fn from(error: EncodeError) -> Self {
        Self::Encoder(error)
    }
}

impl From<BudgetError> for EncodeError {
    fn from(error: BudgetError) -> Self {
        match error {
            BudgetError::Limit(limit) => Self::Limit(limit),
            BudgetError::Overflow(_) => Self::Overflow,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Cursor,
        sync::mpsc::{self, Receiver, Sender},
        task::{Context, Waker},
        time::Duration,
    };

    use super::*;

    // The test can pause each worker after it starts and observe its completion.
    struct Worker {
        progress: Receiver<()>,
        resume: Sender<()>,
    }

    tokio::task_local! {
        static SUBMITTED: Sender<Worker>;
    }

    pub(super) fn observe<T>(job: impl FnOnce() -> T) -> impl FnOnce() -> T {
        let channels = SUBMITTED.try_with(|submitted| {
            let (report, progress) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            submitted
                .send(Worker { progress, resume })
                .expect("report submission");
            (report, wait)
        });
        move || {
            let Ok((report, wait)) = channels else {
                return job();
            };
            report.send(()).expect("report start");
            receive(&wait);
            let result = job();
            report.send(()).expect("report completion");
            result
        }
    }

    fn receive<T>(receiver: &Receiver<T>) -> T {
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("worker synchronization")
    }

    #[tokio::test]
    async fn bounds_outstanding_jobs_and_writes_in_input_order()
    -> Result<(), BuildError<EncodeError>> {
        let files = [
            ("a", b"a".as_slice()),
            ("b", b"b".as_slice()),
            ("c", b"c".as_slice()),
        ]
        .map(|(path, data)| (path, data, EntryMetadata::default()));
        let mut serial = ZipEncoder::new(Cursor::new(Vec::new())).builder();
        serial.add_files(files).await?;
        let mut parallel = ZipEncoder::new(Cursor::new(Vec::new()))
            .with_parallelism(2)
            .builder();
        {
            let mut build = std::pin::pin!(parallel.add_files(files));
            let (submitted, workers) = mpsc::channel();
            SUBMITTED.sync_scope(submitted, || {
                let mut context = Context::from_waker(Waker::noop());
                assert!(build.as_mut().poll(&mut context).is_pending());
                let first = receive(&workers);
                let second = receive(&workers);
                // Both workers must start before either can finish.
                receive(&first.progress);
                receive(&second.progress);
                second.resume.send(()).expect("resume second worker");
                receive(&second.progress);
                // Even a completed result counts against the bound until written.
                assert!(build.as_mut().poll(&mut context).is_pending());
                assert!(workers.try_recv().is_err());
                first.resume.send(()).expect("resume first worker");
                receive(&first.progress);
            });
            build.await?;
        }
        assert_eq!(
            parallel.finish_into_inner().await?.into_inner(),
            serial.finish_into_inner().await?.into_inner()
        );
        Ok(())
    }
}
