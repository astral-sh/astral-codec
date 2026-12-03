//! Filesystem-backed archive construction.
//!
//! This module provides [`Builder::add_directory_all`] and the filesystem
//! constructors for [`FilePayload`]. It requires the `fs` feature.

use std::{
    collections::VecDeque,
    io::{self, Read},
    mem,
    ops::Range,
    path::{Path, PathBuf},
};

use tokio::io::AsyncSeekExt;

use super::{
    ArchiveBuilder, ArchivedEntry, BufferedFile, BuildEntries, BuildError, BuildFailure, Builder,
    EntryMetadata, FILE_PAYLOAD_CHUNK_BYTES, FilePayload, arithmetic_overflow,
    traversal::{TraversalEntry, TraversalKind, TraversalStream, stream_directory_entries},
};

const BUFFERED_SOURCE_FILE_BYTES: usize = 1024 * 1024;
// A preparation batch may exceed this target by one buffered file, so its
// payload storage remains below twice this value.
const SOURCE_FILE_PREPARATION_BATCH_BYTES: usize = BUFFERED_SOURCE_FILE_BYTES;

impl FilePayload<'static> {
    /// Opens `path` and creates a payload from the complete regular file.
    pub async fn from_path<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let file = tokio::fs::File::open(path).await?;
        Self::from_file(file).await
    }

    /// Creates a payload from a [`tokio::fs::File`], starting at the position
    /// reported by the handle and ending at EOF.
    ///
    /// This constructor rejects filesystem objects that are not regular files.
    pub async fn from_file(mut file: tokio::fs::File) -> io::Result<Self> {
        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(io::Error::other(
                "file payload source is not a regular file",
            ));
        }
        let position = file.stream_position().await?;
        Ok(Self::new(metadata.len().saturating_sub(position), file))
    }
}

impl<B: ArchiveBuilder> Builder<B> {
    /// Recursively adds a filesystem directory beneath its UTF-8 basename.
    ///
    /// On Unix, the owner execute bit determines whether a regular file is
    /// marked executable in the archive.
    ///
    /// Entries are visited in deterministic sorted order and files are streamed
    /// with bounded memory and default file options. Source symbolic links are
    /// rejected by default;
    /// [`BuilderPolicy::symlink_policy`](super::BuilderPolicy::symlink_policy)
    /// can instead preserve them. A late traversal or validation failure may
    /// leave partial output and poison this builder.
    pub async fn add_directory_all<P: AsRef<Path>>(
        &mut self,
        source: P,
    ) -> Result<(), BuildError<B::Error>> {
        self.state.ensure_active()?;
        let source = source.as_ref().to_path_buf();
        let mut entries = stream_directory_entries(
            source,
            self.state.policy.name_validation,
            self.state.policy.symlink_policy,
        )
        .map_err(BuildError::Traversal)?;
        self.state.begin_write();
        let mut traversal = DirectoryBuild {
            entries: &mut self.state.entries,
            source_buffer: mem::take(&mut self.state.source_buffer),
            emitted: false,
        };
        let write_result =
            write_directory_entries(&mut self.backend, &mut entries, &mut traversal).await;
        let traversal_result = entries
            .finish()
            .await
            .map_err(BuildError::Traversal)
            .map_err(BuildFailure::recoverable);
        let emitted = traversal.emitted;
        self.state.source_buffer = traversal.source_buffer;
        self.state
            .complete_write(write_result.and(traversal_result), emitted)
    }
}

async fn write_directory_entries<B: ArchiveBuilder>(
    builder: &mut B,
    entries: &mut TraversalStream,
    traversal: &mut DirectoryBuild<'_>,
) -> Result<(), BuildFailure<B::Error>> {
    let mut remaining = VecDeque::new();
    let mut next = prepare_directory_entries(
        entries,
        &mut remaining,
        mem::take(&mut traversal.source_buffer),
    )
    .await;
    while let Some(PreparedDirectoryBatch {
        entries: prepared,
        mut buffer,
    }) = next
        .map_err(SourceError::into_build_error)
        .map_err(BuildFailure::recoverable)?
    {
        // Wrap the read result in Ok so a read error can't cancel the current write.
        let spare = mem::take(&mut traversal.source_buffer);
        (next, ()) = tokio::try_join!(
            biased;
            async { Ok(prepare_directory_entries(entries, &mut remaining, spare).await) },
            write_prepared_directory_entries(builder, prepared, &mut buffer, traversal),
        )?;
        traversal.source_buffer = buffer;
    }
    Ok(())
}

async fn write_prepared_directory_entries<B: ArchiveBuilder>(
    builder: &mut B,
    entries: Vec<PreparedTraversalEntry>,
    buffer: &mut Vec<u8>,
    traversal: &mut DirectoryBuild<'_>,
) -> Result<(), BuildFailure<B::Error>> {
    let mut files = Vec::new();
    for entry in entries {
        let reservation = traversal.entries.preflight_entry(
            &entry.archive_path,
            if matches!(&entry.kind, PreparedTraversalKind::Directory) {
                ArchivedEntry::Directory { explicit: true }
            } else {
                ArchivedEntry::NonDirectory
            },
        );
        if !files.is_empty()
            && (reservation.is_err()
                || !matches!(entry.kind, PreparedTraversalKind::BufferedFile { .. }))
        {
            // Complete earlier writes before reporting a path collision.
            builder.write_buffered_files(&files).await?;
            files.clear();
        }
        let reservation = reservation.map_err(BuildFailure::recoverable)?;
        match entry.kind {
            PreparedTraversalKind::Directory => {
                builder.write_directory_member(&entry.archive_path).await?;
            }
            PreparedTraversalKind::BufferedFile { range, executable } => {
                // Commit now to detect collisions within the group. The root
                // directory was already written, so any failure poisons the builder.
                traversal
                    .entries
                    .commit_entry(&entry.archive_path, reservation);
                let data = buffer.get(range).ok_or_else(|| {
                    BuildFailure::recoverable(arithmetic_overflow(
                        "prepared source file buffer range",
                    ))
                })?;
                files.push(BufferedFile {
                    path: entry.archive_path,
                    data,
                    metadata: EntryMetadata::default().executable(executable),
                });
                continue;
            }
            PreparedTraversalKind::StreamingFile {
                file,
                path,
                size,
                executable,
            } => {
                // Release the borrows of the buffer before reusing it for streaming.
                files = Vec::new();
                let mut file = tokio::fs::File::from_std(file);
                file.set_max_buf_size(FILE_PAYLOAD_CHUNK_BYTES);
                let mut payload =
                    FilePayload::streaming(size, file, mem::take(buffer), Some(path.as_path()));
                let result = builder
                    .write_file_member(
                        &entry.archive_path,
                        &mut payload,
                        EntryMetadata::default().executable(executable).into(),
                    )
                    .await;
                payload.swap_buffer(buffer);
                result?;
            }
            PreparedTraversalKind::SymbolicLink { target } => {
                builder
                    .write_symbolic_link_member(&entry.archive_path, &target)
                    .await?;
            }
        }
        traversal
            .entries
            .commit_entry(&entry.archive_path, reservation);
        traversal.emitted = true;
    }
    if !files.is_empty() {
        builder.write_buffered_files(&files).await?;
    }
    Ok(())
}

struct DirectoryBuild<'entries> {
    entries: &'entries mut BuildEntries,
    source_buffer: Vec<u8>,
    emitted: bool,
}

struct PreparedDirectoryBatch {
    entries: Vec<PreparedTraversalEntry>,
    buffer: Vec<u8>,
}

struct PreparedTraversalEntry {
    archive_path: String,
    kind: PreparedTraversalKind,
}

enum PreparedTraversalKind {
    Directory,
    BufferedFile {
        range: Range<usize>,
        executable: bool,
    },
    StreamingFile {
        file: std::fs::File,
        path: PathBuf,
        size: u64,
        executable: bool,
    },
    SymbolicLink {
        target: String,
    },
}

async fn prepare_directory_entries(
    traversal: &mut TraversalStream,
    remaining: &mut VecDeque<TraversalEntry>,
    mut buffer: Vec<u8>,
) -> Result<Option<PreparedDirectoryBatch>, SourceError> {
    let mut entries = if remaining.is_empty() {
        let Some(entries) = traversal.recv().await else {
            return Ok(None);
        };
        entries.into()
    } else {
        mem::take(remaining)
    };
    let (batch, rest) = tokio::task::spawn_blocking(move || {
        buffer.clear();
        let mut prepared = Vec::with_capacity(entries.len());
        while let Some(entry) = entries.pop_front() {
            let TraversalEntry {
                source,
                archive_path,
                kind,
            } = entry;
            let (kind, batch_complete) = match kind {
                TraversalKind::Directory => (PreparedTraversalKind::Directory, false),
                TraversalKind::Regular => prepare_regular_file(source, &mut buffer)?,
                TraversalKind::SymbolicLink { target } => {
                    (PreparedTraversalKind::SymbolicLink { target }, false)
                }
            };
            prepared.push(PreparedTraversalEntry { archive_path, kind });
            if batch_complete {
                break;
            }
        }
        Ok((
            PreparedDirectoryBatch {
                entries: prepared,
                buffer,
            },
            entries,
        ))
    })
    .await
    .map_err(SourceError::BlockingTask)??;
    *remaining = rest;
    Ok(Some(batch))
}

fn prepare_regular_file(
    path: PathBuf,
    buffer: &mut Vec<u8>,
) -> Result<(PreparedTraversalKind, bool), SourceError> {
    let file = std::fs::File::open(&path)
        .map_err(|source| SourceError::filesystem("open source file", &path, source))?;
    let metadata = file
        .metadata()
        .map_err(|source| SourceError::filesystem("inspect source file", &path, source))?;
    if !metadata.is_file() {
        return Err(SourceError::filesystem(
            "inspect source file",
            &path,
            io::Error::other("source is not a regular file"),
        ));
    }
    let size = metadata.len();
    let executable = is_executable(&metadata);
    if size > BUFFERED_SOURCE_FILE_BYTES as u64 {
        return Ok((
            PreparedTraversalKind::StreamingFile {
                file,
                path,
                size,
                executable,
            },
            true,
        ));
    }
    let payload_size = usize::try_from(size).map_err(|_| SourceError::ArithmeticOverflow {
        context: "buffered source file size",
    })?;
    let start = buffer.len();
    let end = start
        .checked_add(payload_size)
        .ok_or(SourceError::ArithmeticOverflow {
            context: "buffered source batch size",
        })?;
    buffer.resize(end, 0);
    (&file)
        .read_exact(&mut buffer[start..end])
        .map_err(|source| SourceError::filesystem("read source file", &path, source))?;
    Ok((
        PreparedTraversalKind::BufferedFile {
            range: start..end,
            executable,
        },
        buffer.len() >= SOURCE_FILE_PREPARATION_BATCH_BYTES,
    ))
}

enum SourceError {
    Filesystem {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    BlockingTask(tokio::task::JoinError),
    ArithmeticOverflow {
        context: &'static str,
    },
}

impl SourceError {
    fn filesystem(operation: &'static str, path: &Path, source: io::Error) -> Self {
        Self::Filesystem {
            operation,
            path: path.to_path_buf(),
            source,
        }
    }

    fn into_build_error<E>(self) -> BuildError<E> {
        match self {
            Self::Filesystem {
                operation,
                path,
                source,
            } => BuildError::Filesystem {
                operation,
                path,
                source,
            },
            Self::BlockingTask(error) => BuildError::BlockingTask(error),
            Self::ArithmeticOverflow { context } => BuildError::ArithmeticOverflow { context },
        }
    }
}

#[cfg(unix)]
fn is_executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &std::fs::Metadata) -> bool {
    false
}
