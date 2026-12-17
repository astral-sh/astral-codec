//! Destination state and capability-relative filesystem operations.
//!
//! [`ExtractionRoot`] records archive-owned paths and anchors mutations beneath
//! one verified directory capability.

mod buffered;
mod destination;

pub use destination::Destination;

use std::{
    fs as std_fs, io,
    marker::PhantomData,
    mem,
    path::{Component, MAIN_SEPARATOR, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(unix)]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::{
    ambient_authority,
    fs::{Dir, File as CapFile, Metadata, OpenOptions},
};
use tokio::{
    fs::File,
    io::{AsyncWriteExt, BufWriter},
    sync::Notify,
    task::JoinHandle,
};
#[cfg(windows)]
use {
    cap_std::fs::MetadataExt as _,
    std::os::windows::fs::MetadataExt as _,
    windows_sys::Win32::{
        Foundation::ERROR_ACCESS_DENIED,
        Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT},
    },
};

use self::buffered::{
    BufferedBatchResult, BufferedFile, BufferedFileReplacement, BufferedOperation,
    write_buffered_files,
};
use super::{
    ExtractPolicy,
    path::{
        ExtractMember, NormalizedPath, has_directory_suffix, resolve_hard_link_target,
        validate_symlink_target,
    },
};
use crate::{
    ExtractError, MemberPayload,
    component_tree::{ComponentTree, NodeId, ROOT_NODE},
};

// Small files are validated in memory and written in one blocking task.
const BUFFERED_PAYLOAD_MAX_BYTES: usize = 1024 * 1024;

// Start writing early, then amortize handoffs with larger batches. At most one
// batch is writing and one is being filled.
const FIRST_BUFFERED_BATCH_MAX_OPERATIONS: usize = 8;
const BUFFERED_BATCH_MAX_OPERATIONS: usize = 64;
const BUFFERED_FILE_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

// Balance reusable-buffer initialization against blocking write cadence.
const STREAMING_PAYLOAD_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// The latest archive-visible state of an extracted path.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ExtractedEntry {
    File,
    Directory,
    Symlink,
}

type EntryId = NodeId;

const ROOT_ENTRY: EntryId = ROOT_NODE;

/// Archive-owned path state stored as a component tree.
struct EntryTree(ComponentTree<Box<str>, ExtractedEntry>);

impl EntryTree {
    fn new() -> Self {
        Self(ComponentTree::new(Some(ExtractedEntry::Directory)))
    }

    fn ensure_child(&mut self, parent: EntryId, component: &str) -> EntryId {
        self.0
            .ensure_child_with(parent, component, || component.into())
    }

    fn state(&self, entry: EntryId) -> Option<ExtractedEntry> {
        self.0.state(entry).copied()
    }

    fn state_for_path(&self, path: &NormalizedPath) -> Option<ExtractedEntry> {
        let entry = path
            .components()
            .try_fold(ROOT_ENTRY, |parent, component| {
                self.0.child(parent, component)
            })?;
        self.state(entry)
    }

    fn set_state(&mut self, entry: EntryId, state: ExtractedEntry) {
        self.0.set_state(entry, state);
    }
}

/// Why extraction requires a directory at a particular path.
///
/// Explicit directory members participate in normal exact-path overwrite
/// handling. Implicit parents may create or reuse directories, but must never
/// replace a non-directory entry.
#[derive(Clone, Copy, Eq, PartialEq)]
enum DirectoryPurpose {
    /// The archive contains a directory member at this exact path.
    ExplicitMember,
    /// A descendant member requires this path to be a directory.
    ImplicitParent,
}

/// How an extracted file should be opened.
#[derive(Clone, Copy)]
enum FileOpenMode {
    /// Create a new file with the archived executable intent.
    CreateNew { executable: bool },
    /// Truncate a file that was just created as a hard link.
    Truncate,
}

impl FileOpenMode {
    fn open(self, directory: &Dir, path: &Path) -> io::Result<CapFile> {
        let mut options = OpenOptions::new();
        options.write(true);
        match self {
            Self::CreateNew { executable } => {
                options.create_new(true);
                #[cfg(unix)]
                options.mode(if executable { 0o777 } else { 0o666 });
                #[cfg(not(unix))]
                let _ = executable;
            }
            Self::Truncate => {
                options.truncate(true);
            }
        }
        let result = directory.open_with(path, &options);
        // Windows can report access denied when exclusive file creation encounters a directory.
        // Inspect the leaf without following links before treating that error as a collision.
        #[cfg(windows)]
        if matches!(self, Self::CreateNew { .. })
            && let Err(error) = &result
            && error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
            && directory
                .symlink_metadata(path)
                .is_ok_and(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        result
    }
}

/// Keep frequently used parents when opening their children, without retaining
/// a descriptor for every archive directory.
#[derive(Default)]
struct DirectoryHandles(Vec<(EntryId, Arc<Dir>)>);

impl DirectoryHandles {
    fn get(&self, entry: EntryId) -> Option<&Arc<Dir>> {
        self.0
            .iter()
            .rev()
            .find_map(|(cached, directory)| (*cached == entry).then_some(directory))
    }

    fn insert(&mut self, entry: EntryId, parent: EntryId, directory: Arc<Dir>) {
        const CAPACITY: usize = 8;
        self.0.retain(|(cached, _)| *cached != entry);
        // A parent used to create siblings should outlive their leaf handles.
        if let Some(position) = self.0.iter().position(|(cached, _)| *cached == parent) {
            let parent = self.0.remove(position);
            self.0.push(parent);
        }
        if self.0.len() == CAPACITY {
            self.0.remove(0);
        }
        self.0.push((entry, directory));
    }
}

/// Tracks destination capabilities and archive-owned state for one extraction.
pub(super) struct ExtractionRoot<E> {
    /// The capability anchoring all extraction filesystem operations.
    directory: Arc<Dir>,
    /// A bounded cache of recently opened directory capabilities.
    directory_handles: DirectoryHandles,
    /// Whether overwrites are allowed during extraction.
    allow_overwrites: bool,
    /// The latest state recorded for every path encountered by the extraction.
    entries: EntryTree,
    /// Canonical path of the open destination.
    destination: PathBuf,
    /// None if we couldn't verify that the destination was initially empty.
    max_strip_depth: Option<usize>,
    /// Validated files and their parents awaiting ordered creation in one blocking task.
    buffered_operations: Vec<BufferedOperation>,
    /// Total payload size retained by [`Self::buffered_operations`].
    buffered_file_bytes: usize,
    /// Ordered writes for the preceding batch while the next one is decoded.
    buffered_file_task: Option<JoinHandle<BufferedBatchResult>>,
    /// Initialized payload allocations recycled after each completed batch.
    buffered_file_buffers: Vec<Vec<u8>>,
    /// Signals an in-flight blocking batch when the extraction future is dropped.
    buffered_file_cancellation: Arc<AtomicBool>,
    /// Wakes the extraction future if a write fails while the reader is stalled.
    buffered_write_failed: Arc<Notify>,
    /// Associates filesystem failures with the archive error type without owning it.
    error: PhantomData<fn() -> E>,
}

impl<E> Drop for ExtractionRoot<E> {
    fn drop(&mut self) {
        self.buffered_file_cancellation
            .store(true, Ordering::Release);
    }
}

/// Streams a large payload into an already-created file.
async fn write_payload<P: MemberPayload>(
    mut payload: P,
    chunk_buffer: &mut Vec<u8>,
    path: &NormalizedPath,
    file: File,
) -> Result<(), ExtractError<P::Error>> {
    // Codecs can yield shorter chunks than requested. Coalesce those chunks
    // before handing writes to the blocking pool.
    let mut file = BufWriter::with_capacity(STREAMING_PAYLOAD_CHUNK_BYTES, file);
    let result = loop {
        match payload
            .next_chunk(chunk_buffer, STREAMING_PAYLOAD_CHUNK_BYTES)
            .await
        {
            Ok(true) => file.write_all(chunk_buffer).await.map_err(|source| {
                ExtractError::filesystem("write file", path.to_path_buf(), source)
            })?,
            Ok(false) => break Ok(()),
            Err(error) => break Err(ExtractError::Archive(error)),
        }
    };
    // Finish writing the validated prefix even if reading the next chunk failed.
    file.flush()
        .await
        .map_err(|source| ExtractError::filesystem("flush file", path.to_path_buf(), source))?;
    result
}

/// A successfully extracted archive. See [`crate::Archive::extract_in`].
#[derive(Debug)]
pub struct Extracted {
    destination: PathBuf,
    max_strip_depth: Option<usize>,
}

impl Extracted {
    /// Returns the path to a directory that can be moved out of the extracted tree.
    ///
    /// Pass a path relative to the initially empty destination. Keep the tree
    /// unchanged until the move. Each component must name a real directory.
    ///
    /// This checks only the selected path. Extraction records how far symbolic
    /// links ascend, so a link elsewhere in the archive or one later overwritten
    /// can also prevent a move.
    pub fn subtree(&self, relative: impl AsRef<Path>) -> io::Result<PathBuf> {
        let Some(max_strip_depth) = self.max_strip_depth else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "selecting a subtree requires an initially empty destination",
            ));
        };
        let relative = relative.as_ref();
        let mut selected = self.destination.clone();
        let mut depth = 0;
        for component in relative.components() {
            if component == Component::CurDir {
                continue;
            }
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a relative directory without `..`",
                ));
            };
            // A drive-relative component can reset the path when pushed separately.
            // Win32 also strips trailing spaces and periods from ordinary paths.
            #[cfg(windows)]
            if name.as_encoded_bytes().contains(&b':')
                || matches!(name.as_encoded_bytes().last(), Some(b' ' | b'.'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Windows directory component",
                ));
            }
            depth += 1;
            if depth > max_strip_depth {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cannot select {relative:?} because symbolic links limit the subtree depth to {max_strip_depth}"
                    ),
                ));
            }
            selected.push(name);
            check_directory(&selected)?;
        }
        Ok(selected)
    }
}

fn check_directory(path: &Path) -> io::Result<()> {
    let metadata = std_fs::symlink_metadata(path)?;
    if ambient_metadata_is_link(&metadata) || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected a real directory at {}", path.display()),
        ));
    }
    Ok(())
}

/// Opens or creates a real directory and anchors extraction to its capability.
fn open_destination(requested: &Path) -> io::Result<(Arc<Dir>, PathBuf)> {
    // Ignore trailing separators and `.` on named directories so the
    // symlink check sees the entry itself. Keep roots such as `//` intact.
    let destination = if requested.file_name().is_some() {
        requested.components().as_path()
    } else {
        requested
    };
    if let Err(error) = check_directory(destination) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
        std_fs::create_dir_all(destination)?;
        check_directory(destination)?;
    }
    let path = std_fs::canonicalize(destination)?;
    let directory = Dir::open_ambient_dir(&path, ambient_authority())?;
    let metadata = directory.dir_metadata()?;
    if metadata_is_link(&metadata) || !metadata.is_dir() {
        return Err(io::Error::other("destination is not a real directory"));
    }
    Ok((Arc::new(directory), path))
}

impl<E> ExtractionRoot<E> {
    // Member operations invoked by the extraction loop.

    pub(super) async fn open(
        requested: &Path,
        policy: ExtractPolicy,
        buffered_write_failed: Arc<Notify>,
    ) -> Result<Self, ExtractError<E>> {
        let destination = requested.to_owned();
        let (directory, destination, max_strip_depth) = tokio::task::spawn_blocking(move || {
            let (directory, path) = open_destination(&destination)?;
            // Only an initially empty directory lets us account for every link.
            let max_strip_depth = directory
                .entries()
                .is_ok_and(|mut entries| entries.next().is_none())
                .then_some(usize::MAX);
            Ok((directory, path, max_strip_depth))
        })
        .await
        .map_err(ExtractError::<E>::BlockingTask)?
        .map_err(|source| {
            ExtractError::filesystem("open destination directory", requested.to_owned(), source)
        })?;

        Ok(Self {
            directory,
            directory_handles: DirectoryHandles::default(),
            allow_overwrites: policy.allow_overwrites,
            entries: EntryTree::new(),
            destination,
            max_strip_depth,
            buffered_operations: Vec::new(),
            buffered_file_bytes: 0,
            buffered_file_task: None,
            buffered_file_buffers: Vec::new(),
            buffered_file_cancellation: Arc::new(AtomicBool::new(false)),
            buffered_write_failed,
            error: PhantomData,
        })
    }

    pub(super) async fn finish(mut self) -> Result<Extracted, ExtractError<E>> {
        self.flush_buffered_files().await?;
        Ok(Extracted {
            destination: mem::take(&mut self.destination),
            max_strip_depth: self.max_strip_depth,
        })
    }

    /// Extracts a regular file, validating small payloads before creating it.
    pub(super) async fn extract_file<P: MemberPayload<Error = E>>(
        &mut self,
        path: &NormalizedPath,
        size: u64,
        executable: bool,
        mut payload: P,
        chunk_buffer: &mut Vec<u8>,
        buffered_payload: &mut Vec<u8>,
    ) -> Result<(), ExtractError<E>> {
        if size <= BUFFERED_PAYLOAD_MAX_BYTES as u64 {
            if let Ok(payload_size) = usize::try_from(size) {
                buffered_payload.reserve(payload_size.saturating_sub(buffered_payload.len()));
            }
            // Collect the common single-chunk case directly into the final
            // validated buffer; only fragmented payloads need an extra copy.
            let first_chunk = match payload
                .next_chunk(buffered_payload, BUFFERED_PAYLOAD_MAX_BYTES)
                .await
            {
                Ok(first_chunk) => first_chunk,
                Err(error) => {
                    self.flush_buffered_files().await?;
                    return Err(ExtractError::Archive(error));
                }
            };
            if first_chunk {
                loop {
                    let next_chunk = match payload
                        .next_chunk(chunk_buffer, BUFFERED_PAYLOAD_MAX_BYTES)
                        .await
                    {
                        Ok(next_chunk) => next_chunk,
                        Err(error) => {
                            self.flush_buffered_files().await?;
                            return Err(ExtractError::Archive(error));
                        }
                    };
                    if !next_chunk {
                        break;
                    }
                    buffered_payload.extend_from_slice(chunk_buffer);
                }
            } else {
                // `next_chunk` preserves initialized storage at EOF, but this
                // member's validated contents are empty.
                buffered_payload.clear();
            }
            *buffered_payload = self
                .queue_buffered_file(path, executable, mem::take(buffered_payload))
                .await?;
            return Ok(());
        }
        self.flush_buffered_files().await?;
        let file = self.create_file(path, executable).await?;
        write_payload(payload, chunk_buffer, path, file).await
    }

    /// Creates or reuses the real directory at `path`.
    pub(super) async fn extract_directory(
        &mut self,
        path: &NormalizedPath,
    ) -> Result<(), ExtractError<E>> {
        self.flush_buffered_files().await?;
        if !path.is_empty() {
            let parent = self.ensure_parents(path).await?;
            let entry = self.entries.ensure_child(parent, leaf_name(path));
            self.ensure_directory(path, entry, parent, DirectoryPurpose::ExplicitMember)
                .await?;
        }
        Ok(())
    }

    /// Creates a symbolic link without consulting its target.
    pub(super) async fn extract_symlink(
        &mut self,
        member: ExtractMember,
    ) -> Result<(), ExtractError<E>> {
        self.flush_buffered_files().await?;
        let Some(max_strip_depth) = &mut self.max_strip_depth else {
            return Err(ExtractError::invalid_link(
                member.position,
                member.path.to_path_buf(),
                member.link_target,
                "preserving symbolic links requires an initially empty destination",
            ));
        };
        let parent_depth = member.path.parent_components().count();
        let depth =
            validate_symlink_target(&member.link_target, parent_depth).map_err(|reason| {
                ExtractError::unsafe_path(
                    member.position,
                    "symbolic-link target",
                    &member.link_target,
                    reason,
                )
            })?;
        // A target without `..` stays inside any directory containing the link.
        if depth < parent_depth {
            *max_strip_depth = (*max_strip_depth).min(depth);
        }
        let parent = self.ensure_parents(&member.path).await?;
        self.replace_leaf(&member.path, parent).await?;
        self.with_entry_parent(
            "create symbolic link",
            &member.path,
            parent,
            move |directory, path| create_symlink(directory, &member.link_target, path),
        )
        .await?;
        let entry = self.entries.ensure_child(parent, leaf_name(&member.path));
        self.entries.set_state(entry, ExtractedEntry::Symlink);
        Ok(())
    }

    /// Creates a hard link to a previously extracted file.
    ///
    /// A zero-sized member only adds another name for the target's inode. A
    /// nonzero payload replaces that shared inode's contents, so the target and
    /// all of its hard links observe the replacement.
    pub(super) async fn extract_hard_link<P: MemberPayload<Error = E>>(
        &mut self,
        member: ExtractMember,
        size: u64,
        payload: P,
        chunk_buffer: &mut Vec<u8>,
    ) -> Result<(), ExtractError<E>> {
        self.flush_buffered_files().await?;
        let target = resolve_hard_link_target(member.position, &member.link_target)?;
        // An overwrite through a filesystem alias can change the leaf without
        // changing this spelling's entry. Check both before linking the inode.
        let reason = if has_directory_suffix(&member.link_target) {
            Some("target path suffix requires a directory")
        } else if self.entries.state_for_path(&target) != Some(ExtractedEntry::File)
            || !self
                .metadata(&target, ROOT_ENTRY)
                .await?
                .is_some_and(|metadata| metadata.is_file() && !metadata_is_link(&metadata))
        {
            Some("hard-link target is not a previously extracted file")
        } else if target == member.path {
            Some("hard-link target is the member path")
        } else if member.path.starts_with(&target) {
            Some("hard-link target is an ancestor of the member path")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(ExtractError::invalid_link(
                member.position,
                member.path.to_path_buf(),
                member.link_target,
                reason,
            ));
        }
        let parent = self.ensure_parents(&member.path).await?;
        let entry = self.entries.ensure_child(parent, leaf_name(&member.path));
        self.replace_leaf(&member.path, parent).await?;
        self.with_entry_parent(
            "create hard link",
            &member.path,
            ROOT_ENTRY,
            move |directory, path| directory.hard_link(target.as_path(), directory, path),
        )
        .await?;
        self.entries.set_state(entry, ExtractedEntry::File);
        // The new path and target now share an inode. Writing through either
        // name updates both while preserving the hard-link relationship.
        if size == 0 {
            payload.skip().await.map_err(ExtractError::Archive)?;
            Ok(())
        } else {
            let file = self
                .open_file(
                    "truncate file",
                    &member.path,
                    parent,
                    FileOpenMode::Truncate,
                )
                .await?;
            write_payload(payload, chunk_buffer, &member.path, file).await
        }
    }

    // Destination state transitions and replacement policy.

    /// Queues a fully validated payload for ordered creation in a bounded batch.
    async fn queue_buffered_file(
        &mut self,
        path: &NormalizedPath,
        executable: bool,
        contents: Vec<u8>,
    ) -> Result<Vec<u8>, ExtractError<E>> {
        let shared_path: Arc<str> = if cfg!(windows) {
            path.as_str().replace('/', "\\").into()
        } else {
            path.as_str().into()
        };
        let parent = self.queue_parents(&shared_path).await?;
        let entry = self.entries.ensure_child(parent, leaf_name(path));
        if !self.buffered_operations.is_empty()
            && self.buffered_file_bytes.saturating_add(contents.len())
                > BUFFERED_FILE_BATCH_MAX_BYTES
        {
            self.start_buffered_batch().await?;
        }
        let replacement = if !self.allow_overwrites {
            BufferedFileReplacement::Disallowed
        } else if self.entries.state(entry) == Some(ExtractedEntry::File) {
            BufferedFileReplacement::ExpectedFile
        } else {
            BufferedFileReplacement::Allowed
        };
        self.buffered_file_bytes = self.buffered_file_bytes.saturating_add(contents.len());
        self.buffered_operations
            .push(BufferedOperation::File(BufferedFile {
                parent,
                path: shared_path,
                executable,
                contents,
                replacement,
            }));
        self.entries.set_state(entry, ExtractedEntry::File);
        if self.buffered_batch_is_full() {
            self.start_buffered_batch().await?;
        }
        if let Some(buffer) = self.buffered_file_buffers.pop() {
            Ok(buffer)
        } else {
            Ok(Vec::new())
        }
    }

    fn buffered_batch_is_full(&self) -> bool {
        let max_operations = if self.buffered_file_task.is_some() {
            BUFFERED_BATCH_MAX_OPERATIONS
        } else {
            FIRST_BUFFERED_BATCH_MAX_OPERATIONS
        };
        self.buffered_operations.len() >= max_operations
            || self.buffered_file_bytes >= BUFFERED_FILE_BATCH_MAX_BYTES
    }

    async fn flush_buffered_files(&mut self) -> Result<(), ExtractError<E>> {
        self.start_buffered_batch().await?;
        self.finish_buffered_batch().await
    }

    async fn start_buffered_batch(&mut self) -> Result<(), ExtractError<E>> {
        let previous = self.finish_buffered_batch().await;
        self.buffered_file_bytes = 0;
        // If an earlier write failed, drop the later operations without starting them.
        let operations = mem::take(&mut self.buffered_operations);
        previous?;
        if operations.is_empty() {
            return Ok(());
        }
        let directory = Arc::clone(&self.directory);
        let handles = mem::take(&mut self.directory_handles);
        let cancellation = Arc::clone(&self.buffered_file_cancellation);
        let write_failed = Arc::clone(&self.buffered_write_failed);
        self.buffered_file_task = Some(tokio::task::spawn_blocking(move || {
            let result = write_buffered_files(directory, handles, operations, &cancellation);
            if result.error.is_some() {
                write_failed.notify_one();
            }
            result
        }));
        Ok(())
    }

    async fn finish_buffered_batch(&mut self) -> Result<(), ExtractError<E>> {
        let Some(task) = self.buffered_file_task.as_mut() else {
            return Ok(());
        };
        // Keep the handle if a write failure interrupts the read loop during this wait.
        let result = task.await;
        self.buffered_file_task = None;
        let result = result.map_err(ExtractError::<E>::BlockingTask)?;
        self.directory_handles = result.handles;
        for mut buffer in result.buffers {
            buffer.clear();
            self.buffered_file_buffers.push(buffer);
        }
        if let Some((path, error)) = result.error {
            return Err(error.into_extract(path));
        }
        Ok(())
    }

    /// Queue only implicit parents; explicit directories and link operations
    /// flush these commands before inspecting or replacing filesystem state.
    async fn queue_parents(&mut self, path: &Arc<str>) -> Result<EntryId, ExtractError<E>> {
        let mut start = 0;
        let mut parent = ROOT_ENTRY;
        for (end, _) in path.match_indices(MAIN_SEPARATOR) {
            let entry = self.entries.ensure_child(parent, &path[start..end]);
            start = end + 1;
            // Only directories are permanent. An explicit directory member
            // may have replaced a file or link through a filesystem alias.
            if self.entries.state(entry) != Some(ExtractedEntry::Directory) {
                self.buffered_operations.push(BufferedOperation::Directory {
                    entry,
                    parent,
                    path: Arc::clone(path),
                    end,
                });
                self.entries.set_state(entry, ExtractedEntry::Directory);
                if self.buffered_batch_is_full() {
                    self.start_buffered_batch().await?;
                }
            }
            parent = entry;
        }
        Ok(parent)
    }

    async fn create_file(
        &mut self,
        path: &NormalizedPath,
        executable: bool,
    ) -> Result<File, ExtractError<E>> {
        let parent = self.ensure_parents(path).await?;
        let entry = self.entries.ensure_child(parent, leaf_name(path));
        let file = match self
            .open_file(
                "create file",
                path,
                parent,
                FileOpenMode::CreateNew { executable },
            )
            .await
        {
            Ok(file) => file,
            Err(ExtractError::Filesystem { source, .. })
                if source.kind() == io::ErrorKind::AlreadyExists
                    && self.replace_leaf(path, parent).await? =>
            {
                self.open_file(
                    "create file",
                    path,
                    parent,
                    FileOpenMode::CreateNew { executable },
                )
                .await?
            }
            Err(error) => return Err(error),
        };
        self.entries.set_state(entry, ExtractedEntry::File);
        Ok(file)
    }

    async fn ensure_parents(&mut self, path: &NormalizedPath) -> Result<EntryId, ExtractError<E>> {
        let mut current = NormalizedPath::default();
        let mut parent_entry = ROOT_ENTRY;
        for component in path.parent_components() {
            current.push(component);
            let entry = self.entries.ensure_child(parent_entry, component);
            self.ensure_directory(
                &current,
                entry,
                parent_entry,
                DirectoryPurpose::ImplicitParent,
            )
            .await?;
            parent_entry = entry;
        }
        Ok(parent_entry)
    }

    async fn ensure_directory(
        &mut self,
        path: &NormalizedPath,
        entry: EntryId,
        parent: EntryId,
        purpose: DirectoryPurpose,
    ) -> Result<(), ExtractError<E>> {
        if self.entries.state(entry) == Some(ExtractedEntry::Directory) {
            return Ok(());
        }

        let create_error =
            |source| ExtractError::filesystem("create directory", path.to_path_buf(), source);
        let collision = match self.try_create_directory(path, parent).await? {
            Ok(directory) => {
                self.record_directory(entry, parent, directory);
                return Ok(());
            }
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => source,
            Err(source) => return Err(create_error(source)),
        };

        let Some(metadata) = self.metadata(path, parent).await? else {
            return Err(create_error(collision));
        };
        if metadata.is_dir() && !metadata_is_link(&metadata) {
            let directory = self
                .with_entry_parent("open directory", path, parent, |directory, path| {
                    directory.open_dir(path)
                })
                .await?;
            self.record_directory(entry, parent, directory);
            return Ok(());
        }

        if purpose == DirectoryPurpose::ImplicitParent {
            return Err(ExtractError::PathCollision {
                path: path.to_path_buf(),
            });
        }
        self.replace_leaf(path, parent).await?;
        let directory = self
            .try_create_directory(path, parent)
            .await?
            .map_err(create_error)?;
        self.record_directory(entry, parent, directory);
        Ok(())
    }

    fn record_directory(&mut self, entry: EntryId, parent: EntryId, directory: Dir) {
        self.directory_handles
            .insert(entry, parent, Arc::new(directory));
        self.entries.set_state(entry, ExtractedEntry::Directory);
    }

    /// Real directories stay in place, even when empty. This keeps every
    /// verified parent valid for the rest of extraction, including its aliases.
    async fn replace_leaf(
        &self,
        path: &NormalizedPath,
        parent: EntryId,
    ) -> Result<bool, ExtractError<E>> {
        let Some(metadata) = self.metadata(path, parent).await? else {
            return Ok(false);
        };
        let is_link = metadata_is_link(&metadata);
        if !self.allow_overwrites || (metadata.is_dir() && !is_link) {
            return Err(ExtractError::PathCollision {
                path: path.to_path_buf(),
            });
        }
        self.with_entry_parent("remove file", path, parent, move |directory, path| {
            remove_file_or_symlink(directory, path, is_link)
        })
        .await?;
        Ok(true)
    }

    // Capability-relative filesystem access.

    async fn metadata(
        &self,
        path: &NormalizedPath,
        parent: EntryId,
    ) -> Result<Option<Metadata>, ExtractError<E>> {
        self.with_entry_parent("inspect", path, parent, |directory, path| {
            match directory.symlink_metadata(path) {
                Ok(metadata) => Ok(Some(metadata)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            }
        })
        .await
    }

    async fn open_file(
        &self,
        operation: &'static str,
        path: &NormalizedPath,
        parent: EntryId,
        mode: FileOpenMode,
    ) -> Result<File, ExtractError<E>> {
        let file = self
            .with_entry_parent(operation, path, parent, move |directory, path| {
                mode.open(directory, path).map(CapFile::into_std)
            })
            .await?;
        let mut file = File::from_std(file);
        // Keep each extraction chunk to one Tokio blocking write.
        file.set_max_buf_size(STREAMING_PAYLOAD_CHUNK_BYTES);
        Ok(file)
    }

    /// Creates and opens a directory in one blocking task.
    ///
    /// The inner result carries errors from `create_dir` so callers can handle
    /// `AlreadyExists` without allocating a diagnostic path. Open errors abort extraction.
    async fn try_create_directory(
        &self,
        path: &NormalizedPath,
        parent: EntryId,
    ) -> Result<io::Result<Dir>, ExtractError<E>> {
        self.with_entry_parent("open directory", path, parent, |directory, path| {
            if let Err(error) = directory.create_dir(path) {
                return Ok(Err(error));
            }
            directory.open_dir(path).map(Ok)
        })
        .await
    }

    /// Runs an operation against the nearest cached parent capability.
    ///
    /// `action` receives only the leaf when its parent is cached; diagnostics
    /// retain the complete root-relative path.
    async fn with_entry_parent<T, F>(
        &self,
        operation: &'static str,
        path: &NormalizedPath,
        parent: EntryId,
        action: F,
    ) -> Result<T, ExtractError<E>>
    where
        T: Send + 'static,
        F: FnOnce(&Dir, &Path) -> io::Result<T> + Send + 'static,
    {
        let (directory, relative_path) = entry_capability(
            &self.directory,
            &self.directory_handles,
            path.as_path(),
            parent,
        );
        let directory = Arc::clone(directory);
        let relative_path = relative_path.to_owned();
        tokio::task::spawn_blocking(move || action(&directory, &relative_path))
            .await
            .map_err(ExtractError::<E>::BlockingTask)?
            .map_err(|source| ExtractError::filesystem(operation, path.to_path_buf(), source))
    }
}

fn entry_capability<'a>(
    directory: &'a Arc<Dir>,
    handles: &'a DirectoryHandles,
    path: &'a Path,
    parent: EntryId,
) -> (&'a Arc<Dir>, &'a Path) {
    if parent != ROOT_ENTRY
        && let Some(directory) = handles.get(parent)
        && let Some(file_name) = path.file_name()
    {
        return (directory, Path::new(file_name));
    }
    (directory, path)
}

fn leaf_name(path: &NormalizedPath) -> &str {
    if let Some(file_name) = path.file_name() {
        file_name
    } else {
        path.as_str()
    }
}

#[cfg(not(windows))]
fn remove_file_or_symlink(directory: &Dir, path: &Path, _is_link: bool) -> io::Result<()> {
    directory.remove_file(path)
}

#[cfg(windows)]
fn remove_file_or_symlink(directory: &Dir, path: &Path, is_link: bool) -> io::Result<()> {
    if is_link {
        // Stable Windows does not expose whether a symlink is file- or
        // directory-shaped.
        return directory
            .remove_file(path)
            .or_else(|_| directory.remove_dir(path));
    }
    directory.remove_file(path)
}

#[cfg(not(windows))]
fn ambient_metadata_is_link(metadata: &std_fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn ambient_metadata_is_link(metadata: &std_fs::Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn metadata_is_link(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn metadata_is_link(metadata: &Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(unix)]
fn create_symlink(directory: &Dir, contents: &str, path: &Path) -> io::Result<()> {
    directory.symlink(contents, path)
}

#[cfg(not(unix))]
fn create_symlink(_directory: &Dir, _contents: &str, _path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symbolic links are not supported on this platform",
    ))
}
