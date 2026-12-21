//! Capability-relative creation for callers that drive their own member readers.

use std::{
    collections::VecDeque,
    convert::Infallible,
    fs::File,
    io,
    path::Path,
    sync::{Arc, Mutex},
};

use cap_std::fs::Dir;

use super::{FileOpenMode, buffered::create_parent, leaf_name, open_destination};
use crate::{
    ExtractError, MemberMetadata,
    extract::{
        ExtractPolicy,
        path::{NormalizedPath, decode_member_path},
    },
};

/// A destination for extracting regular files and directories in any order.
///
/// Callers can share a single [`Destination`] across threads. They must have
/// exclusive access to the tree for the duration of extraction. Directories
/// can be reused, but files are always created exclusively. No operation
/// follows a symbolic link beneath the root or replaces an existing entry.
///
/// All filesystem operations are synchronous. The caller writes and validates
/// each payload and must wait for all writers to finish before publishing or
/// removing the tree. A failed extraction can leave partial files behind.
/// For ordered overwrites or native links, use [`crate::Archive::extract_in`].
pub struct Destination {
    root: Arc<Dir>,
    // Paths only gain entries. A verified directory stays valid for all workers.
    directories: Mutex<VecDeque<(NormalizedPath, Arc<Dir>)>>,
}

impl Destination {
    /// Opens the destination directory, creating it if necessary.
    pub fn open(path: &Path) -> Result<Self, ExtractError<Infallible>> {
        let (root, _) = open_destination(path).map_err(|source| {
            ExtractError::filesystem("open destination directory", path.to_owned(), source)
        })?;
        Ok(Self {
            root,
            directories: Mutex::default(),
        })
    }

    /// Creates a new regular file and any missing parents.
    ///
    /// `metadata.path` must name the intended output using `/` separators.
    /// The default name and containment checks and Unix creation modes from
    /// [`crate::Archive::extract_in`] apply. If the filesystem considers two
    /// names equivalent, only one creation can succeed. The other returns
    /// [`ExtractError::PathCollision`] without truncating the file.
    pub fn create_file(
        &self,
        metadata: &MemberMetadata,
        executable: bool,
    ) -> Result<File, ExtractError<Infallible>> {
        let path = decode_member_path(metadata, false, ExtractPolicy::default())?;
        let directory = self.directory(path.parent())?;
        let mode = FileOpenMode::CreateNew { executable };
        match mode.open(&directory, Path::new(leaf_name(&path))) {
            Ok(file) => Ok(file.into_std()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Err(ExtractError::PathCollision {
                    path: path.to_path_buf(),
                })
            }
            Err(source) => Err(ExtractError::filesystem(
                "create file",
                path.to_path_buf(),
                source,
            )),
        }
    }

    /// Creates or reuses a real directory and any missing parents.
    ///
    /// The same path checks apply as for [`Self::create_file`], except that
    /// a directory may name the extraction root or end in a slash.
    pub fn create_directory(
        &self,
        metadata: &MemberMetadata,
    ) -> Result<(), ExtractError<Infallible>> {
        let path = decode_member_path(metadata, true, ExtractPolicy::default())?;
        self.directory(path)?;
        Ok(())
    }

    fn directory(&self, path: NormalizedPath) -> Result<Arc<Dir>, ExtractError<Infallible>> {
        const CAPACITY: usize = 32;
        if path.is_empty() {
            return Ok(Arc::clone(&self.root));
        }
        // Concurrent misses can safely create the same parents. Keep filesystem
        // operations outside the cache lock.
        let (mut current, ancestor) = self.cached_ancestor(&path);
        let mut opened = None;
        for component in path.components().skip(current.components().count()) {
            current.push(component);
            let parent = opened.as_ref().unwrap_or(ancestor.as_ref());
            opened = Some(
                create_parent(parent, Path::new(component))
                    .map_err(|error| error.into_extract(current.to_path_buf()))?,
            );
        }
        let Some(directory) = opened else {
            return Ok(ancestor);
        };
        let directory = Arc::new(directory);
        let mut evicted = None;
        if let Ok(mut directories) = self.directories.lock()
            && !directories.iter().any(|(name, _)| *name == path)
        {
            if directories.len() == CAPACITY {
                evicted = directories.pop_front();
            }
            directories.push_back((path, Arc::clone(&directory)));
        }
        // Dropping the last reference closes the directory handle.
        drop(evicted);
        Ok(directory)
    }

    fn cached_ancestor(&self, path: &NormalizedPath) -> (NormalizedPath, Arc<Dir>) {
        self.directories
            .lock()
            .ok()
            .and_then(|directories| {
                directories
                    .iter()
                    .filter(|(prefix, _)| path.starts_with(prefix))
                    .max_by_key(|(prefix, _)| prefix.as_str().len())
                    .cloned()
            })
            .unwrap_or_else(|| (NormalizedPath::default(), Arc::clone(&self.root)))
    }
}
