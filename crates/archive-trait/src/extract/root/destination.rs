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

use super::{FileOpenMode, buffered::create_parent, open_destination};
use crate::{
    ExtractError, MemberMetadata,
    extract::{ExtractPolicy, path::decode_member_path},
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
    directories: Mutex<VecDeque<(Box<str>, Arc<Dir>)>>,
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
        let (parent, name) = path
            .as_str()
            .rsplit_once('/')
            .unwrap_or(("", path.as_str()));
        let directory = self.directory(parent)?;
        let mode = FileOpenMode::CreateNew { executable };
        match mode.open(&directory, Path::new(name)) {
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
        self.directory(path.as_str())?;
        Ok(())
    }

    fn directory(&self, path: &str) -> Result<Arc<Dir>, ExtractError<Infallible>> {
        const CAPACITY: usize = 32;
        if path.is_empty() {
            return Ok(Arc::clone(&self.root));
        }
        // Resume at the deepest cached ancestor. Only whole components match.
        let mut directory = Arc::clone(&self.root);
        let mut start = 0;
        if let Ok(directories) = self.directories.lock() {
            for (name, handle) in directories.iter().rev() {
                if name.as_ref() == path {
                    return Ok(Arc::clone(handle));
                }
                if name.len() >= start
                    && path
                        .strip_prefix(name.as_ref())
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    directory = Arc::clone(handle);
                    start = name.len() + 1;
                }
            }
        }

        // Concurrent misses may create the same parents. Inspect each existing
        // component without following links before opening it as a directory.
        for component in path[start..].split('/') {
            let end = start + component.len();
            directory = Arc::new(
                create_parent(&directory, Path::new(component))
                    .map_err(|error| error.into_extract(path[..end].split('/').collect()))?,
            );
            start = end + 1;
        }
        if let Ok(mut directories) = self.directories.lock()
            && !directories.iter().any(|(name, _)| name.as_ref() == path)
        {
            if directories.len() == CAPACITY {
                directories.pop_front();
            }
            directories.push_back((path.into(), Arc::clone(&directory)));
        }
        Ok(directory)
    }
}
