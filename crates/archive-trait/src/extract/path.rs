//! Member-name and link-target validation.

use std::path::{Component, Path, PathBuf};

use super::ExtractPolicy;
use crate::{ExtractError, Member, MemberMetadata};

/// The validated metadata needed while extracting one member.
#[derive(Debug)]
pub(super) struct ExtractMember {
    pub(super) position: u64,
    pub(super) path: NormalizedPath,
    pub(super) link_target: String,
}

/// A normalized, contained extraction path whose components are valid UTF-8.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct NormalizedPath(String);

impl NormalizedPath {
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn components(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.0.split('/').filter(|component| !component.is_empty())
    }

    pub(super) fn parent_components(&self) -> impl Iterator<Item = &str> {
        let mut components = self.components();
        components.next_back();
        components
    }

    pub(super) fn parent(&self) -> Self {
        if let Some((parent, _)) = self.0.rsplit_once('/') {
            Self(parent.to_owned())
        } else {
            Self::default()
        }
    }

    pub(super) fn file_name(&self) -> Option<&str> {
        if self.is_empty() {
            None
        } else {
            self.0.rsplit('/').next()
        }
    }

    pub(super) fn push(&mut self, component: &str) {
        if !self.0.is_empty() {
            self.0.push('/');
        }
        self.0.push_str(component);
    }

    fn pop(&mut self) -> bool {
        if let Some(separator) = self.0.rfind('/') {
            self.0.truncate(separator);
            true
        } else if self.0.is_empty() {
            false
        } else {
            self.0.clear();
            true
        }
    }

    pub(super) fn starts_with(&self, base: &Self) -> bool {
        if base.is_empty() {
            return true;
        }
        self == base
            || self
                .0
                .strip_prefix(&base.0)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }

    pub(super) fn to_path_buf(&self) -> PathBuf {
        self.components().collect()
    }
}

pub(super) fn decode_member_path<E>(
    metadata: &MemberMetadata,
    directory: bool,
    policy: ExtractPolicy,
) -> Result<NormalizedPath, ExtractError<E>> {
    policy.check_name(metadata.position, "member path", &metadata.path)?;

    if !directory
        && (metadata.path.ends_with('/')
            || metadata
                .path
                .rsplit_once('/')
                .is_some_and(|(_, component)| matches!(component, "." | "..")))
    {
        return Err(ExtractError::unsafe_path(
            metadata.position,
            "member path",
            &metadata.path,
            "only a directory may have a directory-required path suffix",
        ));
    }
    let path = normalize_member_path(metadata.position, &metadata.path)?;
    if path.is_empty() && !directory {
        return Err(ExtractError::unsafe_path(
            metadata.position,
            "member path",
            &metadata.path,
            "only a directory may resolve to the extraction root",
        ));
    }
    Ok(path)
}

/// Validates and normalizes the path-bearing fields of one member.
pub(super) fn decode_member<E, P>(
    member: &Member<P>,
    policy: ExtractPolicy,
) -> Result<ExtractMember, ExtractError<E>> {
    let metadata = member.metadata();
    let path = decode_member_path(metadata, matches!(member, Member::Directory { .. }), policy)?;
    let link_target = match member {
        Member::SymbolicLink { target, .. } => {
            policy.check_name(metadata.position, "symbolic-link target", target)?;
            target
        }
        Member::HardLink { target, .. } => {
            policy.check_name(metadata.position, "hard-link target", target)?;
            target
        }
        _ => "",
    };
    if link_target.is_empty()
        && matches!(
            member,
            Member::SymbolicLink { .. } | Member::HardLink { .. }
        )
    {
        return Err(ExtractError::invalid_link(
            metadata.position,
            path.to_path_buf(),
            link_target.to_owned(),
            "link target is empty",
        ));
    }
    Ok(ExtractMember {
        position: metadata.position,
        path,
        link_target: link_target.to_owned(),
    })
}

/// Converts archive path syntax into a contained, root-relative UTF-8 path.
fn normalize_member_path<E>(position: u64, value: &str) -> Result<NormalizedPath, ExtractError<E>> {
    validate_extraction_path(value)
        .map_err(|reason| ExtractError::unsafe_path(position, "member path", value, reason))?;
    let mut path = NormalizedPath::default();
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err(ExtractError::unsafe_path(
                    position,
                    "member path",
                    value,
                    "contains a parent-directory component",
                ));
            }
            component => path.push(component),
        }
    }
    Ok(path)
}

/// Leading `..` components can only ascend through the link's real parents.
/// Once a name might resolve to another link, no remaining component can
/// ascend. The same rule applies to each link encountered along the way.
/// Returns the depth reached after any leading `..` components.
pub(super) fn validate_symlink_target(
    value: &str,
    mut parent_depth: usize,
) -> Result<usize, &'static str> {
    validate_extraction_path(value)?;
    let mut normal_component_seen = false;
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." if normal_component_seen => {
                return Err("contains ambiguous parent-directory traversal");
            }
            ".." => {
                parent_depth = parent_depth
                    .checked_sub(1)
                    .ok_or("escapes the destination root")?;
            }
            _ => normal_component_seen = true,
        }
    }
    Ok(parent_depth)
}

/// Checks whether the original path spelling requires a directory.
pub(super) fn has_directory_suffix(value: &str) -> bool {
    value.ends_with('/') || matches!(value.rsplit('/').next(), Some("." | ".."))
}

/// Applies platform-independent separator and absolute-path checks.
fn validate_extraction_path(value: &str) -> Result<(), &'static str> {
    if value.contains('\\') {
        return Err("contains a backslash separator");
    }
    if value.starts_with('/') {
        return Err("is absolute");
    }
    // Link resolution can move any component to the root of the normalized
    // path, where a drive-relative component would become a platform prefix.
    for component in value.split('/') {
        if matches!(
            Path::new(component).components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        ) {
            return Err("contains a platform path prefix");
        }
    }
    Ok(())
}

/// Hard-link targets are relative to the extraction root.
pub(super) fn resolve_hard_link_target<E>(
    position: u64,
    value: &str,
) -> Result<NormalizedPath, ExtractError<E>> {
    validate_extraction_path(value)
        .map_err(|reason| ExtractError::unsafe_path(position, "hard-link target", value, reason))?;
    let mut path = NormalizedPath::default();
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if !path.pop() {
                    return Err(ExtractError::unsafe_path(
                        position,
                        "hard-link target",
                        value,
                        "escapes the destination root",
                    ));
                }
            }
            component => path.push(component),
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_paths_preserve_utf8_and_canonical_components() {
        let path =
            normalize_member_path::<()>(0, "./α//β/.").expect("UTF-8 member path should normalize");

        assert_eq!(path.as_str(), "α/β");
        assert_eq!(path.components().collect::<Vec<_>>(), ["α", "β"]);
        assert_eq!(path.file_name(), Some("β"));
        assert_eq!(path.parent_components().collect::<Vec<_>>(), ["α"]);
        assert_eq!(path.to_path_buf(), PathBuf::from("α").join("β"));

        let parent = normalize_member_path::<()>(0, "α").expect("parent should normalize");
        let sibling = normalize_member_path::<()>(0, "αβ").expect("sibling should normalize");
        assert!(path.starts_with(&parent));
        assert!(!path.starts_with(&sibling));
    }

    #[test]
    fn normalized_paths_reject_unsafe_syntax() {
        for value in ["../escape", "/absolute", r"back\slash"] {
            assert!(matches!(
                normalize_member_path::<()>(0, value),
                Err(ExtractError::UnsafePath { .. })
            ));
        }
    }

    #[test]
    fn link_resolution_uses_normalized_utf8_components() {
        assert_eq!(validate_symlink_target("./.././/../target/", 2), Ok(0));
        assert!(validate_symlink_target("../target/..", 2).is_err());
        assert!(validate_symlink_target("../../../escape", 2).is_err());

        let resolved = resolve_hard_link_target::<()>(0, "base/child/../other")
            .expect("lexical hard-link target should resolve");
        assert_eq!(resolved.as_str(), "base/other");
    }

    #[cfg(windows)]
    #[test]
    fn normalized_paths_reject_windows_prefixes() {
        for value in ["C:relative", "C:/absolute", "dir/C:relative"] {
            assert!(matches!(
                normalize_member_path::<()>(0, value),
                Err(ExtractError::UnsafePath { .. })
            ));
        }

        assert!(validate_symlink_target("../C:relative", 1).is_err());
    }
}
