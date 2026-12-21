pub mod support;

#[cfg(unix)]
use std::io;
use std::path::Path;

#[cfg(unix)]
use support::pax_record;
use support::{ArchiveBuilder, single_pax_member};
#[cfg(not(unix))]
use tar_codec::ExtractPolicyViolation;
use tar_codec::{
    Archive as _, ExtractError, TarArchive,
    extract::{ExtractPolicy, LinkPolicy},
};
#[cfg(unix)]
use tar_framing::PaxKeyword;
use tempfile::tempdir;

#[cfg(unix)]
#[tokio::test]
async fn preserves_safe_symlink_chains_and_forward_references() {
    let temp = tempdir().unwrap();
    let destination = temp.path().join("out");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("dir/file", b'0', b"ok", "", 0o644)
        .ustar("dir/one", b'2', b"", "file", 0o644)
        .ustar("dir/exact", b'2', b"", "./file", 0o644)
        .ustar("dir/up", b'2', b"", "..", 0o644)
        .ustar("root", b'2', b"", ".", 0o644)
        .ustar("directory", b'2', b"", "dir", 0o644)
        .ustar("two", b'2', b"", "dir/one", 0o644)
        .ustar("forward", b'2', b"", "later", 0o644)
        .ustar("later", b'0', b"later", "", 0o644);
    let bytes = archive.finish();
    TarArchive::new(bytes.as_slice())
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .unwrap();
    for (path, target) in [
        ("dir/one", "file"),
        ("dir/exact", "./file"),
        ("dir/up", ".."),
        ("root", "."),
        ("directory", "dir"),
        ("two", "dir/one"),
        ("forward", "later"),
    ] {
        assert_eq!(
            std::fs::read_link(destination.join(path)).unwrap(),
            Path::new(target)
        );
    }
    assert_eq!(std::fs::read(destination.join("two")).unwrap(), b"ok");
    assert_eq!(
        std::fs::read(destination.join("forward")).unwrap(),
        b"later"
    );
    std::fs::write(destination.join("dir/file"), b"changed").unwrap();
    assert_eq!(std::fs::read(destination.join("two")).unwrap(), b"changed");
}

#[cfg(unix)]
#[tokio::test]
async fn preserves_symlink_targets_without_resolving_them() {
    let temp = tempdir().expect("temporary directory should be created");
    let links = [
        ("one", "two"),
        ("two", "missing"),
        ("blocked", "file/child"),
        ("separator", "file/"),
        ("dot", "file/."),
        ("a", "b"),
        ("b", "a"),
        ("growing", "growing/x"),
    ];
    let mut archive = ArchiveBuilder::new();
    archive.ustar("file", b'0', b"contents", "", 0o644);
    for (path, target) in links {
        archive
            .pax(b'x', &pax_record(PaxKeyword::LinkPath, target))
            .ustar(path, b'2', b"", "ignored", 0o644);
    }
    TarArchive::new(archive.finish().as_slice())
        .extract_in(temp.path(), ExtractPolicy::default())
        .await
        .expect("unresolvable targets should be preserved literally");
    for (path, target) in links {
        assert_eq!(
            std::fs::read_link(temp.path().join(path))
                .expect("symbolic link should be readable")
                .as_os_str(),
            Path::new(target).as_os_str()
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_ambiguous_parent_directory_traversal_in_pax_symlink_targets() {
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("regular", b'0', b"regular", "", 0o644)
        .ustar("secret", b'0', b"secret", "", 0o600)
        .pax(b'x', &pax_record(PaxKeyword::LinkPath, "regular/../secret"))
        .ustar("link", b'2', b"", "ignored", 0o644);
    let bytes = archive.finish();

    assert!(matches!(
        TarArchive::new(bytes.as_slice())
            .extract_in(&destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::UnsafePath {
            context: "symbolic-link target",
            reason: "contains ambiguous parent-directory traversal",
            ..
        })
    ));
    assert!(!destination.join("link").exists());
}

#[cfg(not(unix))]
#[tokio::test]
async fn symlink_members_fail_by_default_on_unsupported_platforms() {
    let temp = tempdir().unwrap();
    let regular = single_pax_member("file", b'0', b"contents", "", 0o644);
    TarArchive::new(regular.as_slice())
        .extract_in(temp.path().join("regular"), ExtractPolicy::default())
        .await
        .unwrap();

    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("target", b'0', b"contents", "", 0o644)
        .ustar("link", b'2', b"", "target", 0o644);
    let bytes = archive.finish();
    let destination = temp.path().join("link");
    assert!(matches!(
        TarArchive::new(bytes.as_slice())
            .extract_in(&destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::PolicyViolation {
            position: 1024,
            violation: ExtractPolicyViolation::NativeSymlinkCreationUnsupported,
        })
    ));
    assert_eq!(
        std::fs::read(destination.join("target")).unwrap(),
        b"contents"
    );
    assert!(!destination.join("link").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn preserving_symlinks_requires_an_initially_empty_destination() {
    let temp = tempdir().expect("temporary directory should be created");
    std::fs::write(temp.path().join("link"), b"keep").expect("ambient file should be created");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("file", b'0', b"contents", "", 0o644)
        .ustar("link", b'2', b"", "file", 0o644);
    assert!(matches!(
        TarArchive::new(archive.finish().as_slice())
            .extract_in(temp.path(), ExtractPolicy::default())
            .await,
        Err(ExtractError::InvalidLink { path, .. }) if path == Path::new("link")
    ));
    assert_eq!(
        std::fs::read(temp.path().join("file")).expect("earlier file should remain"),
        b"contents"
    );
    assert_eq!(
        std::fs::read(temp.path().join("link")).expect("ambient file should remain"),
        b"keep"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlink_targets_above_the_root() {
    let temp = tempdir().expect("temporary directory should be created");
    for (path, target) in [("link", "../outside"), ("dir/./link", "../../outside")] {
        let bytes = single_pax_member(path, b'2', b"", target, 0o644);
        assert!(matches!(
            TarArchive::new(bytes.as_slice())
                .extract_in(temp.path(), ExtractPolicy::default())
                .await,
            Err(ExtractError::UnsafePath { .. })
        ));
        assert!(!temp.path().join(path).is_symlink());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn overwriting_a_dangling_symlink_preserves_links_to_it() {
    let temp = tempdir().unwrap();
    let destination = temp.path().join("out");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("alias", b'2', b"", "target", 0o644)
        .ustar("target", b'2', b"", "missing", 0o644)
        .ustar("target", b'0', b"target", "", 0o644);
    let bytes = archive.finish();
    TarArchive::new(bytes.as_slice())
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .unwrap();
    assert_eq!(std::fs::read(destination.join("alias")).unwrap(), b"target");
    assert_eq!(
        std::fs::read_link(destination.join("alias")).unwrap(),
        Path::new("target")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn later_link_entries_replace_links_of_the_same_kind() {
    let temp = tempdir().unwrap();
    for (case, typeflag) in [("symbolic-link", b'2'), ("hard-link", b'1')] {
        let destination = temp.path().join(case);
        let mut archive = ArchiveBuilder::new();
        archive
            .ustar("first", b'0', b"first", "", 0o644)
            .ustar("second", b'0', b"second", "", 0o644)
            .ustar("same", typeflag, b"", "first", 0o644)
            .ustar("same", typeflag, b"", "second", 0o644);
        let bytes = archive.finish();
        TarArchive::new(bytes.as_slice())
            .extract_in(
                &destination,
                ExtractPolicy::default().link_policy(LinkPolicy::default().allow_hard_links(true)),
            )
            .await
            .unwrap();
        assert_eq!(std::fs::read(destination.join("same")).unwrap(), b"second");
        if typeflag == b'2' {
            assert_eq!(
                std::fs::read_link(destination.join("same")).unwrap(),
                Path::new("second")
            );
        }
    }
}

#[cfg(unix)]
fn is_case_insensitive(directory: &Path) -> bool {
    std::fs::write(directory.join("case-fold-probe-a"), b"").expect("probe should be created");
    directory.join("case-fold-probe-A").exists()
}

#[cfg(unix)]
#[tokio::test]
async fn case_folded_symlinks_honor_overwrite_policy() {
    let temp = tempdir().expect("temporary directory should be created");
    if !is_case_insensitive(temp.path()) {
        return;
    }

    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("first", b'0', b"first", "", 0o644)
        .ustar("second", b'0', b"second", "", 0o644)
        .ustar("2621A", b'2', b"", "first", 0o644)
        .ustar("2621a", b'2', b"", "second", 0o644);
    let bytes = archive.finish();

    let destination = temp.path().join("overwrites");
    TarArchive::new(bytes.as_slice())
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("later case-folded link should replace the earlier link");
    assert_eq!(
        std::fs::read_link(destination.join("2621A"))
            .expect("case-folded symbolic link should be readable"),
        Path::new("second")
    );
    assert_eq!(
        std::fs::read(destination.join("2621a"))
            .expect("case-folded symbolic link target should be readable"),
        b"second"
    );

    let destination = temp.path().join("no-overwrites");
    assert!(matches!(
        TarArchive::new(bytes.as_slice())
            .extract_in(
                &destination,
                ExtractPolicy::default().allow_overwrites(false),
            )
            .await,
        Err(ExtractError::PathCollision { path }) if path == Path::new("2621a")
    ));
    assert_eq!(
        std::fs::read_link(destination.join("2621A"))
            .expect("first symbolic link should remain after the collision"),
        Path::new("first")
    );

    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("first", b'0', b"first", "", 0o644)
        .ustar("file-A", b'2', b"", "first", 0o644)
        .ustar("file-a", b'0', b"later", "", 0o644)
        .ustar("directory-A", b'2', b"", "first", 0o644)
        .ustar("directory-a", b'5', b"", "", 0o755)
        .ustar("directory-A/child", b'0', b"child", "", 0o644);
    let bytes = archive.finish();

    let destination = temp.path().join("later-non-links");
    TarArchive::new(bytes.as_slice())
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("later non-link aliases should retain precedence");
    assert_eq!(
        std::fs::read(destination.join("file-A"))
            .expect("later case-folded file should be readable"),
        b"later"
    );
    assert!(destination.join("directory-a/child").is_file());

    let destination = temp.path().join("no-cross-kind-overwrites");
    assert!(matches!(
        TarArchive::new(bytes.as_slice())
            .extract_in(
                &destination,
                ExtractPolicy::default().allow_overwrites(false),
            )
            .await,
        Err(ExtractError::PathCollision { path }) if path == Path::new("file-a")
    ));
    assert_eq!(
        std::fs::read_link(destination.join("file-A"))
            .expect("earlier symlink should remain after the collision"),
        Path::new("first")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn case_folded_symlink_parents_and_targets_cannot_escape() {
    let temp = tempdir().expect("temporary directory should be created");
    if !is_case_insensitive(temp.path()) {
        return;
    }

    let mut archive = ArchiveBuilder::new();
    archive.ustar("nest/MAP", b'2', b"", ".", 0o644).ustar(
        "nest/map/door",
        b'2',
        b"",
        "../..",
        0o644,
    );
    let destination = temp.path().join("aliased-parent");
    assert!(matches!(
        TarArchive::new(archive.finish().as_slice())
            .extract_in(&destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::PathCollision { path }) if path == Path::new("nest/map")
    ));
    assert!(destination.join("nest/MAP").is_symlink());
    assert!(!destination.join("nest/door").is_symlink());

    // The archive still records `dir/f` as a file. Hard-linking the symlink
    // inode at the root would let its `..` target escape the destination.
    let destination = temp.path().join("aliased-hard-link");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("dir/f", b'0', b"original", "", 0o644)
        .ustar("dir/F", b'2', b"", "..", 0o644)
        .ustar("alias", b'1', b"", "dir/f", 0o644);
    let policy = ExtractPolicy::default().link_policy(LinkPolicy::default().allow_hard_links(true));
    assert!(matches!(
        TarArchive::new(archive.finish().as_slice())
            .extract_in(&destination, policy)
            .await,
        Err(ExtractError::InvalidLink { path, .. }) if path == Path::new("alias")
    ));
    assert!(destination.join("dir/f").is_symlink());
    assert!(matches!(
        destination.join("alias").symlink_metadata(),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    ));
}

#[tokio::test]
async fn hard_links_require_prior_archive_targets() {
    let temp = tempdir().unwrap();
    let policy = ExtractPolicy::default().link_policy(LinkPolicy::default().allow_hard_links(true));
    let unresolved = single_pax_member("b", b'1', b"", "a", 0o644);
    assert!(matches!(
        TarArchive::new(unresolved.as_slice())
            .extract_in(temp.path().join("forward"), policy)
            .await,
        Err(ExtractError::InvalidLink { .. })
    ));

    let destination = temp.path().join("ambient");
    std::fs::create_dir(&destination).unwrap();
    std::fs::write(destination.join("a"), b"ambient").unwrap();
    assert!(matches!(
        TarArchive::new(unresolved.as_slice())
            .extract_in(&destination, policy)
            .await,
        Err(ExtractError::InvalidLink { .. })
    ));
    assert_eq!(std::fs::read(destination.join("a")).unwrap(), b"ambient");
    assert!(!destination.join("b").exists());

    let destination = temp.path().join("different-mode");
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("a", b'0', b"keep", "", 0o644)
        .ustar("b", b'1', b"", "a", 0o755);
    let bytes = archive.finish();
    TarArchive::new(bytes.as_slice())
        .extract_in(&destination, policy)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(destination.join("b")).expect("hard link should be readable"),
        b"keep"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            std::fs::metadata(destination.join("a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
    }
}

#[tokio::test]
async fn rejects_directory_required_hard_link_targets() {
    let policy = ExtractPolicy::default().link_policy(LinkPolicy::default().allow_hard_links(true));
    for target in ["a/", "a/.", "a//", "./a/", "a/./", "a/child/.."] {
        let temp = tempdir().expect("temporary directory should be created");
        let destination = temp.path().join("out");
        let mut archive = ArchiveBuilder::new();
        archive
            .ustar("a", b'0', b"contents", "", 0o644)
            .ustar("link", b'1', b"", target, 0o644);
        let bytes = archive.finish();
        let result = TarArchive::new(bytes.as_slice())
            .extract_in(&destination, policy)
            .await;
        assert!(
            matches!(
                &result,
                Err(ExtractError::InvalidLink { path, target: rejected_target, .. })
                    if path == Path::new("link") && rejected_target == target
            ),
            "unexpected extraction result for {target:?}: {result:?}"
        );
        assert!(!destination.join("link").exists());
        assert_eq!(
            std::fs::read(destination.join("a")).expect("previous target payload should remain"),
            b"contents"
        );
    }
}

#[tokio::test]
async fn hard_links_cannot_replace_their_targets() {
    let temp = tempdir().unwrap();
    for (case, path) in [("self", "target"), ("ancestor", "target/link")] {
        let destination = temp.path().join(case);
        let mut archive = ArchiveBuilder::new();
        archive
            .ustar("target", b'0', b"keep", "", 0o644)
            .ustar(path, b'1', b"", "target", 0o644);
        let bytes = archive.finish();
        assert!(matches!(
            TarArchive::new(bytes.as_slice())
                .extract_in(
                    &destination,
                    ExtractPolicy::default()
                        .link_policy(LinkPolicy::default().allow_hard_links(true)),
                )
                .await,
            Err(ExtractError::InvalidLink { .. })
        ));
        assert_eq!(std::fs::read(destination.join("target")).unwrap(), b"keep");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn native_symlink_and_hard_link_builders_compose() {
    let temp = tempdir().unwrap();
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("target", b'0', b"contents", "", 0o644)
        .ustar("symbolic", b'2', b"", "target", 0o644)
        .ustar("hard", b'1', b"", "target", 0o644);
    let bytes = archive.finish();
    TarArchive::new(bytes.as_slice())
        .extract_in(
            temp.path(),
            ExtractPolicy::default().link_policy(LinkPolicy::default().allow_hard_links(true)),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_link(temp.path().join("symbolic")).unwrap(),
        Path::new("target")
    );
    std::fs::write(temp.path().join("target"), b"updated").unwrap();
    assert_eq!(
        std::fs::read(temp.path().join("symbolic")).unwrap(),
        b"updated"
    );
    assert_eq!(std::fs::read(temp.path().join("hard")).unwrap(), b"updated");
}
