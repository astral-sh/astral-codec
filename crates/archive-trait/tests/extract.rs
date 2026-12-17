pub mod support;

use std::{
    collections::VecDeque,
    io::{Read as _, Write as _},
    path::Path,
    sync::{Barrier, mpsc},
    thread,
    time::Duration,
};
#[cfg(unix)]
use std::{
    env,
    fs::File,
    iter,
    os::unix::fs::{PermissionsExt as _, symlink},
    process::Command,
};

use archive_trait::{
    Archive, ExtractError, ExtractPolicyViolation, Member, SpecialKind,
    extract::{Destination, ExtractPolicy, SymlinkPolicy},
};
use cap_std::{ambient_authority, fs::Dir};
use support::{TestArchive, TestEntry, TestError, TestPayload, entry};
use tempfile::tempdir;
use tokio::{runtime::Builder, sync::oneshot};

const STREAMING_PAYLOAD_BYTES: usize = 1024 * 1024 + 7;

struct GatedArchive {
    entries: VecDeque<TestEntry>,
    root_opened: Option<oneshot::Sender<()>>,
    resume: Option<oneshot::Receiver<()>>,
    last_member: Option<oneshot::Sender<()>>,
    resume_at_end: Option<oneshot::Receiver<()>>,
}

impl Archive for GatedArchive {
    type Error = TestError;
    type Payload<'a> = TestPayload;

    async fn next_member<'a>(
        &'a mut self,
    ) -> Result<Option<Member<Self::Payload<'a>>>, Self::Error> {
        if let Some(root_opened) = self.root_opened.take() {
            if root_opened.send(()).is_err() {
                return Err(TestError);
            }
            if let Some(resume) = self.resume.take()
                && resume.await.is_err()
            {
                return Err(TestError);
            }
        }
        let entry = self.entries.pop_front();
        if entry.is_some()
            && self.entries.is_empty()
            && let Some(last_member) = self.last_member.take()
            && last_member.send(()).is_err()
        {
            return Err(TestError);
        }
        match entry {
            Some(entry) => entry.map(Some),
            None => {
                if let Some(resume) = self.resume_at_end.take()
                    && resume.await.is_err()
                {
                    return Err(TestError);
                }
                Ok(None)
            }
        }
    }
}

#[tokio::test]
async fn extracts_common_members_and_streams_payload_sizes() {
    const SMALL_BYTES: usize = 128 * 1024 + 7;
    const BUFFERED_BOUNDARY_BYTES: usize = 1024 * 1024;

    let small = patterned_payload(SMALL_BYTES);
    let buffered_boundary = patterned_payload(BUFFERED_BOUNDARY_BYTES);
    let large = patterned_payload(STREAMING_PAYLOAD_BYTES);
    let archive = TestArchive::new([
        entry::directory("bin"),
        entry::executable("bin/tool", b"run"),
        entry::file("same", b"old"),
        entry::file("same", b"new"),
        entry::file("empty", b""),
        entry::file("unicodé/文件", b"utf8"),
        entry::file("small", small.clone()),
        entry::file("buffered-boundary", buffered_boundary.clone()),
        entry::file("large", large.clone()),
    ]);
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");

    let extracted = archive
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("archive should extract");

    assert_eq!(
        extracted
            .subtree("bin")
            .expect("directory should be movable"),
        destination
            .canonicalize()
            .expect("destination should exist")
            .join("bin")
    );
    for path in [
        Path::new("bin/tool"),
        Path::new("bin/.."),
        #[cfg(windows)]
        Path::new("bin/C:outside"),
        temp.path(),
    ] {
        assert!(matches!(
            extracted.subtree(path),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput
        ));
    }

    for (path, expected) in [
        ("bin/tool", &b"run"[..]),
        ("same", &b"new"[..]),
        ("empty", &b""[..]),
        ("unicodé/文件", &b"utf8"[..]),
        ("small", small.as_slice()),
        ("buffered-boundary", buffered_boundary.as_slice()),
        ("large", large.as_slice()),
    ] {
        assert_eq!(
            std::fs::read(destination.join(path)).expect("file should be readable"),
            expected
        );
    }
    #[cfg(unix)]
    {
        assert_ne!(
            std::fs::metadata(destination.join("bin/tool"))
                .expect("tool metadata should be readable")
                .permissions()
                .mode()
                & 0o111,
            0
        );
    }
}

#[test]
fn shared_destination_creates_each_file_exclusively() {
    let temp = tempdir().expect("temporary directory should be created");
    std::fs::write(temp.path().join("probe"), b"").expect("probe should be created");
    let case_insensitive = temp.path().join("PROBE").exists();
    let destination = Destination::open(temp.path()).expect("destination should open");

    for (left, right, aliases) in [
        ("shared/a", "shared/b", false),
        ("same/file", "same/./file", true),
        ("case/file", "case/FILE", case_insensitive),
    ] {
        let start = Barrier::new(2);
        let write = |name: &str| {
            start.wait();
            destination
                .create_file(&entry::metadata(name), false)
                .map(|mut file| {
                    file.write_all(name.as_bytes())
                        .expect("file should be writable")
                })
        };
        let results = thread::scope(|scope| {
            let first = scope.spawn(|| write(left));
            let second = write(right);
            [first.join().expect("worker should finish"), second]
        });

        let mut created = 0;
        for (name, result) in [left, right].into_iter().zip(results) {
            if result.is_ok() {
                created += 1;
                assert!(matches!(
                    destination.create_file(&entry::metadata(name), false),
                    Err(ExtractError::PathCollision { .. })
                ));
                assert_eq!(
                    std::fs::read(temp.path().join(name)).expect("file should be readable"),
                    name.as_bytes()
                );
            } else {
                assert!(matches!(
                    result,
                    Err(ExtractError::PathCollision { path }) if path == Path::new(name)
                ));
            }
        }
        assert_eq!(created, if aliases { 1 } else { 2 });
    }
}

#[test]
fn shared_destination_reuses_directories_and_rejects_conflicting_types() {
    let temp = tempdir().expect("temporary directory should be created");
    let destination = Destination::open(temp.path()).expect("destination should open");
    destination
        .create_file(&entry::metadata("parent/file"), false)
        .expect("file and parent should be created");
    destination
        .create_directory(&entry::metadata("parent/"))
        .expect("explicit directory should reuse an implicit parent");
    destination
        .create_directory(&entry::metadata("parent/empty/"))
        .expect("empty directory should be created");
    destination
        .create_file(&entry::metadata("parents/file"), false)
        .expect("a partial component must not match a cached parent");
    assert!(temp.path().join("parents/file").is_file());
    assert!(matches!(
        destination.create_file(&entry::metadata("parent/empty"), false),
        Err(ExtractError::PathCollision { path }) if path == Path::new("parent/empty")
    ));
    assert!(temp.path().join("parent/empty").is_dir());
    for name in ["parent/file", "parent/file/child"] {
        assert!(matches!(
            destination.create_directory(&entry::metadata(name)),
            Err(ExtractError::PathCollision { path }) if path == Path::new("parent/file")
        ));
    }
    assert!(temp.path().join("parent/file").is_file());
}

#[tokio::test]
async fn streaming_payload_reuses_initialized_chunk_buffer() {
    let expected = patterned_payload(STREAMING_PAYLOAD_BYTES);
    let archive = TestArchive::new([entry::reuse_checked_file("file", expected.clone())]);
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");

    archive
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("streaming extraction should reuse its chunk buffer");
    assert_eq!(
        std::fs::read(destination.join("file")).expect("file should be readable"),
        expected
    );
}

#[tokio::test]
async fn extracts_through_deep_ambient_and_created_path() {
    const COMPONENT: &str = "segment";
    const AMBIENT_DIRECTORY_COMPONENTS: usize = 320;
    const DIRECTORY_COMPONENTS: usize = 640;

    let mut path = format!("{COMPONENT}/").repeat(DIRECTORY_COMPONENTS);
    path.push_str("file");
    assert!(
        path.len() > 4_096,
        "test path should exceed common PATH_MAX"
    );
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");
    std::fs::create_dir(&destination).expect("destination should be created");

    let mut directory = Dir::open_ambient_dir(&destination, ambient_authority())
        .expect("destination capability should be opened");
    for _ in 0..AMBIENT_DIRECTORY_COMPONENTS {
        directory
            .create_dir(COMPONENT)
            .expect("deep ambient directory should be created");
        directory = directory
            .open_dir(COMPONENT)
            .expect("deep ambient directory should be opened");
    }
    drop(directory);

    TestArchive::new([entry::file(&path, b"contents")])
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("deep path should reuse ambient parents and create missing parents");

    let mut directory = Dir::open_ambient_dir(&destination, ambient_authority())
        .expect("destination capability should be opened");
    for _ in 0..DIRECTORY_COMPONENTS {
        directory = directory
            .open_dir(COMPONENT)
            .expect("deep directory should be opened");
    }
    let mut contents = Vec::new();
    directory
        .open("file")
        .expect("deep file should be opened")
        .read_to_end(&mut contents)
        .expect("deep file should be read");
    assert_eq!(contents, b"contents");

    // On Unix, recursive removal holds a descriptor for every ancestor.
    #[cfg(unix)]
    {
        directory
            .remove_file("file")
            .expect("extracted file should be removed");
        for _ in 0..DIRECTORY_COMPONENTS {
            directory = directory
                .open_parent_dir(ambient_authority())
                .expect("parent directory should be opened");
            directory
                .remove_dir(COMPONENT)
                .expect("empty child directory should be removed");
        }
    }
    drop(directory);
    temp.close().expect("temporary directory should be removed");
}

fn patterned_payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| u8::try_from(index % 251).expect("payload byte should fit"))
        .collect()
}

#[cfg(unix)]
fn rerun_with_low_descriptor_limit(test_name: &str) -> bool {
    const CHILD_ENVIRONMENT: &str = "ARCHIVE_TRAIT_LOW_NOFILE_CHILD";

    // Lowering the process-wide descriptor limit would interfere with parallel
    // tests, so re-run only this test in a constrained child process.
    if env::var_os(CHILD_ENVIRONMENT).is_some() {
        return false;
    }
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            r#"ulimit -n 64 && exec "$0" --exact "$1" --nocapture"#,
        ])
        .arg(env::current_exe().expect("test executable should be available"))
        .arg(test_name)
        .env(CHILD_ENVIRONMENT, "1")
        .status()
        .expect("limited test process should run");
    assert!(status.success(), "limited test process should succeed");
    true
}

#[cfg(unix)]
#[tokio::test]
async fn extraction_bounds_open_directory_handles() {
    const DIRECTORY_COUNT: usize = 128;
    if rerun_with_low_descriptor_limit("extraction_bounds_open_directory_handles") {
        return;
    }

    let archive = TestArchive::new(
        (0..DIRECTORY_COUNT)
            .map(|index| entry::file(&format!("directory-{index:03}/file"), index.to_le_bytes())),
    );
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");

    archive
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("archive should extract under a low file descriptor limit");

    for index in 0..DIRECTORY_COUNT {
        assert_eq!(
            std::fs::read(destination.join(format!("directory-{index:03}/file")))
                .expect("extracted file should be readable"),
            index.to_le_bytes()
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn extraction_reports_descriptor_exhaustion() {
    if rerun_with_low_descriptor_limit("extraction_reports_descriptor_exhaustion") {
        return;
    }
    let temp = tempdir().expect("temporary directory should be created");
    let path = temp.path().join("file");
    std::fs::write(&path, b"original").expect("ambient file should be created");

    let mut handles = Vec::new();
    while let Ok(file) = File::open("/dev/null") {
        handles.push(file);
    }
    let open_error = File::open(&path).expect_err("descriptors should be exhausted");
    // Leave one descriptor for the extraction root and none for its children.
    drop(handles.pop().expect("child should have opened files"));
    for allow_overwrites in [false, true] {
        let policy = ExtractPolicy::default().allow_overwrites(allow_overwrites);
        for size in [0, STREAMING_PAYLOAD_BYTES] {
            let result = TestArchive::new([entry::file("file", vec![0; size])])
                .extract_in(temp.path(), policy)
                .await;
            assert!(
                matches!(
                    &result,
                    Err(ExtractError::Filesystem { operation: "create file", source, .. })
                        if source.raw_os_error() == open_error.raw_os_error()
                ),
                "size {size}, overwrites {allow_overwrites}: {result:?}"
            );
        }
    }
    assert_eq!(
        std::fs::read(&path).expect("ambient file should still exist"),
        b"original"
    );

    // Replacing the file with a directory succeeds even with no descriptors left to open it.
    let result = TestArchive::new([entry::directory("file")])
        .extract_in(temp.path(), ExtractPolicy::default())
        .await;
    assert!(path.is_dir());
    assert!(
        matches!(
            &result,
            Err(ExtractError::Filesystem { operation: "open directory", source, .. })
                if source.raw_os_error() == open_error.raw_os_error()
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn name_validation_covers_member_and_link_values() {
    let temp = tempdir().expect("temporary directory should be created");
    let policy = ExtractPolicy::default()
        .allow_hard_links(true)
        .symlink_policy(SymlinkPolicy::Skip);
    for (case, member, context) in [
        ("member", entry::file(" rejected", b""), "member path"),
        (
            "symbolic",
            entry::symbolic_link("link", " rejected"),
            "symbolic-link target",
        ),
        (
            "hard",
            entry::hard_link("link", " rejected", b""),
            "hard-link target",
        ),
    ] {
        assert!(matches!(
            TestArchive::new([member])
                .extract_in(temp.path().join(case), policy)
                .await,
            Err(ExtractError::PolicyViolation {
                violation: ExtractPolicyViolation::NameRejected {
                    context: actual,
                    ..
                },
                ..
            }) if actual == context
        ));
    }

    let destination = temp.path().join("disabled");
    TestArchive::new([entry::file(" allowed", b"ok")])
        .extract_in(&destination, ExtractPolicy::default().name_validator(None))
        .await
        .expect("disabled validation should accept boundary whitespace");
    assert_eq!(
        std::fs::read(destination.join(" allowed")).expect("file should be readable"),
        b"ok"
    );
}

#[tokio::test]
async fn payload_errors_flush_prior_files_before_returning() {
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");

    let result = TestArchive::new([
        entry::file("created", b"kept"),
        entry::invalid_file("invalid", b""),
    ])
    .extract_in(&destination, ExtractPolicy::default())
    .await;

    assert!(matches!(result, Err(ExtractError::Archive(_))));
    assert_eq!(
        std::fs::read(destination.join("created")).expect("prior file should remain"),
        b"kept"
    );
    assert!(!destination.join("invalid").exists());

    let large = patterned_payload(STREAMING_PAYLOAD_BYTES);
    let result = TestArchive::new([entry::invalid_file("invalid-large", large.clone())])
        .extract_in(&destination, ExtractPolicy::default())
        .await;

    assert!(matches!(result, Err(ExtractError::Archive(_))));
    assert_eq!(
        std::fs::read(destination.join("invalid-large")).expect("validated chunks should remain"),
        large
    );
}

#[tokio::test]
async fn rejects_invalid_destinations_unsafe_special_and_colliding_members() {
    let temp = tempdir().expect("temporary directory should be created");
    let file_destination = temp.path().join("file-destination");
    std::fs::write(&file_destination, b"keep").expect("destination file should be written");
    assert!(matches!(
        TestArchive::new([entry::file("file", b"archive")])
            .extract_in(&file_destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::Filesystem { .. })
    ));
    assert_eq!(
        std::fs::read(&file_destination).expect("destination file should remain readable"),
        b"keep"
    );

    for (case, path) in [
        ("leading-parent", "../escape"),
        ("absolute", "/escape"),
        ("backslash", r"nested\escape"),
    ] {
        assert!(matches!(
            TestArchive::new([entry::file(path, b"")])
                .extract_in(
                    temp.path().join(case),
                    ExtractPolicy::default().name_validator(None),
                )
                .await,
            Err(ExtractError::UnsafePath { .. })
        ));
        let destination =
            Destination::open(&temp.path().join(case)).expect("destination should open");
        assert!(matches!(
            destination.create_file(&entry::metadata(path), false),
            Err(ExtractError::UnsafePath { .. })
        ));
        assert!(matches!(
            destination.create_directory(&entry::metadata(path)),
            Err(ExtractError::UnsafePath { .. })
        ));
    }
    assert!(!temp.path().join("escape").exists());

    assert!(matches!(
        TestArchive::new([entry::special("device", SpecialKind::CharacterDevice)])
            .extract_in(temp.path().join("special"), ExtractPolicy::default())
            .await,
        Err(ExtractError::UnsupportedMember {
            kind: SpecialKind::CharacterDevice,
            ..
        })
    ));

    let destination = temp.path().join("collision");
    std::fs::create_dir(&destination).expect("destination should be created");
    std::fs::write(destination.join("file"), b"ambient").expect("ambient file should be written");
    assert!(matches!(
        TestArchive::new([entry::file("file", b"archive")])
            .extract_in(
                &destination,
                ExtractPolicy::default().allow_overwrites(false),
            )
            .await,
        Err(ExtractError::PathCollision { path }) if path == Path::new("file")
    ));

    for size in [0, STREAMING_PAYLOAD_BYTES] {
        let destination = temp.path().join(format!("empty-directory-{size}"));
        let archive =
            TestArchive::new([entry::directory("same"), entry::file("same", vec![0; size])]);
        assert!(matches!(
            archive.extract_in(&destination, ExtractPolicy::default()).await,
            Err(ExtractError::PathCollision { path }) if path == Path::new("same")
        ));
        assert!(destination.join("same").is_dir());
    }

    // A parent-directory failure must preserve earlier files and discard the
    // following batch, even if its files have already been buffered.
    let destination = temp.path().join("parent-collision");
    std::fs::create_dir_all(destination.join("nested")).expect("directory should be created");
    let blocked = Path::new("nested").join("文件");
    std::fs::write(destination.join(&blocked), b"ambient").expect("parent file should be written");
    let members = [
        entry::file("before", b"kept"),
        entry::file("nested/文件/child", b"invalid"),
    ];
    let following = (0..128).map(|index| entry::file(&format!("after-{index}"), b"not written"));
    let result = TestArchive::new(members.into_iter().chain(following))
        .extract_in(&destination, ExtractPolicy::default())
        .await;
    assert!(matches!(result, Err(ExtractError::PathCollision { path }) if path == blocked));
    assert_eq!(
        std::fs::read(destination.join("before")).expect("prior file should remain"),
        b"kept"
    );
    assert_eq!(
        std::fs::read(destination.join(blocked)).expect("parent file should remain"),
        b"ambient"
    );
    assert_eq!(
        std::fs::read_dir(&destination)
            .expect("destination should be readable")
            .count(),
        2
    );
}

#[tokio::test]
async fn archive_errors_flush_prior_buffered_files() {
    const FILE_COUNT: usize = 32;
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("partial");
    // Leave one batch in flight and more validated files waiting to be written.
    let files = (0..FILE_COUNT).map(|index| entry::file(&format!("created-{index}"), b"kept"));
    #[cfg(unix)]
    let files = iter::once(entry::symbolic_link("link", "created-0")).chain(files);
    let result = TestArchive::new(files.chain([entry::error()]))
        .extract_in(&destination, ExtractPolicy::default())
        .await;

    assert!(matches!(result, Err(ExtractError::Archive(_))));
    #[cfg(unix)]
    assert_eq!(
        std::fs::read_link(destination.join("link")).expect("prior symlink should remain"),
        Path::new("created-0")
    );
    for index in 0..FILE_COUNT {
        assert_eq!(
            std::fs::read(destination.join(format!("created-{index}")))
                .expect("created file should remain"),
            b"kept"
        );
    }
}

#[tokio::test]
async fn buffered_write_failure_interrupts_a_stalled_reader() {
    let temp = tempdir().expect("temporary directory should be created");
    std::fs::write(temp.path().join("blocked"), b"ambient").expect("parent file should be written");
    let (resume, wait) = oneshot::channel();
    let archive = GatedArchive {
        entries: [entry::file("blocked/child", b"invalid")]
            .into_iter()
            .chain((0..63).map(|index| entry::file(&format!("after-{index}"), b"contents")))
            .collect(),
        root_opened: None,
        resume: None,
        last_member: None,
        resume_at_end: Some(wait),
    };
    // Release the reader on timeout so a regression fails the test instead of hanging.
    let (finished, completion) = mpsc::channel();
    let timeout = tokio::task::spawn_blocking(move || {
        let completed = completion.recv_timeout(Duration::from_secs(5)).is_ok();
        drop(resume);
        completed
    });
    let result = archive
        .extract_in(temp.path(), ExtractPolicy::default())
        .await;
    let _ = finished.send(());
    assert!(timeout.await.expect("timeout should complete"));
    assert!(
        matches!(result, Err(ExtractError::PathCollision { path }) if path == Path::new("blocked"))
    );
}

#[test]
fn cancelling_extraction_stops_pending_buffered_files() {
    let temp = tempdir().expect("temporary directory should be created");
    let destination = temp.path().join("out");
    let (root_opened_sender, root_opened_receiver) = oneshot::channel();
    let (resume_sender, resume_receiver) = oneshot::channel();
    let (last_member_sender, last_member_receiver) = oneshot::channel();
    let archive = GatedArchive {
        entries: (0..64)
            .map(|index| entry::file(&format!("file-{index}"), b"contents"))
            .collect(),
        root_opened: Some(root_opened_sender),
        resume: Some(resume_receiver),
        last_member: Some(last_member_sender),
        resume_at_end: None,
    };
    let extraction_destination = destination.clone();

    let runtime = Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .expect("test runtime should be created");
    runtime.block_on(async move {
        let extraction = tokio::spawn(async move {
            archive
                .extract_in(extraction_destination, ExtractPolicy::default())
                .await
        });
        root_opened_receiver
            .await
            .expect("extraction root should be opened");

        let (release_worker_sender, release_worker_receiver) = mpsc::channel();
        let (worker_started_sender, worker_started_receiver) = oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            if worker_started_sender.send(()).is_err() {
                return false;
            }
            release_worker_receiver.recv().is_ok()
        });
        let worker_started = worker_started_receiver.await;
        let resumed = resume_sender.send(());
        let reached_last_member = last_member_receiver.await;

        extraction.abort();
        let extraction_result = extraction.await;
        let worker_released = release_worker_sender.send(());
        let worker_result = worker.await;

        assert!(worker_started.is_ok());
        assert!(resumed.is_ok());
        assert!(reached_last_member.is_ok());
        assert!(matches!(
            extraction_result,
            Err(error) if error.is_cancelled()
        ));
        assert!(worker_released.is_ok());
        assert!(matches!(worker_result, Ok(true)));
    });
    drop(runtime);

    assert_eq!(
        std::fs::read_dir(destination)
            .expect("destination should be readable")
            .count(),
        0
    );
}

#[cfg(unix)]
#[test]
fn shared_destination_rejects_symbolic_links() {
    let temp = tempdir().expect("temporary directory should be created");
    let root = temp.path().join("out");
    std::fs::create_dir(&root).expect("destination should be created");
    symlink("..", root.join("link")).expect("symbolic link should be created");
    assert!(matches!(
        Destination::open(&root.join("link")),
        Err(ExtractError::Filesystem { .. })
    ));
    let destination = Destination::open(&root).expect("destination should open");
    for name in ["link", "link/escape"] {
        assert!(matches!(
            destination.create_file(&entry::metadata(name), false),
            Err(ExtractError::PathCollision { path }) if path == Path::new("link")
        ));
    }
    assert!(root.join("link").is_symlink());
    assert!(!temp.path().join("escape").exists());
}

#[cfg(windows)]
#[tokio::test]
async fn destination_junctions_are_rejected_as_parents_and_roots() {
    let temp = tempdir().expect("temporary directory should be created");
    let outside = temp.path().join("outside");
    std::fs::create_dir(&outside).expect("outside directory should be created");
    std::fs::write(outside.join("keep"), b"keep").expect("outside file should be written");

    let destination = temp.path().join("parent");
    let extracted = TestArchive::new([])
        .extract_in(&destination, ExtractPolicy::default())
        .await
        .expect("archive should extract");
    junction::create(&outside, destination.join("junction"))
        .expect("parent junction should be created");
    assert!(extracted.subtree("junction").is_err());
    assert!(matches!(
        TestArchive::new([entry::file("junction/file", b"archive")])
            .extract_in(&destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::PathCollision { path }) if path == Path::new("junction")
    ));
    assert!(matches!(
        Destination::open(&destination)
            .expect("destination should open")
            .create_file(&entry::metadata("junction/file"), false),
        Err(ExtractError::PathCollision { path }) if path == Path::new("junction")
    ));
    assert!(!outside.join("file").exists());

    let destination = temp.path().join("root-junction");
    junction::create(&outside, &destination).expect("root junction should be created");
    assert!(matches!(
        Destination::open(&destination),
        Err(ExtractError::Filesystem { .. })
    ));
    assert!(matches!(
        TestArchive::new([entry::file("file", b"archive")])
            .extract_in(&destination, ExtractPolicy::default())
            .await,
        Err(ExtractError::Filesystem { .. })
    ));
    assert_eq!(
        std::fs::read(outside.join("keep")).expect("outside file should remain readable"),
        b"keep"
    );
    assert!(!outside.join("file").exists());
}
