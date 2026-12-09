use std::{
    cell::Cell,
    error::Error,
    fs,
    future::{Future, poll_fn},
    io::{self, Cursor, SeekFrom},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use crc32fast::hash as crc32;
use tokio::io::{AsyncSeek, AsyncWrite};
use zip_codec::{
    Archive, ArchiveBuilder, BuildError, CompressionMethod, DecodePolicy, EncodeError,
    EncodeLimits, EntryMetadata, FilePayload, LimitExceeded, Limits, Member, MemberPayload,
    ZipArchive, ZipEncoder, ZipFileOptions,
};
use zip_framing::{
    constants::{size, version},
    write::{EntryKind, PendingMember},
};

#[cfg(unix)]
use tokio::fs::File;
#[cfg(unix)]
use zip_codec::builder::{BuilderPolicy, SymlinkPolicy};

type TestResult = Result<(), Box<dyn Error>>;

fn source_bytes(length: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;

    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;

            state as u8
        })
        .collect()
}

#[tokio::test]
async fn streams_stored_and_deflate_payloads_with_matching_zip64_records() -> TestResult {
    let path = "directory/café";
    for method in [CompressionMethod::Stored, CompressionMethod::Deflate] {
        let header = PendingMember::new(path, method, EntryKind::File { executable: true })?;
        let capacity = 64 * 1024 - header.local_header_size();
        for source in [
            source_bytes(0),
            source_bytes(1),
            source_bytes(capacity),
            source_bytes(capacity + 1),
            vec![0; 131_089],
            source_bytes(131_089),
            source_bytes(2 * 1024 * 1024 + 3),
        ] {
            let mut builder = ZipEncoder::new(FailingWriter::new(Fault::None))
                .with_compression(method)
                .builder();
            builder.add_directory("directory").await?;
            builder
                .add_file(
                    path,
                    FilePayload::new(source.len() as u64, Cursor::new(&source)),
                    EntryMetadata::default().executable(true),
                )
                .await?;
            let output = builder.finish_into_inner().await?.into_inner();

            let mut archive = ZipArchive::open(output.inner).await?;
            assert_eq!(archive.entries().len(), 2);
            let compressed = archive.entries()[1].directory().compressed_size();
            let seeks = if compressed <= capacity as u64 { 0 } else { 2 };
            assert_eq!(
                output.seeks.get(),
                seeks,
                "{method:?}, compressed={compressed}"
            );
            assert!(matches!(
                archive.next_member().await?,
                Some(Member::Directory { .. })
            ));

            let Some(Member::File {
                metadata,
                size,
                executable,
                mut payload,
            }) = archive.next_member().await?
            else {
                return Err(io::Error::other("expected encoded file").into());
            };

            assert_eq!(metadata.path, path);
            assert_eq!(size, source.len() as u64);
            assert!(executable);

            let mut decoded = Vec::new();
            let mut chunk = Vec::new();
            while payload.next_chunk(&mut chunk, usize::MAX).await? {
                assert!(chunk.len() <= 64 * 1024);
                decoded.extend_from_slice(&chunk);
            }

            assert_eq!(decoded, source, "{method:?}, length={}", source.len());
            assert!(archive.next_member().await?.is_none());
        }
    }

    Ok(())
}

#[tokio::test]
async fn per_file_compression_overrides_preserve_encoder_defaults() -> TestResult {
    let source = b"contents contents contents".as_slice();
    let large = source_bytes(131_089);

    let default = ZipFileOptions::default();
    let stored = default.compression(CompressionMethod::Stored);
    let deflated = ZipFileOptions::from(EntryMetadata::default().executable(true))
        .compression(CompressionMethod::Deflate);
    for default_method in [CompressionMethod::Stored, CompressionMethod::Deflate] {
        let cases = [
            (
                "large",
                deflated,
                large.as_slice(),
                CompressionMethod::Deflate,
            ),
            ("small", deflated, source, CompressionMethod::Deflate),
            ("stored", stored, source, CompressionMethod::Stored),
            ("default-after-stored", default, source, default_method),
            ("deflated", deflated, source, CompressionMethod::Deflate),
            ("default-after-deflated", default, source, default_method),
            ("empty", deflated, &b""[..], CompressionMethod::Stored),
        ];
        let encoder = || {
            ZipEncoder::new(FailingWriter::new(Fault::None))
                .with_compression(default_method)
                .with_deflate_level(0)
        };
        let mut builder = encoder()?.builder();
        for (path, options, contents, _) in cases {
            builder.add_file(path, contents, options).await?;
        }
        let individual = builder.finish_into_inner().await?.into_inner();

        let files = cases.map(|(path, options, contents, _)| (path, contents, options));
        for parallelism in [1, 2, 3, 2] {
            let mut builder = encoder()?.with_parallelism(parallelism).builder();
            builder.add_files(files[..3].iter().copied()).await?;
            let (path, contents, options) = files[3];
            let payload = FilePayload::new(contents.len() as u64, Cursor::new(contents));
            builder.add_file(path, payload, options).await?;
            builder.add_files(files[4..].iter().copied()).await?;
            let batched = builder.finish_into_inner().await?.into_inner();
            assert!(
                batched.inner == individual.inner,
                "{default_method:?}, parallelism={parallelism}"
            );
            // The stored member must not force the large DEFLATE job back
            // onto the serial path, which seeks to rewrite its local header.
            assert_eq!(batched.seeks.get(), if parallelism == 1 { 2 } else { 0 });
        }

        let mut archive = ZipArchive::open(individual.inner).await?;
        assert_eq!(archive.entries().len(), cases.len());

        for (index, (path, options, contents, method)) in cases.into_iter().enumerate() {
            let directory = archive.entries()[index].directory();
            assert_eq!(directory.method(), method, "{path}");
            assert_eq!(directory.crc32(), crc32(contents), "{path}");
            assert_eq!(directory.version_needed(), version::ZIP64, "{path}");
            if method == CompressionMethod::Deflate {
                // Level 0 adds block headers even for this repetitive input.
                assert!(
                    directory.compressed_size() > contents.len() as u64,
                    "{path}"
                );
            }

            let Some(Member::File {
                metadata,
                executable,
                mut payload,
                ..
            }) = archive.next_member().await?
            else {
                return Err(io::Error::other("expected encoded file").into());
            };
            assert_eq!(metadata.path, path);
            assert_eq!(executable, options == deflated, "{path}");

            let mut decoded = Vec::new();
            payload.read_to_end(&mut decoded).await?;
            assert_eq!(decoded, contents, "{path}");
        }
    }

    Ok(())
}

#[test]
fn buffered_files_work_without_a_tokio_runtime() {
    let encode = async |parallelism| {
        let mut builder = ZipEncoder::new(Cursor::new(Vec::new()))
            .with_parallelism(parallelism)
            .builder();
        let files = ["a", "b"].map(|path| (path, b"data".as_slice(), EntryMetadata::default()));
        builder.add_files(files).await?;
        builder.finish_into_inner().await
    };
    let mut context = Context::from_waker(Waker::noop());
    for parallelism in [0, 1, 2] {
        // The in-memory sink is always ready. No runtime should be needed
        // to make progress, even when parallel encoding was requested.
        assert!(matches!(
            std::pin::pin!(encode(parallelism)).poll(&mut context),
            Poll::Ready(Ok(_))
        ));
    }
}

#[test]
fn validates_deflate_level() -> TestResult {
    let encoder = ZipEncoder::new(Cursor::new(Vec::<u8>::new())).with_deflate_level(9)?;
    assert!(encoder.with_deflate_level(10).is_err());
    Ok(())
}

#[tokio::test]
async fn enforces_the_metadata_limit_before_writing() -> TestResult {
    let header = PendingMember::new("a/", CompressionMethod::Stored, EntryKind::Directory)?;
    let headers = (header.local_header_size() + header.central_header_size()) as u64;
    let end = size::ZIP64_END as u64;
    for (metadata_size, paths) in [
        (end - 1, &[][..]),
        (end, &[]),
        (end + headers - 1, &[]),
        (end + headers, &["a/"]),
        (end + 2 * headers, &["a/", "b/"]),
    ] {
        let limits = EncodeLimits {
            metadata_size,
            ..EncodeLimits::default()
        };
        let mut output = Cursor::new(Vec::new());
        let mut builder = ZipEncoder::new(&mut output).with_limits(limits).builder();
        if metadata_size < end {
            assert!(matches!(
                builder.finish().await,
                Err(BuildError::Encoder(EncodeError::Limit(LimitExceeded::MetadataSize(limit))))
                    if limit == metadata_size
            ));
            assert!(output.get_ref().is_empty());
            continue;
        }

        for path in paths {
            builder.add_directory(path).await?;
        }
        assert!(matches!(
            builder.add_directory("c/").await,
            Err(BuildError::Encoder(EncodeError::Limit(LimitExceeded::MetadataSize(limit))))
                if limit == metadata_size
        ));
        builder.finish().await?;
        let policy = DecodePolicy::default().limits(Limits {
            metadata_size,
            ..Limits::default()
        });
        let mut archive = ZipArchive::open_with_policy(output, policy).await?;
        archive.validate_all().await?;
        assert_eq!(archive.entries().len(), paths.len());
    }
    Ok(())
}

#[tokio::test]
async fn recovers_from_payload_size_limits() -> TestResult {
    for limits in [
        EncodeLimits {
            member_size: 3,
            ..EncodeLimits::default()
        },
        EncodeLimits {
            total_size: 3,
            ..EncodeLimits::default()
        },
    ] {
        let mut builder = ZipEncoder::new(Cursor::new(Vec::new()))
            .with_limits(limits)
            .builder();
        assert!(matches!(
            builder
                .add_file("file", &b"long"[..], EntryMetadata::default())
                .await,
            Err(BuildError::Encoder(EncodeError::Limit(_)))
        ));
        builder
            .add_file("file", &b"ok"[..], EntryMetadata::default())
            .await?;
        builder.finish().await?;

        let mut builder = ZipEncoder::new(Cursor::new(Vec::new()))
            .with_parallelism(2)
            .with_limits(limits)
            .builder();
        let metadata = EntryMetadata::default();
        let tail = ("tail", b"x".as_slice(), metadata);
        assert!(matches!(
            builder
                .add_files([("file/", &b"x"[..], metadata), tail])
                .await,
            Err(BuildError::Encoder(EncodeError::Framing(_)))
        ));
        assert!(matches!(
            builder
                .add_files([("file", &b"long"[..], metadata), tail])
                .await,
            Err(BuildError::Encoder(EncodeError::Limit(_)))
        ));
        builder
            .add_files([("file", &b"ok"[..], metadata), tail])
            .await?;
        builder.finish().await?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    WriteAfter(usize),
    Seek(usize),
    Flush,
    PauseWrite,
    PauseSeek(usize),
}

struct FailingWriter {
    inner: Cursor<Vec<u8>>,
    fault: Fault,
    seeks: Rc<Cell<usize>>,
    writes: Rc<Cell<usize>>,
}

impl FailingWriter {
    fn new(fault: Fault) -> Self {
        Self {
            inner: Cursor::default(),
            fault,
            seeks: Rc::default(),
            writes: Rc::default(),
        }
    }
}

impl AsyncWrite for FailingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let writer = self.get_mut();
        writer.writes.set(writer.writes.get() + 1);
        let bytes = match &mut writer.fault {
            Fault::PauseWrite if !writer.inner.get_ref().is_empty() => return Poll::Pending,
            Fault::WriteAfter(0) => {
                return Poll::Ready(Err(io::Error::other("injected write error")));
            }
            Fault::WriteAfter(remaining) => {
                let length = bytes.len().min(*remaining);
                *remaining -= length;
                &bytes[..length]
            }
            _ => bytes,
        };
        Pin::new(&mut writer.inner).poll_write(context, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(if matches!(self.fault, Fault::Flush) {
            Err(io::Error::other("injected flush error"))
        } else {
            Ok(())
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncSeek for FailingWriter {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
        self.seeks.set(self.seeks.get() + 1);
        Pin::new(&mut self.inner).start_seek(position)
    }

    fn poll_complete(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<u64>> {
        match self.fault {
            Fault::Seek(count) if self.seeks.get() == count => {
                Poll::Ready(Err(io::Error::other("injected seek error")))
            }
            Fault::PauseSeek(count) if self.seeks.get() == count => Poll::Pending,
            _ => Pin::new(&mut self.inner).poll_complete(context),
        }
    }
}

#[tokio::test]
async fn output_and_short_source_errors_poison_builders() -> TestResult {
    let buffered = b"payload".as_slice();
    let streamed = vec![0; 64 * 1024];
    for (source, fault) in [
        (buffered, Fault::WriteAfter(0)),
        (buffered, Fault::WriteAfter(1)),
        (buffered, Fault::WriteAfter(55)),
        // Fail partway through rewriting the local header.
        (&streamed[..], Fault::WriteAfter(streamed.len() + 80)),
        (&streamed[..], Fault::Seek(1)),
        (&streamed[..], Fault::Seek(2)),
    ] {
        let mut builder = ZipEncoder::new(FailingWriter::new(fault))
            .with_compression(CompressionMethod::Stored)
            .builder();
        let result = builder
            .add_file("file", source, EntryMetadata::default())
            .await;
        assert!(result.is_err(), "{fault:?}");
        assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));
    }

    let mut builder = ZipEncoder::new(Cursor::new(Vec::new())).builder();
    let payload = FilePayload::new(100, Cursor::new(b"short"));

    assert!(
        builder
            .add_file("file", payload, EntryMetadata::default())
            .await
            .is_err()
    );

    assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));

    let builder = ZipEncoder::new(FailingWriter::new(Fault::Flush)).builder();
    assert!(matches!(
        builder.finish().await,
        Err(BuildError::Encoder(_))
    ));

    Ok(())
}

#[tokio::test]
async fn parallel_build_reports_errors_in_archive_order() -> TestResult {
    let source = tempfile::tempdir()?;
    let package = source.path().join("package");
    fs::create_dir(&package)?;
    fs::write(package.join("a"), b"a")?;
    fs::write(package.join("b"), b"b")?;
    fs::write(package.join("c"), b"c")?;
    let limits = EncodeLimits {
        entries: 3,
        ..EncodeLimits::default()
    };
    // Queued members count towards the limit even before they are written.
    let mut builder = ZipEncoder::new(Cursor::new(Vec::new()))
        .with_parallelism(3)
        .with_limits(limits)
        .builder();
    assert!(matches!(
        builder.add_directory_all(&package).await,
        Err(BuildError::Encoder(EncodeError::Limit(
            LimitExceeded::EntryCount(3)
        )))
    ));
    assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));

    // A write error on 'b' takes precedence over the entry limit on 'c'.
    let mut builder = ZipEncoder::new(FailingWriter::new(Fault::WriteAfter(150)))
        .with_parallelism(3)
        .with_limits(limits)
        .builder();
    assert!(matches!(
        builder.add_directory_all(&package).await,
        Err(BuildError::Encoder(EncodeError::Io(_)))
    ));
    assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));

    Ok(())
}

#[tokio::test]
async fn batch_errors_follow_input_order() -> TestResult {
    let files =
        ["a", "b", "c", "bad:name"].map(|path| (path, b"x".as_slice(), EntryMetadata::default()));
    let limits = EncodeLimits {
        total_size: 2,
        ..EncodeLimits::default()
    };
    for parallelism in [1, 3] {
        let mut builder = ZipEncoder::new(Cursor::new(Vec::new()))
            .with_parallelism(parallelism)
            .with_limits(limits)
            .builder();
        builder.add_files::<EntryMetadata>([]).await?;
        builder.add_files([files[0]]).await?;
        // The third file exceeds the cumulative limit before the fourth fails policy.
        assert!(matches!(
            builder.add_files(files[1..].iter().copied()).await,
            Err(BuildError::Encoder(EncodeError::Limit(
                LimitExceeded::TotalSize(2)
            )))
        ));
        assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));

        // A partial write of the first file takes precedence over both errors.
        let mut builder = ZipEncoder::new(FailingWriter::new(Fault::WriteAfter(1)))
            .with_parallelism(parallelism)
            .with_limits(limits)
            .builder();
        assert!(matches!(
            builder.add_files(files).await,
            Err(BuildError::Encoder(EncodeError::Io(_)))
        ));
        assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_after_output_starts_poisoning_the_builder() -> TestResult {
    let source = vec![0; 64 * 1024];
    for fault in [Fault::PauseWrite, Fault::PauseSeek(1), Fault::PauseSeek(2)] {
        let mut writer = FailingWriter::new(fault);
        let seeks = Rc::clone(&writer.seeks);
        let mut builder = ZipEncoder::new(&mut writer)
            .with_compression(CompressionMethod::Stored)
            .builder();

        {
            let mut future =
                Box::pin(builder.add_file("file", &source[..], EntryMetadata::default()));
            poll_fn(|context| {
                assert!(future.as_mut().poll(context).is_pending());

                match fault {
                    Fault::PauseSeek(count) if seeks.get() != count => Poll::Pending,
                    _ => Poll::Ready(()),
                }
            })
            .await;
        }

        assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));
        assert!(!writer.inner.get_ref().is_empty());
    }

    let writer = FailingWriter::new(Fault::PauseWrite);
    let writes = Rc::clone(&writer.writes);
    let mut builder = ZipEncoder::new(writer).with_parallelism(2).builder();
    {
        let files = ["a", "b"].map(|path| (path, b"x".as_slice(), EntryMetadata::default()));
        let mut future = Box::pin(builder.add_files(files));
        poll_fn(|context| {
            assert!(future.as_mut().poll(context).is_pending());
            if writes.get() < 2 {
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
    }
    assert!(matches!(builder.finish().await, Err(BuildError::Poisoned)));

    Ok(())
}

#[tokio::test]
async fn parallel_recursive_build_matches_serial_output() -> TestResult {
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("a.bin"), source_bytes(131_089))?;
    fs::write(source.path().join("b.bin"), [b'b'; 8192])?;
    fs::write(source.path().join("c.txt"), b"small")?;
    fs::write(source.path().join("empty"), b"")?;
    fs::write(source.path().join("large"), vec![0; 2 * 1024 * 1024 + 3])?;
    fs::write(source.path().join("tail"), b"after streamed file")?;
    let encode = async |level, parallelism| -> Result<_, Box<dyn Error>> {
        let mut builder = ZipEncoder::new(FailingWriter::new(Fault::None))
            .with_deflate_level(level)?
            .with_parallelism(parallelism)
            .builder();
        builder.add_directory_all(source.path()).await?;
        Ok(builder.finish_into_inner().await?.into_inner())
    };
    // At level 0, block boundaries also depend on the output buffer size.
    for level in [0, 5, 6] {
        let serial = encode(level, 1).await?;
        let parallel = encode(level, 2).await?;
        assert!(parallel.inner == serial.inner, "level {level}");
        // Only the serial encoder needs to seek back to fill in a.bin's header.
        assert_eq!(
            serial.seeks.get(),
            parallel.seeks.get() + 2,
            "level {level}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_build_preserves_symlink_payloads() -> TestResult {
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("target"), b"payload")?;
    std::os::unix::fs::symlink("target", source.path().join("link"))?;

    let mut builder = ZipEncoder::new(File::from_std(tempfile::tempfile()?))
        .builder()
        .with_policy(BuilderPolicy::default().symlink_policy(SymlinkPolicy::Preserve));
    builder.add_directory_all(source.path()).await?;
    let output = builder.finish_into_inner().await?.into_inner();

    let mut members = ZipArchive::open(output).await?.members();
    let mut found = false;
    while let Some(member) = members.next().await? {
        if let Member::SymbolicLink { target, .. } = member {
            assert_eq!(target, "target");
            found = true;
        }
    }

    assert!(found);

    Ok(())
}
