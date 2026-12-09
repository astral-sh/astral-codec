mod wheels;

use std::{
    fs,
    hint::black_box,
    io::{Cursor, Read},
    path::Path,
};

use async_zip::base::read::seek::ZipFileReader;
use divan::{
    Bencher,
    counter::{BytesCount, ItemsCount},
};
use tempfile::tempdir;
use tokio::{
    fs::File,
    io::{AsyncSeek, AsyncWrite, BufWriter},
    runtime::Runtime,
};
use zip::{CompressionMethod, ZipArchive as SyncZipArchive};
use zip_codec::{
    Archive, ArchiveBuilder, EntryMetadata, Member, ZipArchive, ZipEncoder, extract::ExtractPolicy,
};

use wheels::{Case, Fixture, Implementation, buffered_cases, cases, encoding_cases, runtime};

fn read_index(
    fixture: &Fixture,
    implementation: Implementation,
    runtime: &Runtime,
    mut consume: impl FnMut(&str, u64, u32),
) {
    match implementation {
        Implementation::ZipCodec => runtime.block_on(async {
            let archive = ZipArchive::open(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("zip-codec should open wheel");
            for entry in archive.entries() {
                let directory = entry.directory();
                consume(directory.path(), directory.size(), directory.crc32());
            }
        }),
        Implementation::Zip => {
            let archive = SyncZipArchive::new(Cursor::new(black_box(&fixture.bytes)))
                .expect("zip should open wheel");
            for index in 0..archive.len() {
                // Inspect central-directory metadata without reading local headers.
                let entry = archive.by_index_data(index).expect("zip wheel entry");
                consume(
                    &entry.name().expect("zip wheel path"),
                    entry.size(),
                    entry.crc32(),
                );
            }
        }
        Implementation::AsyncZip => runtime.block_on(async {
            let archive = ZipFileReader::with_tokio(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("async zip should open wheel");
            for entry in archive.file().entries() {
                consume(
                    entry.filename().as_str().expect("UTF-8 wheel path"),
                    entry.uncompressed_size(),
                    entry.crc32(),
                );
            }
        }),
    }
}

fn read(
    fixture: &Fixture,
    implementation: Implementation,
    runtime: &Runtime,
    mut consume: impl FnMut(&str, Option<&[u8]>),
) {
    let mut data = Vec::new();
    match implementation {
        Implementation::ZipCodec => runtime.block_on(async {
            let mut archive = ZipArchive::open(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("zip-codec should open wheel");
            for index in 0..archive.entries().len() {
                let member = archive
                    .member(index)
                    .await
                    .expect("zip-codec wheel entry")
                    .expect("entry index in bounds");
                if let Member::File {
                    metadata,
                    mut payload,
                    ..
                } = member
                {
                    data.clear();
                    payload
                        .read_to_end(&mut data)
                        .await
                        .expect("zip-codec wheel CRC and payload");
                    consume(&metadata.path, Some(&data));
                } else {
                    assert!(
                        matches!(member, Member::Directory { .. }),
                        "unexpected wheel member"
                    );
                    consume(&member.metadata().path, None);
                }
            }
        }),
        Implementation::Zip => {
            let mut archive = SyncZipArchive::new(Cursor::new(black_box(&fixture.bytes)))
                .expect("zip should open wheel");
            for index in 0..archive.len() {
                let mut entry = archive.by_index(index).expect("zip wheel entry");
                if entry.is_dir() {
                    consume(&entry.name().expect("zip wheel path"), None);
                } else {
                    data.clear();
                    entry
                        .read_to_end(&mut data)
                        .expect("zip wheel CRC and payload");
                    consume(&entry.name().expect("zip wheel path"), Some(&data));
                }
            }
        }
        Implementation::AsyncZip => runtime.block_on(async {
            let mut archive = ZipFileReader::with_tokio(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("async zip should open wheel");
            for index in 0..archive.file().entries().len() {
                let directory = &archive.file().entries()[index];
                let path = directory.filename().as_str().expect("UTF-8 wheel path");
                if directory.dir().expect("wheel kind") {
                    consume(path, None);
                } else {
                    let mut entry = archive
                        .reader_with_entry(index)
                        .await
                        .expect("async zip wheel entry");
                    data.clear();
                    entry
                        .read_to_end_checked(&mut data)
                        .await
                        .expect("async zip wheel CRC and payload");
                    consume(
                        entry.entry().filename().as_str().expect("UTF-8 wheel path"),
                        Some(&data),
                    );
                }
            }
        }),
    }
}

fn extract_wheel(
    fixture: &Fixture,
    implementation: Implementation,
    destination: &Path,
    runtime: &Runtime,
) {
    match implementation {
        Implementation::ZipCodec => runtime.block_on(async {
            ZipArchive::open(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("zip-codec should open wheel")
                .extract_in(destination, ExtractPolicy::default())
                .await
                .expect("zip-codec should extract wheel");
        }),
        Implementation::Zip => {
            SyncZipArchive::new(Cursor::new(black_box(&fixture.bytes)))
                .expect("zip should open wheel")
                .extract(destination)
                .expect("zip should extract wheel");
        }
        // astral_async_zip has no filesystem extraction API. Use its checked
        // whole-entry reader and Tokio files. Fixture::load checks these paths.
        Implementation::AsyncZip => runtime.block_on(async {
            let mut archive = ZipFileReader::with_tokio(Cursor::new(black_box(&fixture.bytes)))
                .await
                .expect("async zip should open wheel");
            tokio::fs::create_dir_all(destination)
                .await
                .expect("wheel destination");
            let mut data = Vec::new();
            for index in 0..archive.file().entries().len() {
                let directory = &archive.file().entries()[index];
                let path =
                    destination.join(directory.filename().as_str().expect("UTF-8 wheel path"));
                if directory.dir().expect("wheel kind") {
                    tokio::fs::create_dir_all(&path)
                        .await
                        .expect("wheel directory");
                    continue;
                }
                tokio::fs::create_dir_all(path.parent().expect("file parent"))
                    .await
                    .expect("wheel file parents");
                let mut entry = archive
                    .reader_with_entry(index)
                    .await
                    .expect("async zip wheel entry");
                data.clear();
                entry
                    .read_to_end_checked(&mut data)
                    .await
                    .expect("async zip wheel CRC and payload");
                tokio::fs::write(path, &data)
                    .await
                    .expect("write wheel file");
            }
        }),
    }
}

#[divan::bench(args = cases())]
fn index(bencher: Bencher, case: &Case) {
    let runtime = runtime();
    let fixture = Fixture::load(case);
    let mut expected = fixture.entries.iter();
    read_index(
        &fixture,
        case.implementation,
        &runtime,
        |path, size, crc| {
            let entry = expected.next().expect("unexpected wheel entry");
            assert_eq!(path, entry.path);
            assert_eq!(size, entry.size);
            assert_eq!(crc, entry.crc);
        },
    );
    assert!(expected.next().is_none(), "missing wheel entries");
    bencher
        .counter(ItemsCount::new(fixture.entries.len()))
        .bench_local(|| {
            read_index(
                &fixture,
                case.implementation,
                &runtime,
                |path, size, crc| {
                    black_box((path, size, crc));
                },
            );
        });
}

#[divan::bench(args = cases())]
fn decode(bencher: Bencher, case: &Case) {
    let runtime = runtime();
    let fixture = Fixture::load(case);
    let mut expected = fixture.entries.iter();
    // Check every path, length, and CRC outside the measurement.
    read(&fixture, case.implementation, &runtime, |path, data| {
        let entry = expected.next().expect("unexpected wheel entry");
        assert_eq!(path, entry.path);
        assert_eq!(data.is_none(), entry.directory);
        if let Some(data) = data {
            assert_eq!(data.len() as u64, entry.size);
            assert_eq!(crc32fast::hash(data), entry.crc);
        }
    });
    assert!(expected.next().is_none(), "missing wheel entries");
    bencher
        .counter(ItemsCount::new(fixture.entries.len()))
        .counter(BytesCount::new(fixture.payload_bytes))
        .bench_local(|| {
            read(&fixture, case.implementation, &runtime, |path, data| {
                black_box((path, data));
            });
        });
}

#[divan::bench(args = cases(), sample_size = 1)]
fn extract(bencher: Bencher, case: &Case) {
    let runtime = runtime();
    let fixture = Fixture::load(case);
    bench_extraction(bencher, &fixture, |destination| {
        extract_wheel(&fixture, case.implementation, destination, &runtime);
    });
}

#[divan::bench(
    args = cases().filter(|case| matches!(case.implementation, Implementation::ZipCodec)),
    sample_size = 1,
    sample_count = 30,
)]
fn extract_file_backed(bencher: Bencher, case: &Case) {
    let runtime = runtime();
    let fixture = Fixture::load(case);
    bench_extraction(bencher, &fixture, |destination| {
        runtime.block_on(async {
            let file = File::open(&fixture.path)
                .await
                .expect("wheel file should open");
            ZipArchive::open(file)
                .await
                .expect("zip-codec should open wheel")
                .extract_in(destination, ExtractPolicy::default())
                .await
                .expect("zip-codec should extract wheel");
        });
    });
}

fn bench_extraction(bencher: Bencher, fixture: &Fixture, extract: impl Fn(&Path)) {
    // Verify paths, sizes, and CRCs before collecting samples.
    let check = tempdir().expect("temporary verification directory");
    let destination = check.path().join("out");
    extract(&destination);
    for entry in &fixture.entries {
        let path = destination.join(&entry.path);
        if entry.directory {
            assert!(path.is_dir(), "missing wheel directory: {}", entry.path);
        } else {
            let data = fs::read(path).expect("missing wheel file");
            assert_eq!(data.len() as u64, entry.size, "{}", entry.path);
            assert_eq!(crc32fast::hash(&data), entry.crc, "{}", entry.path);
        }
    }
    drop(check);
    // A fresh destination and cleanup per iteration, both outside timing.
    bencher
        .counter(ItemsCount::new(fixture.entries.len()))
        .counter(BytesCount::new(fixture.payload_bytes))
        .with_inputs(|| tempdir().expect("temporary extraction directory"))
        .bench_local_refs(|temp| {
            extract(&temp.path().join("out"));
        });
}

#[divan::bench(args = buffered_cases(), sample_size = 1, sample_count = 30)]
fn encode_buffered_individual(bencher: Bencher, case: &Case) {
    bench_buffered(bencher, case, None);
}

#[divan::bench(consts = [1, 2, 4, 8], args = buffered_cases(), sample_size = 1, sample_count = 30)]
fn encode_buffered_batch<const JOBS: usize>(bencher: Bencher, case: &Case) {
    bench_buffered(bencher, case, Some(JOBS));
}

fn bench_buffered(bencher: Bencher, case: &Case, jobs: Option<usize>) {
    let runtime = runtime();
    let files = if case.name == "tiny" {
        vec![
            (
                "tiny/__init__.py".to_owned(),
                b"from .main import main\n".to_vec(),
            ),
            (
                "tiny/main.py".to_owned(),
                b"def main(): return 0\n".to_vec(),
            ),
            ("tiny/py.typed".to_owned(), Vec::new()),
        ]
    } else {
        // uv rebuilds the package from these sources and generates fresh metadata.
        let fixture = Fixture::load(case);
        let mut files = Vec::new();
        read(&fixture, case.implementation, &runtime, |path, data| {
            if let Some(data) = data
                && path.starts_with("pip/")
            {
                files.push((path.to_owned(), data.to_vec()));
            }
        });
        assert!(!files.is_empty());
        files
    };
    let encode = || {
        runtime.block_on(async {
            let mut output = Cursor::new(Vec::new());
            let mut builder = ZipEncoder::new(&mut output)
                .with_parallelism(jobs.unwrap_or(1))
                .builder();
            let members = files
                .iter()
                .map(|(path, data)| (path.as_str(), data.as_slice(), EntryMetadata::default()));
            if jobs.is_some() {
                builder.add_files(members).await.expect("encode batch");
            } else {
                for (path, data, metadata) in members {
                    builder
                        .add_file(path, data, metadata)
                        .await
                        .expect("encode file");
                }
            }
            builder.finish().await.expect("finish archive");
            output.into_inner()
        })
    };

    bencher
        .counter(ItemsCount::new(files.len()))
        .counter(BytesCount::new(
            files.iter().map(|(_, data)| data.len()).sum::<usize>(),
        ))
        .bench_local(|| {
            black_box(encode());
        });

    let mut archive = SyncZipArchive::new(Cursor::new(encode())).expect("read encoded archive");
    assert_eq!(archive.len(), files.len());
    let mut decoded = Vec::new();
    for (index, (path, data)) in files.iter().enumerate() {
        let mut entry = archive.by_index(index).expect("encoded file");
        assert_eq!(entry.name().expect("file path"), *path);
        decoded.clear();
        entry.read_to_end(&mut decoded).expect("decode file");
        assert_eq!(decoded, *data, "{path}");
    }
}

#[divan::bench(args = encoding_cases(), sample_size = 1, sample_count = 30)]
fn encode_file_backed(bencher: Bencher, case: &Case) {
    bench_encoding(bencher, case, ZipEncoder::new);
}

#[divan::bench(args = encoding_cases(), sample_size = 1, sample_count = 30)]
fn encode_file_backed_level_5(bencher: Bencher, case: &Case) {
    bench_encoding(bencher, case, |file| {
        ZipEncoder::new(file)
            .with_deflate_level(5)
            .expect("valid DEFLATE level")
    });
}

#[divan::bench(args = encoding_cases(), sample_size = 1, sample_count = 30)]
fn encode_file_backed_buffered(bencher: Bencher, case: &Case) {
    bench_encoding(bencher, case, |file| {
        ZipEncoder::new(BufWriter::with_capacity(64 * 1024, file))
    });
}

#[divan::bench(consts = [4, 8], args = encoding_cases(), sample_size = 1, sample_count = 30)]
fn encode_file_backed_parallel<const JOBS: usize>(bencher: Bencher, case: &Case) {
    bench_encoding(bencher, case, |file| {
        ZipEncoder::new(file).with_parallelism(JOBS)
    });
}

#[divan::bench(consts = [4, 8], args = encoding_cases(), sample_size = 1, sample_count = 30)]
fn encode_file_backed_parallel_buffered<const JOBS: usize>(bencher: Bencher, case: &Case) {
    bench_encoding(bencher, case, |file| {
        ZipEncoder::new(BufWriter::with_capacity(64 * 1024, file)).with_parallelism(JOBS)
    });
}

fn bench_encoding<W: AsyncWrite + AsyncSeek + Unpin>(
    bencher: Bencher,
    case: &Case,
    encoder: impl Fn(File) -> ZipEncoder<W>,
) {
    let runtime = runtime();
    let fixture = Fixture::load(case);
    let source = tempdir().expect("temporary wheel source directory");
    extract_wheel(&fixture, case.implementation, source.path(), &runtime);
    // Add the package and dist-info separately to preserve wheel-relative paths.
    let mut roots: Vec<_> = fs::read_dir(source.path())
        .expect("wheel source directory")
        .map(|entry| entry.expect("wheel root").path())
        .collect();
    roots.sort();
    let encode = |path: &Path| {
        runtime.block_on(async {
            let file = File::create(path).await.expect("create wheel");
            let mut builder = encoder(file).builder();
            for root in &roots {
                builder
                    .add_directory_all(root)
                    .await
                    .expect("encode wheel tree");
            }
            builder.finish().await.expect("finish wheel");
        });
    };

    // Recursive traversal also emits directory entries. Check every file by name.
    let check = tempdir().expect("temporary verification directory");
    let path = check.path().join("out.whl");
    encode(&path);
    let mut archive = SyncZipArchive::new(fs::File::open(path).expect("open encoded wheel"))
        .expect("read encoded wheel");
    assert_eq!(
        archive
            .file_names()
            .map(|name| name.expect("encoded wheel path"))
            .filter(|name| !name.ends_with('/'))
            .count(),
        fixture
            .entries
            .iter()
            .filter(|entry| !entry.directory)
            .count()
    );
    let mut data = Vec::new();
    for entry in fixture.entries.iter().filter(|entry| !entry.directory) {
        let mut file = archive.by_name(&entry.path).expect("encoded wheel file");
        if entry.size > 0 {
            assert_eq!(file.compression(), CompressionMethod::Deflated);
        }
        data.clear();
        file.read_to_end(&mut data)
            .expect("read encoded wheel file");
        assert_eq!(data.len() as u64, entry.size, "{}", entry.path);
        assert_eq!(crc32fast::hash(&data), entry.crc, "{}", entry.path);
    }
    drop(archive);
    drop(check);

    bencher
        .counter(ItemsCount::new(fixture.entries.len()))
        .counter(BytesCount::new(fixture.payload_bytes))
        .with_inputs(|| tempdir().expect("temporary wheel output directory"))
        .bench_local_refs(|temp| encode(&temp.path().join("out.whl")));
}

fn main() {
    divan::main();
}
