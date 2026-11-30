use std::ops::Range;

use tokio::io::{AsyncRead, AsyncSeek};

use crate::{
    Budget, CompressionMethod, EntryKind, Error, HostSystem, IndexPolicy, IndexPolicyViolation,
    add,
    constants::{signature, size},
    extra::CentralExtras,
    invalid,
    kind::{ExternalAttributes, UnixFileType},
    policy_violation,
    record::{
        Common, GeneralPurposeFlags, MemberHeader, PayloadFields, RecordReader, SizeField,
        array_at, bytes_at, parse_name,
    },
};

/// A member whose local file entry, extras, and optional data descriptor
/// have been reconciled with the directory and checked for a consistent kind.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// The indexed member.
    pub(super) indexed: &'a IndexedEntry,
    /// The reconciled member state.
    pub(super) resolved: &'a ResolvedMember,
}

impl Entry<'_> {
    /// Returns the member's central directory entry.
    pub fn directory(&self) -> &CentralDirectoryEntry {
        &self.indexed.directory
    }

    /// Returns the member's full byte range, including headers and any descriptor.
    pub fn record_range(&self) -> Range<u64> {
        self.indexed.record_range()
    }

    /// Returns the member's kind, validated during local record resolution.
    ///
    /// This does not decode payloads or apply an extraction policy.
    pub fn kind(&self) -> &EntryKind {
        &self.resolved.kind
    }

    /// Returns the UNIX file type and permission bits from external attributes.
    ///
    /// This is zero for hosts other than UNIX and Darwin.
    pub fn unix_mode(&self) -> u16 {
        self.resolved.unix_mode
    }

    /// Returns the absolute position of the encoded payload.
    pub fn data_offset(&self) -> u64 {
        self.resolved.data_offset
    }

    /// Returns whether a PKWARE UNIX extra field was present in either header.
    ///
    /// A field containing only the timestamp and ownership prefix counts as
    /// present. Any file-type data is available through [`Self::kind`].
    pub fn has_unix_extra(&self) -> bool {
        self.resolved.has_unix_extra
    }
}

#[derive(Debug)]
pub(super) struct ResolvedMember {
    data_offset: u64,
    has_unix_extra: bool,
    kind: EntryKind,
    unix_mode: u16,
}

/// Metadata retained from a member's central directory entry.
#[derive(Debug)]
pub struct CentralDirectoryEntry {
    /// The member's path.
    path: Box<str>,
    /// The extraction version declared by the central directory entry.
    version_needed: u8,
    /// Common (fixed size) metadata in a central directory entry.
    common: Common,
    /// The checked CRC and sizes after resolving ZIP64 sentinels.
    crc32: u32,
    compressed_size: u64,
    size: u64,
    /// An absolute offset to the central directory entry's corresponding
    /// local file entry.
    ///
    /// If the central directory's 32-bit offset is `u32::MAX`, this comes
    /// from the ZIP64 extra field; otherwise it is that offset widened to `u64`.
    ///
    /// Note that our parser is conservative and rejects ZIPs with arbitrary
    /// prefixed content, so this is always the offset from the start of the
    /// source.
    local_offset: u64,
    /// The host-system byte from the "version made by" field.
    host_system: u8,
    /// The central directory entry's raw external file attributes.
    ///
    /// The semantics of this field depend on the system identifier
    /// returned by [`Self::host_system`].
    attributes: u32,
    /// Extra data retained for local/central reconciliation.
    extra: CentralExtras,
    has_zip64: bool,
}

pub(super) enum BufferedEntry {
    Complete(CentralDirectoryEntry, usize),
    /// The number of bytes needed from the start of this record.
    Incomplete(usize),
}

impl CentralDirectoryEntry {
    /// Internal file attribute for length-prefixed records (APPNOTE 4.4.14.2).
    const RECORD_ORIENTED: u16 = 0x0002;

    /// Returns the exact UTF-8 archive path, without filesystem normalization.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the raw compression method selected by the headers.
    pub fn method(&self) -> CompressionMethod {
        self.common.method
    }

    /// Returns the expected CRC-32 of the decoded payload.
    pub fn crc32(&self) -> u32 {
        self.crc32
    }

    /// Returns the decoded payload length.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the encoded payload length, excluding headers and descriptors.
    pub fn compressed_size(&self) -> u64 {
        self.compressed_size
    }

    /// Returns the absolute position of the local header.
    pub fn position(&self) -> u64 {
        self.local_offset
    }

    /// Returns the host-system interpretation of the external attributes.
    ///
    /// Unrecognized identifiers are preserved as [`HostSystem::Unknown`].
    pub fn host_system(&self) -> HostSystem {
        HostSystem::from(self.host_system)
    }

    /// Returns the raw external file attributes, whose meaning depends on the host.
    pub fn external_attributes(&self) -> u32 {
        self.attributes
    }

    /// Returns the extraction version declared by the central directory entry.
    pub fn version_needed(&self) -> u16 {
        u16::from(self.version_needed)
    }

    fn payload_fields(&self) -> PayloadFields {
        PayloadFields {
            crc: self.crc32,
            compressed: self.compressed_size,
            uncompressed: self.size,
        }
    }

    /// Parses one complete record in the read-ahead window. If it straddles
    /// the window, the caller refills it with the requested record length.
    #[inline]
    pub(super) fn parse(
        bytes: &[u8],
        position: u64,
        budget: &mut Budget,
        policy: &IndexPolicy,
    ) -> Result<BufferedEntry, Error> {
        let Some((header, rest)) = bytes.split_first_chunk::<{ size::CENTRAL }>() else {
            return Ok(BufferedEntry::Incomplete(size::CENTRAL));
        };
        if u32::from_le_bytes(array_at::<0, 4, _>(header)) != signature::CENTRAL {
            return Err(invalid(position, "invalid central header signature"));
        }
        let name_length = usize::from(u16::from_le_bytes(array_at::<28, 2, _>(header)));
        if name_length == 0 {
            return Err(invalid(position, "empty filename"));
        }
        let extra_length = usize::from(u16::from_le_bytes(array_at::<30, 2, _>(header)));
        let comment_length = usize::from(u16::from_le_bytes(array_at::<32, 2, _>(header)));
        let length = name_length + extra_length + comment_length;
        let Some(variable) = rest.get(..length) else {
            return Ok(BufferedEntry::Incomplete(size::CENTRAL + length));
        };

        let header_fields =
            MemberHeader::parse(&array_at::<6, { MemberHeader::SIZE }, _>(header), position)?;
        let common = header_fields.common;
        let internal_attributes = u16::from_le_bytes(array_at::<36, 2, _>(header));
        if internal_attributes & Self::RECORD_ORIENTED != 0 {
            return Err(Error::Unsupported {
                position,
                feature: "record-oriented member",
            });
        }
        let offset = u32::from_le_bytes(array_at::<42, 4, _>(header));
        let disk = u16::from_le_bytes(array_at::<34, 2, _>(header));
        let (name, rest) = variable.split_at(name_length);
        let (raw_extra, comment) = rest.split_at(extra_length);
        let path = parse_name(name, common.flags, position, policy.allow_backslashes)?;
        let (extra, payload, local_offset, has_zip64) = CentralExtras::parse(
            raw_extra,
            header_fields,
            (offset, disk),
            path,
            comment,
            policy.extra_fields,
            position,
        )?;
        policy.check_version(
            header_fields.version,
            header_fields.minimum_version(has_zip64),
            position,
        )?;
        if common.method == CompressionMethod::Stored
            && common.flags.contains(GeneralPurposeFlags::DATA_DESCRIPTOR)
            && !policy.allow_stored_data_descriptors
        {
            return Err(policy_violation(
                position,
                IndexPolicyViolation::StoredDataDescriptor,
            ));
        }
        if !policy.allow_empty_deflate_streams && payload.has_empty_deflate_stream() {
            return Err(policy_violation(
                position,
                IndexPolicyViolation::EmptyDeflateStream,
            ));
        }
        policy
            .comments
            .per_member
            .check(comment, Some(common.flags), position)?;
        let payload = payload.fields();
        budget.charge_member(payload.uncompressed)?;
        let entry = Self {
            path: path.into(),
            // MemberHeader::parse reads and checks the low byte of this field.
            version_needed: header_fields.version as u8,
            common,
            crc32: payload.crc,
            compressed_size: payload.compressed,
            size: payload.uncompressed,
            local_offset,
            host_system: header[5],
            attributes: u32::from_le_bytes(array_at::<38, 4, _>(header)),
            extra,
            has_zip64,
        };

        let mode = (entry.attributes >> ExternalAttributes::UNIX_MODE_SHIFT) as u16;
        if UnixFileType::from_mode(mode) == UnixFileType::SymbolicLink
            && entry.host_system() != HostSystem::Unix
            && !policy.allow_ambiguous_symlink_modes
        {
            return Err(policy_violation(
                position,
                IndexPolicyViolation::AmbiguousSymlinkMode,
            ));
        }

        Ok(BufferedEntry::Complete(entry, size::CENTRAL + length))
    }
}

/// An indexed ZIP member and its central directory entry.
///
/// Its directory metadata is available through [`Self::directory`].
/// The member's local records are checked on demand by [`super::Index::entry`]
/// or [`super::Index::validate_all`]. Successful checks are cached by the index
/// and exposed through [`super::Index::resolved`].
#[derive(Debug)]
pub struct IndexedEntry {
    directory: CentralDirectoryEntry,
    /// The exclusive end offset of the span assigned to the local header,
    /// filename, extras, data, and optional data descriptor.
    boundary: u64,
}

impl IndexedEntry {
    /// Returns the member's central directory entry.
    pub fn directory(&self) -> &CentralDirectoryEntry {
        &self.directory
    }

    /// Returns the span assigned to this member by the directory's offsets.
    ///
    /// This range can be prefetched before selection. Its local records have
    /// not necessarily been checked, and it includes headers and any descriptor.
    pub fn record_range(&self) -> Range<u64> {
        self.directory.position()..self.boundary
    }

    #[inline]
    pub(super) fn new(directory: CentralDirectoryEntry, boundary: u64) -> Result<Self, Error> {
        let mut entry = Self {
            directory,
            boundary,
        };
        entry.set_boundary(boundary)?;
        Ok(entry)
    }

    #[inline]
    pub(super) fn set_boundary(&mut self, boundary: u64) -> Result<(), Error> {
        // Even without a local read, the fixed header, filename and payload
        // must fit. Exact coverage and descriptor sizes are checked on access.
        let minimum = add(
            size::LOCAL as u64 + self.directory.path.len() as u64,
            self.directory.compressed_size(),
        )?;
        let minimum = add(
            minimum,
            if self
                .directory
                .common
                .flags
                .contains(GeneralPurposeFlags::DATA_DESCRIPTOR)
            {
                size::DESCRIPTOR as u64
            } else {
                0
            },
        )?;
        if add(self.directory.position(), minimum)? > boundary {
            return Err(invalid(
                self.directory.position(),
                "member cannot fit before the next record",
            ));
        }

        self.boundary = boundary;
        Ok(())
    }

    /// Read and validate an indexed entry's local header, filename, extras, and optional descriptor
    /// against its corresponding central directory entry.
    pub(super) async fn read_local<R: AsyncRead + AsyncSeek + Unpin>(
        &self,
        reader: &mut RecordReader<'_, R>,
        budget: &mut Budget,
        policy: &IndexPolicy,
    ) -> Result<ResolvedMember, Error> {
        let directory = &self.directory;
        let boundary = self.boundary;
        let position = directory.local_offset;
        let window = reader.read_window(position, size::LOCAL, boundary).await?;
        let (header, variable) = window
            .split_first_chunk::<{ size::LOCAL }>()
            .ok_or_else(|| invalid(position, "truncated local header"))?;
        if u32::from_le_bytes(array_at::<0, 4, _>(header)) != signature::LOCAL {
            return Err(invalid(position, "invalid local header signature"));
        }

        let header_fields =
            MemberHeader::parse(&array_at::<4, { MemberHeader::SIZE }, _>(header), position)?;
        let name_length = usize::from(u16::from_le_bytes(array_at::<26, 2, _>(header)));
        let extra_length = usize::from(u16::from_le_bytes(array_at::<28, 2, _>(header)));
        budget.charge_metadata((size::LOCAL + name_length + extra_length) as u64)?;

        let variable_length = name_length + extra_length;
        let variable = if let Some(bytes) = variable.get(..variable_length) {
            bytes
        } else {
            &reader
                .read_window(position + size::LOCAL as u64, variable_length, boundary)
                .await?[..variable_length]
        };

        // Equal bytes inherit the directory's UTF-8 and filename validation.
        // Header agreement below also requires identical encoding flags.
        if &variable[..name_length] != directory.path.as_bytes() {
            return Err(invalid(position, "local and central filenames disagree"));
        }
        let (fields, zip64, unix_data) = directory.extra.resolve_local(
            &variable[name_length..],
            header_fields,
            &directory.path,
            policy.extra_fields,
            policy.allow_redundant_zip64_sizes,
            position,
        )?;
        if header_fields.common != directory.common {
            return Err(invalid(position, "local and central headers disagree"));
        }

        let has_descriptor = directory
            .common
            .flags
            .contains(GeneralPurposeFlags::DATA_DESCRIPTOR);
        if has_descriptor {
            if fields != PayloadFields::default() {
                return Err(invalid(
                    position,
                    "descriptor member has nonzero local CRC or sizes",
                ));
            }
        } else if fields != directory.payload_fields() {
            return Err(invalid(position, "local and central CRC or sizes disagree"));
        }

        let data_offset = add(position, size::LOCAL as u64 + variable.len() as u64)?;
        let data_end = add(data_offset, directory.compressed_size())?;
        if data_end > boundary {
            return Err(invalid(position, "payload overlaps the next record"));
        }

        if has_descriptor {
            // Either header can require the ZIP64 descriptor widths.
            self.check_descriptor(reader, data_end, zip64 || directory.has_zip64)
                .await?;
        } else if data_end != boundary {
            return Err(invalid(data_end, "unaccounted bytes after payload"));
        }

        let attributes =
            ExternalAttributes::new(directory.host_system(), directory.external_attributes());
        let resolved = ResolvedMember {
            data_offset,
            has_unix_extra: unix_data.is_some(),
            kind: EntryKind::resolve(directory, unix_data, &attributes)?,
            unix_mode: attributes.unix_mode,
        };
        let minimum = resolved.kind.minimum_version();
        policy.check_version(directory.version_needed(), minimum, position)?;
        // Both local sizes use sentinels or neither does. A redundant pair
        // or a central-only ZIP64 offset does not raise the local minimum.
        let local_minimum =
            header_fields.minimum_version(header_fields.payload.uncompressed == SizeField::Zip64);
        policy.check_version(header_fields.version, minimum.max(local_minimum), position)?;
        Ok(resolved)
    }

    /// Validate a data descriptor after a member's compressed contents.
    ///
    /// The data descriptor supplies a local entry's sizes and CRC32 when
    /// the local header leaves them as placeholders (and the general purpose
    /// flag indicates that a descriptor follows the contents).
    async fn check_descriptor<R: AsyncRead + AsyncSeek + Unpin>(
        &self,
        reader: &mut RecordReader<'_, R>,
        position: u64,
        zip64: bool,
    ) -> Result<(), Error> {
        let directory = &self.directory;
        let unsigned_length = if zip64 {
            size::ZIP64_DESCRIPTOR as u64
        } else {
            size::DESCRIPTOR as u64
        };
        let length = self.boundary - position;
        if length != unsigned_length && length != unsigned_length + size::SIGNATURE as u64 {
            return Err(invalid(position, "invalid data descriptor length"));
        }

        let mut bytes = [0; size::SIGNATURE + size::ZIP64_DESCRIPTOR];
        reader
            .read_at(position, &mut bytes[..length as usize], self.boundary)
            .await?;

        // Length disambiguates a signature-less descriptor whose CRC is itself
        // 0x08074b50. Never search for a descriptor inside compressed data.
        let offset = if length == unsigned_length + size::SIGNATURE as u64 {
            if u32::from_le_bytes(array_at::<0, 4, _>(&bytes)) != signature::DESCRIPTOR {
                return Err(invalid(position, "invalid data descriptor signature"));
            }

            size::SIGNATURE
        } else {
            0
        };

        let crc = u32::from_le_bytes(bytes_at(&bytes, offset, position)?);
        let (compressed, uncompressed) = if zip64 {
            (
                u64::from_le_bytes(bytes_at(&bytes, offset + 4, position)?),
                u64::from_le_bytes(bytes_at(&bytes, offset + 12, position)?),
            )
        } else {
            (
                u64::from(u32::from_le_bytes(bytes_at(&bytes, offset + 4, position)?)),
                u64::from(u32::from_le_bytes(bytes_at(&bytes, offset + 8, position)?)),
            )
        };
        let fields = PayloadFields {
            crc,
            compressed,
            uncompressed,
        };
        if fields != directory.payload_fields() {
            return Err(invalid(
                position,
                "data descriptor disagrees with central header",
            ));
        }

        Ok(())
    }
}
