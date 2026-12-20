//! Sequential directory tables with inline variable-length filenames.
//!
//! [`VarNameDirSpec`] describes variable-stride directory tables whose entries
//! combine fixed-width `offset` and `size` integer fields with an inline
//! NUL-terminated or length-prefixed filename in a configurable field order,
//! with optional post-entry alignment.
//!
//! Use [`iter_var_name_dir`] for zero-allocation fallible iteration or
//! [`parse_var_name_dir`] to collect all entries together with the exact
//! consumed byte extent.

use crate::prelude::*;

use core::iter::FusedIterator;

use formatkit_core::{checked_align_up_multiple, Endian};

use crate::spec::{read_int_at, try_push, IntWidth, LayoutError};

/// Encoding of the inline variable-length filename within each directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarNameEncoding {
    /// NUL-terminated byte string containing at most `max_len` bytes before the `0x00` byte.
    NulTerminated {
        /// Maximum permitted name length in bytes, excluding the NUL terminator.
        max_len: usize,
    },
    /// Length-prefixed byte string preceded by an unsigned integer length field.
    LengthPrefixed {
        /// Bit width of the unsigned length prefix.
        width: IntWidth,
        /// Byte order of the unsigned length prefix.
        endian: Endian,
        /// Maximum permitted name length in bytes.
        max_len: usize,
    },
}

/// Ordering of the `offset`, `size`, and `name` fields within each directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarNameEntryOrder {
    /// Fixed `offset`, then fixed `size`, then variable-length `name`.
    OffsetSizeName,
    /// Fixed `size`, then fixed `offset`, then variable-length `name`.
    SizeOffsetName,
    /// Variable-length `name`, then fixed `offset`, then fixed `size`.
    NameOffsetSize,
}

/// `const`-constructible declarative specification for a sequential variable-length
/// filename directory table.
///
/// # Example
/// ```
/// use formatkit_core::Endian;
/// use formatkit_layout::{
///     parse_var_name_dir, IntWidth, VarNameDirSpec, VarNameEncoding, VarNameEntryOrder,
/// };
///
/// let spec = VarNameDirSpec::new(
///     Endian::Big,
///     IntWidth::U32,
///     IntWidth::U32,
///     VarNameEntryOrder::OffsetSizeName,
///     VarNameEncoding::NulTerminated { max_len: 64 },
///     16,
/// )
/// .with_count(2);
///
/// let mut table = Vec::new();
/// // Entry 0: offset=0x100, size=0x20, name="dir/a.bin\0"
/// table.extend_from_slice(&0x100u32.to_be_bytes());
/// table.extend_from_slice(&0x20u32.to_be_bytes());
/// table.extend_from_slice(b"dir/a.bin\0");
/// // Entry 1: offset=0x120, size=0x40, name="b.txt\0"
/// table.extend_from_slice(&0x120u32.to_be_bytes());
/// table.extend_from_slice(&0x40u32.to_be_bytes());
/// table.extend_from_slice(b"b.txt\0");
/// let expected_consumed = table.len();
/// // Trailing payload bytes after the directory are untouched when `count` is set.
/// table.extend_from_slice(&[0xAA; 16]);
///
/// let (entries, consumed) = parse_var_name_dir(&table, spec).unwrap();
/// assert_eq!(consumed, expected_consumed);
/// assert_eq!(entries.len(), 2);
/// assert_eq!(entries[0].offset, 0x100);
/// assert_eq!(entries[0].size, 0x20);
/// assert_eq!(entries[0].name_str(), Some("dir/a.bin"));
/// assert_eq!(entries[1].offset, 0x120);
/// assert_eq!(entries[1].size, 0x40);
/// assert_eq!(entries[1].name_str(), Some("b.txt"));
/// ```
#[doc(alias = "variable-stride directory")]
#[doc(alias = "inline filename table")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarNameDirSpec {
    /// Byte order of the fixed `offset` and `size` integer fields.
    pub endian: Endian,
    /// Bit width of the `offset` integer field.
    pub offset_width: IntWidth,
    /// Bit width of the `size` integer field.
    pub size_width: IntWidth,
    /// Ordering of `offset`, `size`, and `name` within each entry.
    pub order: VarNameEntryOrder,
    /// Encoding of the inline variable-length filename.
    pub name_encoding: VarNameEncoding,
    /// Byte alignment (`>= 1`, default `1`) applied after each entry.
    pub entry_alignment: usize,
    /// Expected entry count (`Some(n)`), or `None` to scan sequentially until the end of the slice.
    pub count: Option<usize>,
    /// Maximum number of entries permitted before returning [`LayoutError::MaxEntriesExceeded`].
    pub max_entries: usize,
}

impl VarNameDirSpec {
    /// Construct a [`VarNameDirSpec`] with `entry_alignment: 1` and `count: None`.
    #[must_use]
    pub const fn new(
        endian: Endian,
        offset_width: IntWidth,
        size_width: IntWidth,
        order: VarNameEntryOrder,
        name_encoding: VarNameEncoding,
        max_entries: usize,
    ) -> Self {
        Self {
            endian,
            offset_width,
            size_width,
            order,
            name_encoding,
            entry_alignment: 1,
            count: None,
            max_entries,
        }
    }

    /// Set [`VarNameDirSpec::endian`].
    #[must_use]
    pub const fn with_endian(mut self, endian: Endian) -> Self {
        self.endian = endian;
        self
    }

    /// Set [`VarNameDirSpec::offset_width`].
    #[must_use]
    pub const fn with_offset_width(mut self, offset_width: IntWidth) -> Self {
        self.offset_width = offset_width;
        self
    }

    /// Set [`VarNameDirSpec::size_width`].
    #[must_use]
    pub const fn with_size_width(mut self, size_width: IntWidth) -> Self {
        self.size_width = size_width;
        self
    }

    /// Set [`VarNameDirSpec::order`].
    #[must_use]
    pub const fn with_order(mut self, order: VarNameEntryOrder) -> Self {
        self.order = order;
        self
    }

    /// Set [`VarNameDirSpec::name_encoding`].
    #[must_use]
    pub const fn with_name_encoding(mut self, name_encoding: VarNameEncoding) -> Self {
        self.name_encoding = name_encoding;
        self
    }

    /// Set [`VarNameDirSpec::entry_alignment`].
    #[must_use]
    pub const fn with_entry_alignment(mut self, entry_alignment: usize) -> Self {
        self.entry_alignment = entry_alignment;
        self
    }

    /// Set [`VarNameDirSpec::count`] to `Some(count)`.
    #[must_use]
    pub const fn with_count(mut self, count: usize) -> Self {
        self.count = Some(count);
        self
    }

    /// Set [`VarNameDirSpec::count`] to `count`.
    #[must_use]
    pub const fn with_count_opt(mut self, count: Option<usize>) -> Self {
        self.count = count;
        self
    }

    /// Set [`VarNameDirSpec::max_entries`].
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }
}

/// One decoded entry from a sequential variable-length filename directory table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarNameDirEntry<'a> {
    /// Zero-based entry index.
    pub index: usize,
    /// Decoded entry offset field.
    pub offset: u64,
    /// Decoded entry size field.
    pub size: u64,
    /// Raw name bytes (excluding the NUL terminator or length prefix).
    pub name_bytes: &'a [u8],
    /// Inclusive byte offset where this entry starts within the input slice.
    pub entry_start: usize,
    /// Exclusive byte offset where this entry ends within the input slice
    /// (including any NUL terminator, length prefix, and trailing entry alignment).
    pub entry_end: usize,
}

impl<'a> VarNameDirEntry<'a> {
    /// Interpret [`Self::name_bytes`] as UTF-8, returning `None` if it is not valid UTF-8.
    #[must_use]
    pub fn name_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.name_bytes).ok()
    }
}

/// Zero-allocation fallible iterator over entries in a sequential variable-length
/// filename directory table.
#[derive(Debug, Clone)]
pub struct VarNameDirIter<'a> {
    data: &'a [u8],
    spec: VarNameDirSpec,
    cursor: usize,
    emitted: usize,
    finished: bool,
}

impl VarNameDirIter<'_> {
    /// Return the exact number of bytes consumed from the start of the input slice so far.
    #[must_use]
    pub const fn consumed_bytes(&self) -> usize {
        self.cursor
    }
}

fn validate_spec(spec: VarNameDirSpec) -> Result<(), LayoutError> {
    if spec.entry_alignment == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "entry_alignment",
            reason: "must be nonzero",
        });
    }
    if let Some(count) = spec.count {
        if count > spec.max_entries {
            return Err(LayoutError::MaxEntriesExceeded {
                max: spec.max_entries,
            });
        }
    }
    Ok(())
}

fn read_var_name(
    data: &[u8],
    pos: usize,
    encoding: VarNameEncoding,
    index: usize,
) -> Result<(&[u8], usize), LayoutError> {
    match encoding {
        VarNameEncoding::NulTerminated { max_len } => {
            let Some(remaining) = data.get(pos..) else {
                return Err(LayoutError::Truncated {
                    offset: pos,
                    needed: 1,
                    available: 0,
                });
            };
            if remaining.is_empty() {
                return Err(LayoutError::Truncated {
                    offset: pos,
                    needed: 1,
                    available: 0,
                });
            }
            let scan_limit = max_len.saturating_add(1).min(remaining.len());
            if let Some(nul_idx) = remaining[..scan_limit].iter().position(|&b| b == 0) {
                let next_pos = pos
                    .checked_add(nul_idx)
                    .and_then(|p| p.checked_add(1))
                    .ok_or(LayoutError::Overflow {
                        what: "var_name_end",
                    })?;
                Ok((&remaining[..nul_idx], next_pos))
            } else if remaining.len() > max_len {
                Err(LayoutError::InvalidName { index })
            } else {
                Err(LayoutError::Truncated {
                    offset: pos,
                    needed: remaining.len().saturating_add(1),
                    available: remaining.len(),
                })
            }
        }
        VarNameEncoding::LengthPrefixed {
            width,
            endian,
            max_len,
        } => {
            let raw_len = read_int_at(data, pos, width, endian)?;
            let name_start = pos
                .checked_add(width.byte_len())
                .ok_or(LayoutError::Overflow {
                    what: "var_name_start",
                })?;
            let name_len =
                usize::try_from(raw_len).map_err(|_| LayoutError::InvalidName { index })?;
            if name_len > max_len {
                return Err(LayoutError::InvalidName { index });
            }
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(LayoutError::Overflow {
                    what: "var_name_end",
                })?;
            let Some(name_bytes) = data.get(name_start..name_end) else {
                return Err(LayoutError::Truncated {
                    offset: name_start,
                    needed: name_len,
                    available: data.len().saturating_sub(name_start),
                });
            };
            Ok((name_bytes, name_end))
        }
    }
}

fn read_entry<'a>(
    data: &'a [u8],
    cursor: usize,
    spec: VarNameDirSpec,
    index: usize,
) -> Result<VarNameDirEntry<'a>, LayoutError> {
    let entry_start = cursor;
    let (offset, size, name_bytes, raw_end) =
        match spec.order {
            VarNameEntryOrder::OffsetSizeName => {
                let offset = read_int_at(data, cursor, spec.offset_width, spec.endian)?;
                let pos = cursor.checked_add(spec.offset_width.byte_len()).ok_or(
                    LayoutError::Overflow {
                        what: "var_dir_field_end",
                    },
                )?;
                let size = read_int_at(data, pos, spec.size_width, spec.endian)?;
                let pos =
                    pos.checked_add(spec.size_width.byte_len())
                        .ok_or(LayoutError::Overflow {
                            what: "var_dir_field_end",
                        })?;
                let (name_bytes, raw_end) = read_var_name(data, pos, spec.name_encoding, index)?;
                (offset, size, name_bytes, raw_end)
            }
            VarNameEntryOrder::SizeOffsetName => {
                let size = read_int_at(data, cursor, spec.size_width, spec.endian)?;
                let pos = cursor.checked_add(spec.size_width.byte_len()).ok_or(
                    LayoutError::Overflow {
                        what: "var_dir_field_end",
                    },
                )?;
                let offset = read_int_at(data, pos, spec.offset_width, spec.endian)?;
                let pos =
                    pos.checked_add(spec.offset_width.byte_len())
                        .ok_or(LayoutError::Overflow {
                            what: "var_dir_field_end",
                        })?;
                let (name_bytes, raw_end) = read_var_name(data, pos, spec.name_encoding, index)?;
                (offset, size, name_bytes, raw_end)
            }
            VarNameEntryOrder::NameOffsetSize => {
                let (name_bytes, pos) = read_var_name(data, cursor, spec.name_encoding, index)?;
                let offset = read_int_at(data, pos, spec.offset_width, spec.endian)?;
                let pos =
                    pos.checked_add(spec.offset_width.byte_len())
                        .ok_or(LayoutError::Overflow {
                            what: "var_dir_field_end",
                        })?;
                let size = read_int_at(data, pos, spec.size_width, spec.endian)?;
                let raw_end =
                    pos.checked_add(spec.size_width.byte_len())
                        .ok_or(LayoutError::Overflow {
                            what: "var_dir_field_end",
                        })?;
                (offset, size, name_bytes, raw_end)
            }
        };

    let entry_end = if spec.entry_alignment <= 1 {
        raw_end
    } else {
        let aligned = checked_align_up_multiple(raw_end, spec.entry_alignment).ok_or(
            LayoutError::Overflow {
                what: "var_dir_entry_alignment",
            },
        )?;
        if aligned <= data.len() {
            aligned
        } else if raw_end == data.len() {
            raw_end
        } else {
            return Err(LayoutError::Truncated {
                offset: raw_end,
                needed: aligned - raw_end,
                available: data.len() - raw_end,
            });
        }
    };

    Ok(VarNameDirEntry {
        index,
        offset,
        size,
        name_bytes,
        entry_start,
        entry_end,
    })
}

/// Create a zero-allocation fallible iterator over a sequential variable-length
/// filename directory table in `data`.
///
/// Validates `spec` upfront (rejecting `entry_alignment == 0` with
/// [`LayoutError::InvalidSpec`] and `count > max_entries` with
/// [`LayoutError::MaxEntriesExceeded`]).
pub fn iter_var_name_dir<'a>(
    data: &'a [u8],
    spec: VarNameDirSpec,
) -> Result<VarNameDirIter<'a>, LayoutError> {
    validate_spec(spec)?;
    Ok(VarNameDirIter {
        data,
        spec,
        cursor: 0,
        emitted: 0,
        finished: false,
    })
}

impl<'a> Iterator for VarNameDirIter<'a> {
    type Item = Result<VarNameDirEntry<'a>, LayoutError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        if let Some(target) = self.spec.count {
            if self.emitted >= target {
                self.finished = true;
                return None;
            }
        } else if self.cursor >= self.data.len() {
            self.finished = true;
            return None;
        }

        if self.emitted >= self.spec.max_entries {
            self.finished = true;
            return Some(Err(LayoutError::MaxEntriesExceeded {
                max: self.spec.max_entries,
            }));
        }

        let index = self.emitted;
        match read_entry(self.data, self.cursor, self.spec, index) {
            Ok(entry) => {
                self.cursor = entry.entry_end;
                self.emitted += 1;
                Some(Ok(entry))
            }
            Err(err) => {
                self.finished = true;
                Some(Err(err))
            }
        }
    }
}

impl FusedIterator for VarNameDirIter<'_> {}

/// Parse all entries of a sequential variable-length filename directory table in `data`,
/// returning the collected entries and the exact consumed byte extent.
pub fn parse_var_name_dir<'a>(
    data: &'a [u8],
    spec: VarNameDirSpec,
) -> Result<(Vec<VarNameDirEntry<'a>>, usize), LayoutError> {
    let mut iter = iter_var_name_dir(data, spec)?;
    let mut entries = Vec::new();
    for item in &mut iter {
        try_push(&mut entries, item?)?;
    }
    Ok((entries, iter.consumed_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_int(buf: &mut Vec<u8>, value: u64, width: IntWidth, endian: Endian) {
        match (width, endian) {
            (IntWidth::U8, _) => buf.push(value as u8),
            (IntWidth::U16, Endian::Little) => buf.extend_from_slice(&(value as u16).to_le_bytes()),
            (IntWidth::U16, Endian::Big) => buf.extend_from_slice(&(value as u16).to_be_bytes()),
            (IntWidth::U24, Endian::Little) => {
                buf.push((value & 0xFF) as u8);
                buf.push(((value >> 8) & 0xFF) as u8);
                buf.push(((value >> 16) & 0xFF) as u8);
            }
            (IntWidth::U24, Endian::Big) => {
                buf.push(((value >> 16) & 0xFF) as u8);
                buf.push(((value >> 8) & 0xFF) as u8);
                buf.push((value & 0xFF) as u8);
            }
            (IntWidth::U32, Endian::Little) => buf.extend_from_slice(&(value as u32).to_le_bytes()),
            (IntWidth::U32, Endian::Big) => buf.extend_from_slice(&(value as u32).to_be_bytes()),
            (IntWidth::U64, Endian::Little) => buf.extend_from_slice(&value.to_le_bytes()),
            (IntWidth::U64, Endian::Big) => buf.extend_from_slice(&value.to_be_bytes()),
        }
    }

    fn build_table(spec: VarNameDirSpec, items: &[(u64, u64, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        for &(offset, size, name) in items {
            let push_name = |out: &mut Vec<u8>| match spec.name_encoding {
                VarNameEncoding::NulTerminated { .. } => {
                    out.extend_from_slice(name);
                    out.push(0);
                }
                VarNameEncoding::LengthPrefixed { width, endian, .. } => {
                    push_int(out, name.len() as u64, width, endian);
                    out.extend_from_slice(name);
                }
            };
            match spec.order {
                VarNameEntryOrder::OffsetSizeName => {
                    push_int(&mut buf, offset, spec.offset_width, spec.endian);
                    push_int(&mut buf, size, spec.size_width, spec.endian);
                    push_name(&mut buf);
                }
                VarNameEntryOrder::SizeOffsetName => {
                    push_int(&mut buf, size, spec.size_width, spec.endian);
                    push_int(&mut buf, offset, spec.offset_width, spec.endian);
                    push_name(&mut buf);
                }
                VarNameEntryOrder::NameOffsetSize => {
                    push_name(&mut buf);
                    push_int(&mut buf, offset, spec.offset_width, spec.endian);
                    push_int(&mut buf, size, spec.size_width, spec.endian);
                }
            }
            if spec.entry_alignment > 1 {
                let rem = buf.len() % spec.entry_alignment;
                if rem != 0 {
                    buf.resize(buf.len() + (spec.entry_alignment - rem), 0);
                }
            }
        }
        buf
    }

    #[test]
    fn offset_size_name_nul_terminated_counted_with_trailing_payload() {
        let spec = VarNameDirSpec::new(
            Endian::Big,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 32 },
            10,
        )
        .with_count(2);

        let items: &[(u64, u64, &[u8])] = &[
            (0x1000, 0x250, b"data/alpha.bin"),
            (0x1250, 0x80, b"beta.txt"),
        ];
        let mut data = build_table(spec, items);
        let dir_len = data.len();
        data.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

        let (entries, consumed) = parse_var_name_dir(&data, spec).unwrap();
        assert_eq!(consumed, dir_len);
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].offset, 0x1000);
        assert_eq!(entries[0].size, 0x250);
        assert_eq!(entries[0].name_str(), Some("data/alpha.bin"));
        assert_eq!(entries[0].entry_start, 0);
        assert_eq!(entries[0].entry_end, 4 + 4 + 14 + 1);

        assert_eq!(entries[1].index, 1);
        assert_eq!(entries[1].offset, 0x1250);
        assert_eq!(entries[1].size, 0x80);
        assert_eq!(entries[1].name_str(), Some("beta.txt"));
        assert_eq!(entries[1].entry_start, entries[0].entry_end);
        assert_eq!(entries[1].entry_end, dir_len);
    }

    #[test]
    fn size_offset_name_length_prefixed_uncounted() {
        let spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U64,
            IntWidth::U32,
            VarNameEntryOrder::SizeOffsetName,
            VarNameEncoding::LengthPrefixed {
                width: IntWidth::U16,
                endian: Endian::Little,
                max_len: 64,
            },
            16,
        );

        let items: &[(u64, u64, &[u8])] = &[
            (0x0000_0001_0000_0010, 512, b"first.dat"),
            (0x0000_0001_0000_0210, 0, b""),
            (0x0000_0001_0000_0210, 1024, b"sub/third.raw"),
        ];
        let data = build_table(spec, items);

        let (entries, consumed) = parse_var_name_dir(&data, spec).unwrap();
        assert_eq!(consumed, data.len());
        assert_eq!(entries.len(), 3);
        for (i, &(offset, size, name)) in items.iter().enumerate() {
            assert_eq!(entries[i].index, i);
            assert_eq!(entries[i].offset, offset);
            assert_eq!(entries[i].size, size);
            assert_eq!(entries[i].name_bytes, name);
        }
    }

    #[test]
    fn name_offset_size_with_alignment_4_and_non_utf8_name() {
        let spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::NameOffsetSize,
            VarNameEncoding::NulTerminated { max_len: 16 },
            8,
        )
        .with_entry_alignment(4);

        let items: &[(u64, u64, &[u8])] = &[
            (100, 20, b"a"),          // 2 + 4 + 4 = 10 -> aligned to 12
            (200, 40, &[0xFF, 0xFE]), // 3 + 4 + 4 = 11 -> aligned to 12 (end 24)
            (300, 60, b"exact3"),     // 7 + 4 + 4 = 15 -> aligned to 16 (end 40)
        ];
        let data = build_table(spec, items);
        assert_eq!(data.len(), 40);

        let (entries, consumed) = parse_var_name_dir(&data, spec).unwrap();
        assert_eq!(consumed, 40);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].entry_start, 0);
        assert_eq!(entries[0].entry_end, 12);
        assert_eq!(entries[0].name_str(), Some("a"));

        assert_eq!(entries[1].entry_start, 12);
        assert_eq!(entries[1].entry_end, 24);
        assert_eq!(entries[1].name_bytes, &[0xFF, 0xFE]);
        assert_eq!(entries[1].name_str(), None);

        assert_eq!(entries[2].entry_start, 24);
        assert_eq!(entries[2].entry_end, 40);
        assert_eq!(entries[2].offset, 300);
        assert_eq!(entries[2].size, 60);
    }

    #[test]
    fn alignment_4_allows_unpadded_final_entry_at_exact_eof_and_rejects_partial_pad() {
        let spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 16 },
            8,
        )
        .with_entry_alignment(4);

        // 4 + 4 + 2 ("x\0") = 10 bytes raw; 4-byte aligned = 12 bytes.
        let mut raw = Vec::new();
        raw.extend_from_slice(&10u32.to_le_bytes());
        raw.extend_from_slice(&20u32.to_le_bytes());
        raw.extend_from_slice(b"x\0");
        assert_eq!(raw.len(), 10);

        let (entries, consumed) = parse_var_name_dir(&raw, spec).unwrap();
        assert_eq!(consumed, 10);
        assert_eq!(entries[0].entry_end, 10);

        // Adding only 1 of the 2 alignment pad bytes is a truncation error.
        let mut partial = raw.clone();
        partial.push(0);
        assert!(matches!(
            parse_var_name_dir(&partial, spec),
            Err(LayoutError::Truncated {
                offset: 10,
                needed: 2,
                available: 1
            })
        ));
    }

    #[test]
    fn empty_table_counted_and_uncounted() {
        let uncounted = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 16 },
            4,
        );
        let (entries, consumed) = parse_var_name_dir(&[], uncounted).unwrap();
        assert!(entries.is_empty());
        assert_eq!(consumed, 0);

        let counted_zero = uncounted.with_count(0);
        let (entries, consumed) = parse_var_name_dir(&[1, 2, 3], counted_zero).unwrap();
        assert!(entries.is_empty());
        assert_eq!(consumed, 0);
    }

    #[test]
    fn invalid_spec_zero_alignment() {
        let spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 16 },
            4,
        )
        .with_entry_alignment(0);

        assert_eq!(
            iter_var_name_dir(&[], spec).unwrap_err(),
            LayoutError::InvalidSpec {
                field: "entry_alignment",
                reason: "must be nonzero",
            }
        );
    }

    #[test]
    fn error_missing_nul_terminator_and_truncated_fields() {
        let spec = VarNameDirSpec::new(
            Endian::Big,
            IntWidth::U32,
            IntWidth::U32,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 16 },
            4,
        );

        // Missing NUL terminator before EOF (within max_len).
        let mut missing_nul = Vec::new();
        missing_nul.extend_from_slice(&1u32.to_be_bytes());
        missing_nul.extend_from_slice(&2u32.to_be_bytes());
        missing_nul.extend_from_slice(b"no_nul");
        assert!(matches!(
            parse_var_name_dir(&missing_nul, spec),
            Err(LayoutError::Truncated { offset: 8, .. })
        ));

        // Truncated numeric field.
        assert!(matches!(
            parse_var_name_dir(&[0, 1, 2], spec),
            Err(LayoutError::Truncated {
                offset: 0,
                needed: 4,
                available: 3
            })
        ));

        // Truncated length-prefixed name payload.
        let lp_spec = spec.with_name_encoding(VarNameEncoding::LengthPrefixed {
            width: IntWidth::U8,
            endian: Endian::Little,
            max_len: 16,
        });
        let mut trunc_lp = Vec::new();
        trunc_lp.extend_from_slice(&1u32.to_be_bytes());
        trunc_lp.extend_from_slice(&2u32.to_be_bytes());
        trunc_lp.push(5); // claims 5 bytes
        trunc_lp.extend_from_slice(b"abc"); // only 3 available
        assert_eq!(
            parse_var_name_dir(&trunc_lp, lp_spec),
            Err(LayoutError::Truncated {
                offset: 9,
                needed: 5,
                available: 3
            })
        );
    }

    #[test]
    fn error_exceeded_max_len_nul_and_length_prefixed() {
        // NUL-terminated exceeding max_len = 3.
        let nul_spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U16,
            IntWidth::U16,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 3 },
            4,
        );
        let ok_data = build_table(nul_spec, &[(1, 2, b"abc")]);
        assert_eq!(parse_var_name_dir(&ok_data, nul_spec).unwrap().0.len(), 1);

        let too_long_data = build_table(nul_spec, &[(1, 2, b"abcd")]);
        assert_eq!(
            parse_var_name_dir(&too_long_data, nul_spec),
            Err(LayoutError::InvalidName { index: 0 })
        );

        // Length-prefixed exceeding max_len = 3.
        let lp_spec = nul_spec.with_name_encoding(VarNameEncoding::LengthPrefixed {
            width: IntWidth::U8,
            endian: Endian::Little,
            max_len: 3,
        });
        let ok_lp = build_table(lp_spec, &[(1, 2, b"abc")]);
        assert_eq!(parse_var_name_dir(&ok_lp, lp_spec).unwrap().0.len(), 1);

        let bad_lp = build_table(lp_spec, &[(1, 2, b"abcd")]);
        assert_eq!(
            parse_var_name_dir(&bad_lp, lp_spec),
            Err(LayoutError::InvalidName { index: 0 })
        );
    }

    #[test]
    fn error_exceeded_max_entries_counted_and_uncounted() {
        let base_spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U16,
            IntWidth::U16,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 8 },
            2,
        );
        let data = build_table(base_spec, &[(1, 2, b"a"), (3, 4, b"b"), (5, 6, b"c")]);

        // Uncounted scan hits max_entries on the 3rd entry.
        assert_eq!(
            parse_var_name_dir(&data, base_spec),
            Err(LayoutError::MaxEntriesExceeded { max: 2 })
        );

        // Counted spec rejects count > max_entries upfront.
        let counted_spec = base_spec.with_count(3);
        assert_eq!(
            iter_var_name_dir(&data, counted_spec).unwrap_err(),
            LayoutError::MaxEntriesExceeded { max: 2 }
        );
    }

    #[test]
    fn iterator_is_fused_and_reports_consumed_bytes() {
        let spec = VarNameDirSpec::new(
            Endian::Little,
            IntWidth::U16,
            IntWidth::U16,
            VarNameEntryOrder::OffsetSizeName,
            VarNameEncoding::NulTerminated { max_len: 8 },
            4,
        )
        .with_count(2);
        let data = build_table(spec, &[(10, 20, b"one"), (30, 40, b"two")]);

        let mut iter = iter_var_name_dir(&data, spec).unwrap();
        assert_eq!(iter.consumed_bytes(), 0);
        let first = iter.next().unwrap().unwrap();
        assert_eq!(iter.consumed_bytes(), first.entry_end);
        let second = iter.next().unwrap().unwrap();
        assert_eq!(iter.consumed_bytes(), second.entry_end);
        assert!(iter.next().is_none());
        assert!(iter.next().is_none());
        assert_eq!(iter.consumed_bytes(), data.len());
    }
}
