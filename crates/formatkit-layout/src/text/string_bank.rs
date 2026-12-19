//! Declarative reader and symmetric packer for aligned or fixed-stride NUL-terminated string banks.
//!
//! [`AlignedStringBankSpec`] describes contiguous banks of NUL-terminated byte strings
//! laid out with either power-of-two/arbitrary record alignment (e.g. 1, 2, or 4 bytes)
//! or fixed-width slots, with configurable byte validation, termination rules, and exact
//! consumed-extent tracking.

use crate::prelude::*;

use alloc::collections::BTreeMap;
use core::ops::Range;

use formatkit_core::{checked_align_up_multiple, Error as CoreError, Result as CoreResult};

use crate::spec::{try_push, LayoutError, PackPolicy};

/// Physical record layout of entries in an [`AlignedStringBankSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringBankLayout {
    /// Each NUL-terminated string is followed by alignment padding so the next entry
    /// starts at a multiple of `alignment` bytes relative to [`AlignedStringBankSpec::start_offset`]
    /// (must be `>= 1`; e.g. `1`, `2`, or `4`).
    Aligned {
        /// Byte alignment step between consecutive string entries (`>= 1`).
        alignment: usize,
    },
    /// Every entry occupies a fixed `stride`-byte slot (`>= 1`).
    FixedStride {
        /// Fixed byte stride of each string slot (`>= 1`).
        stride: usize,
    },
}

/// Byte-level character validation applied to each decoded or packed string entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StringBankEncoding {
    /// Accept any non-NUL byte sequence (`0x01..=0xFF`, default).
    #[default]
    RawBytes,
    /// Require every byte to be non-NUL ASCII (`0x01..=0x7F`).
    Ascii,
    /// Require every byte to be printable ASCII (`0x20..=0x7E`).
    PrintableAscii,
    /// Require every byte to be printable ASCII (`0x20..=0x7E`) or ASCII whitespace
    /// (`\t`, `\n`, `\r`).
    PrintableAsciiWithWhitespace,
}

impl StringBankEncoding {
    /// Return `true` if every byte in `bytes` satisfies this encoding rule.
    #[must_use]
    pub fn is_valid(self, bytes: &[u8]) -> bool {
        match self {
            Self::RawBytes => !bytes.contains(&0),
            Self::Ascii => bytes.iter().all(|&b| (0x01..=0x7F).contains(&b)),
            Self::PrintableAscii => bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)),
            Self::PrintableAsciiWithWhitespace => bytes
                .iter()
                .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')),
        }
    }
}

/// Rule determining where a string bank terminates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StringBankTermination {
    /// Read entries until the end of the input slice (default).
    #[default]
    Eof,
    /// Read an exact number of entries.
    Counted(usize),
    /// Stop cleanly upon encountering an empty entry (a leading NUL byte / double-NUL),
    /// consuming the empty terminator entry (and its alignment/slot).
    EmptyEntry,
    /// Stop cleanly upon encountering an entry that fails [`AlignedStringBankSpec::encoding`]
    /// validation or lacks a required NUL terminator, without consuming the invalid entry.
    StopOnInvalid,
}

/// `const`-constructible declarative specification for an aligned or fixed-stride
/// NUL-terminated string bank.
///
/// # Example
/// ```
/// use formatkit_layout::{
///     pack_aligned_string_bank, parse_aligned_string_bank, AlignedStringBankSpec, PackPolicy,
///     StringBankEncoding, StringBankTermination,
/// };
///
/// const SPEC: AlignedStringBankSpec = AlignedStringBankSpec::aligned(0, 4, 32)
///     .with_encoding(StringBankEncoding::PrintableAscii)
///     .with_termination(StringBankTermination::EmptyEntry);
///
/// let entries: &[&[u8]] = &[b"MENU", b"PLAY", b"EXIT"];
/// let packed = pack_aligned_string_bank(&SPEC, &PackPolicy::TIGHT, &[], entries).unwrap();
/// let parsed = parse_aligned_string_bank(&packed, &SPEC).unwrap();
/// assert_eq!(parsed.entries.len(), 3);
/// assert_eq!(parsed.entries[0].as_str(), Some("MENU"));
/// assert_eq!(parsed.entries[1].as_str(), Some("PLAY"));
/// assert_eq!(parsed.entries[2].as_str(), Some("EXIT"));
/// assert_eq!(parsed.consumed_end, packed.len());
/// ```
#[doc(alias = "string bank")]
#[doc(alias = "string pool")]
#[doc(alias = "aligned strings")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlignedStringBankSpec {
    /// Byte offset where the first string entry begins.
    pub start_offset: usize,
    /// Record layout (aligned variable-length or fixed-stride slots).
    pub layout: StringBankLayout,
    /// Byte validation applied to each entry (default [`StringBankEncoding::RawBytes`]).
    pub encoding: StringBankEncoding,
    /// Rule determining where the bank terminates (default [`StringBankTermination::Eof`]).
    pub termination: StringBankTermination,
    /// Maximum number of string entries accepted before returning [`LayoutError::MaxEntriesExceeded`].
    pub max_entries: usize,
    /// Optional maximum byte length of any single string excluding its NUL terminator
    /// (`0` means no per-entry byte cap beyond the carrier slice or fixed stride).
    pub max_entry_len: usize,
    /// Whether every entry must be NUL-terminated (default `true`).
    /// For [`StringBankLayout::FixedStride`], setting this to `false` permits full-stride
    /// entries with no NUL byte.
    pub require_nul: bool,
    /// Padding byte written after each entry's NUL terminator up to the next aligned
    /// boundary or end of fixed slot (default `0x00`).
    pub pad_byte: u8,
    /// Whether the final entry's aligned extent is included in `consumed_end` and packed output
    /// under [`StringBankLayout::Aligned`] (default `true`).
    pub align_final_entry: bool,
}

impl AlignedStringBankSpec {
    /// Construct an [`AlignedStringBankSpec`] with [`StringBankLayout::Aligned`] and sensible
    /// defaults (`encoding: RawBytes`, `termination: Eof`, `max_entry_len: 0`,
    /// `require_nul: true`, `pad_byte: 0x00`, `align_final_entry: true`).
    #[must_use]
    pub const fn aligned(start_offset: usize, alignment: usize, max_entries: usize) -> Self {
        Self {
            start_offset,
            layout: StringBankLayout::Aligned { alignment },
            encoding: StringBankEncoding::RawBytes,
            termination: StringBankTermination::Eof,
            max_entries,
            max_entry_len: 0,
            require_nul: true,
            pad_byte: 0,
            align_final_entry: true,
        }
    }

    /// Construct an [`AlignedStringBankSpec`] with [`StringBankLayout::FixedStride`] and sensible
    /// defaults (`encoding: RawBytes`, `termination: Eof`, `max_entry_len: 0`,
    /// `require_nul: true`, `pad_byte: 0x00`, `align_final_entry: true`).
    #[must_use]
    pub const fn fixed_stride(start_offset: usize, stride: usize, max_entries: usize) -> Self {
        Self {
            start_offset,
            layout: StringBankLayout::FixedStride { stride },
            encoding: StringBankEncoding::RawBytes,
            termination: StringBankTermination::Eof,
            max_entries,
            max_entry_len: 0,
            require_nul: true,
            pad_byte: 0,
            align_final_entry: true,
        }
    }

    /// Set [`AlignedStringBankSpec::encoding`].
    #[must_use]
    pub const fn with_encoding(mut self, encoding: StringBankEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// Set [`AlignedStringBankSpec::termination`].
    #[must_use]
    pub const fn with_termination(mut self, termination: StringBankTermination) -> Self {
        self.termination = termination;
        self
    }

    /// Set [`AlignedStringBankSpec::max_entry_len`].
    #[must_use]
    pub const fn with_max_entry_len(mut self, max_entry_len: usize) -> Self {
        self.max_entry_len = max_entry_len;
        self
    }

    /// Set [`AlignedStringBankSpec::require_nul`].
    #[must_use]
    pub const fn with_require_nul(mut self, require_nul: bool) -> Self {
        self.require_nul = require_nul;
        self
    }

    /// Set [`AlignedStringBankSpec::pad_byte`].
    #[must_use]
    pub const fn with_pad_byte(mut self, pad_byte: u8) -> Self {
        self.pad_byte = pad_byte;
        self
    }

    /// Set [`AlignedStringBankSpec::align_final_entry`].
    #[must_use]
    pub const fn with_align_final_entry(mut self, align: bool) -> Self {
        self.align_final_entry = align;
        self
    }

    /// Set [`AlignedStringBankSpec::start_offset`].
    #[must_use]
    pub const fn with_start_offset(mut self, start_offset: usize) -> Self {
        self.start_offset = start_offset;
        self
    }

    /// Set [`AlignedStringBankSpec::layout`].
    #[must_use]
    pub const fn with_layout(mut self, layout: StringBankLayout) -> Self {
        self.layout = layout;
        self
    }

    /// Set [`AlignedStringBankSpec::max_entries`].
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }
}

/// One validated string entry decoded from an [`AlignedStringBankSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringBankEntry {
    /// Zero-based entry index in the string bank.
    pub index: usize,
    /// Byte offset where this entry starts within the input slice.
    pub offset: usize,
    /// Byte length of the string payload (excluding NUL and alignment padding).
    pub len: usize,
    /// Decoded raw string bytes (excluding NUL and alignment padding).
    pub bytes: Vec<u8>,
}

impl StringBankEntry {
    /// Return the checked half-open byte range of this entry's raw string bytes.
    #[must_use]
    pub const fn range(&self) -> Option<Range<usize>> {
        match self.offset.checked_add(self.len) {
            Some(end) => Some(self.offset..end),
            None => None,
        }
    }

    /// Borrow this entry's bytes as UTF-8, if valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.bytes).ok()
    }
}

/// Decoded string bank entries and exact consumed byte extent returned by
/// [`parse_aligned_string_bank`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringBankResult {
    /// Decoded string entries in order.
    pub entries: Vec<StringBankEntry>,
    /// Exclusive byte offset immediately after the last consumed entry (or terminator).
    pub consumed_end: usize,
}

fn validate_string_bank_spec(spec: &AlignedStringBankSpec) -> Result<(), LayoutError> {
    match spec.layout {
        StringBankLayout::Aligned { alignment } => {
            if alignment == 0 {
                return Err(LayoutError::InvalidSpec {
                    field: "alignment",
                    reason: "must be nonzero",
                });
            }
            if !spec.require_nul {
                return Err(LayoutError::InvalidSpec {
                    field: "require_nul",
                    reason: "Aligned layout requires NUL termination",
                });
            }
        }
        StringBankLayout::FixedStride { stride } => {
            if stride == 0 {
                return Err(LayoutError::InvalidSpec {
                    field: "stride",
                    reason: "must be nonzero",
                });
            }
        }
    }
    Ok(())
}

fn align_relative(pos: usize, start_offset: usize, alignment: usize) -> Result<usize, LayoutError> {
    if alignment <= 1 {
        return Ok(pos);
    }
    let rel = pos.checked_sub(start_offset).ok_or(LayoutError::Overflow {
        what: "string_bank_alignment",
    })?;
    let aligned_rel = checked_align_up_multiple(rel, alignment).ok_or(LayoutError::Overflow {
        what: "string_bank_alignment",
    })?;
    start_offset
        .checked_add(aligned_rel)
        .ok_or(LayoutError::Overflow {
            what: "string_bank_alignment",
        })
}

/// Parse an aligned or fixed-stride NUL-terminated string bank according to `spec`.
pub fn parse_aligned_string_bank(
    data: &[u8],
    spec: &AlignedStringBankSpec,
) -> Result<StringBankResult, LayoutError> {
    validate_string_bank_spec(spec)?;
    if spec.start_offset > data.len() {
        return Err(LayoutError::Truncated {
            offset: spec.start_offset,
            needed: 0,
            available: 0,
        });
    }

    let mut entries = Vec::new();
    let mut pos = spec.start_offset;

    let target_count = match spec.termination {
        StringBankTermination::Counted(n) => {
            if n > spec.max_entries {
                return Err(LayoutError::MaxEntriesExceeded {
                    max: spec.max_entries,
                });
            }
            Some(n)
        }
        StringBankTermination::Eof
        | StringBankTermination::EmptyEntry
        | StringBankTermination::StopOnInvalid => None,
    };

    loop {
        if let Some(target) = target_count {
            if entries.len() >= target {
                break;
            }
        }
        if pos >= data.len() {
            if let Some(target) = target_count {
                if entries.len() < target {
                    return Err(LayoutError::Truncated {
                        offset: pos,
                        needed: 1,
                        available: 0,
                    });
                }
            }
            break;
        }

        let index = entries.len();
        let (raw_slice, next_pos) = match spec.layout {
            StringBankLayout::Aligned { alignment } => {
                let tail = &data[pos..];
                let scan_limit = if spec.max_entry_len > 0 {
                    tail.len().min(spec.max_entry_len.saturating_add(1))
                } else {
                    tail.len()
                };
                let Some(nul_rel) = tail[..scan_limit].iter().position(|&b| b == 0) else {
                    if spec.termination == StringBankTermination::StopOnInvalid {
                        break;
                    }
                    return Err(LayoutError::InvalidName { index });
                };
                if spec.max_entry_len > 0 && nul_rel > spec.max_entry_len {
                    if spec.termination == StringBankTermination::StopOnInvalid {
                        break;
                    }
                    return Err(LayoutError::InvalidName { index });
                }
                let after_nul = pos
                    .checked_add(nul_rel)
                    .and_then(|v| v.checked_add(1))
                    .ok_or(LayoutError::Overflow {
                        what: "string_bank_end",
                    })?;
                let aligned_next = align_relative(after_nul, spec.start_offset, alignment)?;
                let next_pos = if aligned_next <= data.len() {
                    aligned_next
                } else if !spec.align_final_entry && after_nul == data.len() {
                    after_nul
                } else if spec.termination == StringBankTermination::StopOnInvalid {
                    break;
                } else {
                    return Err(LayoutError::Truncated {
                        offset: after_nul,
                        needed: aligned_next - after_nul,
                        available: data.len() - after_nul,
                    });
                };
                (&tail[..nul_rel], next_pos)
            }
            StringBankLayout::FixedStride { stride } => {
                let slot_end = pos.checked_add(stride).ok_or(LayoutError::Overflow {
                    what: "string_bank_slot_end",
                })?;
                if slot_end > data.len() {
                    if spec.termination == StringBankTermination::StopOnInvalid {
                        break;
                    }
                    return Err(LayoutError::Truncated {
                        offset: pos,
                        needed: stride,
                        available: data.len() - pos,
                    });
                }
                let slot = &data[pos..slot_end];
                let nul_rel = match slot.iter().position(|&b| b == 0) {
                    Some(p) => p,
                    None if !spec.require_nul => stride,
                    None => {
                        if spec.termination == StringBankTermination::StopOnInvalid {
                            break;
                        }
                        return Err(LayoutError::InvalidName { index });
                    }
                };
                if spec.max_entry_len > 0 && nul_rel > spec.max_entry_len {
                    if spec.termination == StringBankTermination::StopOnInvalid {
                        break;
                    }
                    return Err(LayoutError::InvalidName { index });
                }
                (&slot[..nul_rel], slot_end)
            }
        };

        if spec.termination == StringBankTermination::EmptyEntry && raw_slice.is_empty() {
            pos = next_pos;
            break;
        }

        if !spec.encoding.is_valid(raw_slice) {
            if spec.termination == StringBankTermination::StopOnInvalid {
                break;
            }
            return Err(LayoutError::InvalidName { index });
        }

        if entries.len() >= spec.max_entries {
            return Err(LayoutError::MaxEntriesExceeded {
                max: spec.max_entries,
            });
        }

        let mut owned = Vec::new();
        owned
            .try_reserve_exact(raw_slice.len())
            .map_err(|_| LayoutError::AllocationFailed {
                requested: raw_slice.len(),
            })?;
        owned.extend_from_slice(raw_slice);

        try_push(
            &mut entries,
            StringBankEntry {
                index,
                offset: pos,
                len: raw_slice.len(),
                bytes: owned,
            },
        )?;
        pos = next_pos;
    }

    Ok(StringBankResult {
        entries,
        consumed_end: pos,
    })
}

/// Serialize `entries` into an aligned or fixed-stride string bank conforming to `spec` and `policy`.
pub fn pack_aligned_string_bank(
    spec: &AlignedStringBankSpec,
    policy: &PackPolicy,
    header_prefix: &[u8],
    entries: &[&[u8]],
) -> Result<Vec<u8>, LayoutError> {
    validate_string_bank_spec(spec)?;
    policy.validate()?;

    if entries.len() > spec.max_entries {
        return Err(LayoutError::MaxEntriesExceeded {
            max: spec.max_entries,
        });
    }
    if let StringBankTermination::Counted(expected) = spec.termination {
        if entries.len() != expected {
            return Err(LayoutError::InvalidInput {
                index: entries.len(),
                reason: "entries length does not match StringBankTermination::Counted",
            });
        }
    }
    if header_prefix.len() > spec.start_offset {
        return Err(LayoutError::InvalidInput {
            index: 0,
            reason: "header_prefix exceeds start_offset",
        });
    }

    let mut out = Vec::new();
    out.try_reserve(spec.start_offset)
        .map_err(|_| LayoutError::AllocationFailed {
            requested: spec.start_offset,
        })?;
    out.extend_from_slice(header_prefix);
    out.resize(spec.start_offset, policy.prefix_fill_byte);

    let has_empty_terminator = spec.termination == StringBankTermination::EmptyEntry;

    for (index, &entry) in entries.iter().enumerate() {
        if has_empty_terminator && entry.is_empty() {
            return Err(LayoutError::InvalidInput {
                index,
                reason: "empty entry collides with StringBankTermination::EmptyEntry",
            });
        }
        if spec.max_entry_len > 0 && entry.len() > spec.max_entry_len {
            return Err(LayoutError::InvalidName { index });
        }
        if !spec.encoding.is_valid(entry) {
            return Err(LayoutError::InvalidName { index });
        }

        match spec.layout {
            StringBankLayout::Aligned { alignment } => {
                let with_nul = entry.len().checked_add(1).ok_or(LayoutError::Overflow {
                    what: "string_bank_entry",
                })?;
                out.try_reserve(with_nul)
                    .map_err(|_| LayoutError::AllocationFailed {
                        requested: out.len().saturating_add(with_nul),
                    })?;
                out.extend_from_slice(entry);
                out.push(0);

                let needs_align =
                    index + 1 < entries.len() || has_empty_terminator || spec.align_final_entry;
                if needs_align && alignment > 1 {
                    let aligned = align_relative(out.len(), spec.start_offset, alignment)?;
                    let pad = aligned.saturating_sub(out.len());
                    out.try_reserve(pad)
                        .map_err(|_| LayoutError::AllocationFailed { requested: aligned })?;
                    out.resize(aligned, spec.pad_byte);
                }
            }
            StringBankLayout::FixedStride { stride } => {
                let max_bytes = if spec.require_nul {
                    stride.saturating_sub(1)
                } else {
                    stride
                };
                if entry.len() > max_bytes {
                    return Err(LayoutError::InvalidName { index });
                }
                out.try_reserve(stride)
                    .map_err(|_| LayoutError::AllocationFailed {
                        requested: out.len().saturating_add(stride),
                    })?;
                let slot_start = out.len();
                out.extend_from_slice(entry);
                if entry.len() < stride {
                    out.push(0);
                    let slot_end = slot_start
                        .checked_add(stride)
                        .ok_or(LayoutError::Overflow {
                            what: "string_bank_slot_end",
                        })?;
                    out.resize(slot_end, spec.pad_byte);
                }
            }
        }
    }

    if has_empty_terminator {
        match spec.layout {
            StringBankLayout::Aligned { alignment } => {
                out.try_reserve(1)
                    .map_err(|_| LayoutError::AllocationFailed {
                        requested: out.len().saturating_add(1),
                    })?;
                out.push(0);
                if spec.align_final_entry && alignment > 1 {
                    let aligned = align_relative(out.len(), spec.start_offset, alignment)?;
                    let pad = aligned.saturating_sub(out.len());
                    out.try_reserve(pad)
                        .map_err(|_| LayoutError::AllocationFailed { requested: aligned })?;
                    out.resize(aligned, spec.pad_byte);
                }
            }
            StringBankLayout::FixedStride { stride } => {
                let new_len = out.len().checked_add(stride).ok_or(LayoutError::Overflow {
                    what: "string_bank_terminator",
                })?;
                out.try_reserve(stride)
                    .map_err(|_| LayoutError::AllocationFailed { requested: new_len })?;
                out.push(0);
                out.resize(new_len, spec.pad_byte);
            }
        }
    }

    Ok(out)
}

/// One delimiter-terminated byte record split from a raw string bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminatedRecord<'a> {
    /// Zero-based record index within the bank.
    pub index: usize,
    /// Byte offset of this record in the input slice.
    pub offset: usize,
    /// Total byte length of the slot including trailing terminator(s).
    pub len: usize,
    /// Maximum content bytes fitting in place without shifting subsequent records.
    pub max_bytes: usize,
    /// Number of consecutive `terminator` occurrences following `raw_bytes`.
    pub terminator_count: usize,
    /// Raw content bytes preceding the trailing terminator(s).
    pub raw_bytes: &'a [u8],
}

/// Replacement strategy for [`splice_terminated_records`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StringSpliceMode {
    /// Patch edited records in place, enforcing `max_bytes` and preserving every
    /// original record slot boundary.
    #[default]
    InPlace,
    /// Reassemble all records sequentially with their original trailing terminator
    /// counts (no per-record `max_bytes` cap).
    Sequential {
        /// When `true` and output is shorter than input, fill the reclaimed tail
        /// up to `bytes.len()` with `terminator`.
        preserve_len: bool,
    },
    /// Pack all records back-to-back with a single `terminator` per terminated
    /// record and return updated [`SplicedRecordSpan`] offsets/lengths.
    Repack,
}

/// Padding strategy for shorter replacements under [`StringSpliceMode::InPlace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StringRecordPad {
    /// Write one `terminator` immediately after the content and repeat
    /// `terminator` bytes to fill the remaining slot bytes (default).
    #[default]
    Terminator,
    /// Write `byte` padding between the content and the trailing `terminator`.
    Byte(u8),
}

/// One indexed content replacement passed to [`splice_terminated_records`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringRecordPatch<'a> {
    /// Zero-based index of the record to replace.
    pub index: usize,
    /// Replacement content bytes (excluding the trailing terminator).
    pub bytes: &'a [u8],
    /// Optional per-record padding override for [`StringSpliceMode::InPlace`].
    pub pad: Option<StringRecordPad>,
}

/// Placed byte offset and content length of a single record after splicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplicedRecordSpan {
    /// Zero-based record index.
    pub index: usize,
    /// Byte offset of this record in [`SplicedStringBank::bytes`].
    pub offset: usize,
    /// Content byte length (excluding trailing terminators).
    pub len: usize,
}

/// Result of [`splice_terminated_records`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplicedStringBank {
    /// Spliced raw byte bank.
    pub bytes: Vec<u8>,
    /// Final offset and length of every record in `bytes`, ordered by `index`.
    pub spans: Vec<SplicedRecordSpan>,
}

/// Return `true` if `content` contains `terminator`, or if `content + terminator`
/// matches `terminator` starting strictly before `content.len()` (prefix fusion).
fn contains_terminator_with_suffix(content: &[u8], terminator: &[u8]) -> bool {
    let tlen = terminator.len();
    if content.windows(tlen).any(|w| w == terminator) {
        return true;
    }
    let max_k = content.len().min(tlen.saturating_sub(1));
    for k in 1..=max_k {
        if content[content.len() - k..] == terminator[..k]
            && terminator[..tlen - k] == terminator[k..]
        {
            return true;
        }
    }
    false
}

fn try_extend_slice(buf: &mut Vec<u8>, slice: &[u8]) -> Result<(), LayoutError> {
    buf.try_reserve(slice.len())
        .map_err(|_| LayoutError::AllocationFailed {
            requested: buf.len().saturating_add(slice.len()),
        })?;
    buf.extend_from_slice(slice);
    Ok(())
}

fn try_push_byte_repeat(buf: &mut Vec<u8>, count: usize, byte: u8) -> Result<(), LayoutError> {
    buf.try_reserve(count)
        .map_err(|_| LayoutError::AllocationFailed {
            requested: buf.len().saturating_add(count),
        })?;
    buf.resize(buf.len() + count, byte);
    Ok(())
}

fn fill_repeating(buf: &mut Vec<u8>, target_len: usize, pattern: &[u8]) -> Result<(), LayoutError> {
    if buf.len() >= target_len || pattern.is_empty() {
        return Ok(());
    }
    let rem = target_len - buf.len();
    buf.try_reserve(rem)
        .map_err(|_| LayoutError::AllocationFailed {
            requested: target_len,
        })?;
    for i in 0..rem {
        buf.push(pattern[i % pattern.len()]);
    }
    Ok(())
}

/// Split `bytes` into consecutive records delimited by an arbitrary non-empty
/// `terminator` byte sequence (1, 2, or more bytes).
pub fn split_terminated_records<'a>(
    bytes: &'a [u8],
    terminator: &[u8],
) -> Result<Vec<TerminatedRecord<'a>>, LayoutError> {
    if terminator.is_empty() {
        return Err(LayoutError::InvalidSpec {
            field: "terminator",
            reason: "record terminator must be non-empty",
        });
    }
    let tlen = terminator.len();
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let start = pos;
        while pos < bytes.len() && !bytes[pos..].starts_with(terminator) {
            pos += 1;
        }
        let content_end = pos;
        let mut terminator_count = 0usize;
        while bytes[pos..].starts_with(terminator) {
            pos += tlen;
            terminator_count += 1;
        }
        let content_len = content_end - start;
        let max_bytes = if terminator_count > 0 {
            content_len + (terminator_count - 1) * tlen
        } else {
            content_len
        };
        records
            .try_reserve(1)
            .map_err(|_| LayoutError::AllocationFailed {
                requested: records.len().saturating_add(1),
            })?;
        records.push(TerminatedRecord {
            index: records.len(),
            offset: start,
            len: pos - start,
            max_bytes,
            terminator_count,
            raw_bytes: &bytes[start..content_end],
        });
    }
    Ok(records)
}

/// Splice byte-level `patches` into a `terminator`-delimited `bytes` bank under
/// `mode`, returning the spliced buffer and every record's resulting offset/length.
pub fn splice_terminated_records(
    bytes: &[u8],
    terminator: &[u8],
    mode: StringSpliceMode,
    default_pad: StringRecordPad,
    patches: &[StringRecordPatch<'_>],
) -> Result<SplicedStringBank, LayoutError> {
    let orig_records = split_terminated_records(bytes, terminator)?;
    let mut by_index: BTreeMap<usize, &StringRecordPatch<'_>> = BTreeMap::new();
    for patch in patches {
        if patch.index >= orig_records.len() {
            return Err(LayoutError::OutOfBounds {
                index: patch.index,
                offset: patch.index as u64,
                size: 1,
                data_len: orig_records.len() as u64,
            });
        }
        if contains_terminator_with_suffix(patch.bytes, terminator) {
            return Err(LayoutError::InvalidInput {
                index: patch.index,
                reason: "replacement bytes contain or fuse with record terminator sequence",
            });
        }
        if by_index.insert(patch.index, patch).is_some() {
            return Err(LayoutError::InvalidInput {
                index: patch.index,
                reason: "duplicate string record patch index",
            });
        }
    }

    let mut out = Vec::new();
    out.try_reserve(bytes.len())
        .map_err(|_| LayoutError::AllocationFailed {
            requested: bytes.len(),
        })?;
    let mut spans = Vec::new();
    spans
        .try_reserve_exact(orig_records.len())
        .map_err(|_| LayoutError::AllocationFailed {
            requested: orig_records.len(),
        })?;

    match mode {
        StringSpliceMode::InPlace => {
            for rec in &orig_records {
                let start = out.len();
                let Some(patch) = by_index.get(&rec.index) else {
                    try_extend_slice(&mut out, &bytes[rec.offset..rec.offset + rec.len])?;
                    spans.push(SplicedRecordSpan {
                        index: rec.index,
                        offset: start,
                        len: rec.raw_bytes.len(),
                    });
                    continue;
                };
                if patch.bytes.len() > rec.max_bytes {
                    return Err(LayoutError::SizeMismatch {
                        index: rec.index,
                        expected: rec.max_bytes as u64,
                        actual: patch.bytes.len() as u64,
                    });
                }
                let pad_len = rec.max_bytes - patch.bytes.len();
                let slot_target = start + rec.len;
                let pad_mode = patch.pad.unwrap_or(default_pad);
                if matches!(pad_mode, StringRecordPad::Terminator)
                    && !pad_len.is_multiple_of(terminator.len())
                {
                    return Err(LayoutError::InvalidInput {
                        index: rec.index,
                        reason: "terminator padding length is not a multiple of terminator length",
                    });
                }
                try_extend_slice(&mut out, patch.bytes)?;
                match pad_mode {
                    StringRecordPad::Byte(b) => {
                        try_push_byte_repeat(&mut out, pad_len, b)?;
                        if rec.terminator_count > 0 {
                            try_extend_slice(&mut out, terminator)?;
                        }
                    }
                    StringRecordPad::Terminator => {
                        if rec.terminator_count > 0 {
                            try_extend_slice(&mut out, terminator)?;
                        }
                        fill_repeating(&mut out, slot_target, terminator)?;
                    }
                }
                spans.push(SplicedRecordSpan {
                    index: rec.index,
                    offset: start,
                    len: patch.bytes.len(),
                });
            }
        }
        StringSpliceMode::Sequential { preserve_len } => {
            for rec in &orig_records {
                let start = out.len();
                let content = by_index.get(&rec.index).map_or(rec.raw_bytes, |p| p.bytes);
                try_extend_slice(&mut out, content)?;
                for _ in 0..rec.terminator_count {
                    try_extend_slice(&mut out, terminator)?;
                }
                spans.push(SplicedRecordSpan {
                    index: rec.index,
                    offset: start,
                    len: content.len(),
                });
            }
            if preserve_len && out.len() < bytes.len() {
                let tail_len = bytes.len() - out.len();
                if !tail_len.is_multiple_of(terminator.len()) {
                    return Err(LayoutError::InvalidInput {
                        index: orig_records.len().saturating_sub(1),
                        reason: "preserved tail length is not a multiple of terminator length",
                    });
                }
                fill_repeating(&mut out, bytes.len(), terminator)?;
            }
        }
        StringSpliceMode::Repack => {
            for rec in &orig_records {
                let start = out.len();
                let content = by_index.get(&rec.index).map_or(rec.raw_bytes, |p| p.bytes);
                try_extend_slice(&mut out, content)?;
                if rec.terminator_count > 0 {
                    try_extend_slice(&mut out, terminator)?;
                }
                spans.push(SplicedRecordSpan {
                    index: rec.index,
                    offset: start,
                    len: content.len(),
                });
            }
        }
    }

    Ok(SplicedStringBank { bytes: out, spans })
}

/// Deduplicating NUL-terminated string-blob builder.
///
/// Each unique non-NUL byte sequence passed to [`Self::intern`] is appended
/// once with a trailing `0x00` terminator, and its starting byte offset (`u32`)
/// is returned and reused on subsequent calls with identical bytes.
///
/// # Examples
///
/// ```
/// use formatkit_layout::StringPool;
///
/// let mut pool = StringPool::new();
/// let a = pool.intern(b"alpha").unwrap();
/// let b = pool.intern(b"beta").unwrap();
/// let a2 = pool.intern(b"alpha").unwrap();
/// assert_eq!(a, 0);
/// assert_eq!(b, 6);
/// assert_eq!(a2, a);
/// assert_eq!(pool.len(), 2);
/// assert_eq!(pool.into_bytes(), b"alpha\0beta\0");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringPool {
    buf: Vec<u8>,
    offsets: BTreeMap<Vec<u8>, u32>,
    max_bytes: usize,
}

impl Default for StringPool {
    fn default() -> Self {
        Self::new()
    }
}

impl StringPool {
    /// Construct an empty [`StringPool`] bounded only by `u32::MAX` bytes.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bytes(u32::MAX as usize)
    }

    /// Construct an empty [`StringPool`] that rejects insertions growing the
    /// serialized blob beyond `max_bytes` (clamped at `u32::MAX`).
    #[must_use]
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            offsets: BTreeMap::new(),
            max_bytes: max_bytes.min(u32::MAX as usize),
        }
    }

    /// Intern `bytes` as a NUL-terminated string, returning its `u32` byte
    /// offset within the pool.
    ///
    /// Rejects inputs containing embedded `0x00` bytes and insertions that
    /// would exceed [`Self::with_max_bytes`] or `u32::MAX`.
    pub fn intern(&mut self, bytes: &[u8]) -> CoreResult<u32> {
        if bytes.contains(&0) {
            return Err(CoreError::Malformed(
                "string pool entry contains embedded NUL byte".into(),
            ));
        }
        if let Some(&offset) = self.offsets.get(bytes) {
            return Ok(offset);
        }

        let offset = u32::try_from(self.buf.len()).map_err(|_| CoreError::ResourceLimit {
            resource: "string pool offset",
            requested: self.buf.len() as u64,
            limit: u64::from(u32::MAX),
        })?;

        let new_len = self
            .buf
            .len()
            .checked_add(bytes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(CoreError::ResourceLimit {
                resource: "string pool bytes",
                requested: u64::MAX,
                limit: self.max_bytes as u64,
            })?;

        if new_len > self.max_bytes {
            return Err(CoreError::ResourceLimit {
                resource: "string pool bytes",
                requested: new_len as u64,
                limit: self.max_bytes as u64,
            });
        }

        self.buf.reserve(bytes.len() + 1);
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
        self.offsets.insert(bytes.to_vec(), offset);
        Ok(offset)
    }

    /// Return the number of unique strings currently interned in the pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    /// Return `true` when no strings have been interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Return the current serialized byte length of the pool (including NUL
    /// terminators).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.buf.len()
    }

    /// Borrow the serialized NUL-terminated string blob.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Consume the pool and return the serialized NUL-terminated string blob.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_4byte_aligned_printable_ascii_with_empty_terminator() {
        const SPEC: AlignedStringBankSpec = AlignedStringBankSpec::aligned(4, 4, 16)
            .with_encoding(StringBankEncoding::PrintableAscii)
            .with_termination(StringBankTermination::EmptyEntry);

        let entries: &[&[u8]] = &[b"START", b"OPTIONS", b"QUIT"];
        let packed = pack_aligned_string_bank(&SPEC, &PackPolicy::TIGHT, b"STRB", entries).unwrap();
        // 4-byte prefix + "START\0\0\0" (8) + "OPTIONS\0" (8) + "QUIT\0\0\0\0" (8) + "\0\0\0\0" (4) = 32
        assert_eq!(packed.len(), 32);

        let mut with_tail = packed.clone();
        with_tail.extend_from_slice(b"OPAQUE_TAIL_BYTES");
        let parsed = parse_aligned_string_bank(&with_tail, &SPEC).unwrap();
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].as_str(), Some("START"));
        assert_eq!(parsed.entries[0].offset, 4);
        assert_eq!(parsed.entries[1].as_str(), Some("OPTIONS"));
        assert_eq!(parsed.entries[1].offset, 12);
        assert_eq!(parsed.entries[2].as_str(), Some("QUIT"));
        assert_eq!(parsed.entries[2].offset, 20);
        assert_eq!(parsed.consumed_end, 32);
        assert_eq!(&with_tail[parsed.consumed_end..], b"OPAQUE_TAIL_BYTES");
    }

    #[test]
    fn round_trips_1byte_and_2byte_aligned_banks() {
        const SPEC_1: AlignedStringBankSpec = AlignedStringBankSpec::aligned(0, 1, 8)
            .with_encoding(StringBankEncoding::Ascii)
            .with_termination(StringBankTermination::Eof);
        let packed1 =
            pack_aligned_string_bank(&SPEC_1, &PackPolicy::TIGHT, &[], &[b"a", b"bc"]).unwrap();
        assert_eq!(packed1, b"a\0bc\0");
        let parsed1 = parse_aligned_string_bank(&packed1, &SPEC_1).unwrap();
        assert_eq!(parsed1.entries.len(), 2);
        assert_eq!(parsed1.consumed_end, 5);

        const SPEC_2: AlignedStringBankSpec = AlignedStringBankSpec::aligned(0, 2, 8)
            .with_encoding(StringBankEncoding::PrintableAscii)
            .with_termination(StringBankTermination::Counted(2))
            .with_pad_byte(0xFF);
        let packed2 =
            pack_aligned_string_bank(&SPEC_2, &PackPolicy::TIGHT, &[], &[b"ab", b"c"]).unwrap();
        assert_eq!(packed2, b"ab\0\xFFc\0");
        let parsed2 = parse_aligned_string_bank(&packed2, &SPEC_2).unwrap();
        assert_eq!(parsed2.entries.len(), 2);
        assert_eq!(parsed2.entries[0].as_str(), Some("ab"));
        assert_eq!(parsed2.entries[1].as_str(), Some("c"));
        assert_eq!(parsed2.consumed_end, 6);
    }

    #[test]
    fn round_trips_fixed_stride_with_and_without_required_nul() {
        const SPEC_NUL: AlignedStringBankSpec = AlignedStringBankSpec::fixed_stride(0, 8, 8)
            .with_encoding(StringBankEncoding::PrintableAscii)
            .with_termination(StringBankTermination::Eof);
        let packed =
            pack_aligned_string_bank(&SPEC_NUL, &PackPolicy::TIGHT, &[], &[b"alpha", b"beta"])
                .unwrap();
        assert_eq!(packed.len(), 16);
        let parsed = parse_aligned_string_bank(&packed, &SPEC_NUL).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].as_str(), Some("alpha"));
        assert_eq!(parsed.entries[1].as_str(), Some("beta"));
        assert_eq!(parsed.consumed_end, 16);

        const SPEC_FULL: AlignedStringBankSpec = AlignedStringBankSpec::fixed_stride(0, 4, 8)
            .with_encoding(StringBankEncoding::PrintableAscii)
            .with_require_nul(false);
        let packed_full =
            pack_aligned_string_bank(&SPEC_FULL, &PackPolicy::TIGHT, &[], &[b"ABCD", b"XY"])
                .unwrap();
        assert_eq!(packed_full, b"ABCDXY\0\0");
        let parsed_full = parse_aligned_string_bank(&packed_full, &SPEC_FULL).unwrap();
        assert_eq!(parsed_full.entries[0].as_str(), Some("ABCD"));
        assert_eq!(parsed_full.entries[1].as_str(), Some("XY"));
        assert_eq!(parsed_full.consumed_end, 8);
    }

    #[test]
    fn stop_on_invalid_halts_cleanly_before_binary_tail() {
        const SPEC: AlignedStringBankSpec = AlignedStringBankSpec::aligned(0, 4, 16)
            .with_encoding(StringBankEncoding::PrintableAscii)
            .with_termination(StringBankTermination::StopOnInvalid);

        let mut data = Vec::new();
        data.extend_from_slice(b"ONE\0");
        data.extend_from_slice(b"TWO\0");
        data.extend_from_slice(&[0xFF, 0xFE, 0x01, 0x00, 0xAA, 0xBB]);

        let parsed = parse_aligned_string_bank(&data, &SPEC).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].as_str(), Some("ONE"));
        assert_eq!(parsed.entries[1].as_str(), Some("TWO"));
        assert_eq!(parsed.consumed_end, 8);
    }

    #[test]
    fn rejects_invalid_specs_malformed_inputs_and_limits() {
        let zero_align = AlignedStringBankSpec::aligned(0, 0, 8);
        assert!(matches!(
            parse_aligned_string_bank(b"a\0", &zero_align),
            Err(LayoutError::InvalidSpec {
                field: "alignment",
                ..
            })
        ));

        let zero_stride = AlignedStringBankSpec::fixed_stride(0, 0, 8);
        assert!(matches!(
            parse_aligned_string_bank(b"a\0", &zero_stride),
            Err(LayoutError::InvalidSpec {
                field: "stride",
                ..
            })
        ));

        let aligned_no_nul = AlignedStringBankSpec::aligned(0, 4, 8).with_require_nul(false);
        assert!(matches!(
            parse_aligned_string_bank(b"a\0\0\0", &aligned_no_nul),
            Err(LayoutError::InvalidSpec {
                field: "require_nul",
                ..
            })
        ));

        // Missing NUL terminator
        let spec = AlignedStringBankSpec::aligned(0, 1, 8);
        assert!(matches!(
            parse_aligned_string_bank(b"unterminated", &spec),
            Err(LayoutError::InvalidName { index: 0 })
        ));

        // Non-printable byte rejected under PrintableAscii
        let printable = AlignedStringBankSpec::aligned(0, 1, 8)
            .with_encoding(StringBankEncoding::PrintableAscii);
        assert!(matches!(
            parse_aligned_string_bank(b"bad\x01\0", &printable),
            Err(LayoutError::InvalidName { index: 0 })
        ));

        // Max entries exceeded
        let capped = AlignedStringBankSpec::aligned(0, 1, 1);
        assert!(matches!(
            parse_aligned_string_bank(b"a\0b\0", &capped),
            Err(LayoutError::MaxEntriesExceeded { max: 1 })
        ));

        // Empty entry rejected during pack when EmptyEntry termination is enabled
        let empty_term = AlignedStringBankSpec::aligned(0, 4, 8)
            .with_termination(StringBankTermination::EmptyEntry);
        assert!(matches!(
            pack_aligned_string_bank(&empty_term, &PackPolicy::TIGHT, &[], &[b""]),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));

        // Truncated aligned tail rejected
        let align4 = AlignedStringBankSpec::aligned(0, 4, 8);
        assert!(matches!(
            parse_aligned_string_bank(b"ab\0", &align4),
            Err(LayoutError::Truncated {
                offset: 3,
                needed: 1,
                available: 0,
            })
        ));
    }

    #[test]
    fn terminated_records_split_and_splice_all_modes_and_terminators() {
        // 1-byte 0x00 terminator with slack padding (record 0 has 3 trailing NULs -> max_bytes = 4).
        let bank_00 = b"hi\0\0\0world\0";
        let recs = split_terminated_records(bank_00, &[0x00]).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(
            recs[0],
            TerminatedRecord {
                index: 0,
                offset: 0,
                len: 5,
                max_bytes: 4,
                terminator_count: 3,
                raw_bytes: b"hi",
            }
        );
        assert_eq!(
            recs[1],
            TerminatedRecord {
                index: 1,
                offset: 5,
                len: 6,
                max_bytes: 5,
                terminator_count: 1,
                raw_bytes: b"world",
            }
        );

        // InPlace with Byte(0x20) pad and Terminator pad.
        let spliced_space = splice_terminated_records(
            bank_00,
            &[0x00],
            StringSpliceMode::InPlace,
            StringRecordPad::Byte(b' '),
            &[StringRecordPatch {
                index: 0,
                bytes: b"a",
                pad: None,
            }],
        )
        .unwrap();
        assert_eq!(spliced_space.bytes, b"a   \0world\0");
        assert_eq!(
            spliced_space.spans,
            vec![
                SplicedRecordSpan {
                    index: 0,
                    offset: 0,
                    len: 1
                },
                SplicedRecordSpan {
                    index: 1,
                    offset: 5,
                    len: 5
                },
            ]
        );

        let spliced_term = splice_terminated_records(
            bank_00,
            &[0x00],
            StringSpliceMode::InPlace,
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 0,
                bytes: b"four",
                pad: None,
            }],
        )
        .unwrap();
        assert_eq!(spliced_term.bytes, b"four\0world\0");

        // InPlace overflow past max_bytes fails.
        assert!(matches!(
            splice_terminated_records(
                bank_00,
                &[0x00],
                StringSpliceMode::InPlace,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"hello",
                    pad: None,
                }],
            ),
            Err(LayoutError::SizeMismatch {
                index: 0,
                expected: 4,
                actual: 5
            })
        ));

        // 1-byte 0xFF terminator + Sequential preserve_len=true & preserve_len=false.
        let bank_ff = b"one\xFF\xFFtwo\xFF";
        let seq_keep = splice_terminated_records(
            bank_ff,
            &[0xFF],
            StringSpliceMode::Sequential { preserve_len: true },
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 1,
                bytes: b"x",
                pad: None,
            }],
        )
        .unwrap();
        assert_eq!(seq_keep.bytes, b"one\xFF\xFFx\xFF\xFF\xFF");
        assert_eq!(
            seq_keep.spans[1],
            SplicedRecordSpan {
                index: 1,
                offset: 5,
                len: 1
            }
        );

        let seq_grow = splice_terminated_records(
            bank_ff,
            &[0xFF],
            StringSpliceMode::Sequential {
                preserve_len: false,
            },
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 0,
                bytes: b"longer",
                pad: None,
            }],
        )
        .unwrap();
        assert_eq!(seq_grow.bytes, b"longer\xFF\xFFtwo\xFF");
        assert_eq!(
            seq_grow.spans[0],
            SplicedRecordSpan {
                index: 0,
                offset: 0,
                len: 6
            }
        );
        assert_eq!(
            seq_grow.spans[1],
            SplicedRecordSpan {
                index: 1,
                offset: 8,
                len: 3
            }
        );

        // 2-byte 0xFFFF terminator + Repack returning updated offset/length spans.
        let bank_ffff = b"ab\xFF\xFF\xFF\xFFcde\xFF\xFF";
        let repacked = splice_terminated_records(
            bank_ffff,
            &[0xFF, 0xFF],
            StringSpliceMode::Repack,
            StringRecordPad::Terminator,
            &[
                StringRecordPatch {
                    index: 0,
                    bytes: b"ALPHA",
                    pad: None,
                },
                StringRecordPatch {
                    index: 1,
                    bytes: b"B",
                    pad: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(repacked.bytes, b"ALPHA\xFF\xFFB\xFF\xFF");
        assert_eq!(
            repacked.spans,
            vec![
                SplicedRecordSpan {
                    index: 0,
                    offset: 0,
                    len: 5
                },
                SplicedRecordSpan {
                    index: 1,
                    offset: 7,
                    len: 1
                },
            ]
        );

        // Error checks: empty terminator, duplicate index, out-of-range index, embedded terminator.
        assert!(matches!(
            split_terminated_records(b"a", &[]),
            Err(LayoutError::InvalidSpec {
                field: "terminator",
                ..
            })
        ));
        assert!(matches!(
            splice_terminated_records(
                bank_00,
                &[0x00],
                StringSpliceMode::Repack,
                StringRecordPad::Terminator,
                &[
                    StringRecordPatch {
                        index: 0,
                        bytes: b"a",
                        pad: None,
                    },
                    StringRecordPatch {
                        index: 0,
                        bytes: b"b",
                        pad: None,
                    },
                ],
            ),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));
        assert!(matches!(
            splice_terminated_records(
                bank_00,
                &[0x00],
                StringSpliceMode::Repack,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 9,
                    bytes: b"a",
                    pad: None,
                }],
            ),
            Err(LayoutError::OutOfBounds { index: 9, .. })
        ));
        assert!(matches!(
            splice_terminated_records(
                bank_00,
                &[0x00],
                StringSpliceMode::Repack,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"a\0b",
                    pad: None,
                }],
            ),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));
    }

    #[test]
    fn multi_byte_terminator_rejects_truncated_pad_tail_and_prefix_fusion() {
        // Two records delimited by 2-byte terminator 0xFF 0xFF: "ABCD" + FFFF + "XY" + FFFF
        let bank = b"ABCD\xFF\xFFXY\xFF\xFF";

        // Odd pad_len (4 - 1 = 3 bytes) with 2-byte terminator would emit truncated 0xFF tail -> reject!
        assert!(matches!(
            splice_terminated_records(
                bank,
                &[0xFF, 0xFF],
                StringSpliceMode::InPlace,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"Z",
                    pad: None,
                }],
            ),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));

        // Even pad_len (4 - 2 = 2 bytes) with 2-byte terminator succeeds and re-parses cleanly.
        let ok_in_place = splice_terminated_records(
            bank,
            &[0xFF, 0xFF],
            StringSpliceMode::InPlace,
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 0,
                bytes: b"ZZ",
                pad: None,
            }],
        )
        .expect("even terminator pad");
        assert_eq!(ok_in_place.bytes, b"ZZ\xFF\xFF\xFF\xFFXY\xFF\xFF");
        let reparsed = split_terminated_records(&ok_in_place.bytes, &[0xFF, 0xFF]).unwrap();
        assert_eq!(reparsed.len(), 2);
        assert_eq!(reparsed[0].raw_bytes, b"ZZ");
        assert_eq!(reparsed[1].raw_bytes, b"XY");

        // Sequential { preserve_len: true } with odd reclaimed tail (1 byte) -> reject!
        assert!(matches!(
            splice_terminated_records(
                bank,
                &[0xFF, 0xFF],
                StringSpliceMode::Sequential { preserve_len: true },
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"ABC",
                    pad: None,
                }],
            ),
            Err(LayoutError::InvalidInput { .. })
        ));

        // Sequential { preserve_len: true } with even reclaimed tail (2 bytes) -> ok!
        let ok_seq = splice_terminated_records(
            bank,
            &[0xFF, 0xFF],
            StringSpliceMode::Sequential { preserve_len: true },
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 0,
                bytes: b"AB",
                pad: None,
            }],
        )
        .expect("even preserved tail");
        assert_eq!(ok_seq.bytes.len(), bank.len());
        let reparsed_seq = split_terminated_records(&ok_seq.bytes, &[0xFF, 0xFF]).unwrap();
        assert_eq!(reparsed_seq.len(), 2);
        assert_eq!(reparsed_seq[0].raw_bytes, b"AB");
        assert_eq!(reparsed_seq[1].raw_bytes, b"XY");

        // Prefix fusion: b"ab\xFF" + b"\xFF\xFF" matches b"\xFF\xFF" at index 2 -> reject!
        assert!(matches!(
            splice_terminated_records(
                bank,
                &[0xFF, 0xFF],
                StringSpliceMode::Repack,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"ab\xFF",
                    pad: None,
                }],
            ),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));

        // 3-byte self-overlapping terminator: b"\x00\x01\x00" + b"ab\x00\x01" fuses at index 2 -> reject!
        let bank3 = b"ABCD\x00\x01\x00XY\x00\x01\x00";
        assert!(matches!(
            splice_terminated_records(
                bank3,
                &[0x00, 0x01, 0x00],
                StringSpliceMode::Repack,
                StringRecordPad::Terminator,
                &[StringRecordPatch {
                    index: 0,
                    bytes: b"ab\x00\x01",
                    pad: None,
                }],
            ),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));

        // 3-byte non-overlapping terminator: b"\x00\x01\x02" with b"ab\x00\x01" does NOT fuse -> ok!
        let bank3_no_fuse = b"ABCD\x00\x01\x02XY\x00\x01\x02";
        let ok_no_fuse = splice_terminated_records(
            bank3_no_fuse,
            &[0x00, 0x01, 0x02],
            StringSpliceMode::Repack,
            StringRecordPad::Terminator,
            &[StringRecordPatch {
                index: 0,
                bytes: b"ab\x00\x01",
                pad: None,
            }],
        )
        .expect("non-fusing suffix");
        let reparsed3 = split_terminated_records(&ok_no_fuse.bytes, &[0x00, 0x01, 0x02]).unwrap();
        assert_eq!(reparsed3[0].raw_bytes, b"ab\x00\x01");
        assert_eq!(reparsed3[1].raw_bytes, b"XY");
    }

    #[test]
    fn string_pool_deduplicates_rejects_embedded_nul_and_enforces_max_bytes() {
        let mut pool = StringPool::with_max_bytes(12);
        assert!(pool.is_empty());
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.byte_len(), 0);

        let off_a = pool.intern(b"alpha").unwrap();
        let off_empty = pool.intern(b"").unwrap();
        let off_a_dup = pool.intern(b"alpha").unwrap();
        let off_b = pool.intern(b"beta").unwrap();

        assert_eq!(off_a, 0);
        assert_eq!(off_empty, 6);
        assert_eq!(off_a_dup, 0);
        assert_eq!(off_b, 7);
        assert_eq!(pool.len(), 3);
        assert!(!pool.is_empty());
        assert_eq!(pool.byte_len(), 12);
        assert_eq!(pool.as_bytes(), b"alpha\0\0beta\0");

        // Duplicate still succeeds even at the byte cap.
        assert_eq!(pool.intern(b"beta").unwrap(), 7);

        // New string exceeding max_bytes is rejected without mutating the pool.
        assert!(matches!(
            pool.intern(b"x"),
            Err(CoreError::ResourceLimit {
                resource: "string pool bytes",
                requested: 14,
                limit: 12,
            })
        ));
        assert_eq!(pool.len(), 3);

        // Embedded NUL is rejected.
        assert!(matches!(pool.intern(b"a\0b"), Err(CoreError::Malformed(_))));

        assert_eq!(pool.into_bytes(), b"alpha\0\0beta\0");
    }
}
