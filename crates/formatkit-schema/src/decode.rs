//! Schema decoding, guard evaluation, reversible byte transforms, and coverage audits.

use crate::checksum::{checksum_condition_holds, verify_checksum, ChecksumStatus};
use crate::ir::*;
use crate::prelude::*;
use crate::value::Value;
use crate::verify::VerificationIssue;
use crate::{
    compute_unclaimed_gaps, normalize_ranges, range_to_source_range, SchemaError, SchemaHooks,
    MAX_SCHEMA_DEPTH, SCHEMA_VERSION_1,
};
use formatkit_core::{Endian, Error as CoreError, LsbBitCursor, SourceRange};
use formatkit_layout::{
    audit_exact_tiling, decode_packed_bcd, ClaimedReader, FixedPointSpec, IntFieldSpec,
    RuntimeFixedRecords, UnclaimedGap,
};

/// Decoded document returned by [`decode`].
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedDoc {
    /// Schema identifier.
    pub schema_id: String,
    /// Decoded neutral value tree.
    pub value: Value,
    /// Merged sorted byte ranges claimed during decoding.
    pub claimed_ranges: Vec<SourceRange>,
    /// Unclaimed byte runs preserved verbatim for exact round-trips.
    pub unclaimed_gaps: Vec<UnclaimedGap>,
    /// Verification status for every declared checksum.
    pub checksum_results: Vec<ChecksumStatus>,
}

/// Tracks raw byte-range claims and bit-level carrier claims for `Bitfield`s.
pub(crate) struct ClaimTracker {
    pub(crate) ranges: Vec<SourceRange>,
    bitfield_carriers: BTreeMap<(usize, usize), u64>,
    pub(crate) bitfield_overlaps: Vec<String>,
}

impl ClaimTracker {
    pub(crate) fn new() -> Self {
        Self {
            ranges: Vec::new(),
            bitfield_carriers: BTreeMap::new(),
            bitfield_overlaps: Vec::new(),
        }
    }

    pub(crate) fn claim_range(&mut self, start: usize, len: usize) {
        self.ranges.push(range_to_source_range(start, len));
    }

    pub(crate) fn push_source_range(&mut self, range: SourceRange) {
        self.ranges.push(range);
    }

    pub(crate) fn claim_bitfield(&mut self, start: usize, width_bytes: usize, shift: u8, bits: u8) {
        let bit_mask = if bits == 64 {
            u64::MAX
        } else {
            ((1u64 << bits) - 1)
                .checked_shl(u32::from(shift))
                .unwrap_or(0)
        };
        let key = (start, width_bytes);
        if let Some(existing) = self.bitfield_carriers.get_mut(&key) {
            if (*existing & bit_mask) != 0 {
                self.bitfield_overlaps.push(format!(
                    "overlapping bitfields at offset {start:#x} (width {width_bytes})"
                ));
            }
            *existing |= bit_mask;
        } else {
            self.bitfield_carriers.insert(key, bit_mask);
            self.claim_range(start, width_bytes);
        }
    }
}

/// Charge `amount` decoded bytes against `limit`, returning [`CoreError::ResourceLimit`] on overflow.
pub(crate) fn charge_decoded_budget(
    used: &mut usize,
    amount: usize,
    limit: usize,
    resource: &'static str,
) -> Result<(), SchemaError> {
    *used = used.saturating_add(amount);
    if *used > limit {
        return Err(SchemaError::Core(CoreError::ResourceLimit {
            resource,
            requested: *used as u64,
            limit: limit as u64,
        }));
    }
    Ok(())
}

/// Ensure structural nesting depth does not exceed [`MAX_SCHEMA_DEPTH`].
pub(crate) fn check_depth(depth: usize) -> Result<(), SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SchemaError::InvalidSchema(
            "schema nesting exceeds maximum depth".into(),
        ));
    }
    Ok(())
}

/// Checked addition returning [`SchemaError::InvalidSchema`] on overflow.
pub(crate) fn checked_add(a: usize, b: usize, what: &str) -> Result<usize, SchemaError> {
    a.checked_add(b)
        .ok_or_else(|| SchemaError::InvalidSchema(format!("{what} overflow")))
}

/// Checked multiplication returning [`SchemaError::InvalidSchema`] on overflow.
pub(crate) fn checked_mul(a: usize, b: usize, what: &str) -> Result<usize, SchemaError> {
    a.checked_mul(b)
        .ok_or_else(|| SchemaError::InvalidSchema(format!("{what} overflow")))
}

/// Checked subtraction returning [`SchemaError::InvalidSchema`] on underflow.
pub(crate) fn checked_sub(a: usize, b: usize, what: &str) -> Result<usize, SchemaError> {
    a.checked_sub(b)
        .ok_or_else(|| SchemaError::InvalidSchema(format!("{what} underflow")))
}

/// Checked round-up to the next multiple of `align` (`align.max(1)`).
pub(crate) fn checked_align_up(val: usize, align: usize, what: &str) -> Result<usize, SchemaError> {
    let a = align.max(1);
    val.div_ceil(a)
        .checked_mul(a)
        .ok_or_else(|| SchemaError::InvalidSchema(format!("{what} alignment overflow")))
}

/// Read an unsigned integer of `width` at `offset` in `bytes`.
pub(crate) fn read_uint(
    bytes: &[u8],
    offset: usize,
    width: ScalarWidth,
    endian: Endian,
) -> Result<u64, SchemaError> {
    let spec = IntFieldSpec::new(offset, width.to_layout(), endian);
    Ok(spec.read(bytes)?)
}

/// Read a signed integer of `width` at `offset` in `bytes`.
pub(crate) fn read_int(
    bytes: &[u8],
    offset: usize,
    width: ScalarWidth,
    endian: Endian,
) -> Result<i64, SchemaError> {
    let spec = IntFieldSpec::new(offset, width.to_layout(), endian);
    Ok(spec.read_i64(bytes)?)
}

/// Write an unsigned integer of `width` at `offset` in `bytes`.
pub(crate) fn write_uint(
    bytes: &mut [u8],
    offset: usize,
    width: ScalarWidth,
    endian: Endian,
    value: u64,
) -> Result<(), SchemaError> {
    let spec = IntFieldSpec::new(offset, width.to_layout(), endian);
    Ok(spec.write(bytes, value)?)
}

/// Write a signed integer of `width` at `offset` in `bytes`.
pub(crate) fn write_int(
    bytes: &mut [u8],
    offset: usize,
    width: ScalarWidth,
    endian: Endian,
    value: i64,
) -> Result<(), SchemaError> {
    let spec = IntFieldSpec::new(offset, width.to_layout(), endian);
    Ok(spec.write_i64(bytes, value)?)
}

/// Verify all `guards` against `bytes`.
pub(crate) fn check_guards(
    guards: &[GuardSpec],
    bytes: &[u8],
    default_endian: Endian,
) -> Result<(), SchemaError> {
    check_guards_with_depth(guards, bytes, default_endian, 0)
}

fn check_guards_with_depth(
    guards: &[GuardSpec],
    bytes: &[u8],
    default_endian: Endian,
    depth: usize,
) -> Result<(), SchemaError> {
    check_depth(depth)?;
    for guard in guards {
        match guard {
            GuardSpec::Magic { offset, bytes: exp } => {
                let end =
                    offset
                        .checked_add(exp.len())
                        .ok_or_else(|| SchemaError::GuardFailed {
                            kind: "magic",
                            detail: "offset overflow".into(),
                        })?;
                if end > bytes.len() {
                    return Err(SchemaError::GuardFailed {
                        kind: "magic",
                        detail: format!(
                            "needed {} bytes at {offset:#x}, buffer length is {}",
                            exp.len(),
                            bytes.len()
                        ),
                    });
                }
                let actual = &bytes[*offset..end];
                if actual != exp.as_slice() {
                    return Err(SchemaError::GuardFailed {
                        kind: "magic",
                        detail: format!("at {offset:#x}: expected {exp:02x?}, found {actual:02x?}"),
                    });
                }
            }
            GuardSpec::ExactSize { bytes: expected } => {
                if bytes.len() != *expected {
                    return Err(SchemaError::GuardFailed {
                        kind: "exact_size",
                        detail: format!("expected exactly {expected} bytes, got {}", bytes.len()),
                    });
                }
            }
            GuardSpec::MinSize { bytes: min } => {
                if bytes.len() < *min {
                    return Err(SchemaError::GuardFailed {
                        kind: "min_size",
                        detail: format!("expected at least {min} bytes, got {}", bytes.len()),
                    });
                }
            }
            GuardSpec::Version {
                offset,
                width,
                endian,
                allowed,
            } => {
                let end = offset.checked_add(width.byte_len()).ok_or_else(|| {
                    SchemaError::GuardFailed {
                        kind: "version",
                        detail: "offset overflow".into(),
                    }
                })?;
                if end > bytes.len() {
                    return Err(SchemaError::GuardFailed {
                        kind: "version",
                        detail: format!(
                            "truncated version field at {offset:#x} (len {})",
                            bytes.len()
                        ),
                    });
                }
                let ver = read_uint(bytes, *offset, *width, endian.unwrap_or(default_endian))?;
                if !allowed.contains(&ver) {
                    return Err(SchemaError::GuardFailed {
                        kind: "version",
                        detail: format!("version {ver} not in allowed set {allowed:?}"),
                    });
                }
            }
            GuardSpec::AnyOf { groups } => {
                let mut last_err = None;
                let mut matched = false;
                for group in groups {
                    match check_guards_with_depth(group, bytes, default_endian, depth + 1) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(err @ SchemaError::InvalidSchema(_)) => return Err(err),
                        Err(err) => last_err = Some(err),
                    }
                }
                if !matched {
                    let detail = match last_err {
                        Some(err) => format!(
                            "none of {} guard groups matched (last error: {err})",
                            groups.len()
                        ),
                        None => "no guard group matched (empty AnyOf)".into(),
                    };
                    return Err(SchemaError::GuardFailed {
                        kind: "any_of",
                        detail,
                    });
                }
            }
            GuardSpec::AllOf { guards: sub_guards } => {
                check_guards_with_depth(sub_guards, bytes, default_endian, depth + 1)?;
            }
            GuardSpec::NonBlank { range, blank_bytes } => {
                if blank_bytes.is_empty() {
                    return Err(SchemaError::InvalidSchema(
                        "NonBlank guard `blank_bytes` must not be empty".into(),
                    ));
                }
                if range.start >= range.end || range.end > bytes.len() {
                    return Err(SchemaError::GuardFailed {
                        kind: "non_blank",
                        detail: format!(
                            "invalid or out-of-bounds range {:#x}..{:#x} for length {}",
                            range.start,
                            range.end,
                            bytes.len()
                        ),
                    });
                }
                let slice = &bytes[range.start..range.end];
                for &blank in blank_bytes {
                    if slice.iter().all(|&b| b == blank) {
                        return Err(SchemaError::GuardFailed {
                            kind: "non_blank",
                            detail: format!(
                                "range {:#x}..{:#x} is uniformly filled with blank byte {blank:#04x}",
                                range.start, range.end
                            ),
                        });
                    }
                }
            }
            GuardSpec::RawScalar(pred) => match pred.evaluate_checked(bytes) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(SchemaError::GuardFailed {
                        kind: "raw_scalar",
                        detail: format!(
                            "raw scalar predicate at {:#x} ({:?} {:?} {}) did not hold",
                            pred.offset, pred.scalar, pred.op, pred.value
                        ),
                    });
                }
                Err(_) => {
                    return Err(SchemaError::GuardFailed {
                        kind: "raw_scalar",
                        detail: format!(
                            "truncated raw scalar predicate at {:#x} (needed {} bytes, len {})",
                            pred.offset,
                            pred.scalar.byte_len(),
                            bytes.len()
                        ),
                    });
                }
            },
        }
    }
    Ok(())
}

fn transform_slice_bounds(
    len: usize,
    offset: usize,
    length: Option<usize>,
) -> Result<(usize, usize), SchemaError> {
    if offset > len {
        return Err(SchemaError::Core(CoreError::Truncated {
            offset,
            needed: length.unwrap_or(1),
            available: 0,
        }));
    }
    let end = match length {
        Some(n) => {
            let e = offset
                .checked_add(n)
                .ok_or_else(|| SchemaError::InvalidSchema("transform range overflow".into()))?;
            if e > len {
                return Err(SchemaError::Core(CoreError::Truncated {
                    offset,
                    needed: n,
                    available: len - offset,
                }));
            }
            e
        }
        None => len,
    };
    Ok((offset, end))
}

/// Apply all `transforms` in forward order (raw carrier → logical bytes).
pub(crate) fn apply_transforms_forward(
    transforms: &[TransformSpec],
    bytes: &[u8],
    hooks: &dyn SchemaHooks,
) -> Result<Vec<u8>, SchemaError> {
    let mut buf = bytes.to_vec();
    for transform in transforms {
        match transform {
            TransformSpec::XorKeyMask {
                offset,
                length,
                key,
            } => {
                if key.is_empty() {
                    return Err(SchemaError::InvalidSchema(
                        "XorKeyMask key must be non-empty".into(),
                    ));
                }
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                for (i, b) in buf[start..end].iter_mut().enumerate() {
                    *b ^= key[i % key.len()];
                }
            }
            TransformSpec::DynamicRotate {
                offset,
                length,
                seed,
                step,
            } => {
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                for (i, b) in buf[start..end].iter_mut().enumerate() {
                    let rot = u32::from(seed.wrapping_add((i as u8).wrapping_mul(*step)) & 7);
                    *b = b.rotate_left(rot);
                }
            }
            TransformSpec::EepromRev8 { offset, length } => {
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                let span = end - start;
                if !span.is_multiple_of(8) {
                    return Err(SchemaError::InvalidSchema(format!(
                        "EepromRev8 span {span} is not a multiple of 8"
                    )));
                }
                for chunk in buf[start..end].chunks_exact_mut(8) {
                    chunk.reverse();
                }
            }
            TransformSpec::Hook { name, params } => {
                buf = hooks.transform_forward(name, &buf, params)?;
            }
        }
    }
    Ok(buf)
}

/// Apply all `transforms` in reverse order (logical bytes → raw carrier).
pub(crate) fn apply_transforms_reverse(
    transforms: &[TransformSpec],
    bytes: &[u8],
    hooks: &dyn SchemaHooks,
) -> Result<Vec<u8>, SchemaError> {
    let mut buf = bytes.to_vec();
    for transform in transforms.iter().rev() {
        match transform {
            TransformSpec::XorKeyMask {
                offset,
                length,
                key,
            } => {
                if key.is_empty() {
                    return Err(SchemaError::InvalidSchema(
                        "XorKeyMask key must be non-empty".into(),
                    ));
                }
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                for (i, b) in buf[start..end].iter_mut().enumerate() {
                    *b ^= key[i % key.len()];
                }
            }
            TransformSpec::DynamicRotate {
                offset,
                length,
                seed,
                step,
            } => {
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                for (i, b) in buf[start..end].iter_mut().enumerate() {
                    let rot = u32::from(seed.wrapping_add((i as u8).wrapping_mul(*step)) & 7);
                    *b = b.rotate_right(rot);
                }
            }
            TransformSpec::EepromRev8 { offset, length } => {
                let (start, end) = transform_slice_bounds(buf.len(), *offset, *length)?;
                let span = end - start;
                if !span.is_multiple_of(8) {
                    return Err(SchemaError::InvalidSchema(format!(
                        "EepromRev8 span {span} is not a multiple of 8"
                    )));
                }
                for chunk in buf[start..end].chunks_exact_mut(8) {
                    chunk.reverse();
                }
            }
            TransformSpec::Hook { name, params } => {
                buf = hooks.transform_reverse(name, &buf, params)?;
            }
        }
    }
    Ok(buf)
}

/// Resolve a raw stored pointer integer into a carrier byte offset.
pub(crate) fn resolve_pointer(
    raw: u64,
    encoding: &PointerEncoding,
    table_start: usize,
    table_end: usize,
    carrier_len: usize,
) -> Result<usize, SchemaError> {
    let resolved: usize = match encoding {
        PointerEncoding::FileRelative => usize::try_from(raw)
            .map_err(|_| SchemaError::InvalidSchema("pointer overflow".into()))?,
        PointerEncoding::SectionRelative { section_base } => {
            let off = usize::try_from(raw)
                .map_err(|_| SchemaError::InvalidSchema("pointer overflow".into()))?;
            section_base
                .checked_add(off)
                .ok_or_else(|| SchemaError::InvalidSchema("section pointer overflow".into()))?
        }
        PointerEncoding::TableStartRelative => {
            let off = usize::try_from(raw)
                .map_err(|_| SchemaError::InvalidSchema("pointer overflow".into()))?;
            table_start
                .checked_add(off)
                .ok_or_else(|| SchemaError::InvalidSchema("table-start pointer overflow".into()))?
        }
        PointerEncoding::TableEndRelative => {
            let off = usize::try_from(raw)
                .map_err(|_| SchemaError::InvalidSchema("pointer overflow".into()))?;
            table_end
                .checked_add(off)
                .ok_or_else(|| SchemaError::InvalidSchema("table-end pointer overflow".into()))?
        }
        PointerEncoding::PoolRelative { pool_base } => {
            let off = usize::try_from(raw)
                .map_err(|_| SchemaError::InvalidSchema("pointer overflow".into()))?;
            pool_base
                .checked_add(off)
                .ok_or_else(|| SchemaError::InvalidSchema("pool pointer overflow".into()))?
        }
        PointerEncoding::Linear {
            anchor,
            add,
            shift,
            mask,
            align,
            below,
            ..
        } => {
            let masked = raw & mask.unwrap_or(u64::MAX);
            if shift.unsigned_abs() >= 64 {
                return Err(SchemaError::InvalidSchema(format!(
                    "Linear pointer shift {shift} out of range (-63..=63)"
                )));
            }
            let shifted = if *shift >= 0 {
                masked
                    .checked_shl(u32::from(*shift as u8))
                    .ok_or_else(|| SchemaError::InvalidSchema("linear shift overflow".into()))?
            } else {
                masked >> u32::from(shift.unsigned_abs())
            };
            let signed_val = i128::from(*anchor) + i128::from(shifted) + i128::from(*add);
            if signed_val < 0 {
                return Err(SchemaError::Core(CoreError::InvalidField {
                    what: "linear pointer",
                    value: raw,
                }));
            }
            let off = usize::try_from(signed_val).map_err(|_| {
                SchemaError::Core(CoreError::InvalidField {
                    what: "linear pointer",
                    value: raw,
                })
            })?;
            if *align > 1 && off % *align != 0 {
                return Err(SchemaError::Core(CoreError::InvalidField {
                    what: "aligned linear pointer",
                    value: off as u64,
                }));
            }
            if let Some(limit) = below {
                if off >= *limit {
                    return Err(SchemaError::Core(CoreError::InvalidField {
                        what: "linear pointer bound",
                        value: off as u64,
                    }));
                }
            }
            off
        }
        PointerEncoding::FarSegment16 {
            paragraph_shift,
            base_offset,
        } => {
            if *paragraph_shift >= 64 {
                return Err(SchemaError::InvalidSchema(format!(
                    "FarSegment16 paragraph_shift {paragraph_shift} must be < 64"
                )));
            }
            let off16 = raw & 0xFFFF;
            let seg16 = (raw >> 16) & 0xFFFF;
            let linear = seg16
                .checked_shl(u32::from(*paragraph_shift))
                .and_then(|s| s.checked_add(off16))
                .ok_or_else(|| SchemaError::InvalidSchema("far segment shift overflow".into()))?;
            let signed_val = i128::from(linear) + i128::from(*base_offset);
            if signed_val < 0 {
                return Err(SchemaError::Core(CoreError::InvalidField {
                    what: "far segment pointer",
                    value: raw,
                }));
            }
            usize::try_from(signed_val).map_err(|_| {
                SchemaError::Core(CoreError::InvalidField {
                    what: "far segment pointer",
                    value: raw,
                })
            })?
        }
        PointerEncoding::SegmentMap { segments } => {
            let mut found = None;
            for seg in segments {
                let end_va = seg.vaddr.saturating_add(seg.size as u64);
                if raw >= seg.vaddr && raw < end_va {
                    let delta = (raw - seg.vaddr) as usize;
                    found = seg.file_offset.checked_add(delta);
                    break;
                }
            }
            found.ok_or(SchemaError::Core(CoreError::InvalidField {
                what: "segment-map virtual address",
                value: raw,
            }))?
        }
        PointerEncoding::SizeTable { .. } => {
            return Err(SchemaError::InvalidSchema(
                "SizeTable cannot be resolved with single-entry resolve_pointer".into(),
            ));
        }
    };
    if resolved > carrier_len {
        return Err(SchemaError::Core(CoreError::Truncated {
            offset: resolved,
            needed: 1,
            available: 0,
        }));
    }
    Ok(resolved)
}

/// Encode a carrier byte offset back into a raw stored pointer integer.
pub(crate) fn encode_pointer(
    offset: usize,
    encoding: &PointerEncoding,
    table_start: usize,
    table_end: usize,
) -> Result<u64, SchemaError> {
    match encoding {
        PointerEncoding::FileRelative => Ok(offset as u64),
        PointerEncoding::SectionRelative { section_base } => offset
            .checked_sub(*section_base)
            .map(|v| v as u64)
            .ok_or_else(|| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: format!("offset {offset:#x} below section_base {section_base:#x}"),
            }),
        PointerEncoding::TableStartRelative => offset
            .checked_sub(table_start)
            .map(|v| v as u64)
            .ok_or_else(|| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: format!("offset {offset:#x} below table_start {table_start:#x}"),
            }),
        PointerEncoding::TableEndRelative => offset
            .checked_sub(table_end)
            .map(|v| v as u64)
            .ok_or_else(|| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: format!("offset {offset:#x} below table_end {table_end:#x}"),
            }),
        PointerEncoding::PoolRelative { pool_base } => offset
            .checked_sub(*pool_base)
            .map(|v| v as u64)
            .ok_or_else(|| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: format!("offset {offset:#x} below pool_base {pool_base:#x}"),
            }),
        PointerEncoding::Linear {
            anchor,
            add,
            shift,
            mask,
            align,
            below,
            ..
        } => {
            if *align > 1 && !offset.is_multiple_of(*align) {
                return Err(SchemaError::EditFailed {
                    path: "pointer".into(),
                    detail: format!("offset {offset:#x} is not aligned to {align}"),
                });
            }
            if let Some(limit) = below {
                if offset >= *limit {
                    return Err(SchemaError::EditFailed {
                        path: "pointer".into(),
                        detail: format!("offset {offset:#x} is not below {limit:#x}"),
                    });
                }
            }
            let shifted = i128::from(offset as u64) - i128::from(*anchor) - i128::from(*add);
            if shifted < 0 {
                return Err(SchemaError::EditFailed {
                    path: "pointer".into(),
                    detail: format!("offset {offset:#x} cannot be encoded with Linear pointer"),
                });
            }
            let shifted_u64 = u64::try_from(shifted).map_err(|_| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: "linear pointer overflow".into(),
            })?;
            if shift.unsigned_abs() >= 64 {
                return Err(SchemaError::InvalidSchema(format!(
                    "Linear pointer shift {shift} out of range (-63..=63)"
                )));
            }
            let raw = if *shift >= 0 {
                let s = u32::from(*shift as u8);
                if s > 0 && (shifted_u64 & ((1u64 << s) - 1)) != 0 {
                    return Err(SchemaError::EditFailed {
                        path: "pointer".into(),
                        detail: "offset not divisible by linear shift".into(),
                    });
                }
                shifted_u64 >> s
            } else {
                shifted_u64
                    .checked_shl(u32::from(shift.unsigned_abs()))
                    .ok_or_else(|| SchemaError::EditFailed {
                        path: "pointer".into(),
                        detail: "linear pointer left-shift overflow".into(),
                    })?
            };
            if let Some(m) = mask {
                if (raw & !m) != 0 {
                    return Err(SchemaError::EditFailed {
                        path: "pointer".into(),
                        detail: "encoded linear pointer exceeds bitmask".into(),
                    });
                }
            }
            Ok(raw)
        }
        PointerEncoding::FarSegment16 {
            paragraph_shift,
            base_offset,
        } => {
            let linear = i128::from(offset as u64) - i128::from(*base_offset);
            if linear < 0 {
                return Err(SchemaError::EditFailed {
                    path: "pointer".into(),
                    detail: "negative far segment offset".into(),
                });
            }
            let linear_u64 = u64::try_from(linear).map_err(|_| SchemaError::EditFailed {
                path: "pointer".into(),
                detail: "far segment pointer overflow".into(),
            })?;
            if *paragraph_shift >= 64 {
                return Err(SchemaError::InvalidSchema(format!(
                    "FarSegment16 paragraph_shift {paragraph_shift} must be < 64"
                )));
            }
            let shift = u32::from(*paragraph_shift);
            let seg = linear_u64 >> shift;
            let off = linear_u64 & ((1u64 << shift) - 1);
            if seg > 0xFFFF || off > 0xFFFF {
                return Err(SchemaError::EditFailed {
                    path: "pointer".into(),
                    detail: "far segment pointer out of 16-bit range".into(),
                });
            }
            Ok((seg << 16) | off)
        }
        PointerEncoding::SegmentMap { segments } => {
            for seg in segments {
                let end_off = seg.file_offset.saturating_add(seg.size);
                if offset >= seg.file_offset && offset < end_off {
                    let delta = (offset - seg.file_offset) as u64;
                    return seg
                        .vaddr
                        .checked_add(delta)
                        .ok_or_else(|| SchemaError::EditFailed {
                            path: "pointer".into(),
                            detail: "SegmentMap virtual address overflow".into(),
                        });
                }
            }
            Err(SchemaError::EditFailed {
                path: "pointer".into(),
                detail: format!("offset {offset:#x} not covered by any SegmentMap entry"),
            })
        }
        PointerEncoding::SizeTable { .. } => Err(SchemaError::EditFailed {
            path: "pointer".into(),
            detail: "SizeTable entries store sizes, not offsets".into(),
        }),
    }
}

/// Decode raw string bytes according to `encoding`.
///
/// Returns `Ok(Some(text))` on clean decode, `Ok(None)` when a charmap is
fn decode_shift_jis_ignore(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let lead = raw[index];
        if lead < 0x80 {
            out.push(char::from(lead));
            index += 1;
            continue;
        }
        if formatkit_core::text::is_halfwidth_katakana(lead) {
            out.push(
                char::from_u32(0xFF61 + u32::from(lead - 0xA1)).expect("halfwidth katakana scalar"),
            );
            index += 1;
            continue;
        }
        if let Some(&trail) = raw.get(index + 1) {
            if let Some(ch) = formatkit_core::text::decode_jis0208_pair(lead, trail) {
                out.push(ch);
                index += 2;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn decode_cp932_ignore(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let lead = raw[index];
        match lead {
            0x00..=0x80 => {
                out.push(char::from(lead));
                index += 1;
            }
            0xA1..=0xDF => {
                out.push(
                    char::from_u32(0xFF61 + u32::from(lead - 0xA1))
                        .expect("halfwidth katakana scalar"),
                );
                index += 1;
            }
            0x81..=0x9F | 0xE0..=0xFC => {
                if let Some(&trail) = raw.get(index + 1) {
                    if let Some(ch) = formatkit_core::text::decode_cp932_pair(lead, trail) {
                        out.push(ch);
                        index += 2;
                    } else if trail <= 0x7F {
                        index += 1;
                    } else {
                        index += 2;
                    }
                } else {
                    index += 1;
                }
            }
            _ => {
                index += 1;
            }
        }
    }
    out
}

fn decode_euc_jp(raw: &[u8], on_error: TextErrorPolicy) -> Result<String, SchemaError> {
    let mut out = String::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let b1 = raw[index];
        if b1 < 0x80 {
            out.push(char::from(b1));
            index += 1;
            continue;
        }
        if b1 == 0x8E {
            if let Some(&b2) = raw.get(index + 1) {
                if (0xA1..=0xDF).contains(&b2) {
                    out.push(
                        char::from_u32(0xFF61 + u32::from(b2 - 0xA1))
                            .expect("halfwidth katakana scalar"),
                    );
                    index += 2;
                    continue;
                }
            }
            match on_error {
                TextErrorPolicy::Strict => {
                    return Err(SchemaError::Encoding(format!(
                        "invalid EUC-JP SS2 sequence at offset {index}"
                    )));
                }
                TextErrorPolicy::Replace => out.push('\u{FFFD}'),
                TextErrorPolicy::Ignore => {}
            }
            index += 1;
            continue;
        }
        if (0xA1..=0xFE).contains(&b1) {
            if let Some(&b2) = raw.get(index + 1) {
                if (0xA1..=0xFE).contains(&b2) {
                    let ku = b1 - 0xA0;
                    let ten = b2 - 0xA0;
                    if let Some([lead, trail]) = formatkit_core::text::ku_ten_to_shift_jis(ku, ten)
                    {
                        if let Some(ch) = formatkit_core::text::decode_jis0208_pair(lead, trail) {
                            out.push(ch);
                            index += 2;
                            continue;
                        }
                    }
                }
            }
            match on_error {
                TextErrorPolicy::Strict => {
                    return Err(SchemaError::Encoding(format!(
                        "invalid EUC-JP byte sequence at offset {index}"
                    )));
                }
                TextErrorPolicy::Replace => out.push('\u{FFFD}'),
                TextErrorPolicy::Ignore => {}
            }
            if raw
                .get(index + 1)
                .is_some_and(|&b2| (0xA1..=0xFE).contains(&b2))
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        match on_error {
            TextErrorPolicy::Strict => {
                return Err(SchemaError::Encoding(format!(
                    "invalid EUC-JP byte {b1:#04x} at offset {index}"
                )));
            }
            TextErrorPolicy::Replace => out.push('\u{FFFD}'),
            TextErrorPolicy::Ignore => {}
        }
        index += 1;
    }
    Ok(out)
}

fn encode_shift_jis_char(ch: char) -> Option<([u8; 2], usize)> {
    let cp = ch as u32;
    if cp <= 0x7F {
        return Some(([cp as u8, 0], 1));
    }
    if (0xFF61..=0xFF9F).contains(&cp) {
        return Some(([0xA1 + (cp - 0xFF61) as u8, 0], 1));
    }
    let override_pair = match ch {
        '\u{301C}' => Some([0x81, 0x60]),
        '\u{2016}' => Some([0x81, 0x61]),
        '\u{2212}' => Some([0x81, 0x7C]),
        '\u{00A2}' => Some([0x81, 0x91]),
        '\u{00A3}' => Some([0x81, 0x92]),
        '\u{00AC}' => Some([0x81, 0xCA]),
        _ => None,
    };
    if let Some(pair) = override_pair {
        return Some((pair, 2));
    }
    let (bytes, len) = formatkit_core::text::encode_cp932_char(ch)?;
    if len == 2 && formatkit_core::text::decode_jis0208_pair(bytes[0], bytes[1]) == Some(ch) {
        Some((bytes, 2))
    } else {
        None
    }
}

fn encode_shift_jis(text: &str) -> Result<Vec<u8>, SchemaError> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let Some((bytes, len)) = encode_shift_jis_char(ch) else {
            return Err(SchemaError::Encoding(format!(
                "character `{ch}` cannot be encoded in Shift-JIS (JIS X 0208)"
            )));
        };
        out.extend_from_slice(&bytes[..len]);
    }
    Ok(out)
}

fn encode_euc_jp(text: &str) -> Result<Vec<u8>, SchemaError> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if cp <= 0x7F {
            out.push(cp as u8);
            continue;
        }
        if (0xFF61..=0xFF9F).contains(&cp) {
            out.push(0x8E);
            out.push(0xA1 + (cp - 0xFF61) as u8);
            continue;
        }
        let Some(([lead, trail], 2)) = encode_shift_jis_char(ch) else {
            return Err(SchemaError::Encoding(format!(
                "character `{ch}` cannot be encoded in EUC-JP"
            )));
        };
        let Some((ku, ten)) = formatkit_core::text::shift_jis_to_ku_ten(lead, trail) else {
            return Err(SchemaError::Encoding(format!(
                "character `{ch}` cannot be encoded in EUC-JP"
            )));
        };
        out.push(ku + 0xA0);
        out.push(ten + 0xA0);
    }
    Ok(out)
}

fn decode_utf16_with_policy(
    raw: &[u8],
    big_endian: bool,
    on_error: TextErrorPolicy,
) -> Result<String, SchemaError> {
    let mut chunks = raw.chunks_exact(2);
    let units: Vec<u16> = chunks
        .by_ref()
        .map(|c| {
            if big_endian {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .collect();
    let has_trailing = !chunks.remainder().is_empty();
    match on_error {
        TextErrorPolicy::Strict => {
            if has_trailing {
                return Err(SchemaError::Encoding(
                    "UTF-16 byte slice has odd length".into(),
                ));
            }
            String::from_utf16(&units)
                .map_err(|_| SchemaError::Encoding("invalid UTF-16 surrogate sequence".into()))
        }
        TextErrorPolicy::Replace => {
            let mut out = String::with_capacity(units.len());
            for item in char::decode_utf16(units) {
                out.push(item.unwrap_or('\u{FFFD}'));
            }
            if has_trailing {
                out.push('\u{FFFD}');
            }
            Ok(out)
        }
        TextErrorPolicy::Ignore => {
            let mut out = String::with_capacity(units.len());
            for ch in char::decode_utf16(units).flatten() {
                out.push(ch);
            }
            Ok(out)
        }
    }
}

/// Decode raw bytes according to `encoding` and `on_error` policy.
pub(crate) fn decode_text_with_policy(
    raw: &[u8],
    encoding: &TextEncoding,
    on_error: TextErrorPolicy,
    hooks: &dyn SchemaHooks,
) -> Result<String, SchemaError> {
    match encoding {
        TextEncoding::Ascii => match on_error {
            TextErrorPolicy::Strict => {
                if raw.iter().all(u8::is_ascii) {
                    core::str::from_utf8(raw)
                        .map(ToOwned::to_owned)
                        .map_err(|e| SchemaError::Encoding(e.to_string()))
                } else {
                    Err(SchemaError::Encoding(
                        "non-ASCII byte in ASCII text field".into(),
                    ))
                }
            }
            TextErrorPolicy::Replace => Ok(raw
                .iter()
                .map(|&b| {
                    if b.is_ascii() {
                        char::from(b)
                    } else {
                        '\u{FFFD}'
                    }
                })
                .collect()),
            TextErrorPolicy::Ignore => Ok(raw
                .iter()
                .filter(|b| b.is_ascii())
                .map(|&b| char::from(b))
                .collect()),
        },
        TextEncoding::Latin1 => Ok(raw.iter().map(|&b| char::from(b)).collect()),
        TextEncoding::Utf8 => match on_error {
            TextErrorPolicy::Strict => core::str::from_utf8(raw)
                .map(ToOwned::to_owned)
                .map_err(|e| SchemaError::Encoding(e.to_string())),
            TextErrorPolicy::Replace => {
                let mut out = String::with_capacity(raw.len());
                for chunk in raw.utf8_chunks() {
                    out.push_str(chunk.valid());
                    if !chunk.invalid().is_empty() {
                        out.push('\u{FFFD}');
                    }
                }
                Ok(out)
            }
            TextErrorPolicy::Ignore => {
                let mut out = String::with_capacity(raw.len());
                for chunk in raw.utf8_chunks() {
                    out.push_str(chunk.valid());
                }
                Ok(out)
            }
        },
        TextEncoding::Utf16Le => decode_utf16_with_policy(raw, false, on_error),
        TextEncoding::Utf16Be => decode_utf16_with_policy(raw, true, on_error),
        TextEncoding::ShiftJis => match on_error {
            TextErrorPolicy::Strict => formatkit_core::text::decode_shift_jis_jis0208(raw)
                .map_err(|e| SchemaError::Encoding(e.to_string())),
            TextErrorPolicy::Replace => {
                Ok(formatkit_core::text::decode_shift_jis_jis0208_lossy(raw))
            }
            TextErrorPolicy::Ignore => Ok(decode_shift_jis_ignore(raw)),
        },
        TextEncoding::Cp932 => match on_error {
            TextErrorPolicy::Strict => formatkit_core::text::decode_cp932(raw)
                .map_err(|e| SchemaError::Encoding(e.to_string())),
            TextErrorPolicy::Replace => Ok(formatkit_core::text::decode_cp932_lossy(raw)),
            TextErrorPolicy::Ignore => Ok(decode_cp932_ignore(raw)),
        },
        TextEncoding::EucJp => decode_euc_jp(raw, on_error),
        TextEncoding::Charmap { name } => {
            let map = hooks
                .charmap(name)
                .ok_or_else(|| SchemaError::HookMissing {
                    kind: "charmap",
                    name: name.clone(),
                })?;
            match map.decode(raw) {
                Ok(decoded) => Ok(decoded.text),
                Err(err) => match on_error {
                    TextErrorPolicy::Strict => Err(SchemaError::Encoding(err.to_string())),
                    TextErrorPolicy::Replace => {
                        let mut out = String::new();
                        for &b in raw {
                            if let Ok(d) = map.decode(&[b]) {
                                out.push_str(&d.text);
                            } else {
                                out.push('\u{FFFD}');
                            }
                        }
                        Ok(out)
                    }
                    TextErrorPolicy::Ignore => {
                        let mut out = String::new();
                        for &b in raw {
                            if let Ok(d) = map.decode(&[b]) {
                                out.push_str(&d.text);
                            }
                        }
                        Ok(out)
                    }
                },
            }
        }
    }
}

/// Decode raw bytes according to `encoding`, returning `None` if a charmap is
/// missing or bytes cannot be decoded losslessly (for decoupled raw framing).
pub(crate) fn decode_text_lossy(
    raw: &[u8],
    encoding: &TextEncoding,
    hooks: &dyn SchemaHooks,
) -> Option<String> {
    decode_text_with_policy(raw, encoding, TextErrorPolicy::Strict, hooks).ok()
}

/// Validate optional `digits` on [`FieldType::PackedBcd`] and return the inclusive
/// maximum value (`10^digits - 1`) when `digits <= 19`.
pub(crate) fn packed_bcd_max_for_digits(
    bytes: usize,
    digits: Option<u8>,
) -> Result<Option<u64>, SchemaError> {
    let Some(d) = digits else {
        return Ok(None);
    };
    let max_digits = bytes.saturating_mul(2);
    if d == 0 || usize::from(d) > max_digits {
        return Err(SchemaError::InvalidSchema(format!(
            "PackedBcd digits {d} must be in 1..={max_digits} for {bytes}-byte storage"
        )));
    }
    if d <= 19 {
        Ok(Some(10u64.pow(u32::from(d)) - 1))
    } else {
        Ok(None)
    }
}

/// Encode text into raw bytes according to `encoding`.
pub(crate) fn encode_text(
    text: &str,
    encoding: &TextEncoding,
    hooks: &dyn SchemaHooks,
) -> Result<Vec<u8>, SchemaError> {
    match encoding {
        TextEncoding::Ascii => {
            if !text.is_ascii() {
                return Err(SchemaError::Encoding(format!(
                    "string `{text}` contains non-ASCII characters"
                )));
            }
            Ok(text.as_bytes().to_vec())
        }
        TextEncoding::Latin1 => {
            let mut out = Vec::with_capacity(text.len());
            for ch in text.chars() {
                let code = ch as u32;
                if code > 0xFF {
                    return Err(SchemaError::Encoding(format!(
                        "character `{ch}` cannot be encoded in Latin-1"
                    )));
                }
                out.push(code as u8);
            }
            Ok(out)
        }
        TextEncoding::Utf8 => Ok(text.as_bytes().to_vec()),
        TextEncoding::Utf16Le => {
            let mut out = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        TextEncoding::Utf16Be => {
            let mut out = Vec::with_capacity(text.len() * 2);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
            Ok(out)
        }
        TextEncoding::ShiftJis => encode_shift_jis(text),
        TextEncoding::Cp932 => formatkit_core::text::encode_cp932(text)
            .map_err(|e| SchemaError::Encoding(e.to_string())),
        TextEncoding::EucJp => encode_euc_jp(text),
        TextEncoding::Charmap { name } => {
            let map = hooks
                .charmap(name)
                .ok_or_else(|| SchemaError::HookMissing {
                    kind: "charmap",
                    name: name.clone(),
                })?;
            map.encode(text)
                .map_err(|e| SchemaError::Encoding(e.to_string()))
        }
    }
}

/// Evaluate a [`FieldCondition`] against decoded `siblings` and optional raw
/// backing image `raw_bytes`.
///
/// Out-of-bounds raw scalar reads, missing sibling fields, or condition trees
/// exceeding [`MAX_SCHEMA_DEPTH`] evaluate to `false`.
#[must_use]
pub fn evaluate_field_condition(
    condition: &FieldCondition,
    siblings: &BTreeMap<String, Value>,
    raw_bytes: Option<&[u8]>,
) -> bool {
    eval_condition_depth(Some(condition), siblings, raw_bytes, 0).unwrap_or(false)
}

pub(crate) fn eval_condition(
    condition: Option<&FieldCondition>,
    siblings: &BTreeMap<String, Value>,
) -> bool {
    eval_condition_depth(condition, siblings, None, 0).unwrap_or(false)
}

pub(crate) fn eval_condition_with_bytes(
    condition: Option<&FieldCondition>,
    siblings: &BTreeMap<String, Value>,
    raw_bytes: &[u8],
) -> bool {
    eval_condition_depth(condition, siblings, Some(raw_bytes), 0).unwrap_or(false)
}

fn eval_condition_depth(
    condition: Option<&FieldCondition>,
    siblings: &BTreeMap<String, Value>,
    raw_bytes: Option<&[u8]>,
    depth: usize,
) -> Option<bool> {
    let Some(cond) = condition else {
        return Some(true);
    };
    if depth > MAX_SCHEMA_DEPTH {
        return None;
    }
    match cond {
        FieldCondition::Always => Some(true),
        FieldCondition::Equals { field, value } => Some(
            siblings
                .get(field)
                .and_then(Value::as_i64)
                .is_some_and(|v| v == *value),
        ),
        FieldCondition::NotEquals { field, value } => Some(
            siblings
                .get(field)
                .and_then(Value::as_i64)
                .is_some_and(|v| v != *value),
        ),
        FieldCondition::BitSet { field, mask } => Some(
            siblings
                .get(field)
                .and_then(Value::as_u64)
                .is_some_and(|v| (v & *mask) != 0),
        ),
        FieldCondition::BitClear { field, mask } => Some(
            siblings
                .get(field)
                .and_then(Value::as_u64)
                .is_some_and(|v| (v & *mask) == 0),
        ),
        FieldCondition::LessThan { field, value } => Some(
            siblings
                .get(field)
                .and_then(Value::as_i64)
                .is_some_and(|v| v < *value),
        ),
        FieldCondition::GreaterThan { field, value } => Some(
            siblings
                .get(field)
                .and_then(Value::as_i64)
                .is_some_and(|v| v > *value),
        ),
        FieldCondition::MaskedEquals { field, mask, value } => Some(
            siblings
                .get(field)
                .and_then(Value::as_u64)
                .is_some_and(|v| (v & *mask) == *value),
        ),
        FieldCondition::RawScalar(pred) => Some(raw_bytes.is_some_and(|b| pred.evaluate(b))),
        FieldCondition::All { conditions } => {
            for c in conditions {
                if !eval_condition_depth(Some(c), siblings, raw_bytes, depth + 1)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        FieldCondition::Any { conditions } => {
            for c in conditions {
                if eval_condition_depth(Some(c), siblings, raw_bytes, depth + 1)? {
                    return Some(true);
                }
            }
            Some(false)
        }
        FieldCondition::Not { condition } => Some(!eval_condition_depth(
            Some(condition),
            siblings,
            raw_bytes,
            depth + 1,
        )?),
    }
}

pub(crate) fn check_field_constraints(
    field: &FieldSpec,
    path: &str,
    val: &Value,
    issues: &mut Vec<VerificationIssue>,
) {
    if let Some(bounds) = &field.bounds {
        if let Some(num) = val.as_f64() {
            if !num.is_finite() {
                issues.push(VerificationIssue {
                    category: "bounds".into(),
                    path: Some(path.to_owned()),
                    message: format!("non-finite value {num} violates bounds"),
                });
            } else {
                if let Some(min) = bounds.min {
                    if num < min {
                        issues.push(VerificationIssue {
                            category: "bounds".into(),
                            path: Some(path.to_owned()),
                            message: format!("value {num} is below minimum {min}"),
                        });
                    }
                }
                if let Some(max) = bounds.max {
                    if num > max {
                        issues.push(VerificationIssue {
                            category: "bounds".into(),
                            path: Some(path.to_owned()),
                            message: format!("value {num} exceeds maximum {max}"),
                        });
                    }
                }
            }
        }
    }
    if let Some(allowed) = &field.allowed_values {
        if let Some(iv) = val.as_i64() {
            if !allowed.contains(&iv) {
                issues.push(VerificationIssue {
                    category: "bounds".into(),
                    path: Some(path.to_owned()),
                    message: format!("value {iv} not in allowed_values {allowed:?}"),
                });
            }
        }
    }
}

/// Find `terminator` inside `haystack`, stepping by 2 bytes for UTF-16 encodings.
pub(crate) fn find_terminator(
    haystack: &[u8],
    terminator: &[u8],
    encoding: &TextEncoding,
) -> Option<usize> {
    if terminator.is_empty() || haystack.len() < terminator.len() {
        return None;
    }
    let step = match encoding {
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => 2,
        _ => 1,
    };
    let mut i = 0usize;
    while i + terminator.len() <= haystack.len() {
        if &haystack[i..i + terminator.len()] == terminator {
            return Some(i);
        }
        i += step;
    }
    None
}

/// Trim trailing padding bytes (or 2-byte code units for UTF-16LE/BE).
fn trim_fixed_text<'a>(slice: &'a [u8], pad: u8, encoding: &TextEncoding) -> &'a [u8] {
    let mut end = slice.len();
    match encoding {
        TextEncoding::Utf16Le => {
            while end >= 2 && slice[end - 2] == pad && slice[end - 1] == 0x00 {
                end -= 2;
            }
        }
        TextEncoding::Utf16Be => {
            while end >= 2 && slice[end - 2] == 0x00 && slice[end - 1] == pad {
                end -= 2;
            }
        }
        _ => {
            while end > 0 && slice[end - 1] == pad {
                end -= 1;
            }
        }
    }
    &slice[..end]
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_field_type(
    ft: &FieldType,
    region: &[u8],
    full_carrier: &[u8],
    region_base: usize,
    offset: usize,
    endian: Endian,
    hooks: &dyn SchemaHooks,
    claimed: &mut ClaimTracker,
    path: &str,
    issues: &mut Vec<VerificationIssue>,
    depth: usize,
) -> Result<Value, SchemaError> {
    check_depth(depth)?;
    let abs_base = checked_add(region_base, offset, "field offset")?;
    let claim_len = |claimed: &mut ClaimTracker, len: usize| {
        claimed.claim_range(abs_base, len);
    };

    match ft {
        FieldType::U8 => {
            let v = read_uint(region, offset, ScalarWidth::U8, endian)?;
            claim_len(claimed, 1);
            Ok(Value::UInt(v))
        }
        FieldType::I8 => {
            let v = read_int(region, offset, ScalarWidth::U8, endian)?;
            claim_len(claimed, 1);
            Ok(Value::Int(v))
        }
        FieldType::U16 => {
            let v = read_uint(region, offset, ScalarWidth::U16, endian)?;
            claim_len(claimed, 2);
            Ok(Value::UInt(v))
        }
        FieldType::I16 => {
            let v = read_int(region, offset, ScalarWidth::U16, endian)?;
            claim_len(claimed, 2);
            Ok(Value::Int(v))
        }
        FieldType::U24 => {
            let v = read_uint(region, offset, ScalarWidth::U24, endian)?;
            claim_len(claimed, 3);
            Ok(Value::UInt(v))
        }
        FieldType::I24 => {
            let v = read_int(region, offset, ScalarWidth::U24, endian)?;
            claim_len(claimed, 3);
            Ok(Value::Int(v))
        }
        FieldType::U32 => {
            let v = read_uint(region, offset, ScalarWidth::U32, endian)?;
            claim_len(claimed, 4);
            Ok(Value::UInt(v))
        }
        FieldType::I32 => {
            let v = read_int(region, offset, ScalarWidth::U32, endian)?;
            claim_len(claimed, 4);
            Ok(Value::Int(v))
        }
        FieldType::U64 => {
            let v = read_uint(region, offset, ScalarWidth::U64, endian)?;
            claim_len(claimed, 8);
            Ok(Value::UInt(v))
        }
        FieldType::I64 => {
            let v = read_int(region, offset, ScalarWidth::U64, endian)?;
            claim_len(claimed, 8);
            Ok(Value::Int(v))
        }
        FieldType::F32 => {
            let slice = formatkit_core::bytes_at(region, offset, 4)?;
            let arr: [u8; 4] = slice.try_into().expect("length 4");
            let v = match endian {
                Endian::Little => f32::from_le_bytes(arr),
                Endian::Big => f32::from_be_bytes(arr),
            };
            claim_len(claimed, 4);
            Ok(Value::Float(f64::from(v)))
        }
        FieldType::F64 => {
            let slice = formatkit_core::bytes_at(region, offset, 8)?;
            let arr: [u8; 8] = slice.try_into().expect("length 8");
            let v = match endian {
                Endian::Little => f64::from_le_bytes(arr),
                Endian::Big => f64::from_be_bytes(arr),
            };
            claim_len(claimed, 8);
            Ok(Value::Float(v))
        }
        FieldType::Bool => {
            let v = read_uint(region, offset, ScalarWidth::U8, endian)?;
            claim_len(claimed, 1);
            Ok(Value::Bool(v != 0))
        }
        FieldType::FixedPoint {
            bits,
            frac_bits,
            signed,
        } => {
            let spec = FixedPointSpec::new(*bits, *frac_bits, *signed, endian);
            let len = spec.byte_len().ok_or_else(|| {
                SchemaError::InvalidSchema(format!("invalid FixedPoint bits: {bits}"))
            })?;
            let slice = formatkit_core::bytes_at(region, offset, len)?;
            let val = spec.decode_f64(slice)?;
            claim_len(claimed, len);
            Ok(Value::Float(val))
        }
        FieldType::PackedBcd { bytes: len, digits } => {
            let max_val = packed_bcd_max_for_digits(*len, *digits)?;
            let slice = formatkit_core::bytes_at(region, offset, *len)?;
            let val = decode_packed_bcd(slice, endian)?;
            if let Some(max) = max_val {
                if val > max {
                    return Err(SchemaError::BoundsViolation {
                        path: path.into(),
                        detail: format!(
                            "packed BCD value {val} has non-zero unused high nibble (exceeds {}-digit max {max})",
                            digits.unwrap_or(0)
                        ),
                    });
                }
            }
            claim_len(claimed, *len);
            Ok(Value::UInt(val))
        }
        FieldType::Bitfield {
            width,
            shift,
            bits,
            signed,
        } => {
            if *bits == 0 || *bits > 64 {
                return Err(SchemaError::InvalidSchema(format!(
                    "Bitfield bits must be 1..=64, got {bits}"
                )));
            }
            let mask = if *bits == 64 {
                u64::MAX
            } else {
                (1u64 << *bits) - 1
            };
            let spec = IntFieldSpec::new(offset, width.to_layout(), endian).masked(*shift, mask);
            claimed.claim_bitfield(abs_base, width.byte_len(), *shift, *bits);
            if *signed {
                Ok(Value::Int(spec.read_i64(region)?))
            } else {
                Ok(Value::UInt(spec.read(region)?))
            }
        }
        FieldType::Bitflags { width, flags } => {
            let raw = read_uint(region, offset, *width, endian)?;
            claim_len(claimed, width.byte_len());
            let mut active = Vec::new();
            for (&bit, name) in flags {
                if bit >= 64 {
                    return Err(SchemaError::InvalidSchema(format!(
                        "Bitflags bit index {bit} must be < 64"
                    )));
                }
                if ((raw >> bit) & 1) != 0 {
                    active.push(name.clone());
                }
            }
            Ok(Value::Flags { raw, active })
        }
        FieldType::BitfieldArray {
            count,
            bits_per_entry,
        } => {
            if *bits_per_entry == 0 || *bits_per_entry > 32 {
                return Err(SchemaError::InvalidSchema(format!(
                    "BitfieldArray bits_per_entry must be 1..=32, got {bits_per_entry}"
                )));
            }
            let byte_len = count
                .checked_mul(usize::from(*bits_per_entry))
                .map(|b| b.div_ceil(8))
                .ok_or_else(|| SchemaError::InvalidSchema("BitfieldArray size overflow".into()))?;
            let slice = formatkit_core::bytes_at(region, offset, byte_len)?;
            let mut cursor = LsbBitCursor::new(slice);
            let mut out = Vec::with_capacity(*count);
            for _ in 0..*count {
                let v = cursor
                    .read(u32::from(*bits_per_entry))
                    .ok_or(SchemaError::Core(CoreError::Truncated {
                        offset,
                        needed: byte_len,
                        available: slice.len(),
                    }))?;
                out.push(Value::UInt(u64::from(v)));
            }
            claim_len(claimed, byte_len);
            Ok(Value::Array(out))
        }
        FieldType::FixedString {
            len,
            encoding,
            pad,
            trim,
            on_error,
        } => {
            let slice = formatkit_core::bytes_at(region, offset, *len)?;
            claim_len(claimed, *len);
            let trimmed = if *trim {
                trim_fixed_text(slice, *pad, encoding)
            } else {
                slice
            };
            let text = decode_text_with_policy(trimmed, encoding, *on_error, hooks)?;
            Ok(Value::String(text))
        }
        FieldType::TerminatedString {
            encoding,
            terminator,
            max_len,
            on_error,
        } => {
            if terminator.is_empty() {
                return Err(SchemaError::InvalidSchema(
                    "TerminatedString terminator must be non-empty".into(),
                ));
            }
            let slice = formatkit_core::bytes_at(region, offset, *max_len)?;
            claim_len(claimed, *max_len);
            let raw = match find_terminator(slice, terminator, encoding) {
                Some(pos) => &slice[..pos],
                None => slice,
            };
            let text = decode_text_with_policy(raw, encoding, *on_error, hooks)?;
            Ok(Value::TextEntry {
                raw: raw.to_vec(),
                text: Some(text),
            })
        }
        FieldType::Bytes { len } | FieldType::OpaqueBytes { len } => {
            let slice = formatkit_core::bytes_at(region, offset, *len)?;
            claim_len(claimed, *len);
            Ok(Value::Bytes(slice.to_vec()))
        }
        FieldType::Array {
            elem,
            count,
            stride,
        } => {
            let elem_stride = (*stride)
                .or_else(|| elem.checked_byte_len(depth + 1))
                .ok_or_else(|| {
                    SchemaError::InvalidSchema("Array element has unknown stride".into())
                })?;
            if *count > 0 && elem_stride == 0 {
                return Err(SchemaError::InvalidSchema(
                    "Array element stride must be nonzero".into(),
                ));
            }
            let total_bytes = checked_mul(*count, elem_stride, "Array byte length")?;
            let end = checked_add(offset, total_bytes, "Array end offset")?;
            if end > region.len() {
                return Err(SchemaError::Core(CoreError::Truncated {
                    offset,
                    needed: total_bytes,
                    available: region.len().saturating_sub(offset),
                }));
            }
            let mut items = Vec::with_capacity(*count);
            for idx in 0..*count {
                let delta = checked_mul(idx, elem_stride, "Array element offset")?;
                let elem_off = checked_add(offset, delta, "Array element offset")?;
                let item_path = format!("{path}[{idx}]");
                let val = decode_field_type(
                    elem,
                    region,
                    full_carrier,
                    region_base,
                    elem_off,
                    endian,
                    hooks,
                    claimed,
                    &item_path,
                    issues,
                    depth + 1,
                )?;
                items.push(val);
            }
            Ok(Value::Array(items))
        }
        FieldType::Struct { size, fields } => {
            let mut map = BTreeMap::new();
            let ranges_start = claimed.ranges.len();
            for f in fields {
                if !eval_condition_with_bytes(f.condition.as_ref(), &map, full_carrier) {
                    continue;
                }
                let f_path = format!("{path}.{}", f.name);
                let f_endian = f.endian.unwrap_or(endian);
                let field_off = checked_add(offset, f.offset, "Struct field offset")?;
                let val = decode_field_type(
                    &f.field_type,
                    region,
                    full_carrier,
                    region_base,
                    field_off,
                    f_endian,
                    hooks,
                    claimed,
                    &f_path,
                    issues,
                    depth + 1,
                )?;
                check_field_constraints(f, &f_path, &val, issues);
                map.insert(f.name.clone(), val);
            }
            if let Some(sz) = size {
                let _ = formatkit_core::bytes_at(region, offset, *sz)?;
                let struct_end = checked_add(abs_base, *sz, "Struct end offset")?;
                let merged_sub = normalize_ranges(claimed.ranges[ranges_start..].to_vec());
                let mut cursor = abs_base as u64;
                let end_u64 = struct_end as u64;
                for r in merged_sub {
                    let r_start = r.start.max(abs_base as u64).min(end_u64);
                    let r_end = r.start.saturating_add(r.length).min(end_u64);
                    if r_start > cursor {
                        claimed.push_source_range(SourceRange::new(cursor, r_start - cursor));
                    }
                    if r_end > cursor {
                        cursor = r_end;
                    }
                }
                if cursor < end_u64 {
                    claimed.push_source_range(SourceRange::new(cursor, end_u64 - cursor));
                }
            }
            Ok(Value::Object(map))
        }
        FieldType::Pointer {
            width,
            encoding,
            null_value,
            target,
        } => {
            let raw = read_uint(region, offset, *width, endian)?;
            claim_len(claimed, width.byte_len());
            if *null_value == Some(raw) {
                return Ok(Value::Null);
            }
            let region_end = checked_add(region_base, region.len(), "region end")?;
            let resolved =
                resolve_pointer(raw, encoding, region_base, region_end, full_carrier.len())?;
            let mut reader = ClaimedReader::new(full_carrier);
            let mut decoded_bytes = 0usize;
            let decoded_limit = full_carrier
                .len()
                .saturating_mul(16)
                .saturating_add(1 << 20);
            let val = decode_target_payload(
                &mut reader,
                resolved,
                None,
                target,
                endian,
                hooks,
                path,
                issues,
                depth + 1,
                &mut decoded_bytes,
                decoded_limit,
            )?;
            claim_from_reader(&reader, claimed);
            Ok(val)
        }
    }
}

fn claim_from_reader(reader: &ClaimedReader<'_>, claimed: &mut ClaimTracker) {
    let mut i = 0usize;
    let len = reader.len();
    while i < len {
        if reader.is_claimed(i) {
            let start = i;
            while i < len && reader.is_claimed(i) {
                i += 1;
            }
            claimed.claim_range(start, i - start);
        } else {
            i += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_target_payload(
    reader: &mut ClaimedReader<'_>,
    offset: usize,
    explicit_size: Option<usize>,
    target: &TargetPayloadSpec,
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
    path: &str,
    issues: &mut Vec<VerificationIssue>,
    depth: usize,
    decoded_bytes: &mut usize,
    decoded_limit: usize,
) -> Result<Value, SchemaError> {
    check_depth(depth)?;
    match target {
        TargetPayloadSpec::TerminatedString {
            encoding,
            terminator,
            max_len,
            on_error,
        } => {
            if terminator.is_empty() {
                return Err(SchemaError::InvalidSchema(
                    "TerminatedString terminator must be non-empty".into(),
                ));
            }
            let data = reader.data();
            let limit = max_len
                .map(|m| offset.saturating_add(m).min(data.len()))
                .unwrap_or(data.len());
            let search =
                data.get(offset..limit)
                    .ok_or(SchemaError::Core(CoreError::Truncated {
                        offset,
                        needed: terminator.len(),
                        available: 0,
                    }))?;
            let pos = find_terminator(search, terminator, encoding).ok_or_else(|| {
                SchemaError::Core(CoreError::Malformed(format!(
                    "unterminated string at {offset:#x}"
                )))
            })?;
            let total_len = checked_add(pos, terminator.len(), "TerminatedString length")?;
            charge_decoded_budget(
                decoded_bytes,
                total_len,
                decoded_limit,
                "pointer table decoded bytes",
            )?;
            let claimed_slice = reader.bytes("terminated_string", offset, total_len)?;
            let raw = &claimed_slice[..pos];
            let text = match on_error {
                TextErrorPolicy::Strict => decode_text_lossy(raw, encoding, hooks),
                TextErrorPolicy::Replace | TextErrorPolicy::Ignore => {
                    Some(decode_text_with_policy(raw, encoding, *on_error, hooks)?)
                }
            };
            Ok(Value::TextEntry {
                raw: raw.to_vec(),
                text,
            })
        }
        TargetPayloadSpec::CountedRecords {
            count_width,
            endian,
            record_stride,
            fields,
        } => {
            let enc = endian.unwrap_or(default_endian);
            let cw = count_width.byte_len();
            let count_bytes = reader.bytes("counted_records_count", offset, cw)?;
            let count_u64 = read_uint(count_bytes, 0, *count_width, enc)?;
            let count = usize::try_from(count_u64)
                .map_err(|_| SchemaError::InvalidSchema("CountedRecords count overflow".into()))?;
            if count > 0 && *record_stride == 0 {
                return Err(SchemaError::InvalidSchema(
                    "CountedRecords record_stride must be nonzero".into(),
                ));
            }
            let body_start = checked_add(offset, cw, "CountedRecords body start")?;
            let total_body = checked_mul(count, *record_stride, "CountedRecords size")?;
            charge_decoded_budget(
                decoded_bytes,
                checked_add(cw, total_body, "CountedRecords total size")?,
                decoded_limit,
                "pointer table decoded bytes",
            )?;
            let body_bytes = reader.bytes("counted_records_body", body_start, total_body)?;
            let mut records = Vec::with_capacity(count);
            let mut dummy_claimed = ClaimTracker::new();
            for idx in 0..count {
                let rec_off = checked_mul(idx, *record_stride, "CountedRecords record offset")?;
                let rec_slice = formatkit_core::bytes_at(body_bytes, rec_off, *record_stride)?;
                let rec_base = checked_add(body_start, rec_off, "CountedRecords record base")?;
                let mut map = BTreeMap::new();
                for f in fields {
                    if !eval_condition_with_bytes(f.condition.as_ref(), &map, reader.data()) {
                        continue;
                    }
                    let f_path = format!("{path}.records[{idx}].{}", f.name);
                    let val = decode_field_type(
                        &f.field_type,
                        rec_slice,
                        reader.data(),
                        rec_base,
                        f.offset,
                        f.endian.unwrap_or(enc),
                        hooks,
                        &mut dummy_claimed,
                        &f_path,
                        issues,
                        depth + 1,
                    )?;
                    check_field_constraints(f, &f_path, &val, issues);
                    map.insert(f.name.clone(), val);
                }
                records.push(Value::Object(map));
            }
            let mut obj = BTreeMap::new();
            obj.insert("count".into(), Value::UInt(count as u64));
            obj.insert("records".into(), Value::Array(records));
            Ok(Value::Object(obj))
        }
        TargetPayloadSpec::FixedStruct { size, fields } => {
            charge_decoded_budget(
                decoded_bytes,
                *size,
                decoded_limit,
                "pointer table decoded bytes",
            )?;
            let slice = reader.bytes("fixed_struct", offset, *size)?;
            let mut map = BTreeMap::new();
            let mut dummy_claimed = ClaimTracker::new();
            for f in fields {
                if !eval_condition_with_bytes(f.condition.as_ref(), &map, reader.data()) {
                    continue;
                }
                let f_path = format!("{path}.{}", f.name);
                let val = decode_field_type(
                    &f.field_type,
                    slice,
                    reader.data(),
                    offset,
                    f.offset,
                    f.endian.unwrap_or(default_endian),
                    hooks,
                    &mut dummy_claimed,
                    &f_path,
                    issues,
                    depth + 1,
                )?;
                check_field_constraints(f, &f_path, &val, issues);
                map.insert(f.name.clone(), val);
            }
            Ok(Value::Object(map))
        }
        TargetPayloadSpec::RawBytes { len } => {
            let size = (*len).or(explicit_size).ok_or_else(|| {
                SchemaError::InvalidSchema("RawBytes target requires explicit length".into())
            })?;
            charge_decoded_budget(
                decoded_bytes,
                size,
                decoded_limit,
                "pointer table decoded bytes",
            )?;
            let slice = reader.bytes("raw_bytes_target", offset, size)?;
            Ok(Value::Bytes(slice.to_vec()))
        }
    }
}

pub(crate) fn read_scalar_value(
    bytes: &[u8],
    offset: usize,
    elem: ScalarType,
    endian: Endian,
) -> Result<Value, SchemaError> {
    match elem {
        ScalarType::U8 => Ok(Value::UInt(read_uint(
            bytes,
            offset,
            ScalarWidth::U8,
            endian,
        )?)),
        ScalarType::I8 => Ok(Value::Int(read_int(
            bytes,
            offset,
            ScalarWidth::U8,
            endian,
        )?)),
        ScalarType::U16 => Ok(Value::UInt(read_uint(
            bytes,
            offset,
            ScalarWidth::U16,
            endian,
        )?)),
        ScalarType::I16 => Ok(Value::Int(read_int(
            bytes,
            offset,
            ScalarWidth::U16,
            endian,
        )?)),
        ScalarType::U24 => Ok(Value::UInt(read_uint(
            bytes,
            offset,
            ScalarWidth::U24,
            endian,
        )?)),
        ScalarType::I24 => Ok(Value::Int(read_int(
            bytes,
            offset,
            ScalarWidth::U24,
            endian,
        )?)),
        ScalarType::U32 => Ok(Value::UInt(read_uint(
            bytes,
            offset,
            ScalarWidth::U32,
            endian,
        )?)),
        ScalarType::I32 => Ok(Value::Int(read_int(
            bytes,
            offset,
            ScalarWidth::U32,
            endian,
        )?)),
        ScalarType::U64 => Ok(Value::UInt(read_uint(
            bytes,
            offset,
            ScalarWidth::U64,
            endian,
        )?)),
        ScalarType::I64 => Ok(Value::Int(read_int(
            bytes,
            offset,
            ScalarWidth::U64,
            endian,
        )?)),
        ScalarType::F32 => {
            let s = formatkit_core::bytes_at(bytes, offset, 4)?;
            let arr: [u8; 4] = s.try_into().expect("4 bytes");
            let v = match endian {
                Endian::Little => f32::from_le_bytes(arr),
                Endian::Big => f32::from_be_bytes(arr),
            };
            Ok(Value::Float(f64::from(v)))
        }
        ScalarType::F64 => {
            let s = formatkit_core::bytes_at(bytes, offset, 8)?;
            let arr: [u8; 8] = s.try_into().expect("8 bytes");
            let v = match endian {
                Endian::Little => f64::from_le_bytes(arr),
                Endian::Big => f64::from_be_bytes(arr),
            };
            Ok(Value::Float(v))
        }
    }
}

pub(crate) fn write_scalar_value(
    bytes: &mut [u8],
    offset: usize,
    elem: ScalarType,
    endian: Endian,
    val: &Value,
) -> Result<(), SchemaError> {
    match elem {
        ScalarType::U8 => {
            let v = val.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(bytes, offset, ScalarWidth::U8, endian, v)
        }
        ScalarType::I8 => {
            let v = val.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(bytes, offset, ScalarWidth::U8, endian, v)
        }
        ScalarType::U16 => {
            let v = val.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(bytes, offset, ScalarWidth::U16, endian, v)
        }
        ScalarType::I16 => {
            let v = val.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(bytes, offset, ScalarWidth::U16, endian, v)
        }
        ScalarType::U24 => {
            let v = val.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(bytes, offset, ScalarWidth::U24, endian, v)
        }
        ScalarType::I24 => {
            let v = val.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(bytes, offset, ScalarWidth::U24, endian, v)
        }
        ScalarType::U32 => {
            let v = val.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(bytes, offset, ScalarWidth::U32, endian, v)
        }
        ScalarType::I32 => {
            let v = val.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(bytes, offset, ScalarWidth::U32, endian, v)
        }
        ScalarType::U64 => {
            let v = val.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(bytes, offset, ScalarWidth::U64, endian, v)
        }
        ScalarType::I64 => {
            let v = val.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(bytes, offset, ScalarWidth::U64, endian, v)
        }
        ScalarType::F32 => {
            let v = val.as_f64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected float".into(),
            })? as f32;
            let dst = formatkit_core::bytes_at_mut(bytes, offset, 4)?;
            dst.copy_from_slice(&match endian {
                Endian::Little => v.to_le_bytes(),
                Endian::Big => v.to_be_bytes(),
            });
            Ok(())
        }
        ScalarType::F64 => {
            let v = val.as_f64().ok_or_else(|| SchemaError::EditFailed {
                path: "lut".into(),
                detail: "expected float".into(),
            })?;
            let dst = formatkit_core::bytes_at_mut(bytes, offset, 8)?;
            dst.copy_from_slice(&match endian {
                Endian::Little => v.to_le_bytes(),
                Endian::Big => v.to_be_bytes(),
            });
            Ok(())
        }
    }
}

pub(crate) fn resolve_count(
    count: &CountSpec,
    region: &[u8],
    header_bytes: usize,
    trailer_bytes: usize,
    stride: usize,
    default_endian: Endian,
) -> Result<usize, SchemaError> {
    if stride == 0 {
        return Err(SchemaError::InvalidSchema("stride must be nonzero".into()));
    }
    match count {
        CountSpec::Fixed { count } => Ok(*count),
        CountSpec::FillRemaining => {
            let overhead = header_bytes
                .checked_add(trailer_bytes)
                .ok_or_else(|| SchemaError::InvalidSchema("header+trailer overflow".into()))?;
            if region.len() < overhead {
                return Err(SchemaError::Core(CoreError::Truncated {
                    offset: 0,
                    needed: overhead,
                    available: region.len(),
                }));
            }
            let avail = region.len() - overhead;
            let body = formatkit_core::bytes_at(region, header_bytes, avail)?;
            let records = RuntimeFixedRecords::new(body, stride)?;
            Ok(records.len())
        }
        CountSpec::HeaderField {
            offset,
            width,
            endian,
        } => {
            let n = read_uint(region, *offset, *width, endian.unwrap_or(default_endian))?;
            usize::try_from(n).map_err(|_| SchemaError::InvalidSchema("count overflow".into()))
        }
        CountSpec::UntilSentinel => {
            let overhead = header_bytes
                .checked_add(trailer_bytes)
                .ok_or_else(|| SchemaError::InvalidSchema("header+trailer overflow".into()))?;
            if region.len() < overhead {
                return Err(SchemaError::Core(CoreError::Truncated {
                    offset: 0,
                    needed: overhead,
                    available: region.len(),
                }));
            }
            Ok((region.len() - overhead) / stride)
        }
    }
}

fn matches_sentinel(
    row: &[u8],
    sentinel: &SentinelSpec,
    default_endian: Endian,
) -> Result<bool, SchemaError> {
    match sentinel {
        SentinelSpec::FieldEquals {
            offset,
            width,
            endian,
            value,
        } => {
            let v = read_uint(row, *offset, *width, endian.unwrap_or(default_endian))?;
            Ok(v == *value)
        }
        SentinelSpec::RowBytes { bytes } => Ok(row == bytes.as_slice()),
        SentinelSpec::IgnoreLastRow => Ok(false),
    }
}

/// Compute `(active_rows, consumed_rows)` for a `RecordTable` honoring `terminator`.
pub(crate) fn active_record_count(
    records: &RuntimeFixedRecords<'_>,
    terminator: Option<&SentinelSpec>,
    default_endian: Endian,
) -> Result<(usize, usize), SchemaError> {
    match terminator {
        None => Ok((records.len(), records.len())),
        Some(SentinelSpec::IgnoreLastRow) => {
            if records.is_empty() {
                Ok((0, 0))
            } else {
                Ok((records.len() - 1, records.len()))
            }
        }
        Some(sent) => {
            for (row_idx, row_bytes) in records.iter().enumerate() {
                if matches_sentinel(row_bytes, sent, default_endian)? {
                    return Ok((row_idx, row_idx + 1));
                }
            }
            Ok((records.len(), records.len()))
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum LutScalar {
    Int(i128),
    Float(f64),
}

impl LutScalar {
    fn from_value(v: &Value) -> Self {
        match v {
            Value::Int(n) => Self::Int(i128::from(*n)),
            Value::UInt(n) => Self::Int(i128::from(*n)),
            Value::Float(f) => Self::Float(*f),
            other => Self::Float(other.as_f64().unwrap_or(0.0)),
        }
    }

    fn as_f64(self) -> f64 {
        match self {
            Self::Int(n) => n as f64,
            Self::Float(f) => f,
        }
    }

    fn is_finite(self) -> bool {
        match self {
            Self::Int(_) => true,
            Self::Float(f) => f.is_finite(),
        }
    }

    fn partial_cmp_exact(self, other: Self) -> Option<core::cmp::Ordering> {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => Some(a.cmp(&b)),
            (Self::Float(a), Self::Float(b)) => a.partial_cmp(&b),
            (a, b) => a.as_f64().partial_cmp(&b.as_f64()),
        }
    }

    fn eq_exact(self, other: Self) -> bool {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a == b,
            (a, b) => a.as_f64() == b.as_f64(),
        }
    }
}

impl core::fmt::Display for LutScalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Int(n) => write!(f, "{n}"),
            Self::Float(v) => write!(f, "{v}"),
        }
    }
}

/// Validate all [`LutInvariants`] over `values` and append any violations to `issues`.
pub(crate) fn check_lut_invariants(
    values: &[Value],
    invariants: &LutInvariants,
    prefix: &str,
    issues: &mut Vec<VerificationIssue>,
) {
    let scalars: Vec<LutScalar> = values.iter().map(LutScalar::from_value).collect();
    let any_invariant = invariants.min.is_some()
        || invariants.max.is_some()
        || invariants.monotonic.is_some()
        || invariants.periodic.is_some();

    for (i, &scalar) in scalars.iter().enumerate() {
        if any_invariant && !scalar.is_finite() {
            issues.push(VerificationIssue {
                category: "lut_invariant".into(),
                path: Some(format!("{prefix}lut[{i}]")),
                message: format!("LUT value {scalar} is non-finite"),
            });
            continue;
        }
        let num = scalar.as_f64();
        if let Some(min) = invariants.min {
            if num < min {
                issues.push(VerificationIssue {
                    category: "lut_invariant".into(),
                    path: Some(format!("{prefix}lut[{i}]")),
                    message: format!("LUT value {scalar} below min {min}"),
                });
            }
        }
        if let Some(max) = invariants.max {
            if num > max {
                issues.push(VerificationIssue {
                    category: "lut_invariant".into(),
                    path: Some(format!("{prefix}lut[{i}]")),
                    message: format!("LUT value {scalar} above max {max}"),
                });
            }
        }
    }

    if let Some(mono) = invariants.monotonic {
        for i in 1..scalars.len() {
            let ord = scalars[i].partial_cmp_exact(scalars[i - 1]);
            let ok = match mono {
                Monotonicity::NonDecreasing => matches!(
                    ord,
                    Some(core::cmp::Ordering::Greater | core::cmp::Ordering::Equal)
                ),
                Monotonicity::StrictlyIncreasing => {
                    matches!(ord, Some(core::cmp::Ordering::Greater))
                }
                Monotonicity::NonIncreasing => matches!(
                    ord,
                    Some(core::cmp::Ordering::Less | core::cmp::Ordering::Equal)
                ),
                Monotonicity::StrictlyDecreasing => matches!(ord, Some(core::cmp::Ordering::Less)),
            };
            if !ok {
                issues.push(VerificationIssue {
                    category: "lut_invariant".into(),
                    path: Some(format!("{prefix}lut[{i}]")),
                    message: format!(
                        "LUT monotonicity {:?} violated between {} and {}",
                        mono,
                        scalars[i - 1],
                        scalars[i]
                    ),
                });
            }
        }
    }

    if let Some(period) = invariants.periodic {
        if period == 0 {
            issues.push(VerificationIssue {
                category: "lut_invariant".into(),
                path: None,
                message: "LUT period must be nonzero".into(),
            });
        } else {
            for i in 0..scalars.len().saturating_sub(period) {
                if !scalars[i].eq_exact(scalars[i + period]) {
                    issues.push(VerificationIssue {
                        category: "lut_invariant".into(),
                        path: Some(format!("{prefix}lut[{i}]")),
                        message: format!(
                            "LUT periodicity ({period}) violated: [{}]={} != [{}]={}",
                            i,
                            scalars[i],
                            i + period,
                            scalars[i + period]
                        ),
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_body(
    body: &BodySpec,
    region: &[u8],
    full_carrier: &[u8],
    region_base: usize,
    endian: Endian,
    hooks: &dyn SchemaHooks,
    claimed: &mut ClaimTracker,
    prefix: &str,
    issues: &mut Vec<VerificationIssue>,
    depth: usize,
) -> Result<(Value, usize), SchemaError> {
    check_depth(depth)?;
    match body {
        BodySpec::SparseFields { fields } => {
            let mut map = BTreeMap::new();
            let mut max_end = 0usize;
            for f in fields {
                if !eval_condition_with_bytes(f.condition.as_ref(), &map, full_carrier) {
                    continue;
                }
                let f_path = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix}.{}", f.name)
                };
                let f_endian = f.endian.unwrap_or(endian);
                let val = decode_field_type(
                    &f.field_type,
                    region,
                    full_carrier,
                    region_base,
                    f.offset,
                    f_endian,
                    hooks,
                    claimed,
                    &f_path,
                    issues,
                    depth + 1,
                )?;
                check_field_constraints(f, &f_path, &val, issues);
                if let Some(len) = f.field_type.checked_byte_len(depth + 1) {
                    max_end = max_end.max(f.offset.saturating_add(len));
                }
                map.insert(f.name.clone(), val);
            }
            Ok((Value::Object(map), max_end.max(region.len())))
        }
        BodySpec::RecordTable {
            header_bytes,
            trailer_bytes,
            stride,
            count,
            terminator,
            fields,
            discriminator,
        } => {
            if *header_bytes > 0 {
                let _ = formatkit_core::bytes_at(region, 0, *header_bytes)?;
                claimed.claim_range(region_base, *header_bytes);
            }
            let max_rows = resolve_count(
                count,
                region,
                *header_bytes,
                *trailer_bytes,
                *stride,
                endian,
            )?;
            let table_byte_len = checked_mul(max_rows, *stride, "RecordTable size")?;
            let table_slice = formatkit_core::bytes_at(region, *header_bytes, table_byte_len)?;
            let records = RuntimeFixedRecords::new(table_slice, *stride)?;

            let (active_rows, consumed_rows) =
                active_record_count(&records, terminator.as_ref(), endian)?;
            let mut decoded_rows = Vec::with_capacity(active_rows);
            let rows_start = checked_add(region_base, *header_bytes, "RecordTable rows start")?;

            for (row_idx, row_bytes) in records.iter().take(active_rows).enumerate() {
                let row_delta = checked_mul(row_idx, *stride, "RecordTable row offset")?;
                let row_base = checked_add(rows_start, row_delta, "RecordTable row base")?;

                let row_claims_start = claimed.ranges.len();
                let mut row_map = BTreeMap::new();
                for f in fields {
                    if !eval_condition_with_bytes(f.condition.as_ref(), &row_map, full_carrier) {
                        continue;
                    }
                    let f_path = if prefix.is_empty() {
                        format!("rows[{row_idx}].{}", f.name)
                    } else {
                        format!("{prefix}.rows[{row_idx}].{}", f.name)
                    };
                    let val = decode_field_type(
                        &f.field_type,
                        row_bytes,
                        full_carrier,
                        row_base,
                        f.offset,
                        f.endian.unwrap_or(endian),
                        hooks,
                        claimed,
                        &f_path,
                        issues,
                        depth + 1,
                    )?;
                    check_field_constraints(f, &f_path, &val, issues);
                    row_map.insert(f.name.clone(), val);
                }

                if let Some(disc) = discriminator {
                    let tag = read_uint(
                        row_bytes,
                        disc.tag_offset,
                        disc.tag_width,
                        disc.endian.unwrap_or(endian),
                    )?;
                    let tag_abs = checked_add(row_base, disc.tag_offset, "discriminator tag")?;
                    let tag_len = disc.tag_width.byte_len();
                    let tag_start = tag_abs as u64;
                    let tag_end = tag_start.saturating_add(tag_len as u64);
                    if let Some(variant) = disc.variants.get(&tag) {
                        row_map.insert("_variant".into(), Value::String(variant.name.clone()));
                        for vf in &variant.fields {
                            if !eval_condition_with_bytes(
                                vf.condition.as_ref(),
                                &row_map,
                                full_carrier,
                            ) {
                                continue;
                            }
                            let f_path = if prefix.is_empty() {
                                format!("rows[{row_idx}].{}", vf.name)
                            } else {
                                format!("{prefix}.rows[{row_idx}].{}", vf.name)
                            };
                            let val = decode_field_type(
                                &vf.field_type,
                                row_bytes,
                                full_carrier,
                                row_base,
                                vf.offset,
                                vf.endian.unwrap_or(endian),
                                hooks,
                                claimed,
                                &f_path,
                                issues,
                                depth + 1,
                            )?;
                            check_field_constraints(vf, &f_path, &val, issues);
                            row_map.insert(vf.name.clone(), val);
                        }
                    } else {
                        issues.push(VerificationIssue {
                            category: "body".into(),
                            path: Some(format!("rows[{row_idx}]")),
                            message: format!("unknown tagged-union discriminator {tag}"),
                        });
                    }
                    // Claim the discriminator tag only if the row's decoded fields did not already cover it.
                    let merged_row = normalize_ranges(claimed.ranges[row_claims_start..].to_vec());
                    let already_claimed = merged_row.iter().any(|r| {
                        r.start <= tag_start && r.start.saturating_add(r.length) >= tag_end
                    });
                    if !already_claimed {
                        claimed.claim_range(tag_abs, tag_len);
                    }
                }
                decoded_rows.push(Value::Object(row_map));
            }
            if consumed_rows > active_rows {
                let sent_delta = checked_mul(active_rows, *stride, "RecordTable sentinel offset")?;
                let sent_base = checked_add(rows_start, sent_delta, "RecordTable sentinel base")?;
                claimed.claim_range(sent_base, *stride);
            }

            let consumed_bytes = checked_mul(consumed_rows, *stride, "RecordTable consumed bytes")?;
            let rows_end = checked_add(*header_bytes, consumed_bytes, "RecordTable rows end")?;
            if *trailer_bytes > 0 {
                let _ = formatkit_core::bytes_at(region, rows_end, *trailer_bytes)?;
                let trailer_abs = checked_add(region_base, rows_end, "RecordTable trailer")?;
                claimed.claim_range(trailer_abs, *trailer_bytes);
            }
            let total_consumed = checked_add(rows_end, *trailer_bytes, "RecordTable total")?;

            let mut obj = BTreeMap::new();
            obj.insert("rows".into(), Value::Array(decoded_rows));
            Ok((Value::Object(obj), total_consumed))
        }
        BodySpec::Lut {
            header_bytes,
            trailer_bytes,
            elem,
            endian: lut_endian,
            count,
            invariants,
        } => {
            if *header_bytes > 0 {
                let _ = formatkit_core::bytes_at(region, 0, *header_bytes)?;
                claimed.claim_range(region_base, *header_bytes);
            }
            let enc = lut_endian.unwrap_or(endian);
            let elem_len = elem.byte_len();
            let n = resolve_count(count, region, *header_bytes, *trailer_bytes, elem_len, enc)?;
            let data_len = checked_mul(n, elem_len, "LUT size")?;
            let data_slice = formatkit_core::bytes_at(region, *header_bytes, data_len)?;
            let data_abs = checked_add(region_base, *header_bytes, "LUT data offset")?;
            claimed.claim_range(data_abs, data_len);

            let mut values = Vec::with_capacity(n);
            for i in 0..n {
                let elem_off = checked_mul(i, elem_len, "LUT element offset")?;
                let val = read_scalar_value(data_slice, elem_off, *elem, enc)?;
                values.push(val);
            }

            check_lut_invariants(&values, invariants, prefix, issues);

            let lut_end = checked_add(*header_bytes, data_len, "LUT end")?;
            if *trailer_bytes > 0 {
                let _ = formatkit_core::bytes_at(region, lut_end, *trailer_bytes)?;
                let trailer_abs = checked_add(region_base, lut_end, "LUT trailer")?;
                claimed.claim_range(trailer_abs, *trailer_bytes);
            }
            let total_consumed = checked_add(lut_end, *trailer_bytes, "LUT total")?;
            let mut obj = BTreeMap::new();
            obj.insert("lut".into(), Value::Array(values));
            Ok((Value::Object(obj), total_consumed))
        }
        BodySpec::PointerTable { index, target, .. } => {
            let enc = index.endian.unwrap_or(endian);
            let count = resolve_count(
                &index.count,
                region,
                index.table_offset,
                0,
                index.entry_stride,
                enc,
            )?;
            let table_start = checked_add(region_base, index.table_offset, "PointerTable start")?;
            let table_bytes_len = checked_mul(count, index.entry_stride, "PointerTable index")?;
            let table_end = checked_add(table_start, table_bytes_len, "PointerTable end")?;
            // Validate table bounds BEFORE allocating `entries` capacity.
            let _ = formatkit_core::bytes_at(full_carrier, table_start, table_bytes_len)?;

            let mut reader = ClaimedReader::new(full_carrier);
            if index.table_offset > 0 {
                // Claim any leading header bytes (for example count header) if covered by HeaderField
                if let CountSpec::HeaderField { offset, width, .. } = &index.count {
                    let count_abs = checked_add(region_base, *offset, "PointerTable count header")?;
                    reader.claim("pointer_table_count", count_abs, width.byte_len())?;
                }
            }

            let mut entries = Vec::with_capacity(count);
            let mut size_cursor = match &index.encoding {
                PointerEncoding::SizeTable { pool_base, .. } => *pool_base,
                _ => 0,
            };
            let decoded_limit = full_carrier
                .len()
                .saturating_mul(16)
                .saturating_add(1 << 20);
            let mut decoded_bytes = 0usize;

            for i in 0..count {
                let entry_delta = checked_mul(i, index.entry_stride, "PointerTable entry offset")?;
                let entry_at = checked_add(table_start, entry_delta, "PointerTable entry")?;
                let entry_slice = reader.bytes("pointer_entry", entry_at, index.entry_stride)?;
                let raw = read_uint(entry_slice, index.pointer_offset, index.pointer_width, enc)?;

                if index.null_value == Some(raw) {
                    entries.push(Value::Null);
                    continue;
                }

                let (resolved_off, explicit_size) = match &index.encoding {
                    PointerEncoding::SizeTable { align, .. } => {
                        let sz = usize::try_from(raw).map_err(|_| {
                            SchemaError::InvalidSchema("SizeTable entry overflow".into())
                        })?;
                        let start = size_cursor;
                        let step = checked_align_up(sz, *align, "SizeTable entry")?;
                        size_cursor = checked_add(size_cursor, step, "SizeTable cursor")?;
                        (start, Some(sz))
                    }
                    other => {
                        let off = resolve_pointer(
                            raw,
                            other,
                            table_start,
                            table_end,
                            full_carrier.len(),
                        )?;
                        if index.alignment > 1 && off % index.alignment != 0 {
                            return Err(SchemaError::Core(CoreError::InvalidField {
                                what: "pointer alignment",
                                value: off as u64,
                            }));
                        }
                        (off, None)
                    }
                };

                let entry_path = if prefix.is_empty() {
                    format!("entries[{i}]")
                } else {
                    format!("{prefix}.entries[{i}]")
                };
                let val = decode_target_payload(
                    &mut reader,
                    resolved_off,
                    explicit_size,
                    target,
                    enc,
                    hooks,
                    &entry_path,
                    issues,
                    depth + 1,
                    &mut decoded_bytes,
                    decoded_limit,
                )?;
                entries.push(val);
            }

            claim_from_reader(&reader, claimed);
            let mut obj = BTreeMap::new();
            obj.insert("entries".into(), Value::Array(entries));
            Ok((Value::Object(obj), region.len()))
        }
        BodySpec::Container {
            directory,
            codec_column,
            child_schema,
        } => {
            let count = resolve_count(
                &directory.count,
                region,
                directory.table_offset,
                0,
                directory.stride,
                endian,
            )?;
            let table_start = checked_add(region_base, directory.table_offset, "Container table")?;
            let table_len = checked_mul(count, directory.stride, "Container directory")?;
            let table_end = checked_add(table_start, table_len, "Container directory end")?;
            // Validate directory bounds BEFORE allocating `members` capacity.
            let _ = formatkit_core::bytes_at(full_carrier, table_start, table_len)?;

            if let CountSpec::HeaderField { offset, width, .. } = &directory.count {
                let count_abs = checked_add(region_base, *offset, "Container count header")?;
                claimed.claim_range(count_abs, width.byte_len());
            }
            claimed.claim_range(table_start, table_len);

            let decoded_limit = full_carrier
                .len()
                .saturating_mul(16)
                .saturating_add(1 << 20);
            let mut decoded_bytes = 0usize;
            let mut members = Vec::with_capacity(count);
            for i in 0..count {
                let entry_delta = checked_mul(i, directory.stride, "Container entry offset")?;
                let entry_at = checked_add(table_start, entry_delta, "Container entry")?;
                let entry_slice =
                    formatkit_core::bytes_at(full_carrier, entry_at, directory.stride)?;
                let raw_off = read_uint(
                    entry_slice,
                    directory.offset_field.offset,
                    directory.offset_field.width,
                    directory.offset_field.endian.unwrap_or(endian),
                )?;
                let stored_size_u64 = read_uint(
                    entry_slice,
                    directory.size_field.offset,
                    directory.size_field.width,
                    directory.size_field.endian.unwrap_or(endian),
                )?;
                let stored_size = usize::try_from(stored_size_u64).map_err(|_| {
                    SchemaError::InvalidSchema("Container stored_size overflow".into())
                })?;
                let raw_size = match &directory.raw_size_field {
                    Some(rf) => {
                        let rs_u64 = read_uint(
                            entry_slice,
                            rf.offset,
                            rf.width,
                            rf.endian.unwrap_or(endian),
                        )?;
                        Some(usize::try_from(rs_u64).map_err(|_| {
                            SchemaError::InvalidSchema("Container raw_size overflow".into())
                        })?)
                    }
                    None => None,
                };
                let offset = resolve_pointer(
                    raw_off,
                    &directory.pointer_encoding,
                    table_start,
                    table_end,
                    full_carrier.len(),
                )?;
                let stored_bytes = formatkit_core::bytes_at(full_carrier, offset, stored_size)?;
                claimed.claim_range(offset, stored_size);
                charge_decoded_budget(
                    &mut decoded_bytes,
                    stored_size,
                    decoded_limit,
                    "container decoded bytes",
                )?;

                let payload_bytes = if let Some(dispatch) = codec_column {
                    let is_raw = dispatch.raw_when_raw_size_zero && raw_size == Some(0);
                    if is_raw {
                        stored_bytes.to_vec()
                    } else {
                        let decoded =
                            hooks.codec_decode(&dispatch.codec_name, stored_bytes, raw_size)?;
                        if decoded.len() > stored_size {
                            charge_decoded_budget(
                                &mut decoded_bytes,
                                decoded.len() - stored_size,
                                decoded_limit,
                                "container decoded bytes",
                            )?;
                        }
                        decoded
                    }
                } else {
                    stored_bytes.to_vec()
                };

                let mut member_obj = BTreeMap::new();
                if let Some(nf) = &directory.name_field {
                    let ns = formatkit_core::bytes_at(entry_slice, nf.offset, nf.len)?;
                    let trimmed = trim_fixed_text(ns, nf.pad, &nf.encoding);
                    let name_str =
                        decode_text_lossy(trimmed, &nf.encoding, hooks).unwrap_or_default();
                    member_obj.insert("name".into(), Value::String(name_str));
                }
                member_obj.insert("offset".into(), Value::UInt(offset as u64));
                member_obj.insert("size".into(), Value::UInt(stored_size as u64));
                if let Some(rs) = raw_size {
                    member_obj.insert("raw_size".into(), Value::UInt(rs as u64));
                }
                if let Some(child) = child_schema {
                    let decoded_child = decode_with_depth(child, &payload_bytes, hooks, depth + 1)?;
                    member_obj.insert("decoded".into(), decoded_child.value);
                } else {
                    member_obj.insert("data".into(), Value::Bytes(payload_bytes));
                }
                members.push(Value::Object(member_obj));
            }

            let mut obj = BTreeMap::new();
            obj.insert("members".into(), Value::Array(members));
            Ok((Value::Object(obj), region.len()))
        }
        BodySpec::Segmented { segments } => {
            let mut cursor = 0usize;
            let mut seg_map = BTreeMap::new();
            for seg in segments {
                let seg_start = seg.offset.unwrap_or(cursor);
                let seg_abs = checked_add(region_base, seg_start, "segment start")?;
                let seg_slice =
                    match seg.length {
                        Some(len) => formatkit_core::bytes_at(region, seg_start, len)?,
                        None => region.get(seg_start..).ok_or(SchemaError::Core(
                            CoreError::Truncated {
                                offset: seg_abs,
                                needed: 1,
                                available: 0,
                            },
                        ))?,
                    };
                let seg_prefix = if prefix.is_empty() {
                    seg.name.clone()
                } else {
                    format!("{prefix}.{}", seg.name)
                };
                let (val, consumed) = decode_body(
                    &seg.body,
                    seg_slice,
                    full_carrier,
                    seg_abs,
                    seg.endian.unwrap_or(endian),
                    hooks,
                    claimed,
                    &seg_prefix,
                    issues,
                    depth + 1,
                )?;
                let adv = seg.length.unwrap_or(consumed);
                cursor = checked_add(seg_start, adv, "segment cursor")?;
                seg_map.insert(seg.name.clone(), val);
            }
            Ok((Value::Object(seg_map), cursor))
        }
    }
}

/// Audit raw (unmerged) `claimed` ranges against `coverage` and `total_len`.
///
/// Under [`CoverageMode::Exact`], overlapping claims are NOT silently merged
/// before calling [`audit_exact_tiling`], so overlapping fields or segments
/// fail loudly with [`SchemaError::CoverageViolation`].
pub(crate) fn audit_coverage(
    coverage: CoverageMode,
    claimed: &ClaimTracker,
    total_len: usize,
) -> Result<(), SchemaError> {
    if coverage == CoverageMode::Exact {
        if let Some(overlap) = claimed.bitfield_overlaps.first() {
            return Err(SchemaError::CoverageViolation(overlap.clone()));
        }
        let mut sorted: Vec<SourceRange> = claimed
            .ranges
            .iter()
            .copied()
            .filter(|r| r.length > 0)
            .collect();
        sorted.sort_unstable_by_key(|r| (r.start, r.length));
        audit_exact_tiling(sorted.into_iter().enumerate(), 0, total_len as u64)
            .map_err(|e| SchemaError::CoverageViolation(e.to_string()))?;
    }
    Ok(())
}

/// Internal decode helper shared by [`decode`], [`crate::patch`], and [`crate::verify`].
pub(crate) fn decode_body_with_issues(
    schema: &SchemaDoc,
    transformed: &[u8],
    hooks: &dyn SchemaHooks,
    issues: &mut Vec<VerificationIssue>,
    depth: usize,
) -> Result<(DecodedDoc, ClaimTracker), SchemaError> {
    check_depth(depth)?;
    let mut claimed = ClaimTracker::new();
    for spec in &schema.checksums {
        if spec
            .stored_offset
            .checked_add(spec.stored_width)
            .is_some_and(|end| end <= transformed.len())
        {
            claimed.claim_range(spec.stored_offset, spec.stored_width);
        }
    }
    let (value, _) = decode_body(
        &schema.body,
        transformed,
        transformed,
        0,
        schema.endian,
        hooks,
        &mut claimed,
        "",
        issues,
        depth,
    )?;
    let normalized = normalize_ranges(claimed.ranges.clone());
    let gaps = compute_unclaimed_gaps(transformed, &normalized);
    let doc = DecodedDoc {
        schema_id: schema.id.clone(),
        value,
        claimed_ranges: normalized,
        unclaimed_gaps: gaps,
        checksum_results: Vec::new(),
    };
    Ok((doc, claimed))
}

fn decode_with_depth(
    schema: &SchemaDoc,
    bytes: &[u8],
    hooks: &dyn SchemaHooks,
    depth: usize,
) -> Result<DecodedDoc, SchemaError> {
    check_depth(depth)?;
    if schema.schema_version != SCHEMA_VERSION_1 {
        return Err(SchemaError::InvalidSchema(format!(
            "unsupported schema_version `{}`, expected `{SCHEMA_VERSION_1}`",
            schema.schema_version
        )));
    }
    check_guards(&schema.outer_guards, bytes, schema.endian)?;
    let transformed = apply_transforms_forward(&schema.transforms, bytes, hooks)?;
    check_guards(&schema.inner_guards, &transformed, schema.endian)?;

    let mut issues = Vec::new();
    let (mut doc, raw_claimed) =
        decode_body_with_issues(schema, &transformed, hooks, &mut issues, depth)?;

    audit_coverage(schema.coverage, &raw_claimed, transformed.len())?;

    if let Some(issue) = issues.into_iter().next() {
        return Err(SchemaError::BoundsViolation {
            path: issue.path.unwrap_or_default(),
            detail: issue.message,
        });
    }

    let mut checksum_results = Vec::with_capacity(schema.checksums.len());
    for spec in &schema.checksums {
        if !checksum_condition_holds(spec, &transformed, schema.endian)? {
            continue;
        }
        let status = verify_checksum(spec, &transformed, schema.endian, hooks)?;
        if !status.ok {
            return Err(SchemaError::ChecksumMismatch {
                name: status.name,
                expected: status.expected,
                actual: status.actual,
            });
        }
        checksum_results.push(status);
    }
    doc.checksum_results = checksum_results;

    if let Some(validator_name) = &schema.metadata.validator_hook {
        hooks.validate(validator_name, &doc)?;
    }

    Ok(doc)
}

/// Decode `bytes` using `schema` and `hooks`.
///
/// Pipeline order:
/// 1. Validate `schema_version` (`formatkit.schema/1`).
/// 2. Verify `outer_guards` on raw `bytes`.
/// 3. Apply `transforms` in forward order.
/// 4. Verify `inner_guards` on transformed bytes.
/// 5. Decode `body` and collect claimed byte ranges & unclaimed gaps.
/// 6. Enforce [`CoverageMode::Exact`] tiling when configured.
/// 7. Verify all declared `checksums`.
/// 8. Run `metadata.validator_hook` when configured.
pub fn decode(
    schema: &SchemaDoc,
    bytes: &[u8],
    hooks: &dyn SchemaHooks,
) -> Result<DecodedDoc, SchemaError> {
    decode_with_depth(schema, bytes, hooks, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_condition_at_max_schema_depth_does_not_invert_to_true() {
        let siblings = BTreeMap::new();

        // Build `Not(Not(...(Always)...))` with `MAX_SCHEMA_DEPTH + 1` nested `Not` wrappers
        // so the innermost `Always` sits at `depth = MAX_SCHEMA_DEPTH + 1 > MAX_SCHEMA_DEPTH`.
        // Previously, the `Not` at `depth == MAX_SCHEMA_DEPTH` inverted the depth-limit `false`
        // into `true`!
        let mut cond = FieldCondition::Always;
        for _ in 0..=MAX_SCHEMA_DEPTH {
            cond = FieldCondition::Not {
                condition: Box::new(cond),
            };
        }
        assert!(!evaluate_field_condition(&cond, &siblings, None));

        // Also test one deeper (`MAX_SCHEMA_DEPTH + 2` wrappers, even parity).
        let cond_deeper = FieldCondition::Not {
            condition: Box::new(cond),
        };
        assert!(!evaluate_field_condition(&cond_deeper, &siblings, None));

        // Also test `All` wrapping a `Not` whose child exceeds `MAX_SCHEMA_DEPTH`.
        let mut inner = FieldCondition::Always;
        inner = FieldCondition::Not {
            condition: Box::new(inner),
        };
        for _ in 0..MAX_SCHEMA_DEPTH {
            inner = FieldCondition::All {
                conditions: vec![inner],
            };
        }
        assert!(!evaluate_field_condition(&inner, &siblings, None));
    }
}
