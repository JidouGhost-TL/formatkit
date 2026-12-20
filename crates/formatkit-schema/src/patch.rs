//! Validated in-place and canvas-relayout patching with byte conservation checks.

use crate::checksum::repair_checksums_ordered;
use crate::decode::{
    active_record_count, apply_transforms_forward, apply_transforms_reverse, charge_decoded_budget,
    check_depth, check_field_constraints, check_guards, check_lut_invariants, checked_add,
    checked_align_up, checked_mul, checked_sub, decode_body, decode_field_type, encode_pointer,
    encode_text, find_terminator, packed_bcd_max_for_digits, read_scalar_value, read_uint,
    resolve_count, resolve_pointer, write_int, write_scalar_value, write_uint, ClaimTracker,
};
use crate::ir::*;
use crate::prelude::*;
use crate::value::Value;
use crate::{SchemaError, SchemaHooks, SCHEMA_VERSION_1};
use formatkit_core::{Endian, Error as CoreError, LsbBitWriter};
use formatkit_layout::{
    encode_packed_bcd, ClaimedReader, EditPlan, FixedPointSpec, IntFieldSpec, OverlapPolicy,
    PlacementCanvas, RuntimeFixedRecords,
};

/// Maximum alignment permitted for pointer-table relayout operations.
const MAX_ALIGNMENT: usize = 65_536;

/// One logical edit targeting a field, row cell, LUT entry, or pointer-table entry.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldEdit {
    /// Dot/bracket path (for example `"gold"`, `"rows[2].atk"`, `"lut[4]"`, `"entries[1]"`).
    pub path: String,
    /// Replacement value.
    pub value: Value,
}

impl FieldEdit {
    /// Construct a new [`FieldEdit`].
    #[must_use]
    pub fn new(path: impl Into<String>, value: Value) -> Self {
        Self {
            path: path.into(),
            value,
        }
    }
}

/// Authorized byte range `(start, end)` that may legally change during a sparse patch.
type AuthorizedSpan = (usize, usize);

fn parse_indexed_prefix(segment: &str, expected: &str) -> Option<usize> {
    let rest = segment.strip_prefix(expected)?;
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
    inner.parse::<usize>().ok()
}

fn parse_indexed_chain(segment: &str) -> Option<(&str, Vec<usize>)> {
    let bracket = segment.find('[')?;
    let name = &segment[..bracket];
    let mut rem = &segment[bracket..];
    let mut indices = Vec::new();
    while !rem.is_empty() {
        let after_open = rem.strip_prefix('[')?;
        let close = after_open.find(']')?;
        let idx = after_open[..close].parse::<usize>().ok()?;
        indices.push(idx);
        rem = &after_open[close + 1..];
    }
    if indices.is_empty() {
        return None;
    }
    Some((name, indices))
}

fn split_first_path(path: &str) -> (&str, Option<&str>) {
    match path.find('.') {
        Some(pos) => (&path[..pos], Some(&path[pos + 1..])),
        None => (path, None),
    }
}

/// Return `true` if two byte spans `[a_off, a_off + a.len())` and `[b_off, b_off + b.len())`
/// overlap AND differ in at least one overlapping byte.
fn spans_conflict(a_off: usize, a_bytes: &[u8], b_off: usize, b_bytes: &[u8]) -> bool {
    let a_end = a_off.saturating_add(a_bytes.len());
    let b_end = b_off.saturating_add(b_bytes.len());
    let ov_start = a_off.max(b_off);
    let ov_end = a_end.min(b_end);
    if ov_start >= ov_end {
        return false;
    }
    a_bytes[ov_start - a_off..ov_end - a_off] != b_bytes[ov_start - b_off..ov_end - b_off]
}

/// Zero-allocation view of the full logical carrier image with optional staged
/// overlay slices (used when evaluating [`RawScalarPredicate`] during
/// pointer-target patching before staged payload bytes are written back into `buf`).
///
/// Overlays are checked from highest precedence to lowest: `active_overlay`
/// (the entry buffer currently being mutated), then `overlays` in reverse order
/// (earlier staged pointer-target edits, so later edits win on overlap), and
/// finally `base`.
#[derive(Clone, Copy)]
struct CarrierView<'a> {
    base: &'a [u8],
    overlays: &'a [(usize, &'a [u8])],
    active_overlay: Option<(usize, &'a [u8])>,
}

/// Staged full-carrier context threaded into `apply_field_list_edit` and
/// `encode_field_into` during pointer-target patching.
#[derive(Clone, Copy)]
struct StagedCarrier<'a> {
    base: &'a [u8],
    prior_overlays: &'a [(usize, &'a [u8])],
    active_offset: usize,
}

impl<'a> CarrierView<'a> {
    const fn from_slice(base: &'a [u8]) -> Self {
        Self {
            base,
            overlays: &[],
            active_overlay: None,
        }
    }

    const fn with_overlays(
        base: &'a [u8],
        overlays: &'a [(usize, &'a [u8])],
        active_overlay: Option<(usize, &'a [u8])>,
    ) -> Self {
        Self {
            base,
            overlays,
            active_overlay,
        }
    }

    fn read_byte(&self, pos: usize) -> Option<u8> {
        if let Some((ov_start, ov_bytes)) = self.active_overlay {
            if let Some(ov_end) = ov_start.checked_add(ov_bytes.len()) {
                if pos >= ov_start && pos < ov_end {
                    return Some(ov_bytes[pos - ov_start]);
                }
            }
        }
        for &(ov_start, ov_bytes) in self.overlays.iter().rev() {
            if let Some(ov_end) = ov_start.checked_add(ov_bytes.len()) {
                if pos >= ov_start && pos < ov_end {
                    return Some(ov_bytes[pos - ov_start]);
                }
            }
        }
        self.base.get(pos).copied()
    }

    fn evaluate_raw_scalar(&self, pred: &RawScalarPredicate) -> bool {
        if self.active_overlay.is_none() && self.overlays.is_empty() {
            return pred.evaluate(self.base);
        }
        let needed = pred.scalar.byte_len();
        let Ok(off) = usize::try_from(pred.offset) else {
            return false;
        };
        if off.checked_add(needed).is_none() {
            return false;
        }
        let mut scratch = [0u8; 8];
        if needed > scratch.len() {
            return false;
        }
        for (i, slot) in scratch.iter_mut().take(needed).enumerate() {
            let Some(b) = self.read_byte(off + i) else {
                return false;
            };
            *slot = b;
        }
        let mut shifted = *pred;
        shifted.offset = 0;
        shifted.evaluate(&scratch[..needed])
    }
}

/// Evaluate a [`FieldCondition`] against live sibling bytes in `buf` at `base_offset`,
/// evaluating [`FieldCondition::RawScalar`] against `full_carrier` (the full logical
/// backing image with any staged pointer-target overlay applied, matching `decode.rs`).
#[allow(clippy::too_many_arguments)]
fn eval_live_condition(
    condition: Option<&FieldCondition>,
    fields: &[FieldSpec],
    extra_siblings: &[FieldSpec],
    buf: &[u8],
    full_carrier: CarrierView<'_>,
    base_offset: usize,
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
    depth: usize,
) -> Result<bool, SchemaError> {
    let Some(cond) = condition else {
        return Ok(true);
    };
    check_depth(depth)?;
    let sib_name = match cond {
        FieldCondition::Always => return Ok(true),
        FieldCondition::RawScalar(pred) => return Ok(full_carrier.evaluate_raw_scalar(pred)),
        FieldCondition::All { conditions } => {
            for child in conditions {
                if !eval_live_condition(
                    Some(child),
                    fields,
                    extra_siblings,
                    buf,
                    full_carrier,
                    base_offset,
                    default_endian,
                    hooks,
                    depth + 1,
                )? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        FieldCondition::Any { conditions } => {
            for child in conditions {
                if eval_live_condition(
                    Some(child),
                    fields,
                    extra_siblings,
                    buf,
                    full_carrier,
                    base_offset,
                    default_endian,
                    hooks,
                    depth + 1,
                )? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        FieldCondition::Not { condition } => {
            return Ok(!eval_live_condition(
                Some(condition),
                fields,
                extra_siblings,
                buf,
                full_carrier,
                base_offset,
                default_endian,
                hooks,
                depth + 1,
            )?);
        }
        FieldCondition::Equals { field, .. }
        | FieldCondition::NotEquals { field, .. }
        | FieldCondition::BitSet { field, .. }
        | FieldCondition::BitClear { field, .. }
        | FieldCondition::LessThan { field, .. }
        | FieldCondition::GreaterThan { field, .. }
        | FieldCondition::MaskedEquals { field, .. } => field.as_str(),
    };
    let Some(sib_spec) = fields
        .iter()
        .chain(extra_siblings.iter())
        .find(|f| f.name == sib_name)
    else {
        return Ok(false);
    };
    if sib_spec.condition.is_some()
        && !eval_live_condition(
            sib_spec.condition.as_ref(),
            fields,
            extra_siblings,
            buf,
            full_carrier,
            base_offset,
            default_endian,
            hooks,
            depth + 1,
        )?
    {
        return Ok(false);
    }
    let region = buf
        .get(base_offset..)
        .ok_or(SchemaError::Core(CoreError::Truncated {
            offset: base_offset,
            needed: 1,
            available: 0,
        }))?;
    let mut dummy_claimed = ClaimTracker::new();
    let mut dummy_issues = Vec::new();
    let live_val = decode_field_type(
        &sib_spec.field_type,
        region,
        full_carrier.base,
        base_offset,
        sib_spec.offset,
        sib_spec.endian.unwrap_or(default_endian),
        hooks,
        &mut dummy_claimed,
        sib_name,
        &mut dummy_issues,
        0,
    )?;
    let ok = match cond {
        FieldCondition::Always => true,
        FieldCondition::Equals { value, .. } => live_val.as_i64().is_some_and(|v| v == *value),
        FieldCondition::NotEquals { value, .. } => live_val.as_i64().is_some_and(|v| v != *value),
        FieldCondition::BitSet { mask, .. } => live_val.as_u64().is_some_and(|v| (v & *mask) != 0),
        FieldCondition::BitClear { mask, .. } => {
            live_val.as_u64().is_some_and(|v| (v & *mask) == 0)
        }
        FieldCondition::LessThan { value, .. } => live_val.as_i64().is_some_and(|v| v < *value),
        FieldCondition::GreaterThan { value, .. } => live_val.as_i64().is_some_and(|v| v > *value),
        FieldCondition::MaskedEquals { mask, value, .. } => {
            live_val.as_u64().is_some_and(|v| (v & *mask) == *value)
        }
        FieldCondition::RawScalar(_)
        | FieldCondition::All { .. }
        | FieldCondition::Any { .. }
        | FieldCondition::Not { .. } => unreachable!("handled above"),
    };
    Ok(ok)
}

fn validate_field_edit_value(
    field: &FieldSpec,
    path: &str,
    value: &Value,
) -> Result<(), SchemaError> {
    let mut issues = Vec::new();
    check_field_constraints(field, path, value, &mut issues);
    if let Some(issue) = issues.into_iter().next() {
        return Err(SchemaError::BoundsViolation {
            path: path.to_owned(),
            detail: issue.message,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_field_into(
    field_type: &FieldType,
    buf: &mut [u8],
    full_carrier: Option<StagedCarrier<'_>>,
    offset: usize,
    endian: Endian,
    value: &Value,
    path: &str,
    hooks: &dyn SchemaHooks,
    authorized: &mut Vec<AuthorizedSpan>,
    depth: usize,
) -> Result<(), SchemaError> {
    check_depth(depth)?;
    match field_type {
        FieldType::U8 => {
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(buf, offset, ScalarWidth::U8, endian, v)?;
            authorized.push((offset, offset + 1));
        }
        FieldType::I8 => {
            let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(buf, offset, ScalarWidth::U8, endian, v)?;
            authorized.push((offset, offset + 1));
        }
        FieldType::U16 => {
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(buf, offset, ScalarWidth::U16, endian, v)?;
            authorized.push((offset, offset + 2));
        }
        FieldType::I16 => {
            let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(buf, offset, ScalarWidth::U16, endian, v)?;
            authorized.push((offset, offset + 2));
        }
        FieldType::U24 => {
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(buf, offset, ScalarWidth::U24, endian, v)?;
            authorized.push((offset, offset + 3));
        }
        FieldType::I24 => {
            let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(buf, offset, ScalarWidth::U24, endian, v)?;
            authorized.push((offset, offset + 3));
        }
        FieldType::U32 => {
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(buf, offset, ScalarWidth::U32, endian, v)?;
            authorized.push((offset, offset + 4));
        }
        FieldType::I32 => {
            let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(buf, offset, ScalarWidth::U32, endian, v)?;
            authorized.push((offset, offset + 4));
        }
        FieldType::U64 => {
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer".into(),
            })?;
            write_uint(buf, offset, ScalarWidth::U64, endian, v)?;
            authorized.push((offset, offset + 8));
        }
        FieldType::I64 => {
            let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected signed integer".into(),
            })?;
            write_int(buf, offset, ScalarWidth::U64, endian, v)?;
            authorized.push((offset, offset + 8));
        }
        FieldType::F32 => {
            let v = value.as_f64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected float".into(),
            })? as f32;
            let dst = formatkit_core::bytes_at_mut(buf, offset, 4)?;
            dst.copy_from_slice(&match endian {
                Endian::Little => v.to_le_bytes(),
                Endian::Big => v.to_be_bytes(),
            });
            authorized.push((offset, offset + 4));
        }
        FieldType::F64 => {
            let v = value.as_f64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected float".into(),
            })?;
            let dst = formatkit_core::bytes_at_mut(buf, offset, 8)?;
            dst.copy_from_slice(&match endian {
                Endian::Little => v.to_le_bytes(),
                Endian::Big => v.to_be_bytes(),
            });
            authorized.push((offset, offset + 8));
        }
        FieldType::Bool => {
            let b = match value {
                Value::Bool(b) => *b,
                Value::Int(i) => *i != 0,
                Value::UInt(u) => *u != 0,
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: path.into(),
                        detail: "expected boolean".into(),
                    })
                }
            };
            write_uint(buf, offset, ScalarWidth::U8, endian, u64::from(b))?;
            authorized.push((offset, offset + 1));
        }
        FieldType::FixedPoint {
            bits,
            frac_bits,
            signed,
        } => {
            let v = value.as_f64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected numeric value for FixedPoint".into(),
            })?;
            let spec = FixedPointSpec::new(*bits, *frac_bits, *signed, endian);
            let len = spec.byte_len().ok_or_else(|| {
                SchemaError::InvalidSchema(format!("invalid FixedPoint bits: {bits}"))
            })?;
            let dst = formatkit_core::bytes_at_mut(buf, offset, len)?;
            spec.encode_f64(v, dst)?;
            authorized.push((offset, offset + len));
        }
        FieldType::PackedBcd { bytes: len, digits } => {
            let max_val = packed_bcd_max_for_digits(*len, *digits)?;
            let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected unsigned integer for PackedBcd".into(),
            })?;
            if let Some(max) = max_val {
                if v > max {
                    return Err(SchemaError::BoundsViolation {
                        path: path.into(),
                        detail: format!(
                            "packed BCD value {v} exceeds {}-digit max {max}",
                            digits.unwrap_or(0)
                        ),
                    });
                }
            }
            let dst = formatkit_core::bytes_at_mut(buf, offset, *len)?;
            encode_packed_bcd(v, dst, endian)?;
            authorized.push((offset, offset + *len));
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
            if *signed {
                let v = value.as_i64().ok_or_else(|| SchemaError::EditFailed {
                    path: path.into(),
                    detail: "expected signed integer for Bitfield".into(),
                })?;
                spec.write_i64(buf, v)?;
            } else {
                let v = value.as_u64().ok_or_else(|| SchemaError::EditFailed {
                    path: path.into(),
                    detail: "expected unsigned integer for Bitfield".into(),
                })?;
                spec.write(buf, v)?;
            }
            authorized.push((offset, offset + width.byte_len()));
        }
        FieldType::Bitflags { width, flags } => {
            let raw = match value {
                Value::Flags { raw, .. } => *raw,
                Value::UInt(u) => *u,
                Value::Int(i) if *i >= 0 => *i as u64,
                Value::Array(names) => {
                    let mut mask = 0u64;
                    for item in names {
                        let name = item.as_str().ok_or_else(|| SchemaError::EditFailed {
                            path: path.into(),
                            detail: "flag array entries must be strings".into(),
                        })?;
                        let bit = flags
                            .iter()
                            .find_map(|(&b, n)| (n == name).then_some(b))
                            .ok_or_else(|| SchemaError::EditFailed {
                                path: path.into(),
                                detail: format!("unknown flag `{name}`"),
                            })?;
                        if bit >= 64 {
                            return Err(SchemaError::InvalidSchema(format!(
                                "Bitflags bit index {bit} must be < 64"
                            )));
                        }
                        mask |= 1u64 << bit;
                    }
                    mask
                }
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: path.into(),
                        detail: "expected integer, Flags, or flag name array".into(),
                    })
                }
            };
            write_uint(buf, offset, *width, endian, raw)?;
            authorized.push((offset, offset + width.byte_len()));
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
            let items = value.as_array().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected array for BitfieldArray".into(),
            })?;
            if items.len() != *count {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: format!("expected {count} elements, got {}", items.len()),
                });
            }
            let max_val = if *bits_per_entry == 32 {
                u32::MAX
            } else {
                (1u32 << *bits_per_entry) - 1
            };
            let mut writer = LsbBitWriter::new();
            for item in items {
                let v = item.as_u64().ok_or_else(|| SchemaError::EditFailed {
                    path: path.into(),
                    detail: "BitfieldArray entries must be unsigned integers".into(),
                })?;
                if v > u64::from(max_val) {
                    return Err(SchemaError::BoundsViolation {
                        path: path.into(),
                        detail: format!(
                            "entry value {v} exceeds {bits_per_entry}-bit max {max_val}"
                        ),
                    });
                }
                writer.write_bits(v as u32, u32::from(*bits_per_entry))?;
            }
            let encoded = writer.finish();
            let dst = formatkit_core::bytes_at_mut(buf, offset, encoded.len())?;
            dst.copy_from_slice(&encoded);
            authorized.push((offset, offset + encoded.len()));
        }
        FieldType::FixedString {
            len, encoding, pad, ..
        } => {
            let encoded = match value {
                Value::String(s) => encode_text(s, encoding, hooks)?,
                Value::TextEntry { raw, text: None } | Value::Bytes(raw) => raw.clone(),
                Value::TextEntry { text: Some(s), .. } => encode_text(s, encoding, hooks)?,
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: path.into(),
                        detail: "expected string or bytes for FixedString".into(),
                    })
                }
            };
            if encoded.len() > *len {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: format!(
                        "encoded string length {} exceeds fixed capacity {len}",
                        encoded.len()
                    ),
                });
            }
            let dst = formatkit_core::bytes_at_mut(buf, offset, *len)?;
            dst[..encoded.len()].copy_from_slice(&encoded);
            let pad_tail = &mut dst[encoded.len()..];
            match encoding {
                TextEncoding::Utf16Le => {
                    let mut chunks = pad_tail.chunks_exact_mut(2);
                    for c in &mut chunks {
                        c[0] = *pad;
                        c[1] = 0x00;
                    }
                    chunks.into_remainder().fill(*pad);
                }
                TextEncoding::Utf16Be => {
                    let mut chunks = pad_tail.chunks_exact_mut(2);
                    for c in &mut chunks {
                        c[0] = 0x00;
                        c[1] = *pad;
                    }
                    chunks.into_remainder().fill(*pad);
                }
                _ => pad_tail.fill(*pad),
            }
            authorized.push((offset, offset + *len));
        }
        FieldType::TerminatedString {
            encoding,
            terminator,
            max_len,
            ..
        } => {
            if terminator.is_empty() {
                return Err(SchemaError::InvalidSchema(
                    "TerminatedString terminator must be non-empty".into(),
                ));
            }
            let encoded = match value {
                Value::String(s) => encode_text(s, encoding, hooks)?,
                Value::TextEntry { raw, text: None } | Value::Bytes(raw) => raw.clone(),
                Value::TextEntry { text: Some(s), .. } => encode_text(s, encoding, hooks)?,
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: path.into(),
                        detail: "expected string or bytes for TerminatedString".into(),
                    })
                }
            };
            if find_terminator(&encoded, terminator, encoding).is_some() {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: "encoded string contains embedded terminator".into(),
                });
            }
            let needed = checked_add(encoded.len(), terminator.len(), "TerminatedString length")?;
            if needed > *max_len {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: format!(
                        "encoded terminated string length {needed} exceeds max_len {max_len}"
                    ),
                });
            }
            let dst = formatkit_core::bytes_at_mut(buf, offset, *max_len)?;
            dst[..encoded.len()].copy_from_slice(&encoded);
            dst[encoded.len()..needed].copy_from_slice(terminator);
            authorized.push((offset, checked_add(offset, needed, "TerminatedString end")?));
        }
        FieldType::Bytes { len } | FieldType::OpaqueBytes { len } => {
            let raw = match value {
                Value::Bytes(b) => b,
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: path.into(),
                        detail: "expected Bytes value".into(),
                    })
                }
            };
            if raw.len() != *len {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: format!("expected {len} bytes, got {}", raw.len()),
                });
            }
            let dst = formatkit_core::bytes_at_mut(buf, offset, *len)?;
            dst.copy_from_slice(raw);
            authorized.push((offset, offset + *len));
        }
        FieldType::Array {
            elem,
            count,
            stride,
        } => {
            let items = value.as_array().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected array value".into(),
            })?;
            if items.len() != *count {
                return Err(SchemaError::EditFailed {
                    path: path.into(),
                    detail: format!("expected {count} elements, got {}", items.len()),
                });
            }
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
            for (i, item) in items.iter().enumerate() {
                let delta = checked_mul(i, elem_stride, "Array element offset")?;
                let elem_off = checked_add(offset, delta, "Array element offset")?;
                encode_field_into(
                    elem,
                    buf,
                    full_carrier,
                    elem_off,
                    endian,
                    item,
                    &format!("{path}[{i}]"),
                    hooks,
                    authorized,
                    depth + 1,
                )?;
            }
        }
        FieldType::Struct { fields, .. } => {
            let map = value.as_object().ok_or_else(|| SchemaError::EditFailed {
                path: path.into(),
                detail: "expected object for Struct".into(),
            })?;
            for f in fields {
                if let Some(sub_val) = map.get(&f.name) {
                    let sub_path = format!("{path}.{}", f.name);
                    let carrier = match full_carrier {
                        Some(sc) => CarrierView::with_overlays(
                            sc.base,
                            sc.prior_overlays,
                            Some((sc.active_offset, buf)),
                        ),
                        None => CarrierView::from_slice(buf),
                    };
                    if !eval_live_condition(
                        f.condition.as_ref(),
                        fields,
                        &[],
                        buf,
                        carrier,
                        offset,
                        endian,
                        hooks,
                        0,
                    )? {
                        return Err(SchemaError::EditFailed {
                            path: sub_path,
                            detail: format!("field `{}` condition is not satisfied", f.name),
                        });
                    }
                    validate_field_edit_value(f, &sub_path, sub_val)?;
                    let field_off = checked_add(offset, f.offset, "Struct field offset")?;
                    encode_field_into(
                        &f.field_type,
                        buf,
                        full_carrier,
                        field_off,
                        f.endian.unwrap_or(endian),
                        sub_val,
                        &sub_path,
                        hooks,
                        authorized,
                        depth + 1,
                    )?;
                }
            }
        }
        FieldType::Pointer { .. } => {
            return Err(SchemaError::EditFailed {
                path: path.into(),
                detail: "direct patching of inline Pointer fields is not supported".into(),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_field_list_edit(
    fields: &[FieldSpec],
    extra_siblings: &[FieldSpec],
    buf: &mut [u8],
    full_carrier: Option<StagedCarrier<'_>>,
    base_offset: usize,
    endian: Endian,
    edit_path: &str,
    full_path: &str,
    value: &Value,
    hooks: &dyn SchemaHooks,
    authorized: &mut Vec<AuthorizedSpan>,
    depth: usize,
) -> Result<(), SchemaError> {
    check_depth(depth)?;
    let (head, rest) = split_first_path(edit_path);
    // Support array element paths like `arr[2]` and nested arrays like `grid[0][1]`.
    let (field_name, array_indices) = if head.contains('[') {
        let (name, indices) = parse_indexed_chain(head).ok_or_else(|| SchemaError::EditFailed {
            path: full_path.into(),
            detail: format!("invalid indexed path segment `{head}`"),
        })?;
        (name, indices)
    } else {
        (head, Vec::new())
    };

    let field = fields
        .iter()
        .find(|f| f.name == field_name)
        .ok_or_else(|| SchemaError::EditFailed {
            path: full_path.into(),
            detail: format!("unknown field `{field_name}`"),
        })?;

    let carrier = match full_carrier {
        Some(sc) => {
            CarrierView::with_overlays(sc.base, sc.prior_overlays, Some((sc.active_offset, buf)))
        }
        None => CarrierView::from_slice(buf),
    };
    if !eval_live_condition(
        field.condition.as_ref(),
        fields,
        extra_siblings,
        buf,
        carrier,
        base_offset,
        endian,
        hooks,
        0,
    )? {
        return Err(SchemaError::EditFailed {
            path: full_path.into(),
            detail: format!("field `{field_name}` condition is not satisfied"),
        });
    }

    let f_endian = field.endian.unwrap_or(endian);
    let abs_off = checked_add(base_offset, field.offset, "field offset")?;

    if !array_indices.is_empty() {
        let mut cur_type = &field.field_type;
        let mut cur_off = abs_off;
        let mut cur_depth = depth;
        for idx in array_indices {
            check_depth(cur_depth)?;
            match cur_type {
                FieldType::Array {
                    elem,
                    count,
                    stride,
                } => {
                    if idx >= *count {
                        return Err(SchemaError::EditFailed {
                            path: full_path.into(),
                            detail: format!("array index {idx} out of bounds (count {count})"),
                        });
                    }
                    let elem_stride = (*stride)
                        .or_else(|| elem.checked_byte_len(cur_depth + 1))
                        .ok_or_else(|| {
                            SchemaError::InvalidSchema("Array element has unknown stride".into())
                        })?;
                    if *count > 0 && elem_stride == 0 {
                        return Err(SchemaError::InvalidSchema(
                            "Array element stride must be nonzero".into(),
                        ));
                    }
                    let delta = checked_mul(idx, elem_stride, "Array element offset")?;
                    cur_off = checked_add(cur_off, delta, "Array element offset")?;
                    cur_type = elem.as_ref();
                    cur_depth += 1;
                }
                _ => {
                    return Err(SchemaError::EditFailed {
                        path: full_path.into(),
                        detail: format!("field `{field_name}` is not an array"),
                    });
                }
            }
        }
        if let Some(sub) = rest {
            if let FieldType::Struct { fields: sf, .. } = cur_type {
                return apply_field_list_edit(
                    sf,
                    &[],
                    buf,
                    full_carrier,
                    cur_off,
                    f_endian,
                    sub,
                    full_path,
                    value,
                    hooks,
                    authorized,
                    cur_depth + 1,
                );
            }
            return Err(SchemaError::EditFailed {
                path: full_path.into(),
                detail: "cannot traverse into non-struct array element".into(),
            });
        }
        return encode_field_into(
            cur_type,
            buf,
            full_carrier,
            cur_off,
            f_endian,
            value,
            full_path,
            hooks,
            authorized,
            cur_depth + 1,
        );
    }

    if let Some(sub) = rest {
        if let FieldType::Struct { fields: sf, .. } = &field.field_type {
            return apply_field_list_edit(
                sf,
                &[],
                buf,
                full_carrier,
                abs_off,
                f_endian,
                sub,
                full_path,
                value,
                hooks,
                authorized,
                depth + 1,
            );
        }
        return Err(SchemaError::EditFailed {
            path: full_path.into(),
            detail: format!("field `{field_name}` is not a struct"),
        });
    }

    validate_field_edit_value(field, full_path, value)?;
    encode_field_into(
        &field.field_type,
        buf,
        full_carrier,
        abs_off,
        f_endian,
        value,
        full_path,
        hooks,
        authorized,
        depth + 1,
    )
}

#[allow(clippy::too_many_arguments)]
fn patch_pointer_table(
    index: &PointerIndexSpec,
    target: &TargetPayloadSpec,
    write_policy: RelayoutPolicy,
    buf: &mut Vec<u8>,
    region_base: usize,
    endian: Endian,
    edits: &[(&str, &FieldEdit)],
    hooks: &dyn SchemaHooks,
    authorized: &mut Vec<AuthorizedSpan>,
    depth: usize,
) -> Result<(), SchemaError> {
    check_depth(depth)?;
    if index.alignment > MAX_ALIGNMENT {
        return Err(SchemaError::InvalidSchema(format!(
            "PointerTable alignment {} exceeds maximum {MAX_ALIGNMENT}",
            index.alignment
        )));
    }
    let enc = index.endian.unwrap_or(endian);
    let region_slice = buf
        .get(region_base..)
        .ok_or(SchemaError::Core(CoreError::Truncated {
            offset: region_base,
            needed: 1,
            available: 0,
        }))?;
    let count = resolve_count(
        &index.count,
        region_slice,
        index.table_offset,
        0,
        index.entry_stride,
        enc,
    )?;
    let table_start = checked_add(region_base, index.table_offset, "PointerTable start")?;
    let table_len = checked_mul(count, index.entry_stride, "PointerTable size")?;
    let table_end = checked_add(table_start, table_len, "PointerTable end")?;
    // Validate table bounds BEFORE allocating entry vectors.
    let _ = formatkit_core::bytes_at(buf.as_slice(), table_start, table_len)?;

    // 1. Read original pointer table and claim every byte via ClaimedReader.
    let mut reader = ClaimedReader::new(buf.as_slice());
    if let CountSpec::HeaderField { offset, width, .. } = &index.count {
        let count_abs = checked_add(region_base, *offset, "PointerTable count header")?;
        reader.claim("pointer_table_count", count_abs, width.byte_len())?;
    }
    let mut orig_entries: Vec<Option<(usize, Vec<u8>)>> = Vec::with_capacity(count);
    let mut raw_ptrs: Vec<u64> = Vec::with_capacity(count);
    let mut size_cursor = match &index.encoding {
        PointerEncoding::SizeTable { pool_base, .. } => *pool_base,
        _ => 0,
    };
    let decoded_limit = buf.len().saturating_mul(16).saturating_add(1 << 20);
    let mut decoded_bytes = 0usize;

    for i in 0..count {
        let entry_delta = checked_mul(i, index.entry_stride, "PointerTable entry offset")?;
        let entry_at = checked_add(table_start, entry_delta, "PointerTable entry")?;
        let entry_slice = reader.bytes("pointer_entry", entry_at, index.entry_stride)?;
        let raw = read_uint(entry_slice, index.pointer_offset, index.pointer_width, enc)?;
        raw_ptrs.push(raw);
        if index.null_value == Some(raw) {
            orig_entries.push(None);
            continue;
        }
        let (resolved, explicit_size) = match &index.encoding {
            PointerEncoding::SizeTable { align, .. } => {
                let sz = usize::try_from(raw)
                    .map_err(|_| SchemaError::InvalidSchema("SizeTable entry overflow".into()))?;
                let start = size_cursor;
                let step = checked_align_up(sz, *align, "SizeTable entry")?;
                size_cursor = checked_add(size_cursor, step, "SizeTable cursor")?;
                (start, Some(sz))
            }
            other => {
                let off = resolve_pointer(raw, other, table_start, table_end, buf.len())?;
                if index.alignment > 1 && !off.is_multiple_of(index.alignment) {
                    return Err(SchemaError::Core(CoreError::InvalidField {
                        what: "pointer alignment",
                        value: off as u64,
                    }));
                }
                (off, None)
            }
        };
        let payload_bytes = match target {
            TargetPayloadSpec::TerminatedString {
                encoding,
                terminator,
                max_len,
                ..
            } => {
                if terminator.is_empty() {
                    return Err(SchemaError::InvalidSchema(
                        "TerminatedString terminator must be non-empty".into(),
                    ));
                }
                let data = reader.data();
                let limit = max_len
                    .map(|m| resolved.saturating_add(m).min(data.len()))
                    .unwrap_or(data.len());
                let search =
                    data.get(resolved..limit)
                        .ok_or(SchemaError::Core(CoreError::Truncated {
                            offset: resolved,
                            needed: terminator.len(),
                            available: 0,
                        }))?;
                let pos = find_terminator(search, terminator, encoding).ok_or_else(|| {
                    SchemaError::Core(CoreError::Malformed(format!(
                        "unterminated string at {resolved:#x}"
                    )))
                })?;
                let total_len = checked_add(pos, terminator.len(), "TerminatedString length")?;
                charge_decoded_budget(
                    &mut decoded_bytes,
                    total_len,
                    decoded_limit,
                    "pointer table decoded bytes",
                )?;
                reader
                    .bytes("terminated_string", resolved, total_len)?
                    .to_vec()
            }
            TargetPayloadSpec::CountedRecords {
                count_width,
                endian: rec_endian,
                record_stride,
                ..
            } => {
                let r_enc = rec_endian.unwrap_or(enc);
                let cw = count_width.byte_len();
                let cb = reader.bytes("counted_records_count", resolved, cw)?;
                let rec_count_u64 = read_uint(cb, 0, *count_width, r_enc)?;
                let rec_count = usize::try_from(rec_count_u64).map_err(|_| {
                    SchemaError::InvalidSchema("CountedRecords count overflow".into())
                })?;
                if rec_count > 0 && *record_stride == 0 {
                    return Err(SchemaError::InvalidSchema(
                        "CountedRecords record_stride must be nonzero".into(),
                    ));
                }
                let body_len = checked_mul(rec_count, *record_stride, "CountedRecords body size")?;
                charge_decoded_budget(
                    &mut decoded_bytes,
                    checked_add(cw, body_len, "CountedRecords total size")?,
                    decoded_limit,
                    "pointer table decoded bytes",
                )?;
                let body_start = checked_add(resolved, cw, "CountedRecords body start")?;
                let mut full = cb.to_vec();
                let body = reader.bytes("counted_records_body", body_start, body_len)?;
                full.extend_from_slice(body);
                full
            }
            TargetPayloadSpec::FixedStruct { size, .. } => {
                charge_decoded_budget(
                    &mut decoded_bytes,
                    *size,
                    decoded_limit,
                    "pointer table decoded bytes",
                )?;
                reader.bytes("fixed_struct", resolved, *size)?.to_vec()
            }
            TargetPayloadSpec::RawBytes { len } => {
                let sz = (*len).or(explicit_size).ok_or_else(|| {
                    SchemaError::InvalidSchema("RawBytes target requires len".into())
                })?;
                charge_decoded_budget(
                    &mut decoded_bytes,
                    sz,
                    decoded_limit,
                    "pointer table decoded bytes",
                )?;
                reader.bytes("raw_bytes", resolved, sz)?.to_vec()
            }
        };
        orig_entries.push(Some((resolved, payload_bytes)));
    }
    let gaps = reader.gaps();

    // 2. Apply requested edits onto per-entry payload copies.
    let mut new_entries = orig_entries.clone();
    let mut edited_indices = Vec::new();
    let mut edited_order: Vec<usize> = Vec::new();
    for &(rel_path, edit) in edits {
        let (head, rest) = split_first_path(rel_path);
        let idx = parse_indexed_prefix(head, "entries").ok_or_else(|| SchemaError::EditFailed {
            path: edit.path.clone(),
            detail: format!("expected `entries[i]`, got `{head}`"),
        })?;
        if idx >= count {
            return Err(SchemaError::EditFailed {
                path: edit.path.clone(),
                detail: format!("entry index {idx} out of bounds (count {count})"),
            });
        }
        edited_indices.push(idx);

        if matches!(edit.value, Value::Null) && rest.is_none() {
            if index.null_value.is_none() {
                return Err(SchemaError::EditFailed {
                    path: edit.path.clone(),
                    detail: "pointer table has no null_value configured".into(),
                });
            }
            new_entries[idx] = None;
            if let Some(pos) = edited_order.iter().position(|&x| x == idx) {
                edited_order.remove(pos);
            }
            continue;
        }

        match target {
            TargetPayloadSpec::TerminatedString {
                encoding,
                terminator,
                max_len,
                ..
            } => {
                if terminator.is_empty() {
                    return Err(SchemaError::InvalidSchema(
                        "TerminatedString terminator must be non-empty".into(),
                    ));
                }
                let raw = match &edit.value {
                    Value::String(s) => encode_text(s, encoding, hooks)?,
                    Value::TextEntry { raw, text: None } | Value::Bytes(raw) => raw.clone(),
                    Value::TextEntry { text: Some(s), .. } => encode_text(s, encoding, hooks)?,
                    _ => {
                        return Err(SchemaError::EditFailed {
                            path: edit.path.clone(),
                            detail: "expected string or TextEntry".into(),
                        })
                    }
                };
                if find_terminator(&raw, terminator, encoding).is_some() {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: "encoded string contains embedded terminator".into(),
                    });
                }
                let mut full = raw;
                full.extend_from_slice(terminator);
                if let Some(limit) = max_len {
                    if full.len() > *limit {
                        return Err(SchemaError::EditFailed {
                            path: edit.path.clone(),
                            detail: format!(
                                "encoded terminated string length {} exceeds max_len {limit}",
                                full.len()
                            ),
                        });
                    }
                }
                let orig_off = orig_entries[idx].as_ref().map(|(o, _)| *o).unwrap_or(0);
                new_entries[idx] = Some((orig_off, full));
            }
            TargetPayloadSpec::CountedRecords {
                count_width,
                endian: rec_endian,
                record_stride,
                fields,
            } => {
                let r_enc = rec_endian.unwrap_or(enc);
                let cw = count_width.byte_len();
                let (orig_off, mut bytes_copy) =
                    new_entries[idx]
                        .clone()
                        .ok_or_else(|| SchemaError::EditFailed {
                            path: edit.path.clone(),
                            detail: "cannot edit field inside NULL pointer entry".into(),
                        })?;
                let sub = rest.ok_or_else(|| SchemaError::EditFailed {
                    path: edit.path.clone(),
                    detail: "expected `records[j].field` path".into(),
                })?;
                let (rec_head, field_rest) = split_first_path(sub);
                let rec_idx = parse_indexed_prefix(rec_head, "records").ok_or_else(|| {
                    SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("expected `records[j]`, got `{rec_head}`"),
                    }
                })?;
                let field_path = field_rest.ok_or_else(|| SchemaError::EditFailed {
                    path: edit.path.clone(),
                    detail: "missing field name after `records[j]`".into(),
                })?;
                let rec_count_u64 = read_uint(&bytes_copy, 0, *count_width, r_enc)?;
                let rec_count = usize::try_from(rec_count_u64).map_err(|_| {
                    SchemaError::InvalidSchema("CountedRecords count overflow".into())
                })?;
                if rec_idx >= rec_count {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("record index {rec_idx} out of bounds (count {rec_count})"),
                    });
                }
                let rec_delta = checked_mul(rec_idx, *record_stride, "CountedRecords record")?;
                let rec_base = checked_add(cw, rec_delta, "CountedRecords record offset")?;
                let prior_overlays: Vec<(usize, &[u8])> = edited_order
                    .iter()
                    .filter(|&&i| i != idx)
                    .filter_map(|&i| {
                        new_entries[i]
                            .as_ref()
                            .map(|(off, bytes)| (*off, bytes.as_slice()))
                    })
                    .collect();
                let mut dummy_auth = Vec::new();
                apply_field_list_edit(
                    fields,
                    &[],
                    &mut bytes_copy,
                    Some(StagedCarrier {
                        base: buf.as_slice(),
                        prior_overlays: &prior_overlays,
                        active_offset: orig_off,
                    }),
                    rec_base,
                    r_enc,
                    field_path,
                    &edit.path,
                    &edit.value,
                    hooks,
                    &mut dummy_auth,
                    depth + 1,
                )?;
                drop(prior_overlays);
                new_entries[idx] = Some((orig_off, bytes_copy));
            }
            TargetPayloadSpec::FixedStruct { fields, .. } => {
                let (orig_off, mut bytes_copy) =
                    new_entries[idx]
                        .clone()
                        .ok_or_else(|| SchemaError::EditFailed {
                            path: edit.path.clone(),
                            detail: "cannot edit field inside NULL pointer entry".into(),
                        })?;
                let sub = rest.ok_or_else(|| SchemaError::EditFailed {
                    path: edit.path.clone(),
                    detail: "missing field name for FixedStruct target".into(),
                })?;
                let prior_overlays: Vec<(usize, &[u8])> = edited_order
                    .iter()
                    .filter(|&&i| i != idx)
                    .filter_map(|&i| {
                        new_entries[i]
                            .as_ref()
                            .map(|(off, bytes)| (*off, bytes.as_slice()))
                    })
                    .collect();
                let mut dummy_auth = Vec::new();
                apply_field_list_edit(
                    fields,
                    &[],
                    &mut bytes_copy,
                    Some(StagedCarrier {
                        base: buf.as_slice(),
                        prior_overlays: &prior_overlays,
                        active_offset: orig_off,
                    }),
                    0,
                    enc,
                    sub,
                    &edit.path,
                    &edit.value,
                    hooks,
                    &mut dummy_auth,
                    depth + 1,
                )?;
                drop(prior_overlays);
                new_entries[idx] = Some((orig_off, bytes_copy));
            }
            TargetPayloadSpec::RawBytes { len } => {
                let Value::Bytes(raw) = &edit.value else {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: "expected Bytes for RawBytes target".into(),
                    });
                };
                if let Some(expected_len) = len {
                    if raw.len() != *expected_len {
                        return Err(SchemaError::EditFailed {
                            path: edit.path.clone(),
                            detail: format!("expected {expected_len} bytes, got {}", raw.len()),
                        });
                    }
                }
                let orig_off = orig_entries[idx].as_ref().map(|(o, _)| *o).unwrap_or(0);
                new_entries[idx] = Some((orig_off, raw.clone()));
            }
        }
        if let Some(pos) = edited_order.iter().position(|&x| x == idx) {
            edited_order.remove(pos);
        }
        edited_order.push(idx);
    }

    // 3. Write back according to RelayoutPolicy.
    let max_output_len = buf.len().saturating_mul(4).saturating_add(16 * 1024 * 1024);
    let linear_align = match &index.encoding {
        PointerEncoding::Linear { align, .. } => *align,
        _ => 1,
    };
    let is_size_table = matches!(index.encoding, PointerEncoding::SizeTable { .. });

    match write_policy {
        RelayoutPolicy::InPlace => {
            edited_indices.sort_unstable();
            edited_indices.dedup();
            // Pre-validate capacity and alias/overlap conflicts before mutating `buf`.
            for &idx in &edited_indices {
                match (&orig_entries[idx], &new_entries[idx]) {
                    (Some((off, orig)), Some((_, new_bytes))) => {
                        if is_size_table && new_bytes.len() != orig.len() {
                            return Err(SchemaError::EditFailed {
                                path: format!("entries[{idx}]"),
                                detail: format!(
                                    "InPlace SizeTable edit length {} must match original length {}",
                                    new_bytes.len(),
                                    orig.len()
                                ),
                            });
                        }
                        if new_bytes.len() > orig.len() {
                            return Err(SchemaError::EditFailed {
                                path: format!("entries[{idx}]"),
                                detail: format!(
                                    "InPlace edit length {} exceeds original target length {}",
                                    new_bytes.len(),
                                    orig.len()
                                ),
                            });
                        }
                        for (other_idx, other_entry) in new_entries.iter().enumerate().take(count) {
                            if other_idx == idx {
                                continue;
                            }
                            if let Some((other_off, other_bytes)) = other_entry {
                                if spans_conflict(*off, new_bytes, *other_off, other_bytes) {
                                    return Err(SchemaError::EditFailed {
                                        path: format!("entries[{idx}]"),
                                        detail: format!(
                                            "InPlace edit conflicts with overlapping entry `entries[{other_idx}]`"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    (_, None) => {
                        if index.null_value.is_none() {
                            return Err(SchemaError::EditFailed {
                                path: format!("entries[{idx}]"),
                                detail: "pointer table has no null_value configured".into(),
                            });
                        }
                    }
                    (None, Some(_)) => {
                        return Err(SchemaError::EditFailed {
                            path: format!("entries[{idx}]"),
                            detail: "cannot materialize a NULL entry under InPlace policy".into(),
                        });
                    }
                }
            }
            for idx in edited_indices {
                match (&orig_entries[idx], &new_entries[idx]) {
                    (Some((off, _)), Some((_, new_bytes))) => {
                        let dst = formatkit_core::bytes_at_mut(buf, *off, new_bytes.len())?;
                        dst.copy_from_slice(new_bytes);
                        let end = checked_add(*off, new_bytes.len(), "InPlace edit end")?;
                        authorized.push((*off, end));
                    }
                    (_, None) => {
                        let null_v = index.null_value.ok_or_else(|| SchemaError::EditFailed {
                            path: format!("entries[{idx}]"),
                            detail: "pointer table has no null_value configured".into(),
                        })?;
                        let entry_delta =
                            checked_mul(idx, index.entry_stride, "PointerTable entry offset")?;
                        let entry_at = checked_add(table_start, entry_delta, "PointerTable entry")?;
                        let ptr_off =
                            checked_add(entry_at, index.pointer_offset, "PointerTable ptr offset")?;
                        write_uint(buf, ptr_off, index.pointer_width, enc, null_v)?;
                        let ptr_end = checked_add(
                            ptr_off,
                            index.pointer_width.byte_len(),
                            "PointerTable ptr end",
                        )?;
                        authorized.push((ptr_off, ptr_end));
                    }
                    (None, Some(_)) => unreachable!("validated above"),
                }
            }
        }
        RelayoutPolicy::Canvas { fill_byte } => {
            let effective_align = index.alignment.max(linear_align).max(1);
            if effective_align > MAX_ALIGNMENT {
                return Err(SchemaError::InvalidSchema(format!(
                    "Canvas alignment {effective_align} exceeds maximum {MAX_ALIGNMENT}"
                )));
            }
            // Decouple edited entries that would conflict with unedited sibling aliases
            // or overlapping suffix-shared spans, materialize previously NULL entries, or
            // overflow their original target slot by allocating fresh aligned placements at the tail.
            let mut next_free = buf.len();
            let mut claimed_spans: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
            let mut max_span_len = 0usize;
            let insert_span = |spans: &mut BTreeMap<usize, Vec<Vec<u8>>>,
                               max_len: &mut usize,
                               off: usize,
                               payload: Vec<u8>| {
                *max_len = (*max_len).max(payload.len());
                spans.entry(off).or_default().push(payload);
            };
            let has_conflict = |spans: &BTreeMap<usize, Vec<Vec<u8>>>,
                                max_len: usize,
                                off: usize,
                                payload: &[u8]| {
                let win_start = off.saturating_sub(max_len);
                let win_end = off.saturating_add(payload.len());
                spans.range(win_start..win_end).any(|(&o, list)| {
                    list.iter()
                        .any(|existing| spans_conflict(o, existing, off, payload))
                })
            };

            // Reserve spans of all unedited entries first so unedited aliases stay put.
            for (i, entry) in new_entries.iter().enumerate().take(count) {
                if !edited_indices.contains(&i) {
                    if let Some((off, payload)) = entry {
                        insert_span(&mut claimed_spans, &mut max_span_len, *off, payload.clone());
                    }
                }
            }
            for i in 0..count {
                if !edited_indices.contains(&i) {
                    continue;
                }
                let Some((off, payload)) = new_entries[i].clone() else {
                    continue;
                };
                let orig_len = orig_entries[i].as_ref().map(|(_, b)| b.len());
                let grew_or_materialized = match orig_len {
                    None => true,
                    Some(olen) => payload.len() > olen,
                };
                let conflicts = has_conflict(&claimed_spans, max_span_len, off, &payload);
                if grew_or_materialized || conflicts {
                    let aligned = checked_align_up(next_free, effective_align, "canvas placement")?;
                    next_free = checked_add(aligned, payload.len(), "canvas size")?;
                    if next_free > max_output_len {
                        return Err(SchemaError::Core(CoreError::ResourceLimit {
                            resource: "pointer table canvas size",
                            requested: next_free as u64,
                            limit: max_output_len as u64,
                        }));
                    }
                    new_entries[i] = Some((aligned, payload.clone()));
                    insert_span(&mut claimed_spans, &mut max_span_len, aligned, payload);
                } else {
                    insert_span(&mut claimed_spans, &mut max_span_len, off, payload);
                }
            }

            if next_free > max_output_len {
                return Err(SchemaError::Core(CoreError::ResourceLimit {
                    resource: "pointer table canvas size",
                    requested: next_free as u64,
                    limit: max_output_len as u64,
                }));
            }
            let mut canvas =
                PlacementCanvas::new(next_free, fill_byte, OverlapPolicy::RejectConflicting);
            // Place leading header bytes (e.g. count header) verbatim
            if let CountSpec::HeaderField { offset, width, .. } = &index.count {
                let h_off = checked_add(region_base, *offset, "PointerTable count header")?;
                let h_len = width.byte_len();
                let h_slice = formatkit_core::bytes_at(buf.as_slice(), h_off, h_len)?;
                canvas.put("pointer_table_count", h_off, h_slice)?;
            }
            for (i, entry) in new_entries.iter().enumerate().take(count) {
                let entry_delta = checked_mul(i, index.entry_stride, "PointerTable entry offset")?;
                let entry_at = checked_add(table_start, entry_delta, "PointerTable entry")?;
                let mut entry_bytes =
                    formatkit_core::bytes_at(buf.as_slice(), entry_at, index.entry_stride)?
                        .to_vec();
                let new_raw = match entry {
                    None => index.null_value.ok_or_else(|| SchemaError::EditFailed {
                        path: format!("entries[{i}]"),
                        detail: "pointer table has no null_value configured".into(),
                    })?,
                    Some((off, _)) => {
                        encode_pointer(*off, &index.encoding, table_start, table_end)?
                    }
                };
                write_uint(
                    &mut entry_bytes,
                    index.pointer_offset,
                    index.pointer_width,
                    enc,
                    new_raw,
                )?;
                canvas.put("pointer_entry", entry_at, &entry_bytes)?;
                if let Some((off, payload)) = entry {
                    canvas.put("target_payload", *off, payload)?;
                    if edited_indices.contains(&i) {
                        let end = checked_add(*off, payload.len(), "canvas target end")?;
                        authorized.push((*off, end));
                    }
                }
                if edited_indices.contains(&i) {
                    let entry_end =
                        checked_add(entry_at, index.entry_stride, "PointerTable entry end")?;
                    authorized.push((entry_at, entry_end));
                }
            }
            canvas.put_gaps(&gaps)?;
            *buf = canvas.into_bytes();
        }
        RelayoutPolicy::RebuildPool {
            pool_base,
            alignment,
            pad_byte,
        } => {
            if pool_base > max_output_len {
                return Err(SchemaError::Core(CoreError::ResourceLimit {
                    resource: "RebuildPool pool_base",
                    requested: pool_base as u64,
                    limit: max_output_len as u64,
                }));
            }
            let effective_align = match &index.encoding {
                PointerEncoding::SizeTable {
                    pool_base: st_base,
                    align: st_align,
                } => {
                    if pool_base != *st_base {
                        return Err(SchemaError::EditFailed {
                            path: "pointer_table".into(),
                            detail: format!(
                                "RebuildPool pool_base {pool_base:#x} must match SizeTable pool_base {st_base:#x}"
                            ),
                        });
                    }
                    (*st_align).max(1)
                }
                _ => alignment.max(index.alignment).max(linear_align).max(1),
            };
            if effective_align > MAX_ALIGNMENT {
                return Err(SchemaError::InvalidSchema(format!(
                    "RebuildPool alignment {effective_align} exceeds maximum {MAX_ALIGNMENT}"
                )));
            }
            let mut out = if pool_base <= buf.len() {
                buf[..pool_base].to_vec()
            } else {
                let mut v = buf.clone();
                v.resize(pool_base, pad_byte);
                v
            };

            let mut placed_by_orig_and_bytes: Vec<(usize, Vec<u8>, usize)> = Vec::new();
            for (i, entry) in new_entries.iter().enumerate().take(count) {
                let entry_delta = checked_mul(i, index.entry_stride, "PointerTable entry offset")?;
                let entry_at = checked_add(table_start, entry_delta, "PointerTable entry")?;
                let ptr_at = checked_add(entry_at, index.pointer_offset, "PointerTable ptr")?;
                match entry {
                    None => {
                        let null_v = index.null_value.ok_or_else(|| SchemaError::EditFailed {
                            path: format!("entries[{i}]"),
                            detail: "pointer table has no null_value configured".into(),
                        })?;
                        write_uint(&mut out, ptr_at, index.pointer_width, enc, null_v)?;
                    }
                    Some((orig_off, payload)) => {
                        if is_size_table {
                            let start = out.len();
                            let step = checked_align_up(
                                payload.len(),
                                effective_align,
                                "SizeTable align",
                            )?;
                            let padded_end = checked_add(start, step, "SizeTable pool end")?;
                            if padded_end > max_output_len {
                                return Err(SchemaError::Core(CoreError::ResourceLimit {
                                    resource: "RebuildPool output size",
                                    requested: padded_end as u64,
                                    limit: max_output_len as u64,
                                }));
                            }
                            out.extend_from_slice(payload);
                            out.resize(padded_end, pad_byte);
                            write_uint(
                                &mut out,
                                ptr_at,
                                index.pointer_width,
                                enc,
                                payload.len() as u64,
                            )?;
                        } else {
                            let existing_off =
                                placed_by_orig_and_bytes
                                    .iter()
                                    .find_map(|(o, bytes, placed)| {
                                        (*o == *orig_off && bytes == payload).then_some(*placed)
                                    });
                            let target_off = if let Some(off) = existing_off {
                                off
                            } else {
                                let aligned = checked_align_up(
                                    out.len(),
                                    effective_align,
                                    "RebuildPool align",
                                )?;
                                let next_end =
                                    checked_add(aligned, payload.len(), "RebuildPool end")?;
                                if next_end > max_output_len {
                                    return Err(SchemaError::Core(CoreError::ResourceLimit {
                                        resource: "RebuildPool output size",
                                        requested: next_end as u64,
                                        limit: max_output_len as u64,
                                    }));
                                }
                                out.resize(aligned, pad_byte);
                                let off = out.len();
                                out.extend_from_slice(payload);
                                placed_by_orig_and_bytes.push((*orig_off, payload.clone(), off));
                                off
                            };
                            let raw_ptr = encode_pointer(
                                target_off,
                                &index.encoding,
                                table_start,
                                table_end,
                            )?;
                            write_uint(&mut out, ptr_at, index.pointer_width, enc, raw_ptr)?;
                        }
                    }
                }
                let entry_end =
                    checked_add(entry_at, index.entry_stride, "PointerTable entry end")?;
                authorized.push((entry_at, entry_end));
            }
            authorized.push((pool_base, out.len()));
            *buf = out;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn patch_body(
    body: &BodySpec,
    buf: &mut Vec<u8>,
    region_base: usize,
    region_len: usize,
    endian: Endian,
    edits: &[(&str, &FieldEdit)],
    hooks: &dyn SchemaHooks,
    authorized: &mut Vec<AuthorizedSpan>,
    depth: usize,
) -> Result<(), SchemaError> {
    check_depth(depth)?;
    if edits.is_empty() {
        return Ok(());
    }
    match body {
        BodySpec::SparseFields { fields } => {
            for &(rel_path, edit) in edits {
                apply_field_list_edit(
                    fields,
                    &[],
                    buf,
                    None,
                    region_base,
                    endian,
                    rel_path,
                    &edit.path,
                    &edit.value,
                    hooks,
                    authorized,
                    depth + 1,
                )?;
            }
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
            let region = formatkit_core::bytes_at(buf.as_slice(), region_base, region_len)?;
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
            let (active_rows, _) = active_record_count(&records, terminator.as_ref(), endian)?;
            let rows_start = checked_add(region_base, *header_bytes, "RecordTable rows start")?;

            for &(rel_path, edit) in edits {
                let (head, rest) = split_first_path(rel_path);
                let row_idx =
                    parse_indexed_prefix(head, "rows").ok_or_else(|| SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("expected `rows[i].field`, got `{head}`"),
                    })?;
                if row_idx >= active_rows {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("row index {row_idx} out of bounds (count {active_rows})"),
                    });
                }
                let field_path = rest.ok_or_else(|| SchemaError::EditFailed {
                    path: edit.path.clone(),
                    detail: "missing field name after `rows[i]`".into(),
                })?;
                let row_delta = checked_mul(row_idx, *stride, "RecordTable row offset")?;
                let row_base = checked_add(rows_start, row_delta, "RecordTable row base")?;

                let (field_head, _) = split_first_path(field_path);
                let field_name = field_head.split('[').next().unwrap_or(field_head);
                if fields.iter().any(|f| f.name == field_name) {
                    apply_field_list_edit(
                        fields,
                        &[],
                        buf,
                        None,
                        row_base,
                        endian,
                        field_path,
                        &edit.path,
                        &edit.value,
                        hooks,
                        authorized,
                        depth + 1,
                    )?;
                } else if let Some(disc) = discriminator {
                    let row_slice = formatkit_core::bytes_at(buf.as_slice(), row_base, *stride)?;
                    let tag = read_uint(
                        row_slice,
                        disc.tag_offset,
                        disc.tag_width,
                        disc.endian.unwrap_or(endian),
                    )?;
                    let variant =
                        disc.variants
                            .get(&tag)
                            .ok_or_else(|| SchemaError::EditFailed {
                                path: edit.path.clone(),
                                detail: format!(
                                    "row {row_idx} has unknown discriminator tag {tag}"
                                ),
                            })?;
                    apply_field_list_edit(
                        &variant.fields,
                        fields,
                        buf,
                        None,
                        row_base,
                        endian,
                        field_path,
                        &edit.path,
                        &edit.value,
                        hooks,
                        authorized,
                        depth + 1,
                    )?;
                } else {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("unknown row field `{field_name}`"),
                    });
                }
            }
        }
        BodySpec::Lut {
            header_bytes,
            trailer_bytes,
            elem,
            endian: lut_endian,
            count,
            invariants,
        } => {
            let enc = lut_endian.unwrap_or(endian);
            let elem_len = elem.byte_len();
            let region = formatkit_core::bytes_at(buf.as_slice(), region_base, region_len)?;
            let n = resolve_count(count, region, *header_bytes, *trailer_bytes, elem_len, enc)?;
            let data_start = checked_add(region_base, *header_bytes, "LUT data start")?;

            for &(rel_path, edit) in edits {
                let idx = parse_indexed_prefix(rel_path, "lut").ok_or_else(|| {
                    SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("expected `lut[i]`, got `{rel_path}`"),
                    }
                })?;
                if idx >= n {
                    return Err(SchemaError::EditFailed {
                        path: edit.path.clone(),
                        detail: format!("LUT index {idx} out of bounds (count {n})"),
                    });
                }
                let delta = checked_mul(idx, elem_len, "LUT element offset")?;
                let off = checked_add(data_start, delta, "LUT element offset")?;
                write_scalar_value(buf, off, *elem, enc, &edit.value)?;
                let end = checked_add(off, elem_len, "LUT element end")?;
                authorized.push((off, end));
            }

            // Enforce LutInvariants on the patched LUT before committing.
            let data_len = checked_mul(n, elem_len, "LUT size")?;
            let data_slice = formatkit_core::bytes_at(buf.as_slice(), data_start, data_len)?;
            let mut values = Vec::with_capacity(n);
            for i in 0..n {
                let elem_off = checked_mul(i, elem_len, "LUT element offset")?;
                values.push(read_scalar_value(data_slice, elem_off, *elem, enc)?);
            }
            let mut issues = Vec::new();
            check_lut_invariants(&values, invariants, "", &mut issues);
            if let Some(issue) = issues.into_iter().next() {
                return Err(SchemaError::BoundsViolation {
                    path: issue.path.unwrap_or_default(),
                    detail: issue.message,
                });
            }
        }
        BodySpec::PointerTable {
            index,
            target,
            write_policy,
        } => {
            patch_pointer_table(
                index,
                target,
                *write_policy,
                buf,
                region_base,
                endian,
                edits,
                hooks,
                authorized,
                depth + 1,
            )?;
        }
        BodySpec::Container { .. } => {
            return Err(SchemaError::EditFailed {
                path: edits[0].1.path.clone(),
                detail: "container archive repacking must be performed at the member level".into(),
            });
        }
        BodySpec::Segmented { segments } => {
            let mut cursor = 0usize;
            let mut matched = vec![false; edits.len()];
            for seg in segments {
                let start = seg.offset.unwrap_or(cursor);
                let seg_base = checked_add(region_base, start, "segment start")?;
                let avail = checked_sub(region_len, start, "segment available length")?;
                let seg_len = match seg.length {
                    Some(l) => {
                        if l > avail {
                            return Err(SchemaError::Core(CoreError::Truncated {
                                offset: seg_base,
                                needed: l,
                                available: avail,
                            }));
                        }
                        let _ = formatkit_core::bytes_at(buf.as_slice(), seg_base, l)?;
                        l
                    }
                    None => {
                        let seg_slice = formatkit_core::bytes_at(buf.as_slice(), seg_base, avail)?;
                        let mut dummy_claimed = ClaimTracker::new();
                        let mut dummy_issues = Vec::new();
                        let (_, consumed) = decode_body(
                            &seg.body,
                            seg_slice,
                            buf.as_slice(),
                            seg_base,
                            seg.endian.unwrap_or(endian),
                            hooks,
                            &mut dummy_claimed,
                            "",
                            &mut dummy_issues,
                            depth + 1,
                        )?;
                        consumed
                    }
                };
                cursor = checked_add(start, seg_len, "segment cursor")?;

                let prefix = format!("{}.", seg.name);
                let mut seg_edits: Vec<(&str, &FieldEdit)> = Vec::new();
                for (edit_idx, &(rel, edit)) in edits.iter().enumerate() {
                    if let Some(rest) = rel.strip_prefix(&prefix) {
                        matched[edit_idx] = true;
                        seg_edits.push((rest, edit));
                    }
                }
                if seg_edits.is_empty() {
                    continue;
                }
                patch_body(
                    &seg.body,
                    buf,
                    seg_base,
                    seg_len,
                    seg.endian.unwrap_or(endian),
                    &seg_edits,
                    hooks,
                    authorized,
                    depth + 1,
                )?;
            }
            for (edit_idx, was_matched) in matched.into_iter().enumerate() {
                if !was_matched {
                    return Err(SchemaError::EditFailed {
                        path: edits[edit_idx].1.path.clone(),
                        detail: format!(
                            "edit path `{}` did not match any segment",
                            edits[edit_idx].0
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Apply `edits` to `original_bytes` according to `schema` and `hooks`.
///
/// Pipeline order:
/// 1. Validate `schema_version`, `outer_guards`, forward `transforms`, and `inner_guards`.
/// 2. Validate edits against field bounds, conditions, and capacity.
/// 3. Apply edits via `EditPlan` (in-place) or `PlacementCanvas` / `RebuildPool`
///    (for pointer tables).
/// 4. Synchronize any mirror [`CopyGroup`] slots whose primary slot was modified.
/// 5. Recompute and write all `checksums` in order.
/// 6. In [`CoverageMode::Sparse`] mode (when length is unchanged), assert that
///    zero bytes changed outside authorized edit, mirror, and checksum ranges.
/// 7. Apply reverse `transforms` and return the patched carrier bytes.
pub fn patch(
    schema: &SchemaDoc,
    original_bytes: &[u8],
    edits: &[FieldEdit],
    hooks: &dyn SchemaHooks,
) -> Result<Vec<u8>, SchemaError> {
    if schema.schema_version != SCHEMA_VERSION_1 {
        return Err(SchemaError::InvalidSchema(format!(
            "unsupported schema_version `{}`, expected `{SCHEMA_VERSION_1}`",
            schema.schema_version
        )));
    }
    check_guards(&schema.outer_guards, original_bytes, schema.endian)?;
    let logical_orig = apply_transforms_forward(&schema.transforms, original_bytes, hooks)?;
    check_guards(&schema.inner_guards, &logical_orig, schema.endian)?;

    let mut working = logical_orig.clone();
    let mut authorized: Vec<AuthorizedSpan> = Vec::new();
    let edit_refs: Vec<(&str, &FieldEdit)> = edits.iter().map(|e| (e.path.as_str(), e)).collect();

    // For SparseFields/RecordTable/Lut we apply onto `working` and then validate via `EditPlan`
    // when the buffer length is unchanged and non-overlapping spans are produced.
    patch_body(
        &schema.body,
        &mut working,
        0,
        logical_orig.len(),
        schema.endian,
        &edit_refs,
        hooks,
        &mut authorized,
        0,
    )?;

    // Use EditPlan to validate & materialize in-place byte patches when length is unchanged.
    if working.len() == logical_orig.len() && !authorized.is_empty() {
        let mut sorted = authorized.clone();
        sorted.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in sorted {
            if s >= e {
                continue;
            }
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        let mut plan = EditPlan::new();
        for &(s, e) in &merged {
            let patch_slice = working
                .get(s..e)
                .ok_or(SchemaError::Core(CoreError::Truncated {
                    offset: s,
                    needed: e.saturating_sub(s),
                    available: working.len().saturating_sub(s),
                }))?;
            plan.patch(s, patch_slice);
        }
        working = plan.apply_cloned(&logical_orig)?;
    }

    // Synchronize CopyGroup mirror slots whenever any slot in the group was touched,
    // rejecting conflicting edits across distinct slots in the same group.
    for group in schema.copy_groups() {
        if group.slots.len() < 2 {
            continue;
        }
        let touched: Vec<&SlotSpec> = group
            .slots
            .iter()
            .filter(|slot| {
                let s_end = slot.offset.saturating_add(slot.length);
                authorized
                    .iter()
                    .any(|&(a_start, a_end)| a_start < s_end && a_end > slot.offset)
            })
            .collect();
        if let Some(&src) = touched.first() {
            let src_end = src.offset.checked_add(src.length).ok_or_else(|| {
                SchemaError::InvalidSchema(format!("slot `{}` offset overflow", src.name))
            })?;
            let snapshot = formatkit_core::bytes_at(&working, src.offset, src.length)?.to_vec();
            for &other in &touched[1..] {
                if other.length != src.length {
                    return Err(SchemaError::InvalidSchema(format!(
                        "CopyGroup `{}` slot `{}` length {} != source length {}",
                        group.name, other.name, other.length, src.length
                    )));
                }
                let other_slice = formatkit_core::bytes_at(&working, other.offset, other.length)?;
                if other_slice != snapshot.as_slice() {
                    return Err(SchemaError::EditFailed {
                        path: format!("copy_group:{}", group.name),
                        detail: format!(
                            "conflicting edits to mirror slots `{}` and `{}` in CopyGroup `{}`",
                            src.name, other.name, group.name
                        ),
                    });
                }
            }
            let _ = src_end;
            for dst in &group.slots {
                if dst.offset == src.offset {
                    continue;
                }
                if dst.length != src.length {
                    return Err(SchemaError::InvalidSchema(format!(
                        "CopyGroup `{}` slot `{}` length {} != source length {}",
                        group.name, dst.name, dst.length, src.length
                    )));
                }
                let dst_end = dst.offset.checked_add(dst.length).ok_or_else(|| {
                    SchemaError::InvalidSchema(format!("slot `{}` offset overflow", dst.name))
                })?;
                let dst_slice = formatkit_core::bytes_at_mut(&mut working, dst.offset, dst.length)?;
                dst_slice.copy_from_slice(&snapshot);
                authorized.push((dst.offset, dst_end));
            }
        }
    }

    // Re-sign active checksums in dependency DAG order (skipping those whose condition does not hold).
    let repair_report =
        repair_checksums_ordered(&schema.checksums, &mut working, schema.endian, hooks)?;
    for receipt in &repair_report.receipts {
        let spec = &schema.checksums[receipt.index];
        let end = checked_add(spec.stored_offset, spec.stored_width, "checksum stored end")?;
        authorized.push((spec.stored_offset, end));
    }

    // Strict untouched-byte conservation check in Sparse mode (when size is preserved).
    if schema.coverage == CoverageMode::Sparse && working.len() == logical_orig.len() {
        for (i, (&orig_b, &new_b)) in logical_orig.iter().zip(working.iter()).enumerate() {
            if orig_b != new_b {
                let is_authorized = authorized.iter().any(|&(s, e)| i >= s && i < e);
                if !is_authorized {
                    return Err(SchemaError::ConservationViolation {
                        offset: i,
                        expected: orig_b,
                        actual: new_b,
                    });
                }
            }
        }
    }

    apply_transforms_reverse(&schema.transforms, &working, hooks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode, verify, ByteRange, ChecksumAlgorithm, ChecksumSpec, ConditionOp, FieldCondition,
        NoopHooks, PointerEncoding, RawScalarPredicate, RawScalarType,
    };

    #[test]
    fn raw_scalar_predicate_decode_patch_parity_direct_fields() {
        let mut gated = FieldSpec::new("val", 4, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            0,
            RawScalarType::U8,
            ConditionOp::Eq,
            0x5A,
        )));
        let schema = SchemaDoc::new(
            "test.raw_scalar.direct",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
            },
        );

        let mut active_buf = [0u8; 8];
        active_buf[0] = 0x5A;
        active_buf[4..6].copy_from_slice(&0x1234u16.to_le_bytes());

        let doc = decode(&schema, &active_buf, &NoopHooks).unwrap();
        assert_eq!(
            doc.value.as_object().unwrap().get("val"),
            Some(&Value::UInt(0x1234))
        );
        let patched = patch(
            &schema,
            &active_buf,
            &[FieldEdit::new("val", Value::UInt(0xABCD))],
            &NoopHooks,
        )
        .unwrap();
        let doc2 = decode(&schema, &patched, &NoopHooks).unwrap();
        assert_eq!(
            doc2.value.as_object().unwrap().get("val"),
            Some(&Value::UInt(0xABCD))
        );

        let mut inactive_buf = [0u8; 8];
        inactive_buf[0] = 0x00;
        let doc_off = decode(&schema, &inactive_buf, &NoopHooks).unwrap();
        assert!(!doc_off.value.as_object().unwrap().contains_key("val"));
        assert!(matches!(
            patch(
                &schema,
                &inactive_buf,
                &[FieldEdit::new("val", Value::UInt(0xABCD))],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));
    }

    #[test]
    fn raw_scalar_predicate_decode_patch_parity_fixed_struct_pointer_target() {
        // Logical image layout (12 bytes):
        //   0..4:  header (byte 0 is the logical flag checked by RawScalarPredicate)
        //   4..8:  1-entry u32 pointer table pointing to offset 8
        //   8..12: FixedStruct payload (byte 0..2 = tag, byte 2..4 = gated u16 `val`)
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            0,
            RawScalarType::U8,
            ConditionOp::Eq,
            0x5A,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.fixed_struct_ptr",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 4,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 1 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::FixedStruct {
                    size: 4,
                    fields: vec![FieldSpec::new("tag", 0, FieldType::U16), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Case 1: Logical byte 0 == 0x5A (active), while payload byte 0 (offset 8) == 0x00.
        let mut buf_active = [0u8; 12];
        buf_active[0] = 0x5A;
        buf_active[4..8].copy_from_slice(&8u32.to_le_bytes());
        buf_active[8..10].copy_from_slice(&0x0000u16.to_le_bytes());
        buf_active[10..12].copy_from_slice(&0x1122u16.to_le_bytes());

        let doc = decode(&schema, &buf_active, &NoopHooks).unwrap();
        let entry0 = doc.value.as_object().unwrap().get("entries").unwrap();
        let entry0_obj = entry0.as_array().unwrap()[0].as_object().unwrap();
        assert_eq!(entry0_obj.get("val"), Some(&Value::UInt(0x1122)));

        let patched = patch(
            &schema,
            &buf_active,
            &[FieldEdit::new("entries[0].val", Value::UInt(0x3344))],
            &NoopHooks,
        )
        .unwrap();
        let doc2 = decode(&schema, &patched, &NoopHooks).unwrap();
        let entry0_after = doc2.value.as_object().unwrap().get("entries").unwrap();
        assert_eq!(
            entry0_after.as_array().unwrap()[0]
                .as_object()
                .unwrap()
                .get("val"),
            Some(&Value::UInt(0x3344))
        );

        // Case 2: Logical byte 0 == 0x00 (inactive), while payload byte 0 (offset 8) == 0x5A.
        // Payload-local evaluation would falsely treat the predicate as true.
        let mut buf_inactive = [0u8; 12];
        buf_inactive[0] = 0x00;
        buf_inactive[4..8].copy_from_slice(&8u32.to_le_bytes());
        buf_inactive[8] = 0x5A;
        buf_inactive[10..12].copy_from_slice(&0x1122u16.to_le_bytes());

        let doc_off = decode(&schema, &buf_inactive, &NoopHooks).unwrap();
        let entry0_off = doc_off.value.as_object().unwrap().get("entries").unwrap();
        assert!(!entry0_off.as_array().unwrap()[0]
            .as_object()
            .unwrap()
            .contains_key("val"));
        assert!(matches!(
            patch(
                &schema,
                &buf_inactive,
                &[FieldEdit::new("entries[0].val", Value::UInt(0x3344))],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));
    }

    #[test]
    fn raw_scalar_predicate_decode_patch_parity_counted_records_pointer_target() {
        // Logical image layout (16 bytes):
        //   0..4:  header (byte 0 is the logical flag checked by RawScalarPredicate)
        //   4..8:  1-entry u32 pointer table pointing to offset 8
        //   8..14: CountedRecords payload:
        //            offset 8:    count (u16 = 1)
        //            offset 10..14: record[0] (u16 `id` at 0, gated u16 `val` at 2)
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            0,
            RawScalarType::U8,
            ConditionOp::Eq,
            0x5A,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.counted_records_ptr",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 4,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 1 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::CountedRecords {
                    count_width: ScalarWidth::U16,
                    endian: Some(Endian::Little),
                    record_stride: 4,
                    fields: vec![FieldSpec::new("id", 0, FieldType::U16), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Case 1: Logical byte 0 == 0x5A (active), while payload byte 0 (count = 1) != 0x5A.
        let mut buf_active = [0u8; 16];
        buf_active[0] = 0x5A;
        buf_active[4..8].copy_from_slice(&8u32.to_le_bytes());
        buf_active[8..10].copy_from_slice(&1u16.to_le_bytes());
        buf_active[10..12].copy_from_slice(&0x0007u16.to_le_bytes());
        buf_active[12..14].copy_from_slice(&0x2233u16.to_le_bytes());

        let doc = decode(&schema, &buf_active, &NoopHooks).unwrap();
        let rec0 = doc
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(rec0.get("val"), Some(&Value::UInt(0x2233)));

        let patched = patch(
            &schema,
            &buf_active,
            &[FieldEdit::new(
                "entries[0].records[0].val",
                Value::UInt(0x7788),
            )],
            &NoopHooks,
        )
        .unwrap();
        let doc2 = decode(&schema, &patched, &NoopHooks).unwrap();
        let rec0_after = doc2
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(rec0_after.get("val"), Some(&Value::UInt(0x7788)));

        // Case 2: Logical byte 0 == 0x00 (inactive).
        let mut buf_inactive = buf_active;
        buf_inactive[0] = 0x00;

        let doc_off = decode(&schema, &buf_inactive, &NoopHooks).unwrap();
        let rec0_off = doc_off
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert!(!rec0_off.contains_key("val"));
        assert!(matches!(
            patch(
                &schema,
                &buf_inactive,
                &[FieldEdit::new(
                    "entries[0].records[0].val",
                    Value::UInt(0x7788),
                )],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));
    }

    #[test]
    fn sparse_mode_byte_conservation_after_dag_ordered_checksum_repair() {
        // Layout (20 bytes):
        //   0:      edited u8 field `val`
        //   1..8:   untouched padding bytes
        //   8..10:  inner sum16(0..8)
        //   10..16: untouched padding bytes
        //   16..18: outer sum16(0..16) (covers inner's stored range 8..10)
        //   18..20: untouched trailing padding bytes
        let mut orig = [0u8; 20];
        for (i, b) in orig.iter_mut().enumerate() {
            *b = 0x40u8.wrapping_add(i as u8);
        }

        let outer = ChecksumSpec {
            name: "outer".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(0, 16)],
            stored_offset: 16,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let inner = ChecksumSpec {
            name: "inner".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(0, 8)],
            stored_offset: 8,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };

        let mut schema = SchemaDoc::new(
            "test.sparse.dag_conservation",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new("val", 0, FieldType::U8)],
            },
        );
        schema.coverage = CoverageMode::Sparse;
        // Reverse declaration order (outer before inner).
        schema.checksums = vec![outer, inner];

        let patched = patch(
            &schema,
            &orig,
            &[FieldEdit::new("val", Value::UInt(0xEE))],
            &NoopHooks,
        )
        .unwrap();

        assert_eq!(patched.len(), orig.len());
        assert_eq!(patched[0], 0xEE);
        // Every untouched byte outside the edited field (0) and checksum targets (8..10, 16..18)
        // must be strictly conserved.
        assert_eq!(&patched[1..8], &orig[1..8]);
        assert_eq!(&patched[10..16], &orig[10..16]);
        assert_eq!(&patched[18..20], &orig[18..20]);

        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        assert!(doc.checksum_results.iter().all(|c| c.ok));
        assert!(verify(&schema, &patched, &NoopHooks).ok);
    }

    #[test]
    fn raw_scalar_multi_edit_fixed_struct_pointer_target() {
        // Logical image layout (12 bytes):
        //   0..4:  1-entry u32 pointer table pointing to offset 8
        //   4..8:  padding
        //   8..12: FixedStruct payload:
        //            offset 0 (abs 8):  u8 `flag`
        //            offset 2 (abs 10): u16 `val`, gated by RawScalar(U8, offset=8) == 1
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            8,
            RawScalarType::U8,
            ConditionOp::Eq,
            1,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.multi_edit.fixed_struct",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 1 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::FixedStruct {
                    size: 4,
                    fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Direction 1: flag starts as 1; edit 1 clears flag to 0 -> edit 2 to `val` must be rejected.
        let mut buf_clear = [0u8; 12];
        buf_clear[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_clear[8] = 1;
        buf_clear[10..12].copy_from_slice(&0x1122u16.to_le_bytes());
        assert!(matches!(
            patch(
                &schema,
                &buf_clear,
                &[
                    FieldEdit::new("entries[0].flag", Value::UInt(0)),
                    FieldEdit::new("entries[0].val", Value::UInt(0x3344)),
                ],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));

        // Direction 2: flag starts as 0; edit 1 sets flag to 1 -> edit 2 to `val` must be accepted.
        let mut buf_set = [0u8; 12];
        buf_set[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_set[8] = 0;
        buf_set[10..12].copy_from_slice(&0x1122u16.to_le_bytes());
        let patched = patch(
            &schema,
            &buf_set,
            &[
                FieldEdit::new("entries[0].flag", Value::UInt(1)),
                FieldEdit::new("entries[0].val", Value::UInt(0x3344)),
            ],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched[8], 1);
        assert_eq!(&patched[10..12], &0x3344u16.to_le_bytes());
        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        let entry0 = doc.value.as_object().unwrap().get("entries").unwrap();
        let entry0_obj = entry0.as_array().unwrap()[0].as_object().unwrap();
        assert_eq!(entry0_obj.get("flag"), Some(&Value::UInt(1)));
        assert_eq!(entry0_obj.get("val"), Some(&Value::UInt(0x3344)));
    }

    #[test]
    fn raw_scalar_multi_edit_counted_records_pointer_target() {
        // Logical image layout (16 bytes):
        //   0..4:   1-entry u32 pointer table pointing to offset 8
        //   4..8:   padding
        //   8..14:  CountedRecords payload:
        //             offset 8..10:  u16 count = 1
        //             offset 10..14: record[0]:
        //                              offset 0 (abs 10): u8 `flag`
        //                              offset 2 (abs 12): u16 `val`, gated by RawScalar(U8, offset=10) == 1
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            10,
            RawScalarType::U8,
            ConditionOp::Eq,
            1,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.multi_edit.counted_records",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 1 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::CountedRecords {
                    count_width: ScalarWidth::U16,
                    endian: Some(Endian::Little),
                    record_stride: 4,
                    fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Direction 1: flag starts as 1; edit 1 clears flag to 0 -> edit 2 to `val` must be rejected.
        let mut buf_clear = [0u8; 16];
        buf_clear[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_clear[8..10].copy_from_slice(&1u16.to_le_bytes());
        buf_clear[10] = 1;
        buf_clear[12..14].copy_from_slice(&0x1122u16.to_le_bytes());
        assert!(matches!(
            patch(
                &schema,
                &buf_clear,
                &[
                    FieldEdit::new("entries[0].records[0].flag", Value::UInt(0)),
                    FieldEdit::new("entries[0].records[0].val", Value::UInt(0x5566)),
                ],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));

        // Direction 2: flag starts as 0; edit 1 sets flag to 1 -> edit 2 to `val` must be accepted.
        let mut buf_set = [0u8; 16];
        buf_set[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_set[8..10].copy_from_slice(&1u16.to_le_bytes());
        buf_set[10] = 0;
        buf_set[12..14].copy_from_slice(&0x1122u16.to_le_bytes());
        let patched = patch(
            &schema,
            &buf_set,
            &[
                FieldEdit::new("entries[0].records[0].flag", Value::UInt(1)),
                FieldEdit::new("entries[0].records[0].val", Value::UInt(0x5566)),
            ],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched[10], 1);
        assert_eq!(&patched[12..14], &0x5566u16.to_le_bytes());
        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        let rec0 = doc
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(rec0.get("flag"), Some(&Value::UInt(1)));
        assert_eq!(rec0.get("val"), Some(&Value::UInt(0x5566)));
    }

    #[test]
    fn condition_depth_parity_with_max_schema_depth_not_wrappers() {
        // Build `MAX_SCHEMA_DEPTH` (32) nested `Not` wrappers around `Always`.
        // Since 32 is even, the condition evaluates to `true` in both `decode` and `patch`.
        let mut cond = FieldCondition::Always;
        for _ in 0..MAX_SCHEMA_DEPTH {
            cond = FieldCondition::not(cond);
        }

        let mut field = FieldSpec::new("val", 0, FieldType::U16);
        field.condition = Some(cond);

        let schema = SchemaDoc::new(
            "test.condition_depth_parity",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![field],
            },
        );

        let buf = [0x34u8, 0x12];
        let doc = decode(&schema, &buf, &NoopHooks).unwrap();
        assert_eq!(
            doc.value.as_object().unwrap().get("val"),
            Some(&Value::UInt(0x1234))
        );

        let patched = patch(
            &schema,
            &buf,
            &[FieldEdit::new("val", Value::UInt(0xABCD))],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched, [0xCD, 0xAB]);
    }

    #[test]
    fn raw_scalar_cross_entry_edit_fixed_struct_pointer_target() {
        // Logical image layout (16 bytes):
        //   0..4:   entries[0] u32 pointer -> offset 8
        //   4..8:   entries[1] u32 pointer -> offset 12
        //   8..12:  entries[0] FixedStruct { offset 0 (abs 8): u8 `flag`, offset 2 (abs 10): u16 `val` }
        //   12..16: entries[1] FixedStruct { offset 0 (abs 12): u8 `flag`, offset 2 (abs 14): u16 `val` }
        // `val` is gated by RawScalar(U8, offset=8) == 1 (inside entries[0]).
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            8,
            RawScalarType::U8,
            ConditionOp::Eq,
            1,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.cross_entry.fixed_struct",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 2 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::FixedStruct {
                    size: 4,
                    fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Direction 1: entries[0].flag starts as 1; edit 1 clears it to 0 -> edit 2 to entries[1].val rejected.
        let mut buf_clear = [0u8; 16];
        buf_clear[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_clear[4..8].copy_from_slice(&12u32.to_le_bytes());
        buf_clear[8] = 1;
        buf_clear[14..16].copy_from_slice(&0x1122u16.to_le_bytes());
        assert!(matches!(
            patch(
                &schema,
                &buf_clear,
                &[
                    FieldEdit::new("entries[0].flag", Value::UInt(0)),
                    FieldEdit::new("entries[1].val", Value::UInt(0x3344)),
                ],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));

        // Direction 2: entries[0].flag starts as 0; edit 1 sets it to 1 -> edit 2 to entries[1].val accepted.
        let mut buf_set = [0u8; 16];
        buf_set[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_set[4..8].copy_from_slice(&12u32.to_le_bytes());
        buf_set[8] = 0;
        buf_set[14..16].copy_from_slice(&0x1122u16.to_le_bytes());
        let patched = patch(
            &schema,
            &buf_set,
            &[
                FieldEdit::new("entries[0].flag", Value::UInt(1)),
                FieldEdit::new("entries[1].val", Value::UInt(0x3344)),
            ],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched[8], 1);
        assert_eq!(&patched[14..16], &0x3344u16.to_le_bytes());
        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        let entries = doc
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            entries[0].as_object().unwrap().get("flag"),
            Some(&Value::UInt(1))
        );
        assert_eq!(
            entries[1].as_object().unwrap().get("val"),
            Some(&Value::UInt(0x3344))
        );
    }

    #[test]
    fn raw_scalar_cross_entry_edit_counted_records_pointer_target() {
        // Logical image layout (24 bytes):
        //   0..4:   entries[0] u32 pointer -> offset 8
        //   4..8:   entries[1] u32 pointer -> offset 16
        //   8..14:  entries[0] CountedRecords: count=1 @ 8..10, record[0] @ 10..14 (flag @ 10, val @ 12..14)
        //   16..22: entries[1] CountedRecords: count=1 @ 16..18, record[0] @ 18..22 (flag @ 18, val @ 20..22)
        // `val` is gated by RawScalar(U8, offset=10) == 1 (inside entries[0].records[0].flag).
        let mut gated = FieldSpec::new("val", 2, FieldType::U16);
        gated.condition = Some(FieldCondition::RawScalar(RawScalarPredicate::new(
            10,
            RawScalarType::U8,
            ConditionOp::Eq,
            1,
        )));

        let schema = SchemaDoc::new(
            "test.raw_scalar.cross_entry.counted_records",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                    count: CountSpec::Fixed { count: 2 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::CountedRecords {
                    count_width: ScalarWidth::U16,
                    endian: Some(Endian::Little),
                    record_stride: 4,
                    fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
                },
                write_policy: RelayoutPolicy::InPlace,
            },
        );

        // Direction 1: entries[0].records[0].flag starts as 1; edit 1 clears it -> edit 2 to entries[1].records[0].val rejected.
        let mut buf_clear = [0u8; 24];
        buf_clear[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_clear[4..8].copy_from_slice(&16u32.to_le_bytes());
        buf_clear[8..10].copy_from_slice(&1u16.to_le_bytes());
        buf_clear[10] = 1;
        buf_clear[16..18].copy_from_slice(&1u16.to_le_bytes());
        buf_clear[20..22].copy_from_slice(&0x1122u16.to_le_bytes());
        assert!(matches!(
            patch(
                &schema,
                &buf_clear,
                &[
                    FieldEdit::new("entries[0].records[0].flag", Value::UInt(0)),
                    FieldEdit::new("entries[1].records[0].val", Value::UInt(0x5566)),
                ],
                &NoopHooks,
            ),
            Err(SchemaError::EditFailed { .. })
        ));

        // Direction 2: entries[0].records[0].flag starts as 0; edit 1 sets it -> edit 2 to entries[1].records[0].val accepted.
        let mut buf_set = [0u8; 24];
        buf_set[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf_set[4..8].copy_from_slice(&16u32.to_le_bytes());
        buf_set[8..10].copy_from_slice(&1u16.to_le_bytes());
        buf_set[10] = 0;
        buf_set[16..18].copy_from_slice(&1u16.to_le_bytes());
        buf_set[20..22].copy_from_slice(&0x1122u16.to_le_bytes());
        let patched = patch(
            &schema,
            &buf_set,
            &[
                FieldEdit::new("entries[0].records[0].flag", Value::UInt(1)),
                FieldEdit::new("entries[1].records[0].val", Value::UInt(0x5566)),
            ],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched[10], 1);
        assert_eq!(&patched[20..22], &0x5566u16.to_le_bytes());
        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        let entries = doc
            .value
            .as_object()
            .unwrap()
            .get("entries")
            .unwrap()
            .as_array()
            .unwrap();
        let rec1 = entries[1]
            .as_object()
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .as_object()
            .unwrap();
        assert_eq!(rec1.get("val"), Some(&Value::UInt(0x5566)));
    }

    #[test]
    fn sibling_condition_depth_parity_with_max_schema_depth_not_wrappers() {
        // Build `MAX_SCHEMA_DEPTH` (32) nested `Not` wrappers around `Equals("flag", 1)`.
        // Since 32 is even, the condition evaluates to `true` when `flag == 1` in both
        // `decode` and `patch` (sibling decode must not exceed MAX_SCHEMA_DEPTH).
        let mut cond = FieldCondition::Equals {
            field: "flag".into(),
            value: 1,
        };
        for _ in 0..MAX_SCHEMA_DEPTH {
            cond = FieldCondition::not(cond);
        }

        let mut val_field = FieldSpec::new("val", 2, FieldType::U16);
        val_field.condition = Some(cond);

        let schema = SchemaDoc::new(
            "test.sibling_condition_depth_parity",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new("flag", 0, FieldType::U8), val_field],
            },
        );

        let buf = [1u8, 0, 0x34, 0x12];
        let doc = decode(&schema, &buf, &NoopHooks).unwrap();
        assert_eq!(
            doc.value.as_object().unwrap().get("val"),
            Some(&Value::UInt(0x1234))
        );

        let patched = patch(
            &schema,
            &buf,
            &[FieldEdit::new("val", Value::UInt(0xABCD))],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched, [1u8, 0, 0xCD, 0xAB]);
    }
}
