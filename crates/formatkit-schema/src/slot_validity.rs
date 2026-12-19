//! Declarative multi-slot validity, inactive-field masking, and copy-group
//! arbitration policies.
//!
//! Enables save-data and redundant-record owners to declare:
//! - Blank/erased fill detection (`0x00`, `0xFF`, etc.),
//! - `all_of` / `any_of` checksum rules with `reject_computed` exclusions
//!   (rejecting degenerate computed digests such as all-zero or all-`0xFF`
//!   even when they match stored bytes),
//! - Conditional [`InactiveFieldMask`] byte-range masking, and
//! - Multi-copy arbitration via [`CopyGroupPolicy`].

use crate::prelude::*;
use formatkit_core::{u16_at_endian, u32_at_endian, u64_at_endian, Endian, Error as CoreError};

use crate::checksum::compute_checksum;
use crate::decode::{check_guards, eval_condition, eval_condition_with_bytes};
use crate::{
    ByteRange, ChecksumSpec, FieldCondition, GuardSpec, ScalarWidth, SchemaError, SchemaHooks,
    Value,
};

/// Checksum acceptance rule for a [`SlotValiditySpec`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "mode", content = "checksums", rename_all = "snake_case")
)]
#[non_exhaustive]
pub enum SlotChecksumRule {
    /// Every declared checksum must match its stored bytes and avoid
    /// [`SlotValiditySpec::reject_computed`]. An empty list succeeds.
    AllOf(Vec<ChecksumSpec>),
    /// At least one declared checksum must match its stored bytes and avoid
    /// [`SlotValiditySpec::reject_computed`]. An empty list fails.
    AnyOf(Vec<ChecksumSpec>),
}

impl Default for SlotChecksumRule {
    fn default() -> Self {
        Self::AllOf(Vec::new())
    }
}

/// Declarative mask describing a field or byte range that becomes inactive
/// when a condition is unsatisfied or when its owning slot is blank/invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct InactiveFieldMask {
    /// Logical field path or identifier.
    pub path: String,
    /// Half-open byte range `[start, end)` relative to the owning slot.
    pub range: ByteRange,
    /// Optional fill byte written when clearing/masking the inactive range.
    #[cfg_attr(feature = "serde", serde(default))]
    pub fill_byte: Option<u8>,
    /// Optional condition under which the field is active; when present and
    /// unsatisfied, the field is considered inactive.
    #[cfg_attr(feature = "serde", serde(default))]
    pub condition: Option<FieldCondition>,
}

impl InactiveFieldMask {
    /// Construct an [`InactiveFieldMask`] for `path` covering `range`.
    #[must_use]
    pub fn new(path: impl Into<String>, range: ByteRange) -> Self {
        Self {
            path: path.into(),
            range,
            fill_byte: None,
            condition: None,
        }
    }

    /// Set [`Self::fill_byte`].
    #[must_use]
    pub const fn with_fill_byte(mut self, fill_byte: u8) -> Self {
        self.fill_byte = Some(fill_byte);
        self
    }

    /// Set [`Self::condition`].
    #[must_use]
    pub fn with_condition(mut self, condition: FieldCondition) -> Self {
        self.condition = Some(condition);
        self
    }

    /// Return `true` when this field is active under `siblings`.
    #[must_use]
    pub fn is_active(&self, siblings: &BTreeMap<String, Value>) -> bool {
        eval_condition(self.condition.as_ref(), siblings)
    }

    /// Return `true` when this field is active under `siblings` and raw image `raw_bytes`.
    #[must_use]
    pub fn is_active_with_bytes(
        &self,
        siblings: &BTreeMap<String, Value>,
        raw_bytes: &[u8],
    ) -> bool {
        eval_condition_with_bytes(self.condition.as_ref(), siblings, raw_bytes)
    }

    /// Fill `slot_buf[range.start..range.end]` with [`Self::fill_byte`] when
    /// configured. Returns an error if `range` is out of bounds.
    pub fn apply_mask(&self, slot_buf: &mut [u8]) -> Result<(), SchemaError> {
        if self.range.start > self.range.end || self.range.end > slot_buf.len() {
            return Err(SchemaError::InvalidSchema(format!(
                "inactive field mask `{}` range {}..{} out of bounds for slot len {}",
                self.path,
                self.range.start,
                self.range.end,
                slot_buf.len()
            )));
        }
        if let Some(fill) = self.fill_byte {
            slot_buf[self.range.start..self.range.end].fill(fill);
        }
        Ok(())
    }
}

/// Declarative validity specification for one slot inside a multi-slot carrier.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct SlotValiditySpec {
    /// Logical slot name (for example `"slot_a"`).
    pub name: String,
    /// Byte span of the slot within the carrier buffer.
    pub range: ByteRange,
    /// Byte values indicating an erased/blank slot when the entire non-empty
    /// slot slice consists of a single repeated value from this list.
    #[cfg_attr(feature = "serde", serde(default))]
    pub blank_bytes: Vec<u8>,
    /// Structural guards evaluated against the slot slice.
    #[cfg_attr(feature = "serde", serde(default))]
    pub guards: Vec<GuardSpec>,
    /// Checksum acceptance rule (`all_of` or `any_of`) evaluated against the slot slice.
    #[cfg_attr(feature = "serde", serde(default))]
    pub checksum_rule: SlotChecksumRule,
    /// Computed checksum byte sequences that must be rejected even if they
    /// match the stored bytes (for example `[0x00, 0x00]` or `[0xFF, 0xFF]`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub reject_computed: Vec<Vec<u8>>,
    /// Inactive-field masks associated with this slot.
    #[cfg_attr(feature = "serde", serde(default))]
    pub inactive_masks: Vec<InactiveFieldMask>,
}

impl SlotValiditySpec {
    /// Construct a minimal [`SlotValiditySpec`] covering `range`.
    #[must_use]
    pub fn new(name: impl Into<String>, range: ByteRange) -> Self {
        Self {
            name: name.into(),
            range,
            blank_bytes: Vec::new(),
            guards: Vec::new(),
            checksum_rule: SlotChecksumRule::AllOf(Vec::new()),
            reject_computed: Vec::new(),
            inactive_masks: Vec::new(),
        }
    }
}

/// Observed validity classification of a single slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotState {
    /// Slot passed all guards and its checksum rule.
    Valid {
        /// Names of the checksums that matched.
        matched_checksums: Vec<String>,
    },
    /// Slot is uniformly filled with one of [`SlotValiditySpec::blank_bytes`].
    Blank {
        /// Observed uniform fill byte.
        fill_byte: u8,
    },
    /// Slot failed one or more guards or checksum rules.
    Invalid {
        /// Human-readable failure reasons.
        reasons: Vec<String>,
    },
}

impl SlotState {
    /// Return `true` when this state is [`SlotState::Valid`].
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }

    /// Return `true` when this state is [`SlotState::Blank`].
    #[must_use]
    pub const fn is_blank(&self) -> bool {
        matches!(self, Self::Blank { .. })
    }
}

/// Policy for selecting an active slot from a group of redundant mirror slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum CopyGroupPolicy {
    /// Select the first slot in order that evaluates to [`SlotState::Valid`].
    FirstValid,
    /// Among all [`SlotState::Valid`] slots, select the one with the highest
    /// unsigned sequence counter at `offset` within the slot (ties break to the
    /// earlier slot).
    HighestSequence {
        /// Byte offset of the sequence counter within each slot.
        offset: usize,
        /// Integer width of the sequence counter.
        width: ScalarWidth,
        /// Byte order of the sequence counter.
        #[cfg_attr(feature = "serde", serde(with = "crate::ir::endian_serde"))]
        endian: Endian,
    },
    /// Require every slot in the group to be [`SlotState::Valid`] and
    /// byte-identical, returning `active_index = Some(0)` only when all agree.
    RequireAllValid,
}

/// Result of resolving a copy group under a [`CopyGroupPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyGroupResolution {
    /// Index of the selected active slot, or `None` if no slot satisfied the policy.
    pub active_index: Option<usize>,
    /// Individual [`SlotState`] evaluated for each slot in order.
    pub states: Vec<SlotState>,
}

fn slice_slot<'a>(carrier: &'a [u8], spec: &SlotValiditySpec) -> Result<&'a [u8], SchemaError> {
    if spec.range.start > spec.range.end {
        return Err(SchemaError::InvalidSchema(format!(
            "slot `{}` has inverted range {}..{}",
            spec.name, spec.range.start, spec.range.end
        )));
    }
    if spec.range.end > carrier.len() {
        return Err(SchemaError::Core(CoreError::Truncated {
            offset: spec.range.start,
            needed: spec.range.end - spec.range.start,
            available: carrier.len().saturating_sub(spec.range.start),
        }));
    }
    Ok(&carrier[spec.range.start..spec.range.end])
}

/// Outcome of evaluating a single [`ChecksumSpec`] against a slot buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChecksumOutcome {
    /// Condition (if any) was satisfied and the stored checksum matched.
    Matched,
    /// Condition (if any) was satisfied, but the stored checksum did not match
    /// (or the computed value was rejected / span out of bounds).
    Mismatched(String),
    /// The checksum's optional [`ChecksumSpec::condition`] guard was not
    /// satisfied, so verification is skipped.
    Inactive,
}

/// Evaluate a single [`SlotValiditySpec`] against `carrier`.
///
/// Conditional checksums whose [`ChecksumSpec::condition`] guard is not
/// satisfied evaluate to an inactive outcome:
/// - Under [`SlotChecksumRule::AllOf`], inactive checksums are skipped (consistent
///   with [`ChecksumSpec::condition`] in schema verification and re-signing).
/// - Under [`SlotChecksumRule::AnyOf`], at least one active candidate checksum
///   must match; if every candidate is inactive, the slot is reported invalid.
pub fn evaluate_slot_validity(
    carrier: &[u8],
    spec: &SlotValiditySpec,
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<SlotState, SchemaError> {
    let slot = slice_slot(carrier, spec)?;

    if !slot.is_empty() && !spec.blank_bytes.is_empty() {
        let first = slot[0];
        if spec.blank_bytes.contains(&first) && slot.iter().all(|&b| b == first) {
            return Ok(SlotState::Blank { fill_byte: first });
        }
    }

    let mut reasons = Vec::new();
    if let Err(err) = check_guards(&spec.guards, slot, default_endian) {
        reasons.push(err.to_string());
    }

    let mut matched = Vec::new();
    match &spec.checksum_rule {
        SlotChecksumRule::AllOf(specs) => {
            for cs in specs {
                match check_one_slot_checksum(
                    slot,
                    cs,
                    &spec.reject_computed,
                    default_endian,
                    hooks,
                )? {
                    ChecksumOutcome::Matched => matched.push(cs.name.clone()),
                    ChecksumOutcome::Inactive => {}
                    ChecksumOutcome::Mismatched(reason) => reasons.push(reason),
                }
            }
        }
        SlotChecksumRule::AnyOf(specs) => {
            if specs.is_empty() {
                reasons.push("any_of checksum rule has no candidate checksums".into());
            } else {
                let mut any_reasons = Vec::new();
                for cs in specs {
                    match check_one_slot_checksum(
                        slot,
                        cs,
                        &spec.reject_computed,
                        default_endian,
                        hooks,
                    )? {
                        ChecksumOutcome::Matched => matched.push(cs.name.clone()),
                        ChecksumOutcome::Inactive => {}
                        ChecksumOutcome::Mismatched(reason) => any_reasons.push(reason),
                    }
                }
                if matched.is_empty() {
                    if any_reasons.is_empty() {
                        reasons
                            .push("any_of checksum rule had no active candidate checksums".into());
                    } else {
                        reasons.extend(any_reasons);
                    }
                }
            }
        }
    }

    if reasons.is_empty() {
        Ok(SlotState::Valid {
            matched_checksums: matched,
        })
    } else {
        Ok(SlotState::Invalid { reasons })
    }
}

fn check_one_slot_checksum(
    slot: &[u8],
    spec: &ChecksumSpec,
    reject_computed: &[Vec<u8>],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<ChecksumOutcome, SchemaError> {
    if let Some(cond) = &spec.condition {
        if check_guards(core::slice::from_ref(cond), slot, default_endian).is_err() {
            return Ok(ChecksumOutcome::Inactive);
        }
    }
    let stored_end = spec
        .stored_offset
        .checked_add(spec.stored_width)
        .ok_or_else(|| {
            SchemaError::InvalidSchema(format!("checksum `{}` stored offset overflow", spec.name))
        })?;
    if stored_end > slot.len() {
        return Ok(ChecksumOutcome::Mismatched(format!(
            "checksum `{}` stored span {}..{} exceeds slot len {}",
            spec.name,
            spec.stored_offset,
            stored_end,
            slot.len()
        )));
    }
    let stored = &slot[spec.stored_offset..stored_end];
    let computed = compute_checksum(spec, slot, default_endian, hooks)?;
    if reject_computed
        .iter()
        .any(|bad| bad.as_slice() == computed.as_slice())
    {
        return Ok(ChecksumOutcome::Mismatched(format!(
            "checksum `{}` computed value {:02x?} is explicitly rejected",
            spec.name, computed
        )));
    }
    if stored != computed.as_slice() {
        return Ok(ChecksumOutcome::Mismatched(format!(
            "checksum `{}` mismatch: stored {:02x?}, computed {:02x?}",
            spec.name, stored, computed
        )));
    }
    Ok(ChecksumOutcome::Matched)
}

fn read_sequence(
    slot: &[u8],
    offset: usize,
    width: ScalarWidth,
    endian: Endian,
) -> Result<u64, SchemaError> {
    match width {
        ScalarWidth::U8 => slot
            .get(offset)
            .copied()
            .map(u64::from)
            .ok_or(SchemaError::Core(CoreError::Truncated {
                offset,
                needed: 1,
                available: 0,
            })),
        ScalarWidth::U16 => Ok(u64::from(u16_at_endian(slot, offset, endian)?)),
        ScalarWidth::U24 => {
            let end = offset
                .checked_add(3)
                .ok_or(SchemaError::Core(CoreError::Truncated {
                    offset,
                    needed: 3,
                    available: slot.len().saturating_sub(offset),
                }))?;
            let bytes = slot
                .get(offset..end)
                .ok_or(SchemaError::Core(CoreError::Truncated {
                    offset,
                    needed: 3,
                    available: slot.len().saturating_sub(offset),
                }))?;
            let val = match endian {
                Endian::Little => {
                    u64::from(bytes[0]) | (u64::from(bytes[1]) << 8) | (u64::from(bytes[2]) << 16)
                }
                Endian::Big => {
                    (u64::from(bytes[0]) << 16) | (u64::from(bytes[1]) << 8) | u64::from(bytes[2])
                }
            };
            Ok(val)
        }
        ScalarWidth::U32 => Ok(u64::from(u32_at_endian(slot, offset, endian)?)),
        ScalarWidth::U64 => Ok(u64_at_endian(slot, offset, endian)?),
    }
}

/// Evaluate all slots in a copy group and select the active slot according to `policy`.
pub fn resolve_copy_group(
    carrier: &[u8],
    slots: &[SlotValiditySpec],
    policy: &CopyGroupPolicy,
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<CopyGroupResolution, SchemaError> {
    let mut states = Vec::with_capacity(slots.len());
    for spec in slots {
        states.push(evaluate_slot_validity(
            carrier,
            spec,
            default_endian,
            hooks,
        )?);
    }

    let active_index = match *policy {
        CopyGroupPolicy::FirstValid => states.iter().position(SlotState::is_valid),
        CopyGroupPolicy::HighestSequence {
            offset,
            width,
            endian,
        } => {
            let mut best: Option<(usize, u64)> = None;
            for (idx, (spec, state)) in slots.iter().zip(states.iter()).enumerate() {
                if !state.is_valid() {
                    continue;
                }
                let slot = slice_slot(carrier, spec)?;
                let seq = read_sequence(slot, offset, width, endian)?;
                if best.is_none_or(|(_, best_seq)| seq > best_seq) {
                    best = Some((idx, seq));
                }
            }
            best.map(|(idx, _)| idx)
        }
        CopyGroupPolicy::RequireAllValid => {
            if slots.is_empty() || !states.iter().all(SlotState::is_valid) {
                None
            } else {
                let first = slice_slot(carrier, &slots[0])?;
                let mut all_equal = true;
                for spec in &slots[1..] {
                    if slice_slot(carrier, spec)? != first {
                        all_equal = false;
                        break;
                    }
                }
                all_equal.then_some(0)
            }
        }
    };

    Ok(CopyGroupResolution {
        active_index,
        states,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChecksumAlgorithm, NoopHooks};

    fn make_sum16_slot(seq: u16, payload: [u8; 4]) -> [u8; 8] {
        let mut slot = [0u8; 8];
        slot[0..2].copy_from_slice(&seq.to_le_bytes());
        slot[2..6].copy_from_slice(&payload);
        let sum: u16 = slot[0..6]
            .iter()
            .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
        slot[6..8].copy_from_slice(&sum.to_le_bytes());
        slot
    }

    fn sum16_spec(name: &str) -> ChecksumSpec {
        ChecksumSpec {
            name: name.into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(0, 6)],
            stored_offset: 6,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        }
    }

    #[test]
    fn slot_validity_handles_blank_any_of_and_reject_computed() {
        let sum_cs = sum16_spec("sum16");
        let xor_cs = ChecksumSpec {
            name: "xor8".into(),
            algorithm: ChecksumAlgorithm::Xor8,
            covered_ranges: vec![ByteRange::new(0, 6)],
            stored_offset: 6,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };

        let mut spec = SlotValiditySpec::new("slot0", ByteRange::new(0, 8));
        spec.blank_bytes = vec![0xFF];
        spec.checksum_rule = SlotChecksumRule::AnyOf(vec![sum_cs, xor_cs]);
        spec.reject_computed = vec![vec![0x00, 0x00]];

        // Uniform 0xFF is classified as Blank.
        let blank = [0xFFu8; 8];
        assert_eq!(
            evaluate_slot_validity(&blank, &spec, Endian::Little, &NoopHooks).unwrap(),
            SlotState::Blank { fill_byte: 0xFF }
        );

        // All-zero slot has sum16 == 0x0000 which matches stored bytes, AND xor8 == 0x00;
        // if reject_computed rejects [0x00, 0x00] and [0x00], it must be classified Invalid.
        let mut strict_spec = spec.clone();
        strict_spec.reject_computed.push(vec![0x00]);
        let zeros = [0x00u8; 8];
        assert!(matches!(
            evaluate_slot_validity(&zeros, &strict_spec, Endian::Little, &NoopHooks).unwrap(),
            SlotState::Invalid { .. }
        ));

        // Valid slot matching sum16 passes AnyOf.
        let valid = make_sum16_slot(7, [1, 2, 3, 4]);
        let state = evaluate_slot_validity(&valid, &spec, Endian::Little, &NoopHooks).unwrap();
        assert!(state.is_valid());
    }

    #[test]
    fn copy_group_policy_selects_highest_sequence_and_applies_inactive_mask() {
        let slot_a = make_sum16_slot(10, [0x11, 0x22, 0x33, 0x44]);
        let slot_b = make_sum16_slot(25, [0x55, 0x66, 0x77, 0x88]);
        let mut carrier = Vec::new();
        carrier.extend_from_slice(&slot_a);
        carrier.extend_from_slice(&slot_b);

        let mut spec_a = SlotValiditySpec::new("a", ByteRange::new(0, 8));
        spec_a.checksum_rule = SlotChecksumRule::AllOf(vec![sum16_spec("sum_a")]);
        let mut spec_b = SlotValiditySpec::new("b", ByteRange::new(8, 16));
        spec_b.checksum_rule = SlotChecksumRule::AllOf(vec![sum16_spec("sum_b")]);

        let res = resolve_copy_group(
            &carrier,
            &[spec_a.clone(), spec_b.clone()],
            &CopyGroupPolicy::HighestSequence {
                offset: 0,
                width: ScalarWidth::U16,
                endian: Endian::Little,
            },
            Endian::Little,
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(res.active_index, Some(1));

        // RequireAllValid fails when copies differ, succeeds when identical.
        let mismatch = resolve_copy_group(
            &carrier,
            &[spec_a.clone(), spec_b.clone()],
            &CopyGroupPolicy::RequireAllValid,
            Endian::Little,
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(mismatch.active_index, None);

        let mut identical = Vec::new();
        identical.extend_from_slice(&slot_b);
        identical.extend_from_slice(&slot_b);
        let matched = resolve_copy_group(
            &identical,
            &[spec_a, spec_b],
            &CopyGroupPolicy::RequireAllValid,
            Endian::Little,
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(matched.active_index, Some(0));

        // InactiveFieldMask with new FieldCondition variants.
        let mask = InactiveFieldMask::new("bonus", ByteRange::new(2, 6))
            .with_fill_byte(0x00)
            .with_condition(FieldCondition::MaskedEquals {
                field: "flags".into(),
                mask: 0x0F,
                value: 0x05,
            });
        let mut siblings = BTreeMap::new();
        siblings.insert("flags".into(), Value::UInt(0x15));
        assert!(mask.is_active(&siblings));
        siblings.insert("flags".into(), Value::UInt(0x12));
        assert!(!mask.is_active(&siblings));

        let mut buf = slot_a;
        mask.apply_mask(&mut buf).unwrap();
        assert_eq!(&buf[2..6], &[0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn extended_field_conditions_work_in_decode_and_patch() {
        use crate::{decode, patch, BodySpec, FieldEdit, FieldSpec, FieldType, SchemaDoc};

        let cond_field = |name: &str, offset: usize, cond: FieldCondition| {
            let mut f = FieldSpec::new(name, offset, FieldType::U8);
            f.condition = Some(cond);
            f
        };

        let schema = SchemaDoc::new(
            "test.ext_conditions",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![
                    FieldSpec::new("flags", 0, FieldType::U8),
                    FieldSpec::new("level", 1, FieldType::U8),
                    cond_field(
                        "when_bit_clear",
                        2,
                        FieldCondition::BitClear {
                            field: "flags".into(),
                            mask: 0x80,
                        },
                    ),
                    cond_field(
                        "when_lt",
                        3,
                        FieldCondition::LessThan {
                            field: "level".into(),
                            value: 10,
                        },
                    ),
                    cond_field(
                        "when_gt",
                        4,
                        FieldCondition::GreaterThan {
                            field: "level".into(),
                            value: 5,
                        },
                    ),
                    cond_field(
                        "when_masked",
                        5,
                        FieldCondition::MaskedEquals {
                            field: "flags".into(),
                            mask: 0x0F,
                            value: 0x03,
                        },
                    ),
                ],
            },
        );

        // flags = 0x13 (bit 0x80 clear, low nibble == 3), level = 7 (5 < 7 < 10) -> all 4 active.
        let raw = [0x13u8, 7, 11, 22, 33, 44];
        let doc = decode(&schema, &raw, &NoopHooks).unwrap();
        let obj = doc.value.as_object().unwrap();
        assert_eq!(obj.get("when_bit_clear"), Some(&Value::UInt(11)));
        assert_eq!(obj.get("when_lt"), Some(&Value::UInt(22)));
        assert_eq!(obj.get("when_gt"), Some(&Value::UInt(33)));
        assert_eq!(obj.get("when_masked"), Some(&Value::UInt(44)));

        let patched = patch(
            &schema,
            &raw,
            &[
                FieldEdit {
                    path: "when_bit_clear".into(),
                    value: Value::UInt(99),
                },
                FieldEdit {
                    path: "when_masked".into(),
                    value: Value::UInt(88),
                },
            ],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched, [0x13, 7, 99, 22, 33, 88]);

        // flags = 0x81 (bit 0x80 set, low nibble == 1), level = 3 (not > 5) -> bit_clear, gt, masked inactive.
        let raw2 = [0x81u8, 3, 11, 22, 33, 44];
        let doc2 = decode(&schema, &raw2, &NoopHooks).unwrap();
        let obj2 = doc2.value.as_object().unwrap();
        assert!(!obj2.contains_key("when_bit_clear"));
        assert_eq!(obj2.get("when_lt"), Some(&Value::UInt(22)));
        assert!(!obj2.contains_key("when_gt"));
        assert!(!obj2.contains_key("when_masked"));

        // Patching an inactive conditional field is rejected.
        assert!(patch(
            &schema,
            &raw2,
            &[FieldEdit {
                path: "when_bit_clear".into(),
                value: Value::UInt(55),
            }],
            &NoopHooks,
        )
        .is_err());
    }

    #[test]
    fn conditional_checksums_skip_inactive_in_all_of_and_require_active_in_any_of() {
        // Slot layout: byte 0 = version (1 or 2), bytes 1..3 = payload, byte 3 = sum8(0..3).
        let mut slot_v1 = [1u8, 10, 20, 0];
        slot_v1[3] = slot_v1[0].wrapping_add(slot_v1[1]).wrapping_add(slot_v1[2]);

        let primary = ChecksumSpec {
            name: "primary".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 3)],
            stored_offset: 3,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let v2_only = ChecksumSpec {
            name: "v2_ext".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 3)],
            stored_offset: 3,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: Some(0xAA), // would fail if active on slot_v1
            xor_out: None,
            condition: Some(GuardSpec::Magic {
                offset: 0,
                bytes: vec![2],
            }),
        };

        // Under AllOf, an unsatisfied conditional checksum is Inactive (skipped), so slot_v1 is Valid.
        let mut all_of_spec = SlotValiditySpec::new("slot", ByteRange::new(0, 4));
        all_of_spec.checksum_rule = SlotChecksumRule::AllOf(vec![primary, v2_only.clone()]);
        let state =
            evaluate_slot_validity(&slot_v1, &all_of_spec, Endian::Little, &NoopHooks).unwrap();
        assert_eq!(
            state,
            SlotState::Valid {
                matched_checksums: vec!["primary".into()],
            }
        );

        // Under AnyOf, if all candidates are Inactive, the slot is Invalid.
        let mut any_of_inactive = SlotValiditySpec::new("slot", ByteRange::new(0, 4));
        any_of_inactive.checksum_rule = SlotChecksumRule::AnyOf(vec![v2_only]);
        let state_inactive =
            evaluate_slot_validity(&slot_v1, &any_of_inactive, Endian::Little, &NoopHooks).unwrap();
        assert!(matches!(state_inactive, SlotState::Invalid { .. }));
    }
}
