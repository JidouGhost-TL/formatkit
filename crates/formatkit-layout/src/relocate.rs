//! String-pool offset relocation and alias-preserving pointer-target rewrites.
//!
//! Two complementary, platform-neutral mechanisms for rebuilding offset-addressed
//! string pools and pointer tables without corrupting shared targets:
//!
//! 1. **String-pool relocation** ([`StringPoolRelocator`], [`plan_string_pool_relocation`]):
//!    rebuilds a packed byte pool from existing [`StringPoolEntry`] items and
//!    [`StringPoolUpdate`] overrides with configurable terminator, alignment, base offset,
//!    optional deduplication/interning, and maximum pool size, returning [`RelocatedPool`].
//! 2. **Alias-preserving pointer-target rewrites** ([`PointerRef`], [`PointerTarget`],
//!    [`SlotOverride`], [`plan_pointer_rewrites`]):
//!    models a table of pointer slots where multiple slots may alias the exact same
//!    `target_offset`. Unchanged or jointly-edited shared targets remain aliased after
//!    relocation, while a per-slot [`SlotOverride`] cleanly forks that slot's payload
//!    without corrupting its sibling aliases.
//!
//! # Example
//! ```
//! use formatkit_layout::relocate::{
//!     plan_pointer_rewrites, PointerRef, PointerRewriteConfig, PointerTarget, SlotOverride,
//! };
//!
//! // Slots 0 and 2 share target 0x100; slot 1 also shares 0x100 originally but forks.
//! let refs = [
//!     PointerRef::new(0, 0x00, 0x100),
//!     PointerRef::new(1, 0x04, 0x100),
//!     PointerRef::new(2, 0x08, 0x100),
//! ];
//! let targets = [PointerTarget::new(0x100, b"SHARED")];
//! let overrides = [SlotOverride::new(1, b"FORKED")];
//! let config = PointerRewriteConfig::new(0x200)
//!     .with_terminator(Some(0))
//!     .with_alignment(4);
//!
//! let plan = plan_pointer_rewrites(&refs, &targets, &overrides, &config).unwrap();
//! assert_eq!(plan.shared_target_count, 1);
//! assert_eq!(plan.split_alias_count, 1);
//! // Slots 0 and 2 still point to the same relocated target; slot 1 has its own copy.
//! assert_eq!(plan.pointer_updates[0].new_target, plan.pointer_updates[2].new_target);
//! assert_ne!(plan.pointer_updates[1].new_target, plan.pointer_updates[0].new_target);
//! ```

use crate::prelude::*;

use alloc::collections::BTreeMap;

use crate::spec::{checked_align_up_multiple_u64, try_push, LayoutError};

/// An existing string-pool entry before relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringPoolEntry<'a> {
    /// Logical identifier for this entry.
    pub id: usize,
    /// Original byte offset of this entry in the source pool.
    pub original_offset: u64,
    /// Original payload bytes (excluding any implicit terminator configured on the relocator).
    pub bytes: &'a [u8],
}

impl<'a> StringPoolEntry<'a> {
    /// Construct a new string-pool entry.
    #[must_use]
    pub const fn new(id: usize, original_offset: u64, bytes: &'a [u8]) -> Self {
        Self {
            id,
            original_offset,
            bytes,
        }
    }
}

/// Replacement payload bytes for a single [`StringPoolEntry`] identified by [`StringPoolUpdate::id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringPoolUpdate<'a> {
    /// Logical identifier matching [`StringPoolEntry::id`].
    pub id: usize,
    /// New payload bytes (excluding any implicit terminator configured on the relocator).
    pub bytes: &'a [u8],
}

impl<'a> StringPoolUpdate<'a> {
    /// Construct a new string-pool update.
    #[must_use]
    pub const fn new(id: usize, bytes: &'a [u8]) -> Self {
        Self { id, bytes }
    }
}

/// Relocated placement metadata for a single entry in a [`RelocatedPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocatedEntry {
    /// Logical identifier matching [`StringPoolEntry::id`].
    pub id: usize,
    /// Original byte offset from [`StringPoolEntry::original_offset`].
    pub old_offset: u64,
    /// Relocated byte offset (`base_offset + pool_relative_offset`).
    pub new_offset: u64,
    /// Encoded byte length in the rebuilt pool (payload bytes plus optional terminator).
    pub new_len: u64,
    /// `true` if this entry reused an earlier identical encoded payload via deduplication.
    pub deduplicated: bool,
}

/// Deterministic output of [`StringPoolRelocator::relocate`] and [`plan_string_pool_relocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocatedPool {
    /// Rebuilt packed byte pool.
    pub bytes: Vec<u8>,
    /// Relocated entry metadata in the same order as the input `entries`.
    pub entries: Vec<RelocatedEntry>,
    /// Lookup map from entry `id` to relocated `new_offset`.
    pub offset_map: BTreeMap<usize, u64>,
    /// Number of entries that reused an earlier entry's offset via deduplication.
    pub deduplicated_count: usize,
}

/// Configurable builder/planner for deterministic string-pool relocation.
///
/// # Empty payloads
/// With the default NUL terminator (`terminator = Some(0)`), an empty entry encodes as a
/// single terminator byte (`new_len == 1`) and advances the pool cursor so subsequent
/// entries receive distinct offsets. When `terminator = None`, an empty entry encodes as
/// 0 bytes (`new_len == 0`) without advancing the pool cursor, so the next entry starts at
/// the same offset (suitable for length-prefixed pools where zero-length entries carry
/// explicit lengths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StringPoolRelocator {
    /// Base byte offset added to pool-relative offsets to form each entry's `new_offset` (default `0`).
    pub base_offset: u64,
    /// Optional terminator byte appended after each entry's payload (default `Some(0)`).
    pub terminator: Option<u8>,
    /// Byte alignment for each placed entry relative to the start of the pool (`>= 1`, default `1`).
    pub alignment: u64,
    /// Byte value used to fill alignment padding between entries (default `0`).
    pub pad_byte: u8,
    /// When `true`, identical encoded payloads share a single pool offset (default `false`).
    pub deduplicate: bool,
    /// Optional maximum byte length of the rebuilt pool (`None` means unbounded).
    pub max_pool_size: Option<u64>,
}

impl StringPoolRelocator {
    /// Construct a relocator with `base_offset = 0`, NUL terminator (`Some(0)`),
    /// 1-byte alignment, zero pad byte, deduplication disabled, and no pool size cap.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base_offset: 0,
            terminator: Some(0),
            alignment: 1,
            pad_byte: 0,
            deduplicate: false,
            max_pool_size: None,
        }
    }

    /// Set [`StringPoolRelocator::base_offset`].
    #[must_use]
    pub const fn with_base_offset(mut self, base_offset: u64) -> Self {
        self.base_offset = base_offset;
        self
    }

    /// Set [`StringPoolRelocator::terminator`].
    #[must_use]
    pub const fn with_terminator(mut self, terminator: Option<u8>) -> Self {
        self.terminator = terminator;
        self
    }

    /// Set [`StringPoolRelocator::alignment`].
    #[must_use]
    pub const fn with_alignment(mut self, alignment: u64) -> Self {
        self.alignment = alignment;
        self
    }

    /// Set [`StringPoolRelocator::pad_byte`].
    #[must_use]
    pub const fn with_pad_byte(mut self, pad_byte: u8) -> Self {
        self.pad_byte = pad_byte;
        self
    }

    /// Set [`StringPoolRelocator::deduplicate`].
    #[must_use]
    pub const fn with_deduplicate(mut self, deduplicate: bool) -> Self {
        self.deduplicate = deduplicate;
        self
    }

    /// Set [`StringPoolRelocator::max_pool_size`].
    #[must_use]
    pub const fn with_max_pool_size(mut self, max_pool_size: Option<u64>) -> Self {
        self.max_pool_size = max_pool_size;
        self
    }

    /// Deterministically rebuild the byte pool for `entries` with `updates` applied.
    ///
    /// Empty payloads encode as 1 byte when [`Self::terminator`] is `Some(_)`, or 0 bytes
    /// (without advancing the pool cursor) when [`Self::terminator`] is `None`.
    pub fn relocate(
        &self,
        entries: &[StringPoolEntry<'_>],
        updates: &[StringPoolUpdate<'_>],
    ) -> Result<RelocatedPool, LayoutError> {
        if self.alignment == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "alignment",
                reason: "must be nonzero",
            });
        }

        let mut seen_ids = BTreeMap::new();
        for entry in entries {
            if seen_ids.insert(entry.id, ()).is_some() {
                return Err(LayoutError::InvalidInput {
                    index: entry.id,
                    reason: "duplicate string-pool entry id",
                });
            }
        }

        let mut update_map = BTreeMap::new();
        for update in updates {
            if !seen_ids.contains_key(&update.id) {
                return Err(LayoutError::InvalidInput {
                    index: update.id,
                    reason: "string-pool update references unknown entry id",
                });
            }
            if update_map.insert(update.id, update.bytes).is_some() {
                return Err(LayoutError::InvalidInput {
                    index: update.id,
                    reason: "duplicate string-pool update for entry id",
                });
            }
        }

        let mut pool = Vec::new();
        let mut relocated_entries = Vec::new();
        let mut offset_map = BTreeMap::new();
        let mut intern_map: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        let mut deduplicated_count = 0usize;

        for entry in entries {
            let payload = update_map.get(&entry.id).copied().unwrap_or(entry.bytes);
            let term_len = usize::from(self.terminator.is_some());
            let encoded_len_usize =
                payload
                    .len()
                    .checked_add(term_len)
                    .ok_or(LayoutError::Overflow {
                        what: "string_pool_entry_len",
                    })?;
            let encoded_len = encoded_len_usize as u64;

            if self.deduplicate {
                let key = encode_with_terminator(payload, self.terminator)?;
                if let Some(&existing_offset) = intern_map.get(&key) {
                    deduplicated_count += 1;
                    offset_map.insert(entry.id, existing_offset);
                    try_push(
                        &mut relocated_entries,
                        RelocatedEntry {
                            id: entry.id,
                            old_offset: entry.original_offset,
                            new_offset: existing_offset,
                            new_len: encoded_len,
                            deduplicated: true,
                        },
                    )?;
                    continue;
                }

                let new_offset = append_aligned_payload(
                    &mut pool,
                    payload,
                    self.terminator,
                    self.base_offset,
                    self.alignment,
                    self.pad_byte,
                    self.max_pool_size,
                    entry.id,
                )?;
                intern_map.insert(key, new_offset);
                offset_map.insert(entry.id, new_offset);
                try_push(
                    &mut relocated_entries,
                    RelocatedEntry {
                        id: entry.id,
                        old_offset: entry.original_offset,
                        new_offset,
                        new_len: encoded_len,
                        deduplicated: false,
                    },
                )?;
            } else {
                let new_offset = append_aligned_payload(
                    &mut pool,
                    payload,
                    self.terminator,
                    self.base_offset,
                    self.alignment,
                    self.pad_byte,
                    self.max_pool_size,
                    entry.id,
                )?;
                offset_map.insert(entry.id, new_offset);
                try_push(
                    &mut relocated_entries,
                    RelocatedEntry {
                        id: entry.id,
                        old_offset: entry.original_offset,
                        new_offset,
                        new_len: encoded_len,
                        deduplicated: false,
                    },
                )?;
            }
        }

        Ok(RelocatedPool {
            bytes: pool,
            entries: relocated_entries,
            offset_map,
            deduplicated_count,
        })
    }
}

impl Default for StringPoolRelocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience wrapper around [`StringPoolRelocator::relocate`].
///
/// See [`StringPoolRelocator`] for empty-payload behavior under `Some(_)` vs `None`
/// terminators.
pub fn plan_string_pool_relocation(
    entries: &[StringPoolEntry<'_>],
    updates: &[StringPoolUpdate<'_>],
    config: &StringPoolRelocator,
) -> Result<RelocatedPool, LayoutError> {
    config.relocate(entries, updates)
}

fn encode_with_terminator(payload: &[u8], terminator: Option<u8>) -> Result<Vec<u8>, LayoutError> {
    let total = payload
        .len()
        .checked_add(usize::from(terminator.is_some()))
        .ok_or(LayoutError::Overflow {
            what: "encoded_payload_len",
        })?;
    let mut out = Vec::new();
    out.try_reserve(total)
        .map_err(|_| LayoutError::AllocationFailed { requested: total })?;
    out.extend_from_slice(payload);
    if let Some(t) = terminator {
        out.push(t);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn append_aligned_payload(
    pool: &mut Vec<u8>,
    payload: &[u8],
    terminator: Option<u8>,
    base_offset: u64,
    alignment: u64,
    pad_byte: u8,
    max_pool_size: Option<u64>,
    index: usize,
) -> Result<u64, LayoutError> {
    let cur_len = pool.len() as u64;
    let rel_offset =
        checked_align_up_multiple_u64(cur_len, alignment).ok_or(LayoutError::Overflow {
            what: "pool_alignment",
        })?;
    let pad_len = rel_offset - cur_len;
    let encoded_len = (payload.len() as u64)
        .checked_add(u64::from(terminator.is_some()))
        .ok_or(LayoutError::Overflow {
            what: "encoded_payload_len",
        })?;
    let new_end = rel_offset
        .checked_add(encoded_len)
        .ok_or(LayoutError::Overflow {
            what: "pool_end_offset",
        })?;
    let abs_offset = base_offset
        .checked_add(rel_offset)
        .ok_or(LayoutError::Overflow {
            what: "relocated_offset",
        })?;
    let _abs_end = abs_offset
        .checked_add(encoded_len)
        .ok_or(LayoutError::Overflow {
            what: "relocated_end_offset",
        })?;

    if let Some(max) = max_pool_size {
        if new_end > max {
            return Err(LayoutError::OutOfBounds {
                index,
                offset: rel_offset,
                size: encoded_len,
                data_len: max,
            });
        }
    }

    let add_bytes = usize::try_from(pad_len.checked_add(encoded_len).ok_or(
        LayoutError::Overflow {
            what: "pool_growth",
        },
    )?)
    .map_err(|_| LayoutError::Overflow {
        what: "pool_growth_usize",
    })?;
    pool.try_reserve(add_bytes)
        .map_err(|_| LayoutError::AllocationFailed {
            requested: pool.len().saturating_add(add_bytes),
        })?;
    pool.resize(pool.len() + pad_len as usize, pad_byte);
    pool.extend_from_slice(payload);
    if let Some(t) = terminator {
        pool.push(t);
    }
    Ok(abs_offset)
}

/// A pointer-table slot referencing a target byte offset.
///
/// Multiple [`PointerRef`] slots may share the exact same [`PointerRef::target_offset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerRef {
    /// Logical index of this slot in the pointer table.
    pub slot_index: usize,
    /// Byte offset of the pointer field itself within its table/header.
    pub pointer_offset: u64,
    /// Original target byte offset referenced by this pointer slot.
    pub target_offset: u64,
}

impl PointerRef {
    /// Construct a new pointer-table reference.
    #[must_use]
    pub const fn new(slot_index: usize, pointer_offset: u64, target_offset: u64) -> Self {
        Self {
            slot_index,
            pointer_offset,
            target_offset,
        }
    }
}

/// Target payload keyed by its original `target_offset`.
///
/// Editing `bytes` updates every [`PointerRef`] referencing `target_offset` jointly
/// unless a specific slot is overridden via [`SlotOverride`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerTarget<'a> {
    /// Original target byte offset referenced by one or more [`PointerRef`] slots.
    pub target_offset: u64,
    /// Original or jointly-updated payload bytes for this target.
    pub bytes: &'a [u8],
}

impl<'a> PointerTarget<'a> {
    /// Construct a new pointer target payload descriptor.
    #[must_use]
    pub const fn new(target_offset: u64, bytes: &'a [u8]) -> Self {
        Self {
            target_offset,
            bytes,
        }
    }
}

/// Per-slot payload override that forks a single [`PointerRef`] away from any sibling aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotOverride<'a> {
    /// Logical slot index matching [`PointerRef::slot_index`].
    pub slot_index: usize,
    /// Replacement payload bytes for this slot alone.
    pub bytes: &'a [u8],
}

impl<'a> SlotOverride<'a> {
    /// Construct a new per-slot override.
    #[must_use]
    pub const fn new(slot_index: usize, bytes: &'a [u8]) -> Self {
        Self { slot_index, bytes }
    }
}

/// Configuration for [`plan_pointer_rewrites`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PointerRewriteConfig {
    /// Base byte offset of the target region where relocated payloads are placed (default `0`).
    pub target_region_base: u64,
    /// Optional maximum byte length of the target region (`None` means unbounded).
    pub target_region_max_len: Option<u64>,
    /// Byte alignment for each placed target payload relative to `target_region_base` (`>= 1`, default `1`).
    pub alignment: u64,
    /// Byte value used to fill alignment padding between payloads (default `0`).
    pub pad_byte: u8,
    /// Optional terminator byte appended to every placed payload (default `None`).
    pub terminator: Option<u8>,
    /// When `true`, distinct targets or overrides with identical encoded bytes are interned
    /// into a single shared placement (default `false`).
    pub deduplicate: bool,
}

impl PointerRewriteConfig {
    /// Construct a configuration for a target region starting at `target_region_base`.
    #[must_use]
    pub const fn new(target_region_base: u64) -> Self {
        Self {
            target_region_base,
            target_region_max_len: None,
            alignment: 1,
            pad_byte: 0,
            terminator: None,
            deduplicate: false,
        }
    }

    /// Set [`PointerRewriteConfig::target_region_max_len`].
    #[must_use]
    pub const fn with_target_region_max_len(mut self, max_len: Option<u64>) -> Self {
        self.target_region_max_len = max_len;
        self
    }

    /// Set [`PointerRewriteConfig::alignment`].
    #[must_use]
    pub const fn with_alignment(mut self, alignment: u64) -> Self {
        self.alignment = alignment;
        self
    }

    /// Set [`PointerRewriteConfig::pad_byte`].
    #[must_use]
    pub const fn with_pad_byte(mut self, pad_byte: u8) -> Self {
        self.pad_byte = pad_byte;
        self
    }

    /// Set [`PointerRewriteConfig::terminator`].
    #[must_use]
    pub const fn with_terminator(mut self, terminator: Option<u8>) -> Self {
        self.terminator = terminator;
        self
    }

    /// Set [`PointerRewriteConfig::deduplicate`].
    #[must_use]
    pub const fn with_deduplicate(mut self, deduplicate: bool) -> Self {
        self.deduplicate = deduplicate;
        self
    }
}

impl Default for PointerRewriteConfig {
    fn default() -> Self {
        Self::new(0)
    }
}

/// Computed rewrite for a single pointer slot in a [`PointerRewritePlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerUpdate {
    /// Logical slot index from [`PointerRef::slot_index`].
    pub slot_index: usize,
    /// Byte offset of the pointer field from [`PointerRef::pointer_offset`].
    pub pointer_offset: u64,
    /// Original target byte offset.
    pub old_target: u64,
    /// Relocated target byte offset inside the target region.
    pub new_target: u64,
}

/// Deterministic output of [`plan_pointer_rewrites`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerRewritePlan {
    /// Rebuilt target-region bytes ready to write at [`PointerRewriteConfig::target_region_base`].
    pub pool_bytes: Vec<u8>,
    /// Per-slot pointer updates in the same order as input `refs`.
    pub pointer_updates: Vec<PointerUpdate>,
    /// Number of distinct relocated targets referenced by 2 or more pointer slots.
    pub shared_target_count: usize,
    /// Number of pointer slots that forked away from a shared alias group via [`SlotOverride`].
    pub split_alias_count: usize,
}

/// Plan alias-preserving pointer-target rewrites for `refs` given `targets`, optional per-slot
/// `overrides`, and `config`.
///
/// - Pointer slots sharing an original `target_offset` continue to share a single relocated
///   target address when untouched or jointly updated in `targets`.
/// - A slot named in `overrides` receives its own payload placement without affecting any
///   sibling slots that originally aliased the same `target_offset`.
/// - Duplicate physical [`PointerRef::pointer_offset`] values are rejected so two logical
///   slots cannot emit conflicting writes to the same pointer field.
/// - Empty payloads require `config.terminator.is_some()`; zero-length encoded targets are
///   rejected because they would collide with the following target's address.
pub fn plan_pointer_rewrites(
    refs: &[PointerRef],
    targets: &[PointerTarget<'_>],
    overrides: &[SlotOverride<'_>],
    config: &PointerRewriteConfig,
) -> Result<PointerRewritePlan, LayoutError> {
    if config.alignment == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "alignment",
            reason: "must be nonzero",
        });
    }

    let mut seen_slots = BTreeMap::new();
    let mut seen_pointer_offsets = BTreeMap::new();
    for r in refs {
        if seen_slots.insert(r.slot_index, ()).is_some() {
            return Err(LayoutError::InvalidInput {
                index: r.slot_index,
                reason: "duplicate pointer slot_index",
            });
        }
        if seen_pointer_offsets.insert(r.pointer_offset, ()).is_some() {
            return Err(LayoutError::InvalidSpec {
                field: "pointer_offset",
                reason: "duplicate pointer_offset",
            });
        }
    }

    let mut target_map = BTreeMap::new();
    for (i, t) in targets.iter().enumerate() {
        if target_map.insert(t.target_offset, t.bytes).is_some() {
            return Err(LayoutError::InvalidInput {
                index: i,
                reason: "duplicate target_offset in targets",
            });
        }
    }

    let mut override_map = BTreeMap::new();
    for o in overrides {
        if !seen_slots.contains_key(&o.slot_index) {
            return Err(LayoutError::InvalidInput {
                index: o.slot_index,
                reason: "slot override references unknown slot_index",
            });
        }
        if override_map.insert(o.slot_index, o.bytes).is_some() {
            return Err(LayoutError::InvalidInput {
                index: o.slot_index,
                reason: "duplicate slot override for slot_index",
            });
        }
    }

    // Verify every ref resolves to either an override or a target payload before writing.
    for r in refs {
        if !override_map.contains_key(&r.slot_index) && !target_map.contains_key(&r.target_offset) {
            return Err(LayoutError::InvalidInput {
                index: r.slot_index,
                reason: "pointer ref target_offset missing from targets",
            });
        }
    }

    let mut pool_bytes = Vec::new();
    let mut pointer_updates = Vec::new();
    let mut placed_targets: BTreeMap<u64, u64> = BTreeMap::new();
    let mut intern_map: BTreeMap<Vec<u8>, u64> = BTreeMap::new();

    for r in refs {
        let new_target = if let Some(&override_bytes) = override_map.get(&r.slot_index) {
            place_target_payload(
                &mut pool_bytes,
                &mut intern_map,
                override_bytes,
                config,
                r.slot_index,
            )?
        } else if let Some(&existing) = placed_targets.get(&r.target_offset) {
            existing
        } else {
            let payload = target_map[&r.target_offset];
            let placed = place_target_payload(
                &mut pool_bytes,
                &mut intern_map,
                payload,
                config,
                r.slot_index,
            )?;
            placed_targets.insert(r.target_offset, placed);
            placed
        };

        try_push(
            &mut pointer_updates,
            PointerUpdate {
                slot_index: r.slot_index,
                pointer_offset: r.pointer_offset,
                old_target: r.target_offset,
                new_target,
            },
        )?;
    }

    let mut target_ref_counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut group_target_counts: BTreeMap<u64, BTreeMap<u64, usize>> = BTreeMap::new();
    for u in &pointer_updates {
        *target_ref_counts.entry(u.new_target).or_insert(0) += 1;
        *group_target_counts
            .entry(u.old_target)
            .or_default()
            .entry(u.new_target)
            .or_insert(0) += 1;
    }
    let mut group_canonical_target: BTreeMap<u64, u64> = BTreeMap::new();
    for (&old_target, counts) in &group_target_counts {
        if let Some(&base_target) = placed_targets.get(&old_target) {
            group_canonical_target.insert(old_target, base_target);
        } else if let Some((&canonical, _)) =
            counts
                .iter()
                .max_by(|(&addr_a, &cnt_a), (&addr_b, &cnt_b)| {
                    cnt_a.cmp(&cnt_b).then_with(|| addr_b.cmp(&addr_a))
                })
        {
            group_canonical_target.insert(old_target, canonical);
        }
    }
    let shared_target_count = target_ref_counts.values().filter(|&&c| c >= 2).count();
    let split_alias_count = pointer_updates
        .iter()
        .filter(|u| {
            override_map.contains_key(&u.slot_index)
                && group_canonical_target
                    .get(&u.old_target)
                    .is_some_and(|&canonical| u.new_target != canonical)
        })
        .count();

    Ok(PointerRewritePlan {
        pool_bytes,
        pointer_updates,
        shared_target_count,
        split_alias_count,
    })
}

fn place_target_payload(
    pool_bytes: &mut Vec<u8>,
    intern_map: &mut BTreeMap<Vec<u8>, u64>,
    payload: &[u8],
    config: &PointerRewriteConfig,
    slot_index: usize,
) -> Result<u64, LayoutError> {
    if payload.is_empty() && config.terminator.is_none() {
        return Err(LayoutError::InvalidSpec {
            field: "terminator",
            reason: "empty pointer target requires a terminator to preserve distinct addresses",
        });
    }
    if config.deduplicate {
        let key = encode_with_terminator(payload, config.terminator)?;
        if let Some(&existing) = intern_map.get(&key) {
            return Ok(existing);
        }
        let placed = append_aligned_payload(
            pool_bytes,
            payload,
            config.terminator,
            config.target_region_base,
            config.alignment,
            config.pad_byte,
            config.target_region_max_len,
            slot_index,
        )?;
        intern_map.insert(key, placed);
        Ok(placed)
    } else {
        append_aligned_payload(
            pool_bytes,
            payload,
            config.terminator,
            config.target_region_base,
            config.alignment,
            config.pad_byte,
            config.target_region_max_len,
            slot_index,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_pool_relocates_updates_with_alignment_and_base_offset() {
        let entries = [
            StringPoolEntry::new(0, 0x100, b"alpha"),
            StringPoolEntry::new(1, 0x106, b"beta"),
            StringPoolEntry::new(2, 0x10B, b"gamma"),
        ];
        let updates = [StringPoolUpdate::new(1, b"BETA_LONG")];
        let relocator = StringPoolRelocator::new()
            .with_base_offset(0x400)
            .with_terminator(Some(0))
            .with_alignment(4)
            .with_pad_byte(0xAA);

        let result = plan_string_pool_relocation(&entries, &updates, &relocator).unwrap();
        assert_eq!(result.deduplicated_count, 0);
        // Entry 0: "alpha\0" (6 bytes) at rel 0 -> 0x400, padded to 8
        // Entry 1: "BETA_LONG\0" (10 bytes) at rel 8 -> 0x408, padded to 20
        // Entry 2: "gamma\0" (6 bytes) at rel 20 -> 0x414
        assert_eq!(result.offset_map[&0], 0x400);
        assert_eq!(result.offset_map[&1], 0x408);
        assert_eq!(result.offset_map[&2], 0x414);
        assert_eq!(result.entries[0].new_len, 6);
        assert_eq!(result.entries[1].new_len, 10);
        assert_eq!(result.entries[2].new_len, 6);
        assert_eq!(&result.bytes[0..6], b"alpha\0");
        assert_eq!(&result.bytes[6..8], &[0xAA, 0xAA]);
        assert_eq!(&result.bytes[8..18], b"BETA_LONG\0");
        assert_eq!(&result.bytes[18..20], &[0xAA, 0xAA]);
        assert_eq!(&result.bytes[20..26], b"gamma\0");
    }

    #[test]
    fn string_pool_deduplicates_identical_entries_deterministically() {
        let entries = [
            StringPoolEntry::new(0, 0, b"yes"),
            StringPoolEntry::new(1, 4, b"no"),
            StringPoolEntry::new(2, 7, b"maybe"),
            StringPoolEntry::new(3, 13, b"yes"),
        ];
        // Update entry 2 to match entry 1 ("no").
        let updates = [StringPoolUpdate::new(2, b"no")];
        let relocator = StringPoolRelocator::new()
            .with_terminator(Some(0))
            .with_deduplicate(true);

        let result = relocator.relocate(&entries, &updates).unwrap();
        assert_eq!(result.deduplicated_count, 2);
        assert_eq!(result.offset_map[&0], 0);
        assert_eq!(result.offset_map[&1], 4);
        assert_eq!(result.offset_map[&2], 4);
        assert_eq!(result.offset_map[&3], 0);
        assert!(!result.entries[0].deduplicated);
        assert!(!result.entries[1].deduplicated);
        assert!(result.entries[2].deduplicated);
        assert!(result.entries[3].deduplicated);
        assert_eq!(result.bytes, b"yes\0no\0");
    }

    #[test]
    fn string_pool_rejects_max_size_and_invalid_inputs() {
        let entries = [
            StringPoolEntry::new(0, 0, b"hello"),
            StringPoolEntry::new(1, 6, b"world"),
        ];
        let tight = StringPoolRelocator::new().with_max_pool_size(Some(8));
        assert!(matches!(
            tight.relocate(&entries, &[]),
            Err(LayoutError::OutOfBounds {
                index: 1,
                data_len: 8,
                ..
            })
        ));

        // Unknown update id
        assert!(matches!(
            StringPoolRelocator::new().relocate(&entries, &[StringPoolUpdate::new(99, b"x")]),
            Err(LayoutError::InvalidInput { index: 99, .. })
        ));

        // Duplicate entry id
        let dup = [
            StringPoolEntry::new(0, 0, b"a"),
            StringPoolEntry::new(0, 2, b"b"),
        ];
        assert!(matches!(
            StringPoolRelocator::new().relocate(&dup, &[]),
            Err(LayoutError::InvalidInput { index: 0, .. })
        ));
    }

    #[test]
    fn pointer_rewrites_preserve_aliasing_for_unchanged_and_jointly_edited_targets() {
        let refs = [
            PointerRef::new(0, 0x00, 0x100),
            PointerRef::new(1, 0x04, 0x110),
            PointerRef::new(2, 0x08, 0x100), // aliases slot 0
            PointerRef::new(3, 0x0C, 0x110), // aliases slot 1
        ];
        // Jointly update 0x100 to a longer payload; leave 0x110 unchanged.
        let targets = [
            PointerTarget::new(0x100, b"UPDATED_SHARED"),
            PointerTarget::new(0x110, b"KEEP"),
        ];
        let cfg = PointerRewriteConfig::new(0x800)
            .with_terminator(Some(0))
            .with_alignment(4);

        let plan = plan_pointer_rewrites(&refs, &targets, &[], &cfg).unwrap();
        assert_eq!(plan.shared_target_count, 2);
        assert_eq!(plan.split_alias_count, 0);
        // 0x100 -> rel 0 (len 15, padded to 16) -> 0x800
        // 0x110 -> rel 16 (len 5) -> 0x810
        assert_eq!(plan.pointer_updates[0].new_target, 0x800);
        assert_eq!(plan.pointer_updates[2].new_target, 0x800);
        assert_eq!(plan.pointer_updates[1].new_target, 0x810);
        assert_eq!(plan.pointer_updates[3].new_target, 0x810);
        assert_eq!(&plan.pool_bytes[0..15], b"UPDATED_SHARED\0");
        assert_eq!(&plan.pool_bytes[16..21], b"KEEP\0");
    }

    #[test]
    fn pointer_rewrites_split_single_aliased_slot_without_corrupting_siblings() {
        let refs = [
            PointerRef::new(0, 0x00, 0x100),
            PointerRef::new(1, 0x04, 0x100),
            PointerRef::new(2, 0x08, 0x100),
        ];
        let targets = [PointerTarget::new(0x100, b"ORIGINAL")];
        let overrides = [SlotOverride::new(1, b"CUSTOM_FOR_SLOT_1")];
        let cfg = PointerRewriteConfig::new(0x1000)
            .with_terminator(Some(0))
            .with_alignment(4);

        let plan = plan_pointer_rewrites(&refs, &targets, &overrides, &cfg).unwrap();
        assert_eq!(plan.shared_target_count, 1); // slots 0 and 2 still share ORIGINAL
        assert_eq!(plan.split_alias_count, 1); // slot 1 split away

        let addr0 = plan.pointer_updates[0].new_target;
        let addr1 = plan.pointer_updates[1].new_target;
        let addr2 = plan.pointer_updates[2].new_target;
        assert_eq!(addr0, addr2);
        assert_ne!(addr1, addr0);
        assert_eq!(addr0, 0x1000);
        // "ORIGINAL\0" is 9 bytes -> aligned to 12 -> 0x100C
        assert_eq!(addr1, 0x100C);
        assert_eq!(&plan.pool_bytes[0..9], b"ORIGINAL\0");
        assert_eq!(&plan.pool_bytes[12..30], b"CUSTOM_FOR_SLOT_1\0");
    }

    #[test]
    fn pointer_rewrites_enforce_region_bounds_and_deduplication() {
        let refs = [
            PointerRef::new(0, 0x00, 0x10),
            PointerRef::new(1, 0x04, 0x20),
        ];
        let targets = [
            PointerTarget::new(0x10, b"SAME"),
            PointerTarget::new(0x20, b"SAME"),
        ];

        // Without deduplication: two separate copies (8 bytes) exceed 6-byte max_len.
        let bounded = PointerRewriteConfig::new(0).with_target_region_max_len(Some(6));
        assert!(matches!(
            plan_pointer_rewrites(&refs, &targets, &[], &bounded),
            Err(LayoutError::OutOfBounds {
                index: 1,
                data_len: 6,
                ..
            })
        ));

        // With deduplication: both refs coalesce to 4 bytes and fit cleanly.
        let dedup = bounded.with_deduplicate(true);
        let plan = plan_pointer_rewrites(&refs, &targets, &[], &dedup).unwrap();
        assert_eq!(plan.pool_bytes, b"SAME");
        assert_eq!(plan.shared_target_count, 1);
        assert_eq!(plan.pointer_updates[0].new_target, 0);
        assert_eq!(plan.pointer_updates[1].new_target, 0);
    }

    #[test]
    fn pointer_rewrites_reject_duplicate_physical_pointer_offset() {
        let refs = [
            PointerRef::new(0, 0x10, 0x100),
            PointerRef::new(1, 0x10, 0x200),
        ];
        let targets = [
            PointerTarget::new(0x100, b"ALPHA"),
            PointerTarget::new(0x200, b"BETA"),
        ];
        let cfg = PointerRewriteConfig::new(0x400).with_terminator(Some(0));
        let err = plan_pointer_rewrites(&refs, &targets, &[], &cfg).unwrap_err();
        assert!(matches!(
            err,
            LayoutError::InvalidSpec {
                field: "pointer_offset",
                reason: "duplicate pointer_offset",
            }
        ));
    }

    #[test]
    fn pointer_rewrites_reject_empty_payloads_without_terminator_and_accept_with_terminator() {
        let refs = [
            PointerRef::new(0, 0x00, 0x100),
            PointerRef::new(1, 0x04, 0x200),
        ];
        let empty_target = [
            PointerTarget::new(0x100, b""),
            PointerTarget::new(0x200, b"NEXT"),
        ];

        // Empty target payload without terminator -> rejected.
        let no_term = PointerRewriteConfig::new(0x400);
        assert!(matches!(
            plan_pointer_rewrites(&refs, &empty_target, &[], &no_term),
            Err(LayoutError::InvalidSpec {
                field: "terminator",
                ..
            })
        ));

        // Empty per-slot override without terminator -> rejected.
        let non_empty_targets = [
            PointerTarget::new(0x100, b"ORIG"),
            PointerTarget::new(0x200, b"NEXT"),
        ];
        let empty_override = [SlotOverride::new(0, b"")];
        assert!(matches!(
            plan_pointer_rewrites(&refs, &non_empty_targets, &empty_override, &no_term),
            Err(LayoutError::InvalidSpec {
                field: "terminator",
                ..
            })
        ));

        // Both empty target and empty override succeed cleanly with terminator: Some(0)
        // and keep distinct addresses from subsequent targets.
        let with_term = PointerRewriteConfig::new(0x400).with_terminator(Some(0));
        let plan_target = plan_pointer_rewrites(&refs, &empty_target, &[], &with_term).unwrap();
        assert_eq!(plan_target.pointer_updates[0].new_target, 0x400);
        assert_eq!(plan_target.pointer_updates[1].new_target, 0x401);
        assert_eq!(plan_target.pool_bytes, b"\0NEXT\0");

        let plan_override =
            plan_pointer_rewrites(&refs, &non_empty_targets, &empty_override, &with_term).unwrap();
        assert_eq!(plan_override.pointer_updates[0].new_target, 0x400);
        assert_eq!(plan_override.pointer_updates[1].new_target, 0x401);
        assert_eq!(plan_override.pool_bytes, b"\0NEXT\0");
    }

    #[test]
    fn append_aligned_payload_rejects_end_offset_overflow() {
        // abs_offset itself fits in u64, but abs_offset + encoded_len overflows u64::MAX.
        let entries = [StringPoolEntry::new(0, 0, b"ABCD")];
        let relocator = StringPoolRelocator::new()
            .with_base_offset(u64::MAX - 2)
            .with_terminator(None);
        assert!(matches!(
            relocator.relocate(&entries, &[]),
            Err(LayoutError::Overflow {
                what: "relocated_end_offset"
            })
        ));

        let refs = [PointerRef::new(0, 0x00, 0x100)];
        let targets = [PointerTarget::new(0x100, b"ABCD")];
        let cfg = PointerRewriteConfig::new(u64::MAX - 4).with_terminator(Some(0));
        assert!(matches!(
            plan_pointer_rewrites(&refs, &targets, &[], &cfg),
            Err(LayoutError::Overflow {
                what: "relocated_end_offset"
            })
        ));
    }

    #[test]
    fn pointer_rewrites_split_alias_count_reflects_final_addresses_after_deduplication() {
        // Case 1: Two aliased slots both receive identical overrides under deduplicate: true.
        // They still share the same final relocated address, so split_alias_count == 0.
        let refs = [
            PointerRef::new(0, 0x00, 0x100),
            PointerRef::new(1, 0x04, 0x100),
        ];
        let targets = [PointerTarget::new(0x100, b"ORIG")];
        let identical_overrides = [
            SlotOverride::new(0, b"SAME_NEW"),
            SlotOverride::new(1, b"SAME_NEW"),
        ];
        let dedup_cfg = PointerRewriteConfig::new(0x800)
            .with_terminator(Some(0))
            .with_deduplicate(true);

        let plan =
            plan_pointer_rewrites(&refs, &targets, &identical_overrides, &dedup_cfg).unwrap();
        assert_eq!(
            plan.pointer_updates[0].new_target,
            plan.pointer_updates[1].new_target
        );
        assert_eq!(plan.shared_target_count, 1);
        assert_eq!(plan.split_alias_count, 0);

        // Case 2: Single slot overridden with bytes identical to its unoverridden sibling under
        // deduplicate: true -> both coalesce to the same address, so split_alias_count == 0.
        let same_as_orig = [SlotOverride::new(1, b"ORIG")];
        let plan_same = plan_pointer_rewrites(&refs, &targets, &same_as_orig, &dedup_cfg).unwrap();
        assert_eq!(
            plan_same.pointer_updates[0].new_target,
            plan_same.pointer_updates[1].new_target
        );
        assert_eq!(plan_same.shared_target_count, 1);
        assert_eq!(plan_same.split_alias_count, 0);

        // Case 3: 3-slot alias group [A (unoverridden), A (override identical), B (override different)]
        // under deduplicate: true -> slot 1 coalesces with slot 0, so only slot 2 split away (1).
        let refs_three = [
            PointerRef::new(0, 0x00, 0x100),
            PointerRef::new(1, 0x04, 0x100),
            PointerRef::new(2, 0x08, 0x100),
        ];
        let targets_three = [PointerTarget::new(0x100, b"A")];
        let overrides_three = [SlotOverride::new(1, b"A"), SlotOverride::new(2, b"B")];
        let plan_three =
            plan_pointer_rewrites(&refs_three, &targets_three, &overrides_three, &dedup_cfg)
                .unwrap();
        assert_eq!(
            plan_three.pointer_updates[0].new_target,
            plan_three.pointer_updates[1].new_target
        );
        assert_ne!(
            plan_three.pointer_updates[0].new_target,
            plan_three.pointer_updates[2].new_target
        );
        assert_eq!(plan_three.shared_target_count, 1);
        assert_eq!(plan_three.split_alias_count, 1);

        // Case 4: Fully overridden 3-slot alias group under deduplicate: true must be
        // order-independent: [A, A, B] and [B, A, A] both report split_alias_count == 1.
        let overrides_aab = [
            SlotOverride::new(0, b"A"),
            SlotOverride::new(1, b"A"),
            SlotOverride::new(2, b"B"),
        ];
        let overrides_baa = [
            SlotOverride::new(0, b"B"),
            SlotOverride::new(1, b"A"),
            SlotOverride::new(2, b"A"),
        ];
        let plan_aab =
            plan_pointer_rewrites(&refs_three, &targets_three, &overrides_aab, &dedup_cfg).unwrap();
        let plan_baa =
            plan_pointer_rewrites(&refs_three, &targets_three, &overrides_baa, &dedup_cfg).unwrap();
        assert_eq!(plan_aab.split_alias_count, 1);
        assert_eq!(plan_baa.split_alias_count, 1);
    }
}
