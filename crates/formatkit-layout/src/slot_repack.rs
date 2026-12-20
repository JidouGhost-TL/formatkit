//! Exact stored-slot archive reconstruction planner.
//!
//! Models archives whose entries occupy stored byte slots with optional slack/padding,
//! alignment requirements, and pinned (immovable) regions. Given a set of existing
//! [`StoredSlot`] descriptors and requested [`SlotUpdate`] size changes,
//! [`plan_slot_repack`] computes a deterministic, overlap-free [`SlotRepackPlan`] that:
//!
//! - preserves exact original offsets and slack for untouched and in-place-fitting slots
//!   when [`SlotRepackConfig::preserve_slack`] is enabled and [`SlotPlacementPolicy::InPlaceOrRelocate`]
//!   is used,
//! - relocates only grown slots into freed gaps or an aligned tail without overlapping
//!   any pinned or kept-in-place slot, or
//! - compacts slots in exact stored-slot order when requested.
//!
//! Every returned plan can be independently verified with [`SlotRepackPlan::validate`].
//!
//! # Example
//! ```
//! use formatkit_layout::slot_repack::{
//!     plan_slot_repack, SlotPlacementPolicy, SlotRepackConfig, SlotUpdate, StoredSlot,
//! };
//!
//! let slots = [
//!     StoredSlot::new(0, 0x100, 32).with_capacity(64),
//!     StoredSlot::new(1, 0x140, 48).with_capacity(48),
//! ];
//! let updates = [SlotUpdate::new(0, 80, SlotPlacementPolicy::InPlaceOrRelocate)];
//! let config = SlotRepackConfig::new(0x100).with_default_alignment(16);
//!
//! let plan = plan_slot_repack(&slots, &updates, &config).unwrap();
//! plan.validate().unwrap();
//! assert_eq!(plan.relocated_count, 1);
//! // Slot 1 stays untouched at 0x140; slot 0 relocates past it at 0x170.
//! assert_eq!(plan.placements[1].new_offset, 0x140);
//! assert!(!plan.placements[1].relocated);
//! assert_eq!(plan.placements[0].new_offset, 0x170);
//! assert!(plan.placements[0].relocated);
//! ```

use crate::prelude::*;

use alloc::collections::BTreeMap;

use crate::spec::{checked_align_up_multiple_u64, try_push, LayoutError};

/// Placement policy for an updated slot in [`plan_slot_repack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SlotPlacementPolicy {
    /// The slot must remain at its original offset; growing past `slot_capacity` is an error.
    InPlaceOnly,
    /// Keep the slot at its original offset if `new_size <= slot_capacity`; otherwise relocate
    /// into a freed gap or the aligned tail.
    #[default]
    InPlaceOrRelocate,
    /// Compact the slot tightly (respecting alignment, `min_data_offset`, and pinned slots)
    /// rather than preserving its original offset and slack.
    Compact,
}

/// Description of an existing stored byte slot in an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSlot {
    /// Logical entry index identifying this slot.
    pub index: usize,
    /// Original byte offset of the slot payload.
    pub offset: u64,
    /// Original stored payload byte size.
    pub size: u64,
    /// Total byte capacity reserved for this slot (e.g., distance to the next slot or region).
    /// Must satisfy `slot_capacity >= size`.
    pub slot_capacity: u64,
    /// Required byte alignment for this slot (`>= 1`, default `1`).
    pub alignment: u64,
    /// When `true`, this slot cannot be moved from [`StoredSlot::offset`].
    pub pinned: bool,
}

impl StoredSlot {
    /// Construct a non-pinned slot with `slot_capacity == size` and 1-byte alignment.
    #[must_use]
    pub const fn new(index: usize, offset: u64, size: u64) -> Self {
        Self {
            index,
            offset,
            size,
            slot_capacity: size,
            alignment: 1,
            pinned: false,
        }
    }

    /// Set [`StoredSlot::slot_capacity`].
    #[must_use]
    pub const fn with_capacity(mut self, slot_capacity: u64) -> Self {
        self.slot_capacity = slot_capacity;
        self
    }

    /// Set [`StoredSlot::alignment`].
    #[must_use]
    pub const fn with_alignment(mut self, alignment: u64) -> Self {
        self.alignment = alignment;
        self
    }

    /// Set [`StoredSlot::pinned`].
    #[must_use]
    pub const fn with_pinned(mut self, pinned: bool) -> Self {
        self.pinned = pinned;
        self
    }
}

/// Requested size update and placement policy for a single [`StoredSlot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotUpdate {
    /// Logical entry index matching [`StoredSlot::index`].
    pub index: usize,
    /// New payload byte size.
    pub new_size: u64,
    /// Placement policy governing whether this slot stays in place, relocates, or compacts.
    pub policy: SlotPlacementPolicy,
}

impl SlotUpdate {
    /// Construct a new slot update request.
    #[must_use]
    pub const fn new(index: usize, new_size: u64, policy: SlotPlacementPolicy) -> Self {
        Self {
            index,
            new_size,
            policy,
        }
    }
}

/// Configuration for [`plan_slot_repack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlotRepackConfig {
    /// Minimum byte offset permitted for any slot (e.g., end of archive header/directory).
    pub min_data_offset: u64,
    /// Default byte alignment applied to relocated or compacted slots (`>= 1`, default `1`).
    pub default_alignment: u64,
    /// When `true`, output placements preserve the original physical order of slots.
    pub preserve_slot_order: bool,
    /// When `true`, untouched slots default to in-place placement and in-place slots
    /// retain their trailing slack up to `slot_capacity`; when `false`, untouched slots
    /// compact and trailing slack on in-place slots is reclaimed for relocated entries.
    pub preserve_slack: bool,
    /// Optional maximum total archive output size in bytes.
    pub max_output_size: Option<u64>,
}

impl SlotRepackConfig {
    /// Construct a configuration starting at `min_data_offset` with 1-byte default alignment,
    /// slack preservation enabled, free-order relocation, and no output size cap.
    #[must_use]
    pub const fn new(min_data_offset: u64) -> Self {
        Self {
            min_data_offset,
            default_alignment: 1,
            preserve_slot_order: false,
            preserve_slack: true,
            max_output_size: None,
        }
    }

    /// Set [`SlotRepackConfig::default_alignment`].
    #[must_use]
    pub const fn with_default_alignment(mut self, alignment: u64) -> Self {
        self.default_alignment = alignment;
        self
    }

    /// Set [`SlotRepackConfig::preserve_slot_order`].
    #[must_use]
    pub const fn with_preserve_slot_order(mut self, preserve: bool) -> Self {
        self.preserve_slot_order = preserve;
        self
    }

    /// Set [`SlotRepackConfig::preserve_slack`].
    #[must_use]
    pub const fn with_preserve_slack(mut self, preserve: bool) -> Self {
        self.preserve_slack = preserve;
        self
    }

    /// Set [`SlotRepackConfig::max_output_size`].
    #[must_use]
    pub const fn with_max_output_size(mut self, max_output_size: Option<u64>) -> Self {
        self.max_output_size = max_output_size;
        self
    }
}

impl Default for SlotRepackConfig {
    fn default() -> Self {
        Self::new(0)
    }
}

/// Planned placement for a single slot in a [`SlotRepackPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedSlot {
    /// Logical entry index matching [`StoredSlot::index`].
    pub index: usize,
    /// Original byte offset.
    pub old_offset: u64,
    /// Planned output byte offset.
    pub new_offset: u64,
    /// Original payload byte size.
    pub old_size: u64,
    /// Planned output payload byte size.
    pub new_size: u64,
    /// `true` when `new_offset != old_offset`.
    pub relocated: bool,
    /// Preserved trailing slack bytes within this slot's reserved region.
    pub slack_bytes: u64,
    /// Effective byte alignment enforced on [`PlannedSlot::new_offset`].
    pub alignment: u64,
}

/// Deterministic, validated reconstruction plan produced by [`plan_slot_repack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRepackPlan {
    /// Planned placements in the same order as the input `slots` slice.
    pub placements: Vec<PlannedSlot>,
    /// Total required output byte length covering all planned slots and preserved slack.
    pub total_size: u64,
    /// Number of slots whose [`PlannedSlot::relocated`] flag is `true`.
    pub relocated_count: usize,
    /// Minimum data offset from the originating [`SlotRepackConfig`].
    pub min_data_offset: u64,
    /// Optional maximum output size from the originating [`SlotRepackConfig`].
    pub max_output_size: Option<u64>,
}

impl SlotRepackPlan {
    /// Independently verify all structural invariants of this plan:
    /// - no duplicate slot indices,
    /// - valid nonzero alignment and exact alignment of every `new_offset`,
    /// - `new_offset >= min_data_offset` and checked end `<= total_size`,
    /// - `total_size <= max_output_size` when bounded,
    /// - zero overlaps among all reserved `[new_offset, new_offset + new_size + slack_bytes)` spans,
    /// - consistent `relocated` flags and `relocated_count`.
    pub fn validate(&self) -> Result<(), LayoutError> {
        if let Some(max) = self.max_output_size {
            if self.total_size > max {
                return Err(LayoutError::OutOfBounds {
                    index: 0,
                    offset: 0,
                    size: self.total_size,
                    data_len: max,
                });
            }
        }

        let mut seen = BTreeMap::new();
        let mut spans: Vec<(u64, u64, usize)> = Vec::new();
        let mut relocated_count = 0usize;

        for p in &self.placements {
            if seen.insert(p.index, ()).is_some() {
                return Err(LayoutError::InvalidInput {
                    index: p.index,
                    reason: "duplicate slot index in repack plan",
                });
            }
            if p.alignment == 0 {
                return Err(LayoutError::InvalidSpec {
                    field: "alignment",
                    reason: "must be nonzero",
                });
            }
            if !p.new_offset.is_multiple_of(p.alignment) {
                return Err(LayoutError::Unaligned {
                    index: p.index,
                    value: p.new_offset,
                    alignment: p.alignment,
                });
            }
            if p.new_offset < self.min_data_offset {
                return Err(LayoutError::OutOfBounds {
                    index: p.index,
                    offset: p.new_offset,
                    size: p.new_size,
                    data_len: self.min_data_offset,
                });
            }
            let payload_end = p
                .new_offset
                .checked_add(p.new_size)
                .ok_or(LayoutError::Overflow { what: "slot_end" })?;
            let reserved_end =
                payload_end
                    .checked_add(p.slack_bytes)
                    .ok_or(LayoutError::Overflow {
                        what: "slot_reserved_end",
                    })?;
            if reserved_end > self.total_size {
                return Err(LayoutError::OutOfBounds {
                    index: p.index,
                    offset: p.new_offset,
                    size: reserved_end - p.new_offset,
                    data_len: self.total_size,
                });
            }
            if p.relocated != (p.new_offset != p.old_offset) {
                return Err(LayoutError::InvalidInput {
                    index: p.index,
                    reason: "relocated flag disagrees with old_offset and new_offset",
                });
            }
            if p.relocated {
                relocated_count += 1;
            }
            try_push(&mut spans, (p.new_offset, reserved_end, p.index))?;
        }

        if relocated_count != self.relocated_count {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "relocated_count disagrees with planned placements",
            });
        }

        spans.sort_unstable_by_key(|&(start, end, idx)| (start, end, idx));
        for pair in spans.windows(2) {
            let (_prev_start, prev_end, prev_idx) = pair[0];
            let (cur_start, _cur_end, cur_idx) = pair[1];
            if cur_start < prev_end {
                return Err(LayoutError::Overlap {
                    previous_index: prev_idx,
                    previous_end: prev_end,
                    index: cur_idx,
                    start: cur_start,
                });
            }
        }

        Ok(())
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn checked_lcm_u64(a: u64, b: u64) -> Option<u64> {
    if a == 0 || b == 0 {
        return None;
    }
    let g = gcd_u64(a, b);
    (a / g).checked_mul(b)
}

#[derive(Debug, Clone, Copy)]
struct ResolvedSlot {
    input_pos: usize,
    slot: StoredSlot,
    new_size: u64,
    policy: SlotPlacementPolicy,
}

/// Insert a non-overlapping reserved interval `[start, end)` into a sorted list of intervals.
fn insert_reserved(
    reserved: &mut Vec<(u64, u64, usize)>,
    start: u64,
    end: u64,
    index: usize,
) -> Result<(), LayoutError> {
    let pos = reserved.partition_point(|&(s, e, _)| (s, e) < (start, end));
    if pos > 0 {
        let (_, prev_end, prev_idx) = reserved[pos - 1];
        if start < prev_end {
            return Err(LayoutError::Overlap {
                previous_index: prev_idx,
                previous_end: prev_end,
                index,
                start,
            });
        }
    }
    if pos < reserved.len() {
        let (next_start, _, next_idx) = reserved[pos];
        if end > next_start {
            return Err(LayoutError::Overlap {
                previous_index: index,
                previous_end: end,
                index: next_idx,
                start: next_start,
            });
        }
    }
    reserved
        .try_reserve(1)
        .map_err(|_| LayoutError::AllocationFailed {
            requested: reserved.len().saturating_add(1),
        })?;
    reserved.insert(pos, (start, end, index));
    Ok(())
}

/// Find the earliest offset `>= min_start` aligned to `alignment` where `[offset, offset + size)`
/// does not overlap any interval in sorted `reserved`.
fn find_first_fit(
    reserved: &[(u64, u64, usize)],
    min_start: u64,
    size: u64,
    alignment: u64,
) -> Result<u64, LayoutError> {
    let mut cursor =
        checked_align_up_multiple_u64(min_start, alignment).ok_or(LayoutError::Overflow {
            what: "slot_alignment",
        })?;

    for &(res_start, res_end, _) in reserved {
        if res_end <= cursor {
            continue;
        }
        let end = cursor
            .checked_add(size)
            .ok_or(LayoutError::Overflow { what: "slot_end" })?;
        if end <= res_start {
            return Ok(cursor);
        }
        if cursor < res_end {
            cursor =
                checked_align_up_multiple_u64(res_end, alignment).ok_or(LayoutError::Overflow {
                    what: "slot_alignment",
                })?;
        }
    }

    let _ = cursor
        .checked_add(size)
        .ok_or(LayoutError::Overflow { what: "slot_end" })?;
    Ok(cursor)
}

/// Plan exact stored-slot archive reconstruction for `slots` under `updates` and `config`.
///
/// Validates all input slots, capacities, alignments, and non-overlap invariants before
/// computing placements. Returns a [`SlotRepackPlan`] whose placements correspond 1-to-1
/// with `slots`.
pub fn plan_slot_repack(
    slots: &[StoredSlot],
    updates: &[SlotUpdate],
    config: &SlotRepackConfig,
) -> Result<SlotRepackPlan, LayoutError> {
    if config.default_alignment == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "default_alignment",
            reason: "must be nonzero",
        });
    }

    // Validate slots and build index lookup.
    let mut slot_by_index = BTreeMap::new();
    let mut input_spans: Vec<(u64, u64, usize)> = Vec::new();
    for (pos, &slot) in slots.iter().enumerate() {
        if slot_by_index.insert(slot.index, pos).is_some() {
            return Err(LayoutError::InvalidInput {
                index: slot.index,
                reason: "duplicate slot index",
            });
        }
        if slot.alignment == 0 {
            return Err(LayoutError::InvalidInput {
                index: slot.index,
                reason: "slot alignment must be nonzero",
            });
        }
        if !slot.offset.is_multiple_of(slot.alignment) {
            return Err(LayoutError::Unaligned {
                index: slot.index,
                value: slot.offset,
                alignment: slot.alignment,
            });
        }
        if slot.slot_capacity < slot.size {
            return Err(LayoutError::InvalidInput {
                index: slot.index,
                reason: "slot_capacity must be >= size",
            });
        }
        if slot.offset < config.min_data_offset {
            return Err(LayoutError::OutOfBounds {
                index: slot.index,
                offset: slot.offset,
                size: slot.slot_capacity,
                data_len: config.min_data_offset,
            });
        }
        let end = slot
            .offset
            .checked_add(slot.slot_capacity)
            .ok_or(LayoutError::Overflow {
                what: "slot_capacity_end",
            })?;
        try_push(&mut input_spans, (slot.offset, end, slot.index))?;
    }

    // Input slot capacities must not overlap one another.
    input_spans.sort_unstable_by_key(|&(start, end, idx)| (start, end, idx));
    for pair in input_spans.windows(2) {
        let (_, prev_end, prev_idx) = pair[0];
        let (cur_start, _, cur_idx) = pair[1];
        if cur_start < prev_end {
            return Err(LayoutError::Overlap {
                previous_index: prev_idx,
                previous_end: prev_end,
                index: cur_idx,
                start: cur_start,
            });
        }
    }

    // Validate updates.
    let mut update_map = BTreeMap::new();
    for &u in updates {
        if !slot_by_index.contains_key(&u.index) {
            return Err(LayoutError::InvalidInput {
                index: u.index,
                reason: "update references unknown slot index",
            });
        }
        if update_map.insert(u.index, u).is_some() {
            return Err(LayoutError::InvalidInput {
                index: u.index,
                reason: "duplicate update for slot index",
            });
        }
    }

    // Resolve effective target sizes, policies, and relocation alignments.
    let mut resolved = Vec::new();
    for (input_pos, &slot) in slots.iter().enumerate() {
        let (new_size, policy) = match update_map.get(&slot.index) {
            Some(u) => (u.new_size, u.policy),
            None => (
                slot.size,
                if config.preserve_slack {
                    SlotPlacementPolicy::InPlaceOrRelocate
                } else {
                    SlotPlacementPolicy::Compact
                },
            ),
        };

        if slot.pinned && new_size > slot.slot_capacity {
            return Err(LayoutError::InvalidInput {
                index: slot.index,
                reason: "pinned slot cannot grow beyond slot_capacity",
            });
        }
        if policy == SlotPlacementPolicy::InPlaceOnly && new_size > slot.slot_capacity {
            return Err(LayoutError::InvalidInput {
                index: slot.index,
                reason: "slot cannot grow beyond slot_capacity under InPlaceOnly policy",
            });
        }

        try_push(
            &mut resolved,
            ResolvedSlot {
                input_pos,
                slot,
                new_size,
                policy,
            },
        )?;
    }

    let mut placements_opt: Vec<Option<PlannedSlot>> = Vec::new();
    placements_opt
        .try_reserve(slots.len())
        .map_err(|_| LayoutError::AllocationFailed {
            requested: slots.len(),
        })?;
    placements_opt.resize(slots.len(), None);

    if config.preserve_slot_order {
        // Order-preserving mode: walk slots in exact original physical order.
        // Match input validation order so zero-capacity slots at a shared offset
        // are placed before any non-empty slot at that same offset.
        let mut order: Vec<usize> = (0..resolved.len()).collect();
        order.sort_unstable_by_key(|&i| {
            (
                resolved[i].slot.offset,
                resolved[i].slot.slot_capacity,
                resolved[i].slot.index,
            )
        });

        let mut cursor = config.min_data_offset;
        let mut prev_index: Option<usize> = None;

        for r_idx in order {
            let r = resolved[r_idx];
            let stay_in_place = r.slot.pinned
                || r.policy == SlotPlacementPolicy::InPlaceOnly
                || (r.policy == SlotPlacementPolicy::InPlaceOrRelocate
                    && r.new_size <= r.slot.slot_capacity
                    && r.slot.offset >= cursor);

            if stay_in_place {
                if r.slot.offset < cursor {
                    return Err(LayoutError::Overlap {
                        previous_index: prev_index.unwrap_or(0),
                        previous_end: cursor,
                        index: r.slot.index,
                        start: r.slot.offset,
                    });
                }
                let slack = if config.preserve_slack {
                    r.slot.slot_capacity - r.new_size
                } else {
                    0
                };
                let reserved_end = r
                    .slot
                    .offset
                    .checked_add(r.new_size)
                    .and_then(|e| e.checked_add(slack))
                    .ok_or(LayoutError::Overflow {
                        what: "slot_reserved_end",
                    })?;
                placements_opt[r.input_pos] = Some(PlannedSlot {
                    index: r.slot.index,
                    old_offset: r.slot.offset,
                    new_offset: r.slot.offset,
                    old_size: r.slot.size,
                    new_size: r.new_size,
                    relocated: false,
                    slack_bytes: slack,
                    alignment: r.slot.alignment,
                });
                cursor = reserved_end;
                prev_index = Some(r.slot.index);
            } else {
                let reloc_alignment = checked_lcm_u64(r.slot.alignment, config.default_alignment)
                    .ok_or(LayoutError::Overflow {
                    what: "effective_alignment",
                })?;
                let new_offset = checked_align_up_multiple_u64(cursor, reloc_alignment).ok_or(
                    LayoutError::Overflow {
                        what: "slot_alignment",
                    },
                )?;
                let end = new_offset
                    .checked_add(r.new_size)
                    .ok_or(LayoutError::Overflow { what: "slot_end" })?;
                placements_opt[r.input_pos] = Some(PlannedSlot {
                    index: r.slot.index,
                    old_offset: r.slot.offset,
                    new_offset,
                    old_size: r.slot.size,
                    new_size: r.new_size,
                    relocated: new_offset != r.slot.offset,
                    slack_bytes: 0,
                    alignment: reloc_alignment,
                });
                cursor = end;
                prev_index = Some(r.slot.index);
            }
        }
    } else {
        // Free-order mode: reserve all kept-in-place and pinned slots first,
        // then place relocated/compacted slots into freed gaps or aligned tail.
        let mut reserved: Vec<(u64, u64, usize)> = Vec::new();
        let mut to_place: Vec<usize> = Vec::new();

        for (r_idx, r) in resolved.iter().enumerate() {
            let keep_in_place = r.slot.pinned
                || r.policy == SlotPlacementPolicy::InPlaceOnly
                || (r.policy == SlotPlacementPolicy::InPlaceOrRelocate
                    && r.new_size <= r.slot.slot_capacity);

            if keep_in_place {
                let slack = if config.preserve_slack {
                    r.slot.slot_capacity - r.new_size
                } else {
                    0
                };
                let end = r
                    .slot
                    .offset
                    .checked_add(r.new_size)
                    .and_then(|e| e.checked_add(slack))
                    .ok_or(LayoutError::Overflow {
                        what: "slot_reserved_end",
                    })?;
                insert_reserved(&mut reserved, r.slot.offset, end, r.slot.index)?;
                placements_opt[r.input_pos] = Some(PlannedSlot {
                    index: r.slot.index,
                    old_offset: r.slot.offset,
                    new_offset: r.slot.offset,
                    old_size: r.slot.size,
                    new_size: r.new_size,
                    relocated: false,
                    slack_bytes: slack,
                    alignment: r.slot.alignment,
                });
            } else {
                try_push(&mut to_place, r_idx)?;
            }
        }

        // Deterministic placement order for relocated/compacted slots: original physical order.
        to_place.sort_unstable_by_key(|&i| (resolved[i].slot.offset, resolved[i].slot.index));

        for r_idx in to_place {
            let r = resolved[r_idx];
            let reloc_alignment = checked_lcm_u64(r.slot.alignment, config.default_alignment)
                .ok_or(LayoutError::Overflow {
                    what: "effective_alignment",
                })?;
            let new_offset = find_first_fit(
                &reserved,
                config.min_data_offset,
                r.new_size,
                reloc_alignment,
            )?;
            let end = new_offset
                .checked_add(r.new_size)
                .ok_or(LayoutError::Overflow { what: "slot_end" })?;
            insert_reserved(&mut reserved, new_offset, end, r.slot.index)?;
            placements_opt[r.input_pos] = Some(PlannedSlot {
                index: r.slot.index,
                old_offset: r.slot.offset,
                new_offset,
                old_size: r.slot.size,
                new_size: r.new_size,
                relocated: new_offset != r.slot.offset,
                slack_bytes: 0,
                alignment: reloc_alignment,
            });
        }
    }

    let mut placements = Vec::new();
    placements
        .try_reserve(slots.len())
        .map_err(|_| LayoutError::AllocationFailed {
            requested: slots.len(),
        })?;

    let mut total_size = config.min_data_offset;
    let mut relocated_count = 0usize;
    for slot_opt in placements_opt {
        let p = slot_opt.expect("every input slot was placed");
        let end = p
            .new_offset
            .checked_add(p.new_size)
            .and_then(|e| e.checked_add(p.slack_bytes))
            .ok_or(LayoutError::Overflow {
                what: "slot_reserved_end",
            })?;
        if end > total_size {
            total_size = end;
        }
        if p.relocated {
            relocated_count += 1;
        }
        placements.push(p);
    }

    if let Some(max) = config.max_output_size {
        if total_size > max {
            let offender = placements
                .iter()
                .find(|p| p.new_offset + p.new_size + p.slack_bytes > max)
                .map(|p| (p.index, p.new_offset, p.new_size + p.slack_bytes))
                .unwrap_or((0, 0, total_size));
            return Err(LayoutError::OutOfBounds {
                index: offender.0,
                offset: offender.1,
                size: offender.2,
                data_len: max,
            });
        }
    }

    let plan = SlotRepackPlan {
        placements,
        total_size,
        relocated_count,
        min_data_offset: config.min_data_offset,
        max_output_size: config.max_output_size,
    };
    plan.validate()?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untouched_and_shrunk_slots_preserve_exact_offsets_and_slack() {
        let slots = [
            StoredSlot::new(0, 0x100, 32).with_capacity(64),
            StoredSlot::new(1, 0x140, 40).with_capacity(48),
            StoredSlot::new(2, 0x180, 16).with_capacity(32),
        ];
        let updates = [
            SlotUpdate::new(0, 20, SlotPlacementPolicy::InPlaceOrRelocate),
            SlotUpdate::new(2, 32, SlotPlacementPolicy::InPlaceOnly),
        ];
        let config = SlotRepackConfig::new(0x100).with_default_alignment(16);

        let plan = plan_slot_repack(&slots, &updates, &config).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.relocated_count, 0);
        assert_eq!(plan.placements[0].new_offset, 0x100);
        assert_eq!(plan.placements[0].slack_bytes, 44);
        assert_eq!(plan.placements[1].new_offset, 0x140);
        assert_eq!(plan.placements[1].slack_bytes, 8);
        assert_eq!(plan.placements[2].new_offset, 0x180);
        assert_eq!(plan.placements[2].slack_bytes, 0);
        assert_eq!(plan.total_size, 0x1A0);
    }

    #[test]
    fn grown_slot_relocates_into_freed_gap_or_aligned_tail() {
        // Slot 0 (0x100..0x180, cap 128) grows to 200 -> relocates to tail, freeing 0x100..0x180.
        // Slot 1 (0x180..0x1C0, cap 64) stays in place.
        // Slot 2 (0x1C0..0x1E0, cap 32) grows to 96 -> fits inside the freed 0x100..0x180 gap!
        let slots = [
            StoredSlot::new(0, 0x100, 100).with_capacity(128),
            StoredSlot::new(1, 0x180, 64).with_capacity(64),
            StoredSlot::new(2, 0x1C0, 24).with_capacity(32),
        ];
        let updates = [
            SlotUpdate::new(0, 200, SlotPlacementPolicy::InPlaceOrRelocate),
            SlotUpdate::new(2, 96, SlotPlacementPolicy::InPlaceOrRelocate),
        ];
        let config = SlotRepackConfig::new(0x100).with_default_alignment(16);

        let plan = plan_slot_repack(&slots, &updates, &config).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.relocated_count, 2);

        // Slot 1 untouched in place.
        assert_eq!(plan.placements[1].new_offset, 0x180);
        assert!(!plan.placements[1].relocated);

        // Slot 0 does not fit in 0x100..0x180 (128 bytes < 200), so it goes to aligned tail 0x1C0.
        assert_eq!(plan.placements[0].new_offset, 0x1C0);
        assert!(plan.placements[0].relocated);

        // Slot 2 (96 bytes) fits in the freed 0x100..0x180 gap!
        assert_eq!(plan.placements[2].new_offset, 0x100);
        assert!(plan.placements[2].relocated);
        assert_eq!(plan.total_size, 0x1C0 + 200);
    }

    #[test]
    fn compact_mode_packs_in_exact_stored_slot_order_with_alignment() {
        // Input deliberately given out of physical order to verify stored-slot order is used.
        let slots = [
            StoredSlot::new(10, 0x300, 10).with_capacity(64),
            StoredSlot::new(5, 0x100, 12).with_capacity(64),
            StoredSlot::new(7, 0x200, 5)
                .with_capacity(64)
                .with_alignment(32),
        ];
        let config = SlotRepackConfig::new(0x40)
            .with_default_alignment(16)
            .with_preserve_slack(false)
            .with_preserve_slot_order(true);

        let plan = plan_slot_repack(&slots, &[], &config).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.relocated_count, 3);

        // Physical order: index 5 (0x100), index 7 (0x200), index 10 (0x300).
        // Index 5 -> 0x40..0x4C
        // Index 7 (align 32) -> 0x60..0x65
        // Index 10 (align 16) -> 0x70..0x7A
        assert_eq!(plan.placements[1].index, 5);
        assert_eq!(plan.placements[1].new_offset, 0x40);
        assert_eq!(plan.placements[2].index, 7);
        assert_eq!(plan.placements[2].new_offset, 0x60);
        assert_eq!(plan.placements[0].index, 10);
        assert_eq!(plan.placements[0].new_offset, 0x70);
        assert_eq!(plan.total_size, 0x7A);
    }

    #[test]
    fn pinned_slot_conflicts_and_in_place_only_are_rejected() {
        let slots = [
            StoredSlot::new(0, 0x100, 32)
                .with_capacity(32)
                .with_pinned(true),
            StoredSlot::new(1, 0x120, 32).with_capacity(32),
        ];
        let config = SlotRepackConfig::new(0x100);

        // Pinned slot cannot grow beyond capacity even under InPlaceOrRelocate.
        let err = plan_slot_repack(
            &slots,
            &[SlotUpdate::new(
                0,
                33,
                SlotPlacementPolicy::InPlaceOrRelocate,
            )],
            &config,
        )
        .unwrap_err();
        assert!(matches!(err, LayoutError::InvalidInput { index: 0, .. }));

        // Non-pinned slot cannot grow under InPlaceOnly.
        let err = plan_slot_repack(
            &slots,
            &[SlotUpdate::new(1, 33, SlotPlacementPolicy::InPlaceOnly)],
            &config,
        )
        .unwrap_err();
        assert!(matches!(err, LayoutError::InvalidInput { index: 1, .. }));

        // Ordered mode: earlier slot growing into a later pinned slot fails with Overlap.
        let ordered_slots = [
            StoredSlot::new(0, 0x100, 32).with_capacity(32),
            StoredSlot::new(1, 0x120, 32)
                .with_capacity(32)
                .with_pinned(true),
        ];
        let ordered_cfg = SlotRepackConfig::new(0x100).with_preserve_slot_order(true);
        let err = plan_slot_repack(
            &ordered_slots,
            &[SlotUpdate::new(
                0,
                48,
                SlotPlacementPolicy::InPlaceOrRelocate,
            )],
            &ordered_cfg,
        )
        .unwrap_err();
        assert!(matches!(err, LayoutError::Overlap { index: 1, .. }));
    }

    #[test]
    fn free_order_relocates_around_pinned_slots() {
        let slots = [
            StoredSlot::new(0, 0x100, 32).with_capacity(32),
            StoredSlot::new(1, 0x120, 32)
                .with_capacity(32)
                .with_pinned(true),
        ];
        let config = SlotRepackConfig::new(0x100).with_default_alignment(16);
        let plan = plan_slot_repack(
            &slots,
            &[SlotUpdate::new(
                0,
                48,
                SlotPlacementPolicy::InPlaceOrRelocate,
            )],
            &config,
        )
        .unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.placements[1].new_offset, 0x120);
        assert!(!plan.placements[1].relocated);
        assert_eq!(plan.placements[0].new_offset, 0x140);
        assert!(plan.placements[0].relocated);
    }

    #[test]
    fn rejects_bounds_alignment_and_overflow_violations() {
        // max_output_size exceeded
        let slots = [StoredSlot::new(0, 0x100, 32)];
        let cfg = SlotRepackConfig::new(0x100).with_max_output_size(Some(0x110));
        assert!(matches!(
            plan_slot_repack(&slots, &[], &cfg),
            Err(LayoutError::OutOfBounds {
                data_len: 0x110,
                ..
            })
        ));

        // Zero default alignment
        assert!(matches!(
            plan_slot_repack(
                &slots,
                &[],
                &SlotRepackConfig::new(0).with_default_alignment(0)
            ),
            Err(LayoutError::InvalidSpec {
                field: "default_alignment",
                ..
            })
        ));

        // Overflowing slot end
        let huge = [StoredSlot::new(0, u64::MAX - 8, 16)];
        assert!(matches!(
            plan_slot_repack(&huge, &[], &SlotRepackConfig::new(0)),
            Err(LayoutError::Overflow { .. })
        ));

        // Overlapping input slots
        let overlap = [
            StoredSlot::new(0, 0x100, 32).with_capacity(64),
            StoredSlot::new(1, 0x120, 16).with_capacity(16),
        ];
        assert!(matches!(
            plan_slot_repack(&overlap, &[], &SlotRepackConfig::new(0x100)),
            Err(LayoutError::Overlap {
                previous_index: 0,
                index: 1,
                ..
            })
        ));

        // Unaligned input slot
        let unaligned = [StoredSlot::new(0, 0x103, 16).with_alignment(4)];
        assert!(matches!(
            plan_slot_repack(&unaligned, &[], &SlotRepackConfig::new(0x100)),
            Err(LayoutError::Unaligned {
                index: 0,
                value: 0x103,
                alignment: 4
            })
        ));
    }

    #[test]
    fn zero_size_slot_at_same_start_as_non_empty_slot_in_both_orders() {
        let cfg = SlotRepackConfig::new(0x100);

        // Order A: zero-size slot first, non-empty slot second.
        let slots_a = [StoredSlot::new(0, 0x100, 0), StoredSlot::new(1, 0x100, 32)];
        let plan_a = plan_slot_repack(&slots_a, &[], &cfg).unwrap();
        plan_a.validate().unwrap();
        assert_eq!(plan_a.relocated_count, 0);
        assert_eq!(plan_a.placements[0].new_offset, 0x100);
        assert_eq!(plan_a.placements[0].new_size, 0);
        assert_eq!(plan_a.placements[1].new_offset, 0x100);
        assert_eq!(plan_a.placements[1].new_size, 32);
        assert_eq!(plan_a.total_size, 0x120);

        // Order B: non-empty slot first, zero-size slot second.
        let slots_b = [StoredSlot::new(1, 0x100, 32), StoredSlot::new(0, 0x100, 0)];
        let plan_b = plan_slot_repack(&slots_b, &[], &cfg).unwrap();
        plan_b.validate().unwrap();
        assert_eq!(plan_b.relocated_count, 0);
        assert_eq!(plan_b.placements[0].new_offset, 0x100);
        assert_eq!(plan_b.placements[0].new_size, 32);
        assert_eq!(plan_b.placements[1].new_offset, 0x100);
        assert_eq!(plan_b.placements[1].new_size, 0);
        assert_eq!(plan_b.total_size, 0x120);
    }

    #[test]
    fn preserve_slot_order_allows_zero_size_pinned_slot_after_non_empty_pinned_slot_at_same_offset()
    {
        // Index 0 is pinned at 0x100 with size 32, index 1 is pinned at 0x100 with size 0.
        // Under preserve_slot_order = true, zero-capacity slot 1 must be ordered before
        // non-empty slot 0 so it does not spuriously fail with Overlap.
        let slots = [
            StoredSlot::new(0, 0x100, 32).with_pinned(true),
            StoredSlot::new(1, 0x100, 0).with_pinned(true),
        ];
        let cfg = SlotRepackConfig::new(0x100).with_preserve_slot_order(true);
        let plan = plan_slot_repack(&slots, &[], &cfg).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.relocated_count, 0);
        assert_eq!(plan.placements[0].index, 0);
        assert_eq!(plan.placements[0].new_offset, 0x100);
        assert_eq!(plan.placements[0].new_size, 32);
        assert_eq!(plan.placements[1].index, 1);
        assert_eq!(plan.placements[1].new_offset, 0x100);
        assert_eq!(plan.placements[1].new_size, 0);
        assert_eq!(plan.total_size, 0x120);
    }

    #[test]
    fn grown_slot_relocates_past_pinned_zero_size_slot() {
        // Slot 0 (0x100..0x120) grows to 64 bytes -> cannot fit before pinned zero-size slot 1 at 0x120,
        // so it relocates to 0x120..0x160 right at/past the zero-size boundary without spurious Overlap.
        let slots = [
            StoredSlot::new(0, 0x100, 32).with_capacity(32),
            StoredSlot::new(1, 0x120, 0).with_pinned(true),
        ];
        let updates = [SlotUpdate::new(
            0,
            64,
            SlotPlacementPolicy::InPlaceOrRelocate,
        )];
        let cfg = SlotRepackConfig::new(0x100).with_default_alignment(16);

        let plan = plan_slot_repack(&slots, &updates, &cfg).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.relocated_count, 1);
        assert_eq!(plan.placements[1].new_offset, 0x120);
        assert!(!plan.placements[1].relocated);
        assert_eq!(plan.placements[0].new_offset, 0x120);
        assert!(plan.placements[0].relocated);
        assert_eq!(plan.total_size, 0x160);
    }

    #[test]
    fn pinned_slot_large_alignment_does_not_overflow_in_place_plan() {
        // lcm((1 << 62) + 1, 16) overflows u64, but slot 0 is pinned (and never relocates),
        // so relocation LCM alignment must not be computed for it.
        let huge_odd_align = (1u64 << 62) + 1;
        let slots = [
            StoredSlot::new(0, 0, 32)
                .with_capacity(32)
                .with_alignment(huge_odd_align)
                .with_pinned(true),
            StoredSlot::new(1, 0x20, 16).with_capacity(16),
        ];
        let updates = [SlotUpdate::new(
            1,
            48,
            SlotPlacementPolicy::InPlaceOrRelocate,
        )];
        let cfg = SlotRepackConfig::new(0).with_default_alignment(16);

        let plan = plan_slot_repack(&slots, &updates, &cfg).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.placements[0].new_offset, 0);
        assert!(!plan.placements[0].relocated);
        assert_eq!(plan.placements[0].alignment, huge_odd_align);
        assert_eq!(plan.placements[1].new_offset, 0x20);
        assert_eq!(plan.placements[1].new_size, 48);
    }

    #[test]
    fn fitting_in_place_or_relocate_retains_offset_regardless_of_preserve_slack_and_order() {
        // Slot 0 at 0x100 (cap 64) shrinks to 16 under InPlaceOrRelocate.
        // Slot 1 at 0x140 (cap 32) grows to 40 under InPlaceOrRelocate.
        // Under preserve_slack: false, slot 0 MUST still retain offset 0x100,
        // and its 48 bytes of trailing slack [0x110..0x140) become available for slot 1!
        let slots = [
            StoredSlot::new(0, 0x100, 32).with_capacity(64),
            StoredSlot::new(1, 0x140, 32).with_capacity(32),
        ];
        let updates = [
            SlotUpdate::new(0, 16, SlotPlacementPolicy::InPlaceOrRelocate),
            SlotUpdate::new(1, 40, SlotPlacementPolicy::InPlaceOrRelocate),
        ];

        for preserve_slot_order in [false, true] {
            // min_data_offset = 0xE0 leaves a 32-byte gap before slot 0: if slot 0 (16 bytes)
            // were mistakenly compacted under preserve_slack: false, it would move to 0xE0;
            // meanwhile slot 1 (40 bytes) does not fit in [0xE0, 0x100) and can only move to
            // 0x110 when slot 0's trailing slack is reclaimed.
            let cfg_keep_slack = SlotRepackConfig::new(0xE0)
                .with_default_alignment(16)
                .with_preserve_slack(true)
                .with_preserve_slot_order(preserve_slot_order);
            let plan_keep = plan_slot_repack(&slots, &updates, &cfg_keep_slack).unwrap();
            plan_keep.validate().unwrap();
            assert_eq!(plan_keep.placements[0].new_offset, 0x100);
            assert!(!plan_keep.placements[0].relocated);
            assert_eq!(plan_keep.placements[0].slack_bytes, 48);
            assert_eq!(plan_keep.placements[1].new_offset, 0x140);
            assert!(!plan_keep.placements[1].relocated);
            assert_eq!(plan_keep.total_size, 0x140 + 40);

            // preserve_slack: false -> slot 0 STILL keeps offset 0x100, with 0 slack,
            // so slot 1 reclaims the freed slack at 0x110!
            let cfg_reclaim_slack = SlotRepackConfig::new(0xE0)
                .with_default_alignment(16)
                .with_preserve_slack(false)
                .with_preserve_slot_order(preserve_slot_order);
            let plan_reclaim = plan_slot_repack(&slots, &updates, &cfg_reclaim_slack).unwrap();
            plan_reclaim.validate().unwrap();
            assert_eq!(plan_reclaim.placements[0].new_offset, 0x100);
            assert!(!plan_reclaim.placements[0].relocated);
            assert_eq!(plan_reclaim.placements[0].slack_bytes, 0);
            assert_eq!(plan_reclaim.placements[1].new_offset, 0x110);
            assert!(plan_reclaim.placements[1].relocated);
            assert_eq!(plan_reclaim.total_size, 0x110 + 40);
        }
    }
}
