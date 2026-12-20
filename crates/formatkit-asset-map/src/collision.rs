//! Deterministic byte-range collision planning for binary image writes.
//!
//! Provides an `O(n log n + k log k)` sweep-line planner that validates write bounds,
//! detects overlapping byte ranges with exact overlap extents, and produces a
//! deterministic write schedule. All arithmetic is checked for `u64` overflow
//! and zero-length writes are handled cleanly.
//!
//! # Examples
//!
//! ```
//! use formatkit_asset_map::{
//!     plan_non_overlapping_writes, WriteKind, WriteRegion,
//! };
//!
//! let regions = vec![
//!     WriteRegion::new("asset.b", WriteKind::AssetReplacement, 0x200, 0x100),
//!     WriteRegion::new("patch.a", WriteKind::CodeMod, 0x100, 0x100),
//! ];
//!
//! let ordered = plan_non_overlapping_writes(&regions, Some(0x1000)).unwrap();
//! assert_eq!(ordered[0].id, "patch.a");
//! assert_eq!(ordered[1].id, "asset.b");
//! ```

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use formatkit_core::Error;

/// Semantic category of a byte-range write operation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum WriteKind {
    /// Executable code modification or binary patch hunk.
    CodeMod,
    /// Replacement payload for an asset entry.
    AssetReplacement,
    /// Pointer, index, or directory table patch.
    TablePatch,
    /// Container or image header/footer patch.
    HeaderPatch,
    /// Caller-defined custom write category.
    Custom(String),
}

impl WriteKind {
    /// Return the canonical string name for this write kind.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::CodeMod => "code-mod",
            Self::AssetReplacement => "asset-replacement",
            Self::TablePatch => "table-patch",
            Self::HeaderPatch => "header-patch",
            Self::Custom(name) => name.as_str(),
        }
    }
}

impl fmt::Display for WriteKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy governing whether a [`WriteRegion`] may overlap other regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum OverlapPolicy {
    /// Overlapping another [`OverlapPolicy::Forbid`] region is reported as a collision.
    #[default]
    Forbid,
    /// Overlaps involving this region are permitted and omitted from collision results.
    Allow,
}

impl OverlapPolicy {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forbid => "forbid",
            Self::Allow => "allow",
        }
    }
}

/// Planned contiguous byte-range write within a target binary image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct WriteRegion {
    /// Stable identifier for this write (for example, an entry ID or patch label).
    pub id: String,
    /// Semantic category of the write.
    pub kind: WriteKind,
    /// Inclusive starting byte offset.
    pub offset: u64,
    /// Write length in bytes.
    pub len: u64,
    /// Overlap policy for this write region.
    #[cfg_attr(feature = "serde", serde(default))]
    pub overlap: OverlapPolicy,
}

impl WriteRegion {
    /// Construct a new [`WriteRegion`] with [`OverlapPolicy::Forbid`].
    #[must_use]
    pub fn new(id: impl Into<String>, kind: WriteKind, offset: u64, len: u64) -> Self {
        Self {
            id: id.into(),
            kind,
            offset,
            len,
            overlap: OverlapPolicy::Forbid,
        }
    }

    /// Return this region with an explicit [`OverlapPolicy`].
    #[must_use]
    pub const fn with_overlap(mut self, overlap: OverlapPolicy) -> Self {
        self.overlap = overlap;
        self
    }

    /// Checked exclusive end offset (`offset + len`), returning `None` on `u64` overflow.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }

    /// Returns `true` when `len == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Pairwise byte-range collision between two disallowed overlapping writes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct WriteCollision {
    /// Identifier of the earlier (in canonical sort order) colliding write region.
    pub left_id: String,
    /// Identifier of the later colliding write region.
    pub right_id: String,
    /// Kind of the earlier colliding write region.
    pub left_kind: WriteKind,
    /// Kind of the later colliding write region.
    pub right_kind: WriteKind,
    /// Inclusive starting byte offset of the overlapping extent.
    pub overlap_start: u64,
    /// Length in bytes of the overlapping extent (always `>= 1`).
    pub overlap_len: u64,
}

impl WriteCollision {
    /// Checked exclusive end offset of the overlapping extent.
    #[must_use]
    pub const fn overlap_end(&self) -> Option<u64> {
        self.overlap_start.checked_add(self.overlap_len)
    }
}

impl fmt::Display for WriteCollision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self.overlap_start.saturating_add(self.overlap_len);
        write!(
            f,
            "write collision between {} {:?} and {} {:?} at {:#x}..{:#x} ({} bytes)",
            self.left_kind,
            self.left_id,
            self.right_kind,
            self.right_id,
            self.overlap_start,
            end,
            self.overlap_len
        )
    }
}

/// Result of analyzing a set of planned [`WriteRegion`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct CollisionPlan {
    /// Input regions sorted deterministically by `(offset, len, id, kind, overlap)`.
    pub ordered_writes: Vec<WriteRegion>,
    /// All detected disallowed collisions, sorted deterministically.
    pub collisions: Vec<WriteCollision>,
}

impl CollisionPlan {
    /// Returns `true` if no disallowed collisions were found.
    #[must_use]
    pub fn is_conflict_free(&self) -> bool {
        self.collisions.is_empty()
    }

    /// Consume this plan, returning the ordered writes if conflict-free or
    /// [`CollisionError::Collisions`] carrying every detected conflict.
    pub fn into_non_overlapping(self) -> core::result::Result<Vec<WriteRegion>, CollisionError> {
        if self.collisions.is_empty() {
            Ok(self.ordered_writes)
        } else {
            Err(CollisionError::Collisions(self.collisions))
        }
    }
}

/// Errors produced while validating or planning binary write ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollisionError {
    /// Computing `offset + len` overflowed `u64`.
    Overflow {
        /// Identifier of the offending write region.
        id: String,
        /// Starting byte offset.
        offset: u64,
        /// Write length in bytes.
        len: u64,
    },
    /// Write range extends past the declared `image_len`.
    OutOfBounds {
        /// Identifier of the offending write region.
        id: String,
        /// Starting byte offset.
        offset: u64,
        /// Write length in bytes.
        len: u64,
        /// Computed exclusive end offset (`offset + len`).
        end: u64,
        /// Declared target image length in bytes.
        image_len: u64,
    },
    /// One or more disallowed overlapping write pairs were detected.
    Collisions(Vec<WriteCollision>),
}

impl fmt::Display for CollisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow { id, offset, len } => write!(
                f,
                "write region {id:?} range overflow: offset {offset:#x} + len {len:#x}"
            ),
            Self::OutOfBounds {
                id,
                offset,
                len,
                end,
                image_len,
            } => write!(
                f,
                "write region {id:?} ({offset:#x}..{end:#x}, {len} bytes) exceeds image length {image_len:#x}"
            ),
            Self::Collisions(collisions) => {
                write!(f, "detected {} write collision(s)", collisions.len())?;
                if let Some(first) = collisions.first() {
                    write!(f, ": {first}")?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for CollisionError {}

impl From<CollisionError> for Error {
    fn from(err: CollisionError) -> Self {
        Error::Malformed(format!("{err}"))
    }
}

/// Analyze `regions` against an optional `image_len` using an `O(n log n + k log k)`
/// sweep-line pass, returning deterministically ordered writes and all
/// disallowed pairwise collisions.
///
/// - Checked `u64` arithmetic is used for every region bound.
/// - When `image_len` is `Some(limit)`, any region with `offset + len > limit`
///   (including a zero-length region with `offset > limit`) fails with
///   [`CollisionError::OutOfBounds`].
/// - Zero-length regions are validated for bounds and preserved in
///   [`CollisionPlan::ordered_writes`], but never produce collisions.
/// - Adjacent regions (`a.offset + a.len == b.offset`) do not collide.
/// - Overlaps involving any region with [`OverlapPolicy::Allow`] are skipped.
pub fn analyze_write_plan(
    regions: &[WriteRegion],
    image_len: Option<u64>,
) -> core::result::Result<CollisionPlan, CollisionError> {
    let mut validated: Vec<(WriteRegion, u64)> = Vec::with_capacity(regions.len());
    for region in regions {
        let end = region.end().ok_or_else(|| CollisionError::Overflow {
            id: region.id.clone(),
            offset: region.offset,
            len: region.len,
        })?;
        if let Some(limit) = image_len {
            if end > limit {
                return Err(CollisionError::OutOfBounds {
                    id: region.id.clone(),
                    offset: region.offset,
                    len: region.len,
                    end,
                    image_len: limit,
                });
            }
        }
        validated.push((region.clone(), end));
    }

    validated.sort_by(|(a, _), (b, _)| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.len.cmp(&b.len))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.overlap.cmp(&b.overlap))
    });

    // Active set of non-empty `OverlapPolicy::Forbid` intervals ordered by `(end, index)`.
    let mut active: BTreeSet<(u64, usize)> = BTreeSet::new();
    let mut collisions: Vec<WriteCollision> = Vec::new();

    for (idx, (region, end)) in validated.iter().enumerate() {
        if region.len == 0 || region.overlap == OverlapPolicy::Allow {
            continue;
        }

        while let Some(&(active_end, active_idx)) = active.first() {
            if active_end <= region.offset {
                active.remove(&(active_end, active_idx));
            } else {
                break;
            }
        }

        for &(active_end, active_idx) in &active {
            let left = &validated[active_idx].0;
            let overlap_start = region.offset;
            let overlap_end = active_end.min(*end);
            let overlap_len = overlap_end - overlap_start;
            collisions.push(WriteCollision {
                left_id: left.id.clone(),
                right_id: region.id.clone(),
                left_kind: left.kind.clone(),
                right_kind: region.kind.clone(),
                overlap_start,
                overlap_len,
            });
        }

        active.insert((*end, idx));
    }

    collisions.sort_by(|a, b| {
        a.overlap_start
            .cmp(&b.overlap_start)
            .then_with(|| a.overlap_len.cmp(&b.overlap_len))
            .then_with(|| a.left_id.cmp(&b.left_id))
            .then_with(|| a.right_id.cmp(&b.right_id))
            .then_with(|| a.left_kind.cmp(&b.left_kind))
            .then_with(|| a.right_kind.cmp(&b.right_kind))
    });

    let ordered_writes = validated.into_iter().map(|(r, _)| r).collect();
    Ok(CollisionPlan {
        ordered_writes,
        collisions,
    })
}

/// Check `regions` for disallowed byte-range collisions, returning all detected
/// collisions in deterministic sorted order.
pub fn check_write_collisions(
    regions: &[WriteRegion],
    image_len: Option<u64>,
) -> core::result::Result<Vec<WriteCollision>, CollisionError> {
    analyze_write_plan(regions, image_len).map(|plan| plan.collisions)
}

/// Validate `regions` and return them in deterministic non-overlapping order,
/// or return [`CollisionError::Collisions`] containing every detected conflict.
pub fn plan_non_overlapping_writes(
    regions: &[WriteRegion],
    image_len: Option<u64>,
) -> core::result::Result<Vec<WriteRegion>, CollisionError> {
    analyze_write_plan(regions, image_len)?.into_non_overlapping()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn disjoint_and_adjacent_writes_have_no_collisions() {
        let regions = vec![
            WriteRegion::new("c", WriteKind::TablePatch, 0x200, 0x40),
            WriteRegion::new("a", WriteKind::HeaderPatch, 0x0, 0x100),
            WriteRegion::new("b", WriteKind::AssetReplacement, 0x100, 0x100),
            WriteRegion::new("d", WriteKind::Custom("footer".into()), 0x300, 0x20),
        ];

        let collisions = check_write_collisions(&regions, Some(0x400)).unwrap();
        assert!(collisions.is_empty());

        let ordered = plan_non_overlapping_writes(&regions, Some(0x400)).unwrap();
        let ids: Vec<&str> = ordered.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn partial_overlap_reports_exact_extent() {
        let regions = vec![
            WriteRegion::new("asset.main", WriteKind::AssetReplacement, 0x100, 0x80),
            WriteRegion::new("mod.hook", WriteKind::CodeMod, 0x140, 0x80),
        ];

        let collisions = check_write_collisions(&regions, Some(0x400)).unwrap();
        assert_eq!(collisions.len(), 1);
        assert_eq!(
            collisions[0],
            WriteCollision {
                left_id: "asset.main".into(),
                right_id: "mod.hook".into(),
                left_kind: WriteKind::AssetReplacement,
                right_kind: WriteKind::CodeMod,
                overlap_start: 0x140,
                overlap_len: 0x40,
            }
        );
        assert_eq!(collisions[0].overlap_end(), Some(0x180));
        assert!(format!("{}", collisions[0]).contains("0x140..0x180"));
    }

    #[test]
    fn nested_and_multi_way_overlaps_are_all_reported_deterministically() {
        let regions = vec![
            WriteRegion::new("inner", WriteKind::CodeMod, 0x20, 0x10),
            WriteRegion::new("outer", WriteKind::AssetReplacement, 0x10, 0x50),
            WriteRegion::new("tail", WriteKind::TablePatch, 0x28, 0x20),
        ];

        let err = plan_non_overlapping_writes(&regions, None).unwrap_err();
        let CollisionError::Collisions(collisions) = err else {
            panic!("expected collisions error");
        };
        assert_eq!(collisions.len(), 3);
        // inner (0x20..0x30) vs outer (0x10..0x60) -> 0x20..0x30 (len 0x10)
        // tail (0x28..0x48) vs inner (0x20..0x30) -> 0x28..0x30 (len 0x08)
        // tail (0x28..0x48) vs outer (0x10..0x60) -> 0x28..0x48 (len 0x20)
        assert_eq!(collisions[0].left_id, "outer");
        assert_eq!(collisions[0].right_id, "inner");
        assert_eq!(collisions[0].overlap_start, 0x20);
        assert_eq!(collisions[0].overlap_len, 0x10);

        assert_eq!(collisions[1].left_id, "inner");
        assert_eq!(collisions[1].right_id, "tail");
        assert_eq!(collisions[1].overlap_start, 0x28);
        assert_eq!(collisions[1].overlap_len, 0x08);

        assert_eq!(collisions[2].left_id, "outer");
        assert_eq!(collisions[2].right_id, "tail");
        assert_eq!(collisions[2].overlap_start, 0x28);
        assert_eq!(collisions[2].overlap_len, 0x20);

        // Order independence: reversing input yields identical collision output.
        let mut reversed = regions;
        reversed.reverse();
        let rev_collisions = check_write_collisions(&reversed, None).unwrap();
        assert_eq!(rev_collisions, collisions);
    }

    #[test]
    fn zero_length_regions_never_collide_but_respect_bounds() {
        let regions = vec![
            WriteRegion::new("span", WriteKind::AssetReplacement, 0x100, 0x40),
            WriteRegion::new("marker.inside", WriteKind::CodeMod, 0x120, 0),
            WriteRegion::new("marker.end", WriteKind::HeaderPatch, 0x200, 0),
        ];
        assert!(regions[1].is_empty());

        let ordered = plan_non_overlapping_writes(&regions, Some(0x200)).unwrap();
        assert_eq!(ordered.len(), 3);

        // Zero-length region past image_len is still rejected as out-of-bounds.
        let oob = vec![WriteRegion::new(
            "marker.past",
            WriteKind::CodeMod,
            0x201,
            0,
        )];
        assert_eq!(
            check_write_collisions(&oob, Some(0x200)),
            Err(CollisionError::OutOfBounds {
                id: "marker.past".into(),
                offset: 0x201,
                len: 0,
                end: 0x201,
                image_len: 0x200,
            })
        );
    }

    #[test]
    fn allow_overlap_policy_skips_permitted_overlaps() {
        let regions = vec![
            WriteRegion::new("asset", WriteKind::AssetReplacement, 0x100, 0x40),
            WriteRegion::new("override", WriteKind::CodeMod, 0x110, 0x10)
                .with_overlap(OverlapPolicy::Allow),
        ];

        let plan = analyze_write_plan(&regions, Some(0x200)).unwrap();
        assert!(plan.is_conflict_free());
        assert_eq!(plan.ordered_writes.len(), 2);
    }

    #[test]
    fn ordered_writes_is_input_order_independent_across_overlap_policies() {
        let forbid = WriteRegion::new("same", WriteKind::CodeMod, 0x100, 0x20)
            .with_overlap(OverlapPolicy::Forbid);
        let allow = WriteRegion::new("same", WriteKind::CodeMod, 0x100, 0x20)
            .with_overlap(OverlapPolicy::Allow);

        let plan_a = analyze_write_plan(&[forbid.clone(), allow.clone()], Some(0x200)).unwrap();
        let plan_b = analyze_write_plan(&[allow, forbid], Some(0x200)).unwrap();

        assert_eq!(plan_a.ordered_writes, plan_b.ordered_writes);
        assert_eq!(plan_a.ordered_writes[0].overlap, OverlapPolicy::Forbid);
        assert_eq!(plan_a.ordered_writes[1].overlap, OverlapPolicy::Allow);
    }

    #[test]
    fn detects_out_of_bounds_and_u64_overflow() {
        let oob = vec![WriteRegion::new(
            "too_long",
            WriteKind::CodeMod,
            0x180,
            0x100,
        )];
        assert_eq!(
            check_write_collisions(&oob, Some(0x200)),
            Err(CollisionError::OutOfBounds {
                id: "too_long".into(),
                offset: 0x180,
                len: 0x100,
                end: 0x280,
                image_len: 0x200,
            })
        );

        let overflow = vec![WriteRegion::new(
            "max_overflow",
            WriteKind::AssetReplacement,
            u64::MAX - 8,
            16,
        )];
        assert_eq!(
            check_write_collisions(&overflow, None),
            Err(CollisionError::Overflow {
                id: "max_overflow".into(),
                offset: u64::MAX - 8,
                len: 16,
            })
        );

        // Exact u64::MAX boundary without overflow succeeds when image_len is None.
        let exact_max = vec![
            WriteRegion::new("near_max", WriteKind::TablePatch, u64::MAX - 8, 8),
            WriteRegion::new("at_max_zero", WriteKind::HeaderPatch, u64::MAX, 0),
        ];
        let ordered = plan_non_overlapping_writes(&exact_max, None).unwrap();
        assert_eq!(ordered.len(), 2);
    }

    #[cfg(feature = "json")]
    #[test]
    fn collision_types_round_trip_json() {
        let regions = vec![
            WriteRegion::new("a", WriteKind::AssetReplacement, 0x10, 0x20),
            WriteRegion::new("b", WriteKind::Custom("script".into()), 0x20, 0x20),
        ];
        let plan = analyze_write_plan(&regions, Some(0x100)).unwrap();
        let bytes = serde_json::to_vec(&plan).unwrap();
        let decoded: CollisionPlan = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, plan);
    }
}
