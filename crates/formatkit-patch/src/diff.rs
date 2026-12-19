//! Contiguous changed-byte-span computation between two byte slices.

use crate::prelude::*;

use core::ops::Range;

/// Controls which byte extent is compared when computing changed spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiffExtent {
    /// Compare only offsets present in `after` (`0..after.len()`).
    ///
    /// Appended bytes beyond `before.len()` are reported as changed; deleted
    /// suffix bytes when `after.len() < before.len()` are not reported.
    Target,
    /// Compare across the union of `before` and `after`
    /// (`0..before.len().max(after.len())`).
    ///
    /// Both appended bytes beyond `before.len()` and deleted suffix bytes
    /// beyond `after.len()` are reported as changed.
    SourceOrTarget,
}

/// Return all contiguous half-open byte ranges where `before` and `after`
/// differ across `extent`.
///
/// # Examples
/// ```
/// use formatkit_patch::{changed_ranges, DiffExtent};
///
/// let before = b"ABCDEF";
/// let after  = b"AXCDYZ";
/// assert_eq!(changed_ranges(before, after, DiffExtent::Target), vec![1..2, 4..6]);
/// ```
#[must_use]
pub fn changed_ranges(before: &[u8], after: &[u8], extent: DiffExtent) -> Vec<Range<usize>> {
    changed_ranges_excluding(before, after, extent, &[])
}

/// Return all contiguous half-open byte ranges where `before` and `after`
/// differ across `extent`, omitting any byte offset covered by `ignored`.
///
/// Ranges in `ignored` may be unsorted, overlapping, empty, or extend past
/// `before`/`after`. Any changed span that straddles an ignored range is split
/// around the ignored offsets.
///
/// For streaming or caller-owned collection without allocating an intermediate
/// `Vec<Range<usize>>`, use [`for_each_changed_range_excluding`] or
/// [`changed_ranges_into`].
///
/// # Examples
/// ```
/// use formatkit_patch::{changed_ranges_excluding, DiffExtent};
///
/// let before = b"AAAAAA";
/// let after  = b"BBBBBB";
/// assert_eq!(
///     changed_ranges_excluding(before, after, DiffExtent::Target, &[2..4]),
///     vec![0..2, 4..6],
/// );
/// ```
#[must_use]
pub fn changed_ranges_excluding(
    before: &[u8],
    after: &[u8],
    extent: DiffExtent,
    ignored: &[Range<usize>],
) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    changed_ranges_into(before, after, extent, ignored, &mut spans);
    spans
}

/// Append all contiguous half-open byte ranges where `before` and `after`
/// differ across `extent` (excluding `ignored`) into caller-supplied `out`.
///
/// `out` is not cleared before appending, allowing reuse across calls.
pub fn changed_ranges_into(
    before: &[u8],
    after: &[u8],
    extent: DiffExtent,
    ignored: &[Range<usize>],
    out: &mut Vec<Range<usize>>,
) {
    for_each_changed_range_excluding(before, after, extent, ignored, |r| out.push(r));
}

/// Stream each contiguous half-open byte range where `before` and `after`
/// differ across `extent` (excluding `ignored`) to `visit` in ascending offset
/// order without materializing a `Vec<Range<usize>>` of output spans.
///
/// Allocates only a temporary normalized copy of `ignored` when `ignored` is
/// non-empty (zero allocations when `ignored` is empty).
pub fn for_each_changed_range_excluding<F>(
    before: &[u8],
    after: &[u8],
    extent: DiffExtent,
    ignored: &[Range<usize>],
    mut visit: F,
) where
    F: FnMut(Range<usize>),
{
    let limit = match extent {
        DiffExtent::Target => after.len(),
        DiffExtent::SourceOrTarget => before.len().max(after.len()),
    };
    if limit == 0 {
        return;
    }

    let common = before.len().min(after.len());

    // Normalize non-empty ignored ranges into sorted disjoint intervals clamped
    // to `0..limit` so the main scan is linear in `limit`.
    let merged_ignored: Vec<Range<usize>> = if ignored.is_empty() {
        Vec::new()
    } else {
        let mut norm: Vec<Range<usize>> = ignored
            .iter()
            .filter_map(|r| {
                let start = r.start.min(limit);
                let end = r.end.min(limit);
                (start < end).then_some(start..end)
            })
            .collect();
        norm.sort_unstable_by_key(|r| (r.start, r.end));
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(norm.len());
        for r in norm {
            if let Some(last) = merged.last_mut() {
                if r.start <= last.end {
                    last.end = last.end.max(r.end);
                    continue;
                }
            }
            merged.push(r);
        }
        merged
    };

    let mut i = 0usize;
    let mut ign_idx = 0usize;

    while i < limit {
        // Advance past any ignored range ending at or before `i`.
        while ign_idx < merged_ignored.len() && merged_ignored[ign_idx].end <= i {
            ign_idx += 1;
        }
        // If `i` lies inside the current ignored range, jump straight to its end.
        if ign_idx < merged_ignored.len() && merged_ignored[ign_idx].start <= i {
            i = merged_ignored[ign_idx].end;
            continue;
        }

        let segment_end = if ign_idx < merged_ignored.len() {
            merged_ignored[ign_idx].start
        } else {
            limit
        };

        while i < segment_end {
            let changed = i >= common || before[i] != after[i];
            if !changed {
                i += 1;
                continue;
            }
            let start = i;
            i += 1;
            while i < segment_end && (i >= common || before[i] != after[i]) {
                i += 1;
            }
            visit(start..i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_and_empty_inputs() {
        assert!(changed_ranges(b"", b"", DiffExtent::Target).is_empty());
        assert!(changed_ranges(b"", b"", DiffExtent::SourceOrTarget).is_empty());
        assert!(changed_ranges(b"hello", b"hello", DiffExtent::Target).is_empty());
        assert!(changed_ranges(b"hello", b"hello", DiffExtent::SourceOrTarget).is_empty());
    }

    #[test]
    fn single_and_multiple_spans() {
        assert_eq!(
            changed_ranges(b"abcdef", b"abXdef", DiffExtent::Target),
            vec![2..3]
        );
        assert_eq!(
            changed_ranges(b"abcdef", b"XbcYef", DiffExtent::Target),
            vec![0..1, 3..4]
        );
        assert_eq!(
            changed_ranges(b"abcdef", b"XXXXXX", DiffExtent::SourceOrTarget),
            vec![0..6]
        );
    }

    #[test]
    fn target_longer_merges_with_adjacent_change() {
        // Equal prefix + appended tail.
        assert_eq!(
            changed_ranges(b"abc", b"abcXYZ", DiffExtent::Target),
            vec![3..6]
        );
        assert_eq!(
            changed_ranges(b"abc", b"abcXYZ", DiffExtent::SourceOrTarget),
            vec![3..6]
        );

        // Changed final byte merges cleanly with appended tail.
        assert_eq!(
            changed_ranges(b"abc", b"abWXYZ", DiffExtent::Target),
            vec![2..6]
        );
        assert_eq!(changed_ranges(b"", b"new", DiffExtent::Target), vec![0..3]);
    }

    #[test]
    fn target_shorter_differs_by_extent() {
        // Pure truncation.
        assert!(changed_ranges(b"abcdef", b"abc", DiffExtent::Target).is_empty());
        assert_eq!(
            changed_ranges(b"abcdef", b"abc", DiffExtent::SourceOrTarget),
            vec![3..6]
        );

        // Modification at boundary + truncation.
        assert_eq!(
            changed_ranges(b"abcdef", b"abX", DiffExtent::Target),
            vec![2..3]
        );
        assert_eq!(
            changed_ranges(b"abcdef", b"abX", DiffExtent::SourceOrTarget),
            vec![2..6]
        );

        // Truncated to empty.
        assert!(changed_ranges(b"abc", b"", DiffExtent::Target).is_empty());
        assert_eq!(
            changed_ranges(b"abc", b"", DiffExtent::SourceOrTarget),
            vec![0..3]
        );
    }

    #[test]
    fn ignored_ranges_split_drop_and_normalize() {
        let before = b"00000000";
        let after = b"11111111";

        // Split one span into two.
        assert_eq!(
            changed_ranges_excluding(
                before,
                after,
                DiffExtent::Target,
                core::slice::from_ref(&(3..5)),
            ),
            vec![0..3, 5..8]
        );

        // Drop entire span.
        assert!(changed_ranges_excluding(
            before,
            after,
            DiffExtent::Target,
            core::slice::from_ref(&(0..16)),
        )
        .is_empty());

        // Unsorted, overlapping, adjacent, and empty ignored ranges.
        #[allow(clippy::reversed_empty_ranges)]
        let ignored = [6..8, 2..2, 1..3, 2..4, 5..3, 99..120];
        assert_eq!(
            changed_ranges_excluding(before, after, DiffExtent::Target, &ignored),
            vec![0..1, 4..6]
        );

        // Ignored range inside deleted suffix under SourceOrTarget.
        assert_eq!(
            changed_ranges_excluding(
                b"abcdef",
                b"ab",
                DiffExtent::SourceOrTarget,
                core::slice::from_ref(&(3..5)),
            ),
            vec![2..3, 5..6]
        );
    }
}
