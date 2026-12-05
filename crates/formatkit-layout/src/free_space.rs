//! Aligned free-space scanning over resident binary images.
//!
//! Locates contiguous runs of a fill byte (typically `0xFF` or `0x00`) that satisfy
//! alignment, minimum length, search-range, and leading/trailing guard-byte requirements.

use crate::prelude::*;
use core::ops::Range;
use formatkit_core::checked_align_up_multiple;

use crate::spec::{try_push, LayoutError};

/// Query parameters for locating free-space runs in a resident byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FreeSpaceQuery {
    /// Minimum usable byte length required (must be `>= 1`).
    pub min_len: usize,
    /// Fill byte that marks unused space (default `0xFF`).
    pub fill_byte: u8,
    /// Required byte alignment of the returned usable start offset (default `1`, must be `>= 1`).
    pub alignment: usize,
    /// Inclusive lower bound of the scan window (default `0`).
    pub start: usize,
    /// Optional exclusive upper bound of the scan window (`None` scans to `bytes.len()`).
    pub end: Option<usize>,
    /// Number of untouched fill bytes required immediately before the usable range (default `0`).
    pub leading_guard: usize,
    /// Number of untouched fill bytes required immediately after the usable range (default `0`).
    pub trailing_guard: usize,
}

impl FreeSpaceQuery {
    /// Construct a new free-space query requiring at least `min_len` usable bytes
    /// of `0xFF`, aligned to 1 byte, across the entire input slice with no guard bytes.
    #[must_use]
    pub const fn new(min_len: usize) -> Self {
        Self {
            min_len,
            fill_byte: 0xFF,
            alignment: 1,
            start: 0,
            end: None,
            leading_guard: 0,
            trailing_guard: 0,
        }
    }

    /// Set [`FreeSpaceQuery::fill_byte`].
    #[must_use]
    pub const fn with_fill_byte(mut self, fill_byte: u8) -> Self {
        self.fill_byte = fill_byte;
        self
    }

    /// Set [`FreeSpaceQuery::alignment`].
    #[must_use]
    pub const fn with_alignment(mut self, alignment: usize) -> Self {
        self.alignment = alignment;
        self
    }

    /// Restrict scanning to the half-open byte range `start..end`.
    #[must_use]
    pub const fn with_range(mut self, start: usize, end: usize) -> Self {
        self.start = start;
        self.end = Some(end);
        self
    }

    /// Set the inclusive scanning start offset [`FreeSpaceQuery::start`].
    #[must_use]
    pub const fn with_start(mut self, start: usize) -> Self {
        self.start = start;
        self
    }

    /// Set the optional exclusive scanning end offset [`FreeSpaceQuery::end`].
    #[must_use]
    pub const fn with_end(mut self, end: Option<usize>) -> Self {
        self.end = end;
        self
    }

    /// Require `leading` untouched fill bytes before and `trailing` untouched fill bytes
    /// after each candidate usable range.
    #[must_use]
    pub const fn with_guards(mut self, leading: usize, trailing: usize) -> Self {
        self.leading_guard = leading;
        self.trailing_guard = trailing;
        self
    }
}

fn validate_query(bytes_len: usize, query: FreeSpaceQuery) -> Result<(usize, usize), LayoutError> {
    if query.min_len == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "min_len",
            reason: "must be nonzero",
        });
    }
    if query.alignment == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "alignment",
            reason: "must be nonzero",
        });
    }
    let end = query.end.unwrap_or(bytes_len);
    if query.start > end || end > bytes_len {
        return Err(LayoutError::InvalidSpec {
            field: "range",
            reason: "search range must satisfy start <= end <= bytes.len()",
        });
    }
    Ok((query.start, end))
}

fn candidate_from_run(
    run_start: usize,
    run_end: usize,
    query: FreeSpaceQuery,
) -> Option<Range<usize>> {
    let guarded_start = run_start.checked_add(query.leading_guard)?;
    let guarded_end = run_end.checked_sub(query.trailing_guard)?;
    if guarded_start >= guarded_end {
        return None;
    }
    let aligned_start = checked_align_up_multiple(guarded_start, query.alignment)?;
    let min_end = aligned_start.checked_add(query.min_len)?;
    if min_end <= guarded_end {
        Some(aligned_start..guarded_end)
    } else {
        None
    }
}

/// Find all maximal usable free-space ranges in `bytes` matching `query`.
///
/// Every returned range satisfies `range.len() >= query.min_len`,
/// `range.start % query.alignment == 0`, and preserves `query.leading_guard` and
/// `query.trailing_guard` fill bytes immediately outside the range.
pub fn find_free_space_candidates(
    bytes: &[u8],
    query: FreeSpaceQuery,
) -> Result<Vec<Range<usize>>, LayoutError> {
    let (start, end) = validate_query(bytes.len(), query)?;
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if bytes[pos] != query.fill_byte {
            pos += 1;
            continue;
        }
        let run_start = pos;
        while pos < end && bytes[pos] == query.fill_byte {
            pos += 1;
        }
        if let Some(range) = candidate_from_run(run_start, pos, query) {
            try_push(&mut out, range)?;
        }
    }
    Ok(out)
}

/// Find the first usable free-space range in `bytes` matching `query`.
///
/// Returns the maximal usable range from the first qualifying fill run
/// (`range.len() >= query.min_len` and `range.start % query.alignment == 0`).
pub fn find_free_space(
    bytes: &[u8],
    query: FreeSpaceQuery,
) -> Result<Option<Range<usize>>, LayoutError> {
    let (start, end) = validate_query(bytes.len(), query)?;
    let mut pos = start;
    while pos < end {
        if bytes[pos] != query.fill_byte {
            pos += 1;
            continue;
        }
        let run_start = pos;
        while pos < end && bytes[pos] == query.fill_byte {
            pos += 1;
        }
        if let Some(range) = candidate_from_run(run_start, pos, query) {
            return Ok(Some(range));
        }
    }
    Ok(None)
}

/// Find the first usable free-space range in `bytes`, preferring `0xFF` fill
/// and falling back to `0x00` fill if no `0xFF` candidate satisfies `query`.
pub fn find_free_space_prefer_ff(
    bytes: &[u8],
    query: FreeSpaceQuery,
) -> Result<Option<Range<usize>>, LayoutError> {
    if let Some(found) = find_free_space(bytes, query.with_fill_byte(0xFF))? {
        return Ok(Some(found));
    }
    find_free_space(bytes, query.with_fill_byte(0x00))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_aligned_guarded_candidates_and_prefers_ff() {
        let mut image = vec![0xAAu8; 64];
        // Run 1: 0x00 at 4..20 (16 bytes)
        image[4..20].fill(0x00);
        // Run 2: 0xFF at 25..48 (23 bytes)
        image[25..48].fill(0xFF);
        // Run 3: 0xFF at 52..64 (12 bytes)
        image[52..64].fill(0xFF);

        let q = FreeSpaceQuery::new(8).with_alignment(4).with_guards(2, 2);
        let cands = find_free_space_candidates(&image, q).unwrap();
        // Run 2: guarded 27..46 -> aligned start 28..46 (len 18 >= 8)
        // Run 3: guarded 54..62 -> aligned start 56..62 (len 6 < 8, skipped)
        assert_eq!(cands, vec![28..46]);
        assert_eq!(find_free_space(&image, q).unwrap(), Some(28..46));

        // Prefer 0xFF finds 28..46; restricting to 0..24 falls back to 0x00 run at 4..20.
        assert_eq!(find_free_space_prefer_ff(&image, q).unwrap(), Some(28..46));
        let q_low = q.with_range(0, 24);
        // Run 1: guarded 6..18 -> aligned start 8..18 (len 10 >= 8)
        assert_eq!(
            find_free_space_prefer_ff(&image, q_low).unwrap(),
            Some(8..18)
        );
    }

    #[test]
    fn rejects_invalid_queries() {
        let data = [0xFFu8; 16];
        assert!(find_free_space(&data, FreeSpaceQuery::new(0)).is_err());
        assert!(find_free_space(&data, FreeSpaceQuery::new(4).with_alignment(0)).is_err());
        assert!(find_free_space(&data, FreeSpaceQuery::new(4).with_range(10, 5)).is_err());
        assert!(find_free_space(&data, FreeSpaceQuery::new(4).with_range(0, 17)).is_err());
    }
}
