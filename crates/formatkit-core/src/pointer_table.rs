//! Platform-neutral scanner for contiguous aligned 32-bit address tables.

use crate::prelude::*;

use crate::Endian;

/// A contiguous, 4-byte-aligned run of 32-bit pointers into a bounded address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointerTable {
    /// Byte offset of the first entry in the scanned image.
    pub offset: usize,
    /// Raw 32-bit pointer entries in `[base_addr, base_addr + image.len())`.
    pub entries: Vec<u32>,
}

/// Scan `bytes` for maximal, non-overlapping 4-byte-aligned runs of at least
/// `min_entries` 32-bit pointers targeting `[base_addr, base_addr + bytes.len())`.
///
/// The caller supplies the memory-mapped bus `base_addr` (e.g. a fixed base address such as
/// `0x0800_0000`) and byte order. Returns an empty `Vec` if `min_entries == 0` or `bytes.len() < 4`.
pub fn scan_u32_pointer_tables(
    bytes: &[u8],
    base_addr: u32,
    endian: Endian,
    min_entries: usize,
) -> Vec<PointerTable> {
    if min_entries == 0 || bytes.len() < 4 {
        return Vec::new();
    }
    let end_addr = u64::from(base_addr) + bytes.len() as u64;
    let base_u64 = u64::from(base_addr);

    let mut tables = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut run_entries: Vec<u32> = Vec::new();

    for (word_idx, &chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let ptr = match endian {
            Endian::Little => u32::from_le_bytes(chunk),
            Endian::Big => u32::from_be_bytes(chunk),
        };
        let ptr_u64 = u64::from(ptr);
        if ptr_u64 >= base_u64 && ptr_u64 < end_addr {
            if run_start.is_none() {
                run_start = Some(word_idx * 4);
            }
            run_entries.push(ptr);
        } else if let Some(start) = run_start.take() {
            if run_entries.len() >= min_entries {
                tables.push(PointerTable {
                    offset: start,
                    entries: core::mem::take(&mut run_entries),
                });
            } else {
                run_entries.clear();
            }
        }
    }

    if let Some(start) = run_start {
        if run_entries.len() >= min_entries {
            tables.push(PointerTable {
                offset: start,
                entries: run_entries,
            });
        }
    }
    tables
}

/// Configuration for [`scan_u32_pointer_tables_with_options`], supporting
/// sparse NUL (`0x0000_0000`) entries, custom scan start offset, explicit
/// upper address bound, and pointer target alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SparsePointerTableOptions {
    /// Whether `0x0000_0000` entries may appear inside a pointer table run
    /// (default `false`). Leading and trailing nulls are never included.
    pub allow_sparse_nulls: bool,
    /// Maximum percentage (`0..=100`) of `0x0000_0000` entries permitted in a
    /// candidate table when [`Self::allow_sparse_nulls`] is `true` (default
    /// `0`).
    pub max_null_percent: u8,
    /// Maximum number of consecutive `0x0000_0000` entries permitted inside a
    /// run when [`Self::allow_sparse_nulls`] is `true` (default `0`).
    pub max_consecutive_nulls: usize,
    /// Byte offset within `bytes` where scanning begins (default `0`).
    pub start_offset: usize,
    /// Minimum number of total entries (including allowed interior nulls)
    /// required to report a table (default `1`).
    pub min_entries: usize,
    /// Inclusive lower bound of the target address range.
    pub base_addr: u32,
    /// Optional exclusive upper bound of the target address range. When
    /// `None`, defaults to `u64::from(base_addr) + bytes.len() as u64`.
    pub end_addr: Option<u64>,
    /// Required byte alignment for each non-null pointer target (`>= 1`,
    /// default `1`).
    pub alignment: usize,
}

impl Default for SparsePointerTableOptions {
    fn default() -> Self {
        Self::new(0, 1)
    }
}

impl SparsePointerTableOptions {
    /// Construct [`SparsePointerTableOptions`] for `base_addr` and
    /// `min_entries` with strict defaults (`allow_sparse_nulls: false`,
    /// `start_offset: 0`, `end_addr: None`, `alignment: 1`).
    #[must_use]
    pub const fn new(base_addr: u32, min_entries: usize) -> Self {
        Self {
            allow_sparse_nulls: false,
            max_null_percent: 0,
            max_consecutive_nulls: 0,
            start_offset: 0,
            min_entries,
            base_addr,
            end_addr: None,
            alignment: 1,
        }
    }

    /// Set [`Self::allow_sparse_nulls`].
    #[must_use]
    pub const fn with_allow_sparse_nulls(mut self, allow: bool) -> Self {
        self.allow_sparse_nulls = allow;
        self
    }

    /// Set [`Self::max_null_percent`].
    #[must_use]
    pub const fn with_max_null_percent(mut self, max_null_percent: u8) -> Self {
        self.max_null_percent = max_null_percent;
        self
    }

    /// Set [`Self::max_consecutive_nulls`].
    #[must_use]
    pub const fn with_max_consecutive_nulls(mut self, max_consecutive_nulls: usize) -> Self {
        self.max_consecutive_nulls = max_consecutive_nulls;
        self
    }

    /// Set [`Self::start_offset`].
    #[must_use]
    pub const fn with_start_offset(mut self, start_offset: usize) -> Self {
        self.start_offset = start_offset;
        self
    }

    /// Set [`Self::end_addr`].
    #[must_use]
    pub const fn with_end_addr(mut self, end_addr: Option<u64>) -> Self {
        self.end_addr = end_addr;
        self
    }

    /// Set [`Self::alignment`].
    #[must_use]
    pub const fn with_alignment(mut self, alignment: usize) -> Self {
        self.alignment = alignment;
        self
    }
}

fn finalize_sparse_run(
    start: usize,
    mut run_entries: Vec<u32>,
    options: &SparsePointerTableOptions,
    tables: &mut Vec<PointerTable>,
) {
    if options.allow_sparse_nulls {
        // Strip any trailing null entries so runs always begin and end on real pointers.
        while run_entries.last() == Some(&0) {
            run_entries.pop();
        }
    }
    if run_entries.len() < options.min_entries {
        return;
    }
    if options.allow_sparse_nulls {
        let null_count = run_entries.iter().filter(|&&v| v == 0).count();
        if null_count == run_entries.len() {
            return;
        }
        let pct_limit = usize::from(options.max_null_percent.min(100));
        if (null_count as u128) * 100 > (run_entries.len() as u128) * (pct_limit as u128) {
            return;
        }
    }
    tables.push(PointerTable {
        offset: start,
        entries: run_entries,
    });
}

/// Scan `bytes` for 32-bit pointer tables configured by
/// [`SparsePointerTableOptions`].
///
/// Scans 4-byte words starting at `options.start_offset`. When
/// `options.allow_sparse_nulls` is `true`, interior `0x0000_0000` entries are
/// permitted up to `options.max_consecutive_nulls` in a row and
/// `options.max_null_percent` of the trimmed table length. Trailing nulls are
/// stripped before evaluating `min_entries` and `max_null_percent`.
///
/// # Examples
///
/// ```
/// use formatkit_core::{
///     scan_u32_pointer_tables_with_options, Endian, SparsePointerTableOptions,
/// };
///
/// let base = 0x0800_0000u32;
/// let mut img = vec![0u8; 64];
/// for (i, word) in [base + 4, 0, base + 12, base + 16].iter().enumerate() {
///     img[8 + i * 4..12 + i * 4].copy_from_slice(&word.to_le_bytes());
/// }
/// let opts = SparsePointerTableOptions::new(base, 4)
///     .with_allow_sparse_nulls(true)
///     .with_max_consecutive_nulls(1)
///     .with_max_null_percent(25)
///     .with_alignment(4);
/// let tables = scan_u32_pointer_tables_with_options(&img, Endian::Little, &opts);
/// assert_eq!(tables.len(), 1);
/// assert_eq!(tables[0].offset, 8);
/// assert_eq!(tables[0].entries, vec![base + 4, 0, base + 12, base + 16]);
/// ```
#[must_use]
pub fn scan_u32_pointer_tables_with_options(
    bytes: &[u8],
    endian: Endian,
    options: &SparsePointerTableOptions,
) -> Vec<PointerTable> {
    if options.min_entries == 0
        || options.alignment == 0
        || options.start_offset >= bytes.len()
        || bytes.len() - options.start_offset < 4
    {
        return Vec::new();
    }

    let base_u64 = u64::from(options.base_addr);
    let end_u64 = options
        .end_addr
        .unwrap_or_else(|| base_u64.saturating_add(bytes.len() as u64));
    if end_u64 <= base_u64 {
        return Vec::new();
    }
    let align_u64 = options.alignment as u64;

    let slice = &bytes[options.start_offset..];
    let mut tables = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut run_entries: Vec<u32> = Vec::new();
    let mut consecutive_nulls = 0usize;

    for (word_idx, &chunk) in slice.as_chunks::<4>().0.iter().enumerate() {
        let ptr = match endian {
            Endian::Little => u32::from_le_bytes(chunk),
            Endian::Big => u32::from_be_bytes(chunk),
        };
        let ptr_u64 = u64::from(ptr);
        let is_null = options.allow_sparse_nulls && ptr == 0;
        let is_valid_ptr = !is_null
            && ptr_u64 >= base_u64
            && ptr_u64 < end_u64
            && (align_u64 == 1 || ptr_u64.is_multiple_of(align_u64));

        if is_valid_ptr {
            if run_start.is_none() {
                run_start = Some(options.start_offset + word_idx * 4);
            }
            run_entries.push(ptr);
            consecutive_nulls = 0;
        } else if is_null
            && run_start.is_some()
            && consecutive_nulls < options.max_consecutive_nulls
        {
            run_entries.push(0);
            consecutive_nulls += 1;
        } else if let Some(start) = run_start.take() {
            let finished = core::mem::take(&mut run_entries);
            consecutive_nulls = 0;
            finalize_sparse_run(start, finished, options, &mut tables);
        }
    }

    if let Some(start) = run_start {
        finalize_sparse_run(start, run_entries, options, &mut tables);
    }
    tables
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_non_overlapping_runs_little_and_big_endian() {
        let mut img = vec![0u8; 64];
        let base = 0x0800_0000u32;
        for (i, ptr) in [base + 4, base + 16, base + 32].iter().enumerate() {
            img[8 + i * 4..12 + i * 4].copy_from_slice(&ptr.to_le_bytes());
        }
        let found = scan_u32_pointer_tables(&img, base, Endian::Little, 3);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 8);
        assert_eq!(found[0].entries, vec![base + 4, base + 16, base + 32]);

        let mut be_img = vec![0u8; 32];
        for (i, ptr) in [base + 4, base + 8].iter().enumerate() {
            be_img[4 + i * 4..8 + i * 4].copy_from_slice(&ptr.to_be_bytes());
        }
        let be_found = scan_u32_pointer_tables(&be_img, base, Endian::Big, 2);
        assert_eq!(be_found.len(), 1);
        assert_eq!(be_found[0].offset, 4);
    }

    #[test]
    fn sparse_pointer_table_options_handle_nulls_alignment_and_bounds() {
        let base = 0x1000_0000u32;
        let mut img = vec![0u8; 64];
        // Place a table at offset 12 with one interior null and one trailing null.
        let words = [base + 4, 0, base + 12, base + 20, 0];
        for (i, w) in words.iter().enumerate() {
            img[12 + i * 4..16 + i * 4].copy_from_slice(&w.to_le_bytes());
        }

        let opts = SparsePointerTableOptions::new(base, 4)
            .with_allow_sparse_nulls(true)
            .with_max_consecutive_nulls(1)
            .with_max_null_percent(25)
            .with_start_offset(4)
            .with_end_addr(Some(u64::from(base) + 64))
            .with_alignment(4);

        let found = scan_u32_pointer_tables_with_options(&img, Endian::Little, &opts);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 12);
        assert_eq!(found[0].entries, vec![base + 4, 0, base + 12, base + 20]);

        // Stricter null percentage (20% < 25%) rejects the table.
        let strict_pct = opts.with_max_null_percent(20);
        assert!(scan_u32_pointer_tables_with_options(&img, Endian::Little, &strict_pct).is_empty());

        // Alignment 8 rejects base + 4 and base + 12.
        let align8 = opts.with_alignment(8);
        assert!(scan_u32_pointer_tables_with_options(&img, Endian::Little, &align8).is_empty());
    }

    #[test]
    fn sparse_pointer_table_zero_base_classifies_nulls_consistently() {
        let mut img = vec![0xFFu8; 40];
        // [4, 0, 0, 12, 16] with base_addr = 0.
        for (i, w) in [4u32, 0, 0, 12, 16].iter().enumerate() {
            img[4 + i * 4..8 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        // With allow_sparse_nulls and max_consecutive_nulls = 1, two zeros MUST break the run.
        let opts = SparsePointerTableOptions::new(0, 3)
            .with_allow_sparse_nulls(true)
            .with_max_consecutive_nulls(1)
            .with_max_null_percent(50)
            .with_alignment(4);
        assert!(scan_u32_pointer_tables_with_options(&img, Endian::Little, &opts).is_empty());

        // With max_consecutive_nulls = 2, the 5-entry run is accepted.
        let opts2 = opts.with_max_consecutive_nulls(2);
        let found = scan_u32_pointer_tables_with_options(&img, Endian::Little, &opts2);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].entries, vec![4, 0, 0, 12, 16]);

        // With allow_sparse_nulls = false and base_addr = 0, 0 is a valid address (not stripped).
        let opts_valid_zero = SparsePointerTableOptions::new(0, 5)
            .with_allow_sparse_nulls(false)
            .with_alignment(4);
        let found_zero =
            scan_u32_pointer_tables_with_options(&img, Endian::Little, &opts_valid_zero);
        assert_eq!(found_zero.len(), 1);
        assert_eq!(found_zero[0].entries, vec![4, 0, 0, 12, 16]);
    }
}
