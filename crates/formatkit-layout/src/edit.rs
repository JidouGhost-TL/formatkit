//! Bounded byte replacement mechanics and batched non-overlapping edit plans for resident layouts.

use crate::prelude::*;

use formatkit_core::{bytes_at, bytes_at_mut, Result, SourceRange};

use crate::spec::LayoutError;

/// Clone a carrier and apply sparse, already-authorized same-size replacements.
///
/// Every size, offset, and bound is validated before the carrier is cloned or
/// any replacement is written. Edit indices, duplicate edit policy, alias
/// safety, semantic validation, and reparsing remain with the owner.
pub fn same_size_splice<'a>(
    bytes: &[u8],
    edits: impl IntoIterator<Item = (SourceRange, &'a [u8])>,
) -> core::result::Result<Vec<u8>, LayoutError> {
    let mut validated = Vec::new();
    for (edit, (extent, replacement)) in edits.into_iter().enumerate() {
        let actual = replacement.len() as u64;
        if actual != extent.length {
            return Err(LayoutError::SizeMismatch {
                index: edit,
                expected: extent.length,
                actual,
            });
        }
        let start = usize::try_from(extent.start).map_err(|_| LayoutError::Overflow {
            what: "splice_host_offset",
        })?;
        bytes_at(bytes, start, replacement.len())?;
        validated.push((start, replacement));
    }

    let mut output = bytes.to_vec();
    for (start, replacement) in validated {
        output[start..start + replacement.len()].copy_from_slice(replacement);
    }
    Ok(output)
}

/// Apply one already-authorized replacement without resizing the carrier.
///
/// The complete destination range is checked before any byte is written, so a
/// failure leaves `bytes` unchanged. The caller retains edit authorization,
/// semantic validation, and any requirement that a logical field keep its
/// original size.
pub fn patch_bytes(bytes: &mut [u8], offset: usize, replacement: &[u8]) -> Result<()> {
    bytes_at_mut(bytes, offset, replacement.len())?.copy_from_slice(replacement);
    Ok(())
}

/// Clone a carrier and apply one already-authorized bounded replacement.
///
/// Bounds are checked before allocation. This function does not reparse or
/// validate the resulting format.
pub fn patched_bytes(bytes: &[u8], offset: usize, replacement: &[u8]) -> Result<Vec<u8>> {
    let destination = bytes_at(bytes, offset, replacement.len())?;
    let end = offset + destination.len();
    let mut output = bytes.to_vec();
    output[offset..end].copy_from_slice(replacement);
    Ok(output)
}

/// A validated batch of non-overlapping in-place byte patches and same-size splices.
///
/// All edits are validated for bounds and pairwise non-overlap before any byte is
/// mutated or cloned.
#[derive(Debug, Clone, Default)]
pub struct EditPlan<'a> {
    edits: Vec<(usize, &'a [u8])>,
}

impl<'a> EditPlan<'a> {
    /// Create an empty edit plan.
    #[must_use]
    pub const fn new() -> Self {
        Self { edits: Vec::new() }
    }

    /// Number of queued edits.
    #[must_use]
    pub fn len(&self) -> usize {
        self.edits.len()
    }

    /// Whether the plan contains no edits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    /// Queue an in-place replacement of `replacement.len()` bytes at `offset`.
    pub fn patch(&mut self, offset: usize, replacement: &'a [u8]) -> &mut Self {
        self.edits.push((offset, replacement));
        self
    }

    /// Queue a same-size replacement covering `range`.
    ///
    /// Rejects `replacement.len() != range.length` or a `range.start` that cannot
    /// be represented as `usize`.
    pub fn splice(
        &mut self,
        range: SourceRange,
        replacement: &'a [u8],
    ) -> core::result::Result<&mut Self, LayoutError> {
        let index = self.edits.len();
        let actual = replacement.len() as u64;
        if actual != range.length {
            return Err(LayoutError::SizeMismatch {
                index,
                expected: range.length,
                actual,
            });
        }
        let start = usize::try_from(range.start).map_err(|_| LayoutError::Overflow {
            what: "splice_host_offset",
        })?;
        self.edits.push((start, replacement));
        Ok(self)
    }

    /// Validate that every queued edit fits within `carrier_len` and that no two
    /// edits overlap.
    pub fn validate(&self, carrier_len: usize) -> core::result::Result<(), LayoutError> {
        let mut ordered = Vec::new();
        ordered
            .try_reserve_exact(self.edits.len())
            .map_err(|_| LayoutError::AllocationFailed {
                requested: self.edits.len(),
            })?;
        for (index, &(start, replacement)) in self.edits.iter().enumerate() {
            let end = start
                .checked_add(replacement.len())
                .ok_or(LayoutError::Overflow { what: "edit_end" })?;
            if end > carrier_len {
                return Err(LayoutError::OutOfBounds {
                    index,
                    offset: start as u64,
                    size: replacement.len() as u64,
                    data_len: carrier_len as u64,
                });
            }
            ordered.push((start, end, index));
        }
        ordered.sort_unstable_by_key(|&(start, end, index)| (start, end, index));
        let mut prev: Option<(usize, usize)> = None;
        for (start, end, index) in ordered {
            if let Some((prev_index, prev_end)) = prev {
                if start < prev_end {
                    return Err(LayoutError::Overlap {
                        previous_index: prev_index,
                        previous_end: prev_end as u64,
                        index,
                        start: start as u64,
                    });
                }
            }
            prev = Some((index, end));
        }
        Ok(())
    }

    /// Atomically validate and apply all edits directly to `bytes`.
    ///
    /// On failure, `bytes` is left completely unchanged.
    pub fn apply_in_place(&self, bytes: &mut [u8]) -> core::result::Result<(), LayoutError> {
        self.validate(bytes.len())?;
        for &(start, replacement) in &self.edits {
            bytes[start..start + replacement.len()].copy_from_slice(replacement);
        }
        Ok(())
    }

    /// Atomically validate, clone `bytes`, and apply all edits to the clone.
    pub fn apply_cloned(&self, bytes: &[u8]) -> core::result::Result<Vec<u8>, LayoutError> {
        self.validate(bytes.len())?;
        let mut output = bytes.to_vec();
        for &(start, replacement) in &self.edits {
            output[start..start + replacement.len()].copy_from_slice(replacement);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use formatkit_core::Error;

    #[test]
    fn replacements_are_confined_and_fail_atomically_for_every_small_range() {
        let source = [0x10, 0x20, 0x30, 0x40];
        for offset in 0usize..=source.len() + 1 {
            for replacement_len in 0usize..=source.len() + 1 {
                let replacement = vec![0xa5; replacement_len];
                let mut in_place = source;
                let cloned = patched_bytes(&source, offset, &replacement);
                let result = patch_bytes(&mut in_place, offset, &replacement);
                if offset
                    .checked_add(replacement_len)
                    .is_some_and(|end| end <= source.len())
                {
                    result.unwrap();
                    let cloned = cloned.unwrap();
                    assert_eq!(in_place, cloned.as_slice());
                    assert_eq!(&in_place[..offset], &source[..offset]);
                    assert_eq!(&in_place[offset..offset + replacement_len], replacement);
                    assert_eq!(
                        &in_place[offset + replacement_len..],
                        &source[offset + replacement_len..]
                    );
                } else {
                    let expected = Error::Truncated {
                        offset,
                        needed: replacement_len,
                        available: source.len().saturating_sub(offset),
                    };
                    assert_eq!(result.unwrap_err(), expected);
                    assert_eq!(cloned.unwrap_err(), expected);
                    assert_eq!(in_place, source);
                }
            }
        }
        assert_eq!(source, [0x10, 0x20, 0x30, 0x40]);
    }

    #[test]
    fn overflowing_ranges_are_rejected_before_clone_or_mutation() {
        let source = [1, 2, 3, 4];
        for (offset, replacement) in [(usize::MAX, &[9][..]), (usize::MAX - 1, &[9, 8][..])] {
            let mut in_place = source;
            let expected = Error::Truncated {
                offset,
                needed: replacement.len(),
                available: 0,
            };
            let result = patch_bytes(&mut in_place, offset, replacement);
            assert_eq!(result.as_ref().unwrap_err(), &expected);
            assert_eq!(patched_bytes(&source, offset, replacement), Err(expected));
            assert_eq!(in_place, source);
        }
    }

    #[test]
    fn sparse_splice_preserves_gaps_and_input_order() {
        let source = [0, 1, 2, 3, 4, 5, 6, 7];
        let output = same_size_splice(
            &source,
            [
                (SourceRange::new(6, 1), &[9][..]),
                (SourceRange::new(2, 2), &[8, 7][..]),
            ],
        )
        .unwrap();
        assert_eq!(output, [0, 1, 8, 7, 4, 5, 9, 7]);
        assert_eq!(source, [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn sparse_splice_keeps_size_offset_and_bounds_failures_distinct() {
        let source = [0, 1, 2, 3];
        assert_eq!(
            same_size_splice(&source, [(SourceRange::new(u64::MAX, 2), &[9][..])]),
            Err(LayoutError::SizeMismatch {
                index: 0,
                expected: 2,
                actual: 1,
            })
        );
        if usize::BITS < u64::BITS {
            let offset = usize::MAX as u64 + 1;
            assert_eq!(
                same_size_splice(&source, [(SourceRange::new(offset, 1), &[9][..])]),
                Err(LayoutError::Overflow {
                    what: "splice_host_offset"
                })
            );
        }
        assert_eq!(
            same_size_splice(&source, [(SourceRange::new(4, 1), &[9][..])]),
            Err(LayoutError::Truncated {
                offset: 4,
                needed: 1,
                available: 0,
            })
        );
    }

    #[test]
    fn edit_plan_batches_non_overlapping_edits_and_rejects_overlaps_atomically() {
        let source = [0u8, 1, 2, 3, 4, 5, 6, 7];
        let mut plan = EditPlan::new();
        plan.patch(6, &[0xEE, 0xFF]);
        plan.splice(SourceRange::new(1, 2), &[0xAA, 0xBB]).unwrap();
        assert_eq!(plan.len(), 2);

        let cloned = plan.apply_cloned(&source).unwrap();
        assert_eq!(cloned, [0, 0xAA, 0xBB, 3, 4, 5, 0xEE, 0xFF]);

        let mut in_place = source;
        plan.apply_in_place(&mut in_place).unwrap();
        assert_eq!(in_place, cloned.as_slice());

        // Overlapping edit leaves buffer untouched.
        let mut overlapping = EditPlan::new();
        overlapping.patch(2, &[1, 2, 3]);
        overlapping.patch(4, &[9, 9]);
        let mut untouched = source;
        assert!(matches!(
            overlapping.apply_in_place(&mut untouched),
            Err(LayoutError::Overlap {
                previous_index: 0,
                previous_end: 5,
                index: 1,
                start: 4,
            })
        ));
        assert_eq!(untouched, source);
    }

    #[test]
    fn table_ranges_feed_same_size_splice_without_an_extent_adapter() {
        let mut source = [0u8; 16];
        source[..4].copy_from_slice(&8u32.to_le_bytes());
        source[4..8].copy_from_slice(&12u32.to_le_bytes());
        let ranges = crate::FirstWordOffsetTable::new(8)
            .ranges(&source[..8], source.len() as u64)
            .unwrap();

        let output = same_size_splice(&source, [(ranges[1], &[1, 2, 3, 4][..])]).unwrap();
        assert_eq!(&output[..12], &source[..12]);
        assert_eq!(&output[12..], &[1, 2, 3, 4]);
    }
}
