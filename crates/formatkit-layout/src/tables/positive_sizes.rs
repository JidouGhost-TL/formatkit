//! Checked positive-u32 size accumulation for already-bounded metadata.
//!
//! Owners retain headers, count limits, names, source reads, collision checks
//! and contextual child policy. This module only validates sizes and derives
//! consecutive source-relative extents that close exactly at EOF.

use formatkit_core::SourceRange;

use crate::spec::LayoutError;

const SIZE_BYTES: usize = 4;

/// Optional per-size divisibility policy for a positive-size list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeAlignment {
    /// Accept every positive `u32` size.
    Any,
    /// Require each size to be divisible by the nonzero supplied unit.
    MultipleOf(u32),
}

/// A strict little-endian list of positive `u32` sizes.
///
/// Validation derives consecutive extents from an owner-supplied first offset
/// and requires the final extent to close exactly at EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositiveSizeList {
    alignment: SizeAlignment,
}

impl PositiveSizeList {
    /// Configure the optional per-size divisibility requirement.
    ///
    /// Panics for `SizeAlignment::MultipleOf(0)`.
    #[must_use]
    pub const fn new(alignment: SizeAlignment) -> Self {
        if let SizeAlignment::MultipleOf(unit) = alignment {
            assert!(unit != 0, "positive-size alignment must be nonzero");
        }
        Self { alignment }
    }

    /// Validate exactly `count` sizes and return a borrowed validated view.
    pub fn validate<'a>(
        self,
        table: &'a [u8],
        count: usize,
        first_offset: u64,
        source_len: u64,
    ) -> core::result::Result<ValidatedPositiveSizes<'a>, LayoutError> {
        let table_bytes = count.checked_mul(SIZE_BYTES).ok_or(LayoutError::Overflow {
            what: "positive_size_table_bytes",
        })?;
        let table = formatkit_core::bytes_at(table, 0, table_bytes)?;
        let mut cursor = first_offset;
        for (index, raw) in table.chunks_exact(SIZE_BYTES).enumerate() {
            let size = formatkit_core::u32_at(raw, 0)?;
            if size == 0 {
                return Err(LayoutError::ZeroValue {
                    index,
                    what: "positive_size",
                });
            }
            if let SizeAlignment::MultipleOf(unit) = self.alignment {
                if !size.is_multiple_of(unit) {
                    return Err(LayoutError::Unaligned {
                        index,
                        value: u64::from(size),
                        alignment: u64::from(unit),
                    });
                }
            }
            let start = cursor;
            cursor = cursor
                .checked_add(u64::from(size))
                .ok_or(LayoutError::Overflow {
                    what: "positive_size_end",
                })?;
            if cursor > source_len {
                return Err(LayoutError::OutOfBounds {
                    index,
                    offset: start,
                    size: u64::from(size),
                    data_len: source_len,
                });
            }
        }
        if cursor != source_len {
            return Err(LayoutError::TerminalMismatch {
                expected: source_len,
                actual: cursor,
            });
        }
        Ok(ValidatedPositiveSizes {
            table,
            first_offset,
        })
    }
}

/// One consecutive extent derived from a validated positive size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositiveSizeExtent {
    /// Zero-based position in the size table.
    pub index: usize,
    /// The exact stored little-endian value.
    pub raw_size: u32,
    /// The derived source-relative byte extent.
    pub range: SourceRange,
}

/// A borrowed positive-size table whose full extent chain was validated.
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedPositiveSizes<'a> {
    table: &'a [u8],
    first_offset: u64,
}

impl ValidatedPositiveSizes<'_> {
    /// Iterate the already-validated consecutive extents without allocation.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = PositiveSizeExtent> + '_ {
        let mut cursor = self.first_offset;
        self.table
            .chunks_exact(SIZE_BYTES)
            .enumerate()
            .map(move |(index, raw)| {
                let raw_size = formatkit_core::u32_at(raw, 0).unwrap();
                let range = SourceRange::new(cursor, u64::from(raw_size));
                cursor = range.end().unwrap();
                PositiveSizeExtent {
                    index,
                    raw_size,
                    range,
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[u32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    }

    #[test]
    fn alignment_is_an_explicit_owner_policy() {
        let table = words(&[3, 5]);
        let any = PositiveSizeList::new(SizeAlignment::Any)
            .validate(&table, 2, 12, 20)
            .unwrap();
        assert_eq!(
            any.iter().collect::<Vec<_>>(),
            [
                PositiveSizeExtent {
                    index: 0,
                    raw_size: 3,
                    range: SourceRange::new(12, 3),
                },
                PositiveSizeExtent {
                    index: 1,
                    raw_size: 5,
                    range: SourceRange::new(15, 5),
                }
            ]
        );
        assert_eq!(
            PositiveSizeList::new(SizeAlignment::MultipleOf(4)).validate(&table, 2, 12, 20),
            Err(LayoutError::Unaligned {
                index: 0,
                value: 3,
                alignment: 4,
            })
        );
    }

    #[test]
    fn zero_overrun_trailing_and_short_table_are_distinct() {
        let layout = PositiveSizeList::new(SizeAlignment::Any);
        assert_eq!(
            layout.validate(&words(&[0]), 1, 8, 8),
            Err(LayoutError::ZeroValue {
                index: 0,
                what: "positive_size",
            })
        );
        assert_eq!(
            layout.validate(&words(&[5]), 1, 8, 12),
            Err(LayoutError::OutOfBounds {
                index: 0,
                offset: 8,
                size: 5,
                data_len: 12,
            })
        );
        assert_eq!(
            layout.validate(&words(&[1]), 1, u64::MAX, u64::MAX),
            Err(LayoutError::Overflow {
                what: "positive_size_end",
            })
        );
        assert_eq!(
            layout.validate(&words(&[3]), 1, 8, 12),
            Err(LayoutError::TerminalMismatch {
                expected: 12,
                actual: 11,
            })
        );
        assert!(matches!(
            layout.validate(&[1, 2, 3], 1, 8, 9),
            Err(LayoutError::Truncated { .. })
        ));
    }

    #[test]
    #[should_panic(expected = "positive-size alignment must be nonzero")]
    fn zero_alignment_definition_is_invalid() {
        let _ = PositiveSizeList::new(SizeAlignment::MultipleOf(0));
    }

    fn frozen(
        table: &[u8],
        count: usize,
        first_offset: u64,
        source_len: u64,
        alignment: SizeAlignment,
    ) -> core::result::Result<Vec<PositiveSizeExtent>, LayoutError> {
        let table_bytes = count.checked_mul(SIZE_BYTES).ok_or(LayoutError::Overflow {
            what: "positive_size_table_bytes",
        })?;
        let table = formatkit_core::bytes_at(table, 0, table_bytes)?;
        let mut cursor = first_offset;
        let mut extents = Vec::new();
        for (index, raw) in table.chunks_exact(SIZE_BYTES).enumerate() {
            let raw_size = formatkit_core::u32_at(raw, 0)?;
            if raw_size == 0 {
                return Err(LayoutError::ZeroValue {
                    index,
                    what: "positive_size",
                });
            }
            if let SizeAlignment::MultipleOf(unit) = alignment {
                if !raw_size.is_multiple_of(unit) {
                    return Err(LayoutError::Unaligned {
                        index,
                        value: u64::from(raw_size),
                        alignment: u64::from(unit),
                    });
                }
            }
            let start = cursor;
            cursor = cursor
                .checked_add(u64::from(raw_size))
                .ok_or(LayoutError::Overflow {
                    what: "positive_size_end",
                })?;
            if cursor > source_len {
                return Err(LayoutError::OutOfBounds {
                    index,
                    offset: start,
                    size: u64::from(raw_size),
                    data_len: source_len,
                });
            }
            extents.push(PositiveSizeExtent {
                index,
                raw_size,
                range: SourceRange::new(start, u64::from(raw_size)),
            });
        }
        if cursor != source_len {
            return Err(LayoutError::TerminalMismatch {
                expected: source_len,
                actual: cursor,
            });
        }
        Ok(extents)
    }

    proptest::proptest! {
        #[test]
        fn validated_view_matches_independent_accumulation(
            table in proptest::collection::vec(proptest::num::u8::ANY, 0..128),
            count in 0usize..32,
            first_offset in proptest::num::u64::ANY,
            source_len in proptest::num::u64::ANY,
            aligned in proptest::bool::ANY,
        ) {
            let alignment = if aligned { SizeAlignment::MultipleOf(4) } else { SizeAlignment::Any };
            let layout = PositiveSizeList::new(alignment);
            let configured = layout
                .validate(&table, count, first_offset, source_len)
                .map(|validated| validated.iter().collect::<Vec<_>>());
            proptest::prop_assert_eq!(configured, frozen(&table, count, first_offset, source_len, alignment));
        }
    }
}
