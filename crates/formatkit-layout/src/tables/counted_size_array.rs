//! Declarative counted size-array specification, checked parser, and symmetric writer.
//!
//! [`CountedSizeArraySpec`] describes a contiguous array of `count` entry sizes
//! (`u8`/`u16`/`u24`/`u32`/`u64`, LE or BE, with optional bit-field masking and
//! unit scaling) whose payloads follow sequentially starting at `data_offset`
//! with optional inter-entry `data_alignment`.

use crate::prelude::*;

use formatkit_core::Endian;

use crate::spec::{
    checked_align_up_multiple_u64, try_push, IntFieldSpec, IntWidth, LayoutError, OffsetBase,
    PackPolicy,
};
use crate::tables::{OffsetSpan, TableParseOptions};

/// `const`-constructible declarative specification for a counted size array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CountedSizeArraySpec {
    /// Byte offset where the size array begins.
    pub array_offset: usize,
    /// Number of entries in the size array.
    pub count: usize,
    /// Bit width of each size entry.
    pub entry_width: IntWidth,
    /// Byte order of each size entry.
    pub endian: Endian,
    /// Right-shift applied to each decoded size before masking (default `0`).
    pub bit_shift: u8,
    /// Bit mask applied to each decoded size after shifting (default `u64::MAX`).
    pub bit_mask: u64,
    /// Non-zero byte multiplier applied to decoded sizes (default `1`).
    pub size_unit: u64,
    /// Base coordinate where the first payload begins (default [`OffsetBase::TableEnd`]).
    pub data_offset: OffsetBase,
    /// Inter-entry alignment in bytes applied after each payload (default `1`).
    pub data_alignment: u64,
    /// Maximum number of entries permitted.
    pub max_entries: usize,
}

impl CountedSizeArraySpec {
    /// Construct a [`CountedSizeArraySpec`] with sensible defaults.
    #[must_use]
    pub const fn new(
        array_offset: usize,
        count: usize,
        entry_width: IntWidth,
        endian: Endian,
        max_entries: usize,
    ) -> Self {
        Self {
            array_offset,
            count,
            entry_width,
            endian,
            bit_shift: 0,
            bit_mask: u64::MAX,
            size_unit: 1,
            data_offset: OffsetBase::TableEnd,
            data_alignment: 1,
            max_entries,
        }
    }

    /// Set [`CountedSizeArraySpec::bit_shift`] and [`CountedSizeArraySpec::bit_mask`].
    #[must_use]
    pub const fn with_bit_mask(mut self, shift: u8, mask: u64) -> Self {
        self.bit_shift = shift;
        self.bit_mask = mask;
        self
    }

    /// Set [`CountedSizeArraySpec::size_unit`].
    #[must_use]
    pub const fn with_size_unit(mut self, size_unit: u64) -> Self {
        self.size_unit = size_unit;
        self
    }

    /// Set [`CountedSizeArraySpec::data_offset`].
    #[must_use]
    pub const fn with_data_offset(mut self, data_offset: OffsetBase) -> Self {
        self.data_offset = data_offset;
        self
    }

    /// Set [`CountedSizeArraySpec::data_alignment`].
    #[must_use]
    pub const fn with_data_alignment(mut self, data_alignment: u64) -> Self {
        self.data_alignment = data_alignment;
        self
    }

    #[inline]
    const fn entry_field(&self, offset: usize) -> IntFieldSpec {
        IntFieldSpec::new(offset, self.entry_width, self.endian)
            .masked(self.bit_shift, self.bit_mask)
    }

    fn validate(&self) -> Result<(), LayoutError> {
        if self.size_unit == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "size_unit",
                reason: "must be nonzero",
            });
        }
        if self.data_alignment == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "data_alignment",
                reason: "must be nonzero",
            });
        }
        self.data_offset.validate()?;
        self.entry_field(0).validate()?;
        Ok(())
    }

    /// Parse a counted size array from `data` with default options.
    pub fn parse(&self, data: &[u8]) -> Result<Vec<OffsetSpan>, LayoutError> {
        self.parse_with(data, TableParseOptions::new())
    }

    /// Parse a counted size array from `data` using runtime [`TableParseOptions`].
    pub fn parse_with(
        &self,
        data: &[u8],
        opts: TableParseOptions<'_>,
    ) -> Result<Vec<OffsetSpan>, LayoutError> {
        let mut spec = *self;
        if let Some(offset) = opts.table_offset {
            spec.array_offset = offset;
        }
        if let Some(max) = opts.max_entries {
            spec.max_entries = spec.max_entries.min(max);
        }
        spec.validate()?;

        let count = opts.count.unwrap_or(spec.count);
        if count > spec.max_entries {
            return Err(LayoutError::MaxEntriesExceeded {
                max: spec.max_entries,
            });
        }
        let carrier_len = opts.carrier_len.unwrap_or(data.len() as u64);
        let width_bytes = spec.entry_width.byte_len();
        let array_bytes = count
            .checked_mul(width_bytes)
            .ok_or(LayoutError::Overflow {
                what: "size_array_bytes",
            })?;
        let table_end_usize =
            spec.array_offset
                .checked_add(array_bytes)
                .ok_or(LayoutError::Overflow {
                    what: "size_array_end",
                })?;
        if table_end_usize > data.len() {
            return Err(LayoutError::Truncated {
                offset: spec.array_offset,
                needed: array_bytes,
                available: data.len().saturating_sub(spec.array_offset),
            });
        }

        let table_start = spec.array_offset as u64;
        let table_end = table_end_usize as u64;
        let mut cursor = spec
            .data_offset
            .apply(0, table_start, table_end, spec.array_offset)?;
        cursor = checked_align_up_multiple_u64(cursor, spec.data_alignment).ok_or(
            LayoutError::Overflow {
                what: "size_array_first_offset",
            },
        )?;

        let mut spans = Vec::new();
        for index in 0..count {
            let field_off = spec.array_offset + index * width_bytes;
            let raw_size = spec.entry_field(field_off).read(data)?;
            let size = raw_size
                .checked_mul(spec.size_unit)
                .ok_or(LayoutError::Overflow {
                    what: "scaled_size",
                })?;
            let end = cursor.checked_add(size).ok_or(LayoutError::Overflow {
                what: "size_array_entry_end",
            })?;
            if end > carrier_len {
                return Err(LayoutError::OutOfBounds {
                    index,
                    offset: cursor,
                    size,
                    data_len: carrier_len,
                });
            }
            try_push(
                &mut spans,
                OffsetSpan {
                    index,
                    offset: cursor,
                    size,
                },
            )?;
            cursor = checked_align_up_multiple_u64(end, spec.data_alignment).ok_or(
                LayoutError::Overflow {
                    what: "size_array_next_offset",
                },
            )?;
        }
        Ok(spans)
    }

    /// Serialize `payloads` into a binary carrier with a counted size array
    /// conforming to `self` and `policy`.
    pub fn pack(
        &self,
        policy: &PackPolicy,
        header_prefix: &[u8],
        payloads: &[&[u8]],
    ) -> Result<Vec<u8>, LayoutError> {
        self.validate()?;
        policy.validate()?;

        if header_prefix.len() > self.array_offset {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "header_prefix exceeds array_offset",
            });
        }
        let count = payloads.len();
        if count > self.max_entries {
            return Err(LayoutError::MaxEntriesExceeded {
                max: self.max_entries,
            });
        }

        let width_bytes = self.entry_width.byte_len();
        let array_bytes = count
            .checked_mul(width_bytes)
            .ok_or(LayoutError::Overflow {
                what: "size_array_bytes",
            })?;
        let table_end =
            self.array_offset
                .checked_add(array_bytes)
                .ok_or(LayoutError::Overflow {
                    what: "size_array_end",
                })?;

        let alignment = self.data_alignment.max(policy.data_alignment as u64);
        let first_payload = self.data_offset.apply(
            0,
            self.array_offset as u64,
            table_end as u64,
            self.array_offset,
        )?;
        let first_payload = usize::try_from(first_payload).map_err(|_| LayoutError::Overflow {
            what: "first_payload_offset",
        })?;
        if first_payload < table_end {
            return Err(LayoutError::InvalidSpec {
                field: "data_offset",
                reason: "payload region begins before end of size array",
            });
        }

        let mut out = Vec::new();
        out.extend_from_slice(header_prefix);
        out.resize(self.array_offset, policy.prefix_fill_byte);
        out.resize(table_end, policy.record_fill_byte);
        out.resize(first_payload, policy.pad_byte);

        for (index, payload) in payloads.iter().enumerate() {
            let aligned_start = checked_align_up_multiple_u64(out.len() as u64, alignment)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(LayoutError::Overflow {
                    what: "payload_alignment",
                })?;
            out.resize(aligned_start, policy.pad_byte);

            let byte_len = payload.len() as u64;
            if !byte_len.is_multiple_of(self.size_unit) {
                return Err(LayoutError::Unaligned {
                    index,
                    value: byte_len,
                    alignment: self.size_unit,
                });
            }
            let encoded_size = byte_len / self.size_unit;
            let field_off = self.array_offset + index * width_bytes;
            self.entry_field(field_off).write(&mut out, encoded_size)?;
            out.extend_from_slice(payload);
        }

        if policy.pad_final_entry && alignment > 1 {
            let final_len = checked_align_up_multiple_u64(out.len() as u64, alignment)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(LayoutError::Overflow {
                    what: "final_alignment",
                })?;
            out.resize(final_len, policy.pad_byte);
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counted_size_array_pack_and_parse_round_trip() {
        const SPEC: CountedSizeArraySpec =
            CountedSizeArraySpec::new(4, 0, IntWidth::U32, Endian::Little, 16)
                .with_data_alignment(4);

        let payloads: &[&[u8]] = &[b"abc", b"12345", b""];
        let packed = SPEC.pack(&PackPolicy::TIGHT, b"SZ01", payloads).unwrap();
        let spans = SPEC
            .parse_with(&packed, TableParseOptions::new().with_count(payloads.len()))
            .unwrap();
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0].slice(&packed), Some(&b"abc"[..]));
        assert_eq!(spans[1].slice(&packed), Some(&b"12345"[..]));
        assert_eq!(spans[2].slice(&packed), Some(&b""[..]));
        assert_eq!(spans[1].offset % 4, 0);
    }

    #[test]
    fn counted_size_array_supports_size_units_and_rejects_truncation() {
        const SPEC: CountedSizeArraySpec =
            CountedSizeArraySpec::new(0, 2, IntWidth::U16, Endian::Big, 8).with_size_unit(4);

        let payloads: &[&[u8]] = &[b"AAAA", b"BBBBCCCC"];
        let packed = SPEC.pack(&PackPolicy::TIGHT, &[], payloads).unwrap();
        let spans = SPEC.parse(&packed).unwrap();
        assert_eq!(spans[0].slice(&packed), Some(&b"AAAA"[..]));
        assert_eq!(spans[1].slice(&packed), Some(&b"BBBBCCCC"[..]));

        assert!(matches!(
            SPEC.parse(&packed[..packed.len() - 1]),
            Err(LayoutError::OutOfBounds { index: 1, .. })
        ));
    }
}
