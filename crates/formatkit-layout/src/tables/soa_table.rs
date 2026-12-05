//! Declarative Structure-of-Arrays (SoA) parallel directory table specification,
//! checked parser, and symmetric writer.
//!
//! [`SoaTableSpec`] handles containers that store offsets, optional sizes, and
//! optional fixed-width names in separate parallel arrays rather than interleaved
//! fixed-stride records.

use crate::prelude::*;

use formatkit_core::Endian;

use crate::spec::{
    checked_align_up_multiple_u64, try_push, IntFieldSpec, IntWidth, LayoutError, OffsetBase,
    PackPolicy,
};
use crate::tables::{
    FixedRecordEntry, FixedRecordInput, NameEncoding, NameFieldSpec, TableParseOptions,
};

type SoaArrayRanges = [Option<(usize, usize)>; 3];

/// `const`-constructible declarative specification for parallel SoA directory arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SoaTableSpec {
    /// Number of entries in each parallel array.
    pub count: usize,
    /// Byte offset where the parallel offset array begins.
    pub offsets_offset: usize,
    /// Bit width of each entry in the offset array.
    pub offset_width: IntWidth,
    /// Byte order of each entry in the offset array.
    pub offset_endian: Endian,
    /// Coordinate base added to scaled offsets (default [`OffsetBase::Absolute`]).
    pub offset_base: OffsetBase,
    /// Non-zero byte multiplier applied to decoded offsets (default `1`).
    pub offset_unit: u64,
    /// Optional byte offset where a parallel size array begins. When `None`, sizes
    /// are derived from the next offset (or `carrier_len` for the final entry).
    pub sizes_offset: Option<usize>,
    /// Bit width of each entry in the parallel size array (default [`IntWidth::U32`]).
    pub size_width: IntWidth,
    /// Byte order of each entry in the parallel size array (default [`Endian::Little`]).
    pub size_endian: Endian,
    /// Non-zero byte multiplier applied to decoded sizes (default `1`).
    pub size_unit: u64,
    /// Optional byte offset where a parallel fixed-width name array begins.
    pub names_offset: Option<usize>,
    /// Fixed byte stride of each entry in the parallel name array.
    pub name_stride: usize,
    /// Encoding of each fixed-width name slot.
    pub name_encoding: NameEncoding,
    /// Maximum number of entries permitted.
    pub max_entries: usize,
}

impl SoaTableSpec {
    /// Construct a [`SoaTableSpec`] with an offset array and default settings.
    #[must_use]
    pub const fn new(
        offsets_offset: usize,
        count: usize,
        offset_width: IntWidth,
        offset_endian: Endian,
        max_entries: usize,
    ) -> Self {
        Self {
            count,
            offsets_offset,
            offset_width,
            offset_endian,
            offset_base: OffsetBase::Absolute,
            offset_unit: 1,
            sizes_offset: None,
            size_width: IntWidth::U32,
            size_endian: Endian::Little,
            size_unit: 1,
            names_offset: None,
            name_stride: 0,
            name_encoding: NameEncoding::NulTerminated,
            max_entries,
        }
    }

    /// Configure a parallel size array starting at `sizes_offset`.
    #[must_use]
    pub const fn with_sizes(
        mut self,
        sizes_offset: usize,
        size_width: IntWidth,
        size_endian: Endian,
    ) -> Self {
        self.sizes_offset = Some(sizes_offset);
        self.size_width = size_width;
        self.size_endian = size_endian;
        self
    }

    /// Configure a parallel fixed-width name array starting at `names_offset`.
    #[must_use]
    pub const fn with_names(
        mut self,
        names_offset: usize,
        name_stride: usize,
        name_encoding: NameEncoding,
    ) -> Self {
        self.names_offset = Some(names_offset);
        self.name_stride = name_stride;
        self.name_encoding = name_encoding;
        self
    }

    /// Set [`SoaTableSpec::offset_base`].
    #[must_use]
    pub const fn with_offset_base(mut self, offset_base: OffsetBase) -> Self {
        self.offset_base = offset_base;
        self
    }

    /// Set [`SoaTableSpec::offset_unit`].
    #[must_use]
    pub const fn with_offset_unit(mut self, offset_unit: u64) -> Self {
        self.offset_unit = offset_unit;
        self
    }

    /// Set [`SoaTableSpec::size_unit`].
    #[must_use]
    pub const fn with_size_unit(mut self, size_unit: u64) -> Self {
        self.size_unit = size_unit;
        self
    }

    fn validate(&self) -> Result<(), LayoutError> {
        if self.offset_unit == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "offset_unit",
                reason: "must be nonzero",
            });
        }
        if self.size_unit == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "size_unit",
                reason: "must be nonzero",
            });
        }
        if self.names_offset.is_some() && self.name_stride == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "name_stride",
                reason: "must be nonzero when names_offset is configured",
            });
        }
        self.offset_base.validate()?;
        Ok(())
    }

    fn min_array_start(&self) -> usize {
        let mut min_start = self.offsets_offset;
        if let Some(sizes_off) = self.sizes_offset {
            min_start = min_start.min(sizes_off);
        }
        if let Some(names_off) = self.names_offset {
            min_start = min_start.min(names_off);
        }
        min_start
    }

    fn array_ranges_for_count(&self, count: usize) -> Result<(SoaArrayRanges, usize), LayoutError> {
        let offsets_end = self
            .offsets_offset
            .checked_add(count.checked_mul(self.offset_width.byte_len()).ok_or(
                LayoutError::Overflow {
                    what: "soa_offsets_bytes",
                },
            )?)
            .ok_or(LayoutError::Overflow {
                what: "soa_offsets_end",
            })?;
        let mut end = offsets_end;
        let sizes_range = if let Some(sizes_off) = self.sizes_offset {
            let sizes_end = sizes_off
                .checked_add(count.checked_mul(self.size_width.byte_len()).ok_or(
                    LayoutError::Overflow {
                        what: "soa_sizes_bytes",
                    },
                )?)
                .ok_or(LayoutError::Overflow {
                    what: "soa_sizes_end",
                })?;
            end = end.max(sizes_end);
            Some((sizes_off, sizes_end))
        } else {
            None
        };
        let names_range = if let Some(names_off) = self.names_offset {
            let names_end =
                names_off
                    .checked_add(count.checked_mul(self.name_stride).ok_or(
                        LayoutError::Overflow {
                            what: "soa_names_bytes",
                        },
                    )?)
                    .ok_or(LayoutError::Overflow {
                        what: "soa_names_end",
                    })?;
            end = end.max(names_end);
            Some((names_off, names_end))
        } else {
            None
        };
        Ok((
            [
                Some((self.offsets_offset, offsets_end)),
                sizes_range,
                names_range,
            ],
            end,
        ))
    }

    fn table_end_for_count(&self, count: usize) -> Result<usize, LayoutError> {
        self.array_ranges_for_count(count).map(|(_, end)| end)
    }

    fn validate_disjoint_arrays(&self, count: usize) -> Result<usize, LayoutError> {
        let (ranges, table_end) = self.array_ranges_for_count(count)?;
        for i in 0..ranges.len() {
            let Some((a_start, a_end)) = ranges[i] else {
                continue;
            };
            for range_b in &ranges[(i + 1)..] {
                let Some((b_start, b_end)) = *range_b else {
                    continue;
                };
                if a_start < b_end && b_start < a_end {
                    return Err(LayoutError::InvalidSpec {
                        field: "soa_arrays",
                        reason: "offsets, sizes, and names arrays must be mutually disjoint",
                    });
                }
            }
        }
        Ok(table_end)
    }

    /// Parse all entries from `data` with default options.
    pub fn parse(&self, data: &[u8]) -> Result<Vec<FixedRecordEntry>, LayoutError> {
        self.parse_with(data, TableParseOptions::new())
    }

    /// Parse all entries from `data` using runtime [`TableParseOptions`].
    pub fn parse_with(
        &self,
        data: &[u8],
        opts: TableParseOptions<'_>,
    ) -> Result<Vec<FixedRecordEntry>, LayoutError> {
        if opts.table_offset.is_some() {
            return Err(LayoutError::InvalidSpec {
                field: "table_offset",
                reason: "SoaTableSpec does not support table_offset override",
            });
        }
        let mut spec = *self;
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
        let table_end_usize = spec.table_end_for_count(count)?;
        if table_end_usize > data.len() {
            return Err(LayoutError::Truncated {
                offset: 0,
                needed: table_end_usize,
                available: data.len(),
            });
        }

        let off_w = spec.offset_width.byte_len();
        let size_w = spec.size_width.byte_len();
        let table_start = spec.offsets_offset as u64;
        let table_end = table_end_usize as u64;

        let mut offsets = Vec::new();
        for index in 0..count {
            let rec_off = spec.offsets_offset + index * off_w;
            let raw =
                IntFieldSpec::new(rec_off, spec.offset_width, spec.offset_endian).read(data)?;
            let scaled = raw
                .checked_mul(spec.offset_unit)
                .ok_or(LayoutError::Overflow {
                    what: "soa_scaled_offset",
                })?;
            let resolved = spec
                .offset_base
                .apply(scaled, table_start, table_end, rec_off)?;
            try_push(&mut offsets, resolved)?;
        }

        let mut entries = Vec::new();
        for index in 0..count {
            let offset = offsets[index];
            let size = if let Some(sizes_off) = spec.sizes_offset {
                let raw_size = IntFieldSpec::new(
                    sizes_off + index * size_w,
                    spec.size_width,
                    spec.size_endian,
                )
                .read(data)?;
                raw_size
                    .checked_mul(spec.size_unit)
                    .ok_or(LayoutError::Overflow {
                        what: "soa_scaled_size",
                    })?
            } else {
                let next = offsets.get(index + 1).copied().unwrap_or(carrier_len);
                if next < offset {
                    return Err(LayoutError::NonMonotonic {
                        index: index + 1,
                        previous: offset,
                        current: next,
                    });
                }
                next - offset
            };

            let end = offset.checked_add(size).ok_or(LayoutError::Overflow {
                what: "soa_entry_end",
            })?;
            if end > carrier_len {
                return Err(LayoutError::OutOfBounds {
                    index,
                    offset,
                    size,
                    data_len: carrier_len,
                });
            }

            let name = if let Some(names_off) = spec.names_offset {
                let slot_off = names_off + index * spec.name_stride;
                let slot = &data[slot_off..slot_off + spec.name_stride];
                let nf = NameFieldSpec::new(0, spec.name_stride, spec.name_encoding);
                Some(nf.decode_borrowed(slot, index)?.to_vec())
            } else {
                None
            };

            try_push(
                &mut entries,
                FixedRecordEntry {
                    index,
                    record_offset: spec.offsets_offset + index * off_w,
                    offset,
                    size,
                    name,
                    key: None,
                },
            )?;
        }

        Ok(entries)
    }

    /// Serialize `entries` into a binary carrier with parallel SoA arrays conforming
    /// to `self` and `policy`.
    pub fn pack(
        &self,
        policy: &PackPolicy,
        header_prefix: &[u8],
        entries: &[FixedRecordInput<'_>],
    ) -> Result<Vec<u8>, LayoutError> {
        self.validate()?;
        policy.validate()?;

        let count = entries.len();
        if count > self.max_entries {
            return Err(LayoutError::MaxEntriesExceeded {
                max: self.max_entries,
            });
        }
        let table_end = self.validate_disjoint_arrays(count)?;
        let min_array_start = self.min_array_start();
        if header_prefix.len() > min_array_start {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "header_prefix exceeds earliest SoA array offset",
            });
        }

        let mut out = Vec::new();
        out.extend_from_slice(header_prefix);
        if out.len() < table_end {
            out.resize(table_end, policy.record_fill_byte);
        }

        let off_w = self.offset_width.byte_len();
        let size_w = self.size_width.byte_len();
        let table_start = self.offsets_offset as u64;
        let table_end_u64 = table_end as u64;

        let alignment = (policy.data_alignment as u64).max(1);
        for (index, entry) in entries.iter().enumerate() {
            let payload_start = checked_align_up_multiple_u64(out.len() as u64, alignment)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(LayoutError::Overflow {
                    what: "payload_alignment",
                })?;
            out.resize(payload_start, policy.pad_byte);

            let rec_off = self.offsets_offset + index * off_w;
            let raw_offset = self.offset_base.encode_exact(
                payload_start as u64,
                table_start,
                table_end_u64,
                rec_off,
                self.offset_unit,
                index,
                "payload offset cannot be encoded for SoA offset_base",
            )?;
            IntFieldSpec::new(rec_off, self.offset_width, self.offset_endian)
                .write(&mut out, raw_offset)?;

            if let Some(sizes_off) = self.sizes_offset {
                let byte_len = entry.payload.len() as u64;
                if !byte_len.is_multiple_of(self.size_unit) {
                    return Err(LayoutError::Unaligned {
                        index,
                        value: byte_len,
                        alignment: self.size_unit,
                    });
                }
                IntFieldSpec::new(
                    sizes_off + index * size_w,
                    self.size_width,
                    self.size_endian,
                )
                .write(&mut out, byte_len / self.size_unit)?;
            }

            if let Some(names_off) = self.names_offset {
                let name = entry.name.unwrap_or(&[]);
                let slot_off = names_off + index * self.name_stride;
                let nf = NameFieldSpec::new(0, self.name_stride, self.name_encoding);
                nf.encode(&mut out[slot_off..slot_off + self.name_stride], name, index)?;
            }

            out.extend_from_slice(entry.payload);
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
    fn soa_table_pack_and_parse_round_trip_with_offsets_sizes_and_names() {
        // 4-byte header, then 2x u32 offsets (4..12), 2x u32 sizes (12..20), 2x 8-byte names (20..36)
        const SPEC: SoaTableSpec = SoaTableSpec::new(4, 2, IntWidth::U32, Endian::Little, 16)
            .with_sizes(12, IntWidth::U32, Endian::Little)
            .with_names(20, 8, NameEncoding::NulTerminated);

        let inputs = [
            FixedRecordInput {
                name: Some(b"alpha"),
                key: None,
                payload: b"hello",
                record_template: None,
            },
            FixedRecordInput {
                name: Some(b"beta"),
                key: None,
                payload: b"world!",
                record_template: None,
            },
        ];
        let packed = SPEC
            .pack(&PackPolicy::TIGHT.with_data_alignment(4), b"SOA1", &inputs)
            .unwrap();
        let parsed = SPEC.parse(&packed).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name_str(), Some("alpha"));
        assert_eq!(parsed[0].payload(&packed), Some(&b"hello"[..]));
        assert_eq!(parsed[1].name_str(), Some("beta"));
        assert_eq!(parsed[1].payload(&packed), Some(&b"world!"[..]));
        assert_eq!(parsed[1].span().length, 6);
    }

    #[test]
    fn soa_table_derives_sizes_from_next_offset_when_sizes_omitted() {
        const SPEC: SoaTableSpec = SoaTableSpec::new(0, 2, IntWidth::U32, Endian::Big, 16);
        let inputs = [
            FixedRecordInput {
                name: None,
                key: None,
                payload: b"1234",
                record_template: None,
            },
            FixedRecordInput {
                name: None,
                key: None,
                payload: b"56789",
                record_template: None,
            },
        ];
        let packed = SPEC.pack(&PackPolicy::TIGHT, &[], &inputs).unwrap();
        let parsed = SPEC.parse(&packed).unwrap();
        assert_eq!(parsed[0].payload(&packed), Some(&b"1234"[..]));
        assert_eq!(parsed[1].payload(&packed), Some(&b"56789"[..]));
    }

    #[test]
    fn soa_table_pack_rejects_header_prefix_overlapping_arrays() {
        const SPEC: SoaTableSpec = SoaTableSpec::new(4, 1, IntWidth::U32, Endian::Little, 16)
            .with_sizes(8, IntWidth::U32, Endian::Little);
        let inputs = [FixedRecordInput {
            name: None,
            key: None,
            payload: b"abc",
            record_template: None,
        }];
        let err = SPEC
            .pack(&PackPolicy::TIGHT, b"12345", &inputs)
            .unwrap_err();
        assert!(matches!(err, LayoutError::InvalidInput { .. }));
    }

    #[test]
    fn soa_table_pack_rejects_overlapping_arrays() {
        const SPEC: SoaTableSpec = SoaTableSpec::new(4, 2, IntWidth::U32, Endian::Little, 16)
            .with_sizes(8, IntWidth::U32, Endian::Little);
        let inputs = [
            FixedRecordInput {
                name: None,
                key: None,
                payload: b"a",
                record_template: None,
            },
            FixedRecordInput {
                name: None,
                key: None,
                payload: b"b",
                record_template: None,
            },
        ];
        let err = SPEC.pack(&PackPolicy::TIGHT, b"HDR!", &inputs).unwrap_err();
        assert!(matches!(err, LayoutError::InvalidSpec { .. }));
    }

    #[test]
    fn soa_table_parse_with_rejects_table_offset_override() {
        const SPEC: SoaTableSpec = SoaTableSpec::new(0, 0, IntWidth::U32, Endian::Little, 16);
        let err = SPEC
            .parse_with(&[], TableParseOptions::new().with_table_offset(4))
            .unwrap_err();
        assert!(matches!(
            err,
            LayoutError::InvalidSpec {
                field: "table_offset",
                ..
            }
        ));
    }
}
