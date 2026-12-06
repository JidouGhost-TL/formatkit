//! Shared declarative field, offset-base, pack-policy, and error types for layout specs.

use crate::prelude::*;

use core::fmt;

use formatkit_core::{Endian, Error as CoreError};

/// Unsigned integer bit width supported by declarative layout specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntWidth {
    /// 8-bit unsigned integer (1 byte).
    U8,
    /// 16-bit unsigned integer (2 bytes).
    U16,
    /// 24-bit unsigned integer (3 bytes).
    U24,
    /// 32-bit unsigned integer (4 bytes).
    U32,
    /// 64-bit unsigned integer (8 bytes).
    U64,
}

impl IntWidth {
    /// Return the encoded byte length of this integer width.
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U24 => 3,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }

    /// Return the encoded bit length of this integer width.
    #[must_use]
    pub const fn bit_len(self) -> u8 {
        (self.byte_len() * 8) as u8
    }

    /// Return the maximum unsigned value representable by this integer width.
    #[must_use]
    pub const fn max_value(self) -> u64 {
        match self {
            Self::U8 => u8::MAX as u64,
            Self::U16 => u16::MAX as u64,
            Self::U24 => 0x00FF_FFFF,
            Self::U32 => u32::MAX as u64,
            Self::U64 => u64::MAX,
        }
    }
}

/// Declarative descriptor for an unsigned integer field (optionally bit-shifted
/// and bit-masked) inside a record or header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IntFieldSpec {
    /// Byte offset of the field relative to the start of its record or header.
    pub offset: usize,
    /// Bit width of the unsigned integer.
    pub width: IntWidth,
    /// Byte order of the encoded integer.
    pub endian: Endian,
    /// Right-shift applied to the decoded integer before masking (default `0`).
    pub bit_shift: u8,
    /// Bit mask applied after shifting (default `u64::MAX`, meaning unmasked).
    pub bit_mask: u64,
}

impl IntFieldSpec {
    /// Construct a new unmasked integer field descriptor.
    #[must_use]
    pub const fn new(offset: usize, width: IntWidth, endian: Endian) -> Self {
        Self {
            offset,
            width,
            endian,
            bit_shift: 0,
            bit_mask: u64::MAX,
        }
    }

    /// Set [`IntFieldSpec::offset`].
    #[must_use]
    pub const fn with_offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    /// Set [`IntFieldSpec::width`].
    #[must_use]
    pub const fn with_width(mut self, width: IntWidth) -> Self {
        self.width = width;
        self
    }

    /// Set [`IntFieldSpec::endian`].
    #[must_use]
    pub const fn with_endian(mut self, endian: Endian) -> Self {
        self.endian = endian;
        self
    }

    /// Set [`IntFieldSpec::bit_shift`].
    #[must_use]
    pub const fn with_bit_shift(mut self, bit_shift: u8) -> Self {
        self.bit_shift = bit_shift;
        self
    }

    /// Set [`IntFieldSpec::bit_mask`].
    #[must_use]
    pub const fn with_bit_mask(mut self, bit_mask: u64) -> Self {
        self.bit_mask = bit_mask;
        self
    }

    /// Return a copy of this field descriptor with a bit-field right-shift and mask.
    ///
    /// Reading computes `(raw >> shift) & mask`. Writing validates that the value
    /// fits within both `mask` and the remaining bits of [`IntFieldSpec::width`]
    /// above `shift`, then performs a read-modify-write so unmasked bits in the
    /// underlying word are preserved.
    #[must_use]
    pub const fn masked(mut self, shift: u8, mask: u64) -> Self {
        self.bit_shift = shift;
        self.bit_mask = mask;
        self
    }

    /// Construct a single-byte `u8` field descriptor at `offset`.
    #[must_use]
    pub const fn u8(offset: usize) -> Self {
        Self::new(offset, IntWidth::U8, Endian::Little)
    }

    /// Construct a little-endian `u16` field descriptor at `offset`.
    #[must_use]
    pub const fn u16_le(offset: usize) -> Self {
        Self::new(offset, IntWidth::U16, Endian::Little)
    }

    /// Construct a big-endian `u16` field descriptor at `offset`.
    #[must_use]
    pub const fn u16_be(offset: usize) -> Self {
        Self::new(offset, IntWidth::U16, Endian::Big)
    }

    /// Construct a little-endian 24-bit unsigned field descriptor at `offset`.
    #[must_use]
    pub const fn u24_le(offset: usize) -> Self {
        Self::new(offset, IntWidth::U24, Endian::Little)
    }

    /// Construct a big-endian 24-bit unsigned field descriptor at `offset`.
    #[must_use]
    pub const fn u24_be(offset: usize) -> Self {
        Self::new(offset, IntWidth::U24, Endian::Big)
    }

    /// Construct a little-endian `u32` field descriptor at `offset`.
    #[must_use]
    pub const fn u32_le(offset: usize) -> Self {
        Self::new(offset, IntWidth::U32, Endian::Little)
    }

    /// Construct a big-endian `u32` field descriptor at `offset`.
    #[must_use]
    pub const fn u32_be(offset: usize) -> Self {
        Self::new(offset, IntWidth::U32, Endian::Big)
    }

    /// Construct a little-endian `u64` field descriptor at `offset`.
    #[must_use]
    pub const fn u64_le(offset: usize) -> Self {
        Self::new(offset, IntWidth::U64, Endian::Little)
    }

    /// Construct a big-endian `u64` field descriptor at `offset`.
    #[must_use]
    pub const fn u64_be(offset: usize) -> Self {
        Self::new(offset, IntWidth::U64, Endian::Big)
    }

    /// Return the exclusive end byte offset of this field, or `None` on overflow.
    #[must_use]
    pub const fn end_offset(self) -> Option<usize> {
        self.offset.checked_add(self.width.byte_len())
    }

    #[inline]
    const fn is_masked(self) -> bool {
        self.bit_shift != 0 || self.bit_mask != u64::MAX
    }

    pub(crate) fn validate(self) -> Result<(), LayoutError> {
        if self.bit_shift >= self.width.bit_len() {
            return Err(LayoutError::InvalidSpec {
                field: "bit_shift",
                reason: "must be less than integer bit width",
            });
        }
        if self.bit_mask == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                reason: "must be nonzero",
            });
        }
        let available_mask = self.width.max_value() >> self.bit_shift;
        if (self.bit_mask & available_mask) == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                reason: "must overlap available bits above bit_shift",
            });
        }
        Ok(())
    }

    /// Decode this unsigned integer field from `bytes`, applying any configured
    /// [`IntFieldSpec::bit_shift`] and [`IntFieldSpec::bit_mask`].
    pub fn read(self, bytes: &[u8]) -> Result<u64, LayoutError> {
        self.validate()?;
        let raw = read_int_at(bytes, self.offset, self.width, self.endian)?;
        Ok((raw >> self.bit_shift) & self.bit_mask)
    }

    /// Encode `value` into `bytes` at this field's offset.
    ///
    /// Validates that `value` fits in [`IntFieldSpec::width`] and [`IntFieldSpec::bit_mask`]
    /// at [`IntFieldSpec::bit_shift`]. When masked or shifted, performs a read-modify-write
    /// so unmasked bits already present in `bytes` are preserved.
    pub fn write(self, bytes: &mut [u8], value: u64) -> Result<(), LayoutError> {
        self.validate()?;
        if !self.is_masked() {
            return write_int_at(bytes, self.offset, self.width, self.endian, value);
        }
        let max_in_width = self.width.max_value() >> self.bit_shift;
        let effective_max = self.bit_mask.min(max_in_width);
        if value > effective_max || (value & !self.bit_mask) != 0 {
            return Err(LayoutError::ValueOutOfRange {
                value,
                max: effective_max,
            });
        }
        let existing = read_int_at(bytes, self.offset, self.width, self.endian)?;
        let field_mask = (self.bit_mask & max_in_width) << self.bit_shift;
        let merged = (existing & !field_mask) | ((value & self.bit_mask) << self.bit_shift);
        write_int_at(bytes, self.offset, self.width, self.endian, merged)
    }

    fn signed_bit_width(self) -> Result<(u8, u64), LayoutError> {
        self.validate()?;
        if !self.is_masked() {
            return Ok((self.width.bit_len(), self.width.max_value()));
        }
        let available_mask = self.width.max_value() >> self.bit_shift;
        let effective_mask = self.bit_mask & available_mask;
        let is_contiguous = effective_mask == u64::MAX || (effective_mask + 1).is_power_of_two();
        if !is_contiguous {
            return Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                reason: "signed field requires a contiguous low bit mask",
            });
        }
        Ok((effective_mask.count_ones() as u8, effective_mask))
    }

    /// Decode this integer field from `record` as a sign-extended two's-complement `i64`.
    ///
    /// Sign-extends from the effective bit width (`8`, `16`, `24`, `32`, or `64`
    /// when unmasked, or the width of a contiguous low [`IntFieldSpec::bit_mask`]
    /// when masked).
    pub fn read_i64(&self, record: &[u8]) -> Result<i64, LayoutError> {
        let (bits, _) = self.signed_bit_width()?;
        let raw = self.read(record)?;
        let shift = 64 - bits;
        Ok(((raw << shift) as i64) >> shift)
    }

    /// Encode a signed `value` into `record` at this field's offset.
    ///
    /// Validates that `value` fits within the two's-complement signed range of
    /// the effective bit width (for example `-128..=127` for `U8`,
    /// `-8_388_608..=8_388_607` for `U24`, `i64::MIN..=i64::MAX` for `U64`)
    /// before mutating `record`.
    pub fn write_i64(&self, record: &mut [u8], value: i64) -> Result<(), LayoutError> {
        let (bits, effective_mask) = self.signed_bit_width()?;
        let (min, max) = if bits == 64 {
            (i64::MIN, i64::MAX)
        } else {
            (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
        };
        if value < min || value > max {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "signed integer value out of range for field width",
            });
        }
        let raw = (value as u64) & effective_mask;
        self.write(record, raw)
    }
}

/// Decode a multi-byte packed binary-coded decimal (BCD) integer in `endian` byte order.
///
/// Each byte encodes two decimal digits (`0..=9`): the high nibble is the tens
/// digit and the low nibble is the ones digit. Under [`Endian::Big`], byte `0`
/// is the most-significant digit pair; under [`Endian::Little`], byte `0` is
/// the least-significant digit pair.
///
/// Rejects any nibble outside `0..=9` and rejects decoded values exceeding
/// `u64::MAX`.
pub fn decode_packed_bcd(bytes: &[u8], endian: Endian) -> Result<u64, LayoutError> {
    let mut acc: u64 = 0;
    match endian {
        Endian::Big => {
            for (index, &byte) in bytes.iter().enumerate() {
                let pair = formatkit_core::bcd_to_u8(byte).ok_or(LayoutError::InvalidInput {
                    index,
                    reason: "invalid packed BCD digit",
                })?;
                acc = acc
                    .checked_mul(100)
                    .and_then(|v| v.checked_add(u64::from(pair)))
                    .ok_or(LayoutError::Overflow { what: "packed_bcd" })?;
            }
        }
        Endian::Little => {
            for (index, &byte) in bytes.iter().enumerate().rev() {
                let pair = formatkit_core::bcd_to_u8(byte).ok_or(LayoutError::InvalidInput {
                    index,
                    reason: "invalid packed BCD digit",
                })?;
                acc = acc
                    .checked_mul(100)
                    .and_then(|v| v.checked_add(u64::from(pair)))
                    .ok_or(LayoutError::Overflow { what: "packed_bcd" })?;
            }
        }
    }
    Ok(acc)
}

/// Encode `value` into `out` as a multi-byte packed BCD integer in `endian` byte order.
///
/// Validates capacity before mutating `out`: if `value` requires more than
/// `out.len() * 2` decimal digits, returns [`LayoutError::ValueOutOfRange`]
/// without modifying `out`.
pub fn encode_packed_bcd(value: u64, out: &mut [u8], endian: Endian) -> Result<(), LayoutError> {
    if out.len() < 10 {
        let max = if out.is_empty() {
            0
        } else {
            10u64.pow((out.len() * 2) as u32) - 1
        };
        if value > max {
            return Err(LayoutError::ValueOutOfRange { value, max });
        }
    }
    let mut rem = value;
    match endian {
        Endian::Little => {
            for slot in out.iter_mut() {
                let pair = (rem % 100) as u8;
                rem /= 100;
                *slot = formatkit_core::u8_to_bcd(pair).expect("pair < 100");
            }
        }
        Endian::Big => {
            for slot in out.iter_mut().rev() {
                let pair = (rem % 100) as u8;
                rem /= 100;
                *slot = formatkit_core::u8_to_bcd(pair).expect("pair < 100");
            }
        }
    }
    Ok(())
}

/// Declarative descriptor for a binary fixed-point scalar (`Q(bits - frac_bits).frac_bits`).
///
/// Supports 8-, 16-, 24-, 32-, and 64-bit signed or unsigned integer carriers
/// scaled by `2^(-frac_bits)` (for example signed Q4.12 with `bits = 16, frac_bits = 12`,
/// or signed Q1.19.12 with `bits = 32, frac_bits = 12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedPointSpec {
    /// Total carrier bit width (`8`, `16`, `24`, `32`, or `64`).
    pub bits: u8,
    /// Number of fractional bits (`0..=bits`).
    pub frac_bits: u8,
    /// Whether the underlying carrier is two's-complement signed.
    pub signed: bool,
    /// Byte order of the encoded carrier.
    pub endian: Endian,
}

impl FixedPointSpec {
    /// Construct a new fixed-point scalar descriptor.
    #[must_use]
    pub const fn new(bits: u8, frac_bits: u8, signed: bool, endian: Endian) -> Self {
        Self {
            bits,
            frac_bits,
            signed,
            endian,
        }
    }

    /// Return the encoded byte length of this fixed-point carrier, or `None` if
    /// [`Self::bits`] is not one of `8`, `16`, `24`, `32`, or `64`.
    #[must_use]
    pub const fn byte_len(self) -> Option<usize> {
        match self.bits {
            8 => Some(1),
            16 => Some(2),
            24 => Some(3),
            32 => Some(4),
            64 => Some(8),
            _ => None,
        }
    }

    fn width(self) -> Result<IntWidth, LayoutError> {
        let width = match self.bits {
            8 => IntWidth::U8,
            16 => IntWidth::U16,
            24 => IntWidth::U24,
            32 => IntWidth::U32,
            64 => IntWidth::U64,
            _ => {
                return Err(LayoutError::InvalidSpec {
                    field: "bits",
                    reason: "must be 8, 16, 24, 32, or 64",
                });
            }
        };
        if self.frac_bits > self.bits {
            return Err(LayoutError::InvalidSpec {
                field: "frac_bits",
                reason: "must not exceed bits",
            });
        }
        Ok(width)
    }

    #[inline]
    fn scale_f64(self) -> f64 {
        // Exact IEEE-754 power of two `2^frac_bits` for `0 <= frac_bits <= 64`.
        f64::from_bits((1023u64 + u64::from(self.frac_bits)) << 52)
    }

    /// Decode a fixed-point scalar from the start of `bytes` as an `f64`.
    pub fn decode_f64(&self, bytes: &[u8]) -> Result<f64, LayoutError> {
        let width = self.width()?;
        let field = IntFieldSpec::new(0, width, self.endian);
        let scale = self.scale_f64();
        if self.signed {
            let raw = field.read_i64(bytes)?;
            Ok((raw as f64) / scale)
        } else {
            let raw = field.read(bytes)?;
            Ok((raw as f64) / scale)
        }
    }

    /// Encode `value` into the start of `out` using nearest-integer rounding
    /// (ties away from zero).
    ///
    /// Rejects non-finite values (`NaN`, `±inf`) and values whose rounded
    /// representation falls outside the configured carrier range without
    /// mutating `out`.
    pub fn encode_f64(&self, value: f64, out: &mut [u8]) -> Result<(), LayoutError> {
        let width = self.width()?;
        if !value.is_finite() {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "fixed-point value must be finite",
            });
        }
        let scaled = value * self.scale_f64();
        if !scaled.is_finite() {
            return Err(LayoutError::InvalidInput {
                index: 0,
                reason: "scaled fixed-point value overflowed",
            });
        }
        let rounded = round_ties_away_no_std(scaled);
        let field = IntFieldSpec::new(0, width, self.endian);
        if self.signed {
            let in_range = if self.bits == 64 {
                // `i64::MAX as f64` rounds up to `2^63` (`9223372036854775808.0`),
                // so strictly `< 2^63` rejects values that cannot fit in `i64`.
                ((i64::MIN as f64)..9_223_372_036_854_775_808.0).contains(&rounded)
            } else {
                let min = -(1i64 << (self.bits - 1));
                let max = (1i64 << (self.bits - 1)) - 1;
                ((min as f64)..=(max as f64)).contains(&rounded)
            };
            if !in_range {
                return Err(LayoutError::InvalidInput {
                    index: 0,
                    reason: "fixed-point value out of signed carrier range",
                });
            }
            field.write_i64(out, rounded as i64)
        } else {
            let in_range = if self.bits == 64 {
                (0.0..18_446_744_073_709_551_616.0).contains(&rounded)
            } else {
                (0.0..=(width.max_value() as f64)).contains(&rounded)
            };
            if !in_range {
                return Err(LayoutError::InvalidInput {
                    index: 0,
                    reason: "fixed-point value out of unsigned carrier range",
                });
            }
            field.write(out, rounded as u64)
        }
    }
}

/// `no_std` equivalent of `f64::round` (nearest integer, ties away from zero).
#[inline]
fn round_ties_away_no_std(x: f64) -> f64 {
    const TWO_POW_52: f64 = 4_503_599_627_370_496.0;
    if !x.is_finite() || x >= TWO_POW_52 || x <= -TWO_POW_52 {
        return x;
    }
    let trunc = (x as i64) as f64;
    let frac = x - trunc;
    if frac >= 0.5 {
        trunc + 1.0
    } else if frac <= -0.5 {
        trunc - 1.0
    } else {
        trunc
    }
}

/// Decode an unsigned integer of `width` and `endian` at `offset` in `bytes`.
pub(crate) fn read_int_at(
    bytes: &[u8],
    offset: usize,
    width: IntWidth,
    endian: Endian,
) -> Result<u64, LayoutError> {
    let needed = width.byte_len();
    let end = offset
        .checked_add(needed)
        .ok_or(LayoutError::Overflow { what: "field_end" })?;
    let Some(slice) = bytes.get(offset..end) else {
        return Err(LayoutError::Truncated {
            offset,
            needed,
            available: bytes.len().saturating_sub(offset),
        });
    };
    let value = match (width, endian) {
        (IntWidth::U8, _) => u64::from(slice[0]),
        (IntWidth::U16, Endian::Little) => u64::from(u16::from_le_bytes([slice[0], slice[1]])),
        (IntWidth::U16, Endian::Big) => u64::from(u16::from_be_bytes([slice[0], slice[1]])),
        (IntWidth::U24, Endian::Little) => {
            u64::from(slice[0]) | (u64::from(slice[1]) << 8) | (u64::from(slice[2]) << 16)
        }
        (IntWidth::U24, Endian::Big) => {
            (u64::from(slice[0]) << 16) | (u64::from(slice[1]) << 8) | u64::from(slice[2])
        }
        (IntWidth::U32, Endian::Little) => {
            u64::from(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
        }
        (IntWidth::U32, Endian::Big) => {
            u64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
        }
        (IntWidth::U64, Endian::Little) => u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]),
        (IntWidth::U64, Endian::Big) => u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]),
    };
    Ok(value)
}

/// Encode an unsigned integer of `width` and `endian` at `offset` in `bytes`.
pub(crate) fn write_int_at(
    bytes: &mut [u8],
    offset: usize,
    width: IntWidth,
    endian: Endian,
    value: u64,
) -> Result<(), LayoutError> {
    let max = width.max_value();
    if value > max {
        return Err(LayoutError::ValueOutOfRange { value, max });
    }
    let needed = width.byte_len();
    let end = offset
        .checked_add(needed)
        .ok_or(LayoutError::Overflow { what: "field_end" })?;
    let available = bytes.len().saturating_sub(offset);
    let Some(slice) = bytes.get_mut(offset..end) else {
        return Err(LayoutError::Truncated {
            offset,
            needed,
            available,
        });
    };
    match (width, endian) {
        (IntWidth::U8, _) => {
            slice[0] = value as u8;
        }
        (IntWidth::U16, Endian::Little) => {
            slice.copy_from_slice(&(value as u16).to_le_bytes());
        }
        (IntWidth::U16, Endian::Big) => {
            slice.copy_from_slice(&(value as u16).to_be_bytes());
        }
        (IntWidth::U24, Endian::Little) => {
            slice[0] = (value & 0xFF) as u8;
            slice[1] = ((value >> 8) & 0xFF) as u8;
            slice[2] = ((value >> 16) & 0xFF) as u8;
        }
        (IntWidth::U24, Endian::Big) => {
            slice[0] = ((value >> 16) & 0xFF) as u8;
            slice[1] = ((value >> 8) & 0xFF) as u8;
            slice[2] = (value & 0xFF) as u8;
        }
        (IntWidth::U32, Endian::Little) => {
            slice.copy_from_slice(&(value as u32).to_le_bytes());
        }
        (IntWidth::U32, Endian::Big) => {
            slice.copy_from_slice(&(value as u32).to_be_bytes());
        }
        (IntWidth::U64, Endian::Little) => {
            slice.copy_from_slice(&value.to_le_bytes());
        }
        (IntWidth::U64, Endian::Big) => {
            slice.copy_from_slice(&value.to_be_bytes());
        }
    }
    Ok(())
}

/// Base coordinate applied to scaled offsets in declarative table and array specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetBase {
    /// Offsets are absolute from byte 0 of the carrier.
    Absolute,
    /// Offsets are relative to the start of the table (`table_offset`) or offset array (`array_offset`).
    TableStart,
    /// Offsets are relative to the exclusive end of the table or offset array.
    TableEnd,
    /// Offsets are relative to the exclusive end of the table or offset array plus a fixed byte bias.
    TableEndPlus(u64),
    /// Offsets are relative to the exclusive end of the table or offset array rounded upward to
    /// the next multiple of `align` (must be `>= 1`).
    TableEndAligned(u64),
    /// Offsets are relative to a fixed base byte offset.
    Fixed(u64),
    /// Offsets are relative to the start of the record or array entry containing them.
    RecordStart,
    /// Offsets are bus/memory addresses relocated above a fixed base address;
    /// parsing subtracts this base (`checked_sub`), and packing adds it (`checked_add`).
    SubtractBase(u64),
}

impl OffsetBase {
    /// Validate any static parameter carried by this base coordinate.
    pub(crate) fn validate(self) -> Result<(), LayoutError> {
        if let Self::TableEndAligned(0) = self {
            return Err(LayoutError::InvalidSpec {
                field: "offset_base",
                reason: "TableEndAligned alignment must be nonzero",
            });
        }
        Ok(())
    }

    pub(crate) fn aligned_table_end(table_end: u64, align: u64) -> Result<u64, LayoutError> {
        if align == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "offset_base",
                reason: "TableEndAligned alignment must be nonzero",
            });
        }
        checked_align_up_multiple_u64(table_end, align)
            .ok_or(LayoutError::Overflow { what: "offset" })
    }

    /// Apply this base coordinate to a scaled offset value.
    pub(crate) fn apply(
        self,
        scaled: u64,
        table_start: u64,
        table_end: u64,
        record_offset: usize,
    ) -> Result<u64, LayoutError> {
        match self {
            Self::Absolute => Ok(scaled),
            Self::TableStart => table_start
                .checked_add(scaled)
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::TableEnd => table_end
                .checked_add(scaled)
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::TableEndPlus(bias) => table_end
                .checked_add(bias)
                .and_then(|base| base.checked_add(scaled))
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::TableEndAligned(align) => Self::aligned_table_end(table_end, align)?
                .checked_add(scaled)
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::Fixed(base) => base
                .checked_add(scaled)
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::RecordStart => (record_offset as u64)
                .checked_add(scaled)
                .ok_or(LayoutError::Overflow { what: "offset" }),
            Self::SubtractBase(base) => scaled.checked_sub(base).ok_or(LayoutError::Overflow {
                what: "offset_subtract_base",
            }),
        }
    }

    /// Encode an exact physical byte offset into a raw unscaled field value.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encode_exact(
        self,
        physical_offset: u64,
        table_start: u64,
        table_end: u64,
        record_offset: usize,
        offset_unit: u64,
        index: usize,
        reason: &'static str,
    ) -> Result<u64, LayoutError> {
        let scaled = match self {
            Self::Absolute => physical_offset,
            Self::TableStart => physical_offset
                .checked_sub(table_start)
                .ok_or(LayoutError::InvalidInput { index, reason })?,
            Self::TableEnd => physical_offset
                .checked_sub(table_end)
                .ok_or(LayoutError::InvalidInput { index, reason })?,
            Self::TableEndPlus(bias) => {
                let base = table_end
                    .checked_add(bias)
                    .ok_or(LayoutError::Overflow { what: "offset" })?;
                physical_offset
                    .checked_sub(base)
                    .ok_or(LayoutError::InvalidInput { index, reason })?
            }
            Self::TableEndAligned(align) => {
                let base = Self::aligned_table_end(table_end, align)?;
                physical_offset
                    .checked_sub(base)
                    .ok_or(LayoutError::InvalidInput { index, reason })?
            }
            Self::Fixed(base) => physical_offset
                .checked_sub(base)
                .ok_or(LayoutError::InvalidInput { index, reason })?,
            Self::RecordStart => physical_offset
                .checked_sub(record_offset as u64)
                .ok_or(LayoutError::InvalidInput { index, reason })?,
            Self::SubtractBase(base) => {
                physical_offset
                    .checked_add(base)
                    .ok_or(LayoutError::Overflow {
                        what: "offset_add_base",
                    })?
            }
        };
        if !scaled.is_multiple_of(offset_unit) {
            return Err(LayoutError::InvalidInput { index, reason });
        }
        Ok(scaled / offset_unit)
    }

    /// Align `cursor` upward to satisfy both `data_alignment` and encodability
    /// under this base and `offset_unit`, returning `(physical_offset, raw_offset)`.
    pub(crate) fn align_and_encode(
        self,
        cursor: u64,
        table_start: u64,
        table_end: u64,
        record_offset: usize,
        data_alignment: usize,
        offset_unit: u64,
    ) -> Result<(u64, u64), LayoutError> {
        match self {
            Self::Absolute
            | Self::TableStart
            | Self::TableEnd
            | Self::TableEndPlus(_)
            | Self::TableEndAligned(_)
            | Self::Fixed(_)
            | Self::RecordStart => {
                let base = match self {
                    Self::Absolute => 0,
                    Self::TableStart => table_start,
                    Self::TableEnd => table_end,
                    Self::TableEndPlus(bias) => table_end
                        .checked_add(bias)
                        .ok_or(LayoutError::Overflow { what: "offset" })?,
                    Self::TableEndAligned(align) => Self::aligned_table_end(table_end, align)?,
                    Self::Fixed(b) => b,
                    Self::RecordStart => record_offset as u64,
                    Self::SubtractBase(_) => unreachable!(),
                };
                let pos = align_payload_offset(cursor, base, data_alignment, offset_unit)?;
                Ok((pos, (pos - base) / offset_unit))
            }
            Self::SubtractBase(sub) => {
                let pos = align_joint_congruence(
                    cursor,
                    data_alignment as u64,
                    offset_unit,
                    if offset_unit <= 1 {
                        0
                    } else {
                        (offset_unit - (sub % offset_unit)) % offset_unit
                    },
                )?;
                let scaled = pos.checked_add(sub).ok_or(LayoutError::Overflow {
                    what: "offset_add_base",
                })?;
                Ok((pos, scaled / offset_unit))
            }
        }
    }
}

/// Round `value` upward to the next multiple of `align` (which must be `>= 1`).
pub(crate) fn checked_align_up_multiple_u64(value: u64, align: u64) -> Option<u64> {
    if align == 0 {
        return None;
    }
    if align == 1 {
        return Some(value);
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

/// Serialization policy controlling alignment and fill bytes for declarative layout writers.
#[doc(alias = "pack policy")]
#[doc(alias = "alignment policy")]
#[doc(alias = "layout writer")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackPolicy {
    /// Byte alignment applied to payload starts (must be `>= 1`).
    pub data_alignment: usize,
    /// Byte value used to fill alignment gaps and trailing padding.
    pub pad_byte: u8,
    /// Byte value used to initialize newly allocated records or chunk headers when no template is supplied.
    pub record_fill_byte: u8,
    /// Whether to pad the final entry's end up to `data_alignment` (or chunk stream alignment).
    pub pad_final_entry: bool,
    /// Byte value used to pad `header_prefix` up to the table, array, or stream start offset.
    pub prefix_fill_byte: u8,
}

impl PackPolicy {
    /// Tight, unaligned packing with zero-filled gaps, records, and prefix padding.
    pub const TIGHT: Self = Self {
        data_alignment: 1,
        pad_byte: 0,
        record_fill_byte: 0,
        pad_final_entry: false,
        prefix_fill_byte: 0,
    };

    /// Set [`PackPolicy::data_alignment`].
    #[must_use]
    pub const fn with_data_alignment(mut self, alignment: usize) -> Self {
        self.data_alignment = alignment;
        self
    }

    /// Set [`PackPolicy::pad_byte`].
    #[must_use]
    pub const fn with_pad_byte(mut self, byte: u8) -> Self {
        self.pad_byte = byte;
        self
    }

    /// Set [`PackPolicy::record_fill_byte`].
    #[must_use]
    pub const fn with_record_fill_byte(mut self, byte: u8) -> Self {
        self.record_fill_byte = byte;
        self
    }

    /// Set [`PackPolicy::pad_final_entry`].
    #[must_use]
    pub const fn with_pad_final_entry(mut self, pad: bool) -> Self {
        self.pad_final_entry = pad;
        self
    }

    /// Set [`PackPolicy::prefix_fill_byte`].
    #[must_use]
    pub const fn with_prefix_fill_byte(mut self, byte: u8) -> Self {
        self.prefix_fill_byte = byte;
        self
    }

    pub(crate) fn validate(&self) -> Result<(), LayoutError> {
        if self.data_alignment == 0 {
            return Err(LayoutError::InvalidSpec {
                field: "data_alignment",
                reason: "must be nonzero",
            });
        }
        Ok(())
    }
}

impl Default for PackPolicy {
    fn default() -> Self {
        Self::TIGHT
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

fn mod_inverse_u64(a: u64, m: u64) -> u64 {
    if m <= 1 {
        return 0;
    }
    let mut t: i128 = 0;
    let mut new_t: i128 = 1;
    let mut r: i128 = i128::from(m);
    let mut new_r: i128 = i128::from(a % m);
    while new_r != 0 {
        let q = r / new_r;
        let tmp_t = t - q * new_t;
        t = new_t;
        new_t = tmp_t;
        let tmp_r = r - q * new_r;
        r = new_r;
        new_r = tmp_r;
    }
    debug_assert_eq!(r, 1);
    if t < 0 {
        t += i128::from(m);
    }
    t as u64
}

/// Find the smallest `pos >= min_pos` such that `pos % data_alignment == 0`
/// and `pos % offset_unit == target_rem` (where `0 <= target_rem < offset_unit`).
fn align_joint_congruence(
    min_pos: u64,
    data_alignment: u64,
    offset_unit: u64,
    target_rem: u64,
) -> Result<u64, LayoutError> {
    if data_alignment == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "data_alignment",
            reason: "must be nonzero",
        });
    }
    if offset_unit == 0 {
        return Err(LayoutError::InvalidSpec {
            field: "offset_unit",
            reason: "must be nonzero",
        });
    }
    if data_alignment == 1 && offset_unit == 1 {
        return Ok(min_pos);
    }
    let g = gcd_u64(data_alignment, offset_unit);
    if !target_rem.is_multiple_of(g) {
        return Err(LayoutError::InvalidSpec {
            field: "data_alignment",
            reason: "data_alignment and offset_unit are unsatisfiable for offset_base",
        });
    }
    let a_prime = data_alignment / g;
    let u_prime = offset_unit / g;
    let r_prime = target_rem / g;

    let k_min = min_pos.div_ceil(data_alignment);
    let k = if u_prime == 1 {
        k_min
    } else {
        let inv = mod_inverse_u64(a_prime, u_prime);
        let k_rem = ((u128::from(r_prime) * u128::from(inv)) % u128::from(u_prime)) as u64;
        let cur_rem = k_min % u_prime;
        let delta_k = if k_rem >= cur_rem {
            k_rem - cur_rem
        } else {
            u_prime - (cur_rem - k_rem)
        };
        k_min.checked_add(delta_k).ok_or(LayoutError::Overflow {
            what: "offset_unit_alignment",
        })?
    };

    k.checked_mul(data_alignment).ok_or(LayoutError::Overflow {
        what: "data_alignment",
    })
}

/// Align `cursor` upward to satisfy both `data_alignment` (absolute) and
/// `(cursor - base) % offset_unit == 0` with `cursor >= base`.
pub(crate) fn align_payload_offset(
    cursor: u64,
    base: u64,
    data_alignment: usize,
    offset_unit: u64,
) -> Result<u64, LayoutError> {
    let min_pos = cursor.max(base);
    let target_rem = if offset_unit <= 1 {
        0
    } else {
        base % offset_unit
    };
    align_joint_congruence(min_pos, data_alignment as u64, offset_unit, target_rem)
}

/// Push `value` onto `vec`, reserving fallibly before growing capacity.
pub(crate) fn try_push<T>(vec: &mut Vec<T>, value: T) -> Result<(), LayoutError> {
    if vec.len() == vec.capacity() {
        vec.try_reserve(1)
            .map_err(|_| LayoutError::AllocationFailed {
                requested: vec.len().saturating_add(1),
            })?;
    }
    vec.push(value);
    Ok(())
}

/// Structural and validation errors returned by declarative layout parsers and writers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// A static or caller-supplied spec parameter is invalid.
    InvalidSpec {
        /// Name of the invalid spec field.
        field: &'static str,
        /// Human-readable reason the parameter was rejected.
        reason: &'static str,
    },
    /// The input slice ended before a required table, record, array, or chunk header.
    Truncated {
        /// Byte offset where the read began.
        offset: usize,
        /// Number of bytes required.
        needed: usize,
        /// Number of bytes actually available from `offset`.
        available: usize,
    },
    /// Checked arithmetic overflowed while computing an extent, offset, or alignment.
    Overflow {
        /// Label identifying the overflowing computation.
        what: &'static str,
    },
    /// A derived payload or chunk range escaped the supplied input slice or carrier length.
    OutOfBounds {
        /// Zero-based entry or chunk index.
        index: usize,
        /// Resolved byte offset.
        offset: u64,
        /// Resolved byte size.
        size: u64,
        /// Length of the supplied input slice or carrier.
        data_len: u64,
    },
    /// The input exceeded the spec's configured maximum entry or chunk limit.
    MaxEntriesExceeded {
        /// Maximum entries or chunks permitted by the spec.
        max: usize,
    },
    /// Offsets decreased when monotonic non-decreasing order was required.
    NonMonotonic {
        /// Zero-based index of the decreasing offset.
        index: usize,
        /// Previous resolved byte offset.
        previous: u64,
        /// Current resolved byte offset.
        current: u64,
    },
    /// A chunk stream step failed to strictly advance the cursor.
    ZeroAdvance {
        /// Zero-based chunk index.
        index: usize,
        /// Cursor byte offset where zero advance occurred.
        offset: usize,
    },
    /// A header-inclusive chunk declared a size smaller than `header_size`.
    SizeSmallerThanHeader {
        /// Zero-based chunk index.
        index: usize,
        /// Byte offset of the chunk header.
        offset: usize,
        /// Declared inclusive chunk size.
        declared: u64,
        /// Configured chunk header size.
        header_size: usize,
    },
    /// Trailing bytes remained when exact EOF closure was required.
    TrailingBytes {
        /// Cursor byte offset where scanning stopped.
        offset: usize,
        /// Number of unconsumed trailing bytes.
        remaining: usize,
    },
    /// Applying `count_adjust` to `count` produced a negative or unrepresentable count.
    InvalidCount {
        /// Unadjusted caller-supplied count.
        count: usize,
        /// Signed adjustment that failed.
        adjust: i32,
    },
    /// An entry name field failed its configured encoding or capacity validation.
    InvalidName {
        /// Zero-based entry index.
        index: usize,
    },
    /// Deriving table entry count from the first entry's offset failed.
    InvalidTableEnd {
        /// Resolved first-entry byte offset.
        first_offset: u64,
        /// Configured table start offset.
        table_offset: usize,
        /// Configured record stride.
        stride: usize,
    },
    /// Reserving output storage failed.
    AllocationFailed {
        /// Number of elements requested.
        requested: usize,
    },
    /// An encoded integer value exceeded the target [`IntWidth`] maximum.
    ValueOutOfRange {
        /// Value that could not be encoded.
        value: u64,
        /// Maximum representable value for the target integer width.
        max: u64,
    },
    /// A required magic marker was not found at the expected byte offset.
    MissingMarker {
        /// Byte offset where the marker was expected.
        offset: usize,
    },
    /// The input contained fewer entries than the spec's configured minimum.
    TooFewEntries {
        /// Number of entries actually found.
        found: usize,
        /// Minimum number of entries required by the spec.
        min: usize,
    },
    /// A caller-supplied writer input violated the target layout spec.
    InvalidInput {
        /// Zero-based entry or chunk index associated with the failure.
        index: usize,
        /// Human-readable reason the input was rejected.
        reason: &'static str,
    },
    /// A replacement or payload length differed from its required extent.
    SizeMismatch {
        /// Zero-based entry or edit index.
        index: usize,
        /// Expected byte length.
        expected: u64,
        /// Actual supplied byte length.
        actual: u64,
    },
    /// An extent overlapped a preceding extent.
    Overlap {
        /// Original index of the preceding extent.
        previous_index: usize,
        /// Checked exclusive end of the preceding extent.
        previous_end: u64,
        /// Original index of the overlapping extent.
        index: usize,
        /// Start of the overlapping extent.
        start: u64,
    },
    /// A contiguous run did not begin or continue at its required position.
    Discontiguous {
        /// Original index of the extent that broke the run.
        index: usize,
        /// Required start offset for this extent.
        expected: u64,
        /// Actual start offset.
        start: u64,
    },
    /// A tiled or terminal layout ended at a different boundary than required.
    TerminalMismatch {
        /// Required exclusive terminal boundary.
        expected: u64,
        /// Actual end or terminal boundary.
        actual: u64,
    },
    /// A value violated a required byte alignment.
    Unaligned {
        /// Zero-based entry index.
        index: usize,
        /// Unaligned value.
        value: u64,
        /// Required alignment in bytes.
        alignment: u64,
    },
    /// A required positive value was zero.
    ZeroValue {
        /// Zero-based entry index.
        index: usize,
        /// Label identifying the zero field.
        what: &'static str,
    },
    /// An underlying [`formatkit_core::Error`].
    Core(CoreError),
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec { field, reason } => {
                write!(f, "invalid layout spec field `{field}`: {reason}")
            }
            Self::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "truncated input at offset {offset}: needed {needed} bytes, {available} available"
            ),
            Self::Overflow { what } => write!(f, "arithmetic overflow computing {what}"),
            Self::OutOfBounds {
                index,
                offset,
                size,
                data_len,
            } => write!(
                f,
                "entry {index} range [{offset}..+{size}] exceeds data length {data_len}"
            ),
            Self::MaxEntriesExceeded { max } => {
                write!(f, "entry count exceeded configured maximum of {max}")
            }
            Self::NonMonotonic {
                index,
                previous,
                current,
            } => write!(
                f,
                "non-monotonic offset at entry {index}: {current} < {previous}"
            ),
            Self::ZeroAdvance { index, offset } => {
                write!(f, "chunk {index} at offset {offset} did not advance cursor")
            }
            Self::SizeSmallerThanHeader {
                index,
                offset,
                declared,
                header_size,
            } => write!(
                f,
                "chunk {index} at offset {offset} declared size {declared} < header size {header_size}"
            ),
            Self::TrailingBytes { offset, remaining } => {
                write!(f, "{remaining} trailing bytes remaining at offset {offset}")
            }
            Self::InvalidCount { count, adjust } => {
                write!(f, "invalid adjusted count: {count} + ({adjust})")
            }
            Self::InvalidName { index } => {
                write!(f, "invalid entry name at index {index}")
            }
            Self::InvalidTableEnd {
                first_offset,
                table_offset,
                stride,
            } => write!(
                f,
                "cannot derive record count from first offset {first_offset} with table_offset={table_offset}, stride={stride}"
            ),
            Self::AllocationFailed { requested } => {
                write!(f, "failed to reserve memory for {requested} entries")
            }
            Self::ValueOutOfRange { value, max } => {
                write!(f, "value {value} exceeds maximum representable value {max}")
            }
            Self::MissingMarker { offset } => {
                write!(f, "missing required marker at offset {offset}")
            }
            Self::TooFewEntries { found, min } => {
                write!(
                    f,
                    "found {found} entries, fewer than required minimum of {min}"
                )
            }
            Self::InvalidInput { index, reason } => {
                write!(f, "invalid writer input at index {index}: {reason}")
            }
            Self::SizeMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "size mismatch at index {index}: expected {expected} bytes, got {actual}"
            ),
            Self::Overlap {
                previous_index,
                previous_end,
                index,
                start,
            } => write!(
                f,
                "extent {index} starting at {start} overlaps extent {previous_index} ending at {previous_end}"
            ),
            Self::Discontiguous {
                index,
                expected,
                start,
            } => write!(
                f,
                "discontiguous extent {index}: expected start {expected}, got {start}"
            ),
            Self::TerminalMismatch { expected, actual } => {
                write!(f, "terminal boundary mismatch: expected {expected}, got {actual}")
            }
            Self::Unaligned {
                index,
                value,
                alignment,
            } => write!(
                f,
                "unaligned value {value} at index {index}: must be a multiple of {alignment}"
            ),
            Self::ZeroValue { index, what } => {
                write!(f, "{what} at index {index} must be nonzero")
            }
            Self::Core(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl core::error::Error for LayoutError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Core(err) => Some(err),
            _ => None,
        }
    }
}

impl From<CoreError> for LayoutError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Truncated {
                offset,
                needed,
                available,
            } => Self::Truncated {
                offset,
                needed,
                available,
            },
            other => Self::Core(other),
        }
    }
}

impl From<LayoutError> for CoreError {
    fn from(error: LayoutError) -> Self {
        match error {
            LayoutError::Core(err) => err,
            LayoutError::Truncated {
                offset,
                needed,
                available,
            } => Self::Truncated {
                offset,
                needed,
                available,
            },
            LayoutError::TrailingBytes { remaining, .. } => Self::Trailing(remaining),
            LayoutError::MaxEntriesExceeded { max } => Self::ResourceLimit {
                resource: "layout entries",
                requested: (max as u64).saturating_add(1),
                limit: max as u64,
            },
            LayoutError::AllocationFailed { requested } => Self::ResourceLimit {
                resource: "layout allocation",
                requested: requested as u64,
                limit: 0,
            },
            LayoutError::ValueOutOfRange { value, .. } => Self::InvalidField {
                what: "layout integer",
                value,
            },
            other => Self::Malformed(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_field_spec_reads_and_writes_all_widths_and_rejects_out_of_range() {
        let mut buf = [0u8; 16];

        IntFieldSpec::u8(0).write(&mut buf, 0xAB).unwrap();
        assert_eq!(IntFieldSpec::u8(0).read(&buf).unwrap(), 0xAB);
        assert_eq!(
            IntFieldSpec::u8(0).write(&mut buf, 0x100),
            Err(LayoutError::ValueOutOfRange {
                value: 0x100,
                max: 0xFF
            })
        );

        IntFieldSpec::u16_le(1).write(&mut buf, 0x1234).unwrap();
        assert_eq!(IntFieldSpec::u16_le(1).read(&buf).unwrap(), 0x1234);
        IntFieldSpec::u16_be(1).write(&mut buf, 0x1234).unwrap();
        assert_eq!(IntFieldSpec::u16_be(1).read(&buf).unwrap(), 0x1234);

        IntFieldSpec::u24_le(3)
            .write(&mut buf, 0x00AB_CDEF)
            .unwrap();
        assert_eq!(IntFieldSpec::u24_le(3).read(&buf).unwrap(), 0x00AB_CDEF);
        IntFieldSpec::u24_be(3)
            .write(&mut buf, 0x00AB_CDEF)
            .unwrap();
        assert_eq!(IntFieldSpec::u24_be(3).read(&buf).unwrap(), 0x00AB_CDEF);
        assert_eq!(
            IntFieldSpec::u24_le(3).write(&mut buf, 0x0100_0000),
            Err(LayoutError::ValueOutOfRange {
                value: 0x0100_0000,
                max: 0x00FF_FFFF
            })
        );

        IntFieldSpec::u32_le(4)
            .write(&mut buf, 0xDEAD_BEEF)
            .unwrap();
        assert_eq!(IntFieldSpec::u32_le(4).read(&buf).unwrap(), 0xDEAD_BEEF);
        IntFieldSpec::u32_be(4)
            .write(&mut buf, 0xDEAD_BEEF)
            .unwrap();
        assert_eq!(IntFieldSpec::u32_be(4).read(&buf).unwrap(), 0xDEAD_BEEF);

        IntFieldSpec::u64_le(8)
            .write(&mut buf, 0x0123_4567_89AB_CDEF)
            .unwrap();
        assert_eq!(
            IntFieldSpec::u64_le(8).read(&buf).unwrap(),
            0x0123_4567_89AB_CDEF
        );
        IntFieldSpec::u64_be(8)
            .write(&mut buf, 0x0123_4567_89AB_CDEF)
            .unwrap();
        assert_eq!(
            IntFieldSpec::u64_be(8).read(&buf).unwrap(),
            0x0123_4567_89AB_CDEF
        );
    }

    #[test]
    fn int_field_spec_masked_read_modify_write_preserves_unmasked_bits() {
        // High 4-bit flags + 28-bit size in one u32le
        let size_field = IntFieldSpec::u32_le(0).masked(0, 0x0FFF_FFFF);
        let flag_field = IntFieldSpec::u32_le(0).masked(28, 0x0F);

        let mut word = 0xA000_0000u32.to_le_bytes();
        size_field.write(&mut word, 0x0123_4567).unwrap();
        assert_eq!(u32::from_le_bytes(word), 0xA123_4567);
        assert_eq!(size_field.read(&word).unwrap(), 0x0123_4567);
        assert_eq!(flag_field.read(&word).unwrap(), 0x0A);

        // Update flags without clobbering size
        flag_field.write(&mut word, 0x05).unwrap();
        assert_eq!(u32::from_le_bytes(word), 0x5123_4567);
        assert_eq!(size_field.read(&word).unwrap(), 0x0123_4567);
        assert_eq!(flag_field.read(&word).unwrap(), 0x05);

        // Packed 20-bit offset + 12-bit sector count in one u32le
        let off_field = IntFieldSpec::u32_le(0).masked(0, 0x000F_FFFF);
        let cnt_field = IntFieldSpec::u32_le(0).masked(20, 0x0FFF);
        let mut packed = [0u8; 4];
        off_field.write(&mut packed, 0x000A_BCDE).unwrap();
        cnt_field.write(&mut packed, 0x0321).unwrap();
        assert_eq!(off_field.read(&packed).unwrap(), 0x000A_BCDE);
        assert_eq!(cnt_field.read(&packed).unwrap(), 0x0321);

        // Reject values exceeding bit_mask or width
        assert_eq!(
            size_field.write(&mut word, 0x1000_0000),
            Err(LayoutError::ValueOutOfRange {
                value: 0x1000_0000,
                max: 0x0FFF_FFFF,
            })
        );
        assert_eq!(
            cnt_field.write(&mut packed, 0x1000),
            Err(LayoutError::ValueOutOfRange {
                value: 0x1000,
                max: 0x0FFF,
            })
        );

        // Reject invalid shift or zero mask
        assert!(matches!(
            IntFieldSpec::u32_le(0).masked(32, 1).read(&packed),
            Err(LayoutError::InvalidSpec {
                field: "bit_shift",
                ..
            })
        ));
        assert!(matches!(
            IntFieldSpec::u32_le(0).masked(0, 0).read(&packed),
            Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                ..
            })
        ));
    }

    #[test]
    fn offset_base_subtract_base_round_trips_and_rejects_underflow() {
        let base = OffsetBase::SubtractBase(0x0800_0000);
        assert_eq!(base.apply(0x0800_0040, 0, 0, 0).unwrap(), 0x40);
        assert_eq!(
            base.apply(0x07FF_FFFF, 0, 0, 0),
            Err(LayoutError::Overflow {
                what: "offset_subtract_base"
            })
        );
        let (phys, raw) = base.align_and_encode(0x31, 0, 0, 0, 4, 1).unwrap();
        assert_eq!(phys, 0x34);
        assert_eq!(raw, 0x0800_0034);
        assert_eq!(base.apply(raw, 0, 0, 0).unwrap(), phys);
    }

    #[test]
    fn offset_base_table_start_and_table_end_plus_round_trip_and_overflow() {
        let ts = OffsetBase::TableStart;
        assert_eq!(ts.apply(0x20, 0x100, 0x140, 0x100).unwrap(), 0x120);
        let (phys, raw) = ts
            .align_and_encode(0x142, 0x100, 0x140, 0x100, 4, 2)
            .unwrap();
        assert_eq!(phys, 0x144);
        assert_eq!(raw, 0x22);
        assert_eq!(ts.apply(raw * 2, 0x100, 0x140, 0x100).unwrap(), phys);
        assert_eq!(
            ts.apply(u64::MAX, 1, 0, 0),
            Err(LayoutError::Overflow { what: "offset" })
        );

        let tep = OffsetBase::TableEndPlus(16);
        assert_eq!(tep.apply(8, 0x10, 0x40, 0x10).unwrap(), 0x58);
        let (phys2, raw2) = tep.align_and_encode(0x40, 0x10, 0x40, 0x10, 1, 1).unwrap();
        assert_eq!(phys2, 0x50);
        assert_eq!(raw2, 0);
        assert_eq!(tep.apply(raw2, 0x10, 0x40, 0x10).unwrap(), phys2);
        assert_eq!(
            OffsetBase::TableEndPlus(u64::MAX).apply(0, 0, 1, 0),
            Err(LayoutError::Overflow { what: "offset" })
        );
    }

    #[test]
    fn from_core_error_preserves_detail() {
        let core_err = CoreError::BadMagic {
            offset: 4,
            expected: 0x1122_3344,
            found: 0x5566_7788,
        };
        let layout_err = LayoutError::from(core_err.clone());
        assert_eq!(layout_err, LayoutError::Core(core_err));
    }

    #[test]
    fn int_field_spec_rejects_disjoint_mask_and_shift() {
        let buf = [0xFFu8; 4];
        assert!(matches!(
            IntFieldSpec::u8(0).masked(4, 0xF0).read(&buf),
            Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                ..
            })
        ));
        assert!(matches!(
            IntFieldSpec::u16_le(0).masked(12, 0xFFF0).read(&buf),
            Err(LayoutError::InvalidSpec {
                field: "bit_mask",
                ..
            })
        ));
        assert_eq!(
            IntFieldSpec::u8(0).masked(4, 0x0F).read(&buf).unwrap(),
            0x0F
        );
    }

    #[test]
    fn joint_alignment_satisfiable_and_unsatisfiable_cases() {
        // Satisfiable: data_alignment=16, offset_unit=4, base=4 -> pos=16, (16-4)%4==0
        let pos = align_payload_offset(1, 4, 16, 4).unwrap();
        assert_eq!(pos, 16);
        assert_eq!(pos % 16, 0);
        assert_eq!((pos - 4) % 4, 0);

        // Satisfiable: data_alignment=16, offset_unit=4, base=0
        let pos0 = align_payload_offset(5, 0, 16, 4).unwrap();
        assert_eq!(pos0, 16);

        // Satisfiable non-trivial CRT: data_alignment=16, offset_unit=12, base=4
        // gcd(16, 12)=4, base%4==0; solutions: 16 (16-4=12), 64 (64-4=60), ...
        let pos_crt1 = align_payload_offset(1, 4, 16, 12).unwrap();
        assert_eq!(pos_crt1, 16);
        let pos_crt2 = align_payload_offset(17, 4, 16, 12).unwrap();
        assert_eq!(pos_crt2, 64);
        assert_eq!(pos_crt2 % 16, 0);
        assert_eq!((pos_crt2 - 4) % 12, 0);

        // Unsatisfiable: data_alignment=16, offset_unit=4, base=2 (2 % gcd(16,4) != 0)
        assert!(matches!(
            align_payload_offset(1, 2, 16, 4),
            Err(LayoutError::InvalidSpec {
                field: "data_alignment",
                ..
            })
        ));

        // SubtractBase satisfiable: sub=4, data_alignment=16, offset_unit=12 -> pos=32 (32+4=36)
        let (phys, raw) = OffsetBase::SubtractBase(4)
            .align_and_encode(1, 0, 0, 0, 16, 12)
            .unwrap();
        assert_eq!(phys, 32);
        assert_eq!(phys % 16, 0);
        assert_eq!(raw, 3);
        assert_eq!(
            OffsetBase::SubtractBase(4)
                .apply(raw * 12, 0, 0, 0)
                .unwrap(),
            phys
        );

        // SubtractBase unsatisfiable: sub=2, data_alignment=16, offset_unit=4
        assert!(matches!(
            OffsetBase::SubtractBase(2).align_and_encode(1, 0, 0, 0, 16, 4),
            Err(LayoutError::InvalidSpec {
                field: "data_alignment",
                ..
            })
        ));
    }

    #[test]
    fn pack_policy_const_builders() {
        const POLICY: PackPolicy = PackPolicy::TIGHT
            .with_data_alignment(16)
            .with_pad_byte(0xAA)
            .with_record_fill_byte(0xBB)
            .with_pad_final_entry(true)
            .with_prefix_fill_byte(0xCC);
        const {
            assert!(POLICY.data_alignment == 16);
            assert!(POLICY.pad_byte == 0xAA);
            assert!(POLICY.record_fill_byte == 0xBB);
            assert!(POLICY.pad_final_entry);
            assert!(POLICY.prefix_fill_byte == 0xCC);
        }
    }

    #[test]
    fn int_field_spec_signed_read_and_write_all_widths_and_masked() {
        let mut buf = [0u8; 16];

        // U8 signed range: -128..=127
        let s8 = IntFieldSpec::u8(0);
        s8.write_i64(&mut buf, -128).unwrap();
        assert_eq!(buf[0], 0x80);
        assert_eq!(s8.read_i64(&buf).unwrap(), -128);
        s8.write_i64(&mut buf, 127).unwrap();
        assert_eq!(s8.read_i64(&buf).unwrap(), 127);
        assert!(s8.write_i64(&mut buf, -129).is_err());
        assert!(s8.write_i64(&mut buf, 128).is_err());

        // U16 signed range: -32768..=32767
        let s16 = IntFieldSpec::u16_be(1);
        s16.write_i64(&mut buf, -1234).unwrap();
        assert_eq!(s16.read_i64(&buf).unwrap(), -1234);
        assert!(s16.write_i64(&mut buf, -32769).is_err());
        assert!(s16.write_i64(&mut buf, 32768).is_err());

        // U24 signed range: -8_388_608..=8_388_607
        let s24_le = IntFieldSpec::u24_le(3);
        s24_le.write_i64(&mut buf, -8_388_608).unwrap();
        assert_eq!(&buf[3..6], &[0x00, 0x00, 0x80]);
        assert_eq!(s24_le.read_i64(&buf).unwrap(), -8_388_608);
        s24_le.write_i64(&mut buf, -1).unwrap();
        assert_eq!(&buf[3..6], &[0xFF, 0xFF, 0xFF]);
        assert_eq!(s24_le.read_i64(&buf).unwrap(), -1);
        let s24_be = IntFieldSpec::u24_be(3);
        s24_be.write_i64(&mut buf, 8_388_607).unwrap();
        assert_eq!(&buf[3..6], &[0x7F, 0xFF, 0xFF]);
        assert_eq!(s24_be.read_i64(&buf).unwrap(), 8_388_607);
        assert!(s24_le.write_i64(&mut buf, -8_388_609).is_err());
        assert!(s24_le.write_i64(&mut buf, 8_388_608).is_err());

        // U32 signed range
        let s32 = IntFieldSpec::u32_le(4);
        s32.write_i64(&mut buf, i32::MIN as i64).unwrap();
        assert_eq!(s32.read_i64(&buf).unwrap(), i32::MIN as i64);
        assert!(s32.write_i64(&mut buf, i32::MIN as i64 - 1).is_err());
        assert!(s32.write_i64(&mut buf, i32::MAX as i64 + 1).is_err());

        // U64 signed range
        let s64 = IntFieldSpec::u64_be(8);
        s64.write_i64(&mut buf, i64::MIN).unwrap();
        assert_eq!(s64.read_i64(&buf).unwrap(), i64::MIN);
        s64.write_i64(&mut buf, i64::MAX).unwrap();
        assert_eq!(s64.read_i64(&buf).unwrap(), i64::MAX);

        // Masked 12-bit signed field preserves unmasked bits
        let mut word = 0xA000_000Fu32.to_le_bytes();
        let s12 = IntFieldSpec::u32_le(0).masked(4, 0x0FFF);
        s12.write_i64(&mut word, -2048).unwrap();
        assert_eq!(u32::from_le_bytes(word), 0xA000_800F);
        assert_eq!(s12.read_i64(&word).unwrap(), -2048);
        assert!(s12.write_i64(&mut word, -2049).is_err());
        assert!(s12.write_i64(&mut word, 2048).is_err());
    }

    #[test]
    fn packed_bcd_round_trips_both_endians_and_validates_digits() {
        assert_eq!(decode_packed_bcd(&[], Endian::Big).unwrap(), 0);
        assert_eq!(decode_packed_bcd(&[0x12, 0x34], Endian::Big).unwrap(), 1234);
        assert_eq!(
            decode_packed_bcd(&[0x34, 0x12], Endian::Little).unwrap(),
            1234
        );

        let mut be = [0u8; 3];
        encode_packed_bcd(98_765, &mut be, Endian::Big).unwrap();
        assert_eq!(be, [0x09, 0x87, 0x65]);
        assert_eq!(decode_packed_bcd(&be, Endian::Big).unwrap(), 98_765);

        let mut le = [0u8; 3];
        encode_packed_bcd(98_765, &mut le, Endian::Little).unwrap();
        assert_eq!(le, [0x65, 0x87, 0x09]);
        assert_eq!(decode_packed_bcd(&le, Endian::Little).unwrap(), 98_765);

        // Reject invalid BCD nibbles (0xA..=0xF)
        assert_eq!(
            decode_packed_bcd(&[0x12, 0x3A], Endian::Big),
            Err(LayoutError::InvalidInput {
                index: 1,
                reason: "invalid packed BCD digit",
            })
        );
        assert_eq!(
            decode_packed_bcd(&[0xF0, 0x12], Endian::Little),
            Err(LayoutError::InvalidInput {
                index: 0,
                reason: "invalid packed BCD digit",
            })
        );

        // Reject value out of range without mutating output buffer
        let mut small = [0xAA; 2];
        assert_eq!(
            encode_packed_bcd(10_000, &mut small, Endian::Big),
            Err(LayoutError::ValueOutOfRange {
                value: 10_000,
                max: 9_999,
            })
        );
        assert_eq!(small, [0xAA; 2]);

        // Reject u64 overflow on decode
        let huge = [0x99u8; 10];
        assert_eq!(
            decode_packed_bcd(&huge, Endian::Big),
            Err(LayoutError::Overflow { what: "packed_bcd" })
        );

        // u64::MAX round-trips in 10 bytes
        let mut max_buf = [0u8; 10];
        encode_packed_bcd(u64::MAX, &mut max_buf, Endian::Big).unwrap();
        assert_eq!(decode_packed_bcd(&max_buf, Endian::Big).unwrap(), u64::MAX);
    }

    #[test]
    fn fixed_point_spec_decodes_and_encodes_common_q_formats() {
        // Signed Q4.12 (16-bit LE)
        let fx16 = FixedPointSpec::new(16, 12, true, Endian::Little);
        assert_eq!(fx16.byte_len(), Some(2));
        let mut buf2 = [0u8; 2];
        fx16.encode_f64(1.5, &mut buf2).unwrap();
        assert_eq!(buf2, 0x1800u16.to_le_bytes());
        assert_eq!(fx16.decode_f64(&buf2).unwrap(), 1.5);

        fx16.encode_f64(-1.0, &mut buf2).unwrap();
        assert_eq!(buf2, (-4096i16).to_le_bytes());
        assert_eq!(fx16.decode_f64(&buf2).unwrap(), -1.0);

        // Signed Q1.19.12 (32-bit LE)
        let fx32 = FixedPointSpec::new(32, 12, true, Endian::Little);
        assert_eq!(fx32.byte_len(), Some(4));
        let mut buf4 = [0u8; 4];
        fx32.encode_f64(-2.25, &mut buf4).unwrap();
        assert_eq!(buf4, (-9216i32).to_le_bytes());
        assert_eq!(fx32.decode_f64(&buf4).unwrap(), -2.25);

        // Unsigned Q8.8 (16-bit BE)
        let uq8_8 = FixedPointSpec::new(16, 8, false, Endian::Big);
        uq8_8.encode_f64(3.5, &mut buf2).unwrap();
        assert_eq!(buf2, [0x03, 0x80]);
        assert_eq!(uq8_8.decode_f64(&buf2).unwrap(), 3.5);
        assert!(uq8_8.encode_f64(-0.1, &mut buf2).is_err());

        // Reject NaN, Inf, out-of-range, and invalid spec parameters
        assert!(fx16.encode_f64(f64::NAN, &mut buf2).is_err());
        assert!(fx16.encode_f64(f64::INFINITY, &mut buf2).is_err());
        assert!(fx16.encode_f64(8.0, &mut buf2).is_err());
        assert!(FixedPointSpec::new(12, 4, true, Endian::Little)
            .decode_f64(&buf2)
            .is_err());
        assert!(FixedPointSpec::new(16, 17, true, Endian::Little)
            .decode_f64(&buf2)
            .is_err());
    }
}
