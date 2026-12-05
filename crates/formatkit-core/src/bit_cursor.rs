//! Allocation-free cursors for contiguous byte-wise bitstreams.

use crate::prelude::*;

/// A byte-loaded, least-significant-bit-first cursor.
///
/// Reads are checked and transactional on exhaustion. Widths through 32 bits
/// are supported, including zero. The accumulator keeps scalar reads fast
/// across byte boundaries without allocation or dynamic dispatch.
#[derive(Debug, Clone)]
pub struct LsbBitCursor<'a> {
    bytes: &'a [u8],
    next_byte: usize,
    accumulator: u64,
    buffered_bits: u32,
    consumed_bits: u64,
}

impl<'a> LsbBitCursor<'a> {
    /// Start at bit zero of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            next_byte: 0,
            accumulator: 0,
            buffered_bits: 0,
            consumed_bits: 0,
        }
    }

    /// Start at bit offset `bit_pos` within `bytes`.
    ///
    /// Returns `None` if `bit_pos` exceeds the total bit length of `bytes`.
    #[must_use]
    pub fn at_bit(bytes: &'a [u8], bit_pos: u64) -> Option<Self> {
        let total_bits = (bytes.len() as u64).checked_mul(8)?;
        if bit_pos > total_bits {
            return None;
        }
        let byte_index = usize::try_from(bit_pos / 8).ok()?;
        let bit_offset = (bit_pos % 8) as u32;
        if bit_offset == 0 {
            Some(Self {
                bytes,
                next_byte: byte_index,
                accumulator: 0,
                buffered_bits: 0,
                consumed_bits: bit_pos,
            })
        } else {
            let byte = bytes[byte_index];
            Some(Self {
                bytes,
                next_byte: byte_index + 1,
                accumulator: u64::from(byte >> bit_offset),
                buffered_bits: 8 - bit_offset,
                consumed_bits: bit_pos,
            })
        }
    }

    /// Read `width` bits LSB first. Returns `None` without changing the cursor
    /// when `width > 32` or the complete value is unavailable.
    pub fn read(&mut self, width: u32) -> Option<u32> {
        if width > 32 || u64::from(width) > self.remaining_bits() {
            return None;
        }
        while self.buffered_bits < width {
            let byte = self.bytes[self.next_byte];
            self.next_byte += 1;
            self.accumulator |= u64::from(byte) << self.buffered_bits;
            self.buffered_bits += 8;
        }
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        let value = (self.accumulator & mask) as u32;
        self.accumulator >>= width;
        self.buffered_bits -= width;
        self.consumed_bits += u64::from(width);
        Some(value)
    }

    /// Read `width` bits LSB first, returning a typed error on invalid width or exhaustion.
    ///
    /// Transactional: on error, the cursor position is unchanged.
    pub fn read_checked(&mut self, width: u32) -> crate::Result<u32> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        self.read(width).ok_or_else(|| {
            let offset = (self.consumed_bits / 8) as usize;
            let needed = ((self.consumed_bits % 8) + u64::from(width)).div_ceil(8) as usize;
            let available = self.bytes.len().saturating_sub(offset);
            crate::Error::Truncated {
                offset,
                needed,
                available,
            }
        })
    }

    /// Read a single bit (`false` = `0`, `true` = `1`), or `None` if exhausted.
    pub fn read_bit(&mut self) -> Option<bool> {
        self.read(1).map(|bit| bit != 0)
    }

    /// Read an Elias gamma-coded positive integer (`>= 1`) with the given prefix polarity.
    ///
    /// Transactional: returns `None` without changing the cursor if the stream
    /// is exhausted or the leading prefix run is `>= 32` (overflowing `u32`).
    pub fn read_elias_gamma(&mut self, polarity: EliasPolarity) -> Option<u32> {
        let saved = self.clone();
        let prefix_bit = matches!(polarity, EliasPolarity::OnePrefix);
        let mut prefix_len = 0u32;
        loop {
            match self.read_bit() {
                Some(bit) if bit == prefix_bit => {
                    prefix_len += 1;
                    if prefix_len >= 32 {
                        *self = saved;
                        return None;
                    }
                }
                Some(_) => break,
                None => {
                    *self = saved;
                    return None;
                }
            }
        }
        let Some(suffix) = self.read(prefix_len) else {
            *self = saved;
            return None;
        };
        Some((1u32 << prefix_len) | suffix)
    }

    /// Number of bits consumed, including explicit alignment skips.
    #[must_use]
    pub const fn position_bits(&self) -> u64 {
        self.consumed_bits
    }

    /// Number of bits still available from the current position.
    #[must_use]
    pub fn remaining_bits(&self) -> u64 {
        (self.bytes.len() as u64)
            .saturating_mul(8)
            .saturating_sub(self.consumed_bits)
    }

    /// Discard the remainder of the current byte. Scalar reads load only as
    /// many bytes as needed, so fewer than eight bits are discarded.
    pub fn align_to_byte(&mut self) {
        self.consumed_bits += u64::from(self.buffered_bits);
        self.accumulator = 0;
        self.buffered_bits = 0;
    }

    /// Read an exact byte slice at an aligned cursor and advance past it.
    /// Returns `None` without changing the cursor when unaligned, overflowing,
    /// or exhausted.
    pub fn read_aligned_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        if self.buffered_bits != 0 {
            return None;
        }
        let end = self.next_byte.checked_add(length)?;
        let bytes = self.bytes.get(self.next_byte..end)?;
        let added_bits = u64::try_from(length).ok()?.checked_mul(8)?;
        self.next_byte = end;
        self.consumed_bits = self.consumed_bits.checked_add(added_bits)?;
        Some(bytes)
    }

    /// Byte extent touched by scalar reads or consumed by aligned reads. A
    /// partially consumed final byte counts in full.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.next_byte
    }
}

/// A byte-loaded, most-significant-bit-first cursor.
///
/// Mirror of [`LsbBitCursor`]: reads are checked and transactional on
/// exhaustion, supporting widths `0..=32` without allocation or dynamic
/// dispatch.
#[derive(Debug, Clone)]
pub struct MsbBitCursor<'a> {
    bytes: &'a [u8],
    next_byte: usize,
    accumulator: u64,
    buffered_bits: u32,
    consumed_bits: u64,
}

impl<'a> MsbBitCursor<'a> {
    /// Start at bit zero (most significant bit of byte zero) of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            next_byte: 0,
            accumulator: 0,
            buffered_bits: 0,
            consumed_bits: 0,
        }
    }

    /// Start at bit offset `bit_pos` within `bytes` (bit 0 is the MSB of byte 0).
    ///
    /// Returns `None` if `bit_pos` exceeds the total bit length of `bytes`.
    #[must_use]
    pub fn at_bit(bytes: &'a [u8], bit_pos: u64) -> Option<Self> {
        let total_bits = (bytes.len() as u64).checked_mul(8)?;
        if bit_pos > total_bits {
            return None;
        }
        let byte_index = usize::try_from(bit_pos / 8).ok()?;
        let bit_offset = (bit_pos % 8) as u32;
        if bit_offset == 0 {
            Some(Self {
                bytes,
                next_byte: byte_index,
                accumulator: 0,
                buffered_bits: 0,
                consumed_bits: bit_pos,
            })
        } else {
            let rem = 8 - bit_offset;
            let byte = bytes[byte_index];
            Some(Self {
                bytes,
                next_byte: byte_index + 1,
                accumulator: u64::from(byte) & ((1u64 << rem) - 1),
                buffered_bits: rem,
                consumed_bits: bit_pos,
            })
        }
    }

    /// Read `width` bits MSB first. Returns `None` without changing the cursor
    /// when `width > 32` or the complete value is unavailable.
    pub fn read(&mut self, width: u32) -> Option<u32> {
        if width > 32 || u64::from(width) > self.remaining_bits() {
            return None;
        }
        if width == 0 {
            return Some(0);
        }
        while self.buffered_bits < width {
            let byte = self.bytes[self.next_byte];
            self.next_byte += 1;
            self.accumulator = (self.accumulator << 8) | u64::from(byte);
            self.buffered_bits += 8;
        }
        let remaining = self.buffered_bits - width;
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        let value = ((self.accumulator >> remaining) & mask) as u32;
        self.buffered_bits = remaining;
        self.accumulator &= if remaining == 0 {
            0
        } else {
            (1u64 << remaining) - 1
        };
        self.consumed_bits += u64::from(width);
        Some(value)
    }

    /// Read `width` bits MSB first, returning a typed error on invalid width or exhaustion.
    ///
    /// Transactional: on error, the cursor position is unchanged.
    pub fn read_checked(&mut self, width: u32) -> crate::Result<u32> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        self.read(width).ok_or_else(|| {
            let offset = (self.consumed_bits / 8) as usize;
            let needed = ((self.consumed_bits % 8) + u64::from(width)).div_ceil(8) as usize;
            let available = self.bytes.len().saturating_sub(offset);
            crate::Error::Truncated {
                offset,
                needed,
                available,
            }
        })
    }

    /// Read a single bit (`false` = `0`, `true` = `1`), or `None` if exhausted.
    pub fn read_bit(&mut self) -> Option<bool> {
        self.read(1).map(|bit| bit != 0)
    }

    /// Read an Elias gamma-coded positive integer (`>= 1`) with the given prefix polarity.
    ///
    /// Transactional: returns `None` without changing the cursor if the stream
    /// is exhausted or the leading prefix run is `>= 32` (overflowing `u32`).
    pub fn read_elias_gamma(&mut self, polarity: EliasPolarity) -> Option<u32> {
        let saved = self.clone();
        let prefix_bit = matches!(polarity, EliasPolarity::OnePrefix);
        let mut prefix_len = 0u32;
        loop {
            match self.read_bit() {
                Some(bit) if bit == prefix_bit => {
                    prefix_len += 1;
                    if prefix_len >= 32 {
                        *self = saved;
                        return None;
                    }
                }
                Some(_) => break,
                None => {
                    *self = saved;
                    return None;
                }
            }
        }
        let Some(suffix) = self.read(prefix_len) else {
            *self = saved;
            return None;
        };
        Some((1u32 << prefix_len) | suffix)
    }

    /// Number of bits consumed, including explicit alignment skips.
    #[must_use]
    pub const fn position_bits(&self) -> u64 {
        self.consumed_bits
    }

    /// Number of bits still available from the current position.
    #[must_use]
    pub fn remaining_bits(&self) -> u64 {
        (self.bytes.len() as u64)
            .saturating_mul(8)
            .saturating_sub(self.consumed_bits)
    }

    /// Discard the remainder of the current byte. Scalar reads load only as
    /// many bytes as needed, so fewer than eight bits are discarded.
    pub fn align_to_byte(&mut self) {
        self.consumed_bits += u64::from(self.buffered_bits);
        self.accumulator = 0;
        self.buffered_bits = 0;
    }

    /// Read an exact byte slice at an aligned cursor and advance past it.
    /// Returns `None` without changing the cursor when unaligned, overflowing,
    /// or exhausted.
    pub fn read_aligned_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        if self.buffered_bits != 0 {
            return None;
        }
        let end = self.next_byte.checked_add(length)?;
        let bytes = self.bytes.get(self.next_byte..end)?;
        let added_bits = u64::try_from(length).ok()?.checked_mul(8)?;
        self.next_byte = end;
        self.consumed_bits = self.consumed_bits.checked_add(added_bits)?;
        Some(bytes)
    }

    /// Byte extent touched by scalar reads or consumed by aligned reads. A
    /// partially consumed final byte counts in full.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.next_byte
    }
}

/// A contiguous, least-significant-bit-first bitstream writer.
///
/// Mirror of [`LsbBitCursor`]: bits are packed into each byte from bit 0
/// upward. Widths `0..=32` are supported. Any partial final byte is
/// zero-padded when [`Self::align_zero`] or [`Self::finish`] is called.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LsbBitWriter {
    bytes: Vec<u8>,
    accumulator: u64,
    buffered_bits: u32,
    written_bits: u64,
}

impl LsbBitWriter {
    /// Create an empty LSB-first bitstream writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Create an empty writer pre-allocated for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Append a single bit (`false` = `0`, `true` = `1`).
    pub fn write_bit(&mut self, bit: bool) {
        if bit {
            self.accumulator |= 1u64 << self.buffered_bits;
        }
        self.buffered_bits += 1;
        self.written_bits += 1;
        if self.buffered_bits == 8 {
            self.bytes.push((self.accumulator & 0xff) as u8);
            self.accumulator = 0;
            self.buffered_bits = 0;
        }
    }

    /// Append the lowest `width` bits of `value` LSB first.
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer when
    /// `width > 32`.
    pub fn write_bits(&mut self, value: u32, width: u32) -> crate::Result<()> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        if width == 0 {
            return Ok(());
        }
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        self.accumulator |= (u64::from(value) & mask) << self.buffered_bits;
        self.buffered_bits += width;
        self.written_bits += u64::from(width);
        while self.buffered_bits >= 8 {
            self.bytes.push((self.accumulator & 0xff) as u8);
            self.accumulator >>= 8;
            self.buffered_bits -= 8;
        }
        Ok(())
    }

    /// Encode a positive integer (`>= 1`) using Elias gamma coding with the given prefix polarity.
    ///
    /// Writes `k = floor(log2(value))` prefix bits (`0` for [`EliasPolarity::ZeroPrefix`],
    /// `1` for [`EliasPolarity::OnePrefix`]), a terminating opposite bit, and the `k` low bits
    /// of `value` LSB first. Returns [`crate::Error::InvalidField`] without
    /// mutating the writer when `value == 0`.
    pub fn write_elias_gamma(&mut self, value: u32, polarity: EliasPolarity) -> crate::Result<()> {
        if value == 0 {
            return Err(crate::Error::InvalidField {
                what: "elias gamma value",
                value: 0,
            });
        }
        let k = 31 - value.leading_zeros();
        match polarity {
            EliasPolarity::ZeroPrefix => {
                self.write_bits(0, k)?;
                self.write_bit(true);
            }
            EliasPolarity::OnePrefix => {
                let ones = if k == 0 { 0 } else { (1u32 << k) - 1 };
                self.write_bits(ones, k)?;
                self.write_bit(false);
            }
        }
        if k > 0 {
            self.write_bits(value & ((1u32 << k) - 1), k)?;
        }
        Ok(())
    }

    /// Zero-pad the current partial byte to a byte boundary.
    ///
    /// Does nothing if the writer is already byte-aligned.
    pub fn align_zero(&mut self) {
        if self.buffered_bits > 0 {
            let pad = 8 - self.buffered_bits;
            self.bytes.push((self.accumulator & 0xff) as u8);
            self.accumulator = 0;
            self.buffered_bits = 0;
            self.written_bits += u64::from(pad);
        }
    }

    /// Total number of bits written so far, including any explicit alignment padding.
    #[must_use]
    pub const fn bit_len(&self) -> u64 {
        self.written_bits
    }

    /// Flush any partial final byte with zero padding and return the encoded bytes.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.align_zero();
        self.bytes
    }
}

/// A contiguous, most-significant-bit-first bitstream writer.
///
/// Mirror of [`MsbBitCursor`]: bits are packed into each byte from bit 7
/// downward. Widths `0..=32` are supported. Any partial final byte is
/// zero-padded in its low bits when [`Self::align_zero`] or [`Self::finish`] is
/// called.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MsbBitWriter {
    bytes: Vec<u8>,
    accumulator: u64,
    buffered_bits: u32,
    written_bits: u64,
}

impl MsbBitWriter {
    /// Create an empty MSB-first bitstream writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Create an empty writer pre-allocated for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Append a single bit (`false` = `0`, `true` = `1`).
    pub fn write_bit(&mut self, bit: bool) {
        self.accumulator = (self.accumulator << 1) | u64::from(bit);
        self.buffered_bits += 1;
        self.written_bits += 1;
        if self.buffered_bits == 8 {
            self.bytes.push((self.accumulator & 0xff) as u8);
            self.accumulator = 0;
            self.buffered_bits = 0;
        }
    }

    /// Append the lowest `width` bits of `value` MSB first (bit `width - 1` down to bit `0`).
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer when
    /// `width > 32`.
    pub fn write_bits(&mut self, value: u32, width: u32) -> crate::Result<()> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        if width == 0 {
            return Ok(());
        }
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        self.accumulator = (self.accumulator << width) | (u64::from(value) & mask);
        self.buffered_bits += width;
        self.written_bits += u64::from(width);
        while self.buffered_bits >= 8 {
            self.buffered_bits -= 8;
            self.bytes
                .push(((self.accumulator >> self.buffered_bits) & 0xff) as u8);
        }
        self.accumulator &= if self.buffered_bits == 0 {
            0
        } else {
            (1u64 << self.buffered_bits) - 1
        };
        Ok(())
    }

    /// Encode a positive integer (`>= 1`) using Elias gamma coding with the given prefix polarity.
    ///
    /// Writes `k = floor(log2(value))` prefix bits (`0` for [`EliasPolarity::ZeroPrefix`],
    /// `1` for [`EliasPolarity::OnePrefix`]), a terminating opposite bit, and the `k` low bits
    /// of `value` MSB first. Returns [`crate::Error::InvalidField`] without
    /// mutating the writer when `value == 0`.
    pub fn write_elias_gamma(&mut self, value: u32, polarity: EliasPolarity) -> crate::Result<()> {
        if value == 0 {
            return Err(crate::Error::InvalidField {
                what: "elias gamma value",
                value: 0,
            });
        }
        let k = 31 - value.leading_zeros();
        match polarity {
            EliasPolarity::ZeroPrefix => {
                self.write_bits(0, k)?;
                self.write_bit(true);
            }
            EliasPolarity::OnePrefix => {
                let ones = if k == 0 { 0 } else { (1u32 << k) - 1 };
                self.write_bits(ones, k)?;
                self.write_bit(false);
            }
        }
        if k > 0 {
            self.write_bits(value & ((1u32 << k) - 1), k)?;
        }
        Ok(())
    }

    /// Zero-pad the current partial byte to a byte boundary.
    ///
    /// Does nothing if the writer is already byte-aligned.
    pub fn align_zero(&mut self) {
        if self.buffered_bits > 0 {
            let pad = 8 - self.buffered_bits;
            self.bytes.push(((self.accumulator << pad) & 0xff) as u8);
            self.accumulator = 0;
            self.buffered_bits = 0;
            self.written_bits += u64::from(pad);
        }
    }

    /// Total number of bits written so far, including any explicit alignment padding.
    #[must_use]
    pub const fn bit_len(&self) -> u64 {
        self.written_bits
    }

    /// Flush any partial final byte with zero padding and return the encoded bytes.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.align_zero();
        self.bytes
    }
}

/// Minimum number of bytes required to store `count` entries of `bits_per_entry` bits each.
///
/// Returns `None` if `bits_per_entry` is not in `1..=32` or if the byte length
/// overflows `usize`.
#[must_use]
pub const fn bit_table_byte_len(count: usize, bits_per_entry: u32) -> Option<usize> {
    if bits_per_entry == 0 || bits_per_entry > 32 {
        return None;
    }
    let total_bits = (count as u128) * (bits_per_entry as u128);
    let bytes = total_bits.div_ceil(8);
    if bytes > usize::MAX as u128 {
        None
    } else {
        Some(bytes as usize)
    }
}

fn validate_bit_table_params(count: usize, bits_per_entry: u32) -> crate::Result<usize> {
    if bits_per_entry == 0 || bits_per_entry > 32 {
        return Err(crate::Error::InvalidField {
            what: "bits per entry",
            value: u64::from(bits_per_entry),
        });
    }
    bit_table_byte_len(count, bits_per_entry).ok_or(crate::Error::InvalidField {
        what: "bit table entry count",
        value: count as u64,
    })
}

fn validate_bit_table_values(values: &[u32], bits_per_entry: u32) -> crate::Result<()> {
    if bits_per_entry < 32 {
        let max_value = (1u32 << bits_per_entry) - 1;
        for &v in values {
            if v > max_value {
                return Err(crate::Error::InvalidField {
                    what: "bit table value",
                    value: u64::from(v),
                });
            }
        }
    }
    Ok(())
}

/// Unpack `out.len()` fixed-width LSB-first bit-table entries from `bytes` into `out`.
///
/// Validates `bits_per_entry` in `1..=32` and input length before mutating `out`.
pub fn unpack_lsb_bit_table_into(
    bytes: &[u8],
    bits_per_entry: u32,
    out: &mut [u32],
) -> crate::Result<()> {
    let needed = validate_bit_table_params(out.len(), bits_per_entry)?;
    if bytes.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: bytes.len(),
        });
    }
    let mut cursor = LsbBitCursor::new(bytes);
    for slot in out.iter_mut() {
        *slot = cursor.read_checked(bits_per_entry)?;
    }
    Ok(())
}

/// Unpack `count` fixed-width LSB-first bit-table entries from `bytes`.
///
/// Validates `bits_per_entry` in `1..=32`, overflow, and input length before allocating.
pub fn unpack_lsb_bit_table(
    bytes: &[u8],
    count: usize,
    bits_per_entry: u32,
) -> crate::Result<Vec<u32>> {
    let needed = validate_bit_table_params(count, bits_per_entry)?;
    if bytes.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: bytes.len(),
        });
    }
    let mut out = vec![0u32; count];
    unpack_lsb_bit_table_into(bytes, bits_per_entry, &mut out)?;
    Ok(out)
}

/// Pack `values` as fixed-width LSB-first bit-table entries into `out`.
///
/// Validates `bits_per_entry` in `1..=32`, value bounds, and output capacity before
/// mutating `out`. Only the first [`bit_table_byte_len`] bytes of `out` are written,
/// with any unused trailing bits in the final byte zero-padded.
pub fn pack_lsb_bit_table_into(
    values: &[u32],
    bits_per_entry: u32,
    out: &mut [u8],
) -> crate::Result<()> {
    let needed = validate_bit_table_params(values.len(), bits_per_entry)?;
    if out.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: out.len(),
        });
    }
    validate_bit_table_values(values, bits_per_entry)?;
    let mut acc = 0u64;
    let mut buffered = 0u32;
    let mut pos = 0usize;
    for &value in values {
        acc |= u64::from(value) << buffered;
        buffered += bits_per_entry;
        while buffered >= 8 {
            out[pos] = (acc & 0xff) as u8;
            pos += 1;
            acc >>= 8;
            buffered -= 8;
        }
    }
    if buffered > 0 {
        out[pos] = (acc & 0xff) as u8;
    }
    Ok(())
}

/// Pack `values` into a newly allocated fixed-width LSB-first bit table.
///
/// Validates `bits_per_entry` in `1..=32`, overflow, and value bounds before allocating.
pub fn pack_lsb_bit_table(values: &[u32], bits_per_entry: u32) -> crate::Result<Vec<u8>> {
    let needed = validate_bit_table_params(values.len(), bits_per_entry)?;
    validate_bit_table_values(values, bits_per_entry)?;
    let mut out = vec![0u8; needed];
    pack_lsb_bit_table_into(values, bits_per_entry, &mut out)?;
    Ok(out)
}

/// Unpack `out.len()` fixed-width MSB-first bit-table entries from `bytes` into `out`.
///
/// Validates `bits_per_entry` in `1..=32` and input length before mutating `out`.
pub fn unpack_msb_bit_table_into(
    bytes: &[u8],
    bits_per_entry: u32,
    out: &mut [u32],
) -> crate::Result<()> {
    let needed = validate_bit_table_params(out.len(), bits_per_entry)?;
    if bytes.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: bytes.len(),
        });
    }
    let mut cursor = MsbBitCursor::new(bytes);
    for slot in out.iter_mut() {
        *slot = cursor.read_checked(bits_per_entry)?;
    }
    Ok(())
}

/// Unpack `count` fixed-width MSB-first bit-table entries from `bytes`.
///
/// Validates `bits_per_entry` in `1..=32`, overflow, and input length before allocating.
pub fn unpack_msb_bit_table(
    bytes: &[u8],
    count: usize,
    bits_per_entry: u32,
) -> crate::Result<Vec<u32>> {
    let needed = validate_bit_table_params(count, bits_per_entry)?;
    if bytes.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: bytes.len(),
        });
    }
    let mut out = vec![0u32; count];
    unpack_msb_bit_table_into(bytes, bits_per_entry, &mut out)?;
    Ok(out)
}

/// Pack `values` as fixed-width MSB-first bit-table entries into `out`.
///
/// Validates `bits_per_entry` in `1..=32`, value bounds, and output capacity before
/// mutating `out`. Only the first [`bit_table_byte_len`] bytes of `out` are written,
/// with any unused trailing bits in the final byte zero-padded.
pub fn pack_msb_bit_table_into(
    values: &[u32],
    bits_per_entry: u32,
    out: &mut [u8],
) -> crate::Result<()> {
    let needed = validate_bit_table_params(values.len(), bits_per_entry)?;
    if out.len() < needed {
        return Err(crate::Error::Truncated {
            offset: 0,
            needed,
            available: out.len(),
        });
    }
    validate_bit_table_values(values, bits_per_entry)?;
    let mut acc = 0u64;
    let mut buffered = 0u32;
    let mut pos = 0usize;
    for &value in values {
        acc = (acc << bits_per_entry) | u64::from(value);
        buffered += bits_per_entry;
        while buffered >= 8 {
            buffered -= 8;
            out[pos] = ((acc >> buffered) & 0xff) as u8;
            pos += 1;
        }
        acc &= if buffered == 0 {
            0
        } else {
            (1u64 << buffered) - 1
        };
    }
    if buffered > 0 {
        let pad = 8 - buffered;
        out[pos] = ((acc << pad) & 0xff) as u8;
    }
    Ok(())
}

/// Pack `values` into a newly allocated fixed-width MSB-first bit table.
///
/// Validates `bits_per_entry` in `1..=32`, overflow, and value bounds before allocating.
pub fn pack_msb_bit_table(values: &[u32], bits_per_entry: u32) -> crate::Result<Vec<u8>> {
    let needed = validate_bit_table_params(values.len(), bits_per_entry)?;
    validate_bit_table_values(values, bits_per_entry)?;
    let mut out = vec![0u8; needed];
    pack_msb_bit_table_into(values, bits_per_entry, &mut out)?;
    Ok(out)
}

/// Word width loaded per refill in [`WordBitReader`] and emitted per flush in [`WordBitWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordBitWidth {
    /// 16-bit words (2 bytes).
    U16,
    /// 32-bit words (4 bytes).
    U32,
}

impl WordBitWidth {
    const fn bytes(self) -> usize {
        match self {
            Self::U16 => 2,
            Self::U32 => 4,
        }
    }

    const fn bits(self) -> u32 {
        match self {
            Self::U16 => 16,
            Self::U32 => 32,
        }
    }
}

/// Prefix-bit polarity for Elias gamma coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EliasPolarity {
    /// Standard Elias gamma: `k` zero bits, a terminating `1` bit, then `k` suffix bits.
    #[default]
    ZeroPrefix,
    /// Inverted-prefix Elias gamma: `k` one bits, a terminating `0` bit, then `k` suffix bits.
    OnePrefix,
}

/// Bit extraction/packing order within each loaded word for [`WordBitReader`] and [`WordBitWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitOrder {
    /// Least-significant bit first.
    LsbFirst,
    /// Most-significant bit first.
    MsbFirst,
}

/// A word-loaded bitstream reader parameterized by word width, byte order, and bit order.
///
/// Only complete words (`bytes.len() / word_bytes`) are consumed; any trailing partial
/// word of fewer than `word_bytes` bytes is ignored, so [`Self::remaining_bits`] and
/// [`Self::byte_extent`] always align to whole words.
#[derive(Debug, Clone)]
pub struct WordBitReader<'a> {
    bytes: &'a [u8],
    complete_bytes: usize,
    width: WordBitWidth,
    endian: crate::Endian,
    order: BitOrder,
    next_byte: usize,
    accumulator: u64,
    buffered_bits: u32,
    consumed_bits: u64,
}

impl<'a> WordBitReader<'a> {
    /// Create a word-loaded bitstream reader with explicit word width, byte order, and bit order.
    #[must_use]
    pub const fn new(
        bytes: &'a [u8],
        width: WordBitWidth,
        endian: crate::Endian,
        order: BitOrder,
    ) -> Self {
        let word_bytes = width.bytes();
        let complete_bytes = bytes.len() - (bytes.len() % word_bytes);
        Self {
            bytes,
            complete_bytes,
            width,
            endian,
            order,
            next_byte: 0,
            accumulator: 0,
            buffered_bits: 0,
            consumed_bits: 0,
        }
    }

    /// Create a reader loading little-endian 32-bit words and extracting bits MSB first.
    #[must_use]
    pub const fn u32_le_msb(bytes: &'a [u8]) -> Self {
        Self::new(
            bytes,
            WordBitWidth::U32,
            crate::Endian::Little,
            BitOrder::MsbFirst,
        )
    }

    /// Create a reader loading little-endian 16-bit words and extracting bits MSB first.
    #[must_use]
    pub const fn u16_le_msb(bytes: &'a [u8]) -> Self {
        Self::new(
            bytes,
            WordBitWidth::U16,
            crate::Endian::Little,
            BitOrder::MsbFirst,
        )
    }

    /// Read `width` bits (`0..=32`). Returns `None` without mutating the reader when
    /// `width > 32` or fewer than `width` bits remain in complete words.
    pub fn read(&mut self, width: u32) -> Option<u32> {
        if width > 32 || u64::from(width) > self.remaining_bits() {
            return None;
        }
        if width == 0 {
            return Some(0);
        }
        let word_bytes = self.width.bytes();
        let word_bits = self.width.bits();
        while self.buffered_bits < width {
            let word = match (self.width, self.endian) {
                (WordBitWidth::U16, crate::Endian::Little) => u32::from(u16::from_le_bytes([
                    self.bytes[self.next_byte],
                    self.bytes[self.next_byte + 1],
                ])),
                (WordBitWidth::U16, crate::Endian::Big) => u32::from(u16::from_be_bytes([
                    self.bytes[self.next_byte],
                    self.bytes[self.next_byte + 1],
                ])),
                (WordBitWidth::U32, crate::Endian::Little) => u32::from_le_bytes([
                    self.bytes[self.next_byte],
                    self.bytes[self.next_byte + 1],
                    self.bytes[self.next_byte + 2],
                    self.bytes[self.next_byte + 3],
                ]),
                (WordBitWidth::U32, crate::Endian::Big) => u32::from_be_bytes([
                    self.bytes[self.next_byte],
                    self.bytes[self.next_byte + 1],
                    self.bytes[self.next_byte + 2],
                    self.bytes[self.next_byte + 3],
                ]),
            };
            self.next_byte += word_bytes;
            match self.order {
                BitOrder::LsbFirst => {
                    self.accumulator |= u64::from(word) << self.buffered_bits;
                }
                BitOrder::MsbFirst => {
                    self.accumulator = (self.accumulator << word_bits) | u64::from(word);
                }
            }
            self.buffered_bits += word_bits;
        }
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        let value = match self.order {
            BitOrder::LsbFirst => {
                let v = (self.accumulator & mask) as u32;
                self.accumulator >>= width;
                self.buffered_bits -= width;
                v
            }
            BitOrder::MsbFirst => {
                let remaining = self.buffered_bits - width;
                let v = ((self.accumulator >> remaining) & mask) as u32;
                self.buffered_bits = remaining;
                self.accumulator &= if remaining == 0 {
                    0
                } else {
                    (1u64 << remaining) - 1
                };
                v
            }
        };
        self.consumed_bits += u64::from(width);
        Some(value)
    }

    /// Read `width` bits, returning a typed error on invalid width or exhaustion.
    ///
    /// Transactional: on error, the reader position is unchanged.
    pub fn read_checked(&mut self, width: u32) -> crate::Result<u32> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        self.read(width).ok_or_else(|| {
            let word_bytes = self.width.bytes();
            let offset = self.next_byte;
            let missing_bits = u64::from(width).saturating_sub(self.remaining_bits());
            let missing_words = missing_bits.div_ceil(u64::from(self.width.bits())) as usize;
            let available = self.complete_bytes.saturating_sub(offset);
            let needed = available.saturating_add(missing_words.saturating_mul(word_bytes));
            crate::Error::Truncated {
                offset,
                needed,
                available,
            }
        })
    }

    /// Read a single bit (`false` = `0`, `true` = `1`), or `None` if exhausted.
    pub fn read_bit(&mut self) -> Option<bool> {
        self.read(1).map(|bit| bit != 0)
    }

    /// Read an Elias gamma-coded positive integer (`>= 1`) with the given prefix polarity.
    ///
    /// Transactional: returns `None` without changing the reader if the stream
    /// is exhausted or the leading prefix run is `>= 32`.
    pub fn read_elias_gamma(&mut self, polarity: EliasPolarity) -> Option<u32> {
        let saved = self.clone();
        let prefix_bit = matches!(polarity, EliasPolarity::OnePrefix);
        let mut prefix_len = 0u32;
        loop {
            match self.read_bit() {
                Some(bit) if bit == prefix_bit => {
                    prefix_len += 1;
                    if prefix_len >= 32 {
                        *self = saved;
                        return None;
                    }
                }
                Some(_) => break,
                None => {
                    *self = saved;
                    return None;
                }
            }
        }
        let Some(suffix) = self.read(prefix_len) else {
            *self = saved;
            return None;
        };
        Some((1u32 << prefix_len) | suffix)
    }

    /// Number of bits consumed so far.
    #[must_use]
    pub const fn position_bits(&self) -> u64 {
        self.consumed_bits
    }

    /// Number of bits still available in complete words from the current position.
    #[must_use]
    pub fn remaining_bits(&self) -> u64 {
        (self.complete_bytes as u64)
            .saturating_mul(8)
            .saturating_sub(self.consumed_bits)
    }

    /// Byte extent of complete words loaded so far (always a multiple of the word size).
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.next_byte
    }
}

/// Companion word-oriented bitstream writer for [`WordBitReader`].
///
/// Emits complete words in the configured width, byte order, and bit order.
/// [`Self::finish`] zero-pads any partial final word to the full word width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordBitWriter {
    bytes: Vec<u8>,
    width: WordBitWidth,
    endian: crate::Endian,
    order: BitOrder,
    accumulator: u64,
    buffered_bits: u32,
    written_bits: u64,
}

impl WordBitWriter {
    /// Create an empty word-oriented bitstream writer.
    #[must_use]
    pub const fn new(width: WordBitWidth, endian: crate::Endian, order: BitOrder) -> Self {
        Self {
            bytes: Vec::new(),
            width,
            endian,
            order,
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Create an empty writer pre-allocated for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(
        capacity: usize,
        width: WordBitWidth,
        endian: crate::Endian,
        order: BitOrder,
    ) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            width,
            endian,
            order,
            accumulator: 0,
            buffered_bits: 0,
            written_bits: 0,
        }
    }

    /// Create a writer emitting little-endian 32-bit words packed MSB first.
    #[must_use]
    pub const fn u32_le_msb() -> Self {
        Self::new(WordBitWidth::U32, crate::Endian::Little, BitOrder::MsbFirst)
    }

    /// Create a writer emitting little-endian 16-bit words packed MSB first.
    #[must_use]
    pub const fn u16_le_msb() -> Self {
        Self::new(WordBitWidth::U16, crate::Endian::Little, BitOrder::MsbFirst)
    }

    fn emit_word(&mut self, word: u32) {
        match (self.width, self.endian) {
            (WordBitWidth::U16, crate::Endian::Little) => {
                self.bytes.extend_from_slice(&(word as u16).to_le_bytes());
            }
            (WordBitWidth::U16, crate::Endian::Big) => {
                self.bytes.extend_from_slice(&(word as u16).to_be_bytes());
            }
            (WordBitWidth::U32, crate::Endian::Little) => {
                self.bytes.extend_from_slice(&word.to_le_bytes());
            }
            (WordBitWidth::U32, crate::Endian::Big) => {
                self.bytes.extend_from_slice(&word.to_be_bytes());
            }
        }
    }

    /// Append the lowest `width` bits of `value` (`0..=32`).
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer when `width > 32`.
    pub fn write(&mut self, value: u32, width: u32) -> crate::Result<()> {
        if width > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit width",
                value: u64::from(width),
            });
        }
        if width == 0 {
            return Ok(());
        }
        let mask = if width == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << width) - 1
        };
        let masked = u64::from(value) & mask;
        let word_bits = self.width.bits();
        let word_mask = if word_bits == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << word_bits) - 1
        };
        match self.order {
            BitOrder::LsbFirst => {
                self.accumulator |= masked << self.buffered_bits;
                self.buffered_bits += width;
                self.written_bits += u64::from(width);
                while self.buffered_bits >= word_bits {
                    let word = (self.accumulator & word_mask) as u32;
                    self.emit_word(word);
                    self.accumulator >>= word_bits;
                    self.buffered_bits -= word_bits;
                }
            }
            BitOrder::MsbFirst => {
                self.accumulator = (self.accumulator << width) | masked;
                self.buffered_bits += width;
                self.written_bits += u64::from(width);
                while self.buffered_bits >= word_bits {
                    self.buffered_bits -= word_bits;
                    let word = ((self.accumulator >> self.buffered_bits) & word_mask) as u32;
                    self.emit_word(word);
                }
                self.accumulator &= if self.buffered_bits == 0 {
                    0
                } else {
                    (1u64 << self.buffered_bits) - 1
                };
            }
        }
        Ok(())
    }

    /// Append a single bit (`false` = `0`, `true` = `1`).
    pub fn write_bit(&mut self, bit: bool) {
        let _ = self.write(u32::from(bit), 1);
    }

    /// Encode a positive integer (`>= 1`) using Elias gamma coding with the given prefix polarity.
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer when `value == 0`.
    pub fn write_elias_gamma(&mut self, value: u32, polarity: EliasPolarity) -> crate::Result<()> {
        if value == 0 {
            return Err(crate::Error::InvalidField {
                what: "elias gamma value",
                value: 0,
            });
        }
        let k = 31 - value.leading_zeros();
        match polarity {
            EliasPolarity::ZeroPrefix => {
                self.write(0, k)?;
                self.write_bit(true);
            }
            EliasPolarity::OnePrefix => {
                let ones = if k == 0 { 0 } else { (1u32 << k) - 1 };
                self.write(ones, k)?;
                self.write_bit(false);
            }
        }
        if k > 0 {
            self.write(value & ((1u32 << k) - 1), k)?;
        }
        Ok(())
    }

    /// Total number of bits written so far.
    #[must_use]
    pub const fn bit_len(&self) -> u64 {
        self.written_bits
    }

    /// Zero-pad any partial final word to the full word width and return the encoded bytes.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        if self.buffered_bits > 0 {
            let word_bits = self.width.bits();
            let word = match self.order {
                BitOrder::LsbFirst => self.accumulator as u32,
                BitOrder::MsbFirst => (self.accumulator << (word_bits - self.buffered_bits)) as u32,
            };
            self.emit_word(word);
            self.accumulator = 0;
            self.buffered_bits = 0;
        }
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(bytes: &[u8], start: u32, width: u32) -> u32 {
        let mut value = 0u32;
        for bit in 0..width {
            let position = start + bit;
            value |= u32::from((bytes[(position / 8) as usize] >> (position % 8)) & 1) << bit;
        }
        value
    }

    #[test]
    fn scalar_reads_match_a_per_bit_oracle_across_every_boundary() {
        let bytes = [0x81, 0x72, 0x4c, 0xe3, 0x19, 0xa5];
        for prefix in 0..8u32 {
            for width in 0..=32u32 {
                if prefix + width > bytes.len() as u32 * 8 {
                    continue;
                }
                let mut cursor = LsbBitCursor::new(&bytes);
                assert_eq!(cursor.read(prefix), Some(reference(&bytes, 0, prefix)));
                assert_eq!(cursor.read(width), Some(reference(&bytes, prefix, width)));
                assert_eq!(cursor.position_bits(), u64::from(prefix + width));
            }
        }
    }

    #[test]
    fn exhaustion_and_invalid_width_are_transactional() {
        let mut cursor = LsbBitCursor::new(&[0xaa]);
        assert_eq!(cursor.read(5), Some(0x0a));
        let position = cursor.position_bits();
        let extent = cursor.byte_extent();
        assert_eq!(cursor.read(4), None);
        assert_eq!(cursor.read(33), None);
        assert_eq!(
            (cursor.position_bits(), cursor.byte_extent()),
            (position, extent)
        );
        assert_eq!(cursor.remaining_bits(), 3);
    }

    #[test]
    fn alignment_and_aligned_reads_preserve_byte_extent() {
        let bytes = [0x07, 0x34, 0x12, 0xcb, 0xaa];
        let mut cursor = LsbBitCursor::new(&bytes);
        assert_eq!(cursor.read(3), Some(7));
        assert!(cursor.read_aligned_bytes(1).is_none());
        cursor.align_to_byte();
        assert_eq!(cursor.position_bits(), 8);
        assert_eq!(cursor.read_aligned_bytes(2), Some(&bytes[1..3]));
        assert_eq!(cursor.byte_extent(), 3);
        assert_eq!(cursor.read(4), Some(0x0b));
        cursor.align_to_byte();
        assert_eq!(cursor.read_aligned_bytes(1), Some(&bytes[4..5]));
        assert_eq!(cursor.remaining_bits(), 0);
    }

    fn reference_msb(bytes: &[u8], start: u32, width: u32) -> u32 {
        let mut value = 0u32;
        for bit in 0..width {
            let position = start + bit;
            let shift = 7 - (position % 8);
            value = (value << 1) | u32::from((bytes[(position / 8) as usize] >> shift) & 1);
        }
        value
    }

    #[test]
    fn msb_scalar_reads_match_a_per_bit_oracle_across_every_boundary() {
        let bytes = [0x81, 0x72, 0x4c, 0xe3, 0x19, 0xa5];
        for prefix in 0..8u32 {
            for width in 0..=32u32 {
                if prefix + width > bytes.len() as u32 * 8 {
                    continue;
                }
                let mut cursor = MsbBitCursor::new(&bytes);
                assert_eq!(cursor.read(prefix), Some(reference_msb(&bytes, 0, prefix)));
                assert_eq!(
                    cursor.read(width),
                    Some(reference_msb(&bytes, prefix, width))
                );
                assert_eq!(cursor.position_bits(), u64::from(prefix + width));
            }
        }
    }

    #[test]
    fn msb_exhaustion_alignment_and_aligned_reads_preserve_byte_extent() {
        let bytes = [0b1110_0000, 0x34, 0x12, 0xcb, 0xaa];
        let mut cursor = MsbBitCursor::new(&bytes);
        assert_eq!(cursor.read(3), Some(0b111));
        assert!(cursor.read_aligned_bytes(1).is_none());
        assert_eq!(cursor.read(33), None);
        assert_eq!(cursor.position_bits(), 3);
        cursor.align_to_byte();
        assert_eq!(cursor.position_bits(), 8);
        assert_eq!(cursor.read_aligned_bytes(2), Some(&bytes[1..3]));
        assert_eq!(cursor.byte_extent(), 3);
        assert_eq!(cursor.read(4), Some(0x0c));
        assert_eq!(cursor.read(13), None);
        assert_eq!(cursor.remaining_bits(), 12);
        cursor.align_to_byte();
        assert_eq!(cursor.read_aligned_bytes(1), Some(&bytes[4..5]));
        assert_eq!(cursor.remaining_bits(), 0);
    }

    #[test]
    fn lsb_writer_round_trips_with_cursor_across_widths_and_alignment() {
        let mut w = LsbBitWriter::new();
        assert_eq!(w.bit_len(), 0);
        w.write_bits(0, 0).unwrap();
        assert_eq!(w.bit_len(), 0);
        assert!(w.write_bits(1, 33).is_err());
        assert_eq!(w.bit_len(), 0);

        w.write_bit(true);
        w.write_bit(false);
        w.write_bit(true);
        assert_eq!(w.bit_len(), 3);
        w.write_bits(0xDEAD_BEEF, 32).unwrap();
        assert_eq!(w.bit_len(), 35);
        w.align_zero();
        assert_eq!(w.bit_len(), 40);
        w.align_zero();
        assert_eq!(w.bit_len(), 40);
        w.write_bits(0b1_0110, 5).unwrap();
        assert_eq!(w.bit_len(), 45);
        let bytes = w.finish();
        assert_eq!(bytes.len(), 6);

        let mut c = LsbBitCursor::new(&bytes);
        assert_eq!(c.read(1), Some(1));
        assert_eq!(c.read(1), Some(0));
        assert_eq!(c.read(1), Some(1));
        assert_eq!(c.read(32), Some(0xDEAD_BEEF));
        assert_eq!(c.read(5), Some(0));
        assert_eq!(c.read(5), Some(0b1_0110));
        assert_eq!(c.read(3), Some(0));
        assert_eq!(c.remaining_bits(), 0);
    }

    #[test]
    fn msb_writer_round_trips_with_cursor_across_widths_and_alignment() {
        let mut w = MsbBitWriter::with_capacity(8);
        assert_eq!(w.bit_len(), 0);
        w.write_bits(0, 0).unwrap();
        assert!(w.write_bits(1, 33).is_err());
        assert_eq!(w.bit_len(), 0);

        w.write_bit(true);
        w.write_bit(false);
        w.write_bit(true);
        w.write_bits(0xCAFE_BABE, 32).unwrap();
        assert_eq!(w.bit_len(), 35);
        w.align_zero();
        assert_eq!(w.bit_len(), 40);
        w.write_bits(0b1_0110, 5).unwrap();
        assert_eq!(w.bit_len(), 45);
        let bytes = w.finish();
        assert_eq!(bytes.len(), 6);

        let mut c = MsbBitCursor::new(&bytes);
        assert_eq!(c.read(1), Some(1));
        assert_eq!(c.read(1), Some(0));
        assert_eq!(c.read(1), Some(1));
        assert_eq!(c.read(32), Some(0xCAFE_BABE));
        assert_eq!(c.read(5), Some(0));
        assert_eq!(c.read(5), Some(0b1_0110));
        assert_eq!(c.read(3), Some(0));
        assert_eq!(c.remaining_bits(), 0);
    }

    #[test]
    fn at_bit_matches_sequential_advance_for_lsb_and_msb() {
        let bytes = [0x81, 0x72, 0x4c, 0xe3];
        let total_bits = (bytes.len() as u64) * 8;
        assert!(LsbBitCursor::at_bit(&bytes, total_bits + 1).is_none());
        assert!(MsbBitCursor::at_bit(&bytes, total_bits + 1).is_none());

        for pos in 0..=total_bits {
            let mut lsb_seq = LsbBitCursor::new(&bytes);
            if pos > 0 {
                let mut rem = pos;
                while rem > 0 {
                    let step = rem.min(32) as u32;
                    lsb_seq.read(step).unwrap();
                    rem -= u64::from(step);
                }
            }
            let mut lsb_at = LsbBitCursor::at_bit(&bytes, pos).unwrap();
            assert_eq!(lsb_at.position_bits(), pos);
            assert_eq!(lsb_at.remaining_bits(), total_bits - pos);
            assert_eq!(lsb_at.byte_extent(), lsb_seq.byte_extent());
            let take = (total_bits - pos).min(13) as u32;
            assert_eq!(lsb_at.read(take), lsb_seq.read(take));

            let mut msb_seq = MsbBitCursor::new(&bytes);
            if pos > 0 {
                let mut rem = pos;
                while rem > 0 {
                    let step = rem.min(32) as u32;
                    msb_seq.read(step).unwrap();
                    rem -= u64::from(step);
                }
            }
            let mut msb_at = MsbBitCursor::at_bit(&bytes, pos).unwrap();
            assert_eq!(msb_at.position_bits(), pos);
            assert_eq!(msb_at.remaining_bits(), total_bits - pos);
            assert_eq!(msb_at.byte_extent(), msb_seq.byte_extent());
            assert_eq!(msb_at.read(take), msb_seq.read(take));
        }
    }

    #[test]
    fn read_checked_and_read_bit_are_symmetric_and_transactional() {
        let mut lsb = LsbBitCursor::new(&[0b1010_0101]);
        assert_eq!(lsb.read_bit(), Some(true));
        assert_eq!(lsb.read_bit(), Some(false));
        assert_eq!(lsb.read_checked(6).unwrap(), 0b10_1001);
        assert_eq!(lsb.read_bit(), None);
        assert!(matches!(
            lsb.read_checked(33),
            Err(crate::Error::InvalidField { value: 33, .. })
        ));
        assert!(matches!(
            lsb.read_checked(1),
            Err(crate::Error::Truncated { .. })
        ));

        let mut msb = MsbBitCursor::new(&[0b1010_0101]);
        assert_eq!(msb.read_bit(), Some(true));
        assert_eq!(msb.read_bit(), Some(false));
        assert_eq!(msb.read_checked(6).unwrap(), 0b10_0101);
        assert_eq!(msb.read_bit(), None);
        assert!(matches!(
            msb.read_checked(33),
            Err(crate::Error::InvalidField { value: 33, .. })
        ));
        assert!(matches!(
            msb.read_checked(1),
            Err(crate::Error::Truncated { .. })
        ));
    }

    #[test]
    fn elias_gamma_round_trips_and_rejects_zero_and_overflow() {
        let values = [
            1,
            2,
            3,
            4,
            5,
            7,
            8,
            15,
            16,
            255,
            65_535,
            0x7FFF_FFFF,
            u32::MAX,
        ];

        for polarity in [EliasPolarity::ZeroPrefix, EliasPolarity::OnePrefix] {
            let mut lw = LsbBitWriter::new();
            assert!(lw.write_elias_gamma(0, polarity).is_err());
            assert_eq!(lw.bit_len(), 0);
            for &v in &values {
                lw.write_elias_gamma(v, polarity).unwrap();
            }
            let lbytes = lw.finish();
            let mut lc = LsbBitCursor::new(&lbytes);
            for &v in &values {
                assert_eq!(lc.read_elias_gamma(polarity), Some(v));
            }

            let mut mw = MsbBitWriter::new();
            assert!(mw.write_elias_gamma(0, polarity).is_err());
            assert_eq!(mw.bit_len(), 0);
            for &v in &values {
                mw.write_elias_gamma(v, polarity).unwrap();
            }
            let mbytes = mw.finish();
            let mut mc = MsbBitCursor::new(&mbytes);
            for &v in &values {
                assert_eq!(mc.read_elias_gamma(polarity), Some(v));
            }
        }

        // 32 leading zero bits (ZeroPrefix) or 32 leading one bits (OnePrefix) overflows u32 and must be transactional.
        let zeros = [0u8; 5];
        let mut lc_zero = LsbBitCursor::new(&zeros);
        assert_eq!(lc_zero.read_elias_gamma(EliasPolarity::ZeroPrefix), None);
        assert_eq!(lc_zero.position_bits(), 0);
        let mut mc_zero = MsbBitCursor::new(&zeros);
        assert_eq!(mc_zero.read_elias_gamma(EliasPolarity::ZeroPrefix), None);
        assert_eq!(mc_zero.position_bits(), 0);

        let ones = [0xFFu8; 5];
        let mut lc_one = LsbBitCursor::new(&ones);
        assert_eq!(lc_one.read_elias_gamma(EliasPolarity::OnePrefix), None);
        assert_eq!(lc_one.position_bits(), 0);
        let mut mc_one = MsbBitCursor::new(&ones);
        assert_eq!(mc_one.read_elias_gamma(EliasPolarity::OnePrefix), None);
        assert_eq!(mc_one.position_bits(), 0);

        // Truncated suffix must be transactional.
        let mut lc_short = LsbBitCursor::new(&[0b0001_0000]); // k=4, only 3 bits follow
        assert_eq!(lc_short.read_elias_gamma(EliasPolarity::ZeroPrefix), None);
        assert_eq!(lc_short.position_bits(), 0);
        let mut lc_short_one = LsbBitCursor::new(&[0b1110_1111]); // k=4 ones, 0, only 3 bits follow
        assert_eq!(
            lc_short_one.read_elias_gamma(EliasPolarity::OnePrefix),
            None
        );
        assert_eq!(lc_short_one.position_bits(), 0);
        assert_eq!(EliasPolarity::default(), EliasPolarity::ZeroPrefix);
    }

    #[test]
    fn bit_table_helpers_round_trip_lsb_and_msb_and_validate() {
        assert_eq!(bit_table_byte_len(0, 5), Some(0));
        assert_eq!(bit_table_byte_len(1, 0), None);
        assert_eq!(bit_table_byte_len(1, 33), None);
        assert_eq!(bit_table_byte_len(usize::MAX, 32), None);
        assert_eq!(bit_table_byte_len(5, 3), Some(2));
        assert_eq!(bit_table_byte_len(4, 8), Some(4));

        for bpe in 1..=32u32 {
            let max_val = if bpe == 32 {
                u32::MAX
            } else {
                (1u32 << bpe) - 1
            };
            let values = [0, 1.min(max_val), max_val / 2, max_val, (max_val >> 1) ^ 1];
            let lsb_packed = pack_lsb_bit_table(&values, bpe).unwrap();
            assert_eq!(
                lsb_packed.len(),
                bit_table_byte_len(values.len(), bpe).unwrap()
            );
            assert_eq!(
                unpack_lsb_bit_table(&lsb_packed, values.len(), bpe).unwrap(),
                values
            );

            let msb_packed = pack_msb_bit_table(&values, bpe).unwrap();
            assert_eq!(
                msb_packed.len(),
                bit_table_byte_len(values.len(), bpe).unwrap()
            );
            assert_eq!(
                unpack_msb_bit_table(&msb_packed, values.len(), bpe).unwrap(),
                values
            );
        }

        // Value exceeding bits_per_entry is rejected before mutating output.
        let mut out = [0xAA; 4];
        assert!(pack_lsb_bit_table_into(&[0, 16], 4, &mut out).is_err());
        assert_eq!(out, [0xAA; 4]);
        assert!(pack_msb_bit_table_into(&[0, 16], 4, &mut out).is_err());
        assert_eq!(out, [0xAA; 4]);

        // Truncated input rejected before allocating.
        assert!(matches!(
            unpack_lsb_bit_table(&[0; 1], 100, 8),
            Err(crate::Error::Truncated {
                needed: 100,
                available: 1,
                ..
            })
        ));
    }

    #[test]
    fn word_bit_reader_and_writer_round_trip_all_modes_and_ignore_trailing_partial_word() {
        let widths = [WordBitWidth::U16, WordBitWidth::U32];
        let endians = [crate::Endian::Little, crate::Endian::Big];
        let orders = [BitOrder::LsbFirst, BitOrder::MsbFirst];

        for width in widths {
            for endian in endians {
                for order in orders {
                    let mut w = WordBitWriter::new(width, endian, order);
                    w.write_bit(true);
                    w.write(0b10110, 5).unwrap();
                    w.write(0xDEAD_BEEF, 32).unwrap();
                    w.write_elias_gamma(1, EliasPolarity::ZeroPrefix).unwrap();
                    w.write_elias_gamma(42, EliasPolarity::OnePrefix).unwrap();
                    w.write(0x123, 9).unwrap();
                    let mut bytes = w.finish();
                    assert_eq!(bytes.len() % width.bytes(), 0);

                    // Append trailing partial-word garbage; reader must ignore it.
                    let complete_len = bytes.len();
                    bytes.push(0xFF);

                    let mut r = WordBitReader::new(&bytes, width, endian, order);
                    assert_eq!(r.remaining_bits(), (complete_len as u64) * 8);
                    assert_eq!(r.read_bit(), Some(true));
                    assert_eq!(r.read_checked(5).unwrap(), 0b10110);
                    assert_eq!(r.read_checked(32).unwrap(), 0xDEAD_BEEF);
                    assert_eq!(r.read_elias_gamma(EliasPolarity::ZeroPrefix), Some(1));
                    assert_eq!(r.read_elias_gamma(EliasPolarity::OnePrefix), Some(42));
                    assert_eq!(r.read_checked(9).unwrap(), 0x123);
                    assert_eq!(r.byte_extent() % width.bytes(), 0);
                    assert_eq!(r.byte_extent(), complete_len);
                    assert!(r.read_checked(33).is_err());
                }
            }
        }

        // Convenience constructors.
        let mut w32 = WordBitWriter::u32_le_msb();
        w32.write(0xABC, 12).unwrap();
        let b32 = w32.finish();
        assert_eq!(b32.len(), 4);
        let mut r32 = WordBitReader::u32_le_msb(&b32);
        assert_eq!(r32.read(12), Some(0xABC));

        let mut w16 = WordBitWriter::u16_le_msb();
        w16.write(0x3A, 6).unwrap();
        let b16 = w16.finish();
        assert_eq!(b16.len(), 2);
        let mut r16 = WordBitReader::u16_le_msb(&b16);
        assert_eq!(r16.read(6), Some(0x3A));
    }
}
