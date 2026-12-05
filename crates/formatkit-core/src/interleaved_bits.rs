//! Control-bit streams whose operand bytes share the control-byte cursor.
//!
//! These cursors are deliberately separate from [`crate::LsbBitCursor`]. A
//! raw byte may be consumed while control bits from an earlier byte remain
//! buffered; the next control byte is fetched from the then-current stream
//! position only after that buffered group is exhausted.

use crate::bit_cursor::BitOrder;
use crate::prelude::*;

/// Reader for an interleaved control-bit/raw-byte stream.
///
/// `MSB_FIRST` selects the order of bits within each control byte. Reads are
/// allocation-free. Exhausted control and raw-byte reads leave the cursor
/// unchanged.
#[derive(Debug, Clone)]
pub struct InterleavedBitReader<'a, const MSB_FIRST: bool> {
    bytes: &'a [u8],
    origin: usize,
    next_byte: usize,
    control: u8,
    control_bits_left: u8,
}

/// MSB-first interleaved stream reader.
pub type MsbInterleavedBitReader<'a> = InterleavedBitReader<'a, true>;
/// LSB-first interleaved stream reader.
pub type LsbInterleavedBitReader<'a> = InterleavedBitReader<'a, false>;

impl<'a, const MSB_FIRST: bool> InterleavedBitReader<'a, MSB_FIRST> {
    /// Start at byte zero. The first control byte is loaded lazily.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            origin: 0,
            next_byte: 0,
            control: 0,
            control_bits_left: 0,
        }
    }

    /// Start at an absolute byte position, returning `None` when it lies past
    /// the input. A position exactly at EOF is valid but cannot yield data.
    #[must_use]
    pub fn at(bytes: &'a [u8], position: usize) -> Option<Self> {
        (position <= bytes.len()).then_some(Self {
            bytes,
            origin: position,
            next_byte: position,
            control: 0,
            control_bits_left: 0,
        })
    }

    /// Consume one control bit, loading a new control byte only when the prior
    /// one has no bits left.
    pub fn read_bit(&mut self) -> Option<bool> {
        if self.control_bits_left == 0 {
            let control = *self.bytes.get(self.next_byte)?;
            self.control = control;
            self.next_byte += 1;
            self.control_bits_left = 8;
        }
        let shift = if MSB_FIRST {
            self.control_bits_left - 1
        } else {
            8 - self.control_bits_left
        };
        let bit = self.control & (1 << shift) != 0;
        self.control_bits_left -= 1;
        Some(bit)
    }

    /// Consume the next raw byte without discarding buffered control bits.
    pub fn read_byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.next_byte)?;
        self.next_byte += 1;
        Some(byte)
    }

    /// Consume an exact raw-byte slice without discarding buffered control
    /// bits. Overflow or exhaustion leaves the cursor unchanged.
    pub fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.next_byte.checked_add(length)?;
        let bytes = self.bytes.get(self.next_byte..end)?;
        self.next_byte = end;
        Some(bytes)
    }

    /// Absolute position of the next control or raw byte in the source.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.next_byte
    }

    /// Number of source bytes consumed since construction.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.next_byte - self.origin
    }

    /// Control bits still buffered from the last loaded control byte.
    #[must_use]
    pub const fn buffered_control_bits(&self) -> u8 {
        self.control_bits_left
    }
}

/// Writer for an interleaved control-bit/raw-byte stream.
///
/// A control-byte slot is reserved at the current stream end when its first bit
/// is written. Raw bytes are then appended while that slot continues to fill.
/// `MSB_FIRST` selects the order of bits within each control byte.
#[derive(Debug, Clone, Default)]
pub struct InterleavedBitWriter<const MSB_FIRST: bool> {
    bytes: Vec<u8>,
    control_position: usize,
    control_mask: u8,
}

/// MSB-first interleaved stream writer.
pub type MsbInterleavedBitWriter = InterleavedBitWriter<true>;
/// LSB-first interleaved stream writer.
pub type LsbInterleavedBitWriter = InterleavedBitWriter<false>;

impl<const MSB_FIRST: bool> InterleavedBitWriter<MSB_FIRST> {
    /// Create an empty stream.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            control_position: 0,
            control_mask: 0,
        }
    }

    /// Create an empty stream with storage for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            control_position: 0,
            control_mask: 0,
        }
    }

    /// Reserve exact additional byte capacity, forwarding `Vec`'s allocation
    /// failure without changing the stream.
    pub fn try_reserve_exact(
        &mut self,
        additional: usize,
    ) -> core::result::Result<(), alloc::collections::TryReserveError> {
        self.bytes.try_reserve_exact(additional)
    }

    /// Append one control bit.
    pub fn write_bit(&mut self, bit: bool) {
        if self.control_mask == 0 {
            self.control_position = self.bytes.len();
            self.bytes.push(0);
            self.control_mask = if MSB_FIRST { 0x80 } else { 0x01 };
        }
        if bit {
            self.bytes[self.control_position] |= self.control_mask;
        }
        if MSB_FIRST {
            self.control_mask >>= 1;
        } else {
            self.control_mask <<= 1;
        }
    }

    /// Append one raw byte while retaining the current control group.
    pub fn write_byte(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    /// Append raw bytes while retaining the current control group.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Current encoded byte extent.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.bytes.len()
    }

    /// Control bits already written into the current control byte.
    #[must_use]
    pub const fn buffered_control_bits(&self) -> u8 {
        if self.control_mask == 0 {
            0
        } else if MSB_FIRST {
            7 - self.control_mask.trailing_zeros() as u8
        } else {
            self.control_mask.trailing_zeros() as u8
        }
    }

    /// Borrow the complete stream. Partially filled control bytes are already
    /// patched and unused bits are zero.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Finish and return the encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Control-word width and byte order for [`InterleavedWordReader`] and [`InterleavedWordWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterleavedWordWidth {
    /// 8-bit control byte.
    U8,
    /// 16-bit little-endian control word.
    U16Le,
    /// 16-bit big-endian control word.
    U16Be,
    /// 32-bit little-endian control word.
    U32Le,
    /// 32-bit big-endian control word.
    U32Be,
}

impl InterleavedWordWidth {
    /// Number of bytes occupied by one control word.
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16Le | Self::U16Be => 2,
            Self::U32Le | Self::U32Be => 4,
        }
    }

    /// Number of control bits carried by one control word.
    #[must_use]
    pub const fn bit_len(self) -> u8 {
        match self {
            Self::U8 => 8,
            Self::U16Le | Self::U16Be => 16,
            Self::U32Le | Self::U32Be => 32,
        }
    }

    fn read_word(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let end = offset.checked_add(self.byte_len())?;
        let slice = bytes.get(offset..end)?;
        Some(match self {
            Self::U8 => u32::from(slice[0]),
            Self::U16Le => u32::from(u16::from_le_bytes([slice[0], slice[1]])),
            Self::U16Be => u32::from(u16::from_be_bytes([slice[0], slice[1]])),
            Self::U32Le => u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
            Self::U32Be => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]),
        })
    }

    fn write_word(self, dst: &mut [u8], word: u32) {
        match self {
            Self::U8 => dst[0] = word as u8,
            Self::U16Le => dst[..2].copy_from_slice(&(word as u16).to_le_bytes()),
            Self::U16Be => dst[..2].copy_from_slice(&(word as u16).to_be_bytes()),
            Self::U32Le => dst[..4].copy_from_slice(&word.to_le_bytes()),
            Self::U32Be => dst[..4].copy_from_slice(&word.to_be_bytes()),
        }
    }
}

/// When the next control word is loaded or reserved in an interleaved word stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RefillPolicy {
    /// Load/reserve the next control word only when a bit is requested and the
    /// current control word has been exhausted.
    #[default]
    Lazy,
    /// Preload/reserve the first control word at construction, and immediately
    /// load/reserve the next control word as soon as the last bit of the current
    /// control word is consumed/written.
    Eager,
}

/// Reader for an interleaved control-word / raw-byte stream.
///
/// Generalizes [`InterleavedBitReader`] to 8-, 16-, and 32-bit control words
/// with explicit [`BitOrder`] and [`RefillPolicy`]. All reads are
/// allocation-free and transactional on truncation or invalid bit counts.
#[derive(Debug, Clone)]
pub struct InterleavedWordReader<'a> {
    bytes: &'a [u8],
    origin: usize,
    next_byte: usize,
    width: InterleavedWordWidth,
    order: BitOrder,
    refill: RefillPolicy,
    control: u32,
    control_bits_left: u8,
}

impl<'a> InterleavedWordReader<'a> {
    /// Start at byte zero.
    ///
    /// In [`RefillPolicy::Eager`] mode, preloads the initial control word if
    /// enough bytes are present; if the input is shorter than one control word,
    /// no bytes are consumed and the first bit read returns `None`. Use
    /// [`Self::try_new`] when eager preloading must fail on short inputs.
    #[must_use]
    pub fn new(
        bytes: &'a [u8],
        width: InterleavedWordWidth,
        order: BitOrder,
        refill: RefillPolicy,
    ) -> Self {
        let mut reader = Self {
            bytes,
            origin: 0,
            next_byte: 0,
            width,
            order,
            refill,
            control: 0,
            control_bits_left: 0,
        };
        if refill == RefillPolicy::Eager {
            let _ = reader.load_control_word();
        }
        reader
    }

    /// Start at byte zero, returning `None` if `refill == RefillPolicy::Eager`
    /// and `bytes` is shorter than one control word.
    #[must_use]
    pub fn try_new(
        bytes: &'a [u8],
        width: InterleavedWordWidth,
        order: BitOrder,
        refill: RefillPolicy,
    ) -> Option<Self> {
        Self::at(bytes, 0, width, order, refill)
    }

    /// Start at an absolute byte position, returning `None` when `position`
    /// lies past the input or when `refill == RefillPolicy::Eager` and fewer
    /// than one control word remains.
    #[must_use]
    pub fn at(
        bytes: &'a [u8],
        position: usize,
        width: InterleavedWordWidth,
        order: BitOrder,
        refill: RefillPolicy,
    ) -> Option<Self> {
        if position > bytes.len() {
            return None;
        }
        let mut reader = Self {
            bytes,
            origin: position,
            next_byte: position,
            width,
            order,
            refill,
            control: 0,
            control_bits_left: 0,
        };
        if refill == RefillPolicy::Eager && !reader.load_control_word() {
            return None;
        }
        Some(reader)
    }

    fn load_control_word(&mut self) -> bool {
        let Some(word) = self.width.read_word(self.bytes, self.next_byte) else {
            return false;
        };
        self.control = word;
        self.next_byte += self.width.byte_len();
        self.control_bits_left = self.width.bit_len();
        true
    }

    /// Consume one control bit.
    ///
    /// Transactional: returns `None` without mutating the cursor if no control
    /// bits remain and fewer than one control word is available in the input.
    pub fn read_bit(&mut self) -> Option<bool> {
        if self.control_bits_left == 0 && !self.load_control_word() {
            return None;
        }
        let bit = match self.order {
            BitOrder::LsbFirst => {
                let b = (self.control & 1) != 0;
                self.control >>= 1;
                b
            }
            BitOrder::MsbFirst => {
                let shift = self.control_bits_left - 1;
                ((self.control >> shift) & 1) != 0
            }
        };
        self.control_bits_left -= 1;
        if self.refill == RefillPolicy::Eager && self.control_bits_left == 0 {
            let _ = self.load_control_word();
        }
        Some(bit)
    }

    /// Consume `count` control bits (`0..=32`) and assemble them MSB-first
    /// (first bit read becomes the most significant bit of the result).
    ///
    /// Transactional: returns `None` without mutating the cursor if `count > 32`
    /// or if the stream runs out of control bits.
    pub fn read_bits_msb(&mut self, count: u8) -> Option<u32> {
        if count > 32 {
            return None;
        }
        let saved = self.clone();
        let mut value = 0u32;
        for _ in 0..count {
            let Some(bit) = self.read_bit() else {
                *self = saved;
                return None;
            };
            value = (value << 1) | u32::from(bit);
        }
        Some(value)
    }

    /// Consume `count` control bits (`0..=32`) and assemble them LSB-first
    /// (first bit read becomes bit 0 of the result).
    ///
    /// Transactional: returns `None` without mutating the cursor if `count > 32`
    /// or if the stream runs out of control bits.
    pub fn read_bits_lsb(&mut self, count: u8) -> Option<u32> {
        if count > 32 {
            return None;
        }
        let saved = self.clone();
        let mut value = 0u32;
        for i in 0..count {
            let Some(bit) = self.read_bit() else {
                *self = saved;
                return None;
            };
            value |= u32::from(bit) << i;
        }
        Some(value)
    }

    /// Consume one raw `u8` without discarding buffered control bits.
    pub fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.next_byte)?;
        self.next_byte += 1;
        Some(byte)
    }

    /// Consume a little-endian `u16` without discarding buffered control bits.
    pub fn read_u16_le(&mut self) -> Option<u16> {
        let b = self.read_bytes(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    /// Consume a big-endian `u16` without discarding buffered control bits.
    pub fn read_u16_be(&mut self) -> Option<u16> {
        let b = self.read_bytes(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Consume a little-endian `u32` without discarding buffered control bits.
    pub fn read_u32_le(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Consume a big-endian `u32` without discarding buffered control bits.
    pub fn read_u32_be(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Consume an exact raw-byte slice without discarding buffered control
    /// bits. Overflow or exhaustion leaves the cursor unchanged.
    pub fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.next_byte.checked_add(length)?;
        let bytes = self.bytes.get(self.next_byte..end)?;
        self.next_byte = end;
        Some(bytes)
    }

    /// Absolute position of the next control word or raw byte in the source.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.next_byte
    }

    /// Number of source bytes consumed since construction.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.next_byte - self.origin
    }

    /// Number of unread raw bytes remaining in the source.
    #[must_use]
    pub const fn remaining_bytes(&self) -> usize {
        self.bytes.len() - self.next_byte
    }

    /// Control bits still buffered from the current control word.
    #[must_use]
    pub const fn buffered_control_bits(&self) -> u8 {
        self.control_bits_left
    }

    /// The unconsumed control bits packed into the low [`Self::buffered_control_bits`]
    /// bits (zero when no control bits are buffered).
    #[must_use]
    pub const fn remaining_control_bits_value(&self) -> u32 {
        if self.control_bits_left == 0 {
            0
        } else if self.control_bits_left == 32 {
            self.control
        } else {
            self.control & ((1u32 << self.control_bits_left) - 1)
        }
    }
}

/// Writer for an interleaved control-word / raw-byte stream.
///
/// Control words are patched in place as bits are written, so [`Self::as_bytes`]
/// and [`Self::into_bytes`] always observe complete, valid output with unused
/// trailing control bits zeroed.
#[derive(Debug, Clone)]
pub struct InterleavedWordWriter {
    bytes: Vec<u8>,
    width: InterleavedWordWidth,
    order: BitOrder,
    refill: RefillPolicy,
    control_position: usize,
    control_word: u32,
    control_bits_used: u8,
    has_slot: bool,
}

impl InterleavedWordWriter {
    /// Create an empty stream with the specified control-word width, bit order,
    /// and refill policy.
    #[must_use]
    pub fn new(width: InterleavedWordWidth, order: BitOrder, refill: RefillPolicy) -> Self {
        Self::with_capacity(0, width, order, refill)
    }

    /// Create an empty stream pre-allocated for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(
        capacity: usize,
        width: InterleavedWordWidth,
        order: BitOrder,
        refill: RefillPolicy,
    ) -> Self {
        let mut writer = Self {
            bytes: Vec::with_capacity(capacity),
            width,
            order,
            refill,
            control_position: 0,
            control_word: 0,
            control_bits_used: 0,
            has_slot: false,
        };
        if refill == RefillPolicy::Eager {
            writer.reserve_slot();
        }
        writer
    }

    fn reserve_slot(&mut self) {
        self.control_position = self.bytes.len();
        self.bytes
            .resize(self.bytes.len() + self.width.byte_len(), 0);
        self.control_word = 0;
        self.control_bits_used = 0;
        self.has_slot = true;
    }

    /// Append one control bit, patching the current control word in place.
    pub fn write_bit(&mut self, bit: bool) {
        if !self.has_slot {
            self.reserve_slot();
        }
        if bit {
            let shift = match self.order {
                BitOrder::LsbFirst => self.control_bits_used,
                BitOrder::MsbFirst => self.width.bit_len() - 1 - self.control_bits_used,
            };
            self.control_word |= 1u32 << shift;
            let end = self.control_position + self.width.byte_len();
            self.width.write_word(
                &mut self.bytes[self.control_position..end],
                self.control_word,
            );
        }
        self.control_bits_used += 1;
        if self.control_bits_used == self.width.bit_len() {
            self.control_word = 0;
            self.control_bits_used = 0;
            if self.refill == RefillPolicy::Eager {
                self.reserve_slot();
            } else {
                self.has_slot = false;
            }
        }
    }

    /// Append `count` control bits (`0..=32`) from `value`, most significant bit first.
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer if `count > 32`.
    pub fn write_bits_msb(&mut self, value: u32, count: u8) -> crate::Result<()> {
        if count > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit count",
                value: u64::from(count),
            });
        }
        for i in (0..count).rev() {
            self.write_bit(((value >> i) & 1) != 0);
        }
        Ok(())
    }

    /// Append `count` control bits (`0..=32`) from `value`, least significant bit first.
    ///
    /// Returns [`crate::Error::InvalidField`] without mutating the writer if `count > 32`.
    pub fn write_bits_lsb(&mut self, value: u32, count: u8) -> crate::Result<()> {
        if count > 32 {
            return Err(crate::Error::InvalidField {
                what: "bit count",
                value: u64::from(count),
            });
        }
        for i in 0..count {
            self.write_bit(((value >> i) & 1) != 0);
        }
        Ok(())
    }

    /// Append one raw `u8` while retaining the current control word.
    pub fn write_u8(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    /// Append a little-endian `u16` while retaining the current control word.
    pub fn write_u16_le(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a big-endian `u16` while retaining the current control word.
    pub fn write_u16_be(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Append a little-endian `u32` while retaining the current control word.
    pub fn write_u32_le(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a big-endian `u32` while retaining the current control word.
    pub fn write_u32_be(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Append raw bytes while retaining the current control word.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Current encoded byte extent.
    #[must_use]
    pub const fn byte_extent(&self) -> usize {
        self.bytes.len()
    }

    /// Control bits already written into the current control word.
    #[must_use]
    pub const fn buffered_control_bits(&self) -> u8 {
        self.control_bits_used
    }

    /// Borrow the complete stream. Partially filled control words are already
    /// patched in place and unused bits are zero.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Finish and return the encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct FrozenReader<'a, const MSB_FIRST: bool> {
        bytes: &'a [u8],
        position: usize,
        control: u8,
        bits_left: u8,
    }

    impl<'a, const MSB_FIRST: bool> FrozenReader<'a, MSB_FIRST> {
        fn new(bytes: &'a [u8], position: usize) -> Self {
            Self {
                bytes,
                position,
                control: 0,
                bits_left: 0,
            }
        }

        fn bit(&mut self) -> Option<bool> {
            if self.bits_left == 0 {
                self.control = *self.bytes.get(self.position)?;
                self.position += 1;
                self.bits_left = 8;
            }
            let shift = if MSB_FIRST {
                self.bits_left - 1
            } else {
                8 - self.bits_left
            };
            let bit = self.control & (1 << shift) != 0;
            self.bits_left -= 1;
            Some(bit)
        }

        fn byte(&mut self) -> Option<u8> {
            let byte = *self.bytes.get(self.position)?;
            self.position += 1;
            Some(byte)
        }
    }

    fn reference<const MSB_FIRST: bool>(steps: &[(bool, u8)]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut control_position = None;
        let mut used = 0u8;
        for &(is_bit, value) in steps {
            if is_bit {
                let position = match control_position {
                    Some(position) if used < 8 => position,
                    _ => {
                        let position = output.len();
                        output.push(0);
                        control_position = Some(position);
                        used = 0;
                        position
                    }
                };
                if value != 0 {
                    let shift = if MSB_FIRST { 7 - used } else { used };
                    output[position] |= 1 << shift;
                }
                used += 1;
            } else {
                output.push(value);
            }
        }
        output
    }

    fn writer_matches_frozen_oracle<const MSB_FIRST: bool>() {
        let mut state = 0x1357_2468u32;
        for length in 0..256usize {
            let mut steps = Vec::new();
            let mut writer = InterleavedBitWriter::<MSB_FIRST>::new();
            for index in 0..length {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if index % 3 == 0 || state & 3 == 0 {
                    let bit = (state >> 31) != 0;
                    steps.push((true, u8::from(bit)));
                    writer.write_bit(bit);
                } else {
                    let byte = (state >> 16) as u8;
                    steps.push((false, byte));
                    writer.write_byte(byte);
                }
            }
            assert_eq!(writer.as_bytes(), reference::<MSB_FIRST>(&steps));
            assert_eq!(writer.byte_extent(), writer.as_bytes().len());
        }
    }

    fn reader_matches_frozen_oracle<const MSB_FIRST: bool>() {
        let mut source = [0u8; 96];
        let mut state = 0xc001_d00du32;
        for byte in &mut source {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (state >> 16) as u8;
        }
        for origin in 0..=source.len() {
            let mut shared = InterleavedBitReader::<MSB_FIRST>::at(&source, origin).unwrap();
            let mut frozen = FrozenReader::<MSB_FIRST>::new(&source, origin);
            for step in 0..320u32 {
                state = state.rotate_left(5) ^ step.wrapping_mul(0x9e37_79b9);
                if state & 3 == 0 {
                    assert_eq!(shared.read_byte(), frozen.byte());
                } else {
                    assert_eq!(shared.read_bit(), frozen.bit());
                }
                assert_eq!(shared.position(), frozen.position);
                assert_eq!(shared.byte_extent(), frozen.position - origin);
                assert_eq!(shared.buffered_control_bits(), frozen.bits_left);
            }
        }
    }

    #[test]
    fn both_writer_orders_match_frozen_oracles() {
        writer_matches_frozen_oracle::<true>();
        writer_matches_frozen_oracle::<false>();
    }

    #[test]
    fn both_reader_orders_match_frozen_oracles() {
        reader_matches_frozen_oracle::<true>();
        reader_matches_frozen_oracle::<false>();
    }

    #[test]
    fn readers_preserve_control_bits_across_raw_bytes() {
        let bytes = [0xa5, 0x11, 0x22, 0x3c, 0x33];
        let mut msb = MsbInterleavedBitReader::new(&bytes);
        assert_eq!(msb.read_bit(), Some(true));
        assert_eq!(msb.read_bytes(2), Some(&bytes[1..3]));
        assert_eq!(
            (0..7).map(|_| msb.read_bit()).collect::<Vec<_>>(),
            [
                Some(false),
                Some(true),
                Some(false),
                Some(false),
                Some(true),
                Some(false),
                Some(true)
            ]
        );
        assert_eq!(msb.read_bit(), Some(false));
        assert_eq!(msb.read_byte(), Some(0x33));
        assert_eq!(msb.byte_extent(), bytes.len());

        let mut lsb = LsbInterleavedBitReader::new(&bytes);
        assert_eq!(
            (0..4).map(|_| lsb.read_bit()).collect::<Vec<_>>(),
            [Some(true), Some(false), Some(true), Some(false)]
        );
        assert_eq!(lsb.read_byte(), Some(0x11));
        assert_eq!(lsb.position(), 2);
        assert_eq!(lsb.buffered_control_bits(), 4);
    }

    #[test]
    fn exhaustion_and_overflow_are_transactional() {
        let bytes = [0x80, 0x00];
        let mut reader = MsbInterleavedBitReader::at(&bytes, 1).unwrap();
        assert_eq!(reader.read_bit(), Some(false));
        let before = (
            reader.position(),
            reader.byte_extent(),
            reader.buffered_control_bits(),
        );
        assert_eq!(reader.read_bytes(usize::MAX), None);
        assert_eq!(reader.read_byte(), None);
        assert_eq!(
            (
                reader.position(),
                reader.byte_extent(),
                reader.buffered_control_bits(),
            ),
            before
        );
        for _ in 0..7 {
            assert_eq!(reader.read_bit(), Some(false));
        }
        let before = (reader.position(), reader.buffered_control_bits());
        assert_eq!(reader.read_bit(), None);
        assert_eq!((reader.position(), reader.buffered_control_bits()), before);
        assert!(MsbInterleavedBitReader::at(&bytes, bytes.len() + 1).is_none());
    }

    #[test]
    fn partial_control_bytes_are_visible_without_finish_work() {
        let mut writer = LsbInterleavedBitWriter::with_capacity(4);
        writer.write_bit(true);
        writer.write_byte(0x55);
        writer.write_bit(true);
        writer.write_bytes(&[0xaa, 0xbb]);
        assert_eq!(writer.as_bytes(), [0x03, 0x55, 0xaa, 0xbb]);
        assert_eq!(writer.buffered_control_bits(), 2);
        assert_eq!(writer.into_bytes(), [0x03, 0x55, 0xaa, 0xbb]);
    }

    #[test]
    fn interleaved_word_reader_and_writer_round_trip_all_modes() {
        let widths = [
            InterleavedWordWidth::U8,
            InterleavedWordWidth::U16Le,
            InterleavedWordWidth::U16Be,
            InterleavedWordWidth::U32Le,
            InterleavedWordWidth::U32Be,
        ];
        let orders = [BitOrder::LsbFirst, BitOrder::MsbFirst];
        let refills = [RefillPolicy::Lazy, RefillPolicy::Eager];

        for width in widths {
            for order in orders {
                for refill in refills {
                    let mut w = InterleavedWordWriter::with_capacity(64, width, order, refill);
                    w.write_bit(true);
                    w.write_u8(0x42);
                    w.write_bits_msb(0b10110, 5).unwrap();
                    w.write_u16_le(0x1234);
                    w.write_u16_be(0x5678);
                    w.write_bits_lsb(0b1100_1010_0101, 12).unwrap();
                    w.write_u32_le(0xDEAD_BEEF);
                    w.write_u32_be(0xCAFE_BABE);
                    w.write_bits_msb(0x1234_5678, 32).unwrap();
                    w.write_bytes(b"end");
                    assert!(w.write_bits_msb(0, 33).is_err());
                    assert!(w.write_bits_lsb(0, 33).is_err());

                    let bytes = w.into_bytes();
                    let mut r =
                        InterleavedWordReader::try_new(&bytes, width, order, refill).unwrap();
                    assert_eq!(r.read_bit(), Some(true));
                    assert_eq!(r.read_u8(), Some(0x42));
                    assert_eq!(r.read_bits_msb(5), Some(0b10110));
                    assert_eq!(r.read_u16_le(), Some(0x1234));
                    assert_eq!(r.read_u16_be(), Some(0x5678));
                    assert_eq!(r.read_bits_lsb(12), Some(0b1100_1010_0101));
                    assert_eq!(r.read_u32_le(), Some(0xDEAD_BEEF));
                    assert_eq!(r.read_u32_be(), Some(0xCAFE_BABE));
                    assert_eq!(r.read_bits_msb(32), Some(0x1234_5678));
                    assert_eq!(r.read_bytes(3), Some(&b"end"[..]));
                    assert_eq!(r.remaining_bytes(), 0);
                    assert_eq!(r.byte_extent(), bytes.len());
                    assert_eq!(r.position(), bytes.len());
                    assert_eq!(r.remaining_control_bits_value(), 0);
                }
            }
        }
    }

    #[test]
    fn interleaved_word_reader_transactional_and_eager_short_input() {
        // Eager try_new / at rejects inputs shorter than one control word; new does not panic.
        assert!(InterleavedWordReader::try_new(
            &[0x01],
            InterleavedWordWidth::U16Le,
            BitOrder::LsbFirst,
            RefillPolicy::Eager
        )
        .is_none());
        let mut short_eager = InterleavedWordReader::new(
            &[0x01],
            InterleavedWordWidth::U16Le,
            BitOrder::LsbFirst,
            RefillPolicy::Eager,
        );
        assert_eq!(short_eager.read_bit(), None);
        assert_eq!(short_eager.position(), 0);

        // Transactional multi-bit read across exhaustion leaves state untouched.
        let bytes = [0b1010_0101u8];
        let mut r = InterleavedWordReader::new(
            &bytes,
            InterleavedWordWidth::U8,
            BitOrder::MsbFirst,
            RefillPolicy::Lazy,
        );
        assert_eq!(r.read_bits_msb(4), Some(0b1010));
        assert_eq!(r.buffered_control_bits(), 4);
        assert_eq!(r.remaining_control_bits_value(), 0b0101);
        let snap = (
            r.position(),
            r.buffered_control_bits(),
            r.remaining_control_bits_value(),
        );
        assert_eq!(r.read_bits_msb(5), None);
        assert_eq!(r.read_bits_lsb(5), None);
        assert_eq!(r.read_bits_msb(33), None);
        assert_eq!(
            (
                r.position(),
                r.buffered_control_bits(),
                r.remaining_control_bits_value()
            ),
            snap
        );
        assert_eq!(r.read_bits_msb(4), Some(0b0101));
        assert_eq!(r.remaining_control_bits_value(), 0);
    }
}
