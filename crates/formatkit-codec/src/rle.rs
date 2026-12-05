//! Unit-sized high-bit-flag packet run-length encoding (RLE).
//!
//! Each packet begins with a 1-byte header `flag`:
//! - When `flag & 0x80 != 0` (run packet), the next single unit of
//!   `unit_bytes` bytes is repeated `(flag & 0x7F) + min_run_len` times.
//! - When `flag & 0x80 == 0` (literal packet), `(flag & 0x7F) + min_literal_len`
//!   verbatim units follow.
//!
//! This single parameterization covers both byte-oriented packet RLE
//! (`unit_bytes = 1, min_run_len = 3, min_literal_len = 1`) and TGA-style
//! pixel-unit RLE (`unit_bytes = 1..=4, min_run_len = 1, min_literal_len = 1`).
//!
//! [`decode_tagged_rle`] and [`encode_tagged_rle`] frame a
//! [`HighBitRleConfig::BYTE_RUN3`] body with a [`crate::tagged_header`]
//! (tag [`TAG_RLE`], `0x30`).
//!
//! ```
//! use formatkit_codec::rle::{decode_tagged_rle, encode_tagged_rle};
//!
//! // Header (tag 0x30, size 7), run packet 0x81 = 4 x 'B', literal packet 0x02 = "XYZ".
//! let stream = [0x30, 7, 0, 0, 0x81, b'B', 0x02, b'X', b'Y', b'Z', 0xEE];
//! let decoded = decode_tagged_rle(&stream, 64).unwrap();
//! assert_eq!(decoded.bytes, b"BBBBXYZ");
//! assert_eq!(decoded.consumed, 10);
//! assert_eq!(encode_tagged_rle(b"BBBBXYZ").unwrap(), stream[..10]);
//! ```
//!
//! [`TAG_RLE`]: crate::tagged_header::TAG_RLE

use crate::prelude::*;

use formatkit_core::{Error, Result};

pub use crate::tagged_header::TAG_RLE;
use crate::tagged_header::{
    check_encode_len, expect_tagged_header, shift_truncated, write_tagged_header, TAGGED_HEADER_LEN,
};
use crate::DecodeOutcome;

/// Which polarity of the high flag bit denotes a run packet vs. a literal packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RleFlagPolarity {
    /// High bit set (`flag & high_bit != 0`) denotes a run packet; clear denotes a literal packet (default).
    #[default]
    RunIsHigh,
    /// High bit clear (`flag & high_bit == 0`) denotes a run packet; set denotes a literal packet.
    RunIsLow,
}

/// Width and byte order of each packet header flag in [`HighBitRleConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RleFlagWidth {
    /// 8-bit flag (high bit `0x80`, count mask `0x7F`; default).
    #[default]
    U8,
    /// Little-endian 16-bit flag (high bit `0x8000`, count mask `0x7FFF`).
    U16Le,
    /// Big-endian 16-bit flag (high bit `0x8000`, count mask `0x7FFF`).
    U16Be,
}

impl RleFlagWidth {
    #[inline]
    const fn byte_len(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16Le | Self::U16Be => 2,
        }
    }

    #[inline]
    const fn high_bit(self) -> u16 {
        match self {
            Self::U8 => 0x80,
            Self::U16Le | Self::U16Be => 0x8000,
        }
    }

    #[inline]
    const fn count_mask(self) -> u16 {
        match self {
            Self::U8 => 0x7F,
            Self::U16Le | Self::U16Be => 0x7FFF,
        }
    }

    #[inline]
    fn read(self, src: &[u8], cursor: &mut usize) -> Result<u16> {
        let len = self.byte_len();
        let end = cursor
            .checked_add(len)
            .ok_or_else(|| Error::Malformed("RLE flag offset overflow".into()))?;
        let slice = src.get(*cursor..end).ok_or(Error::Truncated {
            offset: *cursor,
            needed: len,
            available: src.len().saturating_sub(*cursor),
        })?;
        *cursor = end;
        Ok(match self {
            Self::U8 => u16::from(slice[0]),
            Self::U16Le => u16::from_le_bytes([slice[0], slice[1]]),
            Self::U16Be => u16::from_be_bytes([slice[0], slice[1]]),
        })
    }

    #[inline]
    fn write(self, out: &mut Vec<u8>, flag: u16) {
        match self {
            Self::U8 => out.push(flag as u8),
            Self::U16Le => out.extend_from_slice(&flag.to_le_bytes()),
            Self::U16Be => out.extend_from_slice(&flag.to_be_bytes()),
        }
    }
}

/// Stream termination rule for [`HighBitRleConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RleTermination {
    /// Decode until exactly `expected_units` units have been produced (default).
    #[default]
    ExactUnits,
    /// Stop cleanly upon reading a raw flag value of `0` (consuming the terminator),
    /// using `expected_units` as the maximum unit ceiling.
    ///
    /// Under `ZeroFlag`, raw flag `0` is reserved exclusively as the end-of-stream
    /// sentinel, so valid low-polarity packets encode raw counts in `1..=mask`
    /// (`count = (raw - 1) + min_len`).
    ZeroFlag,
    /// Decode until `src` is exhausted, using `expected_units` as the maximum unit ceiling.
    EndOfInput,
    /// Stop cleanly upon either reading a raw flag value of `0` (consuming the
    /// terminator) or exhausting `src`, using `expected_units` as the maximum
    /// unit ceiling.
    ZeroFlagOrEndOfInput,
}

/// How [`decode_high_bit_rle`] handles a packet whose decoded count is `0`
/// (possible when `min_run_len == 0` or `min_literal_len == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RleZeroCountPolicy {
    /// Treat a zero-count packet as a valid 1-flag no-op (default).
    #[default]
    Allow,
    /// Reject a zero-count packet with [`Error::InvalidField`].
    Reject,
    /// Treat a zero-count packet as a clean end-of-stream terminator.
    EndOfStream,
}

/// Configuration for a high-bit-flag packet RLE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HighBitRleConfig {
    /// Byte width of one atomic unit (for example `1` for bytes or `1..=4` for pixels).
    pub unit_bytes: usize,
    /// Minimum repeat count encoded by a run packet (may be `0`).
    pub min_run_len: usize,
    /// Minimum unit count encoded by a literal packet (may be `0`).
    pub min_literal_len: usize,
    /// High-bit polarity selecting run vs. literal packets (default [`RleFlagPolarity::RunIsHigh`]).
    pub polarity: RleFlagPolarity,
    /// Flag integer width and endianness (default [`RleFlagWidth::U8`]).
    pub flag_width: RleFlagWidth,
    /// Stream termination rule (default [`RleTermination::ExactUnits`]).
    pub termination: RleTermination,
    /// Policy when a decoded packet has `count == 0` (default [`RleZeroCountPolicy::Allow`]).
    pub zero_count_policy: RleZeroCountPolicy,
}

impl HighBitRleConfig {
    /// Byte-oriented packet RLE with runs of `3..=130` and literals of `1..=128`.
    pub const BYTE_RUN3: Self = Self::new(1, 3, 1);

    /// Construct a new [`HighBitRleConfig`] with default `U8`, `RunIsHigh`, `ExactUnits`,
    /// and [`RleZeroCountPolicy::Allow`].
    #[must_use]
    pub const fn new(unit_bytes: usize, min_run_len: usize, min_literal_len: usize) -> Self {
        Self {
            unit_bytes,
            min_run_len,
            min_literal_len,
            polarity: RleFlagPolarity::RunIsHigh,
            flag_width: RleFlagWidth::U8,
            termination: RleTermination::ExactUnits,
            zero_count_policy: RleZeroCountPolicy::Allow,
        }
    }

    /// Pixel-unit packet RLE with runs and literals of `1..=128` units.
    #[must_use]
    pub const fn pixel_units(unit_bytes: usize) -> Self {
        Self::new(unit_bytes, 1, 1)
    }

    /// Set [`HighBitRleConfig::unit_bytes`].
    #[must_use]
    pub const fn with_unit_bytes(mut self, unit_bytes: usize) -> Self {
        self.unit_bytes = unit_bytes;
        self
    }

    /// Set [`HighBitRleConfig::min_run_len`].
    #[must_use]
    pub const fn with_min_run_len(mut self, min_run_len: usize) -> Self {
        self.min_run_len = min_run_len;
        self
    }

    /// Set [`HighBitRleConfig::min_literal_len`].
    #[must_use]
    pub const fn with_min_literal_len(mut self, min_literal_len: usize) -> Self {
        self.min_literal_len = min_literal_len;
        self
    }

    /// Set [`HighBitRleConfig::polarity`].
    #[must_use]
    pub const fn with_polarity(mut self, polarity: RleFlagPolarity) -> Self {
        self.polarity = polarity;
        self
    }

    /// Set [`HighBitRleConfig::flag_width`].
    #[must_use]
    pub const fn with_flag_width(mut self, flag_width: RleFlagWidth) -> Self {
        self.flag_width = flag_width;
        self
    }

    /// Set [`HighBitRleConfig::termination`].
    #[must_use]
    pub const fn with_termination(mut self, termination: RleTermination) -> Self {
        self.termination = termination;
        self
    }

    /// Set [`HighBitRleConfig::zero_count_policy`].
    #[must_use]
    pub const fn with_zero_count_policy(mut self, policy: RleZeroCountPolicy) -> Self {
        self.zero_count_policy = policy;
        self
    }

    fn validate(self) -> Result<()> {
        if self.unit_bytes == 0 {
            return Err(Error::InvalidField {
                what: "RLE unit_bytes",
                value: 0,
            });
        }
        Ok(())
    }
}

/// Decode a high-bit-flag packet RLE stream according to `config`.
///
/// Under [`RleTermination::ExactUnits`], decodes exactly `expected_units` units.
/// Under [`RleTermination::ZeroFlag`], [`RleTermination::EndOfInput`], or
/// [`RleTermination::ZeroFlagOrEndOfInput`], `expected_units` acts as the
/// maximum unit ceiling.
pub fn decode_high_bit_rle(
    src: &[u8],
    expected_units: usize,
    config: HighBitRleConfig,
) -> Result<DecodeOutcome> {
    config.validate()?;
    let expected_bytes = expected_units
        .checked_mul(config.unit_bytes)
        .ok_or_else(|| Error::Malformed("RLE expected byte length overflow".into()))?;
    let mut out = Vec::with_capacity(expected_bytes.min(64 * 1024));
    let mut cursor = 0usize;
    let mut units_written = 0usize;
    let high_bit = config.flag_width.high_bit();
    let mask = config.flag_width.count_mask();
    let zero_flag_term = matches!(
        config.termination,
        RleTermination::ZeroFlag | RleTermination::ZeroFlagOrEndOfInput
    );

    loop {
        match config.termination {
            RleTermination::ExactUnits => {
                if units_written >= expected_units {
                    break;
                }
            }
            RleTermination::EndOfInput | RleTermination::ZeroFlagOrEndOfInput => {
                if cursor >= src.len() {
                    break;
                }
            }
            RleTermination::ZeroFlag => {}
        }

        let flag = config.flag_width.read(src, &mut cursor)?;
        if zero_flag_term && flag == 0 {
            break;
        }

        let high_set = (flag & high_bit) != 0;
        let is_run = match config.polarity {
            RleFlagPolarity::RunIsHigh => high_set,
            RleFlagPolarity::RunIsLow => !high_set,
        };
        let raw_count = usize::from(flag & mask);
        let bias = if zero_flag_term && !high_set {
            // raw_count is guaranteed >= 1 because flag != 0 and high_bit is clear.
            raw_count - 1
        } else {
            raw_count
        };

        if is_run {
            let count = bias
                .checked_add(config.min_run_len)
                .ok_or_else(|| Error::Malformed("RLE run length overflow".into()))?;
            if count == 0 {
                match config.zero_count_policy {
                    RleZeroCountPolicy::Allow => {
                        let end = cursor.checked_add(config.unit_bytes).ok_or_else(|| {
                            Error::Malformed("RLE run packet offset overflow".into())
                        })?;
                        if end > src.len() {
                            return Err(Error::Truncated {
                                offset: cursor,
                                needed: config.unit_bytes,
                                available: src.len().saturating_sub(cursor),
                            });
                        }
                        cursor = end;
                        continue;
                    }
                    RleZeroCountPolicy::Reject => {
                        return Err(Error::InvalidField {
                            what: "RLE run count",
                            value: 0,
                        });
                    }
                    RleZeroCountPolicy::EndOfStream => break,
                }
            }
            let next_units = units_written
                .checked_add(count)
                .filter(|&total| total <= expected_units)
                .ok_or_else(|| {
                    Error::Malformed("RLE run packet overruns expected output".into())
                })?;
            let end = cursor
                .checked_add(config.unit_bytes)
                .ok_or_else(|| Error::Malformed("RLE run packet offset overflow".into()))?;
            let unit = src.get(cursor..end).ok_or(Error::Truncated {
                offset: cursor,
                needed: config.unit_bytes,
                available: src.len().saturating_sub(cursor),
            })?;
            cursor = end;
            for _ in 0..count {
                out.extend_from_slice(unit);
            }
            units_written = next_units;
        } else {
            let count = bias
                .checked_add(config.min_literal_len)
                .ok_or_else(|| Error::Malformed("RLE literal length overflow".into()))?;
            if count == 0 {
                match config.zero_count_policy {
                    RleZeroCountPolicy::Allow => continue,
                    RleZeroCountPolicy::Reject => {
                        return Err(Error::InvalidField {
                            what: "RLE literal count",
                            value: 0,
                        });
                    }
                    RleZeroCountPolicy::EndOfStream => break,
                }
            }
            let next_units = units_written
                .checked_add(count)
                .filter(|&total| total <= expected_units)
                .ok_or_else(|| {
                    Error::Malformed("RLE literal packet overruns expected output".into())
                })?;
            let byte_len = count
                .checked_mul(config.unit_bytes)
                .ok_or_else(|| Error::Malformed("RLE literal byte length overflow".into()))?;
            let end = cursor
                .checked_add(byte_len)
                .ok_or_else(|| Error::Malformed("RLE literal packet offset overflow".into()))?;
            let raw = src.get(cursor..end).ok_or(Error::Truncated {
                offset: cursor,
                needed: byte_len,
                available: src.len().saturating_sub(cursor),
            })?;
            cursor = end;
            out.extend_from_slice(raw);
            units_written = next_units;
        }
    }

    if config.termination == RleTermination::ExactUnits && units_written < expected_units {
        return Err(Error::Malformed(
            "RLE stream ended before expected_units were produced".into(),
        ));
    }

    Ok(DecodeOutcome {
        bytes: out,
        consumed: cursor,
    })
}

/// Encode `src` (whose length must be a multiple of `config.unit_bytes`) using
/// high-bit-flag packet RLE.
///
/// When [`HighBitRleConfig::termination`] is [`RleTermination::ZeroFlag`] or
/// [`RleTermination::ZeroFlagOrEndOfInput`], appends a trailing zero flag
/// terminator and ensures no low-polarity packet encodes a raw `0` flag.
pub fn encode_high_bit_rle(src: &[u8], config: HighBitRleConfig) -> Result<Vec<u8>> {
    config.validate()?;
    if !src.len().is_multiple_of(config.unit_bytes) {
        return Err(Error::InvalidField {
            what: "RLE input byte length",
            value: src.len() as u64,
        });
    }
    let zero_flag = matches!(
        config.termination,
        RleTermination::ZeroFlag | RleTermination::ZeroFlagOrEndOfInput
    );
    let mut out = Vec::new();
    if src.is_empty() {
        if zero_flag {
            config.flag_width.write(&mut out, 0);
        }
        return Ok(out);
    }

    let unit_bytes = config.unit_bytes;
    let total_units = src.len() / unit_bytes;
    let high_bit = config.flag_width.high_bit();
    let mask = usize::from(config.flag_width.count_mask());

    let run_uses_high = config.polarity == RleFlagPolarity::RunIsHigh;
    let lit_uses_high = !run_uses_high;
    let run_zero_shift = usize::from(zero_flag && !run_uses_high);
    let lit_zero_shift = usize::from(zero_flag && !lit_uses_high);

    let max_run = config.min_run_len.saturating_add(mask - run_zero_shift);
    let max_lit = config.min_literal_len.saturating_add(mask - lit_zero_shift);
    let run_threshold = config.min_run_len.max(2);

    let unit_at = |idx: usize| &src[idx * unit_bytes..(idx + 1) * unit_bytes];

    let mut i = 0usize;
    let mut lit_start = 0usize;

    let flush_literals = |out: &mut Vec<u8>, start: usize, end: usize| -> Result<()> {
        let mut pos = start;
        while pos < end {
            let chunk = (end - pos).min(max_lit);
            if chunk < config.min_literal_len {
                return Err(Error::Unsupported(
                    "RLE literal run shorter than min_literal_len".into(),
                ));
            }
            let raw = (chunk - config.min_literal_len + lit_zero_shift) as u16;
            let flag = if lit_uses_high { high_bit | raw } else { raw };
            config.flag_width.write(out, flag);
            out.extend_from_slice(&src[pos * unit_bytes..(pos + chunk) * unit_bytes]);
            pos += chunk;
        }
        Ok(())
    };

    while i < total_units {
        let cur = unit_at(i);
        let mut run = 1usize;
        while i + run < total_units && run < max_run && unit_at(i + run) == cur {
            run += 1;
        }
        if run >= run_threshold {
            if lit_start < i {
                flush_literals(&mut out, lit_start, i)?;
            }
            let raw = (run - config.min_run_len + run_zero_shift) as u16;
            let flag = if run_uses_high { high_bit | raw } else { raw };
            config.flag_width.write(&mut out, flag);
            out.extend_from_slice(cur);
            i += run;
            lit_start = i;
        } else {
            i += 1;
            if i - lit_start == max_lit {
                flush_literals(&mut out, lit_start, i)?;
                lit_start = i;
            }
        }
    }

    if lit_start < total_units {
        flush_literals(&mut out, lit_start, total_units)?;
    }

    if zero_flag {
        config.flag_width.write(&mut out, 0);
    }

    Ok(out)
}

/// Configuration for double-byte (adjacent-duplicate) RLE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DoubleByteRleConfig {
    /// Base run length added to the count byte `extra` (`total = count_bias + extra`).
    ///
    /// Default is `2`, so `[b, b, extra]` emits `2 + extra` copies (`2..=257`).
    pub count_bias: usize,
    /// Maximum run length emitted per packet when encoding (clamped to `count_bias + 255`).
    pub max_run_len: usize,
    /// Whether `[b, b, 0]` terminates the stream cleanly instead of emitting `count_bias` copies.
    pub zero_extra_terminates: bool,
}

impl DoubleByteRleConfig {
    /// Standard double-byte RLE (`count_bias = 2`, `max_run_len = 257`, no zero-extra terminator).
    pub const STANDARD: Self = Self {
        count_bias: 2,
        max_run_len: 257,
        zero_extra_terminates: false,
    };

    /// Construct the standard [`DoubleByteRleConfig`].
    #[must_use]
    pub const fn new() -> Self {
        Self::STANDARD
    }

    /// Set [`DoubleByteRleConfig::count_bias`].
    #[must_use]
    pub const fn with_count_bias(mut self, count_bias: usize) -> Self {
        self.count_bias = count_bias;
        self
    }

    /// Set [`DoubleByteRleConfig::max_run_len`].
    #[must_use]
    pub const fn with_max_run_len(mut self, max_run_len: usize) -> Self {
        self.max_run_len = max_run_len;
        self
    }

    /// Set [`DoubleByteRleConfig::zero_extra_terminates`].
    #[must_use]
    pub const fn with_zero_extra_terminates(mut self, zero_extra_terminates: bool) -> Self {
        self.zero_extra_terminates = zero_extra_terminates;
        self
    }
}

impl Default for DoubleByteRleConfig {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// Decode a double-byte (adjacent-duplicate) RLE stream up to `max_output` bytes.
///
/// Whenever two consecutive equal bytes `b, b` appear in `src`, the following
/// byte `extra` specifies `config.count_bias + extra` total copies of `b`
/// (unless `config.zero_extra_terminates && extra == 0`, which ends the stream
/// cleanly). Non-duplicate bytes are copied verbatim.
pub fn decode_double_byte_rle(
    src: &[u8],
    max_output: usize,
    config: DoubleByteRleConfig,
) -> Result<DecodeOutcome> {
    let mut out = Vec::with_capacity(src.len().min(max_output).min(64 * 1024));
    let mut i = 0usize;
    while i < src.len() {
        let b = src[i];
        if i + 1 < src.len() && src[i + 1] == b {
            let extra = *src.get(i + 2).ok_or(Error::Truncated {
                offset: i + 2,
                needed: 1,
                available: 0,
            })?;
            i += 3;
            if config.zero_extra_terminates && extra == 0 {
                break;
            }
            let count = config
                .count_bias
                .checked_add(usize::from(extra))
                .ok_or_else(|| Error::Malformed("double-byte RLE count overflow".into()))?;
            let next_len = out.len().checked_add(count).ok_or(Error::ResourceLimit {
                resource: "double-byte RLE output bytes",
                requested: u64::MAX,
                limit: max_output as u64,
            })?;
            if next_len > max_output {
                return Err(Error::ResourceLimit {
                    resource: "double-byte RLE output bytes",
                    requested: next_len as u64,
                    limit: max_output as u64,
                });
            }
            out.resize(next_len, b);
        } else {
            if out.len() >= max_output {
                return Err(Error::ResourceLimit {
                    resource: "double-byte RLE output bytes",
                    requested: (out.len() + 1) as u64,
                    limit: max_output as u64,
                });
            }
            out.push(b);
            i += 1;
        }
    }
    Ok(DecodeOutcome {
        bytes: out,
        consumed: i,
    })
}

/// Encode `src` using double-byte (adjacent-duplicate) RLE according to `config`.
///
/// Inverse of [`decode_double_byte_rle`]: any run of `2..=max_run` identical bytes
/// `b` is emitted as `[b, b, (len - config.count_bias) as u8]`, and singletons are
/// emitted verbatim.
pub fn encode_double_byte_rle(src: &[u8], config: DoubleByteRleConfig) -> Result<Vec<u8>> {
    let min_extra = usize::from(config.zero_extra_terminates);
    let min_run = config.count_bias.saturating_add(min_extra);
    let max_encodable = config.count_bias.saturating_add(255);
    let max_run = config.max_run_len.min(max_encodable);
    if max_run < 2 || min_run > max_run || config.count_bias > 2 {
        return Err(Error::InvalidField {
            what: "double-byte RLE config",
            value: config.max_run_len as u64,
        });
    }
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let b = src[i];
        let mut total_run = 1usize;
        while i + total_run < src.len() && src[i + total_run] == b {
            total_run += 1;
        }
        let mut rem = total_run;
        while rem > 0 {
            if rem == 1 {
                out.push(b);
                rem = 0;
            } else if rem < min_run {
                return Err(Error::Unsupported(
                    "double-byte RLE cannot encode 2-byte run with current config".into(),
                ));
            } else {
                let mut chunk = rem.min(max_run);
                let leftover = rem - chunk;
                if leftover >= 2 && leftover < min_run {
                    let reduce = min_run - leftover;
                    if chunk >= min_run + reduce {
                        chunk -= reduce;
                    }
                }
                out.push(b);
                out.push(b);
                out.push((chunk - config.count_bias) as u8);
                rem -= chunk;
            }
        }
        i += total_run;
    }
    Ok(out)
}

/// Decode a tagged byte RLE (`0x30`) stream starting at `input[0]`.
///
/// The body is [`HighBitRleConfig::BYTE_RUN3`] packet RLE. Rejects a wrong
/// tag, a zero declared size, or a declared size above `max_output` before
/// allocating, and reports the exact consumed extent (header included).
pub fn decode_tagged_rle(input: &[u8], max_output: usize) -> Result<DecodeOutcome> {
    let header = expect_tagged_header(
        input,
        TAG_RLE,
        "tagged RLE decoded size",
        "tagged RLE decoded output",
        max_output,
    )?;
    let body = decode_high_bit_rle(
        &input[TAGGED_HEADER_LEN..],
        header.decoded_size,
        HighBitRleConfig::BYTE_RUN3,
    )
    .map_err(|err| shift_truncated(err, TAGGED_HEADER_LEN))?;
    Ok(DecodeOutcome {
        bytes: body.bytes,
        consumed: TAGGED_HEADER_LEN + body.consumed,
    })
}

/// Encode `data` (`1..=0xFF_FFFF` bytes) as a tagged byte RLE (`0x30`) stream.
pub fn encode_tagged_rle(data: &[u8]) -> Result<Vec<u8>> {
    check_encode_len(data.len(), "tagged RLE input size")?;
    let body = encode_high_bit_rle(data, HighBitRleConfig::BYTE_RUN3)?;
    let mut out = Vec::with_capacity(TAGGED_HEADER_LEN + body.len());
    write_tagged_header(&mut out, TAG_RLE, data.len())?;
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_rle_round_trips_with_exact_extent() {
        let mut data = vec![0xAA; 300];
        data.extend_from_slice(b"literal-run");
        data.extend(core::iter::repeat_n(0x00, 2));
        data.extend((0..=255u8).cycle().take(400));
        let mut stream = encode_tagged_rle(&data).unwrap();
        assert_eq!(stream[0], TAG_RLE);
        let exact = stream.len();
        stream.extend_from_slice(&[0xFF, 0xFF]);
        let decoded = decode_tagged_rle(&stream, data.len()).unwrap();
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, exact);
        assert!(encode_tagged_rle(&[]).is_err());
    }

    #[test]
    fn tagged_rle_rejects_malformed_frames_without_panicking() {
        assert!(matches!(
            decode_tagged_rle(&[0x31, 1, 0, 0, 0, 0], 64),
            Err(Error::BadMagic { .. })
        ));
        assert!(matches!(
            decode_tagged_rle(&[0x30, 0, 0, 0], 64),
            Err(Error::InvalidField { .. })
        ));
        assert!(matches!(
            decode_tagged_rle(&[0x30, 0, 0, 0x40, 0x80], 1024),
            Err(Error::ResourceLimit { .. })
        ));
        assert!(matches!(
            decode_tagged_rle(&[0x30, 0, 0, 0x40, 0x80], 1 << 23),
            Err(Error::Truncated { offset: 5, .. })
        ));
        let stream = encode_tagged_rle(&b"abcabc-zzzzzzzz-abc".repeat(9)).unwrap();
        for cut in 0..stream.len() {
            assert!(decode_tagged_rle(&stream[..cut], 1 << 16).is_err());
        }
        for at in 0..stream.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                let mut mutated = stream.clone();
                mutated[at] ^= flip;
                if let Ok(decoded) = decode_tagged_rle(&mutated, 1 << 16) {
                    assert!(decoded.consumed <= mutated.len());
                }
            }
        }
    }

    #[test]
    fn byte_run3_round_trips_mixed_runs_and_literals() {
        let mut data = Vec::new();
        data.extend_from_slice(b"AB");
        data.extend(core::iter::repeat_n(b'X', 150));
        data.extend_from_slice(b"CD");
        data.extend(core::iter::repeat_n(b'Y', 3));
        data.extend_from_slice(&(0u8..200).collect::<Vec<_>>());

        let encoded = encode_high_bit_rle(&data, HighBitRleConfig::BYTE_RUN3).unwrap();
        assert!(encoded.len() < data.len());
        let decoded =
            decode_high_bit_rle(&encoded, data.len(), HighBitRleConfig::BYTE_RUN3).unwrap();
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, encoded.len());
    }

    #[test]
    fn pixel_unit_rle_round_trips_1_to_4_bytes_and_preserves_consumed() {
        for unit_bytes in 1..=4usize {
            let cfg = HighBitRleConfig::pixel_units(unit_bytes);
            let mut data = Vec::new();
            let a = vec![0x11u8; unit_bytes];
            let b = vec![0x22u8; unit_bytes];
            let c: Vec<u8> = (0..unit_bytes as u8).map(|i| 0xA0 + i).collect();
            for _ in 0..5 {
                data.extend_from_slice(&a);
            }
            data.extend_from_slice(&b);
            for _ in 0..130 {
                data.extend_from_slice(&c);
            }
            let units = data.len() / unit_bytes;
            let mut encoded = encode_high_bit_rle(&data, cfg).unwrap();
            let exact_len = encoded.len();
            encoded.extend_from_slice(&[0xDE, 0xAD]);

            let decoded = decode_high_bit_rle(&encoded, units, cfg).unwrap();
            assert_eq!(decoded.bytes, data);
            assert_eq!(decoded.consumed, exact_len);
        }
    }

    #[test]
    fn rejects_invalid_config_truncation_and_overrun() {
        let bad = HighBitRleConfig::new(0, 1, 1);
        assert!(decode_high_bit_rle(&[], 0, bad).is_err());
        assert!(encode_high_bit_rle(&[], bad).is_err());

        let cfg = HighBitRleConfig::pixel_units(4);
        assert!(encode_high_bit_rle(&[0, 1, 2], cfg).is_err());
        // Run of 2 pixels (flag 0x81) into expected_units = 1 -> overrun.
        assert!(decode_high_bit_rle(&[0x81, 1, 2, 3, 4], 1, cfg).is_err());
        // Truncated run pixel.
        assert!(matches!(
            decode_high_bit_rle(&[0x80, 1, 2], 1, cfg),
            Err(Error::Truncated { .. })
        ));
        // Truncated literal payload.
        assert!(matches!(
            decode_high_bit_rle(&[0x01, 1, 2, 3, 4], 2, cfg),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn polarity_flag_width_and_termination_round_trip_symmetrically() {
        let mut data = Vec::new();
        data.extend_from_slice(b"ABCD");
        data.extend(core::iter::repeat_n(b'Z', 140));
        data.extend_from_slice(b"123");
        data.extend(core::iter::repeat_n(b'Q', 5));

        for polarity in [RleFlagPolarity::RunIsHigh, RleFlagPolarity::RunIsLow] {
            for width in [RleFlagWidth::U8, RleFlagWidth::U16Le, RleFlagWidth::U16Be] {
                for term in [
                    RleTermination::ExactUnits,
                    RleTermination::ZeroFlag,
                    RleTermination::EndOfInput,
                ] {
                    let cfg = HighBitRleConfig::new(1, 2, 1)
                        .with_polarity(polarity)
                        .with_flag_width(width)
                        .with_termination(term);
                    let mut encoded = encode_high_bit_rle(&data, cfg).unwrap();
                    let exact_len = encoded.len();
                    if term != RleTermination::EndOfInput {
                        encoded.extend_from_slice(&[0xDE, 0xAD]);
                    }
                    let limit = if term == RleTermination::ExactUnits {
                        data.len()
                    } else {
                        data.len() + 64
                    };
                    let decoded = decode_high_bit_rle(&encoded, limit, cfg).unwrap();
                    assert_eq!(decoded.bytes, data);
                    assert_eq!(decoded.consumed, exact_len);
                }
            }
        }

        // Empty input under ZeroFlag writes and consumes the zero sentinel.
        let zcfg = HighBitRleConfig::new(1, 1, 1)
            .with_polarity(RleFlagPolarity::RunIsLow)
            .with_termination(RleTermination::ZeroFlag);
        let zenc = encode_high_bit_rle(&[], zcfg).unwrap();
        assert_eq!(zenc, [0]);
        let zdec = decode_high_bit_rle(&[0, 0xFF], 16, zcfg).unwrap();
        assert!(zdec.bytes.is_empty());
        assert_eq!(zdec.consumed, 1);
    }

    #[test]
    fn double_byte_rle_round_trips_and_enforces_limits() {
        let mut data = Vec::new();
        data.push(b'A');
        data.extend_from_slice(b"BB");
        data.extend(core::iter::repeat_n(b'C', 300));
        data.extend_from_slice(b"XYZ");
        data.extend(core::iter::repeat_n(0x00, 257));

        let encoded = encode_double_byte_rle(&data, DoubleByteRleConfig::STANDARD).unwrap();
        assert!(encoded.len() < data.len());
        let decoded =
            decode_double_byte_rle(&encoded, data.len(), DoubleByteRleConfig::STANDARD).unwrap();
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, encoded.len());

        // Truncated count byte after duplicate.
        assert!(matches!(
            decode_double_byte_rle(b"AA", 16, DoubleByteRleConfig::STANDARD),
            Err(Error::Truncated { .. })
        ));
        // Output limit exceeded.
        assert!(matches!(
            decode_double_byte_rle(&[b'A', b'A', 10], 5, DoubleByteRleConfig::STANDARD),
            Err(Error::ResourceLimit { .. })
        ));

        // Zero-extra termination stops early and leaves trailing bytes unconsumed.
        let zcfg = DoubleByteRleConfig::STANDARD.with_zero_extra_terminates(true);
        let zdec = decode_double_byte_rle(&[b'X', b'A', b'A', 0, b'Y'], 16, zcfg).unwrap();
        assert_eq!(zdec.bytes, b"X");
        assert_eq!(zdec.consumed, 4);

        // Long runs (e.g. 259 bytes) split cleanly under zero-extra termination without leaving an unencodable 2-byte tail.
        let run259 = vec![b'Z'; 259];
        let enc259 = encode_double_byte_rle(&run259, zcfg).unwrap();
        let dec259 = decode_double_byte_rle(&enc259, 259, zcfg).unwrap();
        assert_eq!(dec259.bytes, run259);
        assert_eq!(dec259.consumed, enc259.len());

        // Invalid config: count_bias=1 + max_run_len=1 cannot emit valid double-byte RLE.
        let bad_cfg = DoubleByteRleConfig::STANDARD
            .with_count_bias(1)
            .with_max_run_len(1);
        assert!(matches!(
            encode_double_byte_rle(b"AA", bad_cfg),
            Err(Error::InvalidField { .. })
        ));
    }

    #[test]
    fn zero_count_policy_and_zero_flag_or_eof_work() {
        // Zero-count run packet under Allow still consumes its unit_bytes operand.
        let allow_cfg = HighBitRleConfig::new(1, 0, 1)
            .with_termination(RleTermination::ZeroFlagOrEndOfInput)
            .with_zero_count_policy(RleZeroCountPolicy::Allow);
        // Literal 1 ('A' -> flag 0x01 because zero_flag shifts low polarity), 0x80 zero-count run with operand 0x99, EOF.
        let dec = decode_high_bit_rle(&[0x01, b'A', 0x80, 0x99], 16, allow_cfg).unwrap();
        assert_eq!(dec.bytes, b"A");
        assert_eq!(dec.consumed, 4);
        // Missing operand after 0x80 under Allow returns Truncated.
        assert!(matches!(
            decode_high_bit_rle(&[0x01, b'A', 0x80], 16, allow_cfg),
            Err(Error::Truncated { .. })
        ));

        // Same stream with Reject fails on 0x80.
        let reject_cfg = allow_cfg.with_zero_count_policy(RleZeroCountPolicy::Reject);
        assert!(matches!(
            decode_high_bit_rle(&[0x01, b'A', 0x80], 16, reject_cfg),
            Err(Error::InvalidField { .. })
        ));

        // Same stream with EndOfStream stops at 0x80 and leaves trailing bytes unconsumed.
        let eos_cfg = allow_cfg.with_zero_count_policy(RleZeroCountPolicy::EndOfStream);
        let dec = decode_high_bit_rle(&[0x01, b'A', 0x80, 0x01, b'B'], 16, eos_cfg).unwrap();
        assert_eq!(dec.bytes, b"A");
        assert_eq!(dec.consumed, 3);

        // Under ExactUnits, EndOfStream must reject short decodes (produced < expected_units).
        let exact_eos_cfg = HighBitRleConfig::new(1, 0, 1)
            .with_termination(RleTermination::ExactUnits)
            .with_zero_count_policy(RleZeroCountPolicy::EndOfStream);
        assert!(matches!(
            decode_high_bit_rle(&[0x00, b'A', 0x80], 4, exact_eos_cfg),
            Err(Error::Malformed(_))
        ));
    }
}
