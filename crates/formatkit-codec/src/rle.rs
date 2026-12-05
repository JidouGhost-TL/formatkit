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
}

/// Configuration for a high-bit-flag packet RLE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HighBitRleConfig {
    /// Byte width of one atomic unit (for example `1` for bytes or `1..=4` for pixels).
    pub unit_bytes: usize,
    /// Minimum repeat count encoded by a run packet.
    pub min_run_len: usize,
    /// Minimum unit count encoded by a literal packet.
    pub min_literal_len: usize,
    /// High-bit polarity selecting run vs. literal packets (default [`RleFlagPolarity::RunIsHigh`]).
    pub polarity: RleFlagPolarity,
    /// Flag integer width and endianness (default [`RleFlagWidth::U8`]).
    pub flag_width: RleFlagWidth,
    /// Stream termination rule (default [`RleTermination::ExactUnits`]).
    pub termination: RleTermination,
}

impl HighBitRleConfig {
    /// Byte-oriented packet RLE with runs of `3..=130` and literals of `1..=128`.
    pub const BYTE_RUN3: Self = Self::new(1, 3, 1);

    /// Construct a new [`HighBitRleConfig`] with default `U8`, `RunIsHigh`, and `ExactUnits`.
    #[must_use]
    pub const fn new(unit_bytes: usize, min_run_len: usize, min_literal_len: usize) -> Self {
        Self {
            unit_bytes,
            min_run_len,
            min_literal_len,
            polarity: RleFlagPolarity::RunIsHigh,
            flag_width: RleFlagWidth::U8,
            termination: RleTermination::ExactUnits,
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

    fn validate(self) -> Result<()> {
        if self.unit_bytes == 0 {
            return Err(Error::InvalidField {
                what: "RLE unit_bytes",
                value: 0,
            });
        }
        if self.min_run_len == 0 {
            return Err(Error::InvalidField {
                what: "RLE min_run_len",
                value: 0,
            });
        }
        if self.min_literal_len == 0 {
            return Err(Error::InvalidField {
                what: "RLE min_literal_len",
                value: 0,
            });
        }
        Ok(())
    }
}

/// Decode a high-bit-flag packet RLE stream according to `config`.
///
/// Under [`RleTermination::ExactUnits`], decodes exactly `expected_units` units.
/// Under [`RleTermination::ZeroFlag`] or [`RleTermination::EndOfInput`],
/// `expected_units` acts as the maximum unit ceiling.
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

    loop {
        match config.termination {
            RleTermination::ExactUnits => {
                if units_written >= expected_units {
                    break;
                }
            }
            RleTermination::EndOfInput => {
                if cursor >= src.len() {
                    break;
                }
            }
            RleTermination::ZeroFlag => {}
        }

        let flag = config.flag_width.read(src, &mut cursor)?;
        if config.termination == RleTermination::ZeroFlag && flag == 0 {
            break;
        }

        let high_set = (flag & high_bit) != 0;
        let is_run = match config.polarity {
            RleFlagPolarity::RunIsHigh => high_set,
            RleFlagPolarity::RunIsLow => !high_set,
        };
        let raw_count = usize::from(flag & mask);
        let bias = if config.termination == RleTermination::ZeroFlag && !high_set {
            // raw_count is guaranteed >= 1 because flag != 0 and high_bit is clear.
            raw_count - 1
        } else {
            raw_count
        };

        if is_run {
            let count = bias
                .checked_add(config.min_run_len)
                .ok_or_else(|| Error::Malformed("RLE run length overflow".into()))?;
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

    Ok(DecodeOutcome {
        bytes: out,
        consumed: cursor,
    })
}

/// Encode `src` (whose length must be a multiple of `config.unit_bytes`) using
/// high-bit-flag packet RLE.
///
/// When [`HighBitRleConfig::termination`] is [`RleTermination::ZeroFlag`],
/// appends a trailing zero flag terminator and ensures no low-polarity packet
/// encodes a raw `0` flag.
pub fn encode_high_bit_rle(src: &[u8], config: HighBitRleConfig) -> Result<Vec<u8>> {
    config.validate()?;
    if !src.len().is_multiple_of(config.unit_bytes) {
        return Err(Error::InvalidField {
            what: "RLE input byte length",
            value: src.len() as u64,
        });
    }
    let mut out = Vec::new();
    if src.is_empty() {
        if config.termination == RleTermination::ZeroFlag {
            config.flag_width.write(&mut out, 0);
        }
        return Ok(out);
    }

    let unit_bytes = config.unit_bytes;
    let total_units = src.len() / unit_bytes;
    let high_bit = config.flag_width.high_bit();
    let mask = usize::from(config.flag_width.count_mask());
    let zero_flag = config.termination == RleTermination::ZeroFlag;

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

/// Decode a double-byte (adjacent-duplicate) RLE stream up to `max_output` bytes.
///
/// Whenever two consecutive equal bytes `b, b` appear in `src`, the following
/// byte `extra` specifies `extra` additional copies of `b` (`2 + extra` total).
/// Non-duplicate bytes are copied verbatim.
pub fn decode_double_byte_rle(src: &[u8], max_output: usize) -> Result<DecodeOutcome> {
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
            let count = 2usize + usize::from(extra);
            if out.len().saturating_add(count) > max_output {
                return Err(Error::ResourceLimit {
                    resource: "double-byte RLE output bytes",
                    requested: out.len().saturating_add(count) as u64,
                    limit: max_output as u64,
                });
            }
            out.resize(out.len() + count, b);
            i += 3;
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

/// Encode `src` using double-byte (adjacent-duplicate) RLE.
///
/// Inverse of [`decode_double_byte_rle`]: any run of `2..=257` identical bytes
/// `b` is emitted as `[b, b, (len - 2) as u8]`, and singletons are emitted verbatim.
pub fn encode_double_byte_rle(src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let b = src[i];
        let mut run = 1usize;
        while i + run < src.len() && run < 257 && src[i + run] == b {
            run += 1;
        }
        if run >= 2 {
            out.push(b);
            out.push(b);
            out.push((run - 2) as u8);
        } else {
            out.push(b);
        }
        i += run;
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

        let encoded = encode_double_byte_rle(&data).unwrap();
        assert!(encoded.len() < data.len());
        let decoded = decode_double_byte_rle(&encoded, data.len()).unwrap();
        assert_eq!(decoded.bytes, data);
        assert_eq!(decoded.consumed, encoded.len());

        // Truncated count byte after duplicate.
        assert!(matches!(
            decode_double_byte_rle(b"AA", 16),
            Err(Error::Truncated { .. })
        ));
        // Output limit exceeded.
        assert!(matches!(
            decode_double_byte_rle(&[b'A', b'A', 10], 5),
            Err(Error::ResourceLimit { .. })
        ));
    }
}
