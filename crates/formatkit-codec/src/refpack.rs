//! Bounded raw RefPack (QFS / LZ77) command-stream decompression.
//!
//! Decodes standard raw RefPack command streams without parsing any container
//! envelope or header. Header recognition, compressed-size framing, and
//! detection policy remain with the caller.
//!
//! ## Command Grammar
//! - `0x00..=0x7F` (2 bytes): short back-reference (`0..=3` literals, copy
//!   `3..=10` bytes at distance `1..=1024`).
//! - `0x80..=0xBF` (3 bytes): medium back-reference (`0..=3` literals, copy
//!   `4..=67` bytes at distance `1..=16384`).
//! - `0xC0..=0xDF` (4 bytes): long back-reference (`0..=3` literals, copy
//!   `5..=1028` bytes at distance `1..=131072`).
//! - `0xE0..=0xFB` (1 byte): literal run of `((b & 0x1F) + 1) * 4` bytes
//!   (`4..=112`).
//! - `0xFC..=0xFF` (1 byte): stop command with `b & 0x03` trailing literals
//!   (`0..=3`).

use crate::prelude::*;

use formatkit_core::{Error, Result, WorkBudget, WorkResource};

use crate::sliding_window::{self, HashMatcher, MatchError};

const MAX_PREALLOC_BYTES: usize = 64 * 1024;
const CANCEL_CHECK_INTERVAL: usize = 256;

/// Default maximum decoded output size in bytes for [`RefpackConfig`] (64 MiB).
pub const DEFAULT_MAX_OUTPUT: usize = 64 * 1024 * 1024;

/// Configuration for [`decode_refpack`], [`decode_refpack_with_budget`],
/// [`scan_refpack`], and [`scan_refpack_with_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefpackConfig {
    /// Maximum permitted decoded output length in bytes (default [`DEFAULT_MAX_OUTPUT`]).
    pub max_output: usize,
}

impl Default for RefpackConfig {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_OUTPUT)
    }
}

impl RefpackConfig {
    /// Construct a [`RefpackConfig`] with an explicit `max_output` cap.
    #[must_use]
    pub const fn new(max_output: usize) -> Self {
        Self { max_output }
    }

    /// Set [`Self::max_output`].
    #[must_use]
    pub const fn with_max_output(mut self, max_output: usize) -> Self {
        self.max_output = max_output;
        self
    }
}

/// Decoded output and consumed source byte count returned by [`decode_refpack`]
/// and [`decode_refpack_with_budget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefpackDecoded {
    /// Decoded payload bytes (length equals `expected_len`).
    pub bytes: Vec<u8>,
    /// Exact number of source bytes consumed from `input` up through the stop
    /// command and its trailing literals.
    pub consumed: usize,
}

/// Consumed source byte count and decoded output byte count returned by
/// [`scan_refpack`] and [`scan_refpack_with_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefpackExtent {
    /// Exact number of source bytes consumed from `input` up through the stop
    /// command and its trailing literals.
    pub consumed: usize,
    /// Exact number of decoded output bytes that the command stream produces.
    pub output_len: usize,
}

struct RefpackCommand {
    lit_len: usize,
    copy_len: usize,
    distance: usize,
    stop: bool,
}

#[inline]
fn read_byte(input: &[u8], pos: &mut usize, budget: Option<&mut WorkBudget>) -> Result<u8> {
    let b = *input.get(*pos).ok_or(Error::Truncated {
        offset: *pos,
        needed: 1,
        available: 0,
    })?;
    if let Some(budget) = budget {
        budget.charge(WorkResource::LogicalReadBytes, 1)?;
    }
    *pos += 1;
    Ok(b)
}

#[inline]
fn decode_command(
    input: &[u8],
    pos: &mut usize,
    mut budget: Option<&mut WorkBudget>,
) -> Result<RefpackCommand> {
    let b0 = read_byte(input, pos, budget.as_deref_mut())?;

    let (lit_len, copy_len, distance, stop) = if b0 < 0x80 {
        let b1 = read_byte(input, pos, budget)?;
        let lit_len = usize::from(b0 & 0x03);
        let copy_len = usize::from((b0 >> 2) & 0x07) + 3;
        let distance = ((usize::from(b0 & 0x60) << 3) | usize::from(b1)) + 1;
        (lit_len, copy_len, distance, false)
    } else if b0 < 0xC0 {
        let b1 = read_byte(input, pos, budget.as_deref_mut())?;
        let b2 = read_byte(input, pos, budget)?;
        let lit_len = usize::from((b1 >> 6) & 0x03);
        let copy_len = usize::from(b0 & 0x3F) + 4;
        let distance = ((usize::from(b1 & 0x3F) << 8) | usize::from(b2)) + 1;
        (lit_len, copy_len, distance, false)
    } else if b0 < 0xE0 {
        let b1 = read_byte(input, pos, budget.as_deref_mut())?;
        let b2 = read_byte(input, pos, budget.as_deref_mut())?;
        let b3 = read_byte(input, pos, budget)?;
        let lit_len = usize::from(b0 & 0x03);
        let copy_len = ((usize::from((b0 >> 2) & 0x03) << 8) | usize::from(b3)) + 5;
        let distance =
            ((usize::from(b0 & 0x10) << 12) | (usize::from(b1) << 8) | usize::from(b2)) + 1;
        (lit_len, copy_len, distance, false)
    } else if b0 < 0xFC {
        let lit_len = (usize::from(b0 & 0x1F) * 4) + 4;
        (lit_len, 0, 0, false)
    } else {
        let lit_len = usize::from(b0 & 0x03);
        (lit_len, 0, 0, true)
    };

    Ok(RefpackCommand {
        lit_len,
        copy_len,
        distance,
        stop,
    })
}

#[inline]
fn skip_literals(
    input: &[u8],
    pos: &mut usize,
    lit_len: usize,
    max_output: usize,
    output_len: &mut usize,
    budget: Option<&mut WorkBudget>,
) -> Result<()> {
    if lit_len == 0 {
        return Ok(());
    }
    let available = input.len().saturating_sub(*pos);
    if available < lit_len {
        return Err(Error::Truncated {
            offset: *pos,
            needed: lit_len,
            available,
        });
    }
    if let Some(budget) = budget {
        budget.charge(WorkResource::LogicalReadBytes, lit_len as u64)?;
    }
    let new_len = output_len
        .checked_add(lit_len)
        .ok_or_else(|| Error::Malformed("RefPack literal run overflows output length".into()))?;
    if new_len > max_output {
        return Err(Error::ResourceLimit {
            resource: "RefPack output bytes",
            requested: new_len as u64,
            limit: max_output as u64,
        });
    }
    *output_len = new_len;
    *pos += lit_len;
    Ok(())
}

#[inline]
fn copy_literals(
    input: &[u8],
    pos: &mut usize,
    lit_len: usize,
    expected_len: usize,
    out: &mut Vec<u8>,
    budget: Option<&mut WorkBudget>,
) -> Result<()> {
    if lit_len == 0 {
        return Ok(());
    }
    let available = input.len().saturating_sub(*pos);
    if available < lit_len {
        return Err(Error::Truncated {
            offset: *pos,
            needed: lit_len,
            available,
        });
    }
    if let Some(budget) = budget {
        budget.charge(WorkResource::LogicalReadBytes, lit_len as u64)?;
    }
    let new_len = out
        .len()
        .checked_add(lit_len)
        .ok_or_else(|| Error::Malformed("RefPack literal run overflows output length".into()))?;
    if new_len > expected_len {
        return Err(Error::Malformed(format!(
            "RefPack literal run of {lit_len} bytes exceeds expected output length {expected_len}"
        )));
    }
    out.extend_from_slice(&input[*pos..*pos + lit_len]);
    *pos += lit_len;
    Ok(())
}

/// Decode a bounded standard raw RefPack command stream of exact expected
/// length `expected_len`.
///
/// Fails with [`Error::ResourceLimit`] before allocating if
/// `expected_len > config.max_output`. Back-references reaching before offset
/// `0` are strictly rejected. Trailing bytes after the stop command are not
/// consumed; [`RefpackDecoded::consumed`] reports the exact command-stream
/// extent.
///
/// For aggregate [`WorkBudget`] accounting and periodic cancellation checks,
/// use [`decode_refpack_with_budget`].
///
/// # Examples
///
/// ```
/// use formatkit_codec::{RefpackConfig, decode_refpack};
///
/// // Short back-reference: 2 literals ("AB"), then copy 4 bytes at distance 2 ("ABAB"),
/// // followed by stop command with 0 trailing literals (0xFC).
/// let stream = [0x06, 0x01, b'A', b'B', 0xFC];
/// let decoded = decode_refpack(&stream, 6, &RefpackConfig::default()).unwrap();
/// assert_eq!(decoded.bytes, b"ABABAB");
/// assert_eq!(decoded.consumed, 5);
/// ```
pub fn decode_refpack(
    input: &[u8],
    expected_len: usize,
    config: &RefpackConfig,
) -> Result<RefpackDecoded> {
    decode_refpack_impl(input, expected_len, config, None)
}

/// Decode a bounded standard raw RefPack command stream under an aggregate
/// [`WorkBudget`].
///
/// Charges [`WorkResource::MaterializedBytes`] for `expected_len`, holds a
/// temporary resident-byte reservation during decoding, checks
/// [`WorkBudget::check_cancelled`] periodically, and charges
/// [`WorkResource::LogicalReadBytes`] for the consumed source extent.
///
/// Callers retaining `RefpackDecoded::bytes` in long-lived structures should
/// acquire their own [`formatkit_core::RetainedResidentPermit`] if required by
/// their residency policy. Do not call this inside a
/// [`formatkit_core::materialize_transformed_member`] codec closure that
/// already owns the materialized-byte charge; use [`decode_refpack`] there.
pub fn decode_refpack_with_budget(
    input: &[u8],
    expected_len: usize,
    config: &RefpackConfig,
    budget: &mut WorkBudget,
) -> Result<RefpackDecoded> {
    decode_refpack_impl(input, expected_len, config, Some(budget))
}

fn decode_refpack_impl(
    input: &[u8],
    expected_len: usize,
    config: &RefpackConfig,
    mut budget: Option<&mut WorkBudget>,
) -> Result<RefpackDecoded> {
    if expected_len > config.max_output {
        return Err(Error::ResourceLimit {
            resource: "RefPack output bytes",
            requested: expected_len as u64,
            limit: config.max_output as u64,
        });
    }

    if let Some(b) = budget.as_deref_mut() {
        b.check_cancelled()?;
    }

    let _resident_guard = if let Some(b) = budget.as_deref_mut() {
        b.charge(WorkResource::MaterializedBytes, expected_len as u64)?;
        Some(b.retain_resident(expected_len as u64)?)
    } else {
        None
    };

    let mut out = Vec::new();
    let prealloc = expected_len.min(MAX_PREALLOC_BYTES);
    out.try_reserve(prealloc)
        .map_err(|_| Error::Malformed("RefPack output allocation failed".into()))?;

    let mut pos = 0usize;
    let mut commands = 0usize;

    loop {
        if commands.is_multiple_of(CANCEL_CHECK_INTERVAL) {
            if let Some(b) = budget.as_deref_mut() {
                b.check_cancelled()?;
            }
        }
        commands += 1;

        let cmd = decode_command(input, &mut pos, budget.as_deref_mut())?;

        copy_literals(
            input,
            &mut pos,
            cmd.lit_len,
            expected_len,
            &mut out,
            budget.as_deref_mut(),
        )?;

        if cmd.copy_len > 0 {
            sliding_window::append_match(&mut out, &[], cmd.distance, cmd.copy_len, expected_len)
                .map_err(|err| match err {
                MatchError::Distance => Error::Malformed(format!(
                    "RefPack match distance {} exceeds available output {}",
                    cmd.distance,
                    out.len()
                )),
                MatchError::OutputLimit => Error::Malformed(format!(
                    "RefPack match length {} exceeds expected output length {expected_len}",
                    cmd.copy_len
                )),
            })?;
        }

        if cmd.stop {
            break;
        }
    }

    if out.len() != expected_len {
        return Err(Error::Malformed(format!(
            "RefPack stream decoded to {} bytes, expected {expected_len}",
            out.len()
        )));
    }

    Ok(RefpackDecoded {
        bytes: out,
        consumed: pos,
    })
}

/// Validate a bounded standard raw RefPack command stream and return its exact
/// consumed source extent and decoded output length without allocating or
/// writing an output buffer.
///
/// Executes the same command-stream state machine and back-reference history
/// checks as [`decode_refpack`], failing with [`Error::ResourceLimit`] if the
/// stream would exceed `config.max_output`, [`Error::Malformed`] if a
/// back-reference reaches before offset `0`, or [`Error::Truncated`] if the
/// input ends before the stop command and its trailing literals. Trailing
/// bytes after the stop command are not consumed.
///
/// For aggregate [`WorkBudget`] accounting and periodic cancellation checks,
/// use [`scan_refpack_with_budget`].
///
/// # Examples
///
/// ```
/// use formatkit_codec::{RefpackConfig, RefpackExtent, scan_refpack};
///
/// // Short back-reference: 2 literals ("AB"), then copy 4 bytes at distance 2 ("ABAB"),
/// // followed by stop command with 0 trailing literals (0xFC) and 2 trailing bytes.
/// let stream = [0x06, 0x01, b'A', b'B', 0xFC, 0xDE, 0xAD];
/// let extent = scan_refpack(&stream, &RefpackConfig::default()).unwrap();
/// assert_eq!(
///     extent,
///     RefpackExtent {
///         consumed: 5,
///         output_len: 6,
///     }
/// );
/// ```
pub fn scan_refpack(input: &[u8], config: &RefpackConfig) -> Result<RefpackExtent> {
    scan_refpack_impl(input, config, None)
}

/// Validate a bounded standard raw RefPack command stream under an aggregate
/// [`WorkBudget`] without allocating or writing an output buffer.
///
/// Checks [`WorkBudget::check_cancelled`] periodically and charges
/// [`WorkResource::LogicalReadBytes`] for the consumed source extent. Because
/// no output buffer is allocated or retained, [`WorkResource::MaterializedBytes`]
/// and resident-byte permits are not charged.
pub fn scan_refpack_with_budget(
    input: &[u8],
    config: &RefpackConfig,
    budget: &mut WorkBudget,
) -> Result<RefpackExtent> {
    scan_refpack_impl(input, config, Some(budget))
}

fn scan_refpack_impl(
    input: &[u8],
    config: &RefpackConfig,
    mut budget: Option<&mut WorkBudget>,
) -> Result<RefpackExtent> {
    if let Some(b) = budget.as_deref_mut() {
        b.check_cancelled()?;
    }

    let mut pos = 0usize;
    let mut output_len = 0usize;
    let mut commands = 0usize;

    loop {
        if commands.is_multiple_of(CANCEL_CHECK_INTERVAL) {
            if let Some(b) = budget.as_deref_mut() {
                b.check_cancelled()?;
            }
        }
        commands += 1;

        let cmd = decode_command(input, &mut pos, budget.as_deref_mut())?;
        skip_literals(
            input,
            &mut pos,
            cmd.lit_len,
            config.max_output,
            &mut output_len,
            budget.as_deref_mut(),
        )?;

        if cmd.copy_len > 0 {
            let new_len = output_len
                .checked_add(cmd.copy_len)
                .ok_or_else(|| Error::Malformed("RefPack match overflows output length".into()))?;
            if new_len > config.max_output {
                return Err(Error::ResourceLimit {
                    resource: "RefPack output bytes",
                    requested: new_len as u64,
                    limit: config.max_output as u64,
                });
            }
            if cmd.distance == 0 || cmd.distance > output_len {
                return Err(Error::Malformed(format!(
                    "RefPack match distance {} exceeds available output {output_len}",
                    cmd.distance
                )));
            }
            output_len = new_len;
        }

        if cmd.stop {
            break;
        }
    }

    Ok(RefpackExtent {
        consumed: pos,
        output_len,
    })
}

const REFPACK_SHORT_MAX_DIST: usize = 1024;
const REFPACK_SHORT_MAX_LEN: usize = 10;
const REFPACK_MED_MAX_DIST: usize = 16_384;
const REFPACK_MED_MAX_LEN: usize = 67;
const REFPACK_LONG_MAX_DIST: usize = 131_072;
const REFPACK_LONG_MAX_LEN: usize = 1028;

fn flush_refpack_literals_to_tail(
    input: &[u8],
    lit_start: &mut usize,
    pos: usize,
    out: &mut Vec<u8>,
) {
    while pos - *lit_start >= 4 {
        let blocks = ((pos - *lit_start) / 4).min(28);
        let chunk = blocks * 4;
        out.push(0xE0 | ((blocks - 1) as u8));
        out.extend_from_slice(&input[*lit_start..*lit_start + chunk]);
        *lit_start += chunk;
    }
}

/// Reusable matcher scratch state for [`encode_refpack_into`].
///
/// Reusing a single [`RefpackEncoderScratch`] across repeated RefPack encodes
/// avoids reallocating the sliding-window hash tables on every call. The
/// internal matcher scales lazily to the largest input seen (capped at the
/// 131,072-byte RefPack long-distance window).
#[derive(Debug, Clone, Default)]
pub struct RefpackEncoderScratch {
    matcher: Option<HashMatcher>,
}

impl RefpackEncoderScratch {
    /// Create an empty [`RefpackEncoderScratch`].
    #[must_use]
    pub const fn new() -> Self {
        Self { matcher: None }
    }

    fn matcher_for(&mut self, input_len: usize) -> &mut HashMatcher {
        let needed = input_len.clamp(1, REFPACK_LONG_MAX_DIST);
        let needs_grow = self.matcher.as_ref().is_none_or(|m| m.max_dist() < needed);
        if needs_grow {
            self.matcher = Some(HashMatcher::new(needed));
        } else if let Some(m) = self.matcher.as_mut() {
            m.reset();
        }
        self.matcher.as_mut().expect("matcher initialized")
    }
}

/// Encode `input` as a standard raw RefPack (QFS / LZ77) command stream,
/// appending the compressed bytes to `out` and reusing `scratch`.
///
/// Returns the number of compressed bytes appended to `out`.
pub fn encode_refpack_into(
    input: &[u8],
    scratch: &mut RefpackEncoderScratch,
    out: &mut Vec<u8>,
) -> Result<usize> {
    let start_len = out.len();
    out.reserve(input.len() + input.len() / 16 + 4);
    let matcher = scratch.matcher_for(input.len());
    let mut lit_start = 0usize;
    let mut pos = 0usize;

    while pos < input.len() {
        let found = matcher.find_longest_match_filtered(
            input,
            pos,
            1,
            3,
            REFPACK_LONG_MAX_LEN,
            |dist, len| {
                (len >= 3 && dist <= REFPACK_SHORT_MAX_DIST)
                    || (len >= 4 && dist <= REFPACK_MED_MAX_DIST)
                    || (len >= 5 && dist <= REFPACK_LONG_MAX_DIST)
            },
        );
        if let Some((dist, len)) = found {
            flush_refpack_literals_to_tail(input, &mut lit_start, pos, out);
            let lit_len = pos - lit_start;
            let d = dist - 1;
            if dist <= REFPACK_SHORT_MAX_DIST && len <= REFPACK_SHORT_MAX_LEN {
                let l = len - 3;
                let b0 =
                    (((d >> 8) as u8 & 0x03) << 5) | (((l as u8) & 0x07) << 2) | (lit_len as u8);
                let b1 = (d & 0xFF) as u8;
                out.push(b0);
                out.push(b1);
            } else if dist <= REFPACK_MED_MAX_DIST && (4..=REFPACK_MED_MAX_LEN).contains(&len) {
                let l = len - 4;
                let b0 = 0x80 | (l as u8);
                let b1 = ((lit_len as u8) << 6) | (((d >> 8) as u8) & 0x3F);
                let b2 = (d & 0xFF) as u8;
                out.push(b0);
                out.push(b1);
                out.push(b2);
            } else {
                let l = len - 5;
                let b0 = 0xC0
                    | (((d >> 16) as u8 & 0x01) << 4)
                    | (((l >> 8) as u8 & 0x03) << 2)
                    | (lit_len as u8);
                let b1 = ((d >> 8) & 0xFF) as u8;
                let b2 = (d & 0xFF) as u8;
                let b3 = (l & 0xFF) as u8;
                out.push(b0);
                out.push(b1);
                out.push(b2);
                out.push(b3);
            }
            out.extend_from_slice(&input[lit_start..pos]);
            pos += len;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    flush_refpack_literals_to_tail(input, &mut lit_start, input.len(), out);
    let rem = input.len() - lit_start;
    out.push(0xFC | (rem as u8));
    out.extend_from_slice(&input[lit_start..]);
    Ok(out.len() - start_len)
}

/// Encode `input` as a standard raw RefPack (QFS / LZ77) command stream
/// decodable by [`decode_refpack`].
///
/// Emits the 5 standard command classes (short/medium/long back-references,
/// 4-byte-multiple literal runs up to 112 bytes, and the `0xFC..=0xFF` stop
/// command with `0..=3` trailing literals) without any container header.
///
/// For batch encoding, prefer [`encode_refpack_into`] with a reusable
/// [`RefpackEncoderScratch`].
///
/// # Examples
///
/// ```
/// use formatkit_codec::{RefpackConfig, decode_refpack, encode_refpack};
///
/// let input = b"ABCDABCDABCDABCDxyz";
/// let encoded = encode_refpack(input).unwrap();
/// let decoded = decode_refpack(&encoded, input.len(), &RefpackConfig::default()).unwrap();
/// assert_eq!(decoded.bytes, input);
/// assert_eq!(decoded.consumed, encoded.len());
/// ```
pub fn encode_refpack(input: &[u8]) -> Result<Vec<u8>> {
    let mut scratch = RefpackEncoderScratch::new();
    let mut out = Vec::new();
    encode_refpack_into(input, &mut scratch, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use formatkit_core::{CancellationToken, WorkLimits};

    #[test]
    fn decodes_all_five_command_classes_and_exact_consumed() {
        // 1. Literal run (0xE0): 4 literals "ABCD"
        // 2. Short back-ref (0x00..=0x7F): lit=1 ("E"), copy=4 (4-3=1 -> 0x04), dist=5 (5-1=4 -> b1=4)
        //    b0 = (0 << 5) | (1 << 2) | 1 = 0x05, b1 = 0x04 -> emits "E" + "ABCD" (out len = 9: "ABCDEABCD")
        // 3. Medium back-ref (0x80..=0xBF): lit=2 ("FG"), copy=5 (5-4=1 -> b0=0x81), dist=6 (6-1=5 -> b1=(2<<6)|0=0x80, b2=5)
        //    out before copy = "ABCDEABCDFG" (len 11); dist=6 -> index 5 ("ABCDF") -> out len = 16
        // 4. Long back-ref (0xC0..=0xDF): lit=1 ("H"), copy=6 (6-5=1 -> b3=1), dist=12 (12-1=11 -> b1=0, b2=11)
        //    b0 = 0xC0 | 0x01 = 0xC1, b1 = 0x00, b2 = 0x0B, b3 = 0x01
        //    out before copy = "ABCDEABCDFGABCDF" + "H" (len 17); dist=12 -> index 5 ("ABCDFG") -> out len = 23
        // 5. Stop command (0xFC..=0xFF): lit=2 ("!!") -> 0xFE, b'!', b'!' -> out len = 25
        // Plus 3 trailing garbage bytes that must NOT be consumed.
        let mut stream = vec![
            0xE0, b'A', b'B', b'C', b'D', // literal run (4)
            0x05, 0x04, b'E', // short back-ref
            0x81, 0x80, 0x05, b'F', b'G', // medium back-ref
            0xC1, 0x00, 0x0B, 0x01, b'H', // long back-ref
            0xFE, b'!', b'!', // stop + 2 trailing literals
        ];
        let exact_consumed = stream.len();
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE]);

        let decoded = decode_refpack(&stream, 25, &RefpackConfig::new(64)).unwrap();
        assert_eq!(decoded.bytes, b"ABCDEABCDFGABCDFHABCDFG!!");
        assert_eq!(decoded.consumed, exact_consumed);
    }

    #[test]
    fn decodes_overlapping_rle_style_match_and_large_distance_long_command() {
        // Overlapping match: lit=1 ("Z"), copy=10 (10-3=7 -> 7<<2 = 0x1C), dist=1 (b1=0)
        // b0 = 0x1D, b1 = 0x00, lit 'Z', stop 0xFC -> 11 'Z's.
        let stream = [0x1D, 0x00, b'Z', 0xFC];
        let decoded = decode_refpack(&stream, 11, &RefpackConfig::new(64)).unwrap();
        assert_eq!(decoded.bytes, b"ZZZZZZZZZZZ");
        assert_eq!(decoded.consumed, 4);

        // Empty output with bare stop command (0xFC).
        let empty = decode_refpack(&[0xFC, 0x99], 0, &RefpackConfig::new(0)).unwrap();
        assert!(empty.bytes.is_empty());
        assert_eq!(empty.consumed, 1);
    }

    #[test]
    fn rejects_invalid_history_output_limit_length_mismatch_and_truncation() {
        // Invalid history: short back-ref with lit=0, copy=3, dist=1 at offset 0.
        assert!(matches!(
            decode_refpack(&[0x00, 0x00, 0xFC], 3, &RefpackConfig::new(64)),
            Err(Error::Malformed(_))
        ));

        // Output limit exceeded before reading.
        assert!(matches!(
            decode_refpack(&[], 100, &RefpackConfig::new(32)),
            Err(Error::ResourceLimit {
                resource: "RefPack output bytes",
                requested: 100,
                limit: 32,
            })
        ));

        // Length mismatch (stop reached early).
        assert!(matches!(
            decode_refpack(&[0xFD, b'A'], 4, &RefpackConfig::new(64)),
            Err(Error::Malformed(_))
        ));

        // Overshoot past expected_len.
        assert!(matches!(
            decode_refpack(&[0xFE, b'A', b'B'], 1, &RefpackConfig::new(64)),
            Err(Error::Malformed(_))
        ));

        // Truncated command / missing stop.
        assert!(matches!(
            decode_refpack(&[0xE0, b'A', b'B'], 4, &RefpackConfig::new(64)),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_refpack(&[0xE0, b'A', b'B', b'C', b'D'], 4, &RefpackConfig::new(64)),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn decode_refpack_with_budget_charges_and_respects_cancellation() {
        let stream = [0x06, 0x01, b'A', b'B', 0xFC];

        let mut budget = WorkBudget::new(WorkLimits::unlimited());
        let decoded =
            decode_refpack_with_budget(&stream, 6, &RefpackConfig::new(64), &mut budget).unwrap();
        assert_eq!(decoded.bytes, b"ABABAB");
        assert_eq!(decoded.consumed, 5);
        assert_eq!(budget.spent(WorkResource::MaterializedBytes), 6);
        assert_eq!(budget.spent(WorkResource::LogicalReadBytes), 5);
        assert_eq!(budget.usage().resident_bytes(), 0);

        let mut tight =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::MaterializedBytes, 3));
        assert!(matches!(
            decode_refpack_with_budget(&stream, 6, &RefpackConfig::new(64), &mut tight),
            Err(Error::ResourceLimit { .. })
        ));

        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut cancelled = WorkBudget::new(WorkLimits::unlimited()).with_cancellation(cancel);
        assert!(matches!(
            decode_refpack_with_budget(&stream, 6, &RefpackConfig::new(64), &mut cancelled),
            Err(Error::Cancelled)
        ));

        // Zero LogicalReadBytes rejects on the very first byte before decoding.
        let mut zero_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 0));
        assert!(matches!(
            decode_refpack_with_budget(&stream, 6, &RefpackConfig::new(64), &mut zero_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(zero_read.spent(WorkResource::LogicalReadBytes), 0);

        // Tiny LogicalReadBytes rejects mid-stream and retains admitted charges.
        let mut tiny_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 2));
        assert!(matches!(
            decode_refpack_with_budget(&stream, 6, &RefpackConfig::new(64), &mut tiny_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(tiny_read.spent(WorkResource::LogicalReadBytes), 2);

        // Truncated stream retains bytes admitted before EOF.
        let mut trunc_budget = WorkBudget::new(WorkLimits::unlimited());
        assert!(matches!(
            decode_refpack_with_budget(&stream[..2], 6, &RefpackConfig::new(64), &mut trunc_budget),
            Err(Error::Truncated { .. })
        ));
        assert_eq!(trunc_budget.spent(WorkResource::LogicalReadBytes), 2);
    }

    #[test]
    fn encode_refpack_round_trips_empty_literals_matches_and_overlapping_runs() {
        // 1. Empty input.
        let empty = encode_refpack(b"").unwrap();
        assert_eq!(empty, [0xFC]);
        let dec_empty = decode_refpack(&empty, 0, &RefpackConfig::new(64)).unwrap();
        assert!(dec_empty.bytes.is_empty());
        assert_eq!(dec_empty.consumed, 1);

        // 2. Pure non-repeating literals > 112 bytes (exercises multiple literal runs + stop).
        let literals: Vec<u8> = (0u8..=250).collect();
        let enc_lit = encode_refpack(&literals).unwrap();
        let dec_lit = decode_refpack(&enc_lit, literals.len(), &RefpackConfig::new(1024)).unwrap();
        assert_eq!(dec_lit.bytes, literals);
        assert_eq!(dec_lit.consumed, enc_lit.len());

        // 3. Overlapping RLE run (> 1028 bytes exercises long matches).
        let rle = vec![0x5Au8; 1500];
        let enc_rle = encode_refpack(&rle).unwrap();
        assert!(enc_rle.len() < 32);
        let dec_rle = decode_refpack(&enc_rle, rle.len(), &RefpackConfig::new(4096)).unwrap();
        assert_eq!(dec_rle.bytes, rle);
        assert_eq!(dec_rle.consumed, enc_rle.len());

        // 4. Short, medium (>1024 distance), and long (>16384 distance) back-references.
        let mut mixed = Vec::new();
        let pattern = b"SYNTHETIC_PATTERN_0123456789ABCDEF";
        mixed.extend_from_slice(pattern);
        // Short-distance repeat
        mixed.extend_from_slice(&pattern[..8]);
        // Push > 2000 unique-ish bytes to force medium-distance match (>1024)
        for i in 0u16..1100 {
            mixed.extend_from_slice(&i.to_le_bytes());
        }
        mixed.extend_from_slice(pattern);
        // Push > 17000 bytes to force long-distance match (>16384)
        for i in 1100u16..9800 {
            mixed.extend_from_slice(&i.to_le_bytes());
        }
        mixed.extend_from_slice(pattern);
        mixed.extend_from_slice(b"!!");

        let enc_mixed = encode_refpack(&mixed).unwrap();
        let dec_mixed =
            decode_refpack(&enc_mixed, mixed.len(), &RefpackConfig::new(65536)).unwrap();
        assert_eq!(dec_mixed.bytes, mixed);
        assert_eq!(dec_mixed.consumed, enc_mixed.len());

        // 5. Reusable scratch produces identical bytes across small, large, and small inputs.
        let mut scratch = RefpackEncoderScratch::new();
        let mut buf = Vec::new();
        let n1 = encode_refpack_into(b"small small small!", &mut scratch, &mut buf).unwrap();
        assert_eq!(buf, encode_refpack(b"small small small!").unwrap());
        assert_eq!(n1, buf.len());
        buf.clear();
        encode_refpack_into(&mixed, &mut scratch, &mut buf).unwrap();
        assert_eq!(buf, enc_mixed);
        buf.clear();
        encode_refpack_into(&literals, &mut scratch, &mut buf).unwrap();
        assert_eq!(buf, enc_lit);
    }

    #[test]
    fn scan_refpack_matches_decode_across_all_command_classes() {
        // 1. All five command classes + trailing garbage bytes.
        let mut stream = vec![
            0xE0, b'A', b'B', b'C', b'D', // literal run (4)
            0x05, 0x04, b'E', // short back-ref
            0x81, 0x80, 0x05, b'F', b'G', // medium back-ref
            0xC1, 0x00, 0x0B, 0x01, b'H', // long back-ref
            0xFE, b'!', b'!', // stop + 2 trailing literals
        ];
        let exact_consumed = stream.len();
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE]);

        let cfg = RefpackConfig::new(64);
        let decoded = decode_refpack(&stream, 25, &cfg).unwrap();
        let scanned = scan_refpack(&stream, &cfg).unwrap();
        assert_eq!(
            scanned,
            RefpackExtent {
                consumed: exact_consumed,
                output_len: decoded.bytes.len(),
            }
        );
        assert_eq!(scanned.consumed, decoded.consumed);

        // 2. Overlapping RLE-style match.
        let rle_stream = [0x1D, 0x00, b'Z', 0xFC];
        let dec_rle = decode_refpack(&rle_stream, 11, &cfg).unwrap();
        let scan_rle = scan_refpack(&rle_stream, &cfg).unwrap();
        assert_eq!(
            scan_rle,
            RefpackExtent {
                consumed: dec_rle.consumed,
                output_len: dec_rle.bytes.len(),
            }
        );

        // 3. Empty stream (bare stop command 0xFC with max_output = 0).
        let empty = scan_refpack(&[0xFC, 0x99], &RefpackConfig::new(0)).unwrap();
        assert_eq!(
            empty,
            RefpackExtent {
                consumed: 1,
                output_len: 0,
            }
        );

        // 4. Encoded mixed payload exercising short, medium (>1024), and long (>16384) distances.
        let mut mixed = Vec::new();
        let pattern = b"SYNTHETIC_PATTERN_0123456789ABCDEF";
        mixed.extend_from_slice(pattern);
        mixed.extend_from_slice(&pattern[..8]);
        for i in 0u16..1100 {
            mixed.extend_from_slice(&i.to_le_bytes());
        }
        mixed.extend_from_slice(pattern);
        for i in 1100u16..9800 {
            mixed.extend_from_slice(&i.to_le_bytes());
        }
        mixed.extend_from_slice(pattern);
        mixed.extend_from_slice(b"!!");

        let mut enc_mixed = encode_refpack(&mixed).unwrap();
        let enc_len = enc_mixed.len();
        enc_mixed.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

        let dec_mixed =
            decode_refpack(&enc_mixed, mixed.len(), &RefpackConfig::new(65536)).unwrap();
        let scan_mixed = scan_refpack(&enc_mixed, &RefpackConfig::new(65536)).unwrap();
        assert_eq!(
            scan_mixed,
            RefpackExtent {
                consumed: enc_len,
                output_len: mixed.len(),
            }
        );
        assert_eq!(scan_mixed.consumed, dec_mixed.consumed);
        assert_eq!(scan_mixed.output_len, dec_mixed.bytes.len());
    }

    #[test]
    fn scan_refpack_rejects_invalid_history_truncation_and_max_output() {
        let cfg = RefpackConfig::new(64);

        // Invalid back-reference at offset 0 (short, medium, long).
        for bad in [
            &[0x00, 0x00, 0xFC][..],             // short: lit=0, copy=3, dist=1
            &[0x80, 0x00, 0x00, 0xFC][..],       // medium: lit=0, copy=4, dist=1
            &[0xC0, 0x00, 0x00, 0x00, 0xFC][..], // long: lit=0, copy=5, dist=1
            &[0x01, 0x01, b'A', 0xFC][..],       // short: lit=1, copy=3, dist=2 (> output_len 1)
        ] {
            assert!(matches!(
                decode_refpack(bad, 8, &cfg),
                Err(Error::Malformed(_))
            ));
            assert!(matches!(scan_refpack(bad, &cfg), Err(Error::Malformed(_))));
        }

        // Truncated input: empty, mid-header, mid-literals, missing stop.
        for trunc in [
            &[][..],
            &[0x00][..],                         // truncated short header
            &[0x80, 0x00][..],                   // truncated medium header
            &[0xC0, 0x00, 0x00][..],             // truncated long header
            &[0xE0, b'A', b'B'][..],             // truncated literal run
            &[0xFE, b'!'][..],                   // truncated stop trailing literals
            &[0xE0, b'A', b'B', b'C', b'D'][..], // missing stop command
        ] {
            assert!(matches!(
                decode_refpack(trunc, 4, &cfg),
                Err(Error::Truncated { .. })
            ));
            assert!(matches!(
                scan_refpack(trunc, &cfg),
                Err(Error::Truncated { .. })
            ));
        }

        // max_output exceeded by literal run.
        assert!(matches!(
            scan_refpack(
                &[0xE0, b'A', b'B', b'C', b'D', 0xFC],
                &RefpackConfig::new(3)
            ),
            Err(Error::ResourceLimit {
                resource: "RefPack output bytes",
                requested: 4,
                limit: 3,
            })
        ));

        // max_output exceeded by stop trailing literals.
        assert!(matches!(
            scan_refpack(&[0xFE, b'A', b'B'], &RefpackConfig::new(1)),
            Err(Error::ResourceLimit {
                resource: "RefPack output bytes",
                requested: 2,
                limit: 1,
            })
        ));

        // max_output exceeded by match copy.
        assert!(matches!(
            scan_refpack(&[0x06, 0x01, b'A', b'B', 0xFC], &RefpackConfig::new(5)),
            Err(Error::ResourceLimit {
                resource: "RefPack output bytes",
                requested: 6,
                limit: 5,
            })
        ));
    }

    #[test]
    fn scan_refpack_with_budget_charges_reads_only_and_respects_cancellation() {
        let stream = [0x06, 0x01, b'A', b'B', 0xFC];

        // Charges LogicalReadBytes identically to decode_refpack_with_budget,
        // with zero MaterializedBytes and zero resident bytes.
        let mut budget = WorkBudget::new(WorkLimits::unlimited());
        let extent =
            scan_refpack_with_budget(&stream, &RefpackConfig::new(64), &mut budget).unwrap();
        assert_eq!(
            extent,
            RefpackExtent {
                consumed: 5,
                output_len: 6,
            }
        );
        assert_eq!(budget.spent(WorkResource::MaterializedBytes), 0);
        assert_eq!(budget.spent(WorkResource::LogicalReadBytes), 5);
        assert_eq!(budget.usage().resident_bytes(), 0);

        // Even with MaterializedBytes limit = 0, scan_refpack_with_budget succeeds.
        let mut zero_mat =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::MaterializedBytes, 0));
        assert_eq!(
            scan_refpack_with_budget(&stream, &RefpackConfig::new(64), &mut zero_mat).unwrap(),
            extent
        );

        // Cancellation token stops immediately.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut cancelled = WorkBudget::new(WorkLimits::unlimited()).with_cancellation(cancel);
        assert!(matches!(
            scan_refpack_with_budget(&stream, &RefpackConfig::new(64), &mut cancelled),
            Err(Error::Cancelled)
        ));

        // Zero LogicalReadBytes rejects on the first byte.
        let mut zero_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 0));
        assert!(matches!(
            scan_refpack_with_budget(&stream, &RefpackConfig::new(64), &mut zero_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(zero_read.spent(WorkResource::LogicalReadBytes), 0);

        // Tiny LogicalReadBytes rejects mid-stream and retains admitted charges.
        let mut tiny_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 2));
        assert!(matches!(
            scan_refpack_with_budget(&stream, &RefpackConfig::new(64), &mut tiny_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(tiny_read.spent(WorkResource::LogicalReadBytes), 2);

        // Truncated stream retains bytes admitted before EOF.
        let mut trunc_budget = WorkBudget::new(WorkLimits::unlimited());
        assert!(matches!(
            scan_refpack_with_budget(&stream[..2], &RefpackConfig::new(64), &mut trunc_budget),
            Err(Error::Truncated { .. })
        ));
        assert_eq!(trunc_budget.spent(WorkResource::LogicalReadBytes), 2);
    }
}
