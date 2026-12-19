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

use crate::sliding_window::{self, MatchError};

const MAX_PREALLOC_BYTES: usize = 64 * 1024;
const CANCEL_CHECK_INTERVAL: usize = 256;

/// Default maximum decoded output size in bytes for [`RefpackConfig`] (64 MiB).
pub const DEFAULT_MAX_OUTPUT: usize = 64 * 1024 * 1024;

/// Configuration for [`decode_refpack`] and [`decode_refpack_with_budget`].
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

#[inline]
fn read_byte(input: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *input.get(*pos).ok_or(Error::Truncated {
        offset: *pos,
        needed: 1,
        available: 0,
    })?;
    *pos += 1;
    Ok(b)
}

#[inline]
fn copy_literals(
    input: &[u8],
    pos: &mut usize,
    lit_len: usize,
    expected_len: usize,
    out: &mut Vec<u8>,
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

        let b0 = read_byte(input, &mut pos)?;

        let (lit_len, copy_len, distance, stop) = if b0 < 0x80 {
            let b1 = read_byte(input, &mut pos)?;
            let lit_len = usize::from(b0 & 0x03);
            let copy_len = usize::from((b0 >> 2) & 0x07) + 3;
            let distance = ((usize::from(b0 & 0x60) << 3) | usize::from(b1)) + 1;
            (lit_len, copy_len, distance, false)
        } else if b0 < 0xC0 {
            let b1 = read_byte(input, &mut pos)?;
            let b2 = read_byte(input, &mut pos)?;
            let lit_len = usize::from((b1 >> 6) & 0x03);
            let copy_len = usize::from(b0 & 0x3F) + 4;
            let distance = ((usize::from(b1 & 0x3F) << 8) | usize::from(b2)) + 1;
            (lit_len, copy_len, distance, false)
        } else if b0 < 0xE0 {
            let b1 = read_byte(input, &mut pos)?;
            let b2 = read_byte(input, &mut pos)?;
            let b3 = read_byte(input, &mut pos)?;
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

        copy_literals(input, &mut pos, lit_len, expected_len, &mut out)?;

        if copy_len > 0 {
            sliding_window::append_match(&mut out, &[], distance, copy_len, expected_len).map_err(
                |err| match err {
                    MatchError::Distance => Error::Malformed(format!(
                        "RefPack match distance {distance} exceeds available output {}",
                        out.len()
                    )),
                    MatchError::OutputLimit => Error::Malformed(format!(
                        "RefPack match length {copy_len} exceeds expected output length {expected_len}"
                    )),
                },
            )?;
        }

        if stop {
            break;
        }
    }

    if out.len() != expected_len {
        return Err(Error::Malformed(format!(
            "RefPack stream decoded to {} bytes, expected {expected_len}",
            out.len()
        )));
    }

    if let Some(b) = budget {
        b.charge(WorkResource::LogicalReadBytes, pos as u64)?;
    }

    Ok(RefpackDecoded {
        bytes: out,
        consumed: pos,
    })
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
    }
}
