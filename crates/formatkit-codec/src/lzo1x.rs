//! Pure `no_std + alloc` LZO1X decompression and LZO1X-1 compression.
//!
//! Implements the standard LZO1X bitstream (M1/M2/M3/M4 back-references,
//! extended `0x00`-chain lengths, and the `[0x11, 0x00, 0x00]` end-of-stream
//! marker) with checked arithmetic, `max_output` enforcement on every literal
//! run and match, and exact consumed-byte tracking.

use crate::prelude::*;

use formatkit_core::{Error, Result};

use crate::sliding_window::{append_match, HashMatcher};
use crate::DecodeOutcome;

const LZO1X_MAX_DIST: usize = 0xBFFF;

#[inline]
fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *src.get(*pos).ok_or(Error::Truncated {
        offset: *pos,
        needed: 1,
        available: 0,
    })?;
    *pos += 1;
    Ok(b)
}

fn read_ext_len(src: &[u8], pos: &mut usize, base: usize) -> Result<usize> {
    let mut total = base;
    loop {
        let b = read_u8(src, pos)?;
        if b == 0 {
            total = total
                .checked_add(255)
                .ok_or_else(|| Error::Malformed("LZO1X extended length overflow".into()))?;
        } else {
            return total
                .checked_add(usize::from(b))
                .ok_or_else(|| Error::Malformed("LZO1X extended length overflow".into()));
        }
    }
}

fn copy_literals(
    src: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
    count: usize,
    max_output: usize,
) -> Result<()> {
    let next_out = out.len().checked_add(count).ok_or(Error::ResourceLimit {
        resource: "LZO1X output bytes",
        requested: u64::MAX,
        limit: max_output as u64,
    })?;
    if next_out > max_output {
        return Err(Error::ResourceLimit {
            resource: "LZO1X output bytes",
            requested: next_out as u64,
            limit: max_output as u64,
        });
    }
    let end = pos
        .checked_add(count)
        .ok_or_else(|| Error::Malformed("LZO1X literal offset overflow".into()))?;
    let slice = src.get(*pos..end).ok_or(Error::Truncated {
        offset: *pos,
        needed: count,
        available: src.len().saturating_sub(*pos),
    })?;
    out.extend_from_slice(slice);
    *pos = end;
    Ok(())
}

fn apply_match(out: &mut Vec<u8>, dist: usize, len: usize, max_output: usize) -> Result<()> {
    let next_out = out.len().checked_add(len).ok_or(Error::ResourceLimit {
        resource: "LZO1X output bytes",
        requested: u64::MAX,
        limit: max_output as u64,
    })?;
    if next_out > max_output {
        return Err(Error::ResourceLimit {
            resource: "LZO1X output bytes",
            requested: next_out as u64,
            limit: max_output as u64,
        });
    }
    append_match(out, &[], dist, len, max_output)
        .map_err(|_| Error::Malformed("LZO1X back-reference out of bounds".into()))
}

#[derive(Clone, Copy)]
enum State {
    LiteralOrMatch(u8),
    FirstLiteralRun(u8),
    Match(u8),
}

/// Decompress one LZO1X stream up to `max_output` bytes, returning the decoded
/// bytes and exact consumed source byte count (through the end-of-stream marker).
pub fn decode_lzo1x(src: &[u8], max_output: usize) -> Result<DecodeOutcome> {
    let mut out = Vec::with_capacity(src.len().min(max_output).min(64 * 1024));
    let mut pos = 0usize;

    let first = read_u8(src, &mut pos)?;
    let mut state = if first > 17 {
        let lit = usize::from(first - 17);
        copy_literals(src, &mut pos, &mut out, lit, max_output)?;
        let next = read_u8(src, &mut pos)?;
        if lit < 4 {
            State::Match(next)
        } else {
            State::FirstLiteralRun(next)
        }
    } else {
        State::LiteralOrMatch(first)
    };

    loop {
        match state {
            State::LiteralOrMatch(t) => {
                if t >= 16 {
                    state = State::Match(t);
                } else {
                    let base = if t == 0 {
                        read_ext_len(src, &mut pos, 15)?
                    } else {
                        usize::from(t)
                    };
                    let lit = base
                        .checked_add(3)
                        .ok_or_else(|| Error::Malformed("LZO1X literal length overflow".into()))?;
                    copy_literals(src, &mut pos, &mut out, lit, max_output)?;
                    let next = read_u8(src, &mut pos)?;
                    state = State::FirstLiteralRun(next);
                }
            }
            State::FirstLiteralRun(t) => {
                if t >= 16 {
                    state = State::Match(t);
                } else {
                    let b = usize::from(read_u8(src, &mut pos)?);
                    let dist = 1 + 0x0800 + (usize::from(t) >> 2) + (b << 2);
                    apply_match(&mut out, dist, 3, max_output)?;
                    let lit = usize::from(t & 3);
                    if lit == 0 {
                        let next = read_u8(src, &mut pos)?;
                        state = State::LiteralOrMatch(next);
                    } else {
                        copy_literals(src, &mut pos, &mut out, lit, max_output)?;
                        let next = read_u8(src, &mut pos)?;
                        state = State::Match(next);
                    }
                }
            }
            State::Match(t) => {
                let (dist, len, lit) = if t >= 64 {
                    let b = usize::from(read_u8(src, &mut pos)?);
                    let dist = 1 + ((usize::from(t) >> 2) & 7) + (b << 3);
                    let len = (usize::from(t) >> 5) + 1;
                    (dist, len, usize::from(t & 3))
                } else if t >= 32 {
                    let t_len = usize::from(t & 31);
                    let base = if t_len == 0 {
                        read_ext_len(src, &mut pos, 31)?
                    } else {
                        t_len
                    };
                    let len = base
                        .checked_add(2)
                        .ok_or_else(|| Error::Malformed("LZO1X M3 length overflow".into()))?;
                    let b0 = usize::from(read_u8(src, &mut pos)?);
                    let b1 = usize::from(read_u8(src, &mut pos)?);
                    let dist = 1 + (b0 >> 2) + (b1 << 6);
                    (dist, len, b0 & 3)
                } else if t >= 16 {
                    let dist_hi = usize::from(t & 8) << 11;
                    let t_len = usize::from(t & 7);
                    let base = if t_len == 0 {
                        read_ext_len(src, &mut pos, 7)?
                    } else {
                        t_len
                    };
                    let len = base
                        .checked_add(2)
                        .ok_or_else(|| Error::Malformed("LZO1X M4 length overflow".into()))?;
                    let b0 = usize::from(read_u8(src, &mut pos)?);
                    let b1 = usize::from(read_u8(src, &mut pos)?);
                    let dist_raw = dist_hi + (b0 >> 2) + (b1 << 6);
                    if dist_raw == 0 {
                        if len != 3 || (b0 & 3) != 0 {
                            return Err(Error::Malformed(
                                "non-canonical LZO1X end-of-stream marker".into(),
                            ));
                        }
                        return Ok(DecodeOutcome {
                            bytes: out,
                            consumed: pos,
                        });
                    }
                    (dist_raw + 0x4000, len, b0 & 3)
                } else {
                    let b = usize::from(read_u8(src, &mut pos)?);
                    let dist = 1 + (usize::from(t) >> 2) + (b << 2);
                    (dist, 2, usize::from(t & 3))
                };

                apply_match(&mut out, dist, len, max_output)?;
                if lit == 0 {
                    let next = read_u8(src, &mut pos)?;
                    state = State::LiteralOrMatch(next);
                } else {
                    copy_literals(src, &mut pos, &mut out, lit, max_output)?;
                    let next = read_u8(src, &mut pos)?;
                    state = State::Match(next);
                }
            }
        }
    }
}

fn write_ext_len(out: &mut Vec<u8>, mut extra: usize) {
    while extra > 255 {
        out.push(0);
        extra -= 255;
    }
    out.push(extra as u8);
}

fn emit_literals(out: &mut Vec<u8>, literals: &[u8], last_lit_slot: Option<usize>) {
    let lit_len = literals.len();
    if lit_len == 0 {
        return;
    }
    if out.is_empty() && lit_len <= 238 {
        out.push((lit_len + 17) as u8);
        out.extend_from_slice(literals);
        return;
    }
    if lit_len <= 3 {
        if let Some(slot) = last_lit_slot {
            out[slot] |= lit_len as u8;
            out.extend_from_slice(literals);
            return;
        }
    }
    let n = lit_len - 3;
    if n <= 15 {
        out.push(n as u8);
    } else {
        out.push(0);
        write_ext_len(out, n - 15);
    }
    out.extend_from_slice(literals);
}

/// Compress `src` using LZO1X-1, emitting a self-delimiting LZO1X stream
/// terminated by `[0x11, 0x00, 0x00]`.
///
/// Inverse of [`decode_lzo1x`].
pub fn encode_lzo1x_1(src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() + 16);
    if src.is_empty() {
        out.extend_from_slice(&[17, 0, 0]);
        return Ok(out);
    }

    let mut matcher = HashMatcher::new(LZO1X_MAX_DIST);
    let mut pos = 0usize;
    let mut lit_start = 0usize;
    let mut last_lit_slot: Option<usize> = None;

    while pos < src.len() {
        if let Some((dist, len)) = matcher.find_longest_match(src, pos, 1, 3, usize::MAX) {
            emit_literals(&mut out, &src[lit_start..pos], last_lit_slot);

            if dist <= 0x0800 && len <= 8 {
                let d = dist - 1;
                out.push((((len - 1) << 5) | ((d & 7) << 2)) as u8);
                last_lit_slot = Some(out.len() - 1);
                out.push((d >> 3) as u8);
            } else if dist <= 0x4000 {
                let l = len - 2;
                if l <= 31 {
                    out.push((32 | l) as u8);
                } else {
                    out.push(32);
                    write_ext_len(&mut out, l - 31);
                }
                let d = dist - 1;
                out.push(((d & 0x3F) << 2) as u8);
                last_lit_slot = Some(out.len() - 1);
                out.push((d >> 6) as u8);
            } else {
                let d = dist - 0x4000;
                let hi = (d >> 11) & 8;
                let l = len - 2;
                if l <= 7 {
                    out.push((16 | hi | l) as u8);
                } else {
                    out.push((16 | hi) as u8);
                    write_ext_len(&mut out, l - 7);
                }
                out.push(((d & 0x3F) << 2) as u8);
                last_lit_slot = Some(out.len() - 1);
                out.push(((d >> 6) & 0xFF) as u8);
            }

            pos += len;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    emit_literals(&mut out, &src[lit_start..], last_lit_slot);
    out.extend_from_slice(&[17, 0, 0]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo1x_round_trips_empty_short_repetitive_and_long_distance_inputs() {
        let mut long_dist = b"UNIQUE_PATTERN_0123456789".to_vec();
        // Push pattern past 0x4000 (M4 distance range).
        for i in 0..17_000usize {
            long_dist.push(((i.wrapping_mul(131) ^ (i >> 4)) & 0xFF) as u8);
        }
        long_dist.extend_from_slice(b"UNIQUE_PATTERN_0123456789");

        let cases: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &b"The quick brown fox jumps over the lazy dog. ".repeat(30),
            &long_dist,
        ];

        for &input in cases {
            let mut enc = encode_lzo1x_1(input).unwrap();
            let exact = enc.len();
            enc.extend_from_slice(&[0xDE, 0xAD]);
            let dec = decode_lzo1x(&enc, input.len()).unwrap();
            assert_eq!(dec.bytes, input);
            assert_eq!(dec.consumed, exact);
        }
    }

    #[test]
    fn lzo1x_rejects_truncation_limit_and_invalid_backref() {
        assert!(matches!(
            decode_lzo1x(&[], 16),
            Err(Error::Truncated { .. })
        ));
        let enc = encode_lzo1x_1(&[b'A'; 64]).unwrap();
        assert!(matches!(
            decode_lzo1x(&enc, 32),
            Err(Error::ResourceLimit { .. })
        ));
        for cut in 0..enc.len() {
            assert!(decode_lzo1x(&enc[..cut], 128).is_err());
        }
        // Invalid back-reference: 1 literal byte ('A'), then M2 with dist=9 > output len 1.
        assert!(matches!(
            decode_lzo1x(&[18, b'A', 0x40, 0x01, 17, 0, 0], 64),
            Err(Error::Malformed(_))
        ));
    }
}
