//! Bounded RFC 1952 gzip member decoding (and optional compression under `deflate`).
//!
//! Containers may carry gzip as a member codec. This module validates one
//! complete member, including optional header fields, CRC-32 and ISIZE, while
//! delegating the compressed body to the bounded raw DEFLATE decoder.

use crate::prelude::*;

use formatkit_core::checksum::crc32_iso_hdlc;
use formatkit_core::{Error, Result};

use crate::{inflate_one_with_limit, DecodeOutcome};

const FIXED_HEADER_LEN: usize = 10;
const TRAILER_LEN: usize = 8;

fn nul_terminated_end(src: &[u8], start: usize) -> Result<usize> {
    let tail = src.get(start..).ok_or(Error::Truncated {
        offset: start,
        needed: 1,
        available: 0,
    })?;
    let relative = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| Error::Malformed("unterminated gzip header string".into()))?;
    start
        .checked_add(relative)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| Error::Malformed("gzip header offset overflow".into()))
}

/// Decode one gzip member, refusing to produce more than `max_output_len`
/// bytes. The returned extent ends immediately after its eight-byte trailer;
/// callers decide whether concatenated members or trailing bytes are legal.
pub fn gzip_decompress_one_with_limit(src: &[u8], max_output_len: usize) -> Result<DecodeOutcome> {
    let header = src.get(..FIXED_HEADER_LEN).ok_or(Error::Truncated {
        offset: 0,
        needed: FIXED_HEADER_LEN,
        available: src.len(),
    })?;
    if header[0..3] != [0x1f, 0x8b, 8] || header[3] & 0xe0 != 0 {
        return Err(Error::Malformed("invalid gzip header".into()));
    }
    let flags = header[3];
    let mut body_start = FIXED_HEADER_LEN;
    if flags & 0x04 != 0 {
        let len_bytes: [u8; 2] = src
            .get(body_start..body_start + 2)
            .ok_or(Error::Truncated {
                offset: body_start,
                needed: 2,
                available: src.len().saturating_sub(body_start),
            })?
            .try_into()
            .expect("2-byte slice");
        let extra_len = usize::from(u16::from_le_bytes(len_bytes));
        body_start = body_start
            .checked_add(2)
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| Error::Malformed("gzip FEXTRA length overflow".into()))?;
        if body_start > src.len() {
            return Err(Error::Truncated {
                offset: src.len(),
                needed: body_start - src.len(),
                available: 0,
            });
        }
    }
    if flags & 0x08 != 0 {
        body_start = nul_terminated_end(src, body_start)?;
    }
    if flags & 0x10 != 0 {
        body_start = nul_terminated_end(src, body_start)?;
    }
    if flags & 0x02 != 0 {
        let crc_bytes: [u8; 2] = src
            .get(body_start..body_start + 2)
            .ok_or(Error::Truncated {
                offset: body_start,
                needed: 2,
                available: src.len().saturating_sub(body_start),
            })?
            .try_into()
            .expect("2-byte slice");
        let expected = u16::from_le_bytes(crc_bytes);
        if crc32_iso_hdlc(&src[..body_start]) as u16 != expected {
            return Err(Error::Malformed("gzip header CRC-16 mismatch".into()));
        }
        body_start = body_start
            .checked_add(2)
            .ok_or_else(|| Error::Malformed("gzip FHCRC offset overflow".into()))?;
    }
    let body = src.get(body_start..).ok_or(Error::Truncated {
        offset: body_start,
        needed: 1,
        available: 0,
    })?;
    let decoded = inflate_one_with_limit(body, max_output_len)?;
    let trailer_start = body_start
        .checked_add(decoded.consumed)
        .ok_or_else(|| Error::Malformed("gzip trailer offset overflow".into()))?;
    let trailer_end = trailer_start
        .checked_add(TRAILER_LEN)
        .ok_or_else(|| Error::Malformed("gzip trailer end overflow".into()))?;
    let trailer = src
        .get(trailer_start..trailer_end)
        .ok_or(Error::Truncated {
            offset: trailer_start,
            needed: TRAILER_LEN,
            available: src.len().saturating_sub(trailer_start),
        })?;
    let expected_crc = u32::from_le_bytes(trailer[..4].try_into().expect("4-byte CRC"));
    let expected_size = u32::from_le_bytes(trailer[4..].try_into().expect("4-byte ISIZE"));
    if crc32_iso_hdlc(&decoded.bytes) != expected_crc {
        return Err(Error::Malformed("gzip CRC-32 mismatch".into()));
    }
    if decoded.bytes.len() as u32 != expected_size {
        return Err(Error::Malformed("gzip ISIZE mismatch".into()));
    }
    Ok(DecodeOutcome {
        bytes: decoded.bytes,
        consumed: trailer_end,
    })
}

/// Decode exactly one gzip member. Trailing bytes and concatenated members
/// are rejected; use [`gzip_decompress_one_with_limit`] for a container with
/// its own framing rule.
pub fn gzip_decompress_with_limit(src: &[u8], max_output_len: usize) -> Result<DecodeOutcome> {
    let decoded = gzip_decompress_one_with_limit(src, max_output_len)?;
    if decoded.consumed != src.len() {
        return Err(Error::Malformed(format!(
            "gzip stream has {} trailing bytes",
            src.len() - decoded.consumed
        )));
    }
    Ok(decoded)
}

/// Compress `data` into a deterministic single-member RFC 1952 gzip stream.
///
/// Emits a minimal 10-byte gzip header (no optional fields, OS byte `0xFF`),
/// a raw DEFLATE stream produced by [`crate::deflate_compress`], and the
/// 8-byte little-endian CRC-32 and ISIZE trailer.
///
/// Requires the `deflate` feature (enabled by default).
#[cfg(feature = "deflate")]
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = crate::deflate_compress(data);
    let mut out = Vec::with_capacity(FIXED_HEADER_LEN + deflated.len() + TRAILER_LEN);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32_iso_hdlc(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_deflate_gzip_decodes_without_deflate_feature() {
        let input = b"hello";
        let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        // Stored DEFLATE block: BFINAL=1, BTYPE=00, LEN=5, NLEN=!5
        gzip.extend_from_slice(&[0x01, 0x05, 0x00, 0xfa, 0xff]);
        gzip.extend_from_slice(input);
        gzip.extend_from_slice(&crc32_iso_hdlc(input).to_le_bytes());
        gzip.extend_from_slice(&(input.len() as u32).to_le_bytes());

        let outcome = gzip_decompress_with_limit(&gzip, input.len()).unwrap();
        assert_eq!(outcome.bytes, input);
        assert_eq!(outcome.consumed, gzip.len());
    }

    #[cfg(feature = "deflate")]
    fn encoded(input: &[u8], flags: u8) -> Vec<u8> {
        let mut gzip = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 3];
        if flags & 0x04 != 0 {
            gzip.extend_from_slice(&3u16.to_le_bytes());
            gzip.extend_from_slice(&[7, 8, 9]);
        }
        if flags & 0x08 != 0 {
            gzip.extend_from_slice(b"asset.bin\0");
        }
        if flags & 0x10 != 0 {
            gzip.extend_from_slice(b"comment\0");
        }
        if flags & 0x02 != 0 {
            let check = crc32_iso_hdlc(&gzip) as u16;
            gzip.extend_from_slice(&check.to_le_bytes());
        }
        gzip.extend_from_slice(&crate::deflate_compress(input));
        gzip.extend_from_slice(&crc32_iso_hdlc(input).to_le_bytes());
        gzip.extend_from_slice(&(input.len() as u32).to_le_bytes());
        gzip
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn round_trip_and_exact_extent() {
        let input = b"bounded gzip member".repeat(500);
        for flags in [0, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f] {
            let gzip = encoded(&input, flags);
            let outcome = gzip_decompress_with_limit(&gzip, input.len()).unwrap();
            assert_eq!(outcome.bytes, input);
            assert_eq!(outcome.consumed, gzip.len());
            assert!(gzip_decompress_with_limit(&gzip, input.len() - 1).is_err());
            let mut concatenated = gzip.clone();
            concatenated.extend_from_slice(&gzip);
            assert!(gzip_decompress_with_limit(&concatenated, input.len()).is_err());
            let first = gzip_decompress_one_with_limit(&concatenated, input.len()).unwrap();
            assert_eq!(first.consumed, gzip.len());
            assert_eq!(first.bytes, input);
        }
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn rejects_corrupt_or_incomplete_members() {
        let valid = encoded(b"member", 0x1e);
        for length in 0..valid.len() {
            assert!(
                gzip_decompress_with_limit(&valid[..length], 6).is_err(),
                "length {length}"
            );
        }
        for offset in [0, 2, 3, 10, 13, valid.len() - 8, valid.len() - 4] {
            let mut bad = valid.clone();
            bad[offset] ^= 0x80;
            assert!(
                gzip_decompress_with_limit(&bad, 6).is_err(),
                "offset {offset}"
            );
        }
        let mut reserved = valid.clone();
        reserved[3] |= 0x20;
        assert!(gzip_decompress_with_limit(&reserved, 6).is_err());
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn gzip_compress_round_trips_deterministically() {
        for input in [
            &b""[..],
            &b"hello gzip"[..],
            &b"repeated pattern 0123456789 ".repeat(200)[..],
        ] {
            let gz_a = gzip_compress(input);
            let gz_b = gzip_compress(input);
            assert_eq!(gz_a, gz_b);
            let decoded = gzip_decompress_with_limit(&gz_a, input.len()).unwrap();
            assert_eq!(decoded.bytes, input);
            assert_eq!(decoded.consumed, gz_a.len());
        }
    }
}
