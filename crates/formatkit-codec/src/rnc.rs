//! Rob Northen Computing ProPack method-2 streams.
//!
//! Method 2 is the speed-oriented, MSB-first LZ variant. Control bits and raw
//! bytes share one source cursor: a control byte is consumed when the bit pool
//! empties, while literal and offset bytes are read directly from the same
//! cursor. The 18-byte envelope supplies exact packed and unpacked extents plus
//! CRC-16 checks for both sides, so malformed streams can be rejected without
//! accepting a magic-only guess.

use crate::prelude::*;

use formatkit_core::{Error, MsbInterleavedBitReader, Result};

use crate::DecodeOutcome;

const HEADER_LEN: usize = 18;
const IDENTIFY_OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

/// Parsed fields from an `RNC\x02` data envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rnc2Header {
    /// Declared uncompressed payload size in bytes.
    pub unpacked_size: u32,
    /// Declared compressed payload size in bytes.
    pub packed_size: u32,
    /// CRC-16/IBM over the uncompressed payload.
    pub unpacked_crc16: u16,
    /// CRC-16/IBM over the compressed payload.
    pub packed_crc16: u16,
    /// Extra safety margin for in-place decompression.
    pub leeway: u8,
    /// Number of encoded chunks in the stream.
    pub chunks: u8,
}

impl Rnc2Header {
    /// Parse a complete method-2 envelope, including its exact packed extent.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.get(..4)? != b"RNC\x02" {
            return None;
        }
        let header = Self {
            unpacked_size: u32::from_be_bytes(bytes.get(4..8)?.try_into().ok()?),
            packed_size: u32::from_be_bytes(bytes.get(8..12)?.try_into().ok()?),
            unpacked_crc16: u16::from_be_bytes(bytes.get(12..14)?.try_into().ok()?),
            packed_crc16: u16::from_be_bytes(bytes.get(14..16)?.try_into().ok()?),
            leeway: *bytes.get(16)?,
            chunks: *bytes.get(17)?,
        };
        let packed_size = usize::try_from(header.packed_size).ok()?;
        (bytes.len() == HEADER_LEN.checked_add(packed_size)?).then_some(header)
    }
}

/// The CRC-16/IBM checksum stored in both RNC envelope checksum fields.
pub fn rnc_crc16(bytes: &[u8]) -> u16 {
    formatkit_core::checksum::Crc16Params::ARC.compute(bytes)
}

fn bits(input: &mut MsbInterleavedBitReader<'_>, count: u8) -> Option<usize> {
    let mut value = 0usize;
    for _ in 0..count {
        value = (value << 1) | usize::from(input.read_bit()?);
    }
    Some(value)
}

fn match_offset(input: &mut MsbInterleavedBitReader<'_>) -> Option<usize> {
    let mut high = 0usize;
    if input.read_bit()? {
        high = usize::from(input.read_bit()?);
        if input.read_bit()? {
            high = ((high << 1) | usize::from(input.read_bit()?)) | 4;
            if !input.read_bit()? {
                high = (high << 1) | usize::from(input.read_bit()?);
            }
        } else if high == 0 {
            high = usize::from(input.read_bit()?) + 2;
        }
    }
    ((high << 8) | usize::from(input.read_byte()?)).checked_add(1)
}

fn append_match(output: &mut Vec<u8>, distance: usize, count: usize, target: usize) -> Option<()> {
    crate::sliding_window::append_match(output, &[], distance, count, target).ok()
}

/// Decode a complete method-2 envelope while bounding its declared output.
///
/// Key-protected streams are rejected by this entry point. Use
/// [`rnc2_decompress_with_key_and_limit`] when the caller supplies a key.
/// Whole-input framing is enforced (`DecodeOutcome::consumed == bytes.len()`).
pub fn rnc2_decompress_with_limit(bytes: &[u8], max_output_len: usize) -> Result<DecodeOutcome> {
    rnc2_decompress_with_key_and_limit(bytes, None, max_output_len)
}

/// Decode a complete method-2 stream under an aggregate work budget.
///
/// This is a top-level charging entry point. Do not call it from a
/// [`formatkit_core::materialize_transformed_member`] codec closure: that executor
/// already owns the materialized-byte charge. Use the bounded compatibility
/// decoder inside such a closure instead.
pub fn rnc2_decompress_with_work_budget(
    bytes: &[u8],
    max_output_len: usize,
    budget: &mut formatkit_core::WorkBudget,
) -> Result<Vec<u8>> {
    let header = Rnc2Header::parse(bytes)
        .ok_or_else(|| Error::Malformed("invalid RNC method-2 envelope".into()))?;
    let declared = usize::try_from(header.unpacked_size).map_err(|_| Error::ResourceLimit {
        resource: "RNC decoded bytes",
        requested: u64::from(header.unpacked_size),
        limit: usize::MAX as u64,
    })?;
    if declared > max_output_len {
        return Err(Error::ResourceLimit {
            resource: "RNC decoded bytes",
            requested: declared as u64,
            limit: max_output_len as u64,
        });
    }
    budget.charge(
        formatkit_core::WorkResource::MaterializedBytes,
        declared as u64,
    )?;
    let decoded = rnc2_decompress_with_limit(bytes, declared)?.bytes;
    if decoded.len() != declared {
        return Err(Error::Malformed(format!(
            "RNC method-2 stream decoded to {} bytes, expected {declared}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// Decode a complete method-2 envelope with an optional 16-bit literal XOR
/// key and an output bound.
pub fn rnc2_decompress_with_key_and_limit(
    bytes: &[u8],
    key: Option<u16>,
    max_output_len: usize,
) -> Result<DecodeOutcome> {
    let header = Rnc2Header::parse(bytes)
        .ok_or_else(|| Error::Malformed("invalid RNC method-2 envelope".into()))?;
    let target = usize::try_from(header.unpacked_size).map_err(|_| Error::ResourceLimit {
        resource: "RNC decoded bytes",
        requested: u64::from(header.unpacked_size),
        limit: max_output_len as u64,
    })?;
    if target > max_output_len {
        return Err(Error::ResourceLimit {
            resource: "RNC decoded bytes",
            requested: target as u64,
            limit: max_output_len as u64,
        });
    }
    if header.chunks == 0 {
        return Err(Error::Malformed(
            "RNC method-2 stream has zero chunks".into(),
        ));
    }
    let payload = bytes
        .get(HEADER_LEN..)
        .ok_or_else(|| Error::Malformed("truncated RNC method-2 payload".into()))?;
    if rnc_crc16(payload) != header.packed_crc16 {
        return Err(Error::Malformed(
            "RNC method-2 packed CRC-16 mismatch".into(),
        ));
    }

    let mut input = MsbInterleavedBitReader::new(payload);
    let _locked = input
        .read_bit()
        .ok_or_else(|| Error::Malformed("truncated RNC method-2 stream".into()))?;
    let keyed = input
        .read_bit()
        .ok_or_else(|| Error::Malformed("truncated RNC method-2 stream".into()))?;
    let mut key: u16 = match (keyed, key) {
        (true, Some(key)) => key,
        (true, None) => {
            return Err(Error::Unsupported(
                "RNC method-2 stream requires a decryption key".into(),
            ));
        }
        (false, _) => 0,
    };
    let mut output = Vec::with_capacity(target.min(payload.len().saturating_mul(16)));
    let mut chunks = 0usize;

    let malformed = || Error::Malformed("invalid RNC method-2 stream".into());

    while output.len() < target {
        loop {
            if !input.read_bit().ok_or_else(malformed)? {
                let literal = input.read_byte().ok_or_else(malformed)? ^ key.to_le_bytes()[0];
                if output.len() == target {
                    return Err(malformed());
                }
                output.push(literal);
                key = key.rotate_right(1);
                continue;
            }

            if input.read_bit().ok_or_else(malformed)? {
                let (count, distance) = if input.read_bit().ok_or_else(malformed)? {
                    let count = if input.read_bit().ok_or_else(malformed)? {
                        let encoded = usize::from(input.read_byte().ok_or_else(malformed)?);
                        if encoded == 0 {
                            let _continuation = input.read_bit().ok_or_else(malformed)?;
                            chunks += 1;
                            break;
                        }
                        encoded + 8
                    } else {
                        3
                    };
                    (count, match_offset(&mut input).ok_or_else(malformed)?)
                } else {
                    (2, usize::from(input.read_byte().ok_or_else(malformed)?) + 1)
                };
                append_match(&mut output, distance, count, target).ok_or_else(malformed)?;
                continue;
            }

            let mut count = usize::from(input.read_bit().ok_or_else(malformed)?) + 4;
            if input.read_bit().ok_or_else(malformed)? {
                count = ((count - 1) << 1) | usize::from(input.read_bit().ok_or_else(malformed)?);
            }
            if count == 9 {
                let raw_count = (bits(&mut input, 4).ok_or_else(malformed)? << 2) + 12;
                if raw_count > target.checked_sub(output.len()).ok_or_else(malformed)? {
                    return Err(malformed());
                }
                for _ in 0..raw_count {
                    output.push(input.read_byte().ok_or_else(malformed)? ^ key.to_le_bytes()[0]);
                }
                key = key.rotate_right(1);
            } else {
                let distance = match_offset(&mut input).ok_or_else(malformed)?;
                append_match(&mut output, distance, count, target).ok_or_else(malformed)?;
            }
        }
    }

    if input.position() != payload.len() || chunks != usize::from(header.chunks) {
        return Err(malformed());
    }
    if rnc_crc16(&output) != header.unpacked_crc16 {
        return Err(Error::Malformed(
            "RNC method-2 unpacked CRC-16 mismatch".into(),
        ));
    }
    Ok(DecodeOutcome {
        bytes: output,
        consumed: bytes.len(),
    })
}

/// Strict structural recognition used by the format catalog.
pub fn rnc2_identifies(bytes: &[u8]) -> bool {
    rnc2_decompress_with_limit(bytes, IDENTIFY_OUTPUT_LIMIT).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_standard_check_vector() {
        assert_eq!(rnc_crc16(b"123456789"), 0xbb3d);
    }

    #[test]
    fn header_is_big_endian_and_requires_exact_extent() {
        let mut bytes =
            Vec::from(&b"RNC\x02\x00\x00\x00\x01\x00\x00\x00\x02\x12\x34\x56\x78\x09\x01"[..]);
        bytes.extend_from_slice(&[0xaa, 0xbb]);
        let header = Rnc2Header::parse(&bytes).unwrap();
        assert_eq!(header.unpacked_size, 1);
        assert_eq!(header.packed_size, 2);
        assert_eq!(header.unpacked_crc16, 0x1234);
        assert_eq!(header.packed_crc16, 0x5678);
        assert_eq!(header.leeway, 9);
        assert_eq!(header.chunks, 1);
        bytes.push(0);
        assert!(Rnc2Header::parse(&bytes).is_none());
    }

    #[test]
    fn rejects_magic_only_bad_crc_zero_chunks_and_output_over_limit() {
        let mut bytes =
            Vec::from(&b"RNC\x02\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"[..]);
        bytes.push(0);
        assert!(!rnc2_identifies(&bytes));
        assert!(matches!(
            rnc2_decompress_with_limit(&bytes, 0),
            Err(Error::ResourceLimit { .. })
        ));
        bytes[17] = 1;
        assert!(rnc2_decompress_with_limit(&bytes, 64).is_err());
    }

    #[test]
    fn crafted_huge_unpacked_size_rejects_without_oom() {
        let payload = [0x00u8];
        let packed_crc = rnc_crc16(&payload);
        let mut bytes = Vec::with_capacity(19);
        bytes.extend_from_slice(b"RNC\x02");
        bytes.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // unpacked_size
        bytes.extend_from_slice(&1u32.to_be_bytes()); // packed_size
        bytes.extend_from_slice(&0u16.to_be_bytes()); // unpacked_crc16
        bytes.extend_from_slice(&packed_crc.to_be_bytes()); // packed_crc16
        bytes.push(0); // leeway
        bytes.push(1); // chunks
        bytes.extend_from_slice(&payload);
        assert_eq!(bytes.len(), 19);
        assert!(rnc2_decompress_with_limit(&bytes, 64 * 1024).is_err());
        assert!(!rnc2_identifies(&bytes));
    }
}
