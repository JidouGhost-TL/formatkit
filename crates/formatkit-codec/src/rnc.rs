//! Rob Northen Computing ProPack method-2 streams.
//!
//! Method 2 is the speed-oriented, MSB-first LZ variant. Control bits and raw
//! bytes share one source cursor: a control byte is consumed when the bit pool
//! empties, while literal and offset bytes are read directly from the same
//! cursor. The 18-byte envelope supplies exact packed and unpacked extents plus
//! CRC-16 checks for both sides, so malformed streams can be rejected without
//! accepting a magic-only guess.

use crate::prelude::*;

use formatkit_core::{Error, MsbInterleavedBitReader, MsbInterleavedBitWriter, Result};

use crate::sliding_window::{HashIndexMode, HashMatcher};
use crate::DecodeOutcome;

const HEADER_LEN: usize = 18;
const IDENTIFY_OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
const RNC2_MAX_DISTANCE: usize = 4096;
const RNC2_MAX_MATCH_LEN: usize = 263;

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

fn rnc2_decode_raw_inner(
    payload: &[u8],
    target: usize,
    key: Option<u16>,
    max_output_len: usize,
) -> Result<(Vec<u8>, usize, usize)> {
    if target > max_output_len {
        return Err(Error::ResourceLimit {
            resource: "RNC decoded bytes",
            requested: target as u64,
            limit: max_output_len as u64,
        });
    }
    if target == 0 {
        return Ok((Vec::new(), 0, 0));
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

    Ok((output, input.position(), chunks))
}

/// Decode a headerless raw RNC method-2 bitstream of exact expected length
/// `expected_len`, bounded by `max_output_len`.
///
/// Shares the exact inner decoding loop with [`rnc2_decompress_with_limit`]
/// without requiring the 18-byte `RNC\x02` envelope. Returns the decoded bytes
/// and the exact number of source bytes consumed from `bytes`.
pub fn rnc2_decompress_raw_with_limit(
    bytes: &[u8],
    expected_len: usize,
    max_output_len: usize,
) -> Result<DecodeOutcome> {
    let (output, consumed, _chunks) =
        rnc2_decode_raw_inner(bytes, expected_len, None, max_output_len)?;
    Ok(DecodeOutcome {
        bytes: output,
        consumed,
    })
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

    let (output, consumed, chunks) = rnc2_decode_raw_inner(payload, target, key, max_output_len)?;

    if consumed != payload.len() || chunks != usize::from(header.chunks) {
        return Err(Error::Malformed("invalid RNC method-2 stream".into()));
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

fn write_rnc2_bits(writer: &mut MsbInterleavedBitWriter, bits: &[bool]) {
    for &bit in bits {
        writer.write_bit(bit);
    }
}

fn write_rnc2_offset(writer: &mut MsbInterleavedBitWriter, distance: usize) {
    let d = distance - 1;
    let high = d >> 8;
    let low = (d & 0xFF) as u8;
    match high {
        0 => write_rnc2_bits(writer, &[false]),
        1 => write_rnc2_bits(writer, &[true, true, false]),
        2 => write_rnc2_bits(writer, &[true, false, false, false]),
        3 => write_rnc2_bits(writer, &[true, false, false, true]),
        4 => write_rnc2_bits(writer, &[true, false, true, false, true]),
        5 => write_rnc2_bits(writer, &[true, false, true, true, true]),
        6 => write_rnc2_bits(writer, &[true, true, true, false, true]),
        7 => write_rnc2_bits(writer, &[true, true, true, true, true]),
        8 => write_rnc2_bits(writer, &[true, false, true, false, false, false]),
        9 => write_rnc2_bits(writer, &[true, false, true, false, false, true]),
        10 => write_rnc2_bits(writer, &[true, false, true, true, false, false]),
        11 => write_rnc2_bits(writer, &[true, false, true, true, false, true]),
        12 => write_rnc2_bits(writer, &[true, true, true, false, false, false]),
        13 => write_rnc2_bits(writer, &[true, true, true, false, false, true]),
        14 => write_rnc2_bits(writer, &[true, true, true, true, false, false]),
        15 => write_rnc2_bits(writer, &[true, true, true, true, false, true]),
        _ => unreachable!("RNC2 distance must be in 1..=4096"),
    }
    writer.write_byte(low);
}

fn flush_rnc2_literals(writer: &mut MsbInterleavedBitWriter, literals: &[u8]) {
    let mut pos = 0usize;
    while literals.len() - pos >= 12 {
        let rem = literals.len() - pos;
        let blocks = ((rem - 12) / 4).min(15);
        let run = 12 + blocks * 4;
        // Raw literal run prefix: 1, 0, 1, 1, 1, then 4-bit block count MSB-first.
        write_rnc2_bits(writer, &[true, false, true, true, true]);
        for shift in (0..4).rev() {
            writer.write_bit(((blocks >> shift) & 1) != 0);
        }
        writer.write_bytes(&literals[pos..pos + run]);
        pos += run;
    }
    for &b in &literals[pos..] {
        writer.write_bit(false);
        writer.write_byte(b);
    }
}

fn encode_rnc2_raw_into_writer(input: &[u8], writer: &mut MsbInterleavedBitWriter) {
    // Stream header bits: locked = 0, keyed = 0.
    writer.write_bit(false);
    writer.write_bit(false);

    let window = RNC2_MAX_DISTANCE.min(input.len());
    let mut matcher = HashMatcher::with_mode(window, HashIndexMode::Byte2);
    let mut pos = 0usize;
    let mut lit_start = 0usize;

    while pos < input.len() {
        let found = matcher.find_longest_match_filtered(
            input,
            pos,
            1,
            2,
            RNC2_MAX_MATCH_LEN,
            |dist, len| (len == 2 && dist <= 256) || (len >= 3 && dist <= RNC2_MAX_DISTANCE),
        );
        if let Some((dist, len)) = found {
            if pos > lit_start {
                flush_rnc2_literals(writer, &input[lit_start..pos]);
            }
            match len {
                2 => {
                    write_rnc2_bits(writer, &[true, true, false]);
                    writer.write_byte((dist - 1) as u8);
                }
                3 => {
                    write_rnc2_bits(writer, &[true, true, true, false]);
                    write_rnc2_offset(writer, dist);
                }
                4 => {
                    write_rnc2_bits(writer, &[true, false, false, false]);
                    write_rnc2_offset(writer, dist);
                }
                5 => {
                    write_rnc2_bits(writer, &[true, false, true, false]);
                    write_rnc2_offset(writer, dist);
                }
                6 => {
                    write_rnc2_bits(writer, &[true, false, false, true, false]);
                    write_rnc2_offset(writer, dist);
                }
                7 => {
                    write_rnc2_bits(writer, &[true, false, false, true, true]);
                    write_rnc2_offset(writer, dist);
                }
                8 => {
                    write_rnc2_bits(writer, &[true, false, true, true, false]);
                    write_rnc2_offset(writer, dist);
                }
                9..=263 => {
                    write_rnc2_bits(writer, &[true, true, true, true]);
                    writer.write_byte((len - 8) as u8);
                    write_rnc2_offset(writer, dist);
                }
                _ => unreachable!(),
            }
            pos += len;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    if pos > lit_start {
        flush_rnc2_literals(writer, &input[lit_start..pos]);
    }

    // End-of-chunk terminator (1, 1, 1, 1, byte 0x00) + continuation bit 0.
    write_rnc2_bits(writer, &[true, true, true, true]);
    writer.write_byte(0x00);
    writer.write_bit(false);
}

/// Encode `input` as a headerless raw RNC method-2 bitstream decodable by
/// [`rnc2_decompress_raw_with_limit`].
///
/// For empty input, returns an empty `Vec`. For non-empty input, emits a
/// single unkeyed chunk terminated by the standard method-2 chunk terminator.
pub fn encode_rnc2_raw(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut writer = MsbInterleavedBitWriter::with_capacity(input.len() + 16);
    encode_rnc2_raw_into_writer(input, &mut writer);
    Ok(writer.into_bytes())
}

/// Encode `input` as a complete `RNC\x02` method-2 envelope with CRC-16
/// checksums, decodable by [`rnc2_decompress_with_limit`].
///
/// Rejects empty input or input larger than `u32::MAX` bytes.
///
/// # Examples
///
/// ```
/// use formatkit_codec::{encode_rnc2, rnc2_decompress_with_limit};
///
/// let input = b"synthetic RNC2 payload synthetic RNC2 payload!";
/// let packed = encode_rnc2(input).unwrap();
/// let decoded = rnc2_decompress_with_limit(&packed, 1024).unwrap();
/// assert_eq!(decoded.bytes, input);
/// assert_eq!(decoded.consumed, packed.len());
/// ```
pub fn encode_rnc2(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() || u32::try_from(input.len()).is_err() {
        return Err(Error::InvalidField {
            what: "RNC2 input length",
            value: input.len() as u64,
        });
    }
    // Reserve the 18-byte envelope prefix in the same buffer before any control
    // bits are written, then backfill the header in place after encoding.
    let mut writer = MsbInterleavedBitWriter::with_capacity(HEADER_LEN + input.len() + 16);
    writer.write_bytes(&[0u8; HEADER_LEN]);
    encode_rnc2_raw_into_writer(input, &mut writer);
    let mut out = writer.into_bytes();

    let payload_len = out.len() - HEADER_LEN;
    let packed_size = u32::try_from(payload_len).map_err(|_| Error::InvalidField {
        what: "RNC2 packed length",
        value: payload_len as u64,
    })?;
    let unpacked_size = input.len() as u32;
    let unpacked_crc = rnc_crc16(input);
    let packed_crc = rnc_crc16(&out[HEADER_LEN..]);

    out[0..4].copy_from_slice(b"RNC\x02");
    out[4..8].copy_from_slice(&unpacked_size.to_be_bytes());
    out[8..12].copy_from_slice(&packed_size.to_be_bytes());
    out[12..14].copy_from_slice(&unpacked_crc.to_be_bytes());
    out[14..16].copy_from_slice(&packed_crc.to_be_bytes());
    out[16] = 0; // leeway
    out[17] = 1; // chunks
    Ok(out)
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

    #[test]
    fn rnc2_offset_huffman_table_round_trips_all_distances() {
        for high in 0..16usize {
            for low in [0usize, 1, 0x7F, 0xFF] {
                let distance = (high << 8) + low + 1;
                let mut writer = MsbInterleavedBitWriter::with_capacity(8);
                write_rnc2_offset(&mut writer, distance);
                let bytes = writer.into_bytes();
                let mut reader = MsbInterleavedBitReader::new(&bytes);
                assert_eq!(match_offset(&mut reader), Some(distance));
                assert_eq!(reader.position(), bytes.len());
            }
        }
    }

    #[test]
    fn encode_rnc2_and_raw_round_trip_literals_all_match_lengths_and_distances() {
        // Empty raw stream round-trips cleanly; empty framed envelope is rejected.
        assert!(encode_rnc2_raw(b"").unwrap().is_empty());
        let empty_dec = rnc2_decompress_raw_with_limit(b"", 0, 64).unwrap();
        assert!(empty_dec.bytes.is_empty());
        assert_eq!(empty_dec.consumed, 0);
        assert!(encode_rnc2(b"").is_err());

        // Synthetic corpus covering:
        // - Raw literal runs (>= 12 unique bytes)
        // - Length-2, 3, 4, 5, 6, 7, 8, and >8 matches
        // - Overlapping RLE run (> 263 bytes)
        // - Large distance matches (up to ~4000 bytes)
        let mut data = Vec::new();
        let unique: Vec<u8> = (0u8..96).collect();
        data.extend_from_slice(&unique);
        // Short matches of lengths 2..=9
        data.extend_from_slice(&unique[0..2]);
        data.push(0xFE);
        data.extend_from_slice(&unique[10..13]);
        data.push(0xFD);
        data.extend_from_slice(&unique[20..24]);
        data.push(0xFC);
        data.extend_from_slice(&unique[30..35]);
        data.push(0xFB);
        data.extend_from_slice(&unique[40..46]);
        data.push(0xFA);
        data.extend_from_slice(&unique[50..57]);
        data.push(0xF9);
        data.extend_from_slice(&unique[60..68]);
        data.push(0xF8);
        data.extend_from_slice(&unique[70..82]);
        // Overlapping RLE run
        data.extend_from_slice(&vec![0x77u8; 320]);
        // Push ~3500 varied bytes then repeat a long pattern from near distance 4000
        let anchor = b"ANCHOR_BLOCK_0123456789_SYNTHETIC";
        data.extend_from_slice(anchor);
        for i in 0u16..1800 {
            data.extend_from_slice(&i.to_be_bytes());
        }
        data.extend_from_slice(anchor);

        let raw = encode_rnc2_raw(&data).unwrap();
        let mut raw_with_tail = raw.clone();
        raw_with_tail.extend_from_slice(&[0xDE, 0xAD]);
        let dec_raw = rnc2_decompress_raw_with_limit(&raw_with_tail, data.len(), 65536).unwrap();
        assert_eq!(dec_raw.bytes, data);
        assert_eq!(dec_raw.consumed, raw.len());

        let framed = encode_rnc2(&data).unwrap();
        assert!(rnc2_identifies(&framed));
        let dec_framed = rnc2_decompress_with_limit(&framed, 65536).unwrap();
        assert_eq!(dec_framed.bytes, data);
        assert_eq!(dec_framed.consumed, framed.len());
    }
}
