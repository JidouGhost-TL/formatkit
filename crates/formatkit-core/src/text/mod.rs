//! Bounds-safe framing for common on-disc string fields and standard
//! Shift-JIS / CP932 / JIS X 0201 text codecs.
//!
//! Framing helpers (`nul_terminated`, `fixed_field`, `u8_prefixed`, etc.) return
//! raw bytes or byte lengths without assuming an encoding. Character-set
//! helpers provide strict byte classification, validation, and UTF-8 <->
//! Shift-JIS / CP932 / JIS X 0201 conversion without external dependencies.

use crate::prelude::*;

use crate::{Error, Result};

#[cfg(feature = "shift-jis")]
mod shift_jis;
#[cfg(feature = "shift-jis")]
mod shift_jis_table;

#[cfg(feature = "shift-jis")]
pub use shift_jis::{
    classify_shift_jis_byte, decode_cp932, decode_cp932_lossy, decode_cp932_pair,
    decode_jis0208_pair, decode_jis_x_0201, decode_shift_jis_jis0208,
    decode_shift_jis_jis0208_lossy, encode_cp932, encode_cp932_char, encode_jis_x_0201,
    is_halfwidth_katakana, is_jis0208_lead, is_shift_jis_lead, is_shift_jis_trail, is_valid_cp932,
    is_valid_jis_x_0201, is_valid_shift_jis_jis0208, is_valid_shift_jis_syntax,
    ku_ten_to_shift_jis, shift_jis_sequence_len, shift_jis_to_ku_ten, ShiftJisByteClass,
};

/// Find the byte length before the first NUL within `max_len` bytes.
///
/// This performs no allocation or decoding. `None` means the bounded input
/// contains no NUL; the caller owns the missing-terminator diagnostic. An early
/// NUL succeeds even if the input is shorter than `max_len`, so callers requiring
/// a complete fixed-width field must validate that field separately.
pub fn nul_terminated_len(bytes: &[u8], max_len: usize) -> Option<usize> {
    bytes.iter().take(max_len).position(|byte| *byte == 0)
}

/// Return bytes through the first NUL, bounded by `max_len` and the input slice.
pub fn nul_terminated(bytes: &[u8], max_len: usize) -> Result<&[u8]> {
    let bounded = bytes.get(..max_len).unwrap_or(bytes);
    let end = match nul_terminated_len(bytes, max_len) {
        Some(end) => end,
        None if bytes.len() < max_len => {
            return Err(Error::Truncated {
                offset: 0,
                needed: max_len,
                available: bytes.len(),
            });
        }
        None => {
            return Err(Error::Malformed(format!(
                "string has no NUL within {max_len} bytes"
            )))
        }
    };
    Ok(&bounded[..end])
}

/// Trim a fixed-width, NUL-padded field without reading beyond its declared width.
pub fn fixed_field(bytes: &[u8], width: usize) -> Result<&[u8]> {
    let field = bytes.get(..width).ok_or(Error::Truncated {
        offset: 0,
        needed: width,
        available: bytes.len(),
    })?;
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    Ok(&field[..end])
}

fn reject_embedded_nul(value: &[u8]) -> Result<()> {
    if let Some(index) = value.iter().position(|byte| *byte == 0) {
        return Err(Error::InvalidField {
            what: "byte string embedded NUL position",
            value: index as u64,
        });
    }
    Ok(())
}

fn require_capacity(field: &[u8], needed: usize) -> Result<()> {
    if needed > field.len() {
        return Err(Error::Truncated {
            offset: 0,
            needed,
            available: field.len(),
        });
    }
    Ok(())
}

/// Write raw bytes followed by a required NUL, preserving the rest of the field.
///
/// The value may be empty but may not contain an embedded NUL. All validation
/// completes before `field` is changed. Character encoding, the meaning of an
/// empty value, and whether the preserved suffix is semantically significant
/// remain the format owner's policy.
pub fn write_nul_terminated(field: &mut [u8], value: &[u8]) -> Result<()> {
    reject_embedded_nul(value)?;
    let needed = value.len().checked_add(1).ok_or(Error::InvalidField {
        what: "NUL-terminated byte string length",
        value: u64::MAX,
    })?;
    require_capacity(field, needed)?;

    field[..value.len()].copy_from_slice(value);
    field[value.len()] = 0;
    Ok(())
}

/// Write raw bytes followed by a required NUL and zero-fill the remaining field.
///
/// The value may be empty but may not contain an embedded NUL. All validation
/// completes before `field` is changed. Character encoding remains the format
/// owner's policy.
pub fn write_nul_padded(field: &mut [u8], value: &[u8]) -> Result<()> {
    reject_embedded_nul(value)?;
    let needed = value.len().checked_add(1).ok_or(Error::InvalidField {
        what: "NUL-padded byte string length",
        value: u64::MAX,
    })?;
    require_capacity(field, needed)?;

    field.fill(0);
    field[..value.len()].copy_from_slice(value);
    Ok(())
}

/// Write a NUL-padded value that may occupy the complete field without a NUL.
///
/// Short values are followed by zero fill. A value exactly as wide as the
/// field is copied verbatim. Embedded NULs are rejected so reading with
/// [`fixed_field`] recovers the same logical value. All validation completes
/// before `field` is changed.
pub fn write_nul_or_full(field: &mut [u8], value: &[u8]) -> Result<()> {
    reject_embedded_nul(value)?;
    require_capacity(field, value.len())?;

    field.fill(0);
    field[..value.len()].copy_from_slice(value);
    Ok(())
}

/// Decode a `u8` byte count followed by exactly that many raw string bytes.
pub fn u8_prefixed(bytes: &[u8]) -> Result<&[u8]> {
    let length = *bytes.first().ok_or(Error::Truncated {
        offset: 0,
        needed: 1,
        available: 0,
    })? as usize;
    bytes.get(1..1 + length).ok_or(Error::Truncated {
        offset: 1,
        needed: length,
        available: bytes.len().saturating_sub(1),
    })
}

/// Decode a little-endian `u16` byte count followed by that many raw bytes.
pub fn u16_le_prefixed(bytes: &[u8]) -> Result<&[u8]> {
    let prefix = bytes.get(..2).ok_or(Error::Truncated {
        offset: 0,
        needed: 2,
        available: bytes.len(),
    })?;
    let length = u16::from_le_bytes([prefix[0], prefix[1]]) as usize;
    bytes.get(2..2 + length).ok_or(Error::Truncated {
        offset: 2,
        needed: length,
        available: bytes.len().saturating_sub(2),
    })
}

/// Decode a big-endian `u16` byte count followed by that many raw bytes.
pub fn u16_be_prefixed(bytes: &[u8]) -> Result<&[u8]> {
    let prefix = bytes.get(..2).ok_or(Error::Truncated {
        offset: 0,
        needed: 2,
        available: bytes.len(),
    })?;
    let length = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
    bytes.get(2..2 + length).ok_or(Error::Truncated {
        offset: 2,
        needed: length,
        available: bytes.len().saturating_sub(2),
    })
}

/// Write a `u8` byte count followed by `value` into `field`.
///
/// Validates `value.len() <= u8::MAX` and output capacity before mutating `field`.
pub fn write_u8_prefixed(field: &mut [u8], value: &[u8]) -> Result<()> {
    let len = u8::try_from(value.len()).map_err(|_| Error::InvalidField {
        what: "u8-prefixed byte string length",
        value: value.len() as u64,
    })?;
    let needed = 1 + value.len();
    require_capacity(field, needed)?;
    field[0] = len;
    field[1..needed].copy_from_slice(value);
    Ok(())
}

/// Write a little-endian `u16` byte count followed by `value` into `field`.
///
/// Validates `value.len() <= u16::MAX` and output capacity before mutating `field`.
pub fn write_u16_le_prefixed(field: &mut [u8], value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| Error::InvalidField {
        what: "u16-prefixed byte string length",
        value: value.len() as u64,
    })?;
    let needed = 2 + value.len();
    require_capacity(field, needed)?;
    field[..2].copy_from_slice(&len.to_le_bytes());
    field[2..needed].copy_from_slice(value);
    Ok(())
}

/// Write a big-endian `u16` byte count followed by `value` into `field`.
///
/// Validates `value.len() <= u16::MAX` and output capacity before mutating `field`.
pub fn write_u16_be_prefixed(field: &mut [u8], value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| Error::InvalidField {
        what: "u16-prefixed byte string length",
        value: value.len() as u64,
    })?;
    let needed = 2 + value.len();
    require_capacity(field, needed)?;
    field[..2].copy_from_slice(&len.to_be_bytes());
    field[2..needed].copy_from_slice(value);
    Ok(())
}

/// Decode a UTF-16LE byte slice into a Rust `String`.
///
/// Rejects odd byte lengths with [`Error::InvalidField`] and unpaired surrogates
/// with [`Error::Malformed`].
pub fn decode_utf16_le(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::InvalidField {
            what: "UTF-16LE byte length",
            value: bytes.len() as u64,
        });
    }
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&w| u16::from_le_bytes(w));
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        match ch {
            Ok(c) => out.push(c),
            Err(err) => {
                return Err(Error::Malformed(format!(
                    "invalid UTF-16LE surrogate {:#06x}",
                    err.unpaired_surrogate()
                )));
            }
        }
    }
    Ok(out)
}

/// Decode a UTF-16BE byte slice into a Rust `String`.
///
/// Rejects odd byte lengths with [`Error::InvalidField`] and unpaired surrogates
/// with [`Error::Malformed`].
pub fn decode_utf16_be(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::InvalidField {
            what: "UTF-16BE byte length",
            value: bytes.len() as u64,
        });
    }
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&w| u16::from_be_bytes(w));
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        match ch {
            Ok(c) => out.push(c),
            Err(err) => {
                return Err(Error::Malformed(format!(
                    "invalid UTF-16BE surrogate {:#06x}",
                    err.unpaired_surrogate()
                )));
            }
        }
    }
    Ok(out)
}

/// Encode a UTF-8 string slice as UTF-16LE bytes.
#[must_use]
pub fn encode_utf16_le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Encode a UTF-8 string slice as UTF-16BE bytes.
#[must_use]
pub fn encode_utf16_be(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Decode a NUL-terminated (`0x0000`) UTF-16LE string within `max_bytes` bytes.
pub fn nul_terminated_utf16_le(bytes: &[u8], max_bytes: usize) -> Result<String> {
    let bounded = bytes.get(..max_bytes).unwrap_or(bytes);
    let pairs = bounded.as_chunks::<2>().0;
    if let Some(unit_end) = pairs.iter().position(|&w| w == [0, 0]) {
        return decode_utf16_le(&bounded[..unit_end * 2]);
    }
    if bytes.len() < max_bytes {
        Err(Error::Truncated {
            offset: 0,
            needed: max_bytes,
            available: bytes.len(),
        })
    } else {
        Err(Error::Malformed(format!(
            "UTF-16LE string has no NUL within {max_bytes} bytes"
        )))
    }
}

/// Decode a NUL-terminated (`0x0000`) UTF-16BE string within `max_bytes` bytes.
pub fn nul_terminated_utf16_be(bytes: &[u8], max_bytes: usize) -> Result<String> {
    let bounded = bytes.get(..max_bytes).unwrap_or(bytes);
    let pairs = bounded.as_chunks::<2>().0;
    if let Some(unit_end) = pairs.iter().position(|&w| w == [0, 0]) {
        return decode_utf16_be(&bounded[..unit_end * 2]);
    }
    if bytes.len() < max_bytes {
        Err(Error::Truncated {
            offset: 0,
            needed: max_bytes,
            available: bytes.len(),
        })
    } else {
        Err(Error::Malformed(format!(
            "UTF-16BE string has no NUL within {max_bytes} bytes"
        )))
    }
}

/// Write `value` as UTF-16LE followed by a `0x0000` NUL terminator into `field`.
///
/// Rejects embedded NULs (`'\0'`) and insufficient capacity before mutating `field`.
pub fn write_nul_terminated_utf16_le(field: &mut [u8], value: &str) -> Result<()> {
    if let Some(idx) = value.find('\0') {
        return Err(Error::InvalidField {
            what: "UTF-16 string embedded NUL position",
            value: idx as u64,
        });
    }
    let units = value.encode_utf16().count();
    let needed =
        units
            .checked_add(1)
            .and_then(|u| u.checked_mul(2))
            .ok_or(Error::InvalidField {
                what: "UTF-16 string byte length",
                value: u64::MAX,
            })?;
    require_capacity(field, needed)?;
    let mut pos = 0usize;
    for unit in value.encode_utf16() {
        field[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        pos += 2;
    }
    field[pos..pos + 2].copy_from_slice(&[0, 0]);
    Ok(())
}

/// Write `value` as UTF-16BE followed by a `0x0000` NUL terminator into `field`.
///
/// Rejects embedded NULs (`'\0'`) and insufficient capacity before mutating `field`.
pub fn write_nul_terminated_utf16_be(field: &mut [u8], value: &str) -> Result<()> {
    if let Some(idx) = value.find('\0') {
        return Err(Error::InvalidField {
            what: "UTF-16 string embedded NUL position",
            value: idx as u64,
        });
    }
    let units = value.encode_utf16().count();
    let needed =
        units
            .checked_add(1)
            .and_then(|u| u.checked_mul(2))
            .ok_or(Error::InvalidField {
                what: "UTF-16 string byte length",
                value: u64::MAX,
            })?;
    require_capacity(field, needed)?;
    let mut pos = 0usize;
    for unit in value.encode_utf16() {
        field[pos..pos + 2].copy_from_slice(&unit.to_be_bytes());
        pos += 2;
    }
    field[pos..pos + 2].copy_from_slice(&[0, 0]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nul_string_respects_its_field_boundary() {
        assert_eq!(nul_terminated(b"name\0sibling", 8).unwrap(), b"name");
        assert!(nul_terminated(b"namesibling\0", 4).is_err());
        assert!(matches!(
            nul_terminated(b"abc", 8),
            Err(Error::Truncated {
                needed: 8,
                available: 3,
                ..
            })
        ));
    }

    #[test]
    fn fixed_and_prefixed_fields_are_bounded() {
        assert_eq!(fixed_field(b"abc\0junk", 4).unwrap(), b"abc");
        assert_eq!(u8_prefixed(b"\x03abcjunk").unwrap(), b"abc");
        assert_eq!(u16_le_prefixed(b"\x03\x00abcjunk").unwrap(), b"abc");
        assert_eq!(u16_be_prefixed(b"\x00\x03abcjunk").unwrap(), b"abc");
        assert!(u8_prefixed(b"\x05abc").is_err());
        assert!(u16_le_prefixed(b"\x05\x00abc").is_err());
        assert!(u16_be_prefixed(b"\x00\x05abc").is_err());
        assert!(u16_be_prefixed(b"\x00").is_err());
    }

    #[test]
    fn terminated_writer_preserves_the_opaque_tail() {
        let mut field = *b"old\0STALE";
        write_nul_terminated(&mut field, b"n").unwrap();
        assert_eq!(&field, b"n\0d\0STALE");
        assert_eq!(nul_terminated(&field, field.len()).unwrap(), b"n");
    }

    #[test]
    fn padded_writers_distinguish_required_nul_from_full_width() {
        let mut required = [0x55; 4];
        write_nul_padded(&mut required, b"abc").unwrap();
        assert_eq!(&required, b"abc\0");
        assert!(write_nul_padded(&mut required, b"abcd").is_err());

        let mut optional = [0x55; 4];
        write_nul_or_full(&mut optional, b"abcd").unwrap();
        assert_eq!(&optional, b"abcd");
        assert_eq!(fixed_field(&optional, optional.len()).unwrap(), b"abcd");
        write_nul_or_full(&mut optional, b"a").unwrap();
        assert_eq!(&optional, b"a\0\0\0");
    }

    #[test]
    fn invalid_string_writes_are_transactional() {
        for write in [
            write_nul_terminated as fn(&mut [u8], &[u8]) -> Result<()>,
            write_nul_padded,
            write_nul_or_full,
        ] {
            let mut embedded = [0x55; 4];
            assert!(matches!(
                write(&mut embedded, b"a\0b"),
                Err(Error::InvalidField {
                    what: "byte string embedded NUL position",
                    value: 1
                })
            ));
            assert_eq!(embedded, [0x55; 4]);

            let mut short = [0x55; 2];
            assert!(write(&mut short, b"abc").is_err());
            assert_eq!(short, [0x55; 2]);
        }

        let mut empty = [];
        assert!(write_nul_terminated(&mut empty, b"").is_err());
        write_nul_or_full(&mut empty, b"").unwrap();
    }

    #[test]
    fn prefixed_writers_round_trip_and_validate_transactionally() {
        let mut buf = [0xAA; 8];
        write_u8_prefixed(&mut buf, b"abc").unwrap();
        assert_eq!(u8_prefixed(&buf).unwrap(), b"abc");
        assert_eq!(&buf[4..], &[0xAA; 4]);

        let mut buf16 = [0xAA; 8];
        write_u16_le_prefixed(&mut buf16, b"hello").unwrap();
        assert_eq!(u16_le_prefixed(&buf16).unwrap(), b"hello");

        let mut buf16be = [0xAA; 8];
        write_u16_be_prefixed(&mut buf16be, b"world").unwrap();
        assert_eq!(u16_be_prefixed(&buf16be).unwrap(), b"world");

        // Length overflow and short buffer leave output unchanged.
        let long = vec![b'x'; 256];
        let mut untouched = [0x55; 4];
        assert!(write_u8_prefixed(&mut untouched, &long).is_err());
        assert!(write_u8_prefixed(&mut untouched, b"1234").is_err());
        assert!(write_u16_le_prefixed(&mut untouched, b"123").is_err());
        assert!(write_u16_be_prefixed(&mut untouched, b"123").is_err());
        assert_eq!(untouched, [0x55; 4]);
    }

    #[test]
    fn utf16_encode_decode_and_nul_terminated_round_trip() {
        // Includes ASCII, BMP non-ASCII, and a non-BMP surrogate pair.
        let sample = "Hi \u{3042}\u{1F600}";
        let le = encode_utf16_le(sample);
        assert_eq!(decode_utf16_le(&le).unwrap(), sample);
        let be = encode_utf16_be(sample);
        assert_eq!(decode_utf16_be(&be).unwrap(), sample);

        // Odd byte length and unpaired surrogates are rejected.
        assert!(matches!(
            decode_utf16_le(&[0x41]),
            Err(Error::InvalidField { value: 1, .. })
        ));
        assert!(matches!(
            decode_utf16_be(&[0x00, 0x41, 0x00]),
            Err(Error::InvalidField { value: 3, .. })
        ));
        assert!(decode_utf16_le(&0xD800u16.to_le_bytes()).is_err());
        assert!(decode_utf16_be(&0xDC00u16.to_be_bytes()).is_err());

        // NUL-terminated UTF-16LE/BE round-trip and transactional error checks.
        let mut field_le = [0xEE; 20];
        write_nul_terminated_utf16_le(&mut field_le, sample).unwrap();
        assert_eq!(
            nul_terminated_utf16_le(&field_le, field_le.len()).unwrap(),
            sample
        );

        let mut field_be = [0xEE; 20];
        write_nul_terminated_utf16_be(&mut field_be, sample).unwrap();
        assert_eq!(
            nul_terminated_utf16_be(&field_be, field_be.len()).unwrap(),
            sample
        );

        // Embedded NUL and short buffer are rejected without mutation.
        let mut short = [0xAA; 4];
        assert!(write_nul_terminated_utf16_le(&mut short, "a\0b").is_err());
        assert!(write_nul_terminated_utf16_be(&mut short, "a\0b").is_err());
        assert!(write_nul_terminated_utf16_le(&mut short, "ab").is_err());
        assert!(write_nul_terminated_utf16_be(&mut short, "ab").is_err());
        assert_eq!(short, [0xAA; 4]);

        // Missing NUL: truncated vs malformed.
        assert!(matches!(
            nul_terminated_utf16_le(&[0x41, 0x00], 6),
            Err(Error::Truncated {
                needed: 6,
                available: 2,
                ..
            })
        ));
        assert!(matches!(
            nul_terminated_utf16_be(&[0x00, 0x41, 0x00, 0x42], 4),
            Err(Error::Malformed(_))
        ));
    }
}
