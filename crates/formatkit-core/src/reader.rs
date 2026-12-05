use crate::bytes::Endian;
use crate::error::{Error, Result};

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Truncated {
                offset: self.pos,
                needed: n,
                available: self.remaining(),
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }
    /// Consume and return all remaining unread bytes.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub fn i8(&mut self) -> Result<i8> {
        Ok(self.bytes(1)?[0] as i8)
    }
    pub fn u16_le(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn i16_le(&mut self) -> Result<i16> {
        let b = self.bytes(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32_le(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn i32_le(&mut self) -> Result<i32> {
        let b = self.bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64_le(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    pub fn i64_le(&mut self) -> Result<i64> {
        let b = self.bytes(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    pub fn u16_be(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn i16_be(&mut self) -> Result<i16> {
        let b = self.bytes(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32_be(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn i32_be(&mut self) -> Result<i32> {
        let b = self.bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64_be(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    pub fn i64_be(&mut self) -> Result<i64> {
        let b = self.bytes(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    /// Read an unsigned 24-bit little-endian integer into the low 24 bits of a `u32`.
    pub fn u24_le(&mut self) -> Result<u32> {
        let b = self.bytes(3)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], 0]))
    }
    /// Read an unsigned 24-bit big-endian integer into the low 24 bits of a `u32`.
    pub fn u24_be(&mut self) -> Result<u32> {
        let b = self.bytes(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
    /// Read an IEEE-754 little-endian `f32`.
    pub fn f32_le(&mut self) -> Result<f32> {
        self.u32_le().map(f32::from_bits)
    }
    /// Read an IEEE-754 big-endian `f32`.
    pub fn f32_be(&mut self) -> Result<f32> {
        self.u32_be().map(f32::from_bits)
    }
    /// Read an IEEE-754 little-endian `f64`.
    pub fn f64_le(&mut self) -> Result<f64> {
        self.u64_le().map(f64::from_bits)
    }
    /// Read an IEEE-754 big-endian `f64`.
    pub fn f64_be(&mut self) -> Result<f64> {
        self.u64_be().map(f64::from_bits)
    }
    /// Read a `u16` in the specified byte order.
    pub fn u16_endian(&mut self, endian: Endian) -> Result<u16> {
        match endian {
            Endian::Little => self.u16_le(),
            Endian::Big => self.u16_be(),
        }
    }
    /// Read a `u32` in the specified byte order.
    pub fn u32_endian(&mut self, endian: Endian) -> Result<u32> {
        match endian {
            Endian::Little => self.u32_le(),
            Endian::Big => self.u32_be(),
        }
    }
    /// Read a `u64` in the specified byte order.
    pub fn u64_endian(&mut self, endian: Endian) -> Result<u64> {
        match endian {
            Endian::Little => self.u64_le(),
            Endian::Big => self.u64_be(),
        }
    }
    /// Advance the cursor to the next multiple of `alignment`.
    ///
    /// Rejects `alignment == 0` with [`Error::InvalidField`], and returns
    /// [`Error::Truncated`] without moving the cursor if alignment passes the end.
    pub fn align(&mut self, alignment: usize) -> Result<()> {
        if alignment == 0 {
            return Err(Error::InvalidField {
                what: "alignment",
                value: 0,
            });
        }
        let rem = self.pos % alignment;
        if rem == 0 {
            Ok(())
        } else {
            self.skip(alignment - rem)
        }
    }
    /// Move the cursor to absolute byte offset `pos`.
    ///
    /// Returns [`Error::Truncated`] without moving the cursor if `pos > buf.len()`.
    pub fn seek(&mut self, pos: usize) -> Result<()> {
        if pos > self.buf.len() {
            return Err(Error::Truncated {
                offset: 0,
                needed: pos,
                available: self.buf.len(),
            });
        }
        self.pos = pos;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_and_advances() {
        let data = [0x10u8, 0x00, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12];
        let mut r = Reader::new(&data);
        assert_eq!(r.u8().unwrap(), 0x10);
        assert_eq!(r.u8().unwrap(), 0x00);
        assert_eq!(r.u16_le().unwrap(), 0x1234);
        assert_eq!(r.u32_le().unwrap(), 0x1234_5678);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn short_read_is_truncated_error() {
        let data = [0x01u8, 0x02];
        let mut r = Reader::new(&data);
        assert_eq!(
            r.u32_le(),
            Err(Error::Truncated {
                offset: 0,
                needed: 4,
                available: 2
            })
        );
    }

    #[test]
    fn reads_big_endian() {
        let data = [0x12u8, 0x34, 0x56, 0x78];
        let mut r = Reader::new(&data);
        assert_eq!(r.u32_be().unwrap(), 0x1234_5678);

        let data16 = [0x12u8, 0x34];
        let mut r16 = Reader::new(&data16);
        assert_eq!(r16.u16_be().unwrap(), 0x1234);
    }

    #[test]
    fn short_be_read_is_truncated_error() {
        let data = [0x01u8, 0x02];
        let mut r = Reader::new(&data);
        assert_eq!(
            r.u32_be(),
            Err(Error::Truncated {
                offset: 0,
                needed: 4,
                available: 2
            })
        );
    }

    #[test]
    fn reads_signed_i16_le() {
        let data = [0x00u8, 0x80, 0xFF, 0xFF, 0xFF, 0x7F];
        let mut r = Reader::new(&data);
        assert_eq!(r.i16_le().unwrap(), -32768i16);
        assert_eq!(r.i16_le().unwrap(), -1i16);
        assert_eq!(r.i16_le().unwrap(), 32767i16);
    }

    #[test]
    fn i16_le_short_read_is_truncated_error() {
        let data = [0x01u8];
        let mut r = Reader::new(&data);
        assert_eq!(
            r.i16_le(),
            Err(Error::Truncated {
                offset: 0,
                needed: 2,
                available: 1
            })
        );
    }

    #[test]
    fn align_and_seek_validate_bounds_transactionally() {
        let data = [0u8, 1, 2, 3, 4, 5];
        let mut r = Reader::new(&data);
        assert!(matches!(
            r.align(0),
            Err(Error::InvalidField {
                what: "alignment",
                value: 0
            })
        ));
        r.u8().unwrap();
        r.align(4).unwrap();
        assert_eq!(r.pos(), 4);
        r.align(4).unwrap();
        assert_eq!(r.pos(), 4);
        assert!(r.align(8).is_err());
        assert_eq!(r.pos(), 4);

        r.seek(2).unwrap();
        assert_eq!(r.u8().unwrap(), 2);
        r.seek(6).unwrap();
        assert_eq!(r.remaining(), 0);
        assert!(r.seek(7).is_err());
        assert_eq!(r.pos(), 6);
    }
}
