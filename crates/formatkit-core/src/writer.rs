use crate::bytes::Endian;
use crate::error::{Error, Result};
use crate::prelude::*;

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer::default()
    }
    /// Create an empty writer pre-allocated for at least `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Writer {
            buf: Vec::with_capacity(capacity),
        }
    }
    /// Current number of written bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    /// Returns `true` if no bytes have been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }
    pub fn u16_le(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i16_le(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i32_le(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64_le(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u16_be(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i16_be(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u32_be(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i32_be(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u64_be(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn i64_be(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    /// Write the low 24 bits of `v` as a little-endian 3-byte integer.
    pub fn u24_le(&mut self, v: u32) {
        let b = v.to_le_bytes();
        self.buf.extend_from_slice(&b[..3]);
    }
    /// Write the low 24 bits of `v` as a big-endian 3-byte integer.
    pub fn u24_be(&mut self, v: u32) {
        let b = v.to_be_bytes();
        self.buf.extend_from_slice(&b[1..]);
    }
    /// Write an IEEE-754 little-endian `f32`.
    pub fn f32_le(&mut self, v: f32) {
        self.u32_le(v.to_bits());
    }
    /// Write an IEEE-754 big-endian `f32`.
    pub fn f32_be(&mut self, v: f32) {
        self.u32_be(v.to_bits());
    }
    /// Write an IEEE-754 little-endian `f64`.
    pub fn f64_le(&mut self, v: f64) {
        self.u64_le(v.to_bits());
    }
    /// Write an IEEE-754 big-endian `f64`.
    pub fn f64_be(&mut self, v: f64) {
        self.u64_be(v.to_bits());
    }
    /// Write a `u16` in the specified byte order.
    pub fn u16_endian(&mut self, v: u16, endian: Endian) {
        match endian {
            Endian::Little => self.u16_le(v),
            Endian::Big => self.u16_be(v),
        }
    }
    /// Write an `i16` in the specified byte order.
    pub fn i16_endian(&mut self, v: i16, endian: Endian) {
        match endian {
            Endian::Little => self.i16_le(v),
            Endian::Big => self.i16_be(v),
        }
    }
    /// Write a `u32` in the specified byte order.
    pub fn u32_endian(&mut self, v: u32, endian: Endian) {
        match endian {
            Endian::Little => self.u32_le(v),
            Endian::Big => self.u32_be(v),
        }
    }
    /// Write an `i32` in the specified byte order.
    pub fn i32_endian(&mut self, v: i32, endian: Endian) {
        match endian {
            Endian::Little => self.i32_le(v),
            Endian::Big => self.i32_be(v),
        }
    }
    /// Write a `u64` in the specified byte order.
    pub fn u64_endian(&mut self, v: u64, endian: Endian) {
        match endian {
            Endian::Little => self.u64_le(v),
            Endian::Big => self.u64_be(v),
        }
    }
    /// Write an `i64` in the specified byte order.
    pub fn i64_endian(&mut self, v: i64, endian: Endian) {
        match endian {
            Endian::Little => self.i64_le(v),
            Endian::Big => self.i64_be(v),
        }
    }
    /// Write the low 24 bits of `v` as a 3-byte integer in the specified byte order.
    pub fn u24_endian(&mut self, v: u32, endian: Endian) {
        match endian {
            Endian::Little => self.u24_le(v),
            Endian::Big => self.u24_be(v),
        }
    }
    /// Write an IEEE-754 `f32` in the specified byte order.
    pub fn f32_endian(&mut self, v: f32, endian: Endian) {
        match endian {
            Endian::Little => self.f32_le(v),
            Endian::Big => self.f32_be(v),
        }
    }
    /// Write an IEEE-754 `f64` in the specified byte order.
    pub fn f64_endian(&mut self, v: f64, endian: Endian) {
        match endian {
            Endian::Little => self.f64_le(v),
            Endian::Big => self.f64_be(v),
        }
    }

    fn patch_bytes(&mut self, offset: usize, bytes: &[u8]) -> Result<()> {
        let available = self.buf.len().saturating_sub(offset);
        let end = offset.checked_add(bytes.len()).ok_or(Error::Truncated {
            offset,
            needed: bytes.len(),
            available,
        })?;
        if end > self.buf.len() {
            return Err(Error::Truncated {
                offset,
                needed: bytes.len(),
                available,
            });
        }
        self.buf[offset..end].copy_from_slice(bytes);
        Ok(())
    }

    /// Overwrite a little-endian `u16` at byte `offset`.
    pub fn patch_u16_le(&mut self, offset: usize, v: u16) -> Result<()> {
        self.patch_bytes(offset, &v.to_le_bytes())
    }
    /// Overwrite a big-endian `u16` at byte `offset`.
    pub fn patch_u16_be(&mut self, offset: usize, v: u16) -> Result<()> {
        self.patch_bytes(offset, &v.to_be_bytes())
    }
    /// Overwrite a little-endian `u32` at byte `offset`.
    pub fn patch_u32_le(&mut self, offset: usize, v: u32) -> Result<()> {
        self.patch_bytes(offset, &v.to_le_bytes())
    }
    /// Overwrite a big-endian `u32` at byte `offset`.
    pub fn patch_u32_be(&mut self, offset: usize, v: u32) -> Result<()> {
        self.patch_bytes(offset, &v.to_be_bytes())
    }
    /// Overwrite a little-endian `u64` at byte `offset`.
    pub fn patch_u64_le(&mut self, offset: usize, v: u64) -> Result<()> {
        self.patch_bytes(offset, &v.to_le_bytes())
    }
    /// Overwrite a big-endian `u64` at byte `offset`.
    pub fn patch_u64_be(&mut self, offset: usize, v: u64) -> Result<()> {
        self.patch_bytes(offset, &v.to_be_bytes())
    }
    /// Append `count` copies of `byte`.
    pub fn pad(&mut self, count: usize, byte: u8) {
        self.buf.resize(self.buf.len() + count, byte);
    }
    /// Append `pad_byte` until [`Self::len`] is a multiple of `alignment`.
    ///
    /// Does nothing if `alignment <= 1` or the length is already aligned.
    pub fn align(&mut self, alignment: usize, pad_byte: u8) {
        if alignment <= 1 {
            return;
        }
        let rem = self.buf.len() % alignment;
        if rem != 0 {
            self.pad(alignment - rem, pad_byte);
        }
    }
    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_little_endian() {
        let mut w = Writer::new();
        w.u8(0x10);
        w.u8(0x00);
        w.u16_le(0x1234);
        w.u32_le(0x1234_5678);
        assert_eq!(
            w.into_vec(),
            vec![0x10, 0x00, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12]
        );
    }

    #[test]
    fn writes_big_endian() {
        let mut w = Writer::new();
        w.u32_be(0x1234_5678);
        w.u16_be(0x1234);
        let bytes = w.into_vec();
        assert_eq!(bytes, vec![0x12, 0x34, 0x56, 0x78, 0x12, 0x34]);
        // on-wire byte order is big-endian: first byte is the most significant
        assert_eq!(bytes[0], 0x12);
    }

    #[test]
    fn be_round_trips_through_reader() {
        use crate::reader::Reader;

        let mut w = Writer::new();
        w.u32_be(0x1234_5678);
        w.u16_be(0xABCD);
        let bytes = w.into_vec();

        let mut r = Reader::new(&bytes);
        assert_eq!(r.u32_be().unwrap(), 0x1234_5678);
        assert_eq!(r.u16_be().unwrap(), 0xABCD);
    }

    #[test]
    fn writes_signed_i16_le() {
        let mut w = Writer::new();
        w.i16_le(-1);
        w.i16_le(0);
        w.i16_le(32767);
        w.i16_le(-32768);
        assert_eq!(
            w.into_vec(),
            vec![0xFF, 0xFF, 0x00, 0x00, 0xFF, 0x7F, 0x00, 0x80]
        );
    }

    #[test]
    fn i16_le_round_trips_through_reader() {
        use crate::reader::Reader;

        let mut w = Writer::new();
        w.i16_le(-1);
        w.i16_le(0);
        w.i16_le(32767);
        w.i16_le(-32768);
        let bytes = w.into_vec();

        let mut r = Reader::new(&bytes);
        assert_eq!(r.i16_le().unwrap(), -1i16);
        assert_eq!(r.i16_le().unwrap(), 0i16);
        assert_eq!(r.i16_le().unwrap(), 32767i16);
        assert_eq!(r.i16_le().unwrap(), -32768i16);
    }

    #[test]
    fn extended_integer_widths_round_trip_through_reader() {
        use crate::reader::Reader;

        let mut w = Writer::new();
        w.i8(-128);
        w.i8(127);
        w.i16_be(-32768);
        w.i32_le(-0x1234_5678);
        w.i32_be(0x1234_5678);
        w.u64_le(0x0123_4567_89ab_cdef);
        w.u64_be(0xfedc_ba98_7654_3210);
        w.i64_le(i64::MIN);
        w.i64_be(i64::MAX);
        let bytes = w.into_vec();

        let mut r = Reader::new(&bytes);
        assert_eq!(r.i8().unwrap(), -128);
        assert_eq!(r.i8().unwrap(), 127);
        assert_eq!(r.i16_be().unwrap(), -32768);
        assert_eq!(r.i32_le().unwrap(), -0x1234_5678);
        assert_eq!(r.i32_be().unwrap(), 0x1234_5678);
        assert_eq!(r.u64_le().unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(r.u64_be().unwrap(), 0xfedc_ba98_7654_3210);
        assert_eq!(r.i64_le().unwrap(), i64::MIN);
        assert_eq!(r.i64_be().unwrap(), i64::MAX);
        assert_eq!(r.remaining(), 0);
        assert!(r.u64_le().is_err());
        assert!(r.i64_be().is_err());
    }

    #[test]
    fn u24_floats_endian_pad_and_align_round_trip() {
        use crate::reader::Reader;

        let mut w = Writer::with_capacity(64);
        assert!(w.is_empty());
        assert_eq!(w.len(), 0);
        w.u24_le(0x12_3456);
        w.u24_be(0xAB_CDEF);
        w.f32_le(1.5f32);
        w.f32_be(-2.25f32);
        w.f64_le(3.125f64);
        w.f64_be(-4.75f64);
        w.u16_endian(0x1122, Endian::Little);
        w.u16_endian(0x3344, Endian::Big);
        w.u32_endian(0x5566_7788, Endian::Little);
        w.u32_endian(0x99AA_BBCC, Endian::Big);
        w.u64_endian(0x0102_0304_0506_0708, Endian::Little);
        w.u64_endian(0x1112_1314_1516_1718, Endian::Big);
        w.pad(3, 0xEE);
        w.align(8, 0xFF);
        w.align(0, 0x00);
        assert!(!w.is_empty());
        assert_eq!(w.len() % 8, 0);

        let bytes = w.into_vec();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u24_le().unwrap(), 0x12_3456);
        assert_eq!(r.u24_be().unwrap(), 0xAB_CDEF);
        assert_eq!(r.f32_le().unwrap().to_bits(), 1.5f32.to_bits());
        assert_eq!(r.f32_be().unwrap().to_bits(), (-2.25f32).to_bits());
        assert_eq!(r.f64_le().unwrap().to_bits(), 3.125f64.to_bits());
        assert_eq!(r.f64_be().unwrap().to_bits(), (-4.75f64).to_bits());
        assert_eq!(r.u16_endian(Endian::Little).unwrap(), 0x1122);
        assert_eq!(r.u16_endian(Endian::Big).unwrap(), 0x3344);
        assert_eq!(r.u32_endian(Endian::Little).unwrap(), 0x5566_7788);
        assert_eq!(r.u32_endian(Endian::Big).unwrap(), 0x99AA_BBCC);
        assert_eq!(r.u64_endian(Endian::Little).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.u64_endian(Endian::Big).unwrap(), 0x1112_1314_1516_1718);
        assert_eq!(r.bytes(3).unwrap(), &[0xEE, 0xEE, 0xEE]);
        let pad_rem = r.rest();
        assert!(pad_rem.iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn full_endian_parity_and_backpatching_round_trip() {
        use crate::reader::Reader;

        let mut w = Writer::new();
        w.i16_endian(-1234, Endian::Little);
        w.i16_endian(-5678, Endian::Big);
        w.i32_endian(-0x1234_5678, Endian::Little);
        w.i32_endian(0x1234_5678, Endian::Big);
        w.i64_endian(i64::MIN, Endian::Little);
        w.i64_endian(i64::MAX, Endian::Big);
        w.u24_endian(0x12_3456, Endian::Little);
        w.u24_endian(0xAB_CDEF, Endian::Big);
        w.f32_endian(1.25f32, Endian::Little);
        w.f32_endian(-2.5f32, Endian::Big);
        w.f64_endian(3.5f64, Endian::Little);
        w.f64_endian(-4.25f64, Endian::Big);

        let p16_le = w.len();
        w.u16_le(0);
        let p16_be = w.len();
        w.u16_be(0);
        let p32_le = w.len();
        w.u32_le(0);
        let p32_be = w.len();
        w.u32_be(0);
        let p64_le = w.len();
        w.u64_le(0);
        let p64_be = w.len();
        w.u64_be(0);

        w.patch_u16_le(p16_le, 0x1122).unwrap();
        w.patch_u16_be(p16_be, 0x3344).unwrap();
        w.patch_u32_le(p32_le, 0x5566_7788).unwrap();
        w.patch_u32_be(p32_be, 0x99AA_BBCC).unwrap();
        w.patch_u64_le(p64_le, 0x0102_0304_0506_0708).unwrap();
        w.patch_u64_be(p64_be, 0x1112_1314_1516_1718).unwrap();

        assert!(w.patch_u16_le(w.len() - 1, 0).is_err());
        assert!(w.patch_u32_be(w.len() - 3, 0).is_err());
        assert!(w.patch_u64_le(usize::MAX, 0).is_err());

        let bytes = w.into_vec();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.i16_endian(Endian::Little).unwrap(), -1234);
        assert_eq!(r.i16_endian(Endian::Big).unwrap(), -5678);
        assert_eq!(r.i32_endian(Endian::Little).unwrap(), -0x1234_5678);
        assert_eq!(r.i32_endian(Endian::Big).unwrap(), 0x1234_5678);
        assert_eq!(r.i64_endian(Endian::Little).unwrap(), i64::MIN);
        assert_eq!(r.i64_endian(Endian::Big).unwrap(), i64::MAX);
        assert_eq!(r.u24_endian(Endian::Little).unwrap(), 0x12_3456);
        assert_eq!(r.u24_endian(Endian::Big).unwrap(), 0xAB_CDEF);
        assert_eq!(
            r.f32_endian(Endian::Little).unwrap().to_bits(),
            1.25f32.to_bits()
        );
        assert_eq!(
            r.f32_endian(Endian::Big).unwrap().to_bits(),
            (-2.5f32).to_bits()
        );
        assert_eq!(
            r.f64_endian(Endian::Little).unwrap().to_bits(),
            3.5f64.to_bits()
        );
        assert_eq!(
            r.f64_endian(Endian::Big).unwrap().to_bits(),
            (-4.25f64).to_bits()
        );
        assert_eq!(r.u16_le().unwrap(), 0x1122);
        assert_eq!(r.u16_be().unwrap(), 0x3344);
        assert_eq!(r.u32_le().unwrap(), 0x5566_7788);
        assert_eq!(r.u32_be().unwrap(), 0x99AA_BBCC);
        assert_eq!(r.u64_le().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.u64_be().unwrap(), 0x1112_1314_1516_1718);
        assert_eq!(r.remaining(), 0);
    }
}
