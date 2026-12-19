//! Common checksum state machines.
//!
//! This module owns only the byte arithmetic. Formats remain responsible for
//! deciding which bytes are covered, how checksums are stored, and whether a
//! mismatch is fatal.

use crate::prelude::*;

/// Parameters for an 8-bit CRC with matching input/output bit orientation.
///
/// Reflected algorithms supply the reflected polynomial (for example `0x8C` for
/// CRC-8/MAXIM-DOW), while MSB-first algorithms supply the normal polynomial
/// (for example `0x07` for CRC-8/SMBUS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc8Params {
    /// Normal (when `reflected == false`) or reflected (when `reflected == true`) polynomial.
    pub polynomial: u8,
    /// Initial shift-register value.
    pub seed: u8,
    /// Final XOR mask applied on completion.
    pub xor_out: u8,
    /// Whether input bytes and shift-register state are processed LSB first.
    pub reflected: bool,
}

impl Crc8Params {
    /// CRC-8/SMBUS (`poly = 0x07, seed = 0x00, xor_out = 0x00`, MSB-first). Check value: `0xF4`.
    pub const SMBUS: Self = Self {
        polynomial: 0x07,
        seed: 0x00,
        xor_out: 0x00,
        reflected: false,
    };

    /// CRC-8/MAXIM-DOW (`poly = 0x8C` reflected of `0x31`, `seed = 0x00, xor_out = 0x00`). Check value: `0xA1`.
    pub const MAXIM: Self = Self {
        polynomial: 0x8c,
        seed: 0x00,
        xor_out: 0x00,
        reflected: true,
    };

    /// CRC-8/AUTOSAR (`poly = 0x2F, seed = 0xFF, xor_out = 0xFF`, MSB-first). Check value: `0xDF`.
    pub const AUTOSAR: Self = Self {
        polynomial: 0x2f,
        seed: 0xff,
        xor_out: 0xff,
        reflected: false,
    };

    /// CRC-8/SAE-J1850 (`poly = 0x1D, seed = 0xFF, xor_out = 0xFF`, MSB-first). Check value: `0x4B`.
    pub const SAE_J1850: Self = Self {
        polynomial: 0x1d,
        seed: 0xff,
        xor_out: 0xff,
        reflected: false,
    };

    /// Compute the finalized CRC-8 over `bytes`.
    pub fn compute(self, bytes: &[u8]) -> u8 {
        let mut state = Crc8::new(self);
        state.update(bytes);
        state.finish()
    }

    /// Compute the finalized CRC-8 over `bytes` with `zero_range` treated as zero bytes.
    ///
    /// Validates `zero_range.start <= zero_range.end && zero_range.end <= bytes.len()`
    /// without allocating a temporary copy of `bytes`.
    pub fn compute_with_zeroed_range(
        self,
        bytes: &[u8],
        zero_range: core::ops::Range<usize>,
    ) -> crate::Result<u8> {
        if zero_range.start > zero_range.end {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range start",
                value: zero_range.start as u64,
            });
        }
        if zero_range.end > bytes.len() {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range end",
                value: zero_range.end as u64,
            });
        }
        let mut state = Crc8::new(self);
        state.update(&bytes[..zero_range.start]);
        let zeros = [0u8; 64];
        let mut remaining = zero_range.len();
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            state.update(&zeros[..chunk]);
            remaining -= chunk;
        }
        state.update(&bytes[zero_range.end..]);
        Ok(state.finish())
    }
}

/// Incremental CRC-8 arithmetic. Coverage is owner policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc8 {
    params: Crc8Params,
    state: u8,
}

impl Crc8 {
    /// Start an incremental CRC-8 calculation with `params`.
    #[must_use]
    pub const fn new(params: Crc8Params) -> Self {
        Self {
            state: params.seed,
            params,
        }
    }

    /// Incorporate another byte sequence into the running CRC-8 state.
    pub fn update(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut crc = self.state;
        let poly = self.params.polynomial;
        if self.params.reflected {
            for &byte in bytes {
                crc ^= byte;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (poly & mask);
                }
            }
        } else {
            for &byte in bytes {
                crc ^= byte;
                for _ in 0..8 {
                    let mask = (crc >> 7).wrapping_neg();
                    crc = (crc << 1) ^ (poly & mask);
                }
            }
        }
        self.state = crc;
    }

    /// Unfinalized shift-register state, useful for explicit chained records.
    #[must_use]
    pub const fn raw_state(self) -> u8 {
        self.state
    }

    /// Finalize the CRC-8 by applying `xor_out`.
    #[must_use]
    pub const fn finish(self) -> u8 {
        self.state ^ self.params.xor_out
    }
}

/// Parameters for a 16-bit CRC with matching input/output bit orientation.
///
/// Reflected algorithms supply the reflected polynomial (for example 0x8408),
/// while MSB-first algorithms supply the normal polynomial (for example 0x8005).
/// Byte swapping is final presentation only, never applied between updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc16Params {
    pub polynomial: u16,
    pub seed: u16,
    pub xor_out: u16,
    pub reflected: bool,
    pub swap_bytes: bool,
}

impl Crc16Params {
    pub const ARC: Self = Self {
        polynomial: 0xa001,
        seed: 0,
        xor_out: 0,
        reflected: true,
        swap_bytes: false,
    };
    pub const KERMIT: Self = Self {
        polynomial: 0x8408,
        seed: 0,
        xor_out: 0,
        reflected: true,
        swap_bytes: false,
    };
    pub const X25: Self = Self {
        polynomial: 0x8408,
        seed: 0xffff,
        xor_out: 0xffff,
        reflected: true,
        swap_bytes: false,
    };
    pub const BUYPASS: Self = Self {
        polynomial: 0x8005,
        seed: 0,
        xor_out: 0,
        reflected: false,
        swap_bytes: false,
    };
    pub const XMODEM: Self = Self {
        polynomial: 0x1021,
        seed: 0,
        xor_out: 0,
        reflected: false,
        swap_bytes: false,
    };
    pub const CCITT_FALSE: Self = Self {
        polynomial: 0x1021,
        seed: 0xffff,
        xor_out: 0,
        reflected: false,
        swap_bytes: false,
    };
    pub const MODBUS: Self = Self {
        polynomial: 0xa001,
        seed: 0xffff,
        xor_out: 0,
        reflected: true,
        swap_bytes: false,
    };

    pub fn compute(self, bytes: &[u8]) -> u16 {
        let mut state = Crc16::new(self);
        state.update(bytes);
        state.finish()
    }

    /// Compute the finalized CRC-16 over `bytes` with `zero_range` treated as zero bytes.
    ///
    /// Validates `zero_range.start <= zero_range.end && zero_range.end <= bytes.len()`
    /// without allocating a temporary copy of `bytes`.
    pub fn compute_with_zeroed_range(
        self,
        bytes: &[u8],
        zero_range: core::ops::Range<usize>,
    ) -> crate::Result<u16> {
        if zero_range.start > zero_range.end {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range start",
                value: zero_range.start as u64,
            });
        }
        if zero_range.end > bytes.len() {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range end",
                value: zero_range.end as u64,
            });
        }
        let mut state = Crc16::new(self);
        state.update(&bytes[..zero_range.start]);
        let zeros = [0u8; 64];
        let mut remaining = zero_range.len();
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            state.update(&zeros[..chunk]);
            remaining -= chunk;
        }
        state.update(&bytes[zero_range.end..]);
        Ok(state.finish())
    }
}

const fn make_crc16_table_reflected(poly: u16) -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u16;
        let mut bit = 0;
        while bit < 8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (poly & mask);
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn make_crc16_table_normal(poly: u16) -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            let mask = (c >> 15).wrapping_neg();
            c = (c << 1) ^ (poly & mask);
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC16_TABLE_REF_A001: [u16; 256] = make_crc16_table_reflected(0xa001);
const CRC16_TABLE_REF_8408: [u16; 256] = make_crc16_table_reflected(0x8408);
const CRC16_TABLE_NORM_8005: [u16; 256] = make_crc16_table_normal(0x8005);
const CRC16_TABLE_NORM_1021: [u16; 256] = make_crc16_table_normal(0x1021);

/// Incremental CRC-16 arithmetic. Coverage and stored-byte order are owner policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc16 {
    params: Crc16Params,
    state: u16,
}

impl Crc16 {
    pub const fn new(params: Crc16Params) -> Self {
        Self {
            state: params.seed,
            params,
        }
    }
    pub fn update(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut state = self.state;
        if self.params.reflected {
            let table = match self.params.polynomial {
                0xa001 => Some(&CRC16_TABLE_REF_A001),
                0x8408 => Some(&CRC16_TABLE_REF_8408),
                _ => None,
            };
            if let Some(table) = table {
                for &byte in bytes {
                    state = (state >> 8) ^ table[((state as u8) ^ byte) as usize];
                }
            } else {
                let poly = self.params.polynomial;
                let mut nibble = [0u16; 16];
                for (i, slot) in nibble.iter_mut().enumerate() {
                    let mut c = i as u16;
                    for _ in 0..4 {
                        let mask = (c & 1).wrapping_neg();
                        c = (c >> 1) ^ (poly & mask);
                    }
                    *slot = c;
                }
                for &byte in bytes {
                    state ^= u16::from(byte);
                    state = (state >> 4) ^ nibble[(state & 0x0f) as usize];
                    state = (state >> 4) ^ nibble[(state & 0x0f) as usize];
                }
            }
        } else {
            let table = match self.params.polynomial {
                0x8005 => Some(&CRC16_TABLE_NORM_8005),
                0x1021 => Some(&CRC16_TABLE_NORM_1021),
                _ => None,
            };
            if let Some(table) = table {
                for &byte in bytes {
                    state = (state << 8) ^ table[(((state >> 8) as u8) ^ byte) as usize];
                }
            } else {
                let poly = self.params.polynomial;
                let mut nibble = [0u16; 16];
                for (i, slot) in nibble.iter_mut().enumerate() {
                    let mut c = (i as u16) << 12;
                    for _ in 0..4 {
                        let mask = (c >> 15).wrapping_neg();
                        c = (c << 1) ^ (poly & mask);
                    }
                    *slot = c;
                }
                for &byte in bytes {
                    state ^= u16::from(byte) << 8;
                    state = (state << 4) ^ nibble[(state >> 12) as usize];
                    state = (state << 4) ^ nibble[(state >> 12) as usize];
                }
            }
        }
        self.state = state;
    }
    /// Unfinalized shift-register state, useful for explicit chained records.
    pub const fn raw_state(self) -> u16 {
        self.state
    }
    pub const fn finish(self) -> u16 {
        let value = self.state ^ self.params.xor_out;
        if self.params.swap_bytes {
            value.swap_bytes()
        } else {
            value
        }
    }
}

const CRC32_ISO_HDLC_POLYNOMIAL: u32 = 0xEDB8_8320;
const CRC32_MPEG2_POLYNOMIAL: u32 = 0x04C1_1DB7;
const CRC32C_POLYNOMIAL: u32 = 0x82F6_3B78;
const ADLER32_MODULUS: u32 = 65_521;

/// Parameters for a 32-bit CRC with matching input/output bit orientation.
///
/// Reflected algorithms supply the reflected polynomial (for example
/// `0xEDB8_8320`), while MSB-first algorithms supply the normal polynomial
/// (for example `0x04C1_1DB7`). Byte swapping is final presentation only,
/// never applied between updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32Params {
    /// Normal (when `reflected == false`) or reflected (when `reflected == true`) polynomial.
    pub polynomial: u32,
    /// Initial shift-register value.
    pub seed: u32,
    /// Final XOR mask applied on completion.
    pub xor_out: u32,
    /// Whether input bytes and shift-register state are processed LSB first.
    pub reflected: bool,
    /// Whether the finalized 32-bit value has its byte order reversed.
    pub swap_bytes: bool,
}

impl Crc32Params {
    /// CRC-32/ISO-HDLC (Ethernet, PKZIP, PNG, gzip). Check value: `0xCBF4_3926`.
    pub const ISO_HDLC: Self = Self {
        polynomial: CRC32_ISO_HDLC_POLYNOMIAL,
        seed: 0xFFFF_FFFF,
        xor_out: 0xFFFF_FFFF,
        reflected: true,
        swap_bytes: false,
    };

    /// CRC-32/JAMCRC (reflected ISO-HDLC without final complement). Check value: `0x340B_C6D9`.
    pub const JAMCRC: Self = Self {
        polynomial: CRC32_ISO_HDLC_POLYNOMIAL,
        seed: 0xFFFF_FFFF,
        xor_out: 0x0000_0000,
        reflected: true,
        swap_bytes: false,
    };

    /// CRC-32/MPEG-2 (MSB-first, no final XOR). Check value: `0x0376_E6E7`.
    pub const MPEG2: Self = Self {
        polynomial: CRC32_MPEG2_POLYNOMIAL,
        seed: 0xFFFF_FFFF,
        xor_out: 0x0000_0000,
        reflected: false,
        swap_bytes: false,
    };

    /// CRC-32/BZIP2 (MSB-first with final complement). Check value: `0xFC89_1918`.
    pub const BZIP2: Self = Self {
        polynomial: CRC32_MPEG2_POLYNOMIAL,
        seed: 0xFFFF_FFFF,
        xor_out: 0xFFFF_FFFF,
        reflected: false,
        swap_bytes: false,
    };

    /// MSB-first CRC-32 with polynomial `0x04C1_1DB7`, zero seed, and no final XOR.
    /// Check value: `0x89A1_897F`.
    pub const MSB_INIT0: Self = Self {
        polynomial: CRC32_MPEG2_POLYNOMIAL,
        seed: 0x0000_0000,
        xor_out: 0x0000_0000,
        reflected: false,
        swap_bytes: false,
    };

    /// CRC-32/ISCSI (Castagnoli / CRC-32C). Check value: `0xE306_9283`.
    pub const CRC32C: Self = Self {
        polynomial: CRC32C_POLYNOMIAL,
        seed: 0xFFFF_FFFF,
        xor_out: 0xFFFF_FFFF,
        reflected: true,
        swap_bytes: false,
    };

    /// Compute the finalized CRC-32 over `bytes`.
    pub fn compute(self, bytes: &[u8]) -> u32 {
        let mut state = Crc32::new(self);
        state.update(bytes);
        state.finalize()
    }

    /// Compute the finalized CRC-32 over `bytes` with `zero_range` treated as zero bytes.
    ///
    /// Validates `zero_range.start <= zero_range.end && zero_range.end <= bytes.len()`
    /// without allocating a temporary copy of `bytes`.
    pub fn compute_with_zeroed_range(
        self,
        bytes: &[u8],
        zero_range: core::ops::Range<usize>,
    ) -> crate::Result<u32> {
        if zero_range.start > zero_range.end {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range start",
                value: zero_range.start as u64,
            });
        }
        if zero_range.end > bytes.len() {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range end",
                value: zero_range.end as u64,
            });
        }
        let mut state = Crc32::new(self);
        state.update(&bytes[..zero_range.start]);
        let zeros = [0u8; 64];
        let mut remaining = zero_range.len();
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            state.update(&zeros[..chunk]);
            remaining -= chunk;
        }
        state.update(&bytes[zero_range.end..]);
        Ok(state.finalize())
    }
}

const fn make_crc32_slicing8_reflected(poly: u32) -> [[u32; 256]; 8] {
    let mut table = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (poly & mask);
            bit += 1;
        }
        table[0][i] = c;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = table[k - 1][j];
            table[k][j] = (prev >> 8) ^ table[0][(prev & 0xFF) as usize];
            j += 1;
        }
        k += 1;
    }
    table
}

const fn make_crc32_slicing8_normal(poly: u32) -> [[u32; 256]; 8] {
    let mut table = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            let mask = (c >> 31).wrapping_neg();
            c = (c << 1) ^ (poly & mask);
            bit += 1;
        }
        table[0][i] = c;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = table[k - 1][j];
            table[k][j] = (prev << 8) ^ table[0][(prev >> 24) as usize];
            j += 1;
        }
        k += 1;
    }
    table
}

const CRC32_SLICING8_ISO_HDLC: [[u32; 256]; 8] =
    make_crc32_slicing8_reflected(CRC32_ISO_HDLC_POLYNOMIAL);
const CRC32_SLICING8_CRC32C: [[u32; 256]; 8] = make_crc32_slicing8_reflected(CRC32C_POLYNOMIAL);
const CRC32_SLICING8_MPEG2: [[u32; 256]; 8] = make_crc32_slicing8_normal(CRC32_MPEG2_POLYNOMIAL);

/// Incremental CRC-32 arithmetic. Coverage and stored-byte order are owner policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32 {
    params: Crc32Params,
    state: u32,
}

impl Crc32 {
    /// Start an incremental CRC-32 calculation with `params`.
    pub const fn new(params: Crc32Params) -> Self {
        Self {
            state: params.seed,
            params,
        }
    }

    /// Incorporate another byte sequence into the running CRC-32 state.
    pub fn update(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut crc = self.state;
        if self.params.reflected {
            let table = match self.params.polynomial {
                CRC32_ISO_HDLC_POLYNOMIAL => Some(&CRC32_SLICING8_ISO_HDLC),
                CRC32C_POLYNOMIAL => Some(&CRC32_SLICING8_CRC32C),
                _ => None,
            };
            if let Some(table) = table {
                let (chunks, rem) = bytes.as_chunks::<8>();
                for chunk in chunks {
                    let lo = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                    crc = table[7][(lo & 0xFF) as usize]
                        ^ table[6][((lo >> 8) & 0xFF) as usize]
                        ^ table[5][((lo >> 16) & 0xFF) as usize]
                        ^ table[4][(lo >> 24) as usize]
                        ^ table[3][(hi & 0xFF) as usize]
                        ^ table[2][((hi >> 8) & 0xFF) as usize]
                        ^ table[1][((hi >> 16) & 0xFF) as usize]
                        ^ table[0][(hi >> 24) as usize];
                }
                for &byte in rem {
                    crc = (crc >> 8) ^ table[0][((crc as u8) ^ byte) as usize];
                }
            } else {
                let poly = self.params.polynomial;
                let mut nibble = [0u32; 16];
                for (i, slot) in nibble.iter_mut().enumerate() {
                    let mut c = i as u32;
                    for _ in 0..4 {
                        let mask = (c & 1).wrapping_neg();
                        c = (c >> 1) ^ (poly & mask);
                    }
                    *slot = c;
                }
                for &byte in bytes {
                    crc ^= u32::from(byte);
                    crc = (crc >> 4) ^ nibble[(crc & 0x0f) as usize];
                    crc = (crc >> 4) ^ nibble[(crc & 0x0f) as usize];
                }
            }
        } else if self.params.polynomial == CRC32_MPEG2_POLYNOMIAL {
            let table = &CRC32_SLICING8_MPEG2;
            let (chunks, rem) = bytes.as_chunks::<8>();
            for chunk in chunks {
                let hi = crc ^ u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let lo = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                crc = table[7][(hi >> 24) as usize]
                    ^ table[6][((hi >> 16) & 0xFF) as usize]
                    ^ table[5][((hi >> 8) & 0xFF) as usize]
                    ^ table[4][(hi & 0xFF) as usize]
                    ^ table[3][(lo >> 24) as usize]
                    ^ table[2][((lo >> 16) & 0xFF) as usize]
                    ^ table[1][((lo >> 8) & 0xFF) as usize]
                    ^ table[0][(lo & 0xFF) as usize];
            }
            for &byte in rem {
                crc = (crc << 8) ^ table[0][(((crc >> 24) as u8) ^ byte) as usize];
            }
        } else {
            let poly = self.params.polynomial;
            let mut nibble = [0u32; 16];
            for (i, slot) in nibble.iter_mut().enumerate() {
                let mut c = (i as u32) << 28;
                for _ in 0..4 {
                    let mask = (c >> 31).wrapping_neg();
                    c = (c << 1) ^ (poly & mask);
                }
                *slot = c;
            }
            for &byte in bytes {
                crc ^= u32::from(byte) << 24;
                crc = (crc << 4) ^ nibble[(crc >> 28) as usize];
                crc = (crc << 4) ^ nibble[(crc >> 28) as usize];
            }
        }
        self.state = crc;
    }

    /// Unfinalized shift-register state, useful for explicit chained records.
    pub const fn raw_state(self) -> u32 {
        self.state
    }

    /// Finalize the CRC-32 by applying `xor_out` and optional byte swap.
    pub const fn finalize(self) -> u32 {
        let value = self.state ^ self.params.xor_out;
        if self.params.swap_bytes {
            value.swap_bytes()
        } else {
            value
        }
    }

    /// Alias for [`Self::finalize`], symmetric with [`Crc16::finish`].
    pub const fn finish(self) -> u32 {
        self.finalize()
    }
}

/// Streaming reflected CRC-32/ISO-HDLC state.
///
/// The conventional checksum uses an all-ones initial state and complements
/// the state returned by [`Self::raw_state`]. Some identifier hashes use that
/// raw state directly, so both outcomes are exposed explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32IsoHdlc {
    inner: Crc32,
}

impl Crc32IsoHdlc {
    /// Start a CRC-32/ISO-HDLC calculation.
    pub const fn new() -> Self {
        Self {
            inner: Crc32::new(Crc32Params::ISO_HDLC),
        }
    }

    /// Incorporate another byte sequence.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    /// Return the conventional complemented CRC-32/ISO-HDLC checksum.
    pub const fn finish(self) -> u32 {
        self.inner.finalize()
    }

    /// Return the uncomplemented shift-register state.
    pub const fn raw_state(self) -> u32 {
        self.inner.raw_state()
    }
}

impl Default for Crc32IsoHdlc {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the conventional reflected CRC-32/ISO-HDLC checksum.
pub fn crc32_iso_hdlc(bytes: &[u8]) -> u32 {
    let mut checksum = Crc32IsoHdlc::new();
    checksum.update(bytes);
    checksum.finish()
}

/// Streaming CRC-32/MPEG-2 state.
///
/// This variant is non-reflected, starts from all ones, and has no final XOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32Mpeg2 {
    inner: Crc32,
}

impl Crc32Mpeg2 {
    /// Start a CRC-32/MPEG-2 calculation.
    pub const fn new() -> Self {
        Self {
            inner: Crc32::new(Crc32Params::MPEG2),
        }
    }

    /// Incorporate another byte sequence.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    /// Return the current CRC-32/MPEG-2 checksum.
    pub const fn finish(self) -> u32 {
        self.inner.finalize()
    }
}

impl Default for Crc32Mpeg2 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute a CRC-32/MPEG-2 checksum.
pub fn crc32_mpeg2(bytes: &[u8]) -> u32 {
    let mut checksum = Crc32Mpeg2::new();
    checksum.update(bytes);
    checksum.finish()
}

/// Streaming Adler-32 state used by RFC 1950 zlib streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adler32 {
    a: u32,
    b: u32,
}

impl Adler32 {
    /// Start an Adler-32 calculation with the standard RFC 1950 initial value (`1`).
    #[must_use]
    pub const fn new() -> Self {
        Self { a: 1, b: 0 }
    }

    /// Start an Adler-32 calculation with an explicit initial state `init`.
    ///
    /// The low 16 bits seed `a` and the high 16 bits seed `b`, each reduced
    /// modulo `65521`. Pass `1` for standard RFC 1950 Adler-32, `0` for
    /// zero-seeded variants, or a previous [`Self::finish`] value to continue
    /// a chained stream.
    #[must_use]
    pub const fn with_init(init: u32) -> Self {
        Self {
            a: (init & 0xFFFF) % ADLER32_MODULUS,
            b: (init >> 16) % ADLER32_MODULUS,
        }
    }

    /// Incorporate another byte sequence.
    pub fn update(&mut self, bytes: &[u8]) {
        // Largest number of bytes that can be accumulated before u32 overflow
        // when starting from the maximum reduced state (65520, 65520).
        const NMAX: usize = 5552;
        let mut a = self.a;
        let mut b = self.b;
        for chunk in bytes.chunks(NMAX) {
            for &byte in chunk {
                a += u32::from(byte);
                b += a;
            }
            a %= ADLER32_MODULUS;
            b %= ADLER32_MODULUS;
        }
        self.a = a;
        self.b = b;
    }

    /// Return the current Adler-32 checksum.
    pub const fn finish(self) -> u32 {
        (self.b << 16) | self.a
    }
}

impl Default for Adler32 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the Adler-32 checksum used by RFC 1950 zlib streams.
pub fn adler32(bytes: &[u8]) -> u32 {
    let mut checksum = Adler32::new();
    checksum.update(bytes);
    checksum.finish()
}

/// Compute an Adler-32 checksum with an explicit initial state `init`.
#[must_use]
pub fn adler32_with_init(bytes: &[u8], init: u32) -> u32 {
    let mut checksum = Adler32::with_init(init);
    checksum.update(bytes);
    checksum.finish()
}

/// Wrapping 8-bit sum of bytes starting from `seed`.
pub fn sum_bytes_u8(bytes: &[u8], seed: u8) -> u8 {
    bytes.iter().fold(seed, |acc, &b| acc.wrapping_add(b))
}

/// Wrapping 16-bit sum of individual bytes starting from `seed`.
pub fn sum_bytes_u16(bytes: &[u8], seed: u16) -> u16 {
    bytes
        .iter()
        .fold(seed, |acc, &b| acc.wrapping_add(u16::from(b)))
}

/// Wrapping 32-bit sum of individual bytes starting from `seed`.
pub fn sum_bytes_u32(bytes: &[u8], seed: u32) -> u32 {
    bytes
        .iter()
        .fold(seed, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Wrapping 16-bit sum of little-endian `u16` words (ignoring any trailing odd byte).
pub fn sum_u16_le_words(bytes: &[u8], seed: u16) -> u16 {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc.wrapping_add(u16::from_le_bytes(w)))
}

/// Wrapping 16-bit sum of big-endian `u16` words (ignoring any trailing odd byte).
pub fn sum_u16_be_words(bytes: &[u8], seed: u16) -> u16 {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc.wrapping_add(u16::from_be_bytes(w)))
}

/// Wrapping 32-bit sum of little-endian `u32` words (ignoring any trailing `< 4` bytes).
pub fn sum_u32_le_words(bytes: &[u8], seed: u32) -> u32 {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc.wrapping_add(u32::from_le_bytes(w)))
}

/// Wrapping 32-bit sum of big-endian `u32` words (ignoring any trailing `< 4` bytes).
pub fn sum_u32_be_words(bytes: &[u8], seed: u32) -> u32 {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc.wrapping_add(u32::from_be_bytes(w)))
}

/// Bitwise XOR of bytes starting from `seed`.
pub fn xor_bytes_u8(bytes: &[u8], seed: u8) -> u8 {
    bytes.iter().fold(seed, |acc, &b| acc ^ b)
}

/// Bitwise XOR of all bytes starting from `0`.
pub fn xor_bytes(bytes: &[u8]) -> u8 {
    xor_bytes_u8(bytes, 0)
}

/// Bitwise XOR of little-endian `u16` words starting from `seed` (ignoring any trailing odd byte).
pub fn xor_u16_le_words(bytes: &[u8], seed: u16) -> u16 {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc ^ u16::from_le_bytes(w))
}

/// Bitwise XOR of big-endian `u16` words starting from `seed` (ignoring any trailing odd byte).
pub fn xor_u16_be_words(bytes: &[u8], seed: u16) -> u16 {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc ^ u16::from_be_bytes(w))
}

/// Bitwise XOR of little-endian `u32` words starting from `seed` (ignoring any trailing `< 4` bytes).
pub fn xor_u32_le_words(bytes: &[u8], seed: u32) -> u32 {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc ^ u32::from_le_bytes(w))
}

/// Bitwise XOR of big-endian `u32` words starting from `seed` (ignoring any trailing `< 4` bytes).
pub fn xor_u32_be_words(bytes: &[u8], seed: u32) -> u32 {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .fold(seed, |acc, &w| acc ^ u32::from_be_bytes(w))
}

/// Input unit width and byte order for [`FoldChecksum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldUnit {
    /// Single unsigned bytes (`1` byte per step).
    Byte,
    /// Unsigned 16-bit words (`2` bytes per step) in the given byte order.
    U16(crate::Endian),
    /// Unsigned 32-bit words (`4` bytes per step) in the given byte order.
    U32(crate::Endian),
    /// Unsigned 64-bit words (`8` bytes per step) in the given byte order.
    U64(crate::Endian),
}

impl FoldUnit {
    const fn byte_len(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::U16(_) => 2,
            Self::U32(_) => 4,
            Self::U64(_) => 8,
        }
    }
}

/// Accumulation step applied to each decoded unit in [`FoldChecksum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldOp {
    /// Wrapping addition: `acc = (acc + unit) & mask`.
    Sum,
    /// Bitwise exclusive-or: `acc = (acc ^ unit) & mask`.
    Xor,
    /// Rotate accumulator left within `bits`, then add: `acc = (rotl(acc, shift) + unit) & mask`.
    RotateLeftThenSum(u32),
    /// Add, then rotate accumulator left within `bits`: `acc = rotl((acc + unit) & mask, shift)`.
    SumThenRotateLeft(u32),
    /// Rotate accumulator left within `bits`, then XOR: `acc = (rotl(acc, shift) ^ unit) & mask`.
    RotateLeftThenXor(u32),
    /// XOR, then rotate accumulator left within `bits`: `acc = rotl((acc ^ unit) & mask, shift)`.
    XorThenRotateLeft(u32),
    /// Wrapping weighted sum by 0-based unit index: `acc = (acc + unit * (base + index)) & mask`.
    WeightedOffset { base: u64 },
    /// Wrapping weighted sum by 0-based byte offset: `acc = (acc + unit * (base + byte_offset)) & mask`.
    WeightedByteOffset { base: u64 },
}

/// How [`FoldChecksum`] handles trailing bytes when the input length is not a
/// multiple of [`FoldUnit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FoldTailPolicy {
    /// Reject inputs whose length is not an exact multiple of the unit width.
    #[default]
    Reject,
    /// Zero-pad the final partial unit with trailing `0x00` bytes.
    ZeroPad,
}

/// Configurable arithmetic or bitwise fold checksum over fixed-width units.
///
/// The accumulator is masked to `bits` (`1..=64`) at initialization, after each
/// step, and after applying `xor_out`. By default ([`FoldTailPolicy::Reject`]),
/// input length must be an exact multiple of the selected [`FoldUnit`] width;
/// set [`Self::with_tail_policy`] to [`FoldTailPolicy::ZeroPad`] to zero-pad
/// a trailing partial unit.
#[doc(alias = "additive")]
#[doc(alias = "rolling")]
#[doc(alias = "xor")]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoldChecksum {
    /// Unit width and byte order decoded at each step.
    pub unit: FoldUnit,
    /// Accumulation operation applied per unit.
    pub op: FoldOp,
    /// Output width in bits (`1..=64`).
    pub bits: u8,
    /// Initial accumulator value (masked to `bits`).
    pub seed: u64,
    /// Final XOR mask (masked to `bits`).
    pub xor_out: u64,
    /// Policy for trailing bytes shorter than one [`FoldUnit`].
    pub tail_policy: FoldTailPolicy,
}

#[inline]
fn rotate_left_bits(value: u64, shift: u32, bits: u8, mask: u64) -> u64 {
    let width = u32::from(bits);
    let r = shift % width;
    let v = value & mask;
    if r == 0 {
        v
    } else {
        ((v << r) | (v >> (width - r))) & mask
    }
}

impl FoldChecksum {
    /// Create a fold checksum with `seed = 0`, `xor_out = 0`, and [`FoldTailPolicy::Reject`].
    #[must_use]
    pub const fn new(unit: FoldUnit, op: FoldOp, bits: u8) -> Self {
        Self {
            unit,
            op,
            bits,
            seed: 0,
            xor_out: 0,
            tail_policy: FoldTailPolicy::Reject,
        }
    }

    /// Set the initial accumulator seed.
    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Set the final XOR mask.
    #[must_use]
    pub const fn with_xor_out(mut self, xor_out: u64) -> Self {
        self.xor_out = xor_out;
        self
    }

    /// Set how trailing partial units are handled.
    #[must_use]
    pub const fn with_tail_policy(mut self, tail_policy: FoldTailPolicy) -> Self {
        self.tail_policy = tail_policy;
        self
    }

    /// Compute the fold checksum over `bytes`.
    pub fn compute(&self, bytes: &[u8]) -> crate::Result<u64> {
        self.compute_masked(bytes, 0..0)
    }

    /// Compute the fold checksum over `bytes` with `zero_range` treated as zero bytes.
    ///
    /// Validates `zero_range.start <= zero_range.end && zero_range.end <= bytes.len()`
    /// without allocating a temporary copy of `bytes`.
    pub fn compute_with_zeroed_range(
        &self,
        bytes: &[u8],
        zero_range: core::ops::Range<usize>,
    ) -> crate::Result<u64> {
        if zero_range.start > zero_range.end {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range start",
                value: zero_range.start as u64,
            });
        }
        if zero_range.end > bytes.len() {
            return Err(crate::Error::InvalidField {
                what: "checksum zero range end",
                value: zero_range.end as u64,
            });
        }
        self.compute_masked(bytes, zero_range)
    }

    fn compute_masked(
        &self,
        bytes: &[u8],
        zero_range: core::ops::Range<usize>,
    ) -> crate::Result<u64> {
        if self.bits == 0 || self.bits > 64 {
            return Err(crate::Error::InvalidField {
                what: "checksum bit width",
                value: u64::from(self.bits),
            });
        }
        let unit_size = self.unit.byte_len();
        if !bytes.len().is_multiple_of(unit_size) && self.tail_policy == FoldTailPolicy::Reject {
            return Err(crate::Error::InvalidField {
                what: "checksum input length",
                value: bytes.len() as u64,
            });
        }

        let mask = if self.bits == 64 {
            u64::MAX
        } else {
            (1u64 << self.bits) - 1
        };
        let mut acc = self.seed & mask;
        let bits = self.bits;
        let op = self.op;
        let unit_size_u64 = unit_size as u64;

        let fold_run = |mut acc: u64, start_idx: usize, slice: &[u8], unit: FoldUnit| -> u64 {
            macro_rules! run_op {
                ($iter:expr) => {
                    match op {
                        FoldOp::Sum => {
                            for (_, val) in $iter {
                                acc = acc.wrapping_add(val) & mask;
                            }
                        }
                        FoldOp::Xor => {
                            for (_, val) in $iter {
                                acc = (acc ^ val) & mask;
                            }
                        }
                        FoldOp::RotateLeftThenSum(shift) => {
                            for (_, val) in $iter {
                                acc = rotate_left_bits(acc, shift, bits, mask).wrapping_add(val)
                                    & mask;
                            }
                        }
                        FoldOp::SumThenRotateLeft(shift) => {
                            for (_, val) in $iter {
                                acc = rotate_left_bits(
                                    acc.wrapping_add(val) & mask,
                                    shift,
                                    bits,
                                    mask,
                                );
                            }
                        }
                        FoldOp::RotateLeftThenXor(shift) => {
                            for (_, val) in $iter {
                                acc = (rotate_left_bits(acc, shift, bits, mask) ^ val) & mask;
                            }
                        }
                        FoldOp::XorThenRotateLeft(shift) => {
                            for (_, val) in $iter {
                                acc = rotate_left_bits((acc ^ val) & mask, shift, bits, mask);
                            }
                        }
                        FoldOp::WeightedOffset { base } => {
                            for (i, val) in $iter {
                                let weight = base.wrapping_add((start_idx + i) as u64);
                                acc = acc.wrapping_add(val.wrapping_mul(weight)) & mask;
                            }
                        }
                        FoldOp::WeightedByteOffset { base } => {
                            for (i, val) in $iter {
                                let byte_offset =
                                    ((start_idx + i) as u64).wrapping_mul(unit_size_u64);
                                let weight = base.wrapping_add(byte_offset);
                                acc = acc.wrapping_add(val.wrapping_mul(weight)) & mask;
                            }
                        }
                    }
                };
            }

            match unit {
                FoldUnit::Byte => {
                    run_op!(slice.iter().enumerate().map(|(i, &b)| (i, u64::from(b))));
                }
                FoldUnit::U16(crate::Endian::Little) => {
                    run_op!(slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from(u16::from_le_bytes(w)))));
                }
                FoldUnit::U16(crate::Endian::Big) => {
                    run_op!(slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from(u16::from_be_bytes(w)))));
                }
                FoldUnit::U32(crate::Endian::Little) => {
                    run_op!(slice
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from(u32::from_le_bytes(w)))));
                }
                FoldUnit::U32(crate::Endian::Big) => {
                    run_op!(slice
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from(u32::from_be_bytes(w)))));
                }
                FoldUnit::U64(crate::Endian::Little) => {
                    run_op!(slice
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from_le_bytes(w))));
                }
                FoldUnit::U64(crate::Endian::Big) => {
                    run_op!(slice
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .enumerate()
                        .map(|(i, &w)| (i, u64::from_be_bytes(w))));
                }
            }
            acc
        };

        let step_one = |acc: u64, val: u64, idx: u64| -> u64 {
            match op {
                FoldOp::Sum => acc.wrapping_add(val) & mask,
                FoldOp::Xor => (acc ^ val) & mask,
                FoldOp::RotateLeftThenSum(shift) => {
                    rotate_left_bits(acc, shift, bits, mask).wrapping_add(val) & mask
                }
                FoldOp::SumThenRotateLeft(shift) => {
                    rotate_left_bits(acc.wrapping_add(val) & mask, shift, bits, mask)
                }
                FoldOp::RotateLeftThenXor(shift) => {
                    (rotate_left_bits(acc, shift, bits, mask) ^ val) & mask
                }
                FoldOp::XorThenRotateLeft(shift) => {
                    rotate_left_bits((acc ^ val) & mask, shift, bits, mask)
                }
                FoldOp::WeightedOffset { base } => {
                    let weight = base.wrapping_add(idx);
                    acc.wrapping_add(val.wrapping_mul(weight)) & mask
                }
                FoldOp::WeightedByteOffset { base } => {
                    let byte_offset = idx.wrapping_mul(unit_size_u64);
                    let weight = base.wrapping_add(byte_offset);
                    acc.wrapping_add(val.wrapping_mul(weight)) & mask
                }
            }
        };

        let read_unit = |base: usize, masked: bool| -> u64 {
            let read_byte = |pos: usize| -> u8 {
                if pos >= bytes.len() || (masked && zero_range.contains(&pos)) {
                    0
                } else {
                    bytes[pos]
                }
            };
            match self.unit {
                FoldUnit::Byte => u64::from(read_byte(base)),
                FoldUnit::U16(crate::Endian::Little) => {
                    u64::from(u16::from_le_bytes([read_byte(base), read_byte(base + 1)]))
                }
                FoldUnit::U16(crate::Endian::Big) => {
                    u64::from(u16::from_be_bytes([read_byte(base), read_byte(base + 1)]))
                }
                FoldUnit::U32(crate::Endian::Little) => u64::from(u32::from_le_bytes([
                    read_byte(base),
                    read_byte(base + 1),
                    read_byte(base + 2),
                    read_byte(base + 3),
                ])),
                FoldUnit::U32(crate::Endian::Big) => u64::from(u32::from_be_bytes([
                    read_byte(base),
                    read_byte(base + 1),
                    read_byte(base + 2),
                    read_byte(base + 3),
                ])),
                FoldUnit::U64(crate::Endian::Little) => u64::from_le_bytes([
                    read_byte(base),
                    read_byte(base + 1),
                    read_byte(base + 2),
                    read_byte(base + 3),
                    read_byte(base + 4),
                    read_byte(base + 5),
                    read_byte(base + 6),
                    read_byte(base + 7),
                ]),
                FoldUnit::U64(crate::Endian::Big) => u64::from_be_bytes([
                    read_byte(base),
                    read_byte(base + 1),
                    read_byte(base + 2),
                    read_byte(base + 3),
                    read_byte(base + 4),
                    read_byte(base + 5),
                    read_byte(base + 6),
                    read_byte(base + 7),
                ]),
            }
        };

        let full_units = bytes.len() / unit_size;
        let full_bytes_len = full_units * unit_size;
        let has_tail = full_bytes_len < bytes.len();
        let total_units = full_units + usize::from(has_tail);

        if zero_range.is_empty() {
            acc = fold_run(acc, 0, &bytes[..full_bytes_len], self.unit);
            if has_tail {
                let val = read_unit(full_bytes_len, false);
                acc = step_one(acc, val, full_units as u64);
            }
        } else {
            let before_units = zero_range.start / unit_size;
            let after_units_start = zero_range.end.div_ceil(unit_size).min(total_units);
            let before_end_byte = before_units * unit_size;

            acc = fold_run(acc, 0, &bytes[..before_end_byte], self.unit);

            for idx in before_units..after_units_start {
                let base = idx * unit_size;
                let val = if base >= zero_range.start && base + unit_size <= zero_range.end {
                    0u64
                } else {
                    read_unit(base, true)
                };
                acc = step_one(acc, val, idx as u64);
            }

            if after_units_start < full_units {
                let after_start_byte = after_units_start * unit_size;
                acc = fold_run(
                    acc,
                    after_units_start,
                    &bytes[after_start_byte..full_bytes_len],
                    self.unit,
                );
            }
            if has_tail && after_units_start < total_units {
                let val = read_unit(full_bytes_len, true);
                acc = step_one(acc, val, full_units as u64);
            }
        }

        Ok((acc ^ self.xor_out) & mask)
    }
}

/// How [`feed_masked_segments`] and [`compute_with_segments_and_exclusions`]
/// handle excluded byte ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskMode {
    /// Replace excluded bytes with `0x00`.
    Zero,
    /// Omit excluded bytes from the fed stream.
    Skip,
}

fn validate_range(range: &core::ops::Range<usize>, len: usize) -> crate::Result<()> {
    if range.start > range.end {
        return Err(crate::Error::InvalidField {
            what: "checksum range start",
            value: range.start as u64,
        });
    }
    if range.end > len {
        return Err(crate::Error::InvalidField {
            what: "checksum range end",
            value: range.end as u64,
        });
    }
    Ok(())
}

/// Feed `segments` of `bytes` into `update` while applying `exclusions` under `mode`,
/// without allocating.
///
/// Validates every range in `segments` and `exclusions` (`start <= end <= bytes.len()`)
/// before invoking `update`. Unsorted, duplicate, or overlapping `exclusions` are
/// clipped and merged per segment so bytes are never double-processed or underflowed.
pub fn feed_masked_segments(
    bytes: &[u8],
    segments: &[core::ops::Range<usize>],
    exclusions: &[core::ops::Range<usize>],
    mode: MaskMode,
    mut update: impl FnMut(&[u8]),
) -> crate::Result<()> {
    for seg in segments {
        validate_range(seg, bytes.len())?;
    }
    for ex in exclusions {
        validate_range(ex, bytes.len())?;
    }

    let zeros = [0u8; 64];
    for seg in segments {
        let mut cursor = seg.start;
        while cursor < seg.end {
            // Find the earliest clipped non-empty exclusion intersecting `cursor..seg.end`.
            let mut next_ex: Option<(usize, usize)> = None;
            for ex in exclusions {
                let s = ex.start.max(cursor);
                let e = ex.end.min(seg.end);
                if s < e {
                    match next_ex {
                        None => next_ex = Some((s, e)),
                        Some((best_s, best_e)) if s < best_s || (s == best_s && e > best_e) => {
                            next_ex = Some((s, e));
                        }
                        _ => {}
                    }
                }
            }

            let Some((ex_start, mut ex_end)) = next_ex else {
                update(&bytes[cursor..seg.end]);
                break;
            };

            if ex_start > cursor {
                update(&bytes[cursor..ex_start]);
            }

            // Merge any overlapping or adjacent exclusions within this segment.
            loop {
                let mut extended = false;
                for ex in exclusions {
                    let s = ex.start.max(ex_start);
                    let e = ex.end.min(seg.end);
                    if s < e && s <= ex_end && e > ex_end {
                        ex_end = e;
                        extended = true;
                    }
                }
                if !extended {
                    break;
                }
            }

            if mode == MaskMode::Zero {
                let mut remaining = ex_end - ex_start;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    update(&zeros[..chunk]);
                    remaining -= chunk;
                }
            }

            cursor = ex_end;
        }
    }

    Ok(())
}

/// Materialize masked `segments` of `bytes` (applying `exclusions` under `mode`)
/// into a contiguous buffer and pass it to `f`.
///
/// Validates all ranges via [`feed_masked_segments`] before allocating.
pub fn compute_with_segments_and_exclusions<T, F>(
    bytes: &[u8],
    segments: &[core::ops::Range<usize>],
    exclusions: &[core::ops::Range<usize>],
    mode: MaskMode,
    f: F,
) -> crate::Result<T>
where
    F: FnOnce(&[u8]) -> crate::Result<T>,
{
    for seg in segments {
        validate_range(seg, bytes.len())?;
    }
    for ex in exclusions {
        validate_range(ex, bytes.len())?;
    }
    let mut buf = Vec::new();
    feed_masked_segments(bytes, segments, exclusions, mode, |chunk| {
        buf.extend_from_slice(chunk);
    })?;
    f(&buf)
}

/// Streaming 16-bit one's-complement checksum (including RFC 1071 Internet checksum).
///
/// Odd trailing bytes are buffered across [`Self::update`] calls. On finalization,
/// a leftover odd byte `b` is padded with a trailing zero byte (`[b, 0]`) and decoded
/// in the configured [`crate::Endian`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnesComplement16 {
    endian: crate::Endian,
    sum: u32,
    pending: Option<u8>,
}

impl OnesComplement16 {
    /// Start a 16-bit one's-complement checksum in `endian` word order.
    #[must_use]
    pub const fn new(endian: crate::Endian) -> Self {
        Self {
            endian,
            sum: 0,
            pending: None,
        }
    }

    /// Start an RFC 1071 big-endian Internet checksum.
    #[must_use]
    pub const fn rfc1071() -> Self {
        Self::new(crate::Endian::Big)
    }

    /// Incorporate another byte sequence into the running one's-complement sum.
    pub fn update(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut sum = self.sum;
        if let Some(prev) = self.pending.take() {
            let word = match self.endian {
                crate::Endian::Big => u16::from_be_bytes([prev, bytes[0]]),
                crate::Endian::Little => u16::from_le_bytes([prev, bytes[0]]),
            };
            sum += u32::from(word);
            sum = (sum & 0xffff) + (sum >> 16);
            bytes = &bytes[1..];
        }
        let (pairs, rem) = bytes.as_chunks::<2>();
        for chunk in pairs.chunks(32_768) {
            for &pair in chunk {
                let word = match self.endian {
                    crate::Endian::Big => u16::from_be_bytes(pair),
                    crate::Endian::Little => u16::from_le_bytes(pair),
                };
                sum += u32::from(word);
            }
            sum = (sum & 0xffff) + (sum >> 16);
        }
        if !rem.is_empty() {
            self.pending = Some(rem[0]);
        }
        self.sum = sum;
    }

    /// Return the folded 16-bit one's-complement sum (before bitwise negation).
    #[must_use]
    pub const fn sum(self) -> u16 {
        let mut sum = self.sum;
        if let Some(b) = self.pending {
            let word = match self.endian {
                crate::Endian::Big => u16::from_be_bytes([b, 0]),
                crate::Endian::Little => u16::from_le_bytes([b, 0]),
            };
            sum = (sum & 0xffff) + (sum >> 16) + (word as u32);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// Return the finalized 16-bit one's-complement checksum (`!self.sum()`).
    #[must_use]
    pub const fn finish(self) -> u16 {
        !self.sum()
    }
}

/// Compute the finalized 16-bit one's-complement checksum over `bytes` in `endian` word order.
#[must_use]
pub fn ones_complement_16(bytes: &[u8], endian: crate::Endian) -> u16 {
    let mut state = OnesComplement16::new(endian);
    state.update(bytes);
    state.finish()
}

/// Compute the finalized RFC 1071 big-endian Internet checksum over `bytes`.
#[must_use]
pub fn rfc1071_checksum(bytes: &[u8]) -> u16 {
    ones_complement_16(bytes, crate::Endian::Big)
}

/// Streaming Fletcher-16 checksum (modulo `255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fletcher16 {
    sum1: u32,
    sum2: u32,
}

impl Fletcher16 {
    /// Start a Fletcher-16 calculation.
    #[must_use]
    pub const fn new() -> Self {
        Self { sum1: 0, sum2: 0 }
    }

    /// Incorporate another byte sequence into the running Fletcher-16 state.
    pub fn update(&mut self, bytes: &[u8]) {
        const NMAX: usize = 5800;
        let mut sum1 = self.sum1;
        let mut sum2 = self.sum2;
        for chunk in bytes.chunks(NMAX) {
            for &byte in chunk {
                sum1 += u32::from(byte);
                sum2 += sum1;
            }
            sum1 %= 255;
            sum2 %= 255;
        }
        self.sum1 = sum1;
        self.sum2 = sum2;
    }

    /// Return the finalized 16-bit Fletcher-16 checksum `(sum2 << 8) | sum1`.
    #[must_use]
    pub const fn finish(self) -> u16 {
        ((self.sum2 as u16) << 8) | (self.sum1 as u16)
    }
}

impl Default for Fletcher16 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the Fletcher-16 checksum over `bytes`.
#[must_use]
pub fn fletcher16(bytes: &[u8]) -> u16 {
    let mut state = Fletcher16::new();
    state.update(bytes);
    state.finish()
}

/// Streaming Fletcher-32 checksum over 16-bit words (modulo `0xFFFF`).
///
/// Odd trailing bytes are buffered across [`Self::update`] calls; on finalization,
/// a leftover odd byte `b` is padded with a trailing zero byte (`[b, 0]`) in the
/// configured [`crate::Endian`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fletcher32 {
    endian: crate::Endian,
    sum1: u32,
    sum2: u32,
    pending: Option<u8>,
}

impl Fletcher32 {
    /// Start a Fletcher-32 calculation in `endian` 16-bit word order.
    #[must_use]
    pub const fn new(endian: crate::Endian) -> Self {
        Self {
            endian,
            sum1: 0,
            sum2: 0,
            pending: None,
        }
    }

    /// Incorporate another byte sequence into the running Fletcher-32 state.
    pub fn update(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        const NMAX: usize = 360;
        let mut sum1 = self.sum1;
        let mut sum2 = self.sum2;
        if let Some(prev) = self.pending.take() {
            let word = match self.endian {
                crate::Endian::Big => u16::from_be_bytes([prev, bytes[0]]),
                crate::Endian::Little => u16::from_le_bytes([prev, bytes[0]]),
            };
            sum1 = (sum1 + (word as u32)) % 0xffff;
            sum2 = (sum2 + sum1) % 0xffff;
            bytes = &bytes[1..];
        }
        let (pairs, rem) = bytes.as_chunks::<2>();
        for chunk in pairs.chunks(NMAX) {
            for &pair in chunk {
                let word = match self.endian {
                    crate::Endian::Big => u16::from_be_bytes(pair),
                    crate::Endian::Little => u16::from_le_bytes(pair),
                };
                sum1 += u32::from(word);
                sum2 += sum1;
            }
            sum1 %= 0xffff;
            sum2 %= 0xffff;
        }
        if !rem.is_empty() {
            self.pending = Some(rem[0]);
        }
        self.sum1 = sum1;
        self.sum2 = sum2;
    }

    /// Return the finalized 32-bit Fletcher-32 checksum `(sum2 << 16) | sum1`.
    #[must_use]
    pub const fn finish(self) -> u32 {
        let mut sum1 = self.sum1;
        let mut sum2 = self.sum2;
        if let Some(b) = self.pending {
            let word = match self.endian {
                crate::Endian::Big => u16::from_be_bytes([b, 0]),
                crate::Endian::Little => u16::from_le_bytes([b, 0]),
            };
            sum1 = (sum1 + (word as u32)) % 0xffff;
            sum2 = (sum2 + sum1) % 0xffff;
        }
        (sum2 << 16) | sum1
    }
}

/// Compute the Fletcher-32 checksum over `bytes` in `endian` 16-bit word order.
#[must_use]
pub fn fletcher32(bytes: &[u8], endian: crate::Endian) -> u32 {
    let mut state = Fletcher32::new(endian);
    state.update(bytes);
    state.finish()
}

/// Compute a checksum or digest over `bytes` with `zero_range` treated as zero bytes.
///
/// Validates that `zero_range.start <= zero_range.end && zero_range.end <= bytes.len()`.
/// When `zero_range` is empty, `f` is invoked directly on `bytes` without allocating;
/// otherwise `f` is invoked on a temporary copy with `zero_range` filled with `0x00`.
pub fn compute_with_zeroed_range<T, F>(
    bytes: &[u8],
    zero_range: core::ops::Range<usize>,
    f: F,
) -> crate::Result<T>
where
    F: FnOnce(&[u8]) -> crate::Result<T>,
{
    if zero_range.start > zero_range.end {
        return Err(crate::Error::InvalidField {
            what: "checksum zero range start",
            value: zero_range.start as u64,
        });
    }
    if zero_range.end > bytes.len() {
        return Err(crate::Error::InvalidField {
            what: "checksum zero range end",
            value: zero_range.end as u64,
        });
    }
    if zero_range.is_empty() {
        return f(bytes);
    }
    let mut copy = bytes.to_vec();
    copy[zero_range].fill(0);
    f(&copy)
}

/// Streaming wrapping little-endian `u32` word sum folded once into a 16-bit checksum.
///
/// Accumulates every full 4-byte little-endian `u32` word using wrapping 32-bit
/// addition, buffering partial `< 4`-byte fragments across [`Self::update`]
/// calls. On finalization, any trailing `< 4` leftover bytes are ignored and
/// the 32-bit sum is folded once to 16 bits:
/// `((sum & 0xFFFF) + (sum >> 16)) as u16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoldedLe32 {
    sum: u32,
    pending: [u8; 3],
    pending_len: u8,
}

impl FoldedLe32 {
    /// Start a folded LE `u32` sum from zero.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_seed(0)
    }

    /// Start a folded LE `u32` sum from an explicit 32-bit `seed`.
    #[must_use]
    pub const fn with_seed(seed: u32) -> Self {
        Self {
            sum: seed,
            pending: [0; 3],
            pending_len: 0,
        }
    }

    /// Incorporate another byte sequence into the running 32-bit word sum.
    pub fn update(&mut self, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut sum = self.sum;
        if self.pending_len > 0 {
            let have = usize::from(self.pending_len);
            let need = 4 - have;
            if bytes.len() < need {
                self.pending[have..have + bytes.len()].copy_from_slice(bytes);
                self.pending_len += bytes.len() as u8;
                return;
            }
            let mut word = [0u8; 4];
            word[..have].copy_from_slice(&self.pending[..have]);
            word[have..].copy_from_slice(&bytes[..need]);
            sum = sum.wrapping_add(u32::from_le_bytes(word));
            self.pending_len = 0;
            bytes = &bytes[need..];
        }
        let (chunks, rem) = bytes.as_chunks::<4>();
        for &word in chunks {
            sum = sum.wrapping_add(u32::from_le_bytes(word));
        }
        if !rem.is_empty() {
            self.pending[..rem.len()].copy_from_slice(rem);
            self.pending_len = rem.len() as u8;
        }
        self.sum = sum;
    }

    /// Return the unfinalized wrapping 32-bit word sum.
    #[must_use]
    pub const fn raw_sum(self) -> u32 {
        self.sum
    }

    /// Fold the 32-bit word sum once into a 16-bit checksum:
    /// `((sum & 0xFFFF) + (sum >> 16)) as u16`.
    #[must_use]
    pub const fn finish(self) -> u16 {
        ((self.sum & 0xFFFF).wrapping_add(self.sum >> 16)) as u16
    }
}

impl Default for FoldedLe32 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the single-folded little-endian `u32` word sum checksum over `bytes`.
///
/// Any trailing `< 4` bytes are ignored.
#[must_use]
pub fn folded_le32(bytes: &[u8]) -> u16 {
    let mut state = FoldedLe32::new();
    state.update(bytes);
    state.finish()
}

/// Compute a linearly weighted wrapping 32-bit byte sum:
/// `seed + sum_i (bytes[i] * (start_weight + i * step))`.
#[must_use]
pub fn weighted_sum(bytes: &[u8], seed: u32, start_weight: u32, step: i32) -> u32 {
    let mut acc = seed;
    let mut weight = start_weight;
    let step_u32 = step as u32;
    for &b in bytes {
        acc = acc.wrapping_add(u32::from(b).wrapping_mul(weight));
        weight = weight.wrapping_add(step_u32);
    }
    acc
}

/// Compute a position-XOR weighted wrapping 32-bit byte sum:
/// `seed + sum_i (bytes[i] ^ (start_weight + i * step))`.
#[must_use]
pub fn xor_weighted_sum(bytes: &[u8], seed: u32, start_weight: u32, step: i32) -> u32 {
    let mut acc = seed;
    let mut weight = start_weight;
    let step_u32 = step as u32;
    for &b in bytes {
        acc = acc.wrapping_add(u32::from(b) ^ weight);
        weight = weight.wrapping_add(step_u32);
    }
    acc
}

#[inline]
fn jenkins_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
    *a = a.wrapping_sub(*b).wrapping_sub(*c) ^ (*c >> 13);
    *b = b.wrapping_sub(*c).wrapping_sub(*a) ^ (*a << 8);
    *c = c.wrapping_sub(*a).wrapping_sub(*b) ^ (*b >> 13);
    *a = a.wrapping_sub(*b).wrapping_sub(*c) ^ (*c >> 12);
    *b = b.wrapping_sub(*c).wrapping_sub(*a) ^ (*a << 16);
    *c = c.wrapping_sub(*a).wrapping_sub(*b) ^ (*b >> 5);
    *a = a.wrapping_sub(*b).wrapping_sub(*c) ^ (*c >> 3);
    *b = b.wrapping_sub(*c).wrapping_sub(*a) ^ (*a << 10);
    *c = c.wrapping_sub(*a).wrapping_sub(*b) ^ (*b >> 15);
}

/// Compute Bob Jenkins' 32-bit `lookup2` hash over `bytes` with initial seed `initval`.
#[must_use]
pub fn jenkins_lookup2(bytes: &[u8], initval: u32) -> u32 {
    let mut a: u32 = 0x9E37_79B9;
    let mut b: u32 = 0x9E37_79B9;
    let mut c: u32 = initval;

    let mut pos = 0usize;
    while bytes.len() - pos >= 12 {
        a = a.wrapping_add(u32::from_le_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]));
        b = b.wrapping_add(u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]));
        c = c.wrapping_add(u32::from_le_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]));
        jenkins_mix(&mut a, &mut b, &mut c);
        pos += 12;
    }

    c = c.wrapping_add(bytes.len() as u32);
    let rem = &bytes[pos..];
    if rem.len() >= 11 {
        c = c.wrapping_add(u32::from(rem[10]) << 24);
    }
    if rem.len() >= 10 {
        c = c.wrapping_add(u32::from(rem[9]) << 16);
    }
    if rem.len() >= 9 {
        c = c.wrapping_add(u32::from(rem[8]) << 8);
    }
    if rem.len() >= 8 {
        b = b.wrapping_add(u32::from(rem[7]) << 24);
    }
    if rem.len() >= 7 {
        b = b.wrapping_add(u32::from(rem[6]) << 16);
    }
    if rem.len() >= 6 {
        b = b.wrapping_add(u32::from(rem[5]) << 8);
    }
    if rem.len() >= 5 {
        b = b.wrapping_add(u32::from(rem[4]));
    }
    if rem.len() >= 4 {
        a = a.wrapping_add(u32::from(rem[3]) << 24);
    }
    if rem.len() >= 3 {
        a = a.wrapping_add(u32::from(rem[2]) << 16);
    }
    if rem.len() >= 2 {
        a = a.wrapping_add(u32::from(rem[1]) << 8);
    }
    if !rem.is_empty() {
        a = a.wrapping_add(u32::from(rem[0]));
    }
    jenkins_mix(&mut a, &mut b, &mut c);
    c
}

/// Compute the end-around-carry (ones'-complement) Fletcher-32 checksum over
/// 16-bit words in `endian` byte order.
///
/// Unlike modular [`fletcher32`] (which seeds at `0` and reduces modulo `0xFFFF`),
/// this variant seeds both 16-bit accumulators at `0xFFFF` and folds carries
/// via `(sum & 0xFFFF) + (sum >> 16)` so all-zero inputs yield `0xFFFF_FFFF`
/// and every non-zero result stays in `1..=0xFFFF` per half. An odd trailing
/// byte is zero-padded to a 16-bit word in `endian` order.
#[must_use]
pub fn fletcher_ones(bytes: &[u8], endian: crate::Endian) -> u32 {
    const NMAX: usize = 359;
    let mut sum1: u32 = 0xFFFF;
    let mut sum2: u32 = 0xFFFF;

    let (pairs, rem) = bytes.as_chunks::<2>();
    for chunk in pairs.chunks(NMAX) {
        for &pair in chunk {
            let word = match endian {
                crate::Endian::Big => u16::from_be_bytes(pair),
                crate::Endian::Little => u16::from_le_bytes(pair),
            };
            sum1 += u32::from(word);
            sum2 += sum1;
        }
        sum1 = (sum1 & 0xFFFF) + (sum1 >> 16);
        sum2 = (sum2 & 0xFFFF) + (sum2 >> 16);
    }
    if !rem.is_empty() {
        let word = match endian {
            crate::Endian::Big => u16::from_be_bytes([rem[0], 0]),
            crate::Endian::Little => u16::from_le_bytes([rem[0], 0]),
        };
        sum1 += u32::from(word);
        sum2 += sum1;
    }
    sum1 = (sum1 & 0xFFFF) + (sum1 >> 16);
    sum1 = (sum1 & 0xFFFF) + (sum1 >> 16);
    sum2 = (sum2 & 0xFFFF) + (sum2 >> 16);
    sum2 = (sum2 & 0xFFFF) + (sum2 >> 16);
    (sum2 << 16) | sum1
}

/// Parameters for a bit-serial [`LfsrChecksum`] of width `1..=32` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfsrChecksumParams {
    /// Register width in bits (`1..=32`).
    pub width: u8,
    /// Feedback polynomial (LSB-aligned for `lsb_first = true`, MSB-aligned
    /// within `width` bits for `lsb_first = false`).
    pub polynomial: u32,
    /// Initial shift-register state.
    pub seed: u32,
    /// Final XOR mask applied on completion.
    pub xor_out: u32,
    /// When `true`, input bytes and shift register advance LSB-first (right
    /// shift); when `false`, MSB-first (left shift).
    pub lsb_first: bool,
}

impl LfsrChecksumParams {
    /// Compute the finalized LFSR checksum over `bytes`.
    pub fn compute(self, bytes: &[u8]) -> crate::Result<u32> {
        let mut state = LfsrChecksum::new(self)?;
        state.update(bytes);
        Ok(state.finish())
    }
}

/// Incremental bit-serial LFSR checksum state machine (`1..=32` bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfsrChecksum {
    params: LfsrChecksumParams,
    mask: u32,
    state: u32,
}

impl LfsrChecksum {
    /// Start a new bit-serial LFSR checksum. Rejects `params.width == 0` or
    /// `params.width > 32`.
    pub fn new(params: LfsrChecksumParams) -> crate::Result<Self> {
        if params.width == 0 || params.width > 32 {
            return Err(crate::Error::InvalidField {
                what: "LFSR checksum width",
                value: u64::from(params.width),
            });
        }
        let mask = if params.width == 32 {
            u32::MAX
        } else {
            (1u32 << params.width) - 1
        };
        Ok(Self {
            params,
            mask,
            state: params.seed & mask,
        })
    }

    /// Feed a single input bit into the LFSR shift register.
    #[inline]
    pub fn update_bit(&mut self, bit: bool) {
        if self.params.lsb_first {
            let feedback = (self.state ^ u32::from(bit)) & 1;
            self.state >>= 1;
            if feedback != 0 {
                self.state ^= self.params.polynomial;
            }
            self.state &= self.mask;
        } else {
            let top_bit = 1u32 << (self.params.width - 1);
            let feedback = ((self.state & top_bit) != 0) ^ bit;
            self.state = (self.state << 1) & self.mask;
            if feedback {
                self.state ^= self.params.polynomial & self.mask;
            }
        }
    }

    /// Feed a byte slice bit-by-bit in the configured bit order.
    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.params.lsb_first {
                for shift in 0..8 {
                    self.update_bit(((b >> shift) & 1) != 0);
                }
            } else {
                for shift in (0..8).rev() {
                    self.update_bit(((b >> shift) & 1) != 0);
                }
            }
        }
    }

    /// Return the finalized LFSR register masked to `width` bits with `xor_out` applied.
    #[must_use]
    pub const fn finish(self) -> u32 {
        (self.state ^ self.params.xor_out) & self.mask
    }
}

/// Pluggable provider for variable-width byte digests (such as cryptographic
/// hashes or keyed MACs) without adding hash dependencies to `formatkit-core`.
///
/// Algorithm names are caller-defined lowercase identifiers (for example
/// `"md5"`, `"sha1"`, `"sha256"`, or `"hmac_sha1"`). Unrecognized algorithms
/// should return [`crate::Error::Unsupported`].
pub trait DigestProvider {
    /// Compute an unkeyed digest identified by `algorithm` over `data` and
    /// return the raw digest bytes.
    fn digest(&self, algorithm: &str, data: &[u8]) -> crate::Result<Vec<u8>>;

    /// Compute a keyed digest (such as an HMAC) identified by `algorithm` over
    /// `data` using `key`.
    ///
    /// The default implementation returns [`crate::Error::Unsupported`].
    fn keyed_digest(&self, algorithm: &str, key: &[u8], data: &[u8]) -> crate::Result<Vec<u8>> {
        let _ = (key, data);
        Err(crate::Error::Unsupported(format!(
            "keyed digest algorithm `{algorithm}`"
        )))
    }
}

impl<T: DigestProvider + ?Sized> DigestProvider for &T {
    fn digest(&self, algorithm: &str, data: &[u8]) -> crate::Result<Vec<u8>> {
        (**self).digest(algorithm, data)
    }

    fn keyed_digest(&self, algorithm: &str, key: &[u8], data: &[u8]) -> crate::Result<Vec<u8>> {
        (**self).keyed_digest(algorithm, key, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_published_check_values() {
        assert_eq!(crc32_iso_hdlc(b""), 0);
        assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn crc32_raw_state_is_the_uncomplemented_result() {
        let mut checksum = Crc32IsoHdlc::new();
        checksum.update(b"123456789");
        assert_eq!(checksum.raw_state(), !0xCBF4_3926);
        assert_eq!(checksum.finish(), 0xCBF4_3926);
    }

    #[test]
    fn crc32_updates_are_incremental() {
        let mut checksum = Crc32IsoHdlc::new();
        checksum.update(b"123");
        checksum.update(b"456");
        checksum.update(b"789");
        assert_eq!(checksum.finish(), crc32_iso_hdlc(b"123456789"));
    }

    #[test]
    fn crc32_mpeg2_matches_published_check_value() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_E6E7);
    }

    #[test]
    fn crc32_mpeg2_updates_are_incremental() {
        let mut checksum = Crc32Mpeg2::new();
        checksum.update(b"123");
        checksum.update(b"456");
        checksum.update(b"789");
        assert_eq!(checksum.finish(), crc32_mpeg2(b"123456789"));
    }

    #[test]
    fn adler32_matches_published_check_values() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"123456789"), 0x091E_01DE);
    }

    #[test]
    fn adler32_updates_are_incremental() {
        let mut checksum = Adler32::new();
        checksum.update(b"123");
        checksum.update(b"456789");
        assert_eq!(checksum.finish(), adler32(b"123456789"));
    }
}

#[cfg(test)]
mod crc16_tests {
    use super::*;
    #[test]
    fn standard_check_values_and_streaming() {
        for (params, check) in [
            (Crc16Params::ARC, 0xbb3d),
            (Crc16Params::KERMIT, 0x2189),
            (Crc16Params::X25, 0x906e),
            (Crc16Params::BUYPASS, 0xfee8),
            (Crc16Params::XMODEM, 0x31c3),
            (Crc16Params::CCITT_FALSE, 0x29b1),
            (Crc16Params::MODBUS, 0x4b37),
        ] {
            assert_eq!(params.compute(b"123456789"), check);
            for split in 0..=9 {
                let mut state = Crc16::new(params);
                state.update(&b"123456789"[..split]);
                state.update(&[]);
                state.update(&b"123456789"[split..]);
                assert_eq!(state.finish(), check);
                assert_eq!(state.raw_state() ^ params.xor_out, check);
            }
        }
    }
    #[test]
    fn custom_seed_polynomial_finalization_and_swap() {
        let params = Crc16Params {
            seed: 0x1234,
            xor_out: 0x4567,
            polynomial: 0x8408,
            reflected: true,
            swap_bytes: true,
        };
        assert_eq!(params.compute(b""), (0x1234u16 ^ 0x4567).swap_bytes());
        let mut crc = Crc16::new(params);
        crc.update(b"abc");
        let raw = crc.raw_state();
        assert_eq!(crc.finish(), (raw ^ params.xor_out).swap_bytes());
        let chained = Crc16Params {
            seed: raw,
            ..params
        }
        .compute(b"def");
        crc.update(b"def");
        assert_eq!(crc.finish(), chained);
        assert_eq!(crc.finish(), params.compute(b"abcdef"));
    }

    #[test]
    fn crc32_presets_streaming_and_zeroed_range() {
        for (params, check) in [
            (Crc32Params::ISO_HDLC, 0xCBF4_3926),
            (Crc32Params::JAMCRC, 0x340B_C6D9),
            (Crc32Params::MPEG2, 0x0376_E6E7),
            (Crc32Params::BZIP2, 0xFC89_1918),
            (Crc32Params::CRC32C, 0xE306_9283),
        ] {
            assert_eq!(params.compute(b"123456789"), check);
            for split in 0..=9 {
                let mut state = Crc32::new(params);
                state.update(&b"123456789"[..split]);
                state.update(&[]);
                state.update(&b"123456789"[split..]);
                assert_eq!(state.finalize(), check);
                assert_eq!(state.finish(), check);
                assert_eq!(state.raw_state() ^ params.xor_out, check);
            }
        }

        let buf = [1u8, 2, 0xAA, 0xBB, 0xCC, 0xDD, 7, 8];
        let mut expected = buf;
        expected[2..6].fill(0);
        assert_eq!(
            Crc32Params::ISO_HDLC
                .compute_with_zeroed_range(&buf, 2..6)
                .unwrap(),
            Crc32Params::ISO_HDLC.compute(&expected)
        );
        assert_eq!(
            Crc32Params::CRC32C
                .compute_with_zeroed_range(&buf, 4..4)
                .unwrap(),
            Crc32Params::CRC32C.compute(&buf)
        );
        assert!(Crc32Params::ISO_HDLC
            .compute_with_zeroed_range(&buf, core::ops::Range { start: 5, end: 3 })
            .is_err());
        assert!(Crc32Params::ISO_HDLC
            .compute_with_zeroed_range(&buf, 0..9)
            .is_err());

        let swapped = Crc32Params {
            swap_bytes: true,
            ..Crc32Params::ISO_HDLC
        };
        assert_eq!(swapped.compute(b"123456789"), 0xCBF4_3926u32.swap_bytes());
    }

    #[test]
    fn crc16_compute_with_zeroed_range_matches_zeroed_copy_and_validates_bounds() {
        let buf = [0x11u8, 0x22, 0xAA, 0xBB, 0xCC, 0xDD, 0x77, 0x88];
        let mut expected = buf;
        expected[2..6].fill(0);
        assert_eq!(
            Crc16Params::CCITT_FALSE
                .compute_with_zeroed_range(&buf, 2..6)
                .unwrap(),
            Crc16Params::CCITT_FALSE.compute(&expected)
        );
        assert_eq!(
            Crc16Params::MODBUS
                .compute_with_zeroed_range(&buf, 4..4)
                .unwrap(),
            Crc16Params::MODBUS.compute(&buf)
        );

        let large = [0x5Au8; 100];
        let mut large_expected = large;
        large_expected[10..90].fill(0);
        assert_eq!(
            Crc16Params::X25
                .compute_with_zeroed_range(&large, 10..90)
                .unwrap(),
            Crc16Params::X25.compute(&large_expected)
        );

        assert!(Crc16Params::ARC
            .compute_with_zeroed_range(&buf, core::ops::Range { start: 5, end: 3 })
            .is_err());
        assert!(Crc16Params::ARC
            .compute_with_zeroed_range(&buf, 0..9)
            .is_err());
    }
}

#[cfg(test)]
mod arithmetic_checksum_tests {
    use super::*;
    use crate::{Endian, Error};

    #[test]
    fn wrapping_sums_and_xors() {
        let data = [0x01, 0x02, 0x03, 0x04, 0xFF];
        assert_eq!(sum_bytes_u8(&data, 0), 0x09);
        assert_eq!(sum_bytes_u16(&data, 1), 0x010A);
        assert_eq!(sum_bytes_u32(&data, 0), 0x0109);
        assert_eq!(sum_u16_le_words(&data, 0), 0x0201u16.wrapping_add(0x0403));
        assert_eq!(sum_u16_be_words(&data, 0), 0x0102u16.wrapping_add(0x0304));
        assert_eq!(sum_u32_le_words(&data, 0), 0x0403_0201);
        assert_eq!(sum_u32_be_words(&data, 0), 0x0102_0304);
        assert_eq!(xor_bytes_u8(&data, 0), 0xFB);
        assert_eq!(xor_bytes(&data), 0xFB);
        assert_eq!(xor_u16_le_words(&data, 0), 0x0201 ^ 0x0403);
        assert_eq!(xor_u16_be_words(&data, 0), 0x0102 ^ 0x0304);
        assert_eq!(
            xor_u32_le_words(&data, 0x1111_1111),
            0x1111_1111 ^ 0x0403_0201
        );
        assert_eq!(
            xor_u32_be_words(&data, 0x1111_1111),
            0x1111_1111 ^ 0x0102_0304
        );

        let u64_fold_le =
            FoldChecksum::new(FoldUnit::U64(Endian::Little), FoldOp::Sum, 64).with_seed(1);
        let u64_data = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, //
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        ];
        assert_eq!(
            u64_fold_le.compute(&u64_data).unwrap(),
            1u64.wrapping_add(0x0807_0605_0403_0201)
                .wrapping_add(0x8070_6050_4030_2010)
        );
        let u64_fold_be = FoldChecksum::new(FoldUnit::U64(Endian::Big), FoldOp::Xor, 64);
        assert_eq!(
            u64_fold_be.compute(&u64_data).unwrap(),
            0x0102_0304_0506_0708 ^ 0x1020_3040_5060_7080
        );
        assert!(u64_fold_be.compute(&u64_data[..7]).is_err());
    }

    #[test]
    fn fold_checksum_covers_units_ops_and_masks() {
        let data = [0x01, 0x02, 0x03, 0x04];

        let sum_u16_le = FoldChecksum::new(FoldUnit::U16(Endian::Little), FoldOp::Sum, 16)
            .with_seed(0x0010)
            .with_xor_out(0xFFFF);
        assert_eq!(
            sum_u16_le.compute(&data).unwrap(),
            (0x0010u16.wrapping_add(0x0201).wrapping_add(0x0403) ^ 0xFFFF) as u64
        );

        let xor_u32_be =
            FoldChecksum::new(FoldUnit::U32(Endian::Big), FoldOp::Xor, 32).with_seed(0xA5A5_5A5A);
        assert_eq!(
            xor_u32_be.compute(&data).unwrap(),
            u64::from(0xA5A5_5A5Au32 ^ 0x0102_0304)
        );

        let rot_then_sum =
            FoldChecksum::new(FoldUnit::Byte, FoldOp::RotateLeftThenSum(1), 16).with_seed(0x8000);
        // Step 0: rotl16(0x8000, 1) + 1 = 0x0001 + 1 = 0x0002
        // Step 1: rotl16(0x0002, 1) + 2 = 0x0004 + 2 = 0x0006
        assert_eq!(rot_then_sum.compute(&[1, 2]).unwrap(), 0x0006);

        let sum_then_rot =
            FoldChecksum::new(FoldUnit::Byte, FoldOp::SumThenRotateLeft(1), 8).with_seed(0x80);
        // Step 0: rotl8((0x80 + 1) & 0xFF, 1) = rotl8(0x81, 1) = 0x03
        assert_eq!(sum_then_rot.compute(&[1]).unwrap(), 0x03);

        let rot_then_xor =
            FoldChecksum::new(FoldUnit::Byte, FoldOp::RotateLeftThenXor(1), 16).with_seed(0x8000);
        // Step 0: rotl16(0x8000, 1) ^ 0x03 = 0x0001 ^ 0x03 = 0x0002
        // Step 1: rotl16(0x0002, 1) ^ 0x05 = 0x0004 ^ 0x05 = 0x0001
        assert_eq!(rot_then_xor.compute(&[0x03, 0x05]).unwrap(), 0x0001);

        let xor_then_rot =
            FoldChecksum::new(FoldUnit::Byte, FoldOp::XorThenRotateLeft(1), 8).with_seed(0x80);
        // Step 0: rotl8((0x80 ^ 0x01) & 0xFF, 1) = rotl8(0x81, 1) = 0x03
        // Step 1: rotl8((0x03 ^ 0x02) & 0xFF, 1) = rotl8(0x01, 1) = 0x02
        assert_eq!(xor_then_rot.compute(&[0x01, 0x02]).unwrap(), 0x02);

        let rot_xor_12bit = FoldChecksum::new(
            FoldUnit::U16(Endian::Big),
            FoldOp::RotateLeftThenXor(13), // 13 % 12 == 1
            12,
        )
        .with_seed(0x0800);
        // Step 0: (rotl12(0x800, 1) ^ 0xF005) & 0xFFF = (0x001 ^ 0x005) = 0x004
        assert_eq!(rot_xor_12bit.compute(&[0xF0, 0x05]).unwrap(), 0x004);

        let weighted = FoldChecksum::new(FoldUnit::Byte, FoldOp::WeightedOffset { base: 1 }, 64);
        // 1*1 + 2*2 + 3*3 + 4*4 = 30
        assert_eq!(weighted.compute(&data).unwrap(), 30);

        let weighted_byte_offset_u16 = FoldChecksum::new(
            FoldUnit::U16(Endian::Little),
            FoldOp::WeightedByteOffset { base: 1 },
            64,
        );
        // Unit 0 at byte offset 0: 0x0201 * (1 + 0)
        // Unit 1 at byte offset 2: 0x0403 * (1 + 2)
        assert_eq!(
            weighted_byte_offset_u16.compute(&data).unwrap(),
            0x0201u64 + 0x0403u64 * 3
        );

        let weighted_byte_offset_u32 = FoldChecksum::new(
            FoldUnit::U32(Endian::Big),
            FoldOp::WeightedByteOffset { base: 10 },
            64,
        );
        let eight = [0, 0, 0, 2, 0, 0, 0, 5];
        // Unit 0 at byte offset 0: 2 * 10 = 20
        // Unit 1 at byte offset 4: 5 * 14 = 70
        assert_eq!(weighted_byte_offset_u32.compute(&eight).unwrap(), 90);
    }

    #[test]
    fn fold_checksum_rejects_invalid_bits_and_unaligned_input() {
        let bad_zero = FoldChecksum::new(FoldUnit::Byte, FoldOp::Sum, 0);
        assert!(matches!(
            bad_zero.compute(&[]),
            Err(Error::InvalidField {
                what: "checksum bit width",
                value: 0
            })
        ));

        let bad_wide = FoldChecksum::new(FoldUnit::Byte, FoldOp::Sum, 65);
        assert!(matches!(
            bad_wide.compute(&[]),
            Err(Error::InvalidField {
                what: "checksum bit width",
                value: 65
            })
        ));

        let u32_fold = FoldChecksum::new(FoldUnit::U32(Endian::Little), FoldOp::Sum, 32);
        assert!(matches!(
            u32_fold.compute(&[1, 2, 3]),
            Err(Error::InvalidField {
                what: "checksum input length",
                value: 3
            })
        ));
    }

    #[test]
    fn compute_with_zeroed_range_masks_field_and_validates_bounds() {
        let data = [0x10, 0x20, 0xAA, 0xBB, 0x30, 0x40];
        let masked_sum =
            compute_with_zeroed_range(&data, 2..4, |slice| Ok(sum_bytes_u16(slice, 0))).unwrap();
        assert_eq!(masked_sum, 0x10 + 0x20 + 0x30 + 0x40);
        // Original slice is untouched.
        assert_eq!(data[2..4], [0xAA, 0xBB]);

        // Empty in-bounds range passes the original slice directly without allocating.
        let orig_ptr = data.as_ptr();
        let passed_ptr =
            compute_with_zeroed_range(&data, 2..2, |slice| Ok(slice.as_ptr())).unwrap();
        assert_eq!(passed_ptr, orig_ptr);

        // Reversed range is rejected.
        assert!(matches!(
            compute_with_zeroed_range(&data, core::ops::Range { start: 4, end: 2 }, |_| Ok(())),
            Err(Error::InvalidField {
                what: "checksum zero range start",
                value: 4
            })
        ));

        // Out-of-bounds range is rejected even when empty.
        assert!(matches!(
            compute_with_zeroed_range(&data, 7..7, |_| Ok(())),
            Err(Error::InvalidField {
                what: "checksum zero range end",
                value: 7
            })
        ));
        assert!(matches!(
            compute_with_zeroed_range(&data, 4..7, |_| Ok(())),
            Err(Error::InvalidField {
                what: "checksum zero range end",
                value: 7
            })
        ));
    }

    #[test]
    fn fold_checksum_compute_with_zeroed_range_matches_zeroed_copy_and_validates_bounds() {
        let data = [
            0x01, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x07, 0x08, //
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ];
        // Unaligned range straddling U16/U32/U64 boundaries.
        let range = 3..9;
        let mut expected = data;
        expected[range.clone()].fill(0);

        for unit in [
            FoldUnit::Byte,
            FoldUnit::U16(Endian::Little),
            FoldUnit::U16(Endian::Big),
            FoldUnit::U32(Endian::Little),
            FoldUnit::U32(Endian::Big),
            FoldUnit::U64(Endian::Little),
            FoldUnit::U64(Endian::Big),
        ] {
            let fold = FoldChecksum::new(unit, FoldOp::XorThenRotateLeft(3), 32)
                .with_seed(0x1234_5678)
                .with_xor_out(0x00FF_00FF);
            assert_eq!(
                fold.compute_with_zeroed_range(&data, range.clone())
                    .unwrap(),
                fold.compute(&expected).unwrap()
            );
            assert_eq!(
                fold.compute_with_zeroed_range(&data, 4..4).unwrap(),
                fold.compute(&data).unwrap()
            );
        }

        let fold = FoldChecksum::new(FoldUnit::U32(Endian::Little), FoldOp::Sum, 32);
        assert!(matches!(
            fold.compute_with_zeroed_range(&data, core::ops::Range { start: 6, end: 2 }),
            Err(Error::InvalidField {
                what: "checksum zero range start",
                value: 6
            })
        ));
        assert!(matches!(
            fold.compute_with_zeroed_range(&data, 0..17),
            Err(Error::InvalidField {
                what: "checksum zero range end",
                value: 17
            })
        ));
    }

    #[test]
    fn custom_crc_polynomials_and_large_adler32_match_reference() {
        let data: Vec<u8> = (0..12_000usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
            .collect();

        // Reference bit-by-bit CRC-16 and CRC-32 for non-preset polynomials.
        for reflected in [true, false] {
            let p16 = Crc16Params {
                polynomial: 0x3D65,
                seed: 0x1234,
                xor_out: 0xABCD,
                reflected,
                swap_bytes: false,
            };
            let mut ref16 = p16.seed;
            for &b in &data[..257] {
                if reflected {
                    ref16 ^= u16::from(b);
                    for _ in 0..8 {
                        let mask = (ref16 & 1).wrapping_neg();
                        ref16 = (ref16 >> 1) ^ (p16.polynomial & mask);
                    }
                } else {
                    ref16 ^= u16::from(b) << 8;
                    for _ in 0..8 {
                        let mask = (ref16 >> 15).wrapping_neg();
                        ref16 = (ref16 << 1) ^ (p16.polynomial & mask);
                    }
                }
            }
            assert_eq!(p16.compute(&data[..257]), ref16 ^ p16.xor_out);

            let p32 = Crc32Params {
                polynomial: 0x8141_41AB,
                seed: 0x1234_5678,
                xor_out: 0xDEAD_BEEF,
                reflected,
                swap_bytes: false,
            };
            let mut ref32 = p32.seed;
            for &b in &data[..257] {
                if reflected {
                    ref32 ^= u32::from(b);
                    for _ in 0..8 {
                        let mask = (ref32 & 1).wrapping_neg();
                        ref32 = (ref32 >> 1) ^ (p32.polynomial & mask);
                    }
                } else {
                    ref32 ^= u32::from(b) << 24;
                    for _ in 0..8 {
                        let mask = (ref32 >> 31).wrapping_neg();
                        ref32 = (ref32 << 1) ^ (p32.polynomial & mask);
                    }
                }
            }
            assert_eq!(p32.compute(&data[..257]), ref32 ^ p32.xor_out);
        }

        // Large Adler-32 across multiple NMAX=5552 chunks, including worst-case 0xFF bytes.
        let ones = vec![0xFFu8; 12_000];
        for buf in [&data, &ones] {
            let mut a = 1u32;
            let mut b = 0u32;
            for &byte in buf {
                a = (a + u32::from(byte)) % ADLER32_MODULUS;
                b = (b + a) % ADLER32_MODULUS;
            }
            assert_eq!(adler32(buf), (b << 16) | a);
        }
    }

    #[test]
    fn crc8_presets_match_published_check_values_and_stream_incrementally() {
        assert_eq!(Crc8Params::SMBUS.compute(b"123456789"), 0xF4);
        assert_eq!(Crc8Params::MAXIM.compute(b"123456789"), 0xA1);
        assert_eq!(Crc8Params::AUTOSAR.compute(b"123456789"), 0xDF);
        assert_eq!(Crc8Params::SAE_J1850.compute(b"123456789"), 0x4B);

        let mut st = Crc8::new(Crc8Params::MAXIM);
        st.update(b"1234");
        st.update(b"56789");
        assert_eq!(st.finish(), 0xA1);

        let data = [0x11, 0x22, 0xAA, 0xBB, 0x33];
        let zeroed = [0x11, 0x22, 0x00, 0x00, 0x33];
        assert_eq!(
            Crc8Params::SMBUS
                .compute_with_zeroed_range(&data, 2..4)
                .unwrap(),
            Crc8Params::SMBUS.compute(&zeroed)
        );
    }

    #[test]
    fn ones_complement_16_matches_rfc1071_and_buffers_odd_bytes() {
        // RFC 1071 Section 3 example: 00 01 f2 03 f4 f5 f6 f7 -> sum 0xddf2
        let rfc = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let mut s = OnesComplement16::rfc1071();
        s.update(&rfc);
        assert_eq!(s.sum(), 0xddf2);
        assert_eq!(s.finish(), !0xddf2);
        assert_eq!(rfc1071_checksum(&rfc), !0xddf2);

        // Odd-length streaming across chunk boundaries for both endians.
        let odd = [0x12, 0x34, 0x56, 0x78, 0x9A];
        for endian in [Endian::Big, Endian::Little] {
            let mut inc = OnesComplement16::new(endian);
            for b in &odd {
                inc.update(&[*b]);
            }
            assert_eq!(inc.finish(), ones_complement_16(&odd, endian));
        }
        // Verify trailing odd byte padding: [0x9A, 0x00].
        assert_eq!(
            ones_complement_16(&[0x9A], Endian::Big),
            ones_complement_16(&[0x9A, 0x00], Endian::Big)
        );
        assert_eq!(
            ones_complement_16(&[0x9A], Endian::Little),
            ones_complement_16(&[0x9A, 0x00], Endian::Little)
        );
    }

    #[test]
    fn fletcher16_and_fletcher32_match_known_vectors_and_stream_across_chunks() {
        // Known Fletcher-16 test vectors (Wikipedia / RFC 1146):
        assert_eq!(fletcher16(b"abcde"), 0xC8F0);
        assert_eq!(fletcher16(b"abcdef"), 0x2057);
        assert_eq!(fletcher16(b"abcdefgh"), 0x0627);

        let mut f16 = Fletcher16::new();
        f16.update(b"abc");
        f16.update(b"de");
        assert_eq!(f16.finish(), 0xC8F0);

        // Known Fletcher-32 little-endian vectors:
        assert_eq!(fletcher32(b"abcde", Endian::Little), 0xF04F_C729);
        assert_eq!(fletcher32(b"abcdef", Endian::Little), 0x5650_2D2A);
        assert_eq!(fletcher32(b"abcdefgh", Endian::Little), 0xEBE1_9591);

        // Streaming byte-by-byte matches one-shot for odd lengths and large inputs (>360 words).
        let big = vec![0xFFu8; 2001];
        for endian in [Endian::Little, Endian::Big] {
            let mut f32 = Fletcher32::new(endian);
            for chunk in big.chunks(7) {
                f32.update(chunk);
            }
            assert_eq!(f32.finish(), fletcher32(&big, endian));
        }
    }

    #[test]
    fn fold_checksum_zero_pad_tail_policy_matches_padded_copy() {
        let data = [0x11, 0x22, 0x33, 0x44, 0x55];
        let padded_u16 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x00];
        let padded_u32 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x00];

        let fold_u16 = FoldChecksum::new(FoldUnit::U16(Endian::Little), FoldOp::Sum, 16)
            .with_tail_policy(FoldTailPolicy::ZeroPad);
        assert_eq!(
            fold_u16.compute(&data).unwrap(),
            fold_u16.compute(&padded_u16).unwrap()
        );

        let fold_u32 = FoldChecksum::new(FoldUnit::U32(Endian::Big), FoldOp::Xor, 32)
            .with_tail_policy(FoldTailPolicy::ZeroPad);
        assert_eq!(
            fold_u32.compute(&data).unwrap(),
            fold_u32.compute(&padded_u32).unwrap()
        );

        // Zero-range overlapping the partial tail unit.
        let mut expected = padded_u32;
        expected[3..5].fill(0);
        assert_eq!(
            fold_u32.compute_with_zeroed_range(&data, 3..5).unwrap(),
            fold_u32.compute(&expected).unwrap()
        );
    }

    #[test]
    fn feed_masked_segments_merges_unsorted_overlapping_exclusions_and_validates() {
        let data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let segments = [0..6, 4..10];
        // Unsorted, overlapping, and out-of-segment exclusions.
        let exclusions = [7..9, 2..5, 1..3, 4..4, 8..10];

        let mut zero_out = Vec::new();
        feed_masked_segments(&data, &segments, &exclusions, MaskMode::Zero, |c| {
            zero_out.extend_from_slice(c);
        })
        .unwrap();
        // Segment 0..6 with [1..5] zeroed -> [0, 0, 0, 0, 0, 5]
        // Segment 4..10 with [4..5] and [7..10] zeroed -> [0, 5, 6, 0, 0, 0]
        assert_eq!(zero_out, vec![0, 0, 0, 0, 0, 5, 0, 5, 6, 0, 0, 0]);

        let skip_out = compute_with_segments_and_exclusions(
            &data,
            &segments,
            &exclusions,
            MaskMode::Skip,
            |buf| Ok(buf.to_vec()),
        )
        .unwrap();
        assert_eq!(skip_out, vec![0, 5, 5, 6]);

        // Invalid range is rejected before calling update.
        let mut called = false;
        assert!(feed_masked_segments(
            &data,
            core::slice::from_ref(&(0..5)),
            core::slice::from_ref(&core::ops::Range { start: 4, end: 2 }),
            MaskMode::Zero,
            |_| called = true,
        )
        .is_err());
        assert!(!called);
        assert!(feed_masked_segments(
            &data,
            core::slice::from_ref(&(0..11)),
            &[],
            MaskMode::Skip,
            |_| {},
        )
        .is_err());
    }

    #[test]
    fn adler32_with_init_supports_zero_seed_and_chaining() {
        // init = 1 matches standard RFC 1950 Adler-32.
        assert_eq!(adler32_with_init(b"123456789", 1), adler32(b"123456789"));
        assert_eq!(adler32_with_init(b"", 1), 1);

        // init = 0 starts from (a=0, b=0).
        assert_eq!(adler32_with_init(b"", 0), 0);
        // For b"AB" = [65, 66] with init 0:
        // after 65: a = 65, b = 65
        // after 66: a = 131, b = 196
        assert_eq!(adler32_with_init(b"AB", 0), (196 << 16) | 131);

        // Chaining via with_init reproduces single-pass calculation.
        let part1 = adler32_with_init(b"1234", 0);
        let chained = adler32_with_init(b"56789", part1);
        assert_eq!(chained, adler32_with_init(b"123456789", 0));

        // Values >= 65521 in either 16-bit half are reduced safely.
        let mut high_init = Adler32::with_init(0xFFFF_FFFF);
        assert_eq!(high_init.finish(), (14 << 16) | 14);
        high_init.update(&[1u8; 6000]);
        assert!((high_init.finish() & 0xFFFF) < ADLER32_MODULUS);
        assert!((high_init.finish() >> 16) < ADLER32_MODULUS);
    }

    #[test]
    fn folded_le32_matches_manual_sum_and_streams_across_boundaries() {
        let words = [0x0001_FFFFu32, 0x0002_0001u32, 0xFFFF_FFFFu32];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let expected_sum = words
            .iter()
            .copied()
            .fold(0u32, |acc, w| acc.wrapping_add(w));
        let expected = ((expected_sum & 0xFFFF) + (expected_sum >> 16)) as u16;
        assert_eq!(folded_le32(&bytes), expected);

        // Single-fold drops carry out of bit 16 (distinct from ones'-complement).
        let carry_word = 0xFFFF_FFFFu32.to_le_bytes();
        // (0xFFFF + 0xFFFF) = 0x1FFFE -> masked to u16 = 0xFFFE
        assert_eq!(folded_le32(&carry_word), 0xFFFE);

        // Streaming byte-by-byte and in odd chunks matches one-shot.
        let mut byte_by_byte = FoldedLe32::new();
        for b in &bytes {
            byte_by_byte.update(core::slice::from_ref(b));
        }
        assert_eq!(byte_by_byte.raw_sum(), expected_sum);
        assert_eq!(byte_by_byte.finish(), expected);

        let mut chunked = FoldedLe32::new();
        chunked.update(&bytes[..3]);
        chunked.update(&bytes[3..5]);
        chunked.update(&bytes[5..]);
        assert_eq!(chunked.finish(), expected);

        // Trailing < 4 bytes are ignored.
        let mut with_tail = bytes.clone();
        with_tail.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        assert_eq!(folded_le32(&with_tail), expected);
    }

    #[test]
    fn crc32_msb_init0_matches_reference_check_value() {
        assert_eq!(Crc32Params::MSB_INIT0.compute(b""), 0);
        // POSIX/CKSUM (poly 0x04C1_1DB7, init 0, xor_out 0xFFFF_FFFF) has check
        // value 0x765E_7680 for b"123456789"; without xor_out it is !0x765E_7680.
        assert_eq!(Crc32Params::MSB_INIT0.compute(b"123456789"), 0x89A1_897F);
        // Existing BZIP2 and MPEG2 remain unchanged.
        assert_eq!(Crc32Params::BZIP2.compute(b"123456789"), 0xFC89_1918);
        assert_eq!(Crc32Params::MPEG2.compute(b"123456789"), 0x0376_E6E7);
    }

    #[test]
    fn digest_provider_trait_supports_dyn_dispatch_and_default_keyed() {
        struct DummyProvider;

        impl DigestProvider for DummyProvider {
            fn digest(&self, algorithm: &str, data: &[u8]) -> crate::Result<Vec<u8>> {
                match algorithm {
                    "xor8" => Ok(vec![xor_bytes(data)]),
                    other => Err(crate::Error::Unsupported(format!(
                        "digest algorithm `{other}`"
                    ))),
                }
            }
        }

        let provider = DummyProvider;
        let dyn_ref: &dyn DigestProvider = &provider;
        assert_eq!(dyn_ref.digest("xor8", &[0x12, 0x34]).unwrap(), vec![0x26]);
        assert!(matches!(
            dyn_ref.digest("unknown", b"abc"),
            Err(crate::Error::Unsupported(_))
        ));
        assert!(matches!(
            dyn_ref.keyed_digest("hmac_sha1", b"key", b"msg"),
            Err(crate::Error::Unsupported(_))
        ));

        fn call_generic<P: DigestProvider>(p: P) -> Vec<u8> {
            p.digest("xor8", &[0xAA, 0x55]).unwrap()
        }
        assert_eq!(call_generic(&provider), vec![0xFF]);
    }

    #[test]
    fn weighted_and_xor_weighted_sums_match_direct_formulas() {
        let data = [10u8, 20, 30, 40];
        // 1*10 + 2*20 + 3*30 + 4*40 = 10 + 40 + 90 + 160 = 300
        assert_eq!(weighted_sum(&data, 0, 1, 1), 300);
        // Countdown weights: 4*10 + 3*20 + 2*30 + 1*40 = 40 + 60 + 60 + 40 = 200
        assert_eq!(weighted_sum(&data, 5, 4, -1), 205);
        assert_eq!(weighted_sum(&[], 7, 1, 1), 7);

        // (10 ^ 1) + (20 ^ 2) + (30 ^ 3) + (40 ^ 4) = 11 + 22 + 29 + 44 = 106
        assert_eq!(xor_weighted_sum(&data, 0, 1, 1), 106);
        assert_eq!(xor_weighted_sum(&data, 10, 1, 1), 116);
    }

    #[test]
    fn jenkins_lookup2_matches_reference_vectors() {
        // Published Bob Jenkins lookup2 test vectors.
        assert_eq!(jenkins_lookup2(b"", 0), 0xBD49_D10D);
        assert_eq!(
            jenkins_lookup2(b"Four score and seven years ago", 0),
            0x50F2_424B
        );
        assert_eq!(
            jenkins_lookup2(b"Four score and seven years ago", 1),
            0x89DE_AE7E
        );
        // Verify all tail lengths 0..=15 produce deterministic distinct outputs.
        let sample = b"0123456789ABCDEF";
        let mut seen = alloc::collections::BTreeSet::new();
        for len in 0..=sample.len() {
            assert!(seen.insert(jenkins_lookup2(&sample[..len], 0)));
        }
    }

    #[test]
    fn fletcher_ones_end_around_carry_handles_empty_words_and_odd_tail() {
        // Empty input preserves ones'-complement 0xFFFF_FFFF seed.
        assert_eq!(fletcher_ones(b"", crate::Endian::Little), 0xFFFF_FFFF);
        // All-zero words stay 0xFFFF_FFFF under end-around-carry.
        assert_eq!(fletcher_ones(&[0u8; 8], crate::Endian::Big), 0xFFFF_FFFF);
        // Known 16-bit LE words: [0x0001, 0x0002]
        // sum1: 0xFFFF + 1 -> 0x10000 -> fold 1; + 2 -> 3
        // sum2: 0xFFFF + 1 -> fold 1; + 3 -> 4
        assert_eq!(
            fletcher_ones(&[0x01, 0x00, 0x02, 0x00], crate::Endian::Little),
            (4 << 16) | 3
        );
        // Odd trailing byte in big-endian pads low byte with 0: [0x01] -> 0x0100.
        assert_eq!(
            fletcher_ones(&[0x01], crate::Endian::Big),
            (0x0100 << 16) | 0x0100
        );
    }

    #[test]
    fn lfsr_checksum_matches_crc16_and_rejects_invalid_width() {
        // Invalid widths rejected.
        assert!(LfsrChecksum::new(LfsrChecksumParams {
            width: 0,
            polynomial: 1,
            seed: 0,
            xor_out: 0,
            lsb_first: true,
        })
        .is_err());
        assert!(LfsrChecksum::new(LfsrChecksumParams {
            width: 33,
            polynomial: 1,
            seed: 0,
            xor_out: 0,
            lsb_first: true,
        })
        .is_err());

        // 16-bit LSB-first LFSR with reflected CRC-16/MODBUS polynomial 0xA001,
        // seed 0xFFFF, xor_out 0x0000 must match Crc16Params::MODBUS.
        let modbus_lfsr = LfsrChecksumParams {
            width: 16,
            polynomial: 0xA001,
            seed: 0xFFFF,
            xor_out: 0x0000,
            lsb_first: true,
        };
        assert_eq!(
            modbus_lfsr.compute(b"123456789").unwrap(),
            u32::from(Crc16Params::MODBUS.compute(b"123456789"))
        );

        // 16-bit MSB-first LFSR with CCITT-FALSE polynomial 0x1021, seed 0xFFFF
        // must match Crc16Params::CCITT_FALSE.
        let ccitt_lfsr = LfsrChecksumParams {
            width: 16,
            polynomial: 0x1021,
            seed: 0xFFFF,
            xor_out: 0x0000,
            lsb_first: false,
        };
        assert_eq!(
            ccitt_lfsr.compute(b"123456789").unwrap(),
            u32::from(Crc16Params::CCITT_FALSE.compute(b"123456789"))
        );

        // 32-bit LSB-first LFSR matches CRC-32/ISO-HDLC.
        let crc32_lfsr = LfsrChecksumParams {
            width: 32,
            polynomial: 0xEDB8_8320,
            seed: 0xFFFF_FFFF,
            xor_out: 0xFFFF_FFFF,
            lsb_first: true,
        };
        assert_eq!(
            crc32_lfsr.compute(b"123456789").unwrap(),
            crc32_iso_hdlc(b"123456789")
        );
    }
}
