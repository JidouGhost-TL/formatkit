//! Bounded raw LH5 (LHA `-lh5-`) decompression.
//!
//! Decodes raw LH5 bitstreams using [`formatkit_core::MsbBitCursor`],
//! [`CanonicalHuffmanTable`], and [`crate::sliding_window::append_match`].
//! Archive headers, filename encoding, checksums, and member framing remain
//! with the caller.

use crate::prelude::*;

use formatkit_core::{Error, MsbBitCursor, Result};

use crate::flag_lzss::OvershootPolicy;
use crate::huffman::CanonicalHuffmanTable;
use crate::sliding_window::{self, MatchError};

const DICBIT: usize = 13;
const WINDOW_SIZE: usize = 1 << DICBIT; // 8192
const THRESHOLD: usize = 3;
const MAX_MATCH: usize = 256;
const NC: usize = 255 + MAX_MATCH + 2 - THRESHOLD; // 510
const CBIT: u8 = 9;
const NT: usize = 16 + 3; // 19
const TBIT: u8 = 5;
const NP: usize = DICBIT + 1; // 14
const PBIT: u8 = 4;
const MAX_CODE_LEN: u8 = 16;
const MAX_PREALLOC_BYTES: usize = 64 * 1024;

/// Default maximum decoded output size in bytes for [`Lh5Config`] (64 MiB).
pub const DEFAULT_MAX_OUTPUT: usize = 64 * 1024 * 1024;

static SPACE_HISTORY: [u8; WINDOW_SIZE] = [b' '; WINDOW_SIZE];

/// Policy for back-references that reach before the start of decoded output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lh5Prehistory {
    /// Reject any match whose distance exceeds the bytes already emitted.
    Reject,
    /// Treat bytes prior to offset `0` as ASCII spaces (`0x20`), matching
    /// traditional LHA sliding-window initialization.
    SpaceFill,
}

/// Configuration for [`decode_lh5`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lh5Config {
    /// Policy for back-references reaching before offset `0` (default [`Lh5Prehistory::Reject`]).
    pub prehistory: Lh5Prehistory,
    /// Policy when a decoded match extends past `decoded_len` (default [`OvershootPolicy::Reject`]).
    pub overshoot: OvershootPolicy,
    /// Maximum permitted decoded output length in bytes (default [`DEFAULT_MAX_OUTPUT`]).
    pub max_output: usize,
}

impl Default for Lh5Config {
    fn default() -> Self {
        Self {
            prehistory: Lh5Prehistory::Reject,
            overshoot: OvershootPolicy::Reject,
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }
}

impl Lh5Config {
    /// Construct a strict [`Lh5Config`] with explicit `max_output` and
    /// `Reject` policies for prehistory and overshoot.
    #[must_use]
    pub const fn new(max_output: usize) -> Self {
        Self {
            prehistory: Lh5Prehistory::Reject,
            overshoot: OvershootPolicy::Reject,
            max_output,
        }
    }

    /// Set [`Self::prehistory`].
    #[must_use]
    pub const fn with_prehistory(mut self, prehistory: Lh5Prehistory) -> Self {
        self.prehistory = prehistory;
        self
    }

    /// Set [`Self::overshoot`].
    #[must_use]
    pub const fn with_overshoot(mut self, overshoot: OvershootPolicy) -> Self {
        self.overshoot = overshoot;
        self
    }

    /// Set [`Self::max_output`].
    #[must_use]
    pub const fn with_max_output(mut self, max_output: usize) -> Self {
        self.max_output = max_output;
        self
    }
}

/// Decoded output and consumed source byte count returned by [`decode_lh5`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lh5Decoded {
    /// Decoded payload bytes (length equals `decoded_len`).
    pub bytes: Vec<u8>,
    /// Exact number of source bytes touched by the MSB bitstream cursor.
    pub consumed: usize,
}

enum Lh5Tree {
    Single(usize),
    Table(CanonicalHuffmanTable),
}

impl Lh5Tree {
    fn decode(&self, cursor: &mut MsbBitCursor<'_>) -> Result<usize> {
        match self {
            Self::Single(sym) => Ok(*sym),
            Self::Table(table) => table.decode_symbol_msb(cursor),
        }
    }
}

#[inline]
fn read_bits(cursor: &mut MsbBitCursor<'_>, bits: u8) -> Result<u32> {
    cursor.read(u32::from(bits)).ok_or(Error::Truncated {
        offset: cursor.byte_extent(),
        needed: 1,
        available: 0,
    })
}

fn read_pt_len(
    cursor: &mut MsbBitCursor<'_>,
    nn: usize,
    nbit: u8,
    i_special: Option<usize>,
) -> Result<Lh5Tree> {
    let n = read_bits(cursor, nbit)? as usize;
    if n == 0 {
        let sym = read_bits(cursor, nbit)? as usize;
        if sym >= nn {
            return Err(Error::Malformed(format!(
                "LH5 single-symbol code {sym} out of range (alphabet {nn})"
            )));
        }
        return Ok(Lh5Tree::Single(sym));
    }
    if n > nn {
        return Err(Error::Malformed(format!(
            "LH5 code-length count {n} exceeds alphabet size {nn}"
        )));
    }

    let mut lengths = vec![0u8; nn];
    let mut i = 0usize;
    while i < n {
        let mut c = read_bits(cursor, 3)? as u8;
        if c == 7 {
            while read_bits(cursor, 1)? != 0 {
                c = c
                    .checked_add(1)
                    .ok_or_else(|| Error::Malformed("LH5 code length overflow".into()))?;
                if c > MAX_CODE_LEN {
                    return Err(Error::Malformed(format!(
                        "LH5 code length {c} exceeds maximum {MAX_CODE_LEN}"
                    )));
                }
            }
        }
        lengths[i] = c;
        i += 1;
        if i_special == Some(i) {
            let skip = read_bits(cursor, 2)? as usize;
            if i.checked_add(skip).is_none_or(|end| end > nn) {
                return Err(Error::Malformed(
                    "LH5 T-table zero-skip exceeds alphabet size".into(),
                ));
            }
            i += skip;
        }
    }

    let table = CanonicalHuffmanTable::from_code_lengths(&lengths)?;
    Ok(Lh5Tree::Table(table))
}

fn read_c_len(cursor: &mut MsbBitCursor<'_>, t_tree: &Lh5Tree) -> Result<Lh5Tree> {
    let n = read_bits(cursor, CBIT)? as usize;
    if n == 0 {
        let sym = read_bits(cursor, CBIT)? as usize;
        if sym >= NC {
            return Err(Error::Malformed(format!(
                "LH5 single-symbol C code {sym} out of range (alphabet {NC})"
            )));
        }
        return Ok(Lh5Tree::Single(sym));
    }
    if n > NC {
        return Err(Error::Malformed(format!(
            "LH5 C-table length count {n} exceeds alphabet size {NC}"
        )));
    }

    let mut lengths = vec![0u8; NC];
    let mut i = 0usize;
    while i < n {
        let c = t_tree.decode(cursor)?;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => (read_bits(cursor, 4)? as usize) + 3,
                2 => (read_bits(cursor, CBIT)? as usize) + 20,
                _ => unreachable!(),
            };
            if i.checked_add(run).is_none_or(|end| end > NC) {
                return Err(Error::Malformed(
                    "LH5 C-table zero run exceeds alphabet size".into(),
                ));
            }
            i += run;
        } else {
            let len = (c - 2) as u8;
            if len > MAX_CODE_LEN {
                return Err(Error::Malformed(format!(
                    "LH5 C-table code length {len} exceeds maximum {MAX_CODE_LEN}"
                )));
            }
            lengths[i] = len;
            i += 1;
        }
    }

    let table = CanonicalHuffmanTable::from_code_lengths(&lengths)?;
    Ok(Lh5Tree::Table(table))
}

fn decode_distance(cursor: &mut MsbBitCursor<'_>, p_tree: &Lh5Tree) -> Result<usize> {
    let p = p_tree.decode(cursor)?;
    if p >= NP {
        return Err(Error::Malformed(format!(
            "LH5 position symbol {p} out of range (alphabet {NP})"
        )));
    }
    let offset = if p <= 1 {
        p
    } else {
        let extra_bits = (p - 1) as u8;
        let extra = read_bits(cursor, extra_bits)? as usize;
        (1usize << (p - 1)) | extra
    };
    Ok(offset + 1)
}

/// Decode a bounded raw LH5 bitstream of exact expected length `decoded_len`.
///
/// Fails with [`Error::ResourceLimit`] before allocating if
/// `decoded_len > config.max_output`.
pub fn decode_lh5(input: &[u8], decoded_len: usize, config: &Lh5Config) -> Result<Lh5Decoded> {
    if decoded_len > config.max_output {
        return Err(Error::ResourceLimit {
            resource: "LH5 output bytes",
            requested: decoded_len as u64,
            limit: config.max_output as u64,
        });
    }

    if decoded_len == 0 {
        return Ok(Lh5Decoded {
            bytes: Vec::new(),
            consumed: 0,
        });
    }

    let mut out = Vec::new();
    let prealloc = decoded_len.min(MAX_PREALLOC_BYTES);
    out.try_reserve(prealloc)
        .map_err(|_| Error::Malformed("LH5 output allocation failed".into()))?;

    let mut cursor = MsbBitCursor::new(input);

    while out.len() < decoded_len {
        let block_size = read_bits(&mut cursor, 16)? as usize;
        if block_size == 0 {
            return Err(Error::Malformed("LH5 block size must be nonzero".into()));
        }

        let t_tree = read_pt_len(&mut cursor, NT, TBIT, Some(3))?;
        let c_tree = read_c_len(&mut cursor, &t_tree)?;
        let p_tree = read_pt_len(&mut cursor, NP, PBIT, None)?;

        for _ in 0..block_size {
            if out.len() >= decoded_len {
                break;
            }
            let sym = c_tree.decode(&mut cursor)?;
            if sym < 256 {
                out.push(sym as u8);
            } else {
                let raw_len = sym - 256 + THRESHOLD;
                let distance = decode_distance(&mut cursor, &p_tree)?;
                let remaining = decoded_len - out.len();
                let match_len = if raw_len > remaining {
                    match config.overshoot {
                        OvershootPolicy::Reject => {
                            return Err(Error::Malformed(format!(
                                "LH5 match length {raw_len} exceeds remaining output {remaining}"
                            )));
                        }
                        OvershootPolicy::ClampToDecodedSize => remaining,
                    }
                } else {
                    raw_len
                };

                let history: &[u8] = match config.prehistory {
                    Lh5Prehistory::Reject => &[],
                    Lh5Prehistory::SpaceFill => &SPACE_HISTORY,
                };
                sliding_window::append_match(&mut out, history, distance, match_len, decoded_len)
                    .map_err(|err| match err {
                    MatchError::Distance => Error::Malformed(format!(
                        "LH5 match distance {distance} exceeds available output {}",
                        out.len()
                    )),
                    MatchError::OutputLimit => Error::Malformed(format!(
                        "LH5 match length {match_len} exceeds output limit {decoded_len}"
                    )),
                })?;
            }
        }
    }

    Ok(Lh5Decoded {
        bytes: out,
        consumed: cursor.byte_extent(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use formatkit_core::{BitOrder, MsbBitWriter};

    enum Token {
        Lit(u8),
        Match { distance: usize, length: usize },
    }

    fn write_pt_single(w: &mut MsbBitWriter, nbit: u8, sym: usize) {
        w.write_bits(0, u32::from(nbit)).unwrap();
        w.write_bits(sym as u32, u32::from(nbit)).unwrap();
    }

    fn write_pt_lengths(w: &mut MsbBitWriter, nbit: u8, lengths: &[u8], i_special: Option<usize>) {
        let n = lengths
            .iter()
            .rposition(|&l| l > 0)
            .map_or(0, |idx| idx + 1);
        w.write_bits(n as u32, u32::from(nbit)).unwrap();
        let mut i = 0;
        while i < n {
            let len = lengths[i];
            if len < 7 {
                w.write_bits(u32::from(len), 3).unwrap();
            } else {
                w.write_bits(7, 3).unwrap();
                for _ in 0..(len - 7) {
                    w.write_bits(1, 1).unwrap();
                }
                w.write_bits(0, 1).unwrap();
            }
            i += 1;
            if i_special == Some(i) {
                w.write_bits(0, 2).unwrap();
            }
        }
    }

    fn encode_block(tokens: &[Token]) -> Vec<u8> {
        let mut w = MsbBitWriter::new();
        encode_block_into(&mut w, tokens);
        w.finish()
    }

    fn encode_block_into(w: &mut MsbBitWriter, tokens: &[Token]) {
        w.write_bits(tokens.len() as u32, 16).unwrap();

        // Collect used C and P symbols.
        let mut c_used = vec![false; NC];
        let mut p_used = [false; NP];
        for tok in tokens {
            match *tok {
                Token::Lit(b) => c_used[usize::from(b)] = true,
                Token::Match { distance, length } => {
                    c_used[256 + length - THRESHOLD] = true;
                    let off = distance - 1;
                    let p = if off <= 1 {
                        off
                    } else {
                        (usize::BITS - off.leading_zeros()) as usize
                    };
                    p_used[p] = true;
                }
            }
        }

        let c_syms: Vec<usize> = c_used
            .iter()
            .enumerate()
            .filter_map(|(i, &u)| u.then_some(i))
            .collect();
        let p_syms: Vec<usize> = p_used
            .iter()
            .enumerate()
            .filter_map(|(i, &u)| u.then_some(i))
            .collect();

        // Build C-table (assign uniform code length ceil(log2(k)) for k >= 2).
        let c_tree = if c_syms.len() == 1 {
            // Dummy T-table (single symbol 0).
            write_pt_single(w, TBIT, 0);
            // Single-symbol C-table.
            w.write_bits(0, u32::from(CBIT)).unwrap();
            w.write_bits(c_syms[0] as u32, u32::from(CBIT)).unwrap();
            Lh5Tree::Single(c_syms[0])
        } else {
            let bits = (usize::BITS - (c_syms.len() - 1).leading_zeros()).max(1) as u8;
            let mut c_lengths = vec![0u8; NC];
            for &s in &c_syms {
                c_lengths[s] = bits;
            }
            let n = c_syms.last().copied().unwrap() + 1;

            // T-table needs symbols 0 (for zero lengths) and bits + 2 (for active lengths).
            let active_t = usize::from(bits) + 2;
            let mut t_lengths = vec![0u8; NT];
            t_lengths[0] = 1;
            t_lengths[active_t] = 1;
            write_pt_lengths(w, TBIT, &t_lengths, Some(3));
            let t_table = CanonicalHuffmanTable::from_code_lengths(&t_lengths).unwrap();

            w.write_bits(n as u32, u32::from(CBIT)).unwrap();
            for &len in &c_lengths[..n] {
                let t_sym = if len == 0 { 0 } else { active_t };
                let code = t_table.code_for(t_sym, BitOrder::MsbFirst).unwrap();
                w.write_bits(code.code, u32::from(code.length)).unwrap();
            }
            Lh5Tree::Table(CanonicalHuffmanTable::from_code_lengths(&c_lengths).unwrap())
        };

        // Build P-table.
        let p_tree = if p_syms.is_empty() {
            write_pt_single(w, PBIT, 0);
            Lh5Tree::Single(0)
        } else if p_syms.len() == 1 {
            write_pt_single(w, PBIT, p_syms[0]);
            Lh5Tree::Single(p_syms[0])
        } else {
            let bits = (usize::BITS - (p_syms.len() - 1).leading_zeros()).max(1) as u8;
            let mut p_lengths = vec![0u8; NP];
            for &s in &p_syms {
                p_lengths[s] = bits;
            }
            write_pt_lengths(w, PBIT, &p_lengths, None);
            Lh5Tree::Table(CanonicalHuffmanTable::from_code_lengths(&p_lengths).unwrap())
        };

        // Emit tokens.
        for tok in tokens {
            match *tok {
                Token::Lit(b) => {
                    if let Lh5Tree::Table(ref t) = c_tree {
                        let code = t.code_for(usize::from(b), BitOrder::MsbFirst).unwrap();
                        w.write_bits(code.code, u32::from(code.length)).unwrap();
                    }
                }
                Token::Match { distance, length } => {
                    let sym = 256 + length - THRESHOLD;
                    if let Lh5Tree::Table(ref t) = c_tree {
                        let code = t.code_for(sym, BitOrder::MsbFirst).unwrap();
                        w.write_bits(code.code, u32::from(code.length)).unwrap();
                    }
                    let off = distance - 1;
                    let p = if off <= 1 {
                        off
                    } else {
                        (usize::BITS - off.leading_zeros()) as usize
                    };
                    if let Lh5Tree::Table(ref t) = p_tree {
                        let code = t.code_for(p, BitOrder::MsbFirst).unwrap();
                        w.write_bits(code.code, u32::from(code.length)).unwrap();
                    }
                    if p >= 2 {
                        let extra_bits = (p - 1) as u8;
                        let mask = (1usize << (p - 1)) - 1;
                        w.write_bits((off & mask) as u32, u32::from(extra_bits))
                            .unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn decodes_literals_and_lz_matches_across_blocks() {
        let mut w = MsbBitWriter::new();
        encode_block_into(
            &mut w,
            &[
                Token::Lit(b'A'),
                Token::Lit(b'B'),
                Token::Lit(b'C'),
                Token::Match {
                    distance: 3,
                    length: 6,
                }, // ABCABC
            ],
        );
        encode_block_into(
            &mut w,
            &[
                Token::Lit(b'!'),
                Token::Match {
                    distance: 1,
                    length: 4,
                }, // !!!!
            ],
        );
        let stream = w.finish();

        let decoded = decode_lh5(&stream, 14, &Lh5Config::new(1024)).unwrap();
        assert_eq!(decoded.bytes, b"ABCABCABC!!!!!");
        assert_eq!(decoded.consumed, stream.len());
    }

    #[test]
    fn decodes_single_symbol_tree() {
        let stream = encode_block(&[Token::Lit(b'Z'), Token::Lit(b'Z'), Token::Lit(b'Z')]);
        let decoded = decode_lh5(&stream, 3, &Lh5Config::new(64)).unwrap();
        assert_eq!(decoded.bytes, b"ZZZ");
    }

    #[test]
    fn prehistory_reject_and_space_fill() {
        let stream = encode_block(&[
            Token::Lit(b'X'),
            Token::Match {
                distance: 4,
                length: 6,
            },
        ]);

        // Strict Reject fails.
        assert!(decode_lh5(&stream, 7, &Lh5Config::new(64)).is_err());

        // SpaceFill emits 3 spaces from prehistory, then 'X', then 2 spaces.
        let cfg = Lh5Config::new(64).with_prehistory(Lh5Prehistory::SpaceFill);
        let decoded = decode_lh5(&stream, 7, &cfg).unwrap();
        assert_eq!(decoded.bytes, b"X   X  ");
    }

    #[test]
    fn overshoot_reject_and_clamp() {
        let stream = encode_block(&[
            Token::Lit(b'A'),
            Token::Match {
                distance: 1,
                length: 10,
            },
        ]);

        // Strict Reject fails when match extends past decoded_len = 5.
        assert!(decode_lh5(&stream, 5, &Lh5Config::new(64)).is_err());

        // ClampToDecodedSize truncates the final match to length 4.
        let cfg = Lh5Config::new(64).with_overshoot(OvershootPolicy::ClampToDecodedSize);
        let decoded = decode_lh5(&stream, 5, &cfg).unwrap();
        assert_eq!(decoded.bytes, b"AAAAA");
    }

    #[test]
    fn enforces_max_output_and_empty_and_malformed() {
        // Empty decoded_len succeeds without reading input.
        let empty = decode_lh5(&[], 0, &Lh5Config::new(0)).unwrap();
        assert!(empty.bytes.is_empty());
        assert_eq!(empty.consumed, 0);

        // Exceeding max_output fails with ResourceLimit before reading.
        assert!(matches!(
            decode_lh5(&[], 100, &Lh5Config::new(32)),
            Err(Error::ResourceLimit {
                resource: "LH5 output bytes",
                requested: 100,
                limit: 32,
            })
        ));

        // Zero block size rejected.
        assert!(matches!(
            decode_lh5(&[0x00, 0x00], 1, &Lh5Config::new(64)),
            Err(Error::Malformed(_))
        ));

        // Truncated stream rejected.
        assert!(matches!(
            decode_lh5(&[0x00], 1, &Lh5Config::new(64)),
            Err(Error::Truncated { .. })
        ));
    }
}
