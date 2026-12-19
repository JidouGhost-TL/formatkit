//! Bounded raw LH5 (LHA `-lh5-`) decompression.
//!
//! Decodes raw LH5 bitstreams using [`formatkit_core::MsbBitCursor`],
//! [`CanonicalHuffmanTable`], and [`crate::sliding_window::append_match`].
//! Archive headers, filename encoding, checksums, and member framing remain
//! with the caller.

use crate::prelude::*;

use formatkit_core::{Error, MsbBitCursor, Result, WorkBudget, WorkResource};

use crate::flag_lzss::OvershootPolicy;
use crate::huffman::CanonicalHuffmanTable;
use crate::sliding_window::{self, MatchError};

const CANCEL_CHECK_INTERVAL: usize = 256;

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

struct Lh5Reader<'a, 'b> {
    cursor: MsbBitCursor<'a>,
    budget: Option<&'b mut WorkBudget>,
    charged_bytes: usize,
}

impl<'a, 'b> Lh5Reader<'a, 'b> {
    fn new(input: &'a [u8], budget: Option<&'b mut WorkBudget>) -> Self {
        Self {
            cursor: MsbBitCursor::new(input),
            budget,
            charged_bytes: 0,
        }
    }

    #[inline]
    fn admit_up_to(&mut self, target_extent: usize) -> Result<()> {
        if target_extent > self.charged_bytes {
            let delta = target_extent - self.charged_bytes;
            if let Some(b) = self.budget.as_deref_mut() {
                b.charge(WorkResource::LogicalReadBytes, delta as u64)?;
            }
            self.charged_bytes = target_extent;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, bits: u8) -> Result<u32> {
        let width = u32::from(bits);
        if u64::from(width) > self.cursor.remaining_bits() {
            return Err(Error::Truncated {
                offset: self.cursor.byte_extent(),
                needed: 1,
                available: 0,
            });
        }
        let target_bits = self.cursor.position_bits() + u64::from(width);
        let target_extent = target_bits.div_ceil(8) as usize;
        self.admit_up_to(target_extent)?;
        self.cursor.read(width).ok_or(Error::Truncated {
            offset: self.cursor.byte_extent(),
            needed: 1,
            available: 0,
        })
    }

    fn decode_symbol(&mut self, tree: &Lh5Tree) -> Result<usize> {
        match tree {
            Lh5Tree::Single(sym) => Ok(*sym),
            Lh5Tree::Table(table) => {
                if self.cursor.remaining_bits() > 0 {
                    let min_extent = (self.cursor.position_bits() + 1).div_ceil(8) as usize;
                    self.admit_up_to(min_extent)?;
                }
                let res = table.decode_symbol_msb(&mut self.cursor);
                let actual_extent = self.cursor.byte_extent();
                self.admit_up_to(actual_extent)?;
                res
            }
        }
    }

    #[inline]
    fn check_cancelled(&mut self) -> Result<()> {
        if let Some(b) = self.budget.as_deref_mut() {
            b.check_cancelled()?;
        }
        Ok(())
    }

    #[inline]
    fn consumed(&self) -> usize {
        self.cursor.byte_extent()
    }
}

fn read_pt_len(
    reader: &mut Lh5Reader<'_, '_>,
    nn: usize,
    nbit: u8,
    i_special: Option<usize>,
) -> Result<Lh5Tree> {
    let n = reader.read_bits(nbit)? as usize;
    if n == 0 {
        let sym = reader.read_bits(nbit)? as usize;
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
        let mut c = reader.read_bits(3)? as u8;
        if c == 7 {
            while reader.read_bits(1)? != 0 {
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
            let skip = reader.read_bits(2)? as usize;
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

fn read_c_len(reader: &mut Lh5Reader<'_, '_>, t_tree: &Lh5Tree) -> Result<Lh5Tree> {
    let n = reader.read_bits(CBIT)? as usize;
    if n == 0 {
        let sym = reader.read_bits(CBIT)? as usize;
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
        let c = reader.decode_symbol(t_tree)?;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => (reader.read_bits(4)? as usize) + 3,
                2 => (reader.read_bits(CBIT)? as usize) + 20,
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

fn decode_distance(reader: &mut Lh5Reader<'_, '_>, p_tree: &Lh5Tree) -> Result<usize> {
    let p = reader.decode_symbol(p_tree)?;
    if p >= NP {
        return Err(Error::Malformed(format!(
            "LH5 position symbol {p} out of range (alphabet {NP})"
        )));
    }
    let offset = if p <= 1 {
        p
    } else {
        let extra_bits = (p - 1) as u8;
        let extra = reader.read_bits(extra_bits)? as usize;
        (1usize << (p - 1)) | extra
    };
    Ok(offset + 1)
}

/// Decode a bounded raw LH5 bitstream of exact expected length `decoded_len`.
///
/// Fails with [`Error::ResourceLimit`] before allocating if
/// `decoded_len > config.max_output`.
///
/// ## Stream & Strictness Contract
/// - **Exact-length prefix termination**: decoding stops as soon as
///   `decoded_len` output bytes have been produced, even if the current LH5
///   block has remaining tokens. [`Lh5Decoded::consumed`] reports the exact
///   number of input bytes touched by the MSB bitstream cursor up to that
///   stopping point (unread trailing tokens or outer-container trailer bytes
///   are not consumed).
/// - **Canonical Huffman completeness**: block trees are built via
///   [`CanonicalHuffmanTable::from_code_lengths`], which permits incomplete
///   canonical trees for compatibility with traditional `-lh5-` encoders.
///   Encountering an unassigned bit prefix during decoding still returns
///   [`Error::Malformed`].
/// - **Prehistory & overshoot**: configured explicitly via
///   [`Lh5Config::prehistory`] and [`Lh5Config::overshoot`].
///
/// For aggregate [`WorkBudget`] accounting and periodic cancellation checks,
/// use [`decode_lh5_with_budget`].
///
/// # Examples
///
/// ```
/// use formatkit_codec::{Lh5Config, decode_lh5};
///
/// // Single-block LH5 stream with block_size=3, single-symbol C-tree ('A'=65),
/// // single-symbol P-tree (0), emitting 3 bytes ("AAA").
/// // Bits: block_size(16)=3 | T: n(5)=0,sym(5)=0 | C: n(9)=0,sym(9)=65 | P: n(4)=0,sym(4)=0
/// let stream = [0x00, 0x03, 0x00, 0x00, 0x04, 0x10, 0x00];
/// let decoded = decode_lh5(&stream, 3, &Lh5Config::default()).unwrap();
/// assert_eq!(decoded.bytes, b"AAA");
/// assert_eq!(decoded.consumed, 7);
/// ```
pub fn decode_lh5(input: &[u8], decoded_len: usize, config: &Lh5Config) -> Result<Lh5Decoded> {
    decode_lh5_impl(input, decoded_len, config, None)
}

/// Decode a bounded raw LH5 bitstream under an aggregate [`WorkBudget`].
///
/// Charges [`WorkResource::MaterializedBytes`] for `decoded_len`, holds a
/// temporary resident-byte reservation during decoding, checks
/// [`WorkBudget::check_cancelled`] at every block boundary and periodically
/// within blocks, and charges [`WorkResource::LogicalReadBytes`] for the
/// consumed source extent.
///
/// Callers retaining `Lh5Decoded::bytes` in long-lived structures should
/// acquire their own [`formatkit_core::RetainedResidentPermit`] if required by
/// their residency policy. Do not call this inside a
/// [`formatkit_core::materialize_transformed_member`] codec closure that
/// already owns the materialized-byte charge; use [`decode_lh5`] there.
pub fn decode_lh5_with_budget(
    input: &[u8],
    decoded_len: usize,
    config: &Lh5Config,
    budget: &mut WorkBudget,
) -> Result<Lh5Decoded> {
    decode_lh5_impl(input, decoded_len, config, Some(budget))
}

fn decode_lh5_impl(
    input: &[u8],
    decoded_len: usize,
    config: &Lh5Config,
    mut budget: Option<&mut WorkBudget>,
) -> Result<Lh5Decoded> {
    if decoded_len > config.max_output {
        return Err(Error::ResourceLimit {
            resource: "LH5 output bytes",
            requested: decoded_len as u64,
            limit: config.max_output as u64,
        });
    }

    if let Some(b) = budget.as_deref_mut() {
        b.check_cancelled()?;
    }

    if decoded_len == 0 {
        return Ok(Lh5Decoded {
            bytes: Vec::new(),
            consumed: 0,
        });
    }

    let _resident_guard = if let Some(b) = budget.as_deref_mut() {
        b.charge(WorkResource::MaterializedBytes, decoded_len as u64)?;
        Some(b.retain_resident(decoded_len as u64)?)
    } else {
        None
    };

    let mut out = Vec::new();
    let prealloc = decoded_len.min(MAX_PREALLOC_BYTES);
    out.try_reserve(prealloc)
        .map_err(|_| Error::Malformed("LH5 output allocation failed".into()))?;

    let mut reader = Lh5Reader::new(input, budget);

    while out.len() < decoded_len {
        reader.check_cancelled()?;

        let block_size = reader.read_bits(16)? as usize;
        if block_size == 0 {
            return Err(Error::Malformed("LH5 block size must be nonzero".into()));
        }

        let t_tree = read_pt_len(&mut reader, NT, TBIT, Some(3))?;
        let c_tree = read_c_len(&mut reader, &t_tree)?;
        let p_tree = read_pt_len(&mut reader, NP, PBIT, None)?;

        for token_idx in 0..block_size {
            if out.len() >= decoded_len {
                break;
            }
            if token_idx > 0 && token_idx.is_multiple_of(CANCEL_CHECK_INTERVAL) {
                reader.check_cancelled()?;
            }
            let sym = reader.decode_symbol(&c_tree)?;
            if sym < 256 {
                out.push(sym as u8);
            } else {
                let raw_len = sym - 256 + THRESHOLD;
                let distance = decode_distance(&mut reader, &p_tree)?;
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

    let consumed = reader.consumed();

    Ok(Lh5Decoded {
        bytes: out,
        consumed,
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

    /// Independently pack an explicit MSB-first bit string (`'0'` / `'1'`,
    /// ignoring whitespace and `'_'`) into bytes without using any encoder
    /// helpers from this crate.
    fn pack_msb_bits(bits: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cur = 0u8;
        let mut count = 0u8;
        for ch in bits.chars() {
            let bit = match ch {
                '0' => 0u8,
                '1' => 1u8,
                ' ' | '_' | '\n' | '\r' | '\t' => continue,
                other => panic!("unexpected bit char: {other}"),
            };
            cur = (cur << 1) | bit;
            count += 1;
            if count == 8 {
                out.push(cur);
                cur = 0;
                count = 0;
            }
        }
        if count > 0 {
            out.push(cur << (8 - count));
        }
        out
    }

    #[test]
    fn hand_constructed_golden_vector_nonuniform_skips_zero_runs_and_trailing_bytes() {
        // Independently assembled bit-by-bit from the LHA -lh5- grammar:
        // - block_size = 7 (16 bits)
        // - T-tree (NT=19, TBIT=5, i_special=3):
        //     n = 7 (00111)
        //     len[0] = 2 (010) -> code 00  (C zero-run: 1 zero)
        //     len[1] = 2 (010) -> code 01  (C zero-run: 4-bit + 3 zeros)
        //     len[2] = 3 (011) -> code 100 (C zero-run: 9-bit + 20 zeros)
        //     i_special=3 skip = 1 (01)    -> len[3] = 0
        //     len[4] = 3 (011) -> code 101 (C-len = 2)
        //     len[5] = 3 (011) -> code 110 (C-len = 3)
        //     len[6] = 3 (011) -> code 111 (C-len = 4)
        // - C-tree (NC=510, CBIT=9):
        //     n = 258 (100000010)
        //     0..65 (65 zeros): T-sym 2 (100) + 9-bit 45 (000101101)
        //     65 'A': T-sym 4 (101) -> len 2 -> code 00
        //     66 'B': T-sym 4 (101) -> len 2 -> code 01
        //     67 'C': T-sym 5 (110) -> len 3 -> code 100
        //     68 'D': T-sym 5 (110) -> len 3 -> code 101
        //     69..256 (187 zeros):
        //       T-sym 2 (100) + 9-bit 160 (010100000) -> 180 zeros (i=249)
        //       T-sym 1 (01)  + 4-bit 3   (0011)      -> 6 zeros   (i=255)
        //       T-sym 0 (00)                          -> 1 zero    (i=256)
        //     256 (len=3): T-sym 5 (110) -> len 3 -> code 110
        //     257 (len=4): T-sym 5 (110) -> len 3 -> code 111
        // - P-tree (NP=14, PBIT=4, no i_special):
        //     n = 4 (0100)
        //     len[0] = 1 (001) -> code 0  (p=0 -> dist 1)
        //     len[1] = 0 (000)
        //     len[2] = 2 (010) -> code 10 (p=2 + 1 extra bit -> dist 3..4)
        //     len[3] = 2 (010) -> code 11 (p=3 + 2 extra bits -> dist 5..8)
        // - 7 tokens producing 14 bytes "ABCDABCDDDDABC":
        //     'A' (00), 'B' (01), 'C' (100), 'D' (101),
        //     match(len=4, dist=4): C=111, P=10, extra=1
        //     match(len=3, dist=1): C=110, P=0
        //     match(len=3, dist=7): C=110, P=11, extra=10
        let bits = concat!(
            "00000000_00000111 ",                // block_size = 7
            "00111 010 010 011 01 011 011 011 ", // T-tree with nonzero i_special skip=1
            "100000010 ",                        // C-tree n = 258
            "100 000101101 ",                    // 65 zeros (form 2)
            "101 101 110 110 ",                  // A, B, C, D
            "100 010100000 01 0011 00 ",         // 180 + 6 + 1 = 187 zeros (forms 2, 1, 0)
            "110 110 ",                          // len=3, len=4
            "0100 001 000 010 010 ",             // P-tree
            "00 01 100 101 ",                    // A, B, C, D
            "111 10 1 ",                         // match len=4, dist=4 -> ABCD
            "110 0 ",                            // match len=3, dist=1 -> DDD
            "110 11 10"                          // match len=3, dist=7 -> ABC
        );
        let mut stream = pack_msb_bits(bits);
        let exact_len = stream.len();
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let decoded = decode_lh5(&stream, 14, &Lh5Config::new(64)).unwrap();
        assert_eq!(decoded.bytes, b"ABCDABCDDDDABC");
        assert_eq!(decoded.consumed, exact_len);
    }

    #[test]
    fn hand_constructed_multiblock_and_midblock_early_termination() {
        // Block 1: block_size=4, single C='X' (88 = 001011000), single P=0 -> "XXXX"
        // Block 2: block_size=2, single C=256 (len=3, 100000000), single P=0 (dist=1) -> "XXX" (stops after 1st token for decoded_len=7)
        let bits = concat!(
            // Block 1
            "00000000_00000100 ",   // block_size = 4
            "00000 00000 ",         // T single 0
            "000000000 001011000 ", // C single 'X' (88)
            "0000 0000 ",           // P single 0
            // Block 2
            "00000000_00000010 ",   // block_size = 2
            "00000 00000 ",         // T single 0
            "000000000 100000000 ", // C single 256 (match len 3)
            "0000 0000"             // P single 0 (dist 1)
        );
        let mut stream = pack_msb_bits(bits);
        let exact_len = stream.len();
        stream.extend_from_slice(&[0xAA, 0xBB]);

        // Both blocks decode cleanly; block 2 terminates early after 1 of 2 tokens.
        let decoded = decode_lh5(&stream, 7, &Lh5Config::new(64)).unwrap();
        assert_eq!(decoded.bytes, b"XXXXXXX");
        assert_eq!(decoded.consumed, exact_len);

        // Requesting only 2 bytes stops mid-block-1 without touching block 2.
        let prefix = decode_lh5(&stream, 2, &Lh5Config::new(64)).unwrap();
        assert_eq!(prefix.bytes, b"XX");
        assert!(prefix.consumed < exact_len);
    }

    #[test]
    fn decode_lh5_with_budget_charges_and_respects_cancellation() {
        use formatkit_core::{CancellationToken, WorkLimits};

        let stream = encode_block(&[
            Token::Lit(b'A'),
            Token::Lit(b'B'),
            Token::Match {
                distance: 2,
                length: 6,
            },
        ]);

        // Normal budgeted decode charges MaterializedBytes and LogicalReadBytes.
        let mut budget = WorkBudget::new(WorkLimits::unlimited());
        let decoded = decode_lh5_with_budget(&stream, 8, &Lh5Config::new(64), &mut budget).unwrap();
        assert_eq!(decoded.bytes, b"ABABABAB");
        assert_eq!(budget.spent(WorkResource::MaterializedBytes), 8);
        assert_eq!(
            budget.spent(WorkResource::LogicalReadBytes),
            decoded.consumed as u64
        );
        assert_eq!(budget.usage().resident_bytes(), 0);

        // MaterializedBytes limit enforced.
        let mut tight =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::MaterializedBytes, 4));
        assert!(matches!(
            decode_lh5_with_budget(&stream, 8, &Lh5Config::new(64), &mut tight),
            Err(Error::ResourceLimit { .. })
        ));

        // Cancellation enforced.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut cancelled = WorkBudget::new(WorkLimits::unlimited()).with_cancellation(cancel);
        assert!(matches!(
            decode_lh5_with_budget(&stream, 8, &Lh5Config::new(64), &mut cancelled),
            Err(Error::Cancelled)
        ));

        // Zero LogicalReadBytes limit rejects immediately before reading the stream.
        let mut zero_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 0));
        assert!(matches!(
            decode_lh5_with_budget(&stream, 8, &Lh5Config::new(64), &mut zero_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(zero_read.spent(WorkResource::LogicalReadBytes), 0);

        // Tiny LogicalReadBytes limit rejects early and retains admitted charges.
        let mut tiny_read =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::LogicalReadBytes, 2));
        assert!(matches!(
            decode_lh5_with_budget(&stream, 8, &Lh5Config::new(64), &mut tiny_read),
            Err(Error::ResourceLimit { .. })
        ));
        assert_eq!(tiny_read.spent(WorkResource::LogicalReadBytes), 2);

        // Truncated stream retains bytes admitted before hitting EOF.
        let mut trunc_budget = WorkBudget::new(WorkLimits::unlimited());
        assert!(matches!(
            decode_lh5_with_budget(&stream[..2], 8, &Lh5Config::new(64), &mut trunc_budget),
            Err(Error::Truncated { .. })
        ));
        assert_eq!(trunc_budget.spent(WorkResource::LogicalReadBytes), 2);
    }
}
