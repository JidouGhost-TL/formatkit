//! Reusable bounded compression codecs; no platform catalog or envelope policy.
//!
//! # Choosing an LZSS / sliding-window primitive
//! - [`lz`]: orthogonal, stack-backed [`LzSink`] (`LinearSink` + `RingSink<const N: usize>`),
//!   [`LzAction`], [`decode_lz`], [`decode_lz_with_work`], and plane interleave/deinterleave.
//! - [`okumura`]: classic 4096-byte pre-filled ring-buffer LZSS (Okumura `LZSS.C` variants with
//!   LSB-first or MSB-first flag bytes and configurable [`OkumuraConfig`] initial cursor).
//! - [`flag_lzss`]: parameterized flag-byte / flag-word LZSS executor for custom match-token
//!   grammars, flag polarities, linear sliding-window history, multi-action [`FlagAction`]
//!   streams, and fixed-size ring buffers.
//! - [`counted_lsb`]: externally counted commands with lazy interleaved LSB-first control bytes.
//! - [`sliding_window`]: low-level linear [`append_match`], [`find_longest_match`], and
//!   [`RingBuffer`] building blocks when you own the entire control loop.
//!
//! # Other codecs
//! - **Stream compression**: optional [`deflate`] (feature `deflate`), [`mod@inflate`], [`gzip`],
//!   [`lh5`], [`lzma`], [`lzo1x`], [`bpe`], [`rnc`], [`huffman`], [`rle`], [`delta`].
//! - **Tagged-header stream family** (one tag byte + 24-bit size, see [`tagged_header`]):
//!   [`tagged_lz77`] (compact and extended-length LZ77), [`tagged_huffman`] (packed-tree
//!   4/8-bit Huffman), [`rle::decode_tagged_rle`], and [`delta::decode_tagged_delta`].
//! - **Bit-depth widening & narrowing**: [`mod@bit_unpack`].
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// `alloc` types the `std` prelude would otherwise supply, so module code reads
/// the same with and without the `std` feature.
#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

use crate::prelude::*;

pub use formatkit_core::BitOrder;

/// Bytes decoded from one framed stream and the exact number of source bytes
/// consumed by that stream.
///
/// Containers use `consumed` to distinguish codec bytes from a following
/// stream or carrier padding. Format-specific callers remain responsible for
/// deciding whether trailing bytes are permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeOutcome {
    /// Decoded bytes produced by the stream.
    pub bytes: Vec<u8>,
    /// Source bytes consumed through the stream's terminating token or frame.
    pub consumed: usize,
}

/// Raw DEFLATE and zlib compression (requires feature `deflate`).
#[cfg(feature = "deflate")]
pub mod deflate;
#[cfg(feature = "deflate")]
pub use deflate::*;
/// Bounded raw DEFLATE and zlib decompression.
pub mod inflate;
pub use inflate::*;
/// Bounded gzip stream decompression (and optional compression under `deflate`).
pub mod gzip;
pub use gzip::*;
/// Bounded LZMA-alone stream decompression.
pub mod lzma;
pub use lzma::*;
/// Okumura 4096-byte ring-buffer LZSS decompression and compression.
#[doc(alias = "lzss")]
#[doc(alias = "ring-buffer")]
pub mod okumura;
pub use okumura::*;
/// RNC (Rob Northen Compression) method 2 decompression.
pub mod rnc;
pub use rnc::*;

/// Bit-depth widening and narrowing of packed 1/2/4/8-bit units with a conditional offset.
#[doc(alias = "bitunpack")]
pub mod bit_unpack;
pub use bit_unpack::{bit_pack, bit_unpack, BitUnpackConfig};
/// Philip Gage (1994) Byte Pair Encoding (BPE) decompression and stored-block encoding.
pub mod bpe;
pub use bpe::{decode_bpe, encode_bpe_stored};
/// Externally counted LZ commands with lazy interleaved LSB-first control bytes.
#[doc(alias = "lz")]
#[doc(alias = "lzss")]
pub mod counted_lsb;
/// Allocation-free byte and 16-bit delta encoding and decoding, plus tagged-header framing.
#[doc(alias = "diff")]
#[doc(alias = "delta filter")]
pub mod delta;
pub use delta::{
    decode_tagged_delta, delta_decode_u16_be_into, delta_decode_u16_le_into, delta_decode_u8_into,
    delta_encode_u16_be_into, delta_encode_u16_le_into, delta_encode_u8_into, encode_tagged_delta,
    TaggedDeltaWidth,
};
/// Parameterized flag-byte / flag-word LZSS stream executor and encoder.
#[doc(alias = "lzss")]
pub mod flag_lzss;
pub use flag_lzss::{
    decode_flag_lzss, decode_flag_lzss_actions, decode_flag_lzss_ring_to_end,
    decode_yaz0_match_token, encode_flag_lzss, encode_yaz0_match_token, visit_flag_lzss,
    FlagAction, FlagLzssConfig, FlagLzssEncodeConfig, FlagLzssMatch, FlagLzssOutcome, FlagPolarity,
    FlagWidth, LzMatch, LzToken, OvershootPolicy,
};
/// Canonical Huffman code-length construction and table decoding.
pub mod huffman;
pub use huffman::{
    build_code_lengths, CanonicalCode, CanonicalHuffmanTable, MAX_HUFFMAN_CODE_BITS,
};
/// Bounded raw LH5 (LHA `-lh5-`) decompression.
#[doc(alias = "lha")]
#[doc(alias = "lzh")]
pub mod lh5;
pub use lh5::{decode_lh5, decode_lh5_with_budget, Lh5Config, Lh5Decoded, Lh5Prehistory};
/// Orthogonal stack-backed LZ sinks, bounded decode drivers, and plane interleave helpers.
#[doc(alias = "lzss")]
#[doc(alias = "lz77")]
pub mod lz;
pub use lz::{
    decode_lz, decode_lz_with_work, deinterleave_planes, interleave_planes,
    interleave_planes_padded, LinearSink, LzAction, LzSink, LzSinkConfig, RingSink,
};
/// Pure `no_std + alloc` LZO1X decompression and LZO1X-1 compression.
pub mod lzo1x;
pub use lzo1x::{decode_lzo1x, encode_lzo1x_1};
/// Bounded raw RefPack (QFS / LZ77) command-stream decompression.
#[doc(alias = "qfs")]
pub mod refpack;
pub use refpack::{
    decode_refpack, decode_refpack_with_budget, encode_refpack, encode_refpack_into, scan_refpack,
    scan_refpack_with_budget, RefpackConfig, RefpackDecoded, RefpackEncoderScratch, RefpackExtent,
};
/// Configurable high-bit and double-byte run-length encoding (RLE) and decoding, plus tagged-header framing.
pub mod rle;
pub use rle::{
    decode_double_byte_rle, decode_high_bit_rle, decode_tagged_rle, encode_double_byte_rle,
    encode_high_bit_rle, encode_tagged_rle, DoubleByteRleConfig, HighBitRleConfig, RleFlagPolarity,
    RleFlagWidth, RleTermination, RleZeroCountPolicy,
};
/// Bounded sliding-window match copying, longest-match search, and ring buffer.
pub mod sliding_window;
pub use sliding_window::{
    append_match, find_longest_match, find_longest_match_with_tie_break, HashIndexMode,
    HashMatcher, LazyMatchConfig, MatchError, MatchTieBreak, RingBuffer,
};
/// Tag byte + 24-bit little-endian size stream headers (with 32-bit extended form).
pub mod tagged_header;
pub use tagged_header::{
    read_tagged_header, read_tagged_header_extended, write_tagged_header,
    write_tagged_header_extended, TaggedHeader, MAX_TAGGED_SIZE, TAGGED_HEADER_EXTENDED_LEN,
    TAGGED_HEADER_LEN,
};
/// Tagged-header packed-tree Huffman streams with 4-bit or 8-bit symbols.
#[doc(alias = "huff")]
pub mod tagged_huffman;
pub use tagged_huffman::{decode_tagged_huffman, encode_tagged_huffman, TaggedHuffmanWidth};
/// Tagged-header LZ77 streams (compact 2-byte tokens and extended-length tokens).
#[doc(alias = "lz77")]
#[doc(alias = "lz10")]
#[doc(alias = "lz11")]
#[doc(alias = "lzss")]
pub mod tagged_lz77;
pub use tagged_lz77::{
    decode_tagged_lz77, decode_tagged_lz77_extended, encode_tagged_lz77,
    encode_tagged_lz77_extended, encode_tagged_lz77_with_min_distance, visit_tagged_lz77,
};
