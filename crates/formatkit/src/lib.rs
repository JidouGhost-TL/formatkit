//! Umbrella re-export crate for the Formatkit binary data toolkit.
//!
//! With `default = ["std"]`, the umbrella re-exports the core foundation crates:
//! - [`core`] (`formatkit-core`): checked bytes/bits, bit tables & word-bit streams, sources, budgets, checksums (CRC-8/16/32, Fletcher-16/32, RFC 1071, masked segments), math/fixed-point, topology, UTF-16/length-prefixed text, and shared values
//! - [`layout`] (`formatkit-layout`): fields, records, declarative `#[non_exhaustive]` table/chunk/marker specs, symmetric `pack_*` writers, free-space scanning, offset-graph rewrites, IFF/RIFF read/pack, charmaps, and edits
//! - [`catalog`] (`formatkit-catalog`): open format identities, detection, and operation contracts
//! - [`runtime`] (`formatkit-runtime`): explicit owner-module composition and dispatch
//!
//! Optional crates are gated behind Cargo features:
//! - `archive` → `archive` (`formatkit-archive`)
//! - `pixel` → `pixel` (`formatkit-pixel`): unified `Pixel16Format`, chunky/planar 8×8 tiles, Morton swizzle, swatches & `.act`, DXT/masked codecs
//! - `codec` → `codec` (`formatkit-codec`): DEFLATE/zlib, LZSS/Okumura/FlagLZSS, LZO1X, BPE, RLE, bit pack/unpack, PNG, GIF87a/89a, PCX, TGA, DDS, IMA ADPCM, SMF, SF2
//! - `patch` → `patch` (`formatkit-patch`)
//! - `gltf` → `gltf` (`formatkit-gltf`): glTF 2.0 `.glb`/split builder, Euler/TRS/matrix/skin-weight transforms, and topology iterators
//! - `corpus` → `corpus` (`formatkit-corpus`) and `corpus_test` (`formatkit-corpus-test`)
//!
//! `std` (default) enables the standard-library services of every enabled
//! crate; without it the facade is `no_std` + `alloc`.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "archive")]
pub use formatkit_archive as archive;
pub use formatkit_catalog as catalog;
#[cfg(feature = "codec")]
pub use formatkit_codec as codec;
pub use formatkit_core as core;
#[cfg(feature = "corpus")]
pub use formatkit_corpus as corpus;
#[cfg(feature = "corpus")]
pub use formatkit_corpus_test as corpus_test;
#[cfg(feature = "gltf")]
pub use formatkit_gltf as gltf;
pub use formatkit_layout as layout;
#[cfg(feature = "pixel")]
pub use formatkit_pixel as pixel;
pub use formatkit_runtime as runtime;

#[cfg(feature = "patch")]
pub use formatkit_patch as patch;
