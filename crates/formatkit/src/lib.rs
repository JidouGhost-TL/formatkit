//! Umbrella re-export crate for the Formatkit binary data toolkit.
//!
//! With `default = ["std"]`, the umbrella re-exports the core foundation crates:
//! - [`core`] (`formatkit-core`): checked bytes/bits, bit tables & word-bit streams, sources, budgets, checksums (CRC-8/16/32, Fletcher-16/32, RFC 1071, masked segments), math/fixed-point, topology, UTF-16/length-prefixed text, and shared values
//! - [`layout`] (`formatkit-layout`): fields, records, declarative `#[non_exhaustive]` table/chunk/marker specs, symmetric `pack_*` writers, free-space scanning, offset-graph rewrites, IFF/RIFF read/pack, charmaps, and edits
//! - [`catalog`] (`formatkit-catalog`): open format identities, detection, and operation contracts
//! - [`runtime`] (`formatkit-runtime`): explicit owner-module composition and dispatch
//!
//! Optional crates and features are explicitly opted in:
//! - `shift-jis` → Shift-JIS text support in `formatkit-core`
//! - `archive` → `archive` (`formatkit-archive`)
//! - `pixel` → `pixel` (`formatkit-pixel`): unified `Pixel16Format`, chunky/planar 8×8 tiles, Morton swizzle, swatches & `.act`, DXT/masked codecs
//! - `codec` → `codec` (`formatkit-codec`): pure compression (LZ sinks, DEFLATE/zlib, LZSS/Okumura/FlagLZSS, LZO1X, BPE, RLE, Huffman, RNC, bit pack/unpack)
//! - `image` → `image` (`formatkit-image`): PNG, GIF87a/89a, PCX, TGA (plus `dds` for DDS)
//! - `audio` → `audio` (`formatkit-audio`): RIFF/WAVE, IMA ADPCM, SMF, SoundFont 2
//! - `deflate` → DEFLATE/zlib compression in `formatkit-codec` and compressed PNG in `formatkit-image`
//! - `dds` → DDS support in `formatkit-image`
//! - `lzma` → LZMA-alone decoding in `formatkit-codec` (implies `std`)
//! - `patch` → `patch` (`formatkit-patch`)
//! - `gltf` → `gltf` (`formatkit-gltf`): declarative handle-typed glTF 2.0 `.glb`/split builder and transforms
//! - `schema` → `schema` (`formatkit-schema`): declarative binary schema IR, verifier, and round-trip editor (plus `schema-serde`, `schema-json`, and `schema-csv`)
//! - `asset-map` → `asset_map` (`formatkit-asset-map`): canonical `formatkit.asset-map.v1` schema and structural validator (plus `asset-map-serde` and `asset-map-json`)
//! - `corpus` → `corpus` (`formatkit-corpus`) and `corpus_test` (`formatkit-corpus-test`)
//!
//! `std` (default) enables the standard-library services of every enabled
//! crate; without it the facade is `no_std` + `alloc`.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "archive")]
pub use formatkit_archive as archive;
#[cfg(feature = "asset-map")]
pub use formatkit_asset_map as asset_map;
#[cfg(feature = "audio")]
pub use formatkit_audio as audio;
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
#[cfg(feature = "image")]
pub use formatkit_image as image;
pub use formatkit_layout as layout;
#[cfg(feature = "patch")]
pub use formatkit_patch as patch;
#[cfg(feature = "pixel")]
pub use formatkit_pixel as pixel;
pub use formatkit_runtime as runtime;
#[cfg(feature = "schema")]
pub use formatkit_schema as schema;
