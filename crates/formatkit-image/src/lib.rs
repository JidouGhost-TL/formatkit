//! Reusable bounded image container codecs: PNG, GIF, PCX, TGA, DDS, and PPM (`P6`).
//!
//! Container codecs with heavier dependencies are gated behind Cargo features
//! (`png`, `gif`, `pcx`, `tga`, `dds`), compressed PNG output is gated behind
//! `deflate` (stored PNG works without `miniz_oxide`), and the zero-dependency
//! Netpbm `P6` writer ([`ppm`]) is always available in `no_std + alloc`.
//!
//! All decoders require an explicit pixel/output ceiling (`max_pixels: u64` or
//! `max_output_bytes: usize`) and all encoders enforce `max_bytes: usize`.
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

/// DirectDraw Surface (DDS) container decoding, encoding, and rect patching.
#[cfg(feature = "dds")]
pub mod dds;
#[cfg(feature = "dds")]
pub use dds::{
    decode_dds_rgba, encode_dds_level, encode_dds_like, patch_dds_rects, Dds, DdsFormat, DdsPatch,
    DdsPatchLevel, DdsRect, DDS_ENCODER_ID,
};

/// Pure `no_std + alloc` GIF87a/89a decoder, raw GIF-LZW decoder, and GIF89a LZW encoder.
#[cfg(feature = "gif")]
pub mod gif;
#[cfg(feature = "gif")]
pub use gif::{
    decode_gif, decode_gif_first_frame_rgba, decode_gif_lzw_raw, decode_gif_lzw_raw_into,
    encode_gif, GifDisposal, GifEncodeFrame, GifFrame, GifImage, GifLzwConfig, GifLzwScratch,
    GifVersion,
};

/// PCX image decoding and indexed/RGBA encoding.
#[cfg(feature = "pcx")]
pub mod pcx;
#[cfg(feature = "pcx")]
pub use pcx::{decode_pcx_rgba, encode_pcx_indexed, encode_pcx_rgba};

/// PNG image decoding and RGBA encoding.
#[cfg(feature = "png")]
pub mod png;
#[cfg(feature = "png")]
pub use png::{decode_png_rgba, encode_png_rgba, PngCompression, PngEncodeOptions, PngFilter};

/// Bounded Netpbm binary RGB8 (`P6`) image encoder.
pub mod ppm;
pub use ppm::{encode_ppm_p6_rgb, encode_ppm_p6_rgba};

/// TGA (Truevision TARGA) image decoding and indexed/RGBA encoding.
#[cfg(feature = "tga")]
pub mod tga;
#[cfg(feature = "tga")]
pub use tga::{
    decode_tga_rgba, encode_tga_indexed, encode_tga_rgba, has_tga_footer, TgaEncoding, TgaHeader,
    TgaOrigin, TGA_FOOTER_SIGNATURE,
};
