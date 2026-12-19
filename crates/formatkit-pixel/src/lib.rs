//! Container-independent palette, packed-pixel, tile, swizzle, and block-codec mechanics.
//!
//! # Modules
//! - [`atlas`]: RGBA views, cropping, blitting, and grid atlas composition.
//! - [`chunky`]: Chunky 8×8 tiled surface packing and unpacking (arbitrary bpp and 4bpp).
//! - [`dxt`]: S3TC / DXT1–DXT5 block decoding and arbitrary channel-mask pixel packing/unpacking.
//! - [`glyph`]: 1bpp, 2bpp, and 4bpp packed glyph row unpacking and packing.
//! - [`morton`]: Morton (Z-order) coordinate interleaving and 2D texture swizzle/unswizzle.
//! - [`palette`]: Grayscale palettes, nearest-color lookup, RGBA quantization, swatch grids, and `.act` tables.
//! - [`planar`]: Interleaved-row planar 8×8 tile unpacking and packing (1/2/4 bitplanes).
//! - [`tilemap`]: 16-bit text tilemap entries, 32×32 screen-block entry order, and 8×8
//!   indexed tile-to-RGBA blitting with palette base, flips, and index-0 transparency.
//!
//! Crate-root items provide allocation-free packed-index helpers ([`PackedDepth`]),
//! unified 2D surface tiling ([`TileLayout`]), canonical MSB-to-LSB 16-bit color-word
//! conversion ([`Pixel16Format`] + [`ChannelRounding`]), and explicit [`NibbleOrder`],
//! [`BitOrder`], and [`IndexPolicy`] controls.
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

/// Hash collections with `std`; ordered `alloc` collections without it, so the
/// crate needs no hashing dependency. Iteration order is never relied upon.
#[allow(unused_imports)]
mod collections {
    #[cfg(not(feature = "std"))]
    pub(crate) use alloc::collections::{
        btree_map as hash_map, BTreeMap as HashMap, BTreeSet as HashSet,
    };
    #[cfg(feature = "std")]
    pub(crate) use std::collections::{hash_map, HashMap, HashSet};

    /// `HashMap::with_capacity`, or an empty ordered map without `std`.
    #[cfg(feature = "std")]
    #[allow(dead_code)]
    pub(crate) fn map_with_capacity<K, V>(capacity: usize) -> HashMap<K, V> {
        HashMap::with_capacity(capacity)
    }

    #[cfg(not(feature = "std"))]
    #[allow(dead_code)]
    pub(crate) fn map_with_capacity<K, V>(_capacity: usize) -> HashMap<K, V> {
        HashMap::new()
    }

    /// `HashSet::with_capacity`, or an empty ordered set without `std`.
    #[cfg(feature = "std")]
    #[allow(dead_code)]
    pub(crate) fn set_with_capacity<T>(capacity: usize) -> HashSet<T> {
        HashSet::with_capacity(capacity)
    }

    #[cfg(not(feature = "std"))]
    #[allow(dead_code)]
    pub(crate) fn set_with_capacity<T>(_capacity: usize) -> HashSet<T> {
        HashSet::new()
    }
}

use crate::prelude::*;

pub use formatkit_core::BitOrder;

/// RGBA image views, cropping, blitting, and grid atlas composition.
pub mod atlas;
pub use atlas::{
    blit_rgba, compose_grid_atlas, crop_rgba, rotate_rgba, rotate_rgba_into, BlitOptions,
    GridAtlasLayout, Rect, RgbaView, RgbaViewMut, Rotation,
};

/// Chunky 8×8 tiled surface packing and unpacking.
#[doc(alias = "tile")]
pub mod chunky;
pub use chunky::{
    tile_chunky_4bpp_8x8_into, tile_chunky_8x8, tile_chunky_8x8_into, untile_chunky_4bpp_8x8_into,
    untile_chunky_8x8, untile_chunky_8x8_into,
};

/// S3TC / DXT1–DXT5 block decoding and arbitrary channel-mask decoding/encoding.
pub mod dxt;
pub use dxt::{
    decode_dxt, decode_dxt_into, decode_masked, encode_masked, is_contiguous, ChannelMasks,
    DxtFormat,
};

/// Packed 1bpp, 2bpp, and 4bpp bitmap glyph unpacking, packing, and grid rendering.
pub mod glyph;
pub use glyph::{
    pack_glyph_1bpp, pack_glyph_2bpp, pack_glyph_4bpp, render_glyph_grid_rgba, unpack_glyph_1bpp,
    unpack_glyph_2bpp, unpack_glyph_4bpp, GlyphBitmap, GlyphGridOptions, TextAlign,
};

/// Morton (Z-order) coordinate interleaving and 2D texture swizzle/unswizzle.
#[doc(alias = "z-order")]
#[doc(alias = "swizzle")]
pub mod morton;
pub use morton::{
    morton_coords, morton_index, swizzle_morton, swizzle_morton_into, unswizzle_morton,
    unswizzle_morton_into, MortonAxisOrder,
};

/// Palette generation, nearest-color lookup, RGBA quantization, swatch grids, and `.act` tables.
pub mod palette;
pub use palette::{
    decode_act_palette, encode_act_palette, grayscale_palette, nearest_palette_index,
    quantize_rgba, render_palette_swatch, render_palette_swatch_into, sample_palette_swatch,
    PaletteDistanceMetric, PaletteSwatchLayout,
};

/// Interleaved-row planar 8×8 tile and rectangular bitplane packing and unpacking.
#[doc(alias = "bitplane")]
#[doc(alias = "tile")]
#[doc(alias = "chr")]
pub mod planar;
pub use planar::{
    pack_planar_rows_into, pack_planar_tile_8x8_into, unpack_planar_rows_into,
    unpack_planar_tile_8x8_into, PlanarPlanes, PlanarRowLayout,
};

/// Text tilemap entries, 32×32 screen-block entry order, 8×8 indexed tile blitting, and Tiled TMX/TSX helpers.
#[doc(alias = "screen block")]
#[doc(alias = "bg map")]
pub mod tilemap;
pub use tilemap::{
    analyze_tile_usage, blit_indexed_tile_8x8, decode_text_tilemap_le, encode_text_tilemap_le,
    format_tmx, format_tsx, parse_tmx_csv, IndexedTileBlit, ScreenBlockLayout, TextTilemapEntry,
    TileUsage, TiledCell, TILED_FLIP_D, TILED_FLIP_H, TILED_FLIP_V, TILED_ROTATE_HEX_120,
};

/// Pixel ordering within a byte for 4-bit packed palette indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NibbleOrder {
    /// Low nibble (`b & 0x0F`) is the first (left) pixel; high nibble (`b >> 4`) is the second.
    /// Common in little-endian 4bpp packed pixel and bitmap layouts.
    LowFirst,
    /// High nibble (`b >> 4`) is the first (left) pixel; low nibble (`b & 0x0F`) is the second.
    /// Common in big-endian and MSB-first 4bpp packed pixel layouts.
    HighFirst,
}

/// Packed palette-index bit depth and sub-byte ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackedDepth {
    /// 1 bit per pixel (8 pixels per byte).
    Bpp1(BitOrder),
    /// 2 bits per pixel (4 pixels per byte).
    Bpp2(BitOrder),
    /// 4 bits per pixel (2 pixels per byte).
    Bpp4(NibbleOrder),
    /// 8 bits per pixel (1 pixel per byte).
    Bpp8,
}

impl PackedDepth {
    /// Number of packed bytes required for `pixel_count` pixels.
    #[must_use]
    pub const fn packed_len(self, pixel_count: usize) -> usize {
        match self {
            Self::Bpp1(_) => pixel_count.div_ceil(8),
            Self::Bpp2(_) => pixel_count.div_ceil(4),
            Self::Bpp4(_) => pixel_count.div_ceil(2),
            Self::Bpp8 => pixel_count,
        }
    }

    /// Unpack packed palette indices into `out` (one byte per pixel) without allocation.
    pub fn unpack_into(self, packed: &[u8], out: &mut [u8]) -> Result<(), PackError> {
        match self {
            Self::Bpp1(order) => unpack_1bpp_into(packed, order, out),
            Self::Bpp2(order) => unpack_2bpp_into(packed, order, out),
            Self::Bpp4(order) => unpack_4bpp_into(packed, order, out),
            Self::Bpp8 => {
                if packed.len() < out.len() {
                    return Err(PackError::LengthMismatch {
                        expected: out.len(),
                        actual: packed.len(),
                    });
                }
                out.copy_from_slice(&packed[..out.len()]);
                Ok(())
            }
        }
    }

    /// Pack unpacked palette indices into `out` without allocation.
    pub fn pack_into(
        self,
        indices: &[u8],
        policy: IndexPolicy,
        out: &mut [u8],
    ) -> Result<(), PackError> {
        match self {
            Self::Bpp1(order) => pack_1bpp_into(indices, order, policy, out),
            Self::Bpp2(order) => pack_2bpp_into(indices, order, policy, out),
            Self::Bpp4(order) => pack_4bpp_into(indices, order, policy, out),
            Self::Bpp8 => {
                if out.len() != indices.len() {
                    return Err(PackError::LengthMismatch {
                        expected: indices.len(),
                        actual: out.len(),
                    });
                }
                out.copy_from_slice(indices);
                Ok(())
            }
        }
    }
}

/// Out-of-range index handling when packing sub-byte palette indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexPolicy {
    /// Mask each index to the target bit width.
    Mask,
    /// Return [`PackError::IndexOutOfRange`] if any index exceeds the target bit width.
    Reject,
}

/// Error returned by allocation-free pixel, tile, and palette helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackError {
    /// Output or input slice length did not match the required length.
    LengthMismatch {
        /// Required slice length in bytes or pixels.
        expected: usize,
        /// Actual slice length supplied by the caller.
        actual: usize,
    },
    /// An index exceeded the maximum allowed by the target bit depth under [`IndexPolicy::Reject`].
    IndexOutOfRange {
        /// Position of the offending index in the input slice.
        index: usize,
        /// Out-of-range index value.
        value: u8,
    },
    /// A layout parameter (dimension, stride, or scale) was invalid or overflowed.
    InvalidLayout {
        /// Short static description of the layout error.
        reason: &'static str,
    },
    /// A requested output buffer size exceeded an explicit caller limit.
    LimitExceeded {
        /// Requested buffer size in bytes or pixels.
        requested: usize,
        /// Caller-imposed upper bound.
        limit: usize,
    },
}

impl core::fmt::Display for PackError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "packed index buffer length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IndexOutOfRange { index, value } => {
                write!(f, "palette index out of range at pixel {index}: {value}")
            }
            Self::InvalidLayout { reason } => {
                write!(f, "invalid pixel layout: {reason}")
            }
            Self::LimitExceeded { requested, limit } => {
                write!(
                    f,
                    "pixel buffer size {requested} exceeds caller limit {limit}"
                )
            }
        }
    }
}

impl core::error::Error for PackError {}

impl From<PackError> for formatkit_core::Error {
    fn from(err: PackError) -> Self {
        match err {
            PackError::LengthMismatch { .. } => Self::Malformed(err.to_string()),
            PackError::IndexOutOfRange { value, .. } => Self::InvalidField {
                what: "palette index",
                value: u64::from(value),
            },
            PackError::InvalidLayout { reason } => Self::Malformed(reason.into()),
            PackError::LimitExceeded { requested, limit } => Self::ResourceLimit {
                resource: "pixel buffer",
                requested: requested as u64,
                limit: limit as u64,
            },
        }
    }
}

/// 2D surface tile/swizzle layout for [`untile_surface_into`] and [`tile_surface_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileLayout {
    /// Row-major linear storage (direct copy).
    Linear,
    /// Row-major 8×8 chunky tiles.
    Chunky8x8,
    /// Row-major 8×8 interleaved-row planar tiles (`bytes_per_pixel` must be `1`,
    /// producing unpacked palette indices in `out`).
    Planar8x8 {
        /// Number of bitplanes per 8×8 tile.
        planes: PlanarPlanes,
        /// Bit ordering within each plane byte.
        bit_order: BitOrder,
    },
    /// Morton (Z-order) swizzled surface.
    Morton(MortonAxisOrder),
}

/// Untile a 2D surface stored in `layout` into row-major linear pixel order in `out`.
pub fn untile_surface_into(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
    layout: TileLayout,
    out: &mut [u8],
) -> Result<(), PackError> {
    match layout {
        TileLayout::Linear => {
            if bytes_per_pixel == 0 || width == 0 || height == 0 {
                return Err(PackError::InvalidLayout {
                    reason: "surface dimensions and bytes_per_pixel must be non-zero",
                });
            }
            let expected = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(bytes_per_pixel))
                .ok_or(PackError::InvalidLayout {
                    reason: "linear surface byte length overflow",
                })?;
            if src.len() != expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: src.len(),
                });
            }
            if out.len() != expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: out.len(),
                });
            }
            out.copy_from_slice(src);
            Ok(())
        }
        TileLayout::Chunky8x8 => untile_chunky_8x8_into(src, width, height, bytes_per_pixel, out),
        TileLayout::Planar8x8 { planes, bit_order } => {
            if bytes_per_pixel != 1 {
                return Err(PackError::InvalidLayout {
                    reason: "planar 8x8 surfaces require bytes_per_pixel == 1",
                });
            }
            if width == 0 || height == 0 || !width.is_multiple_of(8) {
                return Err(PackError::InvalidLayout {
                    reason: "planar 8x8 width must be a non-zero multiple of 8 and height non-zero",
                });
            }
            let w = width as usize;
            let h = height as usize;
            let tiles_x = w / 8;
            let tiles_y = h.div_ceil(8);
            let tile_bytes = planes.tile_bytes();
            let tiled_len = tiles_x
                .checked_mul(tiles_y)
                .and_then(|t| t.checked_mul(tile_bytes))
                .ok_or(PackError::InvalidLayout {
                    reason: "planar 8x8 tiled buffer length overflow",
                })?;
            let linear_len = w.checked_mul(h).ok_or(PackError::InvalidLayout {
                reason: "planar 8x8 linear buffer length overflow",
            })?;
            if src.len() != tiled_len {
                return Err(PackError::LengthMismatch {
                    expected: tiled_len,
                    actual: src.len(),
                });
            }
            if out.len() != linear_len {
                return Err(PackError::LengthMismatch {
                    expected: linear_len,
                    actual: out.len(),
                });
            }
            let mut tile_buf = [0u8; 64];
            for ty in 0..tiles_y {
                let base_y = ty * 8;
                let rows_in_tile = (h - base_y).min(8);
                for tx in 0..tiles_x {
                    let tile_off = (ty * tiles_x + tx) * tile_bytes;
                    unpack_planar_tile_8x8_into(
                        &src[tile_off..tile_off + tile_bytes],
                        planes,
                        bit_order,
                        &mut tile_buf,
                    )?;
                    let dst_x = tx * 8;
                    for r in 0..rows_in_tile {
                        let dst_off = (base_y + r) * w + dst_x;
                        out[dst_off..dst_off + 8].copy_from_slice(&tile_buf[r * 8..(r + 1) * 8]);
                    }
                }
            }
            Ok(())
        }
        TileLayout::Morton(order) => {
            unswizzle_morton_into(src, width, height, bytes_per_pixel, order, out)
        }
    }
}

/// Tile a row-major linear 2D surface into `layout` in `out`.
///
/// For [`TileLayout::Planar8x8`], `bytes_per_pixel` must be `1` and out-of-range
/// palette indices are rejected via [`PackError::IndexOutOfRange`].
pub fn tile_surface_into(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
    layout: TileLayout,
    out: &mut [u8],
) -> Result<(), PackError> {
    match layout {
        TileLayout::Linear => {
            if bytes_per_pixel == 0 || width == 0 || height == 0 {
                return Err(PackError::InvalidLayout {
                    reason: "surface dimensions and bytes_per_pixel must be non-zero",
                });
            }
            let expected = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(bytes_per_pixel))
                .ok_or(PackError::InvalidLayout {
                    reason: "linear surface byte length overflow",
                })?;
            if src.len() != expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: src.len(),
                });
            }
            if out.len() != expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: out.len(),
                });
            }
            out.copy_from_slice(src);
            Ok(())
        }
        TileLayout::Chunky8x8 => tile_chunky_8x8_into(src, width, height, bytes_per_pixel, out),
        TileLayout::Planar8x8 { planes, bit_order } => {
            if bytes_per_pixel != 1 {
                return Err(PackError::InvalidLayout {
                    reason: "planar 8x8 surfaces require bytes_per_pixel == 1",
                });
            }
            if width == 0 || height == 0 || !width.is_multiple_of(8) {
                return Err(PackError::InvalidLayout {
                    reason: "planar 8x8 width must be a non-zero multiple of 8 and height non-zero",
                });
            }
            let w = width as usize;
            let h = height as usize;
            let tiles_x = w / 8;
            let tiles_y = h.div_ceil(8);
            let tile_bytes = planes.tile_bytes();
            let tiled_len = tiles_x
                .checked_mul(tiles_y)
                .and_then(|t| t.checked_mul(tile_bytes))
                .ok_or(PackError::InvalidLayout {
                    reason: "planar 8x8 tiled buffer length overflow",
                })?;
            let linear_len = w.checked_mul(h).ok_or(PackError::InvalidLayout {
                reason: "planar 8x8 linear buffer length overflow",
            })?;
            if src.len() != linear_len {
                return Err(PackError::LengthMismatch {
                    expected: linear_len,
                    actual: src.len(),
                });
            }
            if out.len() != tiled_len {
                return Err(PackError::LengthMismatch {
                    expected: tiled_len,
                    actual: out.len(),
                });
            }
            let max_index = planes.max_index();
            for (index, &value) in src.iter().enumerate() {
                if value > max_index {
                    return Err(PackError::IndexOutOfRange { index, value });
                }
            }
            let mut tile_buf = [0u8; 64];
            for ty in 0..tiles_y {
                let base_y = ty * 8;
                let rows_in_tile = (h - base_y).min(8);
                for tx in 0..tiles_x {
                    tile_buf.fill(0);
                    let src_x = tx * 8;
                    for r in 0..rows_in_tile {
                        let src_off = (base_y + r) * w + src_x;
                        tile_buf[r * 8..(r + 1) * 8].copy_from_slice(&src[src_off..src_off + 8]);
                    }
                    let tile_off = (ty * tiles_x + tx) * tile_bytes;
                    pack_planar_tile_8x8_into(
                        &tile_buf,
                        planes,
                        bit_order,
                        IndexPolicy::Reject,
                        &mut out[tile_off..tile_off + tile_bytes],
                    )?;
                }
            }
            Ok(())
        }
        TileLayout::Morton(order) => {
            swizzle_morton_into(src, width, height, bytes_per_pixel, order, out)
        }
    }
}

/// Unpack 4-bit palette indices directly into a caller-supplied output slice without allocation.
///
/// `out.len()` must be at most `packed.len() * 2`; typically `out.len() == packed.len() * 2`
/// (or `packed.len() * 2 - 1` for odd pixel counts).
pub fn unpack_4bpp_into(
    packed: &[u8],
    order: NibbleOrder,
    out: &mut [u8],
) -> Result<(), PackError> {
    let required_bytes = out.len().div_ceil(2);
    if packed.len() < required_bytes {
        return Err(PackError::LengthMismatch {
            expected: required_bytes,
            actual: packed.len(),
        });
    }
    let mut dst = 0;
    for &b in &packed[..required_bytes] {
        let (first, second) = match order {
            NibbleOrder::LowFirst => (b & 0x0f, b >> 4),
            NibbleOrder::HighFirst => (b >> 4, b & 0x0f),
        };
        out[dst] = first;
        dst += 1;
        if dst < out.len() {
            out[dst] = second;
            dst += 1;
        }
    }
    Ok(())
}

/// Pack 4-bit palette indices directly into a caller-supplied byte slice without allocation.
///
/// `out.len()` must equal `indices.len().div_ceil(2)`. For an odd number of input indices,
/// the trailing half-byte is padded with zero.
pub fn pack_4bpp_into(
    indices: &[u8],
    order: NibbleOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let expected_bytes = indices.len().div_ceil(2);
    if out.len() != expected_bytes {
        return Err(PackError::LengthMismatch {
            expected: expected_bytes,
            actual: out.len(),
        });
    }
    for (byte_idx, dst) in out.iter_mut().enumerate() {
        let i0 = byte_idx * 2;
        let raw0 = indices[i0];
        if policy == IndexPolicy::Reject && raw0 > 0x0f {
            return Err(PackError::IndexOutOfRange {
                index: i0,
                value: raw0,
            });
        }
        let n0 = raw0 & 0x0f;

        let n1 = if i0 + 1 < indices.len() {
            let raw1 = indices[i0 + 1];
            if policy == IndexPolicy::Reject && raw1 > 0x0f {
                return Err(PackError::IndexOutOfRange {
                    index: i0 + 1,
                    value: raw1,
                });
            }
            raw1 & 0x0f
        } else {
            0
        };

        *dst = match order {
            NibbleOrder::LowFirst => n0 | (n1 << 4),
            NibbleOrder::HighFirst => (n0 << 4) | n1,
        };
    }
    Ok(())
}

/// Unpack 1-bit-per-pixel data directly into `out` (`0` or `1` per pixel) without allocation.
pub fn unpack_1bpp_into(packed: &[u8], order: BitOrder, out: &mut [u8]) -> Result<(), PackError> {
    let required_bytes = out.len().div_ceil(8);
    if packed.len() < required_bytes {
        return Err(PackError::LengthMismatch {
            expected: required_bytes,
            actual: packed.len(),
        });
    }
    let mut dst = 0;
    for &b in &packed[..required_bytes] {
        for bit in 0..8 {
            if dst >= out.len() {
                break;
            }
            let shift = match order {
                BitOrder::LsbFirst => bit,
                BitOrder::MsbFirst => 7 - bit,
            };
            out[dst] = (b >> shift) & 1;
            dst += 1;
        }
    }
    Ok(())
}

/// Unpack 2-bit-per-pixel data directly into `out` (`0..=3` per pixel) without allocation.
pub fn unpack_2bpp_into(packed: &[u8], order: BitOrder, out: &mut [u8]) -> Result<(), PackError> {
    let required_bytes = out.len().div_ceil(4);
    if packed.len() < required_bytes {
        return Err(PackError::LengthMismatch {
            expected: required_bytes,
            actual: packed.len(),
        });
    }
    let mut dst = 0;
    for &b in &packed[..required_bytes] {
        for slot in 0..4 {
            if dst >= out.len() {
                break;
            }
            let shift = match order {
                BitOrder::LsbFirst => slot * 2,
                BitOrder::MsbFirst => (3 - slot) * 2,
            };
            out[dst] = (b >> shift) & 0x03;
            dst += 1;
        }
    }
    Ok(())
}

/// Pack 1-bit-per-pixel palette indices directly into `out` without allocation.
///
/// `out.len()` must equal `indices.len().div_ceil(8)`. Trailing bits in the
/// final byte are zero-padded when `indices.len()` is not a multiple of 8.
pub fn pack_1bpp_into(
    indices: &[u8],
    order: BitOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let expected_bytes = indices.len().div_ceil(8);
    if out.len() != expected_bytes {
        return Err(PackError::LengthMismatch {
            expected: expected_bytes,
            actual: out.len(),
        });
    }
    if policy == IndexPolicy::Reject {
        for (index, &value) in indices.iter().enumerate() {
            if value > 1 {
                return Err(PackError::IndexOutOfRange { index, value });
            }
        }
    }
    for (byte_idx, dst) in out.iter_mut().enumerate() {
        let base = byte_idx * 8;
        let mut byte = 0u8;
        for bit in 0..8 {
            if base + bit >= indices.len() {
                break;
            }
            let v = indices[base + bit] & 1;
            let shift = match order {
                BitOrder::LsbFirst => bit,
                BitOrder::MsbFirst => 7 - bit,
            };
            byte |= v << shift;
        }
        *dst = byte;
    }
    Ok(())
}

/// Pack 2-bit-per-pixel palette indices directly into `out` without allocation.
///
/// `out.len()` must equal `indices.len().div_ceil(4)`. Trailing 2-bit slots in
/// the final byte are zero-padded when `indices.len()` is not a multiple of 4.
pub fn pack_2bpp_into(
    indices: &[u8],
    order: BitOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let expected_bytes = indices.len().div_ceil(4);
    if out.len() != expected_bytes {
        return Err(PackError::LengthMismatch {
            expected: expected_bytes,
            actual: out.len(),
        });
    }
    if policy == IndexPolicy::Reject {
        for (index, &value) in indices.iter().enumerate() {
            if value > 0x03 {
                return Err(PackError::IndexOutOfRange { index, value });
            }
        }
    }
    for (byte_idx, dst) in out.iter_mut().enumerate() {
        let base = byte_idx * 4;
        let mut byte = 0u8;
        for slot in 0..4 {
            if base + slot >= indices.len() {
                break;
            }
            let v = indices[base + slot] & 0x03;
            let shift = match order {
                BitOrder::LsbFirst => slot * 2,
                BitOrder::MsbFirst => (3 - slot) * 2,
            };
            byte |= v << shift;
        }
        *dst = byte;
    }
    Ok(())
}

/// Extent of one dimension at a floor-halved mip level.
///
/// This is the DDS/GTF/GXT-style rule: each level shifts right and clamps to
/// one. Oversized level indices are total and therefore also produce one.
/// Formats that use ceil halving or declared per-level sizes must not use this
/// helper.
#[inline]
pub fn mip_extent(dimension: u32, level: u32) -> u32 {
    dimension.checked_shr(level).unwrap_or(0).max(1)
}

/// Append RGBA pixels selected by `indices` to an owner-provided output.
///
/// Palette storage and lookup policy remain with the format owner: the
/// callback can select a CLUT row, undo a platform-specific CLUT permutation,
/// or decode the owner's packed palette representation. This helper owns only
/// the common checked index-to-RGBA loop; output allocation and capacity policy
/// remain with the caller-provided vector.
pub fn apply_palette<E>(
    indices: impl IntoIterator<Item = usize>,
    out: &mut Vec<u8>,
    mut lookup: impl FnMut(usize) -> Result<[u8; 4], E>,
) -> Result<(), E> {
    for index in indices {
        let color = lookup(index)?;
        out.extend_from_slice(&color);
    }
    Ok(())
}

/// Alpha derivation policy for 15-bit `555` color words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alpha555Policy {
    /// Every pixel is fully opaque (`0xFF`).
    Opaque,
    /// Word `0x0000` is fully transparent (`0x00`); all other words are opaque (`0xFF`).
    ZeroIsTransparent,
    /// Bit 15 selects alpha: `1` is fully opaque (`0xFF`), `0` is fully transparent (`0x00`).
    TopBitAlpha,
}

/// Quantization rounding mode when encoding 8-bit channels into narrower bit widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ChannelRounding {
    /// Drop low bits (`v >> (8 - bits)`).
    #[default]
    Truncate,
    /// Round to the nearest representable `bits`-bit value.
    Nearest,
}

#[inline]
const fn quantize5(v: u8, rounding: ChannelRounding) -> u16 {
    match rounding {
        ChannelRounding::Truncate => (v >> 3) as u16,
        ChannelRounding::Nearest => (((v as u16) * 31) + 127) / 255,
    }
}

#[inline]
const fn quantize6(v: u8, rounding: ChannelRounding) -> u16 {
    match rounding {
        ChannelRounding::Truncate => (v >> 2) as u16,
        ChannelRounding::Nearest => (((v as u16) * 63) + 127) / 255,
    }
}

#[inline]
const fn quantize4(v: u8, rounding: ChannelRounding) -> u16 {
    match rounding {
        ChannelRounding::Truncate => (v >> 4) as u16,
        ChannelRounding::Nearest => (((v as u16) * 15) + 127) / 255,
    }
}

#[inline]
const fn expand5(v: u16) -> u8 {
    (((v << 3) | (v >> 2)) & 0xff) as u8
}

#[inline]
const fn expand6(v: u16) -> u8 {
    (((v << 2) | (v >> 4)) & 0xff) as u8
}

#[inline]
const fn expand4(v: u16) -> u8 {
    (((v << 4) | v) & 0xff) as u8
}

/// Unified 16-bit packed pixel format descriptor using strict MSB-to-LSB channel naming.
///
/// Each variant explicitly documents its `[hi..lo]` bit ranges within the 16-bit word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pixel16Format {
    /// `R[15..11] G[10..5] B[4..0]` (opaque).
    Rgb565,
    /// `B[15..11] G[10..5] R[4..0]` (opaque).
    Bgr565,
    /// `A[15] B[14..10] G[9..5] R[4..0]`.
    Bgr555(Alpha555Policy),
    /// `A[15] R[14..10] G[9..5] B[4..0]`.
    Rgb555(Alpha555Policy),
    /// `R[15..11] G[10..6] B[5..1] A[0]`.
    Rgba5551,
    /// `R[15..12] G[11..8] B[7..4] A[3..0]`.
    Rgba4444,
    /// `A[15..12] R[11..8] G[7..4] B[3..0]`.
    Argb4444,
    /// `A[15..12] B[11..8] G[7..4] R[3..0]`.
    Abgr4444,
    /// `B[15..12] G[11..8] R[7..4] A[3..0]`.
    Bgra4444,
    /// `0[15..12] R[11..8] G[7..4] B[3..0]` (opaque).
    Rgb444,
    /// `0[15..12] B[11..8] G[7..4] R[3..0]` (opaque).
    Bgr444,
}

impl Pixel16Format {
    /// Decode a single 16-bit packed pixel word into RGBA8888.
    #[must_use]
    pub const fn decode(self, word: u16) -> [u8; 4] {
        match self {
            Self::Rgb565 => [
                expand5((word >> 11) & 0x1f),
                expand6((word >> 5) & 0x3f),
                expand5(word & 0x1f),
                255,
            ],
            Self::Bgr565 => [
                expand5(word & 0x1f),
                expand6((word >> 5) & 0x3f),
                expand5((word >> 11) & 0x1f),
                255,
            ],
            Self::Bgr555(alpha) => {
                let a = match alpha {
                    Alpha555Policy::Opaque => 255,
                    Alpha555Policy::ZeroIsTransparent => {
                        if word == 0 {
                            0
                        } else {
                            255
                        }
                    }
                    Alpha555Policy::TopBitAlpha => {
                        if (word & 0x8000) != 0 {
                            255
                        } else {
                            0
                        }
                    }
                };
                [
                    expand5(word & 0x1f),
                    expand5((word >> 5) & 0x1f),
                    expand5((word >> 10) & 0x1f),
                    a,
                ]
            }
            Self::Rgb555(alpha) => {
                let a = match alpha {
                    Alpha555Policy::Opaque => 255,
                    Alpha555Policy::ZeroIsTransparent => {
                        if word == 0 {
                            0
                        } else {
                            255
                        }
                    }
                    Alpha555Policy::TopBitAlpha => {
                        if (word & 0x8000) != 0 {
                            255
                        } else {
                            0
                        }
                    }
                };
                [
                    expand5((word >> 10) & 0x1f),
                    expand5((word >> 5) & 0x1f),
                    expand5(word & 0x1f),
                    a,
                ]
            }
            Self::Rgba5551 => [
                expand5((word >> 11) & 0x1f),
                expand5((word >> 6) & 0x1f),
                expand5((word >> 1) & 0x1f),
                if (word & 1) != 0 { 255 } else { 0 },
            ],
            Self::Rgba4444 => [
                expand4((word >> 12) & 0xf),
                expand4((word >> 8) & 0xf),
                expand4((word >> 4) & 0xf),
                expand4(word & 0xf),
            ],
            Self::Argb4444 => [
                expand4((word >> 8) & 0xf),
                expand4((word >> 4) & 0xf),
                expand4(word & 0xf),
                expand4((word >> 12) & 0xf),
            ],
            Self::Abgr4444 => [
                expand4(word & 0xf),
                expand4((word >> 4) & 0xf),
                expand4((word >> 8) & 0xf),
                expand4((word >> 12) & 0xf),
            ],
            Self::Bgra4444 => [
                expand4((word >> 4) & 0xf),
                expand4((word >> 8) & 0xf),
                expand4((word >> 12) & 0xf),
                expand4(word & 0xf),
            ],
            Self::Rgb444 => [
                expand4((word >> 8) & 0xf),
                expand4((word >> 4) & 0xf),
                expand4(word & 0xf),
                255,
            ],
            Self::Bgr444 => [
                expand4(word & 0xf),
                expand4((word >> 4) & 0xf),
                expand4((word >> 8) & 0xf),
                255,
            ],
        }
    }

    /// Encode an RGBA8888 pixel into a single 16-bit packed pixel word using `rounding`.
    #[must_use]
    pub const fn encode(self, rgba: [u8; 4], rounding: ChannelRounding) -> u16 {
        let [r, g, b, a] = rgba;
        match self {
            Self::Rgb565 => {
                (quantize5(r, rounding) << 11)
                    | (quantize6(g, rounding) << 5)
                    | quantize5(b, rounding)
            }
            Self::Bgr565 => {
                quantize5(r, rounding)
                    | (quantize6(g, rounding) << 5)
                    | (quantize5(b, rounding) << 11)
            }
            Self::Bgr555(alpha) => {
                let rgb = quantize5(r, rounding)
                    | (quantize5(g, rounding) << 5)
                    | (quantize5(b, rounding) << 10);
                match alpha {
                    Alpha555Policy::Opaque => rgb,
                    Alpha555Policy::TopBitAlpha => {
                        if a >= 0x80 {
                            rgb | 0x8000
                        } else {
                            rgb
                        }
                    }
                    Alpha555Policy::ZeroIsTransparent => {
                        if a < 0x80 {
                            0
                        } else {
                            rgb
                        }
                    }
                }
            }
            Self::Rgb555(alpha) => {
                let rgb = (quantize5(r, rounding) << 10)
                    | (quantize5(g, rounding) << 5)
                    | quantize5(b, rounding);
                match alpha {
                    Alpha555Policy::Opaque => rgb,
                    Alpha555Policy::TopBitAlpha => {
                        if a >= 0x80 {
                            rgb | 0x8000
                        } else {
                            rgb
                        }
                    }
                    Alpha555Policy::ZeroIsTransparent => {
                        if a < 0x80 {
                            0
                        } else {
                            rgb
                        }
                    }
                }
            }
            Self::Rgba5551 => {
                (quantize5(r, rounding) << 11)
                    | (quantize5(g, rounding) << 6)
                    | (quantize5(b, rounding) << 1)
                    | if a >= 0x80 { 1 } else { 0 }
            }
            Self::Rgba4444 => {
                (quantize4(r, rounding) << 12)
                    | (quantize4(g, rounding) << 8)
                    | (quantize4(b, rounding) << 4)
                    | quantize4(a, rounding)
            }
            Self::Argb4444 => {
                (quantize4(a, rounding) << 12)
                    | (quantize4(r, rounding) << 8)
                    | (quantize4(g, rounding) << 4)
                    | quantize4(b, rounding)
            }
            Self::Abgr4444 => {
                quantize4(r, rounding)
                    | (quantize4(g, rounding) << 4)
                    | (quantize4(b, rounding) << 8)
                    | (quantize4(a, rounding) << 12)
            }
            Self::Bgra4444 => {
                (quantize4(b, rounding) << 12)
                    | (quantize4(g, rounding) << 8)
                    | (quantize4(r, rounding) << 4)
                    | quantize4(a, rounding)
            }
            Self::Rgb444 => {
                (quantize4(r, rounding) << 8)
                    | (quantize4(g, rounding) << 4)
                    | quantize4(b, rounding)
            }
            Self::Bgr444 => {
                quantize4(r, rounding)
                    | (quantize4(g, rounding) << 4)
                    | (quantize4(b, rounding) << 8)
            }
        }
    }

    /// Decode 16-bit packed pixel words into a caller-supplied RGBA8888 buffer without allocation.
    ///
    /// `bytes.len()` must be even, and `out.len()` must equal `(bytes.len() / 2) * 4`.
    pub fn decode_words_into(
        self,
        bytes: &[u8],
        endian: formatkit_core::Endian,
        out: &mut [u8],
    ) -> Result<(), PackError> {
        if !bytes.len().is_multiple_of(2) {
            return Err(PackError::LengthMismatch {
                expected: bytes.len() + 1,
                actual: bytes.len(),
            });
        }
        let expected_out = (bytes.len() / 2).saturating_mul(4);
        if out.len() != expected_out {
            return Err(PackError::LengthMismatch {
                expected: expected_out,
                actual: out.len(),
            });
        }
        for (src, dst) in bytes.chunks_exact(2).zip(out.chunks_exact_mut(4)) {
            let word = match endian {
                formatkit_core::Endian::Little => u16::from_le_bytes([src[0], src[1]]),
                formatkit_core::Endian::Big => u16::from_be_bytes([src[0], src[1]]),
            };
            dst.copy_from_slice(&self.decode(word));
        }
        Ok(())
    }

    /// Encode RGBA8888 pixels into 16-bit packed pixel words in `out` without allocation.
    ///
    /// `rgba.len()` must be a multiple of `4`, and `out.len()` must equal `(rgba.len() / 4) * 2`.
    pub fn encode_words_into(
        self,
        rgba: &[u8],
        endian: formatkit_core::Endian,
        rounding: ChannelRounding,
        out: &mut [u8],
    ) -> Result<(), PackError> {
        if !rgba.len().is_multiple_of(4) {
            return Err(PackError::LengthMismatch {
                expected: rgba.len() + (4 - rgba.len() % 4),
                actual: rgba.len(),
            });
        }
        let expected_out = (rgba.len() / 4).saturating_mul(2);
        if out.len() != expected_out {
            return Err(PackError::LengthMismatch {
                expected: expected_out,
                actual: out.len(),
            });
        }
        for (src, dst) in rgba.chunks_exact(4).zip(out.chunks_exact_mut(2)) {
            let word = self.encode([src[0], src[1], src[2], src[3]], rounding);
            let raw = match endian {
                formatkit_core::Endian::Little => word.to_le_bytes(),
                formatkit_core::Endian::Big => word.to_be_bytes(),
            };
            dst.copy_from_slice(&raw);
        }
        Ok(())
    }
}

/// Decode a single 16-bit packed pixel word into RGBA8888 according to `format`.
#[must_use]
pub const fn decode_pixel16(word: u16, format: Pixel16Format) -> [u8; 4] {
    format.decode(word)
}

/// Encode an RGBA8888 pixel into a single 16-bit packed pixel word according to `format` and `rounding`.
#[must_use]
pub const fn encode_pixel16(
    rgba: [u8; 4],
    format: Pixel16Format,
    rounding: ChannelRounding,
) -> u16 {
    format.encode(rgba, rounding)
}

/// Decode 16-bit packed pixel words into a caller-supplied RGBA8888 buffer without allocation.
pub fn decode_pixel16_words_into(
    bytes: &[u8],
    endian: formatkit_core::Endian,
    format: Pixel16Format,
    out: &mut [u8],
) -> Result<(), PackError> {
    format.decode_words_into(bytes, endian, out)
}

/// Encode RGBA8888 pixels into 16-bit packed pixel words in `out` without allocation.
pub fn encode_pixel16_words_into(
    rgba: &[u8],
    endian: formatkit_core::Endian,
    format: Pixel16Format,
    rounding: ChannelRounding,
    out: &mut [u8],
) -> Result<(), PackError> {
    format.encode_words_into(rgba, endian, rounding, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_mip_extent_is_total_and_distinct_from_ceil_halving() {
        assert_eq!(mip_extent(0, 0), 1);
        assert_eq!(mip_extent(1, 0), 1);
        assert_eq!(mip_extent(4, 0), 4);
        assert_eq!(mip_extent(4, 1), 2);
        assert_eq!(mip_extent(4, 2), 1);
        assert_eq!(mip_extent(4, 3), 1);
        assert_eq!(mip_extent(3, 1), 1, "ceil-halving would be 2");
        assert_eq!(mip_extent(u32::MAX, 31), 1);
        assert_eq!(mip_extent(u32::MAX, 32), 1);
        assert_eq!(mip_extent(u32::MAX, u32::MAX), 1);
    }

    #[test]
    fn pack_error_converts_cleanly_to_core_error() {
        let e: formatkit_core::Error = PackError::LimitExceeded {
            requested: 100,
            limit: 64,
        }
        .into();
        assert!(matches!(
            e,
            formatkit_core::Error::ResourceLimit {
                requested: 100,
                limit: 64,
                ..
            }
        ));

        let e: formatkit_core::Error = PackError::IndexOutOfRange {
            index: 3,
            value: 19,
        }
        .into();
        assert!(matches!(
            e,
            formatkit_core::Error::InvalidField { value: 19, .. }
        ));
    }

    #[test]
    fn packed_depth_round_trips_all_variants() {
        for depth in [
            PackedDepth::Bpp1(BitOrder::MsbFirst),
            PackedDepth::Bpp1(BitOrder::LsbFirst),
            PackedDepth::Bpp2(BitOrder::MsbFirst),
            PackedDepth::Bpp2(BitOrder::LsbFirst),
            PackedDepth::Bpp4(NibbleOrder::LowFirst),
            PackedDepth::Bpp4(NibbleOrder::HighFirst),
            PackedDepth::Bpp8,
        ] {
            let max = match depth {
                PackedDepth::Bpp1(_) => 1u8,
                PackedDepth::Bpp2(_) => 3,
                PackedDepth::Bpp4(_) => 15,
                PackedDepth::Bpp8 => 255,
            };
            let pixels: Vec<u8> = (0..13u8)
                .map(|i| i % (max.saturating_add(1).max(1)))
                .collect();
            let mut packed = vec![0u8; depth.packed_len(pixels.len())];
            depth
                .pack_into(&pixels, IndexPolicy::Reject, &mut packed)
                .unwrap();
            let mut unpacked = vec![0u8; pixels.len()];
            depth.unpack_into(&packed, &mut unpacked).unwrap();
            assert_eq!(unpacked, pixels);
        }
    }

    #[test]
    fn tile_surface_round_trips_all_layouts() {
        let linear: Vec<u8> = (0..16 * 10).map(|i| (i % 4) as u8).collect();
        for layout in [
            TileLayout::Linear,
            TileLayout::Chunky8x8,
            TileLayout::Planar8x8 {
                planes: PlanarPlanes::Two,
                bit_order: BitOrder::MsbFirst,
            },
            TileLayout::Planar8x8 {
                planes: PlanarPlanes::Four,
                bit_order: BitOrder::LsbFirst,
            },
        ] {
            let tiled_len = match layout {
                TileLayout::Linear => 16 * 10,
                TileLayout::Chunky8x8 => 2 * 2 * 64,
                TileLayout::Planar8x8 { planes, .. } => 2 * 2 * planes.tile_bytes(),
                TileLayout::Morton(_) => unreachable!(),
            };
            let mut tiled = vec![0u8; tiled_len];
            tile_surface_into(&linear, 16, 10, 1, layout, &mut tiled).unwrap();
            let mut untiled = vec![0u8; linear.len()];
            untile_surface_into(&tiled, 16, 10, 1, layout, &mut untiled).unwrap();
            assert_eq!(untiled, linear);
        }

        // Morton requires power-of-two shorter side dividing longer side.
        let morton_linear: Vec<u8> = (0..8 * 4 * 2).map(|i| i as u8).collect();
        let mut swizzled = vec![0u8; morton_linear.len()];
        tile_surface_into(
            &morton_linear,
            8,
            4,
            2,
            TileLayout::Morton(MortonAxisOrder::XFirst),
            &mut swizzled,
        )
        .unwrap();
        let mut unswizzled = vec![0u8; morton_linear.len()];
        untile_surface_into(
            &swizzled,
            8,
            4,
            2,
            TileLayout::Morton(MortonAxisOrder::XFirst),
            &mut unswizzled,
        )
        .unwrap();
        assert_eq!(unswizzled, morton_linear);
    }

    #[test]
    fn palette_application_uses_caller_output_and_reports_the_bad_index() {
        let palette = [[1, 2, 3, 4], [5, 6, 7, 8]];
        let mut rgba = Vec::with_capacity(12);
        apply_palette([1, 0, 1], &mut rgba, |index| {
            palette.get(index).copied().ok_or(index)
        })
        .unwrap();
        assert_eq!(rgba, [5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);

        let before = rgba.len();
        let error = apply_palette([0, 2], &mut rgba, |index| {
            palette.get(index).copied().ok_or(index)
        })
        .unwrap_err();
        assert_eq!(error, 2);
        assert_eq!(rgba.len(), before + 4);
    }

    #[test]
    fn unpack_and_pack_4bpp_low_and_high_first() {
        let mut pixels = [0u8; 4];
        unpack_4bpp_into(&[0x21, 0x8F], NibbleOrder::LowFirst, &mut pixels).unwrap();
        assert_eq!(pixels, [1, 2, 0xF, 8]);

        let mut repacked = [0u8; 2];
        pack_4bpp_into(
            &pixels,
            NibbleOrder::LowFirst,
            IndexPolicy::Reject,
            &mut repacked,
        )
        .unwrap();
        assert_eq!(repacked, [0x21, 0x8F]);

        unpack_4bpp_into(&[0x21, 0x8F], NibbleOrder::HighFirst, &mut pixels).unwrap();
        assert_eq!(pixels, [2, 1, 8, 0xF]);
        pack_4bpp_into(
            &pixels,
            NibbleOrder::HighFirst,
            IndexPolicy::Reject,
            &mut repacked,
        )
        .unwrap();
        assert_eq!(repacked, [0x21, 0x8F]);
    }

    #[test]
    fn pack_4bpp_policies_and_odd_lengths() {
        let mut out = [0u8; 2];
        assert_eq!(
            pack_4bpp_into(
                &[1, 16, 3],
                NibbleOrder::LowFirst,
                IndexPolicy::Reject,
                &mut out
            ),
            Err(PackError::IndexOutOfRange {
                index: 1,
                value: 16
            })
        );
        pack_4bpp_into(
            &[1, 0x12, 3],
            NibbleOrder::LowFirst,
            IndexPolicy::Mask,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, [0x21, 0x03]);

        let mut odd_px = [0u8; 3];
        unpack_4bpp_into(&out, NibbleOrder::LowFirst, &mut odd_px).unwrap();
        assert_eq!(odd_px, [1, 2, 3]);

        let mut too_small = [0u8; 1];
        assert_eq!(
            pack_4bpp_into(
                &[1, 2, 3],
                NibbleOrder::LowFirst,
                IndexPolicy::Mask,
                &mut too_small
            ),
            Err(PackError::LengthMismatch {
                expected: 2,
                actual: 1
            })
        );
        assert_eq!(
            unpack_4bpp_into(&[0x21], NibbleOrder::LowFirst, &mut odd_px),
            Err(PackError::LengthMismatch {
                expected: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn unpack_1bpp_and_2bpp_lsb_and_msb_first() {
        let mut p1 = [0u8; 8];
        unpack_1bpp_into(&[0b1011_0010], BitOrder::MsbFirst, &mut p1).unwrap();
        assert_eq!(p1, [1, 0, 1, 1, 0, 0, 1, 0]);
        unpack_1bpp_into(&[0b1011_0010], BitOrder::LsbFirst, &mut p1).unwrap();
        assert_eq!(p1, [0, 1, 0, 0, 1, 1, 0, 1]);

        let mut p2 = [0u8; 4];
        unpack_2bpp_into(&[0b11_10_01_00], BitOrder::MsbFirst, &mut p2).unwrap();
        assert_eq!(p2, [3, 2, 1, 0]);
        unpack_2bpp_into(&[0b11_10_01_00], BitOrder::LsbFirst, &mut p2).unwrap();
        assert_eq!(p2, [0, 1, 2, 3]);
    }

    #[test]
    fn pack_1bpp_and_2bpp_round_trip_and_validate() {
        let idx1 = [1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0];
        for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
            let mut packed = [0u8; 2];
            pack_1bpp_into(&idx1, order, IndexPolicy::Reject, &mut packed).unwrap();
            let mut unpacked = [0u8; 11];
            unpack_1bpp_into(&packed, order, &mut unpacked).unwrap();
            assert_eq!(unpacked, idx1);
        }
        let mut out1 = [0xAAu8; 1];
        assert_eq!(
            pack_1bpp_into(&[0, 2], BitOrder::MsbFirst, IndexPolicy::Reject, &mut out1),
            Err(PackError::IndexOutOfRange { index: 1, value: 2 })
        );
        assert_eq!(out1, [0xAA]);
        pack_1bpp_into(&[0, 3], BitOrder::MsbFirst, IndexPolicy::Mask, &mut out1).unwrap();
        assert_eq!(out1, [0b0100_0000]);

        let idx2 = [3, 2, 1, 0, 2, 3];
        for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
            let mut packed = [0u8; 2];
            pack_2bpp_into(&idx2, order, IndexPolicy::Reject, &mut packed).unwrap();
            let mut unpacked = [0u8; 6];
            unpack_2bpp_into(&packed, order, &mut unpacked).unwrap();
            assert_eq!(unpacked, idx2);
        }
        let mut out2 = [0xAAu8; 1];
        assert_eq!(
            pack_2bpp_into(&[1, 4], BitOrder::LsbFirst, IndexPolicy::Reject, &mut out2),
            Err(PackError::IndexOutOfRange { index: 1, value: 4 })
        );
        assert_eq!(out2, [0xAA]);
        pack_2bpp_into(&[1, 6], BitOrder::LsbFirst, IndexPolicy::Mask, &mut out2).unwrap();
        assert_eq!(out2, [0b00_00_10_01]);
    }

    #[test]
    fn pixel16_format_all_variants_bit_positions_rounding_and_round_trips() {
        // Pure red channel check for every MSB-to-LSB variant.
        assert_eq!(Pixel16Format::Rgb565.decode(0xF800), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Bgr565.decode(0x001F), [255, 0, 0, 255]);
        assert_eq!(
            Pixel16Format::Bgr555(Alpha555Policy::Opaque).decode(0x001F),
            [255, 0, 0, 255]
        );
        assert_eq!(
            Pixel16Format::Rgb555(Alpha555Policy::Opaque).decode(0x7C00),
            [255, 0, 0, 255]
        );
        assert_eq!(Pixel16Format::Rgba5551.decode(0xF801), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Rgba5551.decode(0xF800), [255, 0, 0, 0]);
        assert_eq!(
            Pixel16Format::Rgb555(Alpha555Policy::TopBitAlpha).decode(0xFC00),
            [255, 0, 0, 255]
        );
        assert_eq!(
            Pixel16Format::Bgr555(Alpha555Policy::TopBitAlpha).decode(0x801F),
            [255, 0, 0, 255]
        );
        assert_eq!(Pixel16Format::Rgba4444.decode(0xF00F), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Argb4444.decode(0xFF00), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Abgr4444.decode(0xF00F), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Bgra4444.decode(0x00FF), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Rgb444.decode(0x0F00), [255, 0, 0, 255]);
        assert_eq!(Pixel16Format::Bgr444.decode(0x000F), [255, 0, 0, 255]);

        // ChannelRounding::Truncate vs Nearest.
        assert_eq!(
            Pixel16Format::Rgb444.encode([0x0F, 0x00, 0x00, 0xFF], ChannelRounding::Truncate),
            0x0000
        );
        assert_eq!(
            Pixel16Format::Rgb444.encode([0x0F, 0x00, 0x00, 0xFF], ChannelRounding::Nearest),
            0x0100
        );
        assert_eq!(
            Pixel16Format::Rgb565.encode([0x07, 0x03, 0x07, 0xFF], ChannelRounding::Truncate),
            0x0000
        );
        assert_eq!(
            Pixel16Format::Rgb565.encode([0x07, 0x03, 0x07, 0xFF], ChannelRounding::Nearest),
            (1 << 11) | (1 << 5) | 1
        );

        let all_formats = [
            Pixel16Format::Rgb565,
            Pixel16Format::Bgr565,
            Pixel16Format::Bgr555(Alpha555Policy::TopBitAlpha),
            Pixel16Format::Rgb555(Alpha555Policy::TopBitAlpha),
            Pixel16Format::Rgba5551,
            Pixel16Format::Rgba4444,
            Pixel16Format::Argb4444,
            Pixel16Format::Abgr4444,
            Pixel16Format::Bgra4444,
        ];
        for fmt in all_formats {
            for rounding in [ChannelRounding::Truncate, ChannelRounding::Nearest] {
                for word in [0x0000u16, 0x001F, 0x07E0, 0xF800, 0x8421, 0x1234, 0xFFFF] {
                    assert_eq!(fmt.encode(fmt.decode(word), rounding), word);
                }
            }
        }

        // Batch word helpers in both endiannesses.
        let src = [0x23u8, 0x01, 0xF0, 0x0F];
        let mut rgba = [0u8; 8];
        let mut out = [0u8; 4];
        for endian in [formatkit_core::Endian::Little, formatkit_core::Endian::Big] {
            Pixel16Format::Argb4444
                .decode_words_into(&src, endian, &mut rgba)
                .unwrap();
            Pixel16Format::Argb4444
                .encode_words_into(&rgba, endian, ChannelRounding::default(), &mut out)
                .unwrap();
            assert_eq!(out, src);
        }
    }
}
