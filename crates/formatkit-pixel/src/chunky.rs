//! Chunky 8×8 tiled surface packing and unpacking.
//!
//! Each tile stores 8 rows of 8 pixels in row-major order, and tiles themselves
//! are arranged in row-major order across the surface (`tiles_x = width / 8`,
//! `tiles_y = height.div_ceil(8)`).
//!
//! When `height` is not a multiple of 8, the final tile row still occupies full
//! 8×8 tiles in the tiled buffer (`tiles_x * tiles_y * 64 * bytes_per_pixel`
//! bytes, or `tiles_x * tiles_y * 32` bytes for 4bpp). Rows beyond `height` are
//! ignored when untiling and zero-filled when tiling.

use crate::prelude::*;
use crate::{pack_4bpp_into, unpack_4bpp_into, IndexPolicy, NibbleOrder, PackError};

fn validate_chunky_geometry(
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
) -> Result<(usize, usize, usize, usize), PackError> {
    if bytes_per_pixel == 0 {
        return Err(PackError::InvalidLayout {
            reason: "bytes_per_pixel must be non-zero",
        });
    }
    if width == 0 || height == 0 {
        return Err(PackError::InvalidLayout {
            reason: "chunky 8x8 dimensions must be non-zero",
        });
    }
    if !width.is_multiple_of(8) {
        return Err(PackError::InvalidLayout {
            reason: "chunky 8x8 width must be a multiple of 8",
        });
    }
    let w = width as usize;
    let h = height as usize;
    let tiles_x = w / 8;
    let tiles_y = h.div_ceil(8);
    let linear_len = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(bytes_per_pixel))
        .ok_or(PackError::InvalidLayout {
            reason: "chunky 8x8 linear buffer length overflow",
        })?;
    let tiled_len = tiles_x
        .checked_mul(tiles_y)
        .and_then(|t| t.checked_mul(64))
        .and_then(|px| px.checked_mul(bytes_per_pixel))
        .ok_or(PackError::InvalidLayout {
            reason: "chunky 8x8 tiled buffer length overflow",
        })?;
    Ok((tiles_x, tiles_y, linear_len, tiled_len))
}

/// Untile a chunky 8×8 tiled surface into a row-major linear buffer without allocation.
///
/// `width` must be a non-zero multiple of 8 and `height` must be non-zero.
/// `src.len()` must equal `(width / 8) * height.div_ceil(8) * 64 * bytes_per_pixel`,
/// and `out.len()` must equal `width * height * bytes_per_pixel`.
/// When `height % 8 != 0`, rows beyond `height` in the final tile row are ignored.
pub fn untile_chunky_8x8_into(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
    out: &mut [u8],
) -> Result<(), PackError> {
    let (tiles_x, tiles_y, linear_len, tiled_len) =
        validate_chunky_geometry(width, height, bytes_per_pixel)?;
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

    let w = width as usize;
    let h = height as usize;
    let tile_row_bytes = 8 * bytes_per_pixel;
    let tile_bytes = 64 * bytes_per_pixel;
    let linear_row_bytes = w * bytes_per_pixel;

    for ty in 0..tiles_y {
        let base_y = ty * 8;
        let rows_in_tile = (h - base_y).min(8);
        for tx in 0..tiles_x {
            let tile_base = (ty * tiles_x + tx) * tile_bytes;
            let dst_x_off = tx * tile_row_bytes;
            for r in 0..rows_in_tile {
                let src_off = tile_base + r * tile_row_bytes;
                let dst_off = (base_y + r) * linear_row_bytes + dst_x_off;
                out[dst_off..dst_off + tile_row_bytes]
                    .copy_from_slice(&src[src_off..src_off + tile_row_bytes]);
            }
        }
    }
    Ok(())
}

/// Tile a row-major linear surface into chunky 8×8 tile order without allocation.
///
/// `width` must be a non-zero multiple of 8 and `height` must be non-zero.
/// `src.len()` must equal `width * height * bytes_per_pixel`, and `out.len()`
/// must equal `(width / 8) * height.div_ceil(8) * 64 * bytes_per_pixel`.
/// When `height % 8 != 0`, trailing rows beyond `height` in the final tile row
/// are zero-filled.
pub fn tile_chunky_8x8_into(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
    out: &mut [u8],
) -> Result<(), PackError> {
    let (tiles_x, tiles_y, linear_len, tiled_len) =
        validate_chunky_geometry(width, height, bytes_per_pixel)?;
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

    let w = width as usize;
    let h = height as usize;
    let tile_row_bytes = 8 * bytes_per_pixel;
    let tile_bytes = 64 * bytes_per_pixel;
    let linear_row_bytes = w * bytes_per_pixel;

    for ty in 0..tiles_y {
        let base_y = ty * 8;
        let rows_in_tile = (h - base_y).min(8);
        for tx in 0..tiles_x {
            let tile_base = (ty * tiles_x + tx) * tile_bytes;
            let src_x_off = tx * tile_row_bytes;
            for r in 0..rows_in_tile {
                let src_off = (base_y + r) * linear_row_bytes + src_x_off;
                let dst_off = tile_base + r * tile_row_bytes;
                out[dst_off..dst_off + tile_row_bytes]
                    .copy_from_slice(&src[src_off..src_off + tile_row_bytes]);
            }
            if rows_in_tile < 8 {
                let pad_start = tile_base + rows_in_tile * tile_row_bytes;
                let pad_end = tile_base + tile_bytes;
                out[pad_start..pad_end].fill(0);
            }
        }
    }
    Ok(())
}

/// Allocating wrapper around [`untile_chunky_8x8_into`].
pub fn untile_chunky_8x8(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
) -> Result<Vec<u8>, PackError> {
    let (_, _, linear_len, tiled_len) = validate_chunky_geometry(width, height, bytes_per_pixel)?;
    if src.len() != tiled_len {
        return Err(PackError::LengthMismatch {
            expected: tiled_len,
            actual: src.len(),
        });
    }
    let mut out = vec![0u8; linear_len];
    untile_chunky_8x8_into(src, width, height, bytes_per_pixel, &mut out)?;
    Ok(out)
}

/// Allocating wrapper around [`tile_chunky_8x8_into`].
pub fn tile_chunky_8x8(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
) -> Result<Vec<u8>, PackError> {
    let (_, _, linear_len, tiled_len) = validate_chunky_geometry(width, height, bytes_per_pixel)?;
    if src.len() != linear_len {
        return Err(PackError::LengthMismatch {
            expected: linear_len,
            actual: src.len(),
        });
    }
    let mut out = vec![0u8; tiled_len];
    tile_chunky_8x8_into(src, width, height, bytes_per_pixel, &mut out)?;
    Ok(out)
}

/// Untile a packed 4bpp chunky 8×8 tiled surface into unpacked row-major indices (`0..=15`)
/// without allocation.
///
/// Each 8×8 tile occupies 32 packed bytes (4 bytes per 8-pixel row). `src.len()`
/// must equal `(width / 8) * height.div_ceil(8) * 32`, and `out.len()` must equal
/// `width * height`.
pub fn untile_chunky_4bpp_8x8_into(
    src: &[u8],
    width: u32,
    height: u32,
    order: NibbleOrder,
    out: &mut [u8],
) -> Result<(), PackError> {
    let (tiles_x, tiles_y, linear_len, _) = validate_chunky_geometry(width, height, 1)?;
    let tiled_len = tiles_x
        .checked_mul(tiles_y)
        .and_then(|t| t.checked_mul(32))
        .ok_or(PackError::InvalidLayout {
            reason: "chunky 4bpp 8x8 tiled buffer length overflow",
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

    let w = width as usize;
    let h = height as usize;
    for ty in 0..tiles_y {
        let base_y = ty * 8;
        let rows_in_tile = (h - base_y).min(8);
        for tx in 0..tiles_x {
            let tile_base = (ty * tiles_x + tx) * 32;
            let dst_x = tx * 8;
            for r in 0..rows_in_tile {
                let row_src = &src[tile_base + r * 4..tile_base + (r + 1) * 4];
                let dst_off = (base_y + r) * w + dst_x;
                unpack_4bpp_into(row_src, order, &mut out[dst_off..dst_off + 8])?;
            }
        }
    }
    Ok(())
}

/// Tile unpacked row-major 4bpp palette indices (`0..=15`) into packed 4bpp chunky
/// 8×8 tile order without allocation.
///
/// `src.len()` must equal `width * height`, and `out.len()` must equal
/// `(width / 8) * height.div_ceil(8) * 32`. When `height % 8 != 0`, trailing rows
/// beyond `height` in the final tile row are zero-filled.
pub fn tile_chunky_4bpp_8x8_into(
    src: &[u8],
    width: u32,
    height: u32,
    order: NibbleOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let (tiles_x, tiles_y, linear_len, _) = validate_chunky_geometry(width, height, 1)?;
    let tiled_len = tiles_x
        .checked_mul(tiles_y)
        .and_then(|t| t.checked_mul(32))
        .ok_or(PackError::InvalidLayout {
            reason: "chunky 4bpp 8x8 tiled buffer length overflow",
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

    let w = width as usize;
    let h = height as usize;
    for ty in 0..tiles_y {
        let base_y = ty * 8;
        let rows_in_tile = (h - base_y).min(8);
        for tx in 0..tiles_x {
            let tile_base = (ty * tiles_x + tx) * 32;
            let src_x = tx * 8;
            for r in 0..rows_in_tile {
                let src_off = (base_y + r) * w + src_x;
                let dst_off = tile_base + r * 4;
                if let Err(err) = pack_4bpp_into(
                    &src[src_off..src_off + 8],
                    order,
                    policy,
                    &mut out[dst_off..dst_off + 4],
                ) {
                    return Err(match err {
                        PackError::IndexOutOfRange { index, value } => PackError::IndexOutOfRange {
                            index: src_off + index,
                            value,
                        },
                        other => other,
                    });
                }
            }
            if rows_in_tile < 8 {
                let pad_start = tile_base + rows_in_tile * 4;
                out[pad_start..tile_base + 32].fill(0);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunky_8x8_round_trips_full_and_short_heights() {
        for (w, h, bpp) in [(8u32, 8u32, 1usize), (16, 16, 2), (16, 10, 1), (24, 5, 4)] {
            let linear: Vec<u8> = (0..(w as usize) * (h as usize) * bpp)
                .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
                .collect();
            let tiled = tile_chunky_8x8(&linear, w, h, bpp).unwrap();
            let expected_tiled = ((w as usize) / 8) * (h as usize).div_ceil(8) * 64 * bpp;
            assert_eq!(tiled.len(), expected_tiled);
            let untiled = untile_chunky_8x8(&tiled, w, h, bpp).unwrap();
            assert_eq!(untiled, linear);
        }
    }

    #[test]
    fn chunky_4bpp_8x8_round_trips_both_nibble_orders_and_short_height() {
        let w = 16u32;
        let h = 11u32;
        let indices: Vec<u8> = (0..(w as usize) * (h as usize))
            .map(|i| (i % 16) as u8)
            .collect();
        for order in [NibbleOrder::LowFirst, NibbleOrder::HighFirst] {
            let mut tiled = vec![0xAAu8; ((w as usize) / 8) * (h as usize).div_ceil(8) * 32];
            tile_chunky_4bpp_8x8_into(&indices, w, h, order, IndexPolicy::Reject, &mut tiled)
                .unwrap();
            // Trailing rows 3..8 in tile row 1 must be zero-filled.
            let tile_row1_base = 2 * 32;
            assert!(tiled[tile_row1_base + 3 * 4..tile_row1_base + 32]
                .iter()
                .all(|&b| b == 0));

            let mut untiled = vec![0u8; (w as usize) * (h as usize)];
            untile_chunky_4bpp_8x8_into(&tiled, w, h, order, &mut untiled).unwrap();
            assert_eq!(untiled, indices);
        }
    }

    #[test]
    fn chunky_4bpp_reject_reports_global_pixel_index() {
        let mut indices = vec![0u8; 16 * 8];
        indices[2 * 16 + 11] = 20;
        let mut tiled = vec![0u8; 2 * 32];
        assert_eq!(
            tile_chunky_4bpp_8x8_into(
                &indices,
                16,
                8,
                NibbleOrder::LowFirst,
                IndexPolicy::Reject,
                &mut tiled
            ),
            Err(PackError::IndexOutOfRange {
                index: 2 * 16 + 11,
                value: 20
            })
        );
    }

    #[test]
    fn chunky_rejects_invalid_geometry_and_lengths() {
        assert!(tile_chunky_8x8(&[0; 12], 6, 2, 1).is_err());
        assert!(tile_chunky_8x8(&[], 0, 8, 1).is_err());
        assert!(tile_chunky_8x8(&[], 8, 0, 1).is_err());
        assert!(tile_chunky_8x8(&[], 8, 8, 0).is_err());
        assert!(untile_chunky_8x8(&[0; 63], 8, 8, 1).is_err());
    }
}
