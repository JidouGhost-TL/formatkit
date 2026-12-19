//! Byte-aligned 1bpp, 2bpp, and 4bpp 2D glyph packers, unpackers, and grid
//! RGBA rendering.

use crate::prelude::*;
use formatkit_core::Image;

use crate::{
    pack_1bpp_into, pack_2bpp_into, pack_4bpp_into, unpack_1bpp_into, unpack_2bpp_into,
    unpack_4bpp_into, BitOrder, IndexPolicy, NibbleOrder, PackError,
};

/// Unpack a 1-bit-per-pixel 2D glyph with byte-aligned rows into `out` (`0` or
/// `1` per pixel).
///
/// Each row occupies `width.div_ceil(8)` bytes in `src`; trailing bits in the
/// last byte of each row are ignored. `out.len()` must equal `width * height`.
pub fn unpack_glyph_1bpp(
    src: &[u8],
    width: u32,
    height: u32,
    bit_order: BitOrder,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(8);
    let required_src = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph source size overflow",
    })?;
    if src.len() < required_src {
        return Err(PackError::LengthMismatch {
            expected: required_src,
            actual: src.len(),
        });
    }
    let expected_out = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
            actual: out.len(),
        });
    }

    for row in 0..h {
        let src_row = &src[row * row_bytes..(row + 1) * row_bytes];
        let dst_row = &mut out[row * w..(row + 1) * w];
        unpack_1bpp_into(src_row, bit_order, dst_row)?;
    }
    Ok(())
}

/// Unpack a 2-bit-per-pixel 2D glyph with byte-aligned rows into `out`
/// (`0..=3` per pixel).
///
/// Each row occupies `width.div_ceil(4)` bytes in `src`; trailing bit pairs in
/// the last byte of each row are ignored. `out.len()` must equal
/// `width * height`.
pub fn unpack_glyph_2bpp(
    src: &[u8],
    width: u32,
    height: u32,
    bit_order: BitOrder,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(4);
    let required_src = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph source size overflow",
    })?;
    if src.len() < required_src {
        return Err(PackError::LengthMismatch {
            expected: required_src,
            actual: src.len(),
        });
    }
    let expected_out = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
            actual: out.len(),
        });
    }

    for row in 0..h {
        let src_row = &src[row * row_bytes..(row + 1) * row_bytes];
        let dst_row = &mut out[row * w..(row + 1) * w];
        unpack_2bpp_into(src_row, bit_order, dst_row)?;
    }
    Ok(())
}

/// Unpack a 4-bit-per-pixel 2D glyph with byte-aligned rows into `out`
/// (`0..=15` per pixel).
///
/// Each row occupies `width.div_ceil(2)` bytes in `src`; a trailing nibble in
/// the last byte of an odd-width row is ignored. `out.len()` must equal
/// `width * height`.
pub fn unpack_glyph_4bpp(
    src: &[u8],
    width: u32,
    height: u32,
    nibble_order: NibbleOrder,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(2);
    let required_src = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph source size overflow",
    })?;
    if src.len() < required_src {
        return Err(PackError::LengthMismatch {
            expected: required_src,
            actual: src.len(),
        });
    }
    let expected_out = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
            actual: out.len(),
        });
    }

    for row in 0..h {
        let src_row = &src[row * row_bytes..(row + 1) * row_bytes];
        let dst_row = &mut out[row * w..(row + 1) * w];
        unpack_4bpp_into(src_row, nibble_order, dst_row)?;
    }
    Ok(())
}

/// Pack a 1-bit-per-pixel 2D glyph with byte-aligned rows into `out`.
///
/// `indices.len()` must equal `width * height`, and `out.len()` must equal
/// `width.div_ceil(8) * height`. Trailing bits in the last byte of each row are
/// zero-padded.
pub fn pack_glyph_1bpp(
    indices: &[u8],
    width: u32,
    height: u32,
    bit_order: BitOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let expected_in = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if indices.len() != expected_in {
        return Err(PackError::LengthMismatch {
            expected: expected_in,
            actual: indices.len(),
        });
    }
    let row_bytes = w.div_ceil(8);
    let expected_out = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph output size overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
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

    for row in 0..h {
        let src_row = &indices[row * w..(row + 1) * w];
        let dst_row = &mut out[row * row_bytes..(row + 1) * row_bytes];
        pack_1bpp_into(src_row, bit_order, policy, dst_row)?;
    }
    Ok(())
}

/// Pack a 2-bit-per-pixel 2D glyph with byte-aligned rows into `out`.
///
/// `indices.len()` must equal `width * height`, and `out.len()` must equal
/// `width.div_ceil(4) * height`. Trailing 2-bit slots in the last byte of each
/// row are zero-padded.
pub fn pack_glyph_2bpp(
    indices: &[u8],
    width: u32,
    height: u32,
    bit_order: BitOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let expected_in = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if indices.len() != expected_in {
        return Err(PackError::LengthMismatch {
            expected: expected_in,
            actual: indices.len(),
        });
    }
    let row_bytes = w.div_ceil(4);
    let expected_out = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph output size overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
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

    for row in 0..h {
        let src_row = &indices[row * w..(row + 1) * w];
        let dst_row = &mut out[row * row_bytes..(row + 1) * row_bytes];
        pack_2bpp_into(src_row, bit_order, policy, dst_row)?;
    }
    Ok(())
}

/// Pack a 4-bit-per-pixel 2D glyph with byte-aligned rows into `out`.
///
/// `indices.len()` must equal `width * height`, and `out.len()` must equal
/// `width.div_ceil(2) * height`. A trailing nibble in the last byte of an
/// odd-width row is zero-padded.
pub fn pack_glyph_4bpp(
    indices: &[u8],
    width: u32,
    height: u32,
    nibble_order: NibbleOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let w = width as usize;
    let h = height as usize;
    let expected_in = w.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph pixel count overflow",
    })?;
    if indices.len() != expected_in {
        return Err(PackError::LengthMismatch {
            expected: expected_in,
            actual: indices.len(),
        });
    }
    let row_bytes = w.div_ceil(2);
    let expected_out = row_bytes.checked_mul(h).ok_or(PackError::InvalidLayout {
        reason: "glyph output size overflow",
    })?;
    if out.len() != expected_out {
        return Err(PackError::LengthMismatch {
            expected: expected_out,
            actual: out.len(),
        });
    }
    if policy == IndexPolicy::Reject {
        for (index, &value) in indices.iter().enumerate() {
            if value > 0x0f {
                return Err(PackError::IndexOutOfRange { index, value });
            }
        }
    }

    for row in 0..h {
        let src_row = &indices[row * w..(row + 1) * w];
        let dst_row = &mut out[row * row_bytes..(row + 1) * row_bytes];
        pack_4bpp_into(src_row, nibble_order, policy, dst_row)?;
    }
    Ok(())
}

/// Horizontal line alignment for [`render_glyph_grid_rgba`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextAlign {
    /// Align each line to the left edge of the content box (default).
    #[default]
    Left,
    /// Center each line horizontally within the content box.
    Center,
    /// Align each line to the right edge of the content box.
    Right,
}

/// One unpacked row-major indexed glyph bitmap for [`render_glyph_grid_rgba`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlyphBitmap<'a> {
    /// Glyph width in pixels.
    pub width: u32,
    /// Glyph height in pixels.
    pub height: u32,
    /// Row-major palette indices (`width * height` bytes).
    pub pixels: &'a [u8],
}

impl<'a> GlyphBitmap<'a> {
    /// Construct a [`GlyphBitmap`] view over row-major unpacked pixel indices.
    #[must_use]
    pub const fn new(width: u32, height: u32, pixels: &'a [u8]) -> Self {
        Self {
            width,
            height,
            pixels,
        }
    }
}

/// Layout and output-budget options for [`render_glyph_grid_rgba`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GlyphGridOptions {
    /// Horizontal alignment of lines within the rendered content box (default
    /// [`TextAlign::Left`]).
    pub align: TextAlign,
    /// Horizontal gap in unscaled pixels between adjacent glyphs on a line
    /// (default `0`).
    pub h_space: u32,
    /// Vertical gap in unscaled pixels between adjacent lines (default `0`).
    pub v_space: u32,
    /// Integer nearest-neighbor pixel scale factor (`>= 1`, default `1`).
    pub scale: u32,
    /// Uniform outer margin in final output pixels around the scaled content
    /// box (default `0`).
    pub margin: u32,
    /// Maximum allowed output RGBA buffer size in bytes before returning
    /// [`PackError::LimitExceeded`] (default `16 MiB`).
    pub max_canvas_bytes: usize,
    /// RGBA fill color for the canvas background and margins (default
    /// transparent `[0, 0, 0, 0]`).
    pub background: [u8; 4],
    /// When `true` (default), glyph pixels with palette index `0` leave the
    /// background untouched.
    pub transparent_zero: bool,
}

impl Default for GlyphGridOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl GlyphGridOptions {
    /// Construct default [`GlyphGridOptions`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            align: TextAlign::Left,
            h_space: 0,
            v_space: 0,
            scale: 1,
            margin: 0,
            max_canvas_bytes: 16 * 1024 * 1024,
            background: [0, 0, 0, 0],
            transparent_zero: true,
        }
    }

    /// Set [`Self::align`].
    #[must_use]
    pub const fn with_align(mut self, align: TextAlign) -> Self {
        self.align = align;
        self
    }

    /// Set [`Self::h_space`].
    #[must_use]
    pub const fn with_h_space(mut self, h_space: u32) -> Self {
        self.h_space = h_space;
        self
    }

    /// Set [`Self::v_space`].
    #[must_use]
    pub const fn with_v_space(mut self, v_space: u32) -> Self {
        self.v_space = v_space;
        self
    }

    /// Set [`Self::scale`].
    #[must_use]
    pub const fn with_scale(mut self, scale: u32) -> Self {
        self.scale = scale;
        self
    }

    /// Set [`Self::margin`].
    #[must_use]
    pub const fn with_margin(mut self, margin: u32) -> Self {
        self.margin = margin;
        self
    }

    /// Set [`Self::max_canvas_bytes`].
    #[must_use]
    pub const fn with_max_canvas_bytes(mut self, max_canvas_bytes: usize) -> Self {
        self.max_canvas_bytes = max_canvas_bytes;
        self
    }

    /// Set [`Self::background`].
    #[must_use]
    pub const fn with_background(mut self, background: [u8; 4]) -> Self {
        self.background = background;
        self
    }

    /// Set [`Self::transparent_zero`].
    #[must_use]
    pub const fn with_transparent_zero(mut self, transparent_zero: bool) -> Self {
        self.transparent_zero = transparent_zero;
        self
    }
}

/// Render multi-line unpacked [`GlyphBitmap`] sequences into a bounded RGBA8888
/// [`Image`] using `palette` and `options`.
///
/// Validates all glyph dimensions, palette bounds, integer scaling, and
/// `options.max_canvas_bytes` before allocating the output canvas.
///
/// # Examples
///
/// ```
/// use formatkit_pixel::{
///     render_glyph_grid_rgba, GlyphBitmap, GlyphGridOptions, TextAlign,
/// };
///
/// let g1 = GlyphBitmap::new(2, 2, &[1, 0, 0, 1]);
/// let g2 = GlyphBitmap::new(1, 2, &[1, 1]);
/// let palette = [[0, 0, 0, 0], [255, 255, 255, 255]];
/// let opts = GlyphGridOptions::new()
///     .with_align(TextAlign::Right)
///     .with_h_space(1)
///     .with_v_space(1);
/// let img = render_glyph_grid_rgba(&[&[g1, g2], &[g2]], &palette, &opts).unwrap();
/// assert_eq!((img.width, img.height), (4, 5));
/// ```
pub fn render_glyph_grid_rgba(
    lines: &[&[GlyphBitmap<'_>]],
    palette: &[[u8; 4]],
    options: &GlyphGridOptions,
) -> Result<Image, PackError> {
    if options.scale == 0 {
        return Err(PackError::InvalidLayout {
            reason: "glyph grid scale must be >= 1",
        });
    }

    let mut line_dims: Vec<(u32, u32)> = Vec::with_capacity(lines.len());
    let mut content_w = 0u32;
    let mut content_h = 0u32;

    for (line_idx, line) in lines.iter().enumerate() {
        let mut lw = 0u32;
        let mut lh = 0u32;
        for (glyph_idx, glyph) in line.iter().enumerate() {
            let expected = (glyph.width as usize)
                .checked_mul(glyph.height as usize)
                .ok_or(PackError::InvalidLayout {
                    reason: "glyph pixel count overflow",
                })?;
            if glyph.pixels.len() != expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: glyph.pixels.len(),
                });
            }
            for (px_idx, &idx) in glyph.pixels.iter().enumerate() {
                if idx == 0 && options.transparent_zero {
                    continue;
                }
                if usize::from(idx) >= palette.len() {
                    return Err(PackError::IndexOutOfRange {
                        index: px_idx,
                        value: idx,
                    });
                }
            }
            if glyph_idx > 0 {
                lw = lw
                    .checked_add(options.h_space)
                    .ok_or(PackError::InvalidLayout {
                        reason: "glyph grid line width overflow",
                    })?;
            }
            lw = lw
                .checked_add(glyph.width)
                .ok_or(PackError::InvalidLayout {
                    reason: "glyph grid line width overflow",
                })?;
            lh = lh.max(glyph.height);
        }
        line_dims.push((lw, lh));
        content_w = content_w.max(lw);
        if line_idx > 0 {
            content_h = content_h
                .checked_add(options.v_space)
                .ok_or(PackError::InvalidLayout {
                    reason: "glyph grid height overflow",
                })?;
        }
        content_h = content_h.checked_add(lh).ok_or(PackError::InvalidLayout {
            reason: "glyph grid height overflow",
        })?;
    }

    let double_margin = options
        .margin
        .checked_mul(2)
        .ok_or(PackError::InvalidLayout {
            reason: "glyph grid margin overflow",
        })?;
    let canvas_w = content_w
        .checked_mul(options.scale)
        .and_then(|w| w.checked_add(double_margin))
        .ok_or(PackError::InvalidLayout {
            reason: "glyph grid canvas width overflow",
        })?;
    let canvas_h = content_h
        .checked_mul(options.scale)
        .and_then(|h| h.checked_add(double_margin))
        .ok_or(PackError::InvalidLayout {
            reason: "glyph grid canvas height overflow",
        })?;

    if canvas_w == 0 || canvas_h == 0 {
        return Err(PackError::InvalidLayout {
            reason: "glyph grid canvas dimensions must be non-zero",
        });
    }

    let total_bytes = (canvas_w as usize)
        .checked_mul(canvas_h as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(PackError::InvalidLayout {
            reason: "glyph grid RGBA byte length overflow",
        })?;
    if total_bytes > options.max_canvas_bytes {
        return Err(PackError::LimitExceeded {
            requested: total_bytes,
            limit: options.max_canvas_bytes,
        });
    }

    let mut out = vec![0u8; total_bytes];
    if options.background != [0, 0, 0, 0] {
        for px in out.chunks_exact_mut(4) {
            px.copy_from_slice(&options.background);
        }
    }

    let scale = options.scale as usize;
    let margin = options.margin as usize;
    let cw = canvas_w as usize;
    let mut cur_y = 0usize;

    for (line_idx, (line, &(lw, lh))) in lines.iter().zip(line_dims.iter()).enumerate() {
        if line_idx > 0 {
            cur_y += options.v_space as usize;
        }
        let align_x = match options.align {
            TextAlign::Left => 0usize,
            TextAlign::Center => ((content_w - lw) / 2) as usize,
            TextAlign::Right => (content_w - lw) as usize,
        };
        let mut cur_x = align_x;

        for (glyph_idx, glyph) in line.iter().enumerate() {
            if glyph_idx > 0 {
                cur_x += options.h_space as usize;
            }
            let gw = glyph.width as usize;
            let gh = glyph.height as usize;
            for gy in 0..gh {
                for gx in 0..gw {
                    let idx = glyph.pixels[gy * gw + gx];
                    if idx == 0 && options.transparent_zero {
                        continue;
                    }
                    let color = palette[usize::from(idx)];
                    let dst_x0 = margin + (cur_x + gx) * scale;
                    let dst_y0 = margin + (cur_y + gy) * scale;
                    for sy in 0..scale {
                        let row_off = (dst_y0 + sy) * cw;
                        for sx in 0..scale {
                            let at = (row_off + dst_x0 + sx) * 4;
                            out[at..at + 4].copy_from_slice(&color);
                        }
                    }
                }
            }
            cur_x += gw;
        }
        cur_y += lh as usize;
    }

    Ok(Image::new(canvas_w, canvas_h, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_1bpp_byte_aligned_rows_in_both_bit_orders() {
        // 5x2 glyph -> 1 byte per row, 3 trailing padding bits ignored.
        let src = [0b1011_0111, 0b0100_1111];
        let mut out = [0u8; 10];
        unpack_glyph_1bpp(&src, 5, 2, BitOrder::MsbFirst, &mut out).unwrap();
        assert_eq!(out, [1, 0, 1, 1, 0, 0, 1, 0, 0, 1]);

        let src_lsb = [0b1110_1101, 0b1111_0010];
        unpack_glyph_1bpp(&src_lsb, 5, 2, BitOrder::LsbFirst, &mut out).unwrap();
        assert_eq!(out, [1, 0, 1, 1, 0, 0, 1, 0, 0, 1]);
    }

    #[test]
    fn unpacks_2bpp_byte_aligned_rows_in_both_bit_orders() {
        // 3x2 glyph -> 1 byte per row, 1 trailing 2-bit slot ignored.
        let src_msb = [0b11_10_01_11, 0b00_01_10_11];
        let mut out = [0u8; 6];
        unpack_glyph_2bpp(&src_msb, 3, 2, BitOrder::MsbFirst, &mut out).unwrap();
        assert_eq!(out, [3, 2, 1, 0, 1, 2]);

        let src_lsb = [0b11_01_10_11, 0b11_10_01_00];
        unpack_glyph_2bpp(&src_lsb, 3, 2, BitOrder::LsbFirst, &mut out).unwrap();
        assert_eq!(out, [3, 2, 1, 0, 1, 2]);
    }

    #[test]
    fn rejects_short_source_or_wrong_output_length() {
        let mut out = [0u8; 10];
        assert_eq!(
            unpack_glyph_1bpp(&[0u8; 1], 5, 2, BitOrder::MsbFirst, &mut out),
            Err(PackError::LengthMismatch {
                expected: 2,
                actual: 1,
            })
        );
        assert_eq!(
            unpack_glyph_2bpp(&[0u8; 2], 3, 2, BitOrder::MsbFirst, &mut out),
            Err(PackError::LengthMismatch {
                expected: 6,
                actual: 10,
            })
        );
    }

    #[test]
    fn round_trips_1bpp_2bpp_and_4bpp_glyphs() {
        let g1 = [1, 0, 1, 1, 0, 0, 1, 0, 0, 1];
        for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
            let mut packed = [0u8; 2];
            pack_glyph_1bpp(&g1, 5, 2, order, IndexPolicy::Reject, &mut packed).unwrap();
            let mut unpacked = [0u8; 10];
            unpack_glyph_1bpp(&packed, 5, 2, order, &mut unpacked).unwrap();
            assert_eq!(unpacked, g1);
        }

        let g2 = [3, 2, 1, 0, 1, 2];
        for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
            let mut packed = [0u8; 2];
            pack_glyph_2bpp(&g2, 3, 2, order, IndexPolicy::Reject, &mut packed).unwrap();
            let mut unpacked = [0u8; 6];
            unpack_glyph_2bpp(&packed, 3, 2, order, &mut unpacked).unwrap();
            assert_eq!(unpacked, g2);
        }

        // 3x2 4bpp glyph -> 2 bytes per row, 4 bytes total.
        let g4 = [1, 2, 15, 8, 0, 7];
        for order in [NibbleOrder::LowFirst, NibbleOrder::HighFirst] {
            let mut packed = [0u8; 4];
            pack_glyph_4bpp(&g4, 3, 2, order, IndexPolicy::Reject, &mut packed).unwrap();
            let mut unpacked = [0u8; 6];
            unpack_glyph_4bpp(&packed, 3, 2, order, &mut unpacked).unwrap();
            assert_eq!(unpacked, g4);
        }

        // Reject out-of-range without mutating destination.
        let mut untouched = [0xAAu8; 4];
        assert_eq!(
            pack_glyph_4bpp(
                &[1, 2, 3, 4, 16, 6],
                3,
                2,
                NibbleOrder::LowFirst,
                IndexPolicy::Reject,
                &mut untouched
            ),
            Err(PackError::IndexOutOfRange {
                index: 4,
                value: 16
            })
        );
        assert_eq!(untouched, [0xAAu8; 4]);
    }

    #[test]
    fn renders_glyph_grid_with_alignment_scaling_margin_and_budget() {
        let g_wide = GlyphBitmap::new(2, 1, &[1, 2]);
        let g_narrow = GlyphBitmap::new(1, 1, &[2]);
        let palette = [[0, 0, 0, 0], [10, 20, 30, 255], [40, 50, 60, 255]];
        let opts = GlyphGridOptions::new()
            .with_align(TextAlign::Center)
            .with_v_space(1)
            .with_scale(2)
            .with_margin(1)
            .with_background([1, 2, 3, 255]);

        // Content is 2x3 (line 0: width 2, gap 1, line 1: width 1 centered at x=0).
        // Scaled 2x => 4x6; + margin 1 each side => 6x8.
        let img = render_glyph_grid_rgba(&[&[g_wide], &[g_narrow]], &palette, &opts).unwrap();
        assert_eq!((img.width, img.height), (6, 8));
        let px = |x: usize, y: usize| &img.rgba[(y * 6 + x) * 4..(y * 6 + x) * 4 + 4];
        // Margin pixel
        assert_eq!(px(0, 0), &[1, 2, 3, 255]);
        // First glyph pixel (0,0) scaled to (1..3, 1..3)
        assert_eq!(px(1, 1), &[10, 20, 30, 255]);
        assert_eq!(px(2, 2), &[10, 20, 30, 255]);
        // First glyph pixel (1,0) scaled to (3..5, 1..3)
        assert_eq!(px(3, 1), &[40, 50, 60, 255]);
        // Vertical gap row at y=3..5 is background
        assert_eq!(px(1, 3), &[1, 2, 3, 255]);
        // Second line at cur_y=2 -> y=5..7
        assert_eq!(px(1, 5), &[40, 50, 60, 255]);

        // Right alignment shifts g_narrow to x=1 -> scaled dst_x=3..5
        let right = render_glyph_grid_rgba(
            &[&[g_wide], &[g_narrow]],
            &palette,
            &opts.with_align(TextAlign::Right),
        )
        .unwrap();
        let rpx = |x: usize, y: usize| &right.rgba[(y * 6 + x) * 4..(y * 6 + x) * 4 + 4];
        assert_eq!(rpx(1, 5), &[1, 2, 3, 255]);
        assert_eq!(rpx(3, 5), &[40, 50, 60, 255]);

        // Enforces max_canvas_bytes before allocation.
        assert_eq!(
            render_glyph_grid_rgba(
                &[&[g_wide]],
                &palette,
                &GlyphGridOptions::new().with_max_canvas_bytes(4),
            ),
            Err(PackError::LimitExceeded {
                requested: 8,
                limit: 4,
            })
        );

        // Rejects scale == 0.
        assert!(matches!(
            render_glyph_grid_rgba(
                &[&[g_wide]],
                &palette,
                &GlyphGridOptions::new().with_scale(0),
            ),
            Err(PackError::InvalidLayout { .. })
        ));
    }
}
