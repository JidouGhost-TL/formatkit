//! 2D RGBA8888 views, cropping, blitting, and bounded grid atlas composition.

use crate::prelude::*;

use formatkit_core::Image;

use crate::PackError;

fn checked_rgba_len(width: u32, height: u32) -> Result<usize, PackError> {
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or(PackError::InvalidLayout {
            reason: "RGBA image dimensions overflow usize",
        })
}

/// Validated read-only view over tightly packed row-major RGBA8888 pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbaView<'a> {
    pixels: &'a [u8],
    width: u32,
    height: u32,
}

impl<'a> RgbaView<'a> {
    /// Construct a validated view over `pixels` of size `width × height` (`width * height * 4` bytes).
    pub fn new(pixels: &'a [u8], width: u32, height: u32) -> Result<Self, PackError> {
        let expected = checked_rgba_len(width, height)?;
        if pixels.len() != expected {
            return Err(PackError::LengthMismatch {
                expected,
                actual: pixels.len(),
            });
        }
        Ok(Self {
            pixels,
            width,
            height,
        })
    }

    /// Construct a validated view borrowing `image`.
    pub fn from_image(image: &'a Image) -> Result<Self, PackError> {
        Self::new(&image.rgba, image.width, image.height)
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Underlying RGBA8888 pixel slice.
    #[must_use]
    pub const fn pixels(&self) -> &'a [u8] {
        self.pixels
    }
}

impl<'a> TryFrom<&'a Image> for RgbaView<'a> {
    type Error = PackError;

    fn try_from(image: &'a Image) -> Result<Self, Self::Error> {
        Self::from_image(image)
    }
}

/// Validated mutable view over tightly packed row-major RGBA8888 pixels.
#[derive(Debug, PartialEq, Eq)]
pub struct RgbaViewMut<'a> {
    pixels: &'a mut [u8],
    width: u32,
    height: u32,
}

impl<'a> RgbaViewMut<'a> {
    /// Construct a validated mutable view over `pixels` of size `width × height`
    /// (`width * height * 4` bytes).
    pub fn new(pixels: &'a mut [u8], width: u32, height: u32) -> Result<Self, PackError> {
        let expected = checked_rgba_len(width, height)?;
        if pixels.len() != expected {
            return Err(PackError::LengthMismatch {
                expected,
                actual: pixels.len(),
            });
        }
        Ok(Self {
            pixels,
            width,
            height,
        })
    }

    /// Construct a validated mutable view borrowing `image`.
    pub fn from_image(image: &'a mut Image) -> Result<Self, PackError> {
        Self::new(&mut image.rgba, image.width, image.height)
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Borrow the underlying RGBA8888 pixel slice.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        self.pixels
    }

    /// Mutably borrow the underlying RGBA8888 pixel slice.
    #[must_use]
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        self.pixels
    }

    /// Reborrow as a read-only [`RgbaView`].
    #[must_use]
    pub fn as_view(&self) -> RgbaView<'_> {
        RgbaView {
            pixels: self.pixels,
            width: self.width,
            height: self.height,
        }
    }
}

impl<'a> TryFrom<&'a mut Image> for RgbaViewMut<'a> {
    type Error = PackError;

    fn try_from(image: &'a mut Image) -> Result<Self, Self::Error> {
        Self::from_image(image)
    }
}

/// Axis-aligned 2D pixel rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rect {
    /// Left coordinate in pixels.
    pub x: u32,
    /// Top coordinate in pixels.
    pub y: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl Rect {
    /// Construct a rectangle at `(x, y)` with size `width × height`.
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Drawing options for [`blit_rgba`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlitOptions {
    /// Mirror horizontally.
    pub h_flip: bool,
    /// Mirror vertically.
    pub v_flip: bool,
    /// Nearest-neighbor integer scale factor (must be `>= 1`).
    pub scale: u32,
    /// Skip source pixels whose alpha channel is `0`.
    pub transparent_zero_alpha: bool,
}

impl Default for BlitOptions {
    fn default() -> Self {
        Self {
            h_flip: false,
            v_flip: false,
            scale: 1,
            transparent_zero_alpha: false,
        }
    }
}

/// Blit an RGBA8888 source view into an RGBA8888 destination view at `(dst_x, dst_y)`.
///
/// Supports horizontal and vertical flipping, integer nearest-neighbor scaling
/// (`options.scale >= 1`), and optional alpha-zero transparency skipping
/// (`options.transparent_zero_alpha`). Pixels landing outside `dst` are clipped
/// without error.
pub fn blit_rgba(
    dst: &mut RgbaViewMut<'_>,
    dst_x: u32,
    dst_y: u32,
    src: RgbaView<'_>,
    options: BlitOptions,
) -> Result<(), PackError> {
    if options.scale == 0 {
        return Err(PackError::InvalidLayout {
            reason: "scale must be at least 1",
        });
    }

    let dst_w = dst.width;
    let dst_h = dst.height;
    let src_w = src.width;
    let src_h = src.height;
    let dst_w_u64 = u64::from(dst_w);
    let dst_h_u64 = u64::from(dst_h);
    let scale_u64 = u64::from(options.scale);

    for sy in 0..src_h {
        let src_row = if options.v_flip { src_h - 1 - sy } else { sy };
        let base_y = u64::from(dst_y) + u64::from(sy) * scale_u64;
        if base_y >= dst_h_u64 {
            continue;
        }
        for sx in 0..src_w {
            let src_col = if options.h_flip { src_w - 1 - sx } else { sx };
            let src_off = ((src_row as usize) * (src_w as usize) + (src_col as usize)) * 4;
            let px = &src.pixels[src_off..src_off + 4];
            if options.transparent_zero_alpha && px[3] == 0 {
                continue;
            }
            let base_x = u64::from(dst_x) + u64::from(sx) * scale_u64;
            if base_x >= dst_w_u64 {
                continue;
            }
            for dy in 0..scale_u64 {
                let ty = base_y + dy;
                if ty >= dst_h_u64 {
                    break;
                }
                let row_base = (ty as usize) * (dst_w as usize);
                for dx in 0..scale_u64 {
                    let tx = base_x + dx;
                    if tx >= dst_w_u64 {
                        break;
                    }
                    let dst_off = (row_base + (tx as usize)) * 4;
                    dst.pixels[dst_off..dst_off + 4].copy_from_slice(px);
                }
            }
        }
    }

    Ok(())
}

/// Crop an axis-aligned RGBA8888 sub-rectangle `rect` from `src` into `dst`.
///
/// Requires `rect.x + rect.width <= src.width()`, `rect.y + rect.height <= src.height()`,
/// and `dst.width() == rect.width && dst.height() == rect.height`.
pub fn crop_rgba(
    src: RgbaView<'_>,
    rect: Rect,
    dst: &mut RgbaViewMut<'_>,
) -> Result<(), PackError> {
    if dst.width != rect.width || dst.height != rect.height {
        let expected = checked_rgba_len(rect.width, rect.height)?;
        return Err(PackError::LengthMismatch {
            expected,
            actual: dst.pixels.len(),
        });
    }
    if rect
        .x
        .checked_add(rect.width)
        .is_none_or(|end| end > src.width)
        || rect
            .y
            .checked_add(rect.height)
            .is_none_or(|end| end > src.height)
    {
        return Err(PackError::InvalidLayout {
            reason: "crop rectangle exceeds source bounds",
        });
    }

    let row_bytes = (rect.width as usize) * 4;
    let src_stride = (src.width as usize) * 4;
    for row in 0..(rect.height as usize) {
        let src_off = ((rect.y as usize) + row) * src_stride + (rect.x as usize) * 4;
        let dst_off = row * row_bytes;
        dst.pixels[dst_off..dst_off + row_bytes]
            .copy_from_slice(&src.pixels[src_off..src_off + row_bytes]);
    }
    Ok(())
}

/// Orthogonal rotation angle for RGBA8888 images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rotation {
    /// 90 degrees clockwise (`(x, y) -> (height - 1 - y, x)`).
    Cw90,
    /// 90 degrees counter-clockwise (`(x, y) -> (y, width - 1 - x)`).
    Ccw90,
    /// 180 degrees (`(x, y) -> (width - 1 - x, height - 1 - y)`).
    Deg180,
}

impl Rotation {
    /// Output `(width, height)` after rotating a `width × height` image by `self`.
    #[must_use]
    pub const fn rotated_dimensions(self, width: u32, height: u32) -> (u32, u32) {
        match self {
            Self::Cw90 | Self::Ccw90 => (height, width),
            Self::Deg180 => (width, height),
        }
    }
}

/// Rotate an RGBA8888 `src` view by `rot` into a pre-allocated `dst` view.
pub fn rotate_rgba_into(
    src: RgbaView<'_>,
    rot: Rotation,
    dst: &mut RgbaViewMut<'_>,
) -> Result<(), PackError> {
    let (new_w, new_h) = rot.rotated_dimensions(src.width, src.height);
    let expected = checked_rgba_len(new_w, new_h)?;
    if dst.pixels.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: dst.pixels.len(),
        });
    }
    if dst.width != new_w || dst.height != new_h {
        return Err(PackError::InvalidLayout {
            reason: "destination dimensions do not match rotated source dimensions",
        });
    }

    let w = src.width as usize;
    let h = src.height as usize;
    let dw = new_w as usize;
    for y in 0..h {
        for x in 0..w {
            let src_off = (y * w + x) * 4;
            let (dx, dy) = match rot {
                Rotation::Cw90 => (h - 1 - y, x),
                Rotation::Ccw90 => (y, w - 1 - x),
                Rotation::Deg180 => (w - 1 - x, h - 1 - y),
            };
            let dst_off = (dy * dw + dx) * 4;
            dst.pixels[dst_off..dst_off + 4].copy_from_slice(&src.pixels[src_off..src_off + 4]);
        }
    }
    Ok(())
}

/// Rotate an RGBA8888 `src` view by `rot`, returning a newly allocated [`Image`].
pub fn rotate_rgba(src: RgbaView<'_>, rot: Rotation) -> Result<Image, PackError> {
    let (new_w, new_h) = rot.rotated_dimensions(src.width, src.height);
    let total = checked_rgba_len(new_w, new_h)?;
    let mut buf = vec![0u8; total];
    let mut dst = RgbaViewMut::new(&mut buf, new_w, new_h)?;
    rotate_rgba_into(src, rot, &mut dst)?;
    Ok(Image::new(new_w, new_h, buf))
}

/// Geometry and memory limit for [`compose_grid_atlas`].
///
/// Each rendered cell is scaled by `scale` and separated from adjacent cells
/// and the outer border by `padding` pixels on all four sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridAtlasLayout {
    /// Unscaled cell width in pixels (must be >= 1).
    pub cell_width: u32,
    /// Unscaled cell height in pixels (must be >= 1).
    pub cell_height: u32,
    /// Maximum cells per row (must be >= 1).
    pub columns: u32,
    /// Padding in pixels between cells and around the outer border.
    pub padding: u32,
    /// Nearest-neighbor integer scale factor applied to each cell (must be >= 1).
    pub scale: u32,
    /// Maximum allowed RGBA output byte length; enforced before allocation.
    pub max_bytes: usize,
}

/// Compose `count` cells rendered by `render_cell` into a single RGBA8888 grid
/// atlas [`Image`].
///
/// `render_cell` receives the zero-based cell index and a zero-initialized
/// RGBA8888 buffer of length `cell_width * cell_height * 4`. When `count == 0`,
/// returns an empty `0 × 0` [`Image`].
pub fn compose_grid_atlas(
    count: usize,
    layout: &GridAtlasLayout,
    bg: [u8; 4],
    mut render_cell: impl FnMut(usize, &mut [u8]) -> Result<(), PackError>,
) -> Result<Image, PackError> {
    if layout.cell_width == 0 || layout.cell_height == 0 || layout.columns == 0 || layout.scale == 0
    {
        return Err(PackError::InvalidLayout {
            reason: "cell_width, cell_height, columns, and scale must be at least 1",
        });
    }
    if count == 0 {
        return Ok(Image::new(0, 0, Vec::new()));
    }

    let scaled_w = layout
        .cell_width
        .checked_mul(layout.scale)
        .ok_or(PackError::InvalidLayout {
            reason: "scaled cell width overflow",
        })?;
    let scaled_h =
        layout
            .cell_height
            .checked_mul(layout.scale)
            .ok_or(PackError::InvalidLayout {
                reason: "scaled cell height overflow",
            })?;

    let cols = count.min(layout.columns as usize) as u32;
    let rows = u32::try_from(count.div_ceil(layout.columns as usize)).map_err(|_| {
        PackError::InvalidLayout {
            reason: "atlas row count overflow",
        }
    })?;

    let stride_x = scaled_w
        .checked_add(layout.padding)
        .ok_or(PackError::InvalidLayout {
            reason: "atlas horizontal stride overflow",
        })?;
    let stride_y = scaled_h
        .checked_add(layout.padding)
        .ok_or(PackError::InvalidLayout {
            reason: "atlas vertical stride overflow",
        })?;

    let width = cols
        .checked_mul(stride_x)
        .and_then(|w| w.checked_add(layout.padding))
        .ok_or(PackError::InvalidLayout {
            reason: "atlas width overflow",
        })?;
    let height = rows
        .checked_mul(stride_y)
        .and_then(|h| h.checked_add(layout.padding))
        .ok_or(PackError::InvalidLayout {
            reason: "atlas height overflow",
        })?;

    let total_bytes = checked_rgba_len(width, height)?;
    if total_bytes > layout.max_bytes {
        return Err(PackError::LimitExceeded {
            requested: total_bytes,
            limit: layout.max_bytes,
        });
    }

    let cell_bytes = checked_rgba_len(layout.cell_width, layout.cell_height)?;
    let mut canvas = Vec::with_capacity(total_bytes);
    for _ in 0..(total_bytes / 4) {
        canvas.extend_from_slice(&bg);
    }

    let mut cell_buf = vec![0u8; cell_bytes];
    let columns_usize = layout.columns as usize;
    let blit_opts = BlitOptions {
        scale: layout.scale,
        ..BlitOptions::default()
    };
    let mut dst_view = RgbaViewMut::new(&mut canvas, width, height)?;
    for idx in 0..count {
        cell_buf.fill(0);
        render_cell(idx, &mut cell_buf)?;
        let col = (idx % columns_usize) as u32;
        let row = (idx / columns_usize) as u32;
        let dst_x = layout.padding + col * stride_x;
        let dst_y = layout.padding + row * stride_y;
        let src_view = RgbaView::new(&cell_buf, layout.cell_width, layout.cell_height)?;
        blit_rgba(&mut dst_view, dst_x, dst_y, src_view, blit_opts)?;
    }

    Ok(Image::new(width, height, canvas))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blit_supports_flips_scaling_transparency_and_clipping() {
        // 2x2 source:
        // [R, T]
        // [G, B]
        let r = [255, 0, 0, 255];
        let t = [9, 9, 9, 0];
        let g = [0, 255, 0, 255];
        let b = [0, 0, 255, 255];
        let mut src = Vec::new();
        for px in [r, t, g, b] {
            src.extend_from_slice(&px);
        }
        let src_view = RgbaView::new(&src, 2, 2).unwrap();

        // h_flip + v_flip reverses to:
        // [B, G]
        // [T, R]
        let bg = [10, 20, 30, 255];
        let mut dst = Vec::new();
        for _ in 0..16 {
            dst.extend_from_slice(&bg);
        }
        let mut dst_view = RgbaViewMut::new(&mut dst, 4, 4).unwrap();

        blit_rgba(
            &mut dst_view,
            0,
            0,
            src_view,
            BlitOptions {
                h_flip: true,
                v_flip: true,
                scale: 2,
                transparent_zero_alpha: true,
            },
        )
        .unwrap();

        let pixel = |x: usize, y: usize| -> [u8; 4] {
            let off = (y * 4 + x) * 4;
            dst[off..off + 4].try_into().unwrap()
        };

        assert_eq!(pixel(0, 0), b);
        assert_eq!(pixel(1, 1), b);
        assert_eq!(pixel(2, 0), g);
        assert_eq!(pixel(3, 1), g);
        // Transparent pixel left background untouched.
        assert_eq!(pixel(0, 2), bg);
        assert_eq!(pixel(1, 3), bg);
        assert_eq!(pixel(2, 2), r);
        assert_eq!(pixel(3, 3), r);

        // Clipping at destination edge does not panic or error.
        let mut small = Image::new(2, 2, vec![0u8; 2 * 2 * 4]);
        let mut small_view = RgbaViewMut::from_image(&mut small).unwrap();
        blit_rgba(
            &mut small_view,
            1,
            1,
            src_view,
            BlitOptions {
                scale: 2,
                ..BlitOptions::default()
            },
        )
        .unwrap();
        assert_eq!(&small.rgba[12..16], &r);
    }

    #[test]
    fn compose_grid_atlas_places_cells_and_enforces_limit() {
        let layout = GridAtlasLayout {
            cell_width: 2,
            cell_height: 1,
            columns: 2,
            padding: 1,
            scale: 2,
            max_bytes: 1024,
        };
        let bg = [5, 6, 7, 255];
        let atlas = compose_grid_atlas(3, &layout, bg, |idx, buf| {
            let c = [(idx as u8 + 1) * 40, 0, 0, 255];
            buf[0..4].copy_from_slice(&c);
            buf[4..8].copy_from_slice(&[0, (idx as u8 + 1) * 50, 0, 255]);
            Ok(())
        })
        .unwrap();

        // cols=2, rows=2, scaled cell = 4x2, padding=1 -> w = 2*(4+1)+1 = 11, h = 2*(2+1)+1 = 7.
        assert_eq!((atlas.width, atlas.height), (11, 7));
        assert_eq!(atlas.rgba.len(), 11 * 7 * 4);

        let pixel = |x: usize, y: usize| -> [u8; 4] {
            let off = (y * 11 + x) * 4;
            atlas.rgba[off..off + 4].try_into().unwrap()
        };
        // Border pixel is background.
        assert_eq!(pixel(0, 0), bg);
        // Cell 0 starts at (1, 1), scaled 2x.
        assert_eq!(pixel(1, 1), [40, 0, 0, 255]);
        assert_eq!(pixel(3, 2), [0, 50, 0, 255]);
        // Cell 1 starts at (6, 1).
        assert_eq!(pixel(6, 1), [80, 0, 0, 255]);
        // Cell 2 starts at (1, 4).
        assert_eq!(pixel(1, 4), [120, 0, 0, 255]);
        // Empty 4th slot remains background.
        assert_eq!(pixel(6, 4), bg);

        // Enforce max_bytes before allocating.
        let tight = GridAtlasLayout {
            max_bytes: atlas.rgba.len() - 1,
            ..layout
        };
        assert_eq!(
            compose_grid_atlas(3, &tight, bg, |_, _| Ok(())),
            Err(PackError::LimitExceeded {
                requested: atlas.rgba.len(),
                limit: atlas.rgba.len() - 1,
            })
        );

        // Count 0 returns empty atlas.
        assert_eq!(
            compose_grid_atlas(0, &layout, bg, |_, _| Ok(())),
            Ok(Image::new(0, 0, Vec::new()))
        );
    }

    #[test]
    fn rejects_invalid_layout_and_length_mismatches() {
        let mut dst = [0u8; 16];
        let src = [0u8; 4];
        let src_view = RgbaView::new(&src, 1, 1).unwrap();
        let mut dst_view = RgbaViewMut::new(&mut dst, 2, 2).unwrap();
        assert!(matches!(
            blit_rgba(
                &mut dst_view,
                0,
                0,
                src_view,
                BlitOptions {
                    scale: 0,
                    ..BlitOptions::default()
                }
            ),
            Err(PackError::InvalidLayout { .. })
        ));
        assert_eq!(
            RgbaViewMut::new(&mut dst[..12], 2, 2),
            Err(PackError::LengthMismatch {
                expected: 16,
                actual: 12,
            })
        );
    }

    #[test]
    fn crop_rgba_extracts_subrect_and_validates_bounds() {
        // 3x3 image where pixel (x, y) has color [x, y, x+y, 255].
        let mut src = Vec::with_capacity(3 * 3 * 4);
        for y in 0..3u8 {
            for x in 0..3u8 {
                src.extend_from_slice(&[x, y, x + y, 255]);
            }
        }
        let src_view = RgbaView::new(&src, 3, 3).unwrap();
        let mut dst = vec![0u8; 2 * 2 * 4];
        let mut dst_view = RgbaViewMut::new(&mut dst, 2, 2).unwrap();
        crop_rgba(src_view, Rect::new(1, 1, 2, 2), &mut dst_view).unwrap();
        assert_eq!(
            dst,
            vec![
                1, 1, 2, 255, 2, 1, 3, 255, //
                1, 2, 3, 255, 2, 2, 4, 255,
            ]
        );

        // Out-of-bounds crop rejected.
        let mut dst_view = RgbaViewMut::new(&mut dst, 2, 2).unwrap();
        assert!(matches!(
            crop_rgba(src_view, Rect::new(2, 0, 2, 2), &mut dst_view),
            Err(PackError::InvalidLayout { .. })
        ));
        let mut px = [0u8; 4];
        let mut px_view = RgbaViewMut::new(&mut px, 1, 1).unwrap();
        assert!(matches!(
            crop_rgba(src_view, Rect::new(u32::MAX, 0, 1, 1), &mut px_view),
            Err(PackError::InvalidLayout { .. })
        ));
        // Destination dimension mismatch rejected.
        let mut small = [0u8; 8];
        let mut small_view = RgbaViewMut::new(&mut small, 2, 1).unwrap();
        assert_eq!(
            crop_rgba(src_view, Rect::new(0, 0, 2, 2), &mut small_view),
            Err(PackError::LengthMismatch {
                expected: 16,
                actual: 8,
            })
        );
    }

    #[test]
    fn rotate_rgba_handles_non_square_cw_ccw_deg180_and_4x_identity() {
        // 3x2 non-square image:
        // [A, B, C]
        // [D, E, F]
        let px = |tag: u8| [tag, tag.wrapping_add(10), tag.wrapping_add(20), 255];
        let [a, b, c, d, e, f] = [px(1), px(2), px(3), px(4), px(5), px(6)];
        let mut src = Vec::new();
        for p in [a, b, c, d, e, f] {
            src.extend_from_slice(&p);
        }
        let img = Image::new(3, 2, src);

        // CW 90 -> 2x3:
        // [D, A]
        // [E, B]
        // [F, C]
        let cw = rotate_rgba(RgbaView::from_image(&img).unwrap(), Rotation::Cw90).unwrap();
        assert_eq!((cw.width, cw.height), (2, 3));
        assert_eq!(cw.rgba, [d, a, e, b, f, c].concat());

        // CCW 90 -> 2x3:
        // [C, F]
        // [B, E]
        // [A, D]
        let ccw = rotate_rgba(RgbaView::from_image(&img).unwrap(), Rotation::Ccw90).unwrap();
        assert_eq!((ccw.width, ccw.height), (2, 3));
        assert_eq!(ccw.rgba, [c, f, b, e, a, d].concat());

        // CW followed by CCW restores original; 2x CW == Deg180 == 2x CCW.
        let cw_then_ccw = rotate_rgba(RgbaView::from_image(&cw).unwrap(), Rotation::Ccw90).unwrap();
        assert_eq!(cw_then_ccw, img);
        let cw2 = rotate_rgba(RgbaView::from_image(&cw).unwrap(), Rotation::Cw90).unwrap();
        let ccw2 = rotate_rgba(RgbaView::from_image(&ccw).unwrap(), Rotation::Ccw90).unwrap();
        let deg180 = rotate_rgba(RgbaView::from_image(&img).unwrap(), Rotation::Deg180).unwrap();
        assert_eq!(cw2, deg180);
        assert_eq!(ccw2, deg180);

        // 4x90 degree identity for both CW and CCW.
        let mut cur_cw = img.clone();
        let mut cur_ccw = img.clone();
        for _ in 0..4 {
            cur_cw = rotate_rgba(RgbaView::from_image(&cur_cw).unwrap(), Rotation::Cw90).unwrap();
            cur_ccw =
                rotate_rgba(RgbaView::from_image(&cur_ccw).unwrap(), Rotation::Ccw90).unwrap();
        }
        assert_eq!(cur_cw, img);
        assert_eq!(cur_ccw, img);

        // rotate_rgba_into rejects swapped non-square dimensions cleanly.
        let mut wrong_dims = vec![0u8; 3 * 2 * 4];
        let mut wrong_view = RgbaViewMut::new(&mut wrong_dims, 3, 2).unwrap();
        assert_eq!(
            rotate_rgba_into(
                RgbaView::from_image(&img).unwrap(),
                Rotation::Cw90,
                &mut wrong_view
            ),
            Err(PackError::InvalidLayout {
                reason: "destination dimensions do not match rotated source dimensions",
            })
        );

        // Empty 0x3 edge case does not underflow.
        let empty = RgbaView::new(&[], 0, 3).unwrap();
        let empty_rot = rotate_rgba(empty, Rotation::Cw90).unwrap();
        assert_eq!((empty_rot.width, empty_rot.height), (3, 0));
        assert!(empty_rot.rgba.is_empty());
    }
}
