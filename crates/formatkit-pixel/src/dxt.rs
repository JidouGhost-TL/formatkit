//! S3TC blocks and contiguous channel-mask decoding, independent of containers.
use crate::prelude::*;

use formatkit_core::{Error, Result};

use crate::{PackError, Pixel16Format};

#[cfg(test)]
#[path = "dxt_reference_tests.rs"]
mod reference_tests;

/// The block-compressed flavours, in their standard S3TC byte layout.
///
/// This is the *format-invariant* block encoding, not a container's packaging
/// of it: some consoles store the two 16-bit endpoints and the index word
/// word-swapped relative to this, and those containers must reorder before
/// calling [`decode_dxt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DxtFormat {
    /// 8 bytes per 4×4 block; 1-bit alpha carried by the endpoint ordering.
    Dxt1,
    /// 16 bytes per block: 4 bits of explicit alpha per texel, then the colour
    /// block.
    Dxt3,
    /// 16 bytes per block: two alpha endpoints plus 3-bit interpolation
    /// indices, then the colour block.
    Dxt5,
}

/// Per-channel bit masks for an uncompressed texel.
///
/// A zero `alpha` mask means the format carries no alpha (`X8R8G8B8` and
/// friends) and every decoded texel is opaque — distinct from an alpha mask
/// whose stored value happens to be zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelMasks {
    /// Bit mask selecting the red channel.
    pub red: u32,
    /// Bit mask selecting the green channel.
    pub green: u32,
    /// Bit mask selecting the blue channel.
    pub blue: u32,
    /// Bit mask selecting the alpha channel, or `0` if opaque.
    pub alpha: u32,
}

/// Whether a non-zero mask is one unbroken run of set bits.
pub fn is_contiguous(mask: u32) -> bool {
    if mask == 0 {
        return false;
    }
    let shifted = mask >> mask.trailing_zeros();
    shifted & shifted.wrapping_add(1) == 0
}

/// Expand an `n`-bit channel value to 8 bits by **bit replication**: the value
/// is shifted up and its own high bits repeated into the vacated low bits.
///
/// This is what the block-compression endpoint expansion is defined as, and it
/// is the property that matters: full scale maps to 255. A bare
/// `value << (8 - bits)` instead tops out at 248 for a 5-bit channel, so white
/// decodes as light grey and every gradient bands — a whole-image error that
/// still looks like an image.
fn expand_channel(value: u32, bits: u32) -> u8 {
    if bits == 0 {
        return 0;
    }
    if bits >= 8 {
        return (value >> (bits - 8)) as u8;
    }
    let mut out = 0u32;
    let mut shift = 8;
    while shift >= bits {
        shift -= bits;
        out |= value << shift;
    }
    if shift > 0 {
        out |= value >> (bits - shift);
    }
    (out & 0xff) as u8
}

/// Build the four-entry colour table of one 8-byte S3TC colour block.
///
/// `punchthrough` enables the 1-bit-alpha rule, which only DXT1 has: when its
/// endpoints are stored in non-descending order the block switches to three
/// opaque colours plus a fully transparent black. DXT3 and DXT5 carry alpha
/// separately and always use the four-colour rule, *even when their endpoints
/// happen to be ordered the other way* — applying the punchthrough rule to them
/// silently blacks out texels.
fn dxt_color_table(block: &[u8], punchthrough: bool) -> [[u8; 4]; 4] {
    let c0_word = u16::from_le_bytes([block[0], block[1]]);
    let c1_word = u16::from_le_bytes([block[2], block[3]]);
    let c0 = Pixel16Format::Rgb565.decode(c0_word);
    let c1 = Pixel16Format::Rgb565.decode(c1_word);
    let mut table = [c0, c1, [0, 0, 0, 255], [0, 0, 0, 255]];
    if !punchthrough || c0_word > c1_word {
        for ch in 0..3 {
            let a = u16::from(c0[ch]);
            let b = u16::from(c1[ch]);
            table[2][ch] = ((2 * a + b) / 3) as u8;
            table[3][ch] = ((a + 2 * b) / 3) as u8;
        }
    } else {
        for ch in 0..3 {
            table[2][ch] = ((u16::from(c0[ch]) + u16::from(c1[ch])) / 2) as u8;
        }
        table[3] = [0, 0, 0, 0];
    }
    table
}

/// Build the eight-entry alpha table of a DXT5 alpha block.
///
/// The interpolation constants are the whole point of this function:
///
/// ```text
///   a0 > a1:  table[i + 2] = ((6 - i) * a0 + (i + 1) * a1) / 7,  i in 0..6
///   a0 <= a1: table[i + 2] = ((4 - i) * a0 + (i + 1) * a1) / 5,  i in 0..4
///             table[6] = 0, table[7] = 255
/// ```
///
/// Every interpolant is a convex combination of the endpoints, so it must land
/// between them. An off-by-one in either numerator — `(7 - i)` with `(i + 1)`,
/// say — breaks that: the weights then sum to more than the denominator and the
/// result runs past `a0` and past 255 on bright blocks, wrapping when it is cast
/// to `u8`. It produces a picture, not an error, which is why
/// `dxt5_alpha_interpolants_never_leave_the_endpoint_range` exists.
fn dxt5_alpha_table(a0: u8, a1: u8) -> [u8; 8] {
    let (a0w, a1w) = (u16::from(a0), u16::from(a1));
    let mut table = [0u8; 8];
    table[0] = a0;
    table[1] = a1;
    if a0 > a1 {
        for i in 0..6u16 {
            table[i as usize + 2] = (((6 - i) * a0w + (i + 1) * a1w) / 7) as u8;
        }
    } else {
        for i in 0..4u16 {
            table[i as usize + 2] = (((4 - i) * a0w + (i + 1) * a1w) / 5) as u8;
        }
        table[6] = 0;
        table[7] = 255;
    }
    table
}

/// Decode block-compressed texels in the standard S3TC layout into a caller-supplied
/// RGBA8888 buffer without allocation.
///
/// `src` must hold at least `ceil(w/4) * ceil(h/4)` whole blocks, and `out.len()`
/// must equal `width * height * 4`.
pub fn decode_dxt_into(
    src: &[u8],
    width: u32,
    height: u32,
    format: DxtFormat,
    out: &mut [u8],
) -> core::result::Result<(), PackError> {
    let blocks_wide = width.div_ceil(4).max(1) as usize;
    let blocks_high = height.div_ceil(4).max(1) as usize;
    let block_bytes = format.block_bytes();
    let needed = blocks_wide
        .checked_mul(blocks_high)
        .and_then(|blocks| blocks.checked_mul(block_bytes))
        .ok_or(PackError::InvalidLayout {
            reason: "S3TC source extent overflow",
        })?;
    if src.len() < needed {
        return Err(PackError::LengthMismatch {
            expected: needed,
            actual: src.len(),
        });
    }
    let (w, h) = (width as usize, height as usize);
    let output_len = w
        .checked_mul(h)
        .and_then(|count| count.checked_mul(4))
        .ok_or(PackError::InvalidLayout {
            reason: "S3TC output extent overflow",
        })?;
    if out.len() != output_len {
        return Err(PackError::LengthMismatch {
            expected: output_len,
            actual: out.len(),
        });
    }

    for block_y in 0..blocks_high {
        for block_x in 0..blocks_wide {
            let base = (block_y * blocks_wide + block_x) * block_bytes;
            let block = &src[base..base + block_bytes];
            // DXT3 and DXT5 put their 8 alpha bytes *first*; the colour block
            // that follows is byte-identical to a DXT1 block.
            let (alpha, color) = match format {
                DxtFormat::Dxt1 => (&block[..0], block),
                DxtFormat::Dxt3 | DxtFormat::Dxt5 => block.split_at(8),
            };
            let table = dxt_color_table(color, matches!(format, DxtFormat::Dxt1));
            let indices = u32::from_le_bytes([color[4], color[5], color[6], color[7]]);

            let alpha5 = match format {
                DxtFormat::Dxt5 => Some((
                    dxt5_alpha_table(alpha[0], alpha[1]),
                    // Six bytes of 3-bit indices, little-endian, texel 0 lowest.
                    u64::from_le_bytes([
                        alpha[2], alpha[3], alpha[4], alpha[5], alpha[6], alpha[7], 0, 0,
                    ]),
                )),
                _ => None,
            };
            let alpha3 = match format {
                DxtFormat::Dxt3 => Some(u64::from_le_bytes([
                    alpha[0], alpha[1], alpha[2], alpha[3], alpha[4], alpha[5], alpha[6], alpha[7],
                ])),
                _ => None,
            };

            for texel in 0..16usize {
                let x = block_x * 4 + texel % 4;
                let y = block_y * 4 + texel / 4;
                if x >= w || y >= h {
                    continue;
                }
                let mut rgba = table[((indices >> (texel * 2)) & 3) as usize];
                if let Some(packed) = alpha3 {
                    // 4 bits per texel, expanded by ×17 so 0xf maps to 255.
                    rgba[3] = (((packed >> (texel * 4)) & 0xf) as u8) * 17;
                } else if let Some((table, packed)) = alpha5 {
                    rgba[3] = table[((packed >> (texel * 3)) & 7) as usize];
                }
                let dst = (y * w + x) * 4;
                out[dst..dst + 4].copy_from_slice(&rgba);
            }
        }
    }
    Ok(())
}

/// Decode block-compressed texels in the standard S3TC layout to RGBA8888.
///
/// `src` must hold at least `ceil(w/4) * ceil(h/4)` whole blocks. Texels of a
/// partial edge block that fall outside the extent are decoded and discarded,
/// which is what makes a non-power-of-two extent work.
pub fn decode_dxt(src: &[u8], width: u32, height: u32, format: DxtFormat) -> Result<Vec<u8>> {
    let blocks_wide = width.div_ceil(4).max(1) as usize;
    let blocks_high = height.div_ceil(4).max(1) as usize;
    let block_bytes = format.block_bytes();
    let needed = blocks_wide
        .checked_mul(blocks_high)
        .and_then(|blocks| blocks.checked_mul(block_bytes))
        .ok_or_else(|| Error::Malformed("S3TC source extent overflow".into()))?;
    if src.len() < needed {
        return Err(Error::Truncated {
            offset: 0,
            needed,
            available: src.len(),
        });
    }
    let output_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|count| count.checked_mul(4))
        .ok_or_else(|| Error::Malformed("S3TC output extent overflow".into()))?;
    let mut out = vec![0u8; output_len];
    decode_dxt_into(src, width, height, format, &mut out)?;
    Ok(out)
}

/// Decode uncompressed texels described by channel masks to RGBA8888.
///
/// Texels are read little-endian at `bits_per_pixel / 8` bytes each, rows tight
/// against one another. A zero alpha mask yields opaque texels.
pub fn decode_masked(
    src: &[u8],
    width: u32,
    height: u32,
    bits_per_pixel: u32,
    masks: ChannelMasks,
) -> Result<Vec<u8>> {
    let texel_bytes = (bits_per_pixel / 8) as usize;
    if texel_bytes == 0 || texel_bytes > 4 || !bits_per_pixel.is_multiple_of(8) {
        return Err(Error::Unsupported(format!(
            "DDS {bits_per_pixel}-bit uncompressed texel"
        )));
    }
    let (width, height) = (width as usize, height as usize);
    let count = width
        .checked_mul(height)
        .ok_or_else(|| Error::Malformed("masked pixel count overflow".into()))?;
    let needed = count
        .checked_mul(texel_bytes)
        .ok_or_else(|| Error::Malformed("masked pixel source extent overflow".into()))?;
    if src.len() < needed {
        return Err(Error::Truncated {
            offset: 0,
            needed,
            available: src.len(),
        });
    }

    let channel = |mask: u32| -> (u32, u32) {
        if mask == 0 {
            (0, 0)
        } else {
            (
                mask.trailing_zeros(),
                32 - mask.leading_zeros() - mask.trailing_zeros(),
            )
        }
    };
    let (r_shift, r_bits) = channel(masks.red);
    let (g_shift, g_bits) = channel(masks.green);
    let (b_shift, b_bits) = channel(masks.blue);
    let (a_shift, a_bits) = channel(masks.alpha);

    let output_len = count
        .checked_mul(4)
        .ok_or_else(|| Error::Malformed("masked pixel output extent overflow".into()))?;
    let mut out = vec![0u8; output_len];
    for i in 0..count {
        let mut texel = 0u32;
        for byte in 0..texel_bytes {
            texel |= u32::from(src[i * texel_bytes + byte]) << (byte * 8);
        }
        out[i * 4] = expand_channel((texel & masks.red) >> r_shift, r_bits);
        out[i * 4 + 1] = expand_channel((texel & masks.green) >> g_shift, g_bits);
        out[i * 4 + 2] = expand_channel((texel & masks.blue) >> b_shift, b_bits);
        out[i * 4 + 3] = if masks.alpha == 0 {
            255
        } else {
            expand_channel((texel & masks.alpha) >> a_shift, a_bits)
        };
    }
    Ok(out)
}

fn quantize_channel(value: u8, bits: u32) -> u32 {
    if bits == 0 {
        return 0;
    }
    if bits < 8 {
        return u32::from(value >> (8 - bits));
    }
    if bits == 8 {
        return u32::from(value);
    }
    let extra = bits - 8;
    let v = u32::from(value);
    if extra < 8 {
        (v << extra) | (v >> (8 - extra))
    } else {
        v << extra
    }
}

/// Encode tightly packed RGBA8888 pixels into uncompressed texels described by
/// channel masks.
///
/// Inverse of [`decode_masked`]: writes `bits_per_pixel / 8` little-endian
/// bytes per texel. When `masks.alpha == 0`, the alpha channel is omitted.
/// Any texel decoded by [`decode_masked`] with contiguous masks round-trips
/// losslessly through `encode_masked`.
pub fn encode_masked(
    rgba: &[u8],
    width: u32,
    height: u32,
    bits_per_pixel: u32,
    masks: ChannelMasks,
) -> Result<Vec<u8>> {
    let texel_bytes = (bits_per_pixel / 8) as usize;
    if texel_bytes == 0 || texel_bytes > 4 || !bits_per_pixel.is_multiple_of(8) {
        return Err(Error::Unsupported(format!(
            "DDS {bits_per_pixel}-bit uncompressed texel"
        )));
    }
    let (width, height) = (width as usize, height as usize);
    let count = width
        .checked_mul(height)
        .ok_or_else(|| Error::Malformed("masked pixel count overflow".into()))?;
    let needed_rgba = count
        .checked_mul(4)
        .ok_or_else(|| Error::Malformed("masked pixel input extent overflow".into()))?;
    if rgba.len() < needed_rgba {
        return Err(Error::Truncated {
            offset: 0,
            needed: needed_rgba,
            available: rgba.len(),
        });
    }
    if rgba.len() != needed_rgba {
        return Err(Error::Malformed(format!(
            "masked pixel RGBA input length mismatch: expected {needed_rgba}, got {}",
            rgba.len()
        )));
    }
    let output_len = count
        .checked_mul(texel_bytes)
        .ok_or_else(|| Error::Malformed("masked pixel output extent overflow".into()))?;

    let channel = |mask: u32| -> (u32, u32) {
        if mask == 0 {
            (0, 0)
        } else {
            (
                mask.trailing_zeros(),
                32 - mask.leading_zeros() - mask.trailing_zeros(),
            )
        }
    };
    let (r_shift, r_bits) = channel(masks.red);
    let (g_shift, g_bits) = channel(masks.green);
    let (b_shift, b_bits) = channel(masks.blue);
    let (a_shift, a_bits) = channel(masks.alpha);

    let mut out = vec![0u8; output_len];
    for i in 0..count {
        let r = (quantize_channel(rgba[i * 4], r_bits) << r_shift) & masks.red;
        let g = (quantize_channel(rgba[i * 4 + 1], g_bits) << g_shift) & masks.green;
        let b = (quantize_channel(rgba[i * 4 + 2], b_bits) << b_shift) & masks.blue;
        let a = if masks.alpha == 0 {
            0
        } else {
            (quantize_channel(rgba[i * 4 + 3], a_bits) << a_shift) & masks.alpha
        };
        let texel = r | g | b | a;
        let le = texel.to_le_bytes();
        out[i * texel_bytes..(i + 1) * texel_bytes].copy_from_slice(&le[..texel_bytes]);
    }
    Ok(out)
}

impl DxtFormat {
    /// Bytes occupied by one 4×4 block.
    pub fn block_bytes(self) -> usize {
        match self {
            DxtFormat::Dxt1 => 8,
            DxtFormat::Dxt3 | DxtFormat::Dxt5 => 16,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_masks_are_total_including_zero_and_full_width() {
        for mask in [1, 0x1f, 0xff00, 0xffff_ffff] {
            assert!(is_contiguous(mask));
        }
        for mask in [0, 0x101, 0x8000_0001] {
            assert!(!is_contiguous(mask));
        }
    }

    #[test]
    fn dxt_clips_partial_edges_and_keeps_distinct_alpha_rules() {
        let color = [0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            decode_dxt(&color, 1, 1, DxtFormat::Dxt1).unwrap(),
            [0, 0, 0, 0]
        );
        let block = [vec![0xff; 8], color.to_vec()].concat();
        assert_eq!(
            decode_dxt(&block, 1, 1, DxtFormat::Dxt3).unwrap(),
            [170, 170, 170, 255]
        );
        assert_eq!(
            decode_dxt(&block, 1, 1, DxtFormat::Dxt5).unwrap(),
            [170, 170, 170, 255]
        );
        assert!(matches!(
            decode_dxt(&color[..7], 1, 1, DxtFormat::Dxt1),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn masked_pixels_reject_partial_byte_widths_and_truncation() {
        let masks = ChannelMasks {
            red: 0xf800,
            green: 0x7e0,
            blue: 0x1f,
            alpha: 0,
        };
        assert_eq!(
            decode_masked(&[0xff, 0xff], 1, 1, 16, masks).unwrap(),
            [255; 4]
        );
        assert!(decode_masked(&[0xff, 0xff], 1, 1, 17, masks).is_err());
        assert!(matches!(
            decode_masked(&[0], 1, 1, 16, masks),
            Err(Error::Truncated { .. })
        ));
        assert!(decode_masked(&[], u32::MAX, u32::MAX, 32, masks).is_err());
    }

    #[test]
    fn encode_masked_round_trips_16bit_24bit_and_32bit_layouts() {
        // RGB565
        let rgb565 = ChannelMasks {
            red: 0xF800,
            green: 0x07E0,
            blue: 0x001F,
            alpha: 0,
        };
        let raw16 = [0x00, 0x00, 0x1F, 0x00, 0xE0, 0x07, 0x00, 0xF8, 0xFF, 0xFF];
        let rgba = decode_masked(&raw16, 5, 1, 16, rgb565).unwrap();
        let reencoded = encode_masked(&rgba, 5, 1, 16, rgb565).unwrap();
        assert_eq!(reencoded, raw16);

        // BGR888 (24-bit)
        let bgr888 = ChannelMasks {
            red: 0x00FF_0000,
            green: 0x0000_FF00,
            blue: 0x0000_00FF,
            alpha: 0,
        };
        let raw24 = [0x11, 0x22, 0x33, 0xAA, 0xBB, 0xCC];
        let rgba24 = decode_masked(&raw24, 2, 1, 24, bgr888).unwrap();
        assert_eq!(encode_masked(&rgba24, 2, 1, 24, bgr888).unwrap(), raw24);

        // BGRA8888 (32-bit)
        let bgra8888 = ChannelMasks {
            red: 0x00FF_0000,
            green: 0x0000_FF00,
            blue: 0x0000_00FF,
            alpha: 0xFF00_0000,
        };
        let raw32 = [0x10, 0x20, 0x30, 0x80, 0xFF, 0x00, 0x55, 0xFF];
        let rgba32 = decode_masked(&raw32, 2, 1, 32, bgra8888).unwrap();
        assert_eq!(encode_masked(&rgba32, 2, 1, 32, bgra8888).unwrap(), raw32);

        // Validation
        assert!(encode_masked(&[0u8; 3], 1, 1, 16, rgb565).is_err());
        assert!(encode_masked(&[0u8; 8], 1, 1, 16, rgb565).is_err());
        assert!(encode_masked(&[0u8; 4], 1, 1, 12, rgb565).is_err());
    }
}
