//! Pure `no_std + alloc` GIF87a/89a decoder and GIF89a LZW encoder.
//!
//! Zero dependency on `formatkit-pixel`. Enforces `min_code_size` in `2..=8`,
//! the 12-bit (4096-code) LZW ceiling, and a cumulative `max_output_bytes`
//! budget across canvas and frame buffers to block multi-frame GIF bombs.

use crate::prelude::*;

use formatkit_core::{Error, Image, Result};

/// GIF format revision from the 6-byte file signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GifVersion {
    /// `GIF87a`
    Gif87a,
    /// `GIF89a`
    Gif89a,
}

/// Frame disposal method from a GIF89a Graphic Control Extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GifDisposal {
    /// `0`: No disposal specified.
    #[default]
    Unspecified,
    /// `1`: Leave the frame in place.
    None,
    /// `2`: Clear the frame rectangle to transparent background.
    RestoreBackground,
    /// `3`: Restore the canvas to its state prior to rendering this frame.
    RestorePrevious,
}

impl GifDisposal {
    #[inline]
    const fn from_bits(bits: u8) -> Self {
        match bits {
            1 => Self::None,
            2 => Self::RestoreBackground,
            3 => Self::RestorePrevious,
            _ => Self::Unspecified,
        }
    }

    #[inline]
    const fn to_bits(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::None => 1,
            Self::RestoreBackground => 2,
            Self::RestorePrevious => 3,
        }
    }
}

/// One composited RGBA8888 frame decoded from a GIF stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GifFrame {
    /// Sub-frame left offset within the logical screen.
    pub left: u16,
    /// Sub-frame top offset within the logical screen.
    pub top: u16,
    /// Sub-frame width in pixels.
    pub width: u16,
    /// Sub-frame height in pixels.
    pub height: u16,
    /// Frame delay in centiseconds (`1/100` s).
    pub delay_cs: u16,
    /// Disposal method declared for this frame.
    pub disposal: GifDisposal,
    /// Optional transparent palette index for this frame.
    pub transparent_index: Option<u8>,
    /// Full logical-screen composited RGBA8888 pixels (`canvas_width * canvas_height * 4` bytes).
    pub rgba: Vec<u8>,
}

/// Decoded GIF logical screen and composited frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GifImage {
    /// Signature revision (`GIF87a` or `GIF89a`).
    pub version: GifVersion,
    /// Logical screen width in pixels.
    pub width: u16,
    /// Logical screen height in pixels.
    pub height: u16,
    /// Global color table background index from the logical screen descriptor.
    pub background_index: u8,
    /// Decoded and composited RGBA8888 frames in stream order.
    pub frames: Vec<GifFrame>,
}

/// One indexed frame input for [`encode_gif`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GifEncodeFrame<'a> {
    /// Sub-frame left offset within the logical screen (default `0`).
    pub left: u16,
    /// Sub-frame top offset within the logical screen (default `0`).
    pub top: u16,
    /// Sub-frame width in pixels (must be `>= 1`).
    pub width: u16,
    /// Sub-frame height in pixels (must be `>= 1`).
    pub height: u16,
    /// Frame delay in centiseconds (`1/100` s, default `0`).
    pub delay_cs: u16,
    /// Disposal method (default [`GifDisposal::Unspecified`]).
    pub disposal: GifDisposal,
    /// Optional transparent palette index (default `None`).
    pub transparent_index: Option<u8>,
    /// Row-major palette indices (`width * height` bytes).
    pub indices: &'a [u8],
}

impl<'a> GifEncodeFrame<'a> {
    /// Construct a [`GifEncodeFrame`] at `(0, 0)` with zero delay and no transparency.
    #[must_use]
    pub const fn new(width: u16, height: u16, indices: &'a [u8]) -> Self {
        Self {
            left: 0,
            top: 0,
            width,
            height,
            delay_cs: 0,
            disposal: GifDisposal::Unspecified,
            transparent_index: None,
            indices,
        }
    }

    /// Set [`GifEncodeFrame::left`] and [`GifEncodeFrame::top`].
    #[must_use]
    pub const fn with_offset(mut self, left: u16, top: u16) -> Self {
        self.left = left;
        self.top = top;
        self
    }

    /// Set [`GifEncodeFrame::delay_cs`].
    #[must_use]
    pub const fn with_delay_cs(mut self, delay_cs: u16) -> Self {
        self.delay_cs = delay_cs;
        self
    }

    /// Set [`GifEncodeFrame::disposal`].
    #[must_use]
    pub const fn with_disposal(mut self, disposal: GifDisposal) -> Self {
        self.disposal = disposal;
        self
    }

    /// Set [`GifEncodeFrame::transparent_index`].
    #[must_use]
    pub const fn with_transparent_index(mut self, index: Option<u8>) -> Self {
        self.transparent_index = index;
        self
    }
}

#[inline]
fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *src.get(*pos).ok_or(Error::Truncated {
        offset: *pos,
        needed: 1,
        available: 0,
    })?;
    *pos += 1;
    Ok(b)
}

#[inline]
fn read_u16_le(src: &[u8], pos: &mut usize) -> Result<u16> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| Error::Malformed("GIF offset overflow".into()))?;
    let s = src.get(*pos..end).ok_or(Error::Truncated {
        offset: *pos,
        needed: 2,
        available: src.len().saturating_sub(*pos),
    })?;
    *pos = end;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_slice<'a>(src: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| Error::Malformed("GIF offset overflow".into()))?;
    let s = src.get(*pos..end).ok_or(Error::Truncated {
        offset: *pos,
        needed: len,
        available: src.len().saturating_sub(*pos),
    })?;
    *pos = end;
    Ok(s)
}

fn skip_sub_blocks(src: &[u8], pos: &mut usize) -> Result<()> {
    loop {
        let len = usize::from(read_u8(src, pos)?);
        if len == 0 {
            return Ok(());
        }
        let _ = read_slice(src, pos, len)?;
    }
}

fn read_sub_blocks(src: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    loop {
        let len = usize::from(read_u8(src, pos)?);
        if len == 0 {
            return Ok(data);
        }
        let chunk = read_slice(src, pos, len)?;
        data.extend_from_slice(chunk);
    }
}

/// Configuration for [`decode_gif_lzw_raw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GifLzwConfig {
    /// Minimum LZW code size in bits (must be in `2..=8`).
    pub min_code_size: u8,
    /// Maximum decoded output bytes permitted before returning
    /// [`Error::ResourceLimit`].
    pub max_output: usize,
    /// When `true`, hitting end of input before an EOI code returns the bytes
    /// decoded so far instead of [`Error::Truncated`] (default `false`).
    pub allow_partial_eof: bool,
}

impl GifLzwConfig {
    /// Construct a [`GifLzwConfig`] with `min_code_size`, `max_output`, and
    /// `allow_partial_eof: false`.
    #[must_use]
    pub const fn new(min_code_size: u8, max_output: usize) -> Self {
        Self {
            min_code_size,
            max_output,
            allow_partial_eof: false,
        }
    }

    /// Set [`Self::allow_partial_eof`].
    #[must_use]
    pub const fn with_allow_partial_eof(mut self, allow: bool) -> Self {
        self.allow_partial_eof = allow;
        self
    }
}

/// Reusable dictionary and expansion-stack scratch space for GIF-LZW decoding.
///
/// Reusing a single [`GifLzwScratch`] across [`decode_gif_lzw_raw_into`] calls
/// avoids re-allocating the 4096-entry LZW dictionary (~12 KiB) per stream.
#[derive(Debug, Clone)]
pub struct GifLzwScratch {
    prefix: Vec<u16>,
    suffix: Vec<u8>,
    stack: Vec<u8>,
}

impl GifLzwScratch {
    /// Allocate a fresh [`GifLzwScratch`] ready for reuse across streams.
    #[must_use]
    pub fn new() -> Self {
        Self {
            prefix: vec![0u16; 4096],
            suffix: vec![0u8; 4096],
            stack: Vec::with_capacity(256),
        }
    }

    fn prepare(&mut self, clear_code: u16) {
        if self.prefix.len() < 4096 {
            self.prefix.resize(4096, 0);
        }
        if self.suffix.len() < 4096 {
            self.suffix.resize(4096, 0);
        }
        for (i, slot) in self
            .suffix
            .iter_mut()
            .enumerate()
            .take(usize::from(clear_code))
        {
            *slot = i as u8;
        }
        self.stack.clear();
    }
}

impl Default for GifLzwScratch {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LzwOutputPolicy {
    /// Reject any stream whose decoded output would exceed `max` bytes with
    /// [`Error::ResourceLimit`].
    Bounded { max: usize },
    /// Frame-recovery policy used by standard GIF frame decoding: stop once
    /// `expected` pixels are produced, discard excess pixels within the final
    /// code, and zero-fill if the stream terminates early.
    FrameExactOrPad { expected: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LzwEofPolicy {
    RequireEndCode,
    AllowPartial,
}

fn decode_gif_lzw_core(
    data: &[u8],
    min_code_size: u8,
    output_policy: LzwOutputPolicy,
    eof_policy: LzwEofPolicy,
    scratch: &mut GifLzwScratch,
    out: &mut Vec<u8>,
) -> Result<usize> {
    if !(2..=8).contains(&min_code_size) {
        return Err(Error::InvalidField {
            what: "GIF LZW min_code_size",
            value: u64::from(min_code_size),
        });
    }
    let clear_code = 1u16 << min_code_size;
    let eoi_code = clear_code + 1;
    let mut code_size = u32::from(min_code_size) + 1;
    let mut next_code = eoi_code + 1;

    scratch.prepare(clear_code);

    let start_len = out.len();
    let initial_hint = match output_policy {
        LzwOutputPolicy::Bounded { max } => max.min(64 * 1024),
        LzwOutputPolicy::FrameExactOrPad { expected } => expected.min(64 * 1024),
    };
    out.reserve(initial_hint);

    let mut bit_buf = 0u32;
    let mut bit_count = 0u32;
    let mut byte_idx = 0usize;
    let mut prev_code: Option<u16> = None;
    let mut first_byte = 0u8;
    let mut saw_eoi = false;

    loop {
        if let LzwOutputPolicy::FrameExactOrPad { expected } = output_policy {
            if out.len() - start_len >= expected {
                break;
            }
        }
        while bit_count < code_size {
            let Some(&b) = data.get(byte_idx) else {
                break;
            };
            byte_idx += 1;
            bit_buf |= u32::from(b) << bit_count;
            bit_count += 8;
        }
        if bit_count < code_size {
            break;
        }
        let code = (bit_buf & ((1u32 << code_size) - 1)) as u16;
        bit_buf >>= code_size;
        bit_count -= code_size;

        if code == clear_code {
            code_size = u32::from(min_code_size) + 1;
            next_code = eoi_code + 1;
            prev_code = None;
            continue;
        }
        if code == eoi_code {
            saw_eoi = true;
            break;
        }

        let in_code = code;
        scratch.stack.clear();
        let mut cur = if code < next_code {
            code
        } else if code == next_code {
            let Some(prev) = prev_code else {
                return Err(Error::Malformed("GIF LZW KwKwK without prior code".into()));
            };
            scratch.stack.push(first_byte);
            prev
        } else {
            return Err(Error::Malformed("GIF LZW code out of range".into()));
        };

        let mut steps = 0usize;
        while cur >= clear_code {
            steps += 1;
            if steps > 4096 {
                return Err(Error::Malformed("GIF LZW dictionary cycle".into()));
            }
            scratch.stack.push(scratch.suffix[usize::from(cur)]);
            cur = scratch.prefix[usize::from(cur)];
        }
        first_byte = scratch.suffix[usize::from(cur)];
        scratch.stack.push(first_byte);

        let produced = out.len() - start_len;
        match output_policy {
            LzwOutputPolicy::Bounded { max } => {
                let new_len = produced.saturating_add(scratch.stack.len());
                if new_len > max {
                    return Err(Error::ResourceLimit {
                        resource: "GIF LZW output",
                        requested: new_len as u64,
                        limit: max as u64,
                    });
                }
                while let Some(px) = scratch.stack.pop() {
                    out.push(px);
                }
            }
            LzwOutputPolicy::FrameExactOrPad { expected } => {
                while let Some(px) = scratch.stack.pop() {
                    if out.len() - start_len < expected {
                        out.push(px);
                    }
                }
            }
        }

        if let Some(prev) = prev_code {
            if next_code < 4096 {
                scratch.prefix[usize::from(next_code)] = prev;
                scratch.suffix[usize::from(next_code)] = first_byte;
                next_code += 1;
                if next_code == (1u16 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev_code = Some(in_code);
    }

    if !saw_eoi && eof_policy == LzwEofPolicy::RequireEndCode {
        return Err(Error::Truncated {
            offset: byte_idx,
            needed: 1,
            available: 0,
        });
    }

    if let LzwOutputPolicy::FrameExactOrPad { expected } = output_policy {
        let produced = out.len() - start_len;
        if produced < expected {
            out.resize(start_len + expected, 0);
        }
    }

    Ok(out.len() - start_len)
}

/// Decode a raw LSB-first GIF-LZW bitstream (without GIF sub-block framing)
/// into `out`, reusing `scratch` to avoid per-call dictionary allocations.
///
/// Appends decoded bytes to `out` and returns the number of bytes appended.
/// On error, `out` is truncated back to its original length.
pub fn decode_gif_lzw_raw_into(
    data: &[u8],
    config: &GifLzwConfig,
    scratch: &mut GifLzwScratch,
    out: &mut Vec<u8>,
) -> Result<usize> {
    let start_len = out.len();
    let eof_policy = if config.allow_partial_eof {
        LzwEofPolicy::AllowPartial
    } else {
        LzwEofPolicy::RequireEndCode
    };
    let res = decode_gif_lzw_core(
        data,
        config.min_code_size,
        LzwOutputPolicy::Bounded {
            max: config.max_output,
        },
        eof_policy,
        scratch,
        out,
    );
    if res.is_err() {
        out.truncate(start_len);
    }
    res
}

/// Decode a raw LSB-first GIF-LZW bitstream (without GIF sub-block framing)
/// using [`GifLzwConfig`].
///
/// Validates `config.min_code_size` in `2..=8` before allocating dictionary
/// tables, enforces the 12-bit (4096-code) ceiling, and rejects outputs
/// exceeding `config.max_output` via [`Error::ResourceLimit`].
///
/// For repeated decodes, prefer [`decode_gif_lzw_raw_into`] with a reusable
/// [`GifLzwScratch`].
///
/// # Examples
///
/// ```
/// use formatkit_image::{decode_gif_lzw_raw, GifLzwConfig};
///
/// // min_code_size = 2 -> clear=4, eoi=5, initial width=3 bits (widens to 4 bits before EOI).
/// // Codes: 4 (clear), 0, 1, 2, 5 (eoi) -> LSB-packed bytes [0x44, 0x54].
/// let raw = [0x44u8, 0x54u8];
/// let decoded = decode_gif_lzw_raw(&raw, &GifLzwConfig::new(2, 16)).unwrap();
/// assert_eq!(decoded, [0, 1, 2]);
/// ```
pub fn decode_gif_lzw_raw(data: &[u8], config: &GifLzwConfig) -> Result<Vec<u8>> {
    if !(2..=8).contains(&config.min_code_size) {
        return Err(Error::InvalidField {
            what: "GIF LZW min_code_size",
            value: u64::from(config.min_code_size),
        });
    }
    let mut scratch = GifLzwScratch::new();
    let mut out = Vec::new();
    decode_gif_lzw_raw_into(data, config, &mut scratch, &mut out)?;
    Ok(out)
}

fn deinterlace_row(y: usize, height: usize) -> usize {
    // Pass 1: every 8th row starting at 0
    // Pass 2: every 8th row starting at 4
    // Pass 3: every 4th row starting at 2
    // Pass 4: every 2nd row starting at 1
    const STARTS: [usize; 4] = [0, 4, 2, 1];
    const STEPS: [usize; 4] = [8, 8, 4, 2];
    let mut rem = y;
    for pass in 0..4 {
        let start = STARTS[pass];
        let step = STEPS[pass];
        if start >= height {
            continue;
        }
        let rows_in_pass = (height - 1 - start) / step + 1;
        if rem < rows_in_pass {
            return start + rem * step;
        }
        rem -= rows_in_pass;
    }
    y.min(height.saturating_sub(1))
}

fn decode_gif_inner(
    bytes: &[u8],
    max_output_bytes: usize,
    max_pixels: Option<u64>,
    first_frame_only: bool,
) -> Result<GifImage> {
    let mut pos = 0usize;
    let sig = read_slice(bytes, &mut pos, 6)?;
    let version = match sig {
        b"GIF87a" => GifVersion::Gif87a,
        b"GIF89a" => GifVersion::Gif89a,
        _ => {
            return Err(Error::Malformed("invalid GIF signature".into()));
        }
    };

    let width = read_u16_le(bytes, &mut pos)?;
    let height = read_u16_le(bytes, &mut pos)?;
    let lsd_packed = read_u8(bytes, &mut pos)?;
    let background_index = read_u8(bytes, &mut pos)?;
    let _aspect = read_u8(bytes, &mut pos)?;

    if width == 0 || height == 0 {
        return Err(Error::InvalidField {
            what: "GIF logical screen dimensions",
            value: 0,
        });
    }

    if let Some(limit) = max_pixels {
        let pixels = u64::from(width) * u64::from(height);
        if pixels > limit {
            return Err(Error::ResourceLimit {
                resource: "GIF pixels",
                requested: pixels,
                limit,
            });
        }
    }

    let canvas_bytes = usize::from(width)
        .checked_mul(usize::from(height))
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| Error::Malformed("GIF canvas byte length overflow".into()))?;
    if canvas_bytes > max_output_bytes {
        return Err(Error::ResourceLimit {
            resource: "GIF output bytes",
            requested: canvas_bytes as u64,
            limit: max_output_bytes as u64,
        });
    }

    let global_palette = if (lsd_packed & 0x80) != 0 {
        let count = 1usize << ((lsd_packed & 0x07) + 1);
        let raw = read_slice(bytes, &mut pos, count * 3)?;
        Some(raw)
    } else {
        None
    };

    let mut canvas = vec![0u8; canvas_bytes];
    let mut prev_canvas: Option<Vec<u8>> = None;
    let mut cumulative_bytes = canvas_bytes;
    let mut frames = Vec::new();
    let mut lzw_scratch = GifLzwScratch::new();
    let mut indices = Vec::new();

    let mut gce_delay_cs = 0u16;
    let mut gce_disposal = GifDisposal::Unspecified;
    let mut gce_transparent: Option<u8> = None;

    while pos < bytes.len() {
        let introducer = read_u8(bytes, &mut pos)?;
        match introducer {
            0x3B => break, // Trailer
            0x00 => continue,
            0x21 => {
                // Extension
                let label = read_u8(bytes, &mut pos)?;
                if label == 0xF9 {
                    let block_size = read_u8(bytes, &mut pos)?;
                    if block_size != 4 {
                        return Err(Error::Malformed(
                            "GIF graphic control extension must be 4 bytes".into(),
                        ));
                    }
                    let gce_packed = read_u8(bytes, &mut pos)?;
                    gce_delay_cs = read_u16_le(bytes, &mut pos)?;
                    let trans_idx = read_u8(bytes, &mut pos)?;
                    gce_disposal = GifDisposal::from_bits((gce_packed >> 2) & 0x07);
                    gce_transparent = if (gce_packed & 0x01) != 0 {
                        Some(trans_idx)
                    } else {
                        None
                    };
                    skip_sub_blocks(bytes, &mut pos)?;
                } else {
                    skip_sub_blocks(bytes, &mut pos)?;
                }
            }
            0x2C => {
                // Image Descriptor
                let left = read_u16_le(bytes, &mut pos)?;
                let top = read_u16_le(bytes, &mut pos)?;
                let fw = read_u16_le(bytes, &mut pos)?;
                let fh = read_u16_le(bytes, &mut pos)?;
                let img_packed = read_u8(bytes, &mut pos)?;

                if fw == 0 || fh == 0 {
                    return Err(Error::InvalidField {
                        what: "GIF frame dimensions",
                        value: 0,
                    });
                }
                if usize::from(left) + usize::from(fw) > usize::from(width)
                    || usize::from(top) + usize::from(fh) > usize::from(height)
                {
                    return Err(Error::Malformed(
                        "GIF frame rectangle exceeds logical screen".into(),
                    ));
                }

                let local_palette = if (img_packed & 0x80) != 0 {
                    let count = 1usize << ((img_packed & 0x07) + 1);
                    Some(read_slice(bytes, &mut pos, count * 3)?)
                } else {
                    None
                };
                let palette = local_palette
                    .or(global_palette)
                    .ok_or_else(|| Error::Malformed("GIF frame has no color table".into()))?;
                let palette_len = palette.len() / 3;

                // Enforce cumulative output budget before allocating sub-blocks or running LZW.
                let next_total =
                    cumulative_bytes
                        .checked_add(canvas_bytes)
                        .ok_or(Error::ResourceLimit {
                            resource: "GIF output bytes",
                            requested: u64::MAX,
                            limit: max_output_bytes as u64,
                        })?;
                if !first_frame_only && next_total > max_output_bytes {
                    return Err(Error::ResourceLimit {
                        resource: "GIF output bytes",
                        requested: next_total as u64,
                        limit: max_output_bytes as u64,
                    });
                }

                let min_code_size = read_u8(bytes, &mut pos)?;
                let compressed = read_sub_blocks(bytes, &mut pos)?;
                let frame_pixels = usize::from(fw) * usize::from(fh);
                indices.clear();
                decode_gif_lzw_core(
                    &compressed,
                    min_code_size,
                    LzwOutputPolicy::FrameExactOrPad {
                        expected: frame_pixels,
                    },
                    LzwEofPolicy::AllowPartial,
                    &mut lzw_scratch,
                    &mut indices,
                )?;

                if gce_disposal == GifDisposal::RestorePrevious && !first_frame_only {
                    prev_canvas = Some(canvas.clone());
                }

                let interlaced = (img_packed & 0x40) != 0;
                let canvas_w = usize::from(width);
                let fw_usize = usize::from(fw);
                let fh_usize = usize::from(fh);

                for src_y in 0..fh_usize {
                    let dst_y = usize::from(top)
                        + if interlaced {
                            deinterlace_row(src_y, fh_usize)
                        } else {
                            src_y
                        };
                    for src_x in 0..fw_usize {
                        let idx = indices[src_y * fw_usize + src_x];
                        if gce_transparent == Some(idx) {
                            continue;
                        }
                        let ci = usize::from(idx);
                        if ci < palette_len {
                            let off = (dst_y * canvas_w + usize::from(left) + src_x) * 4;
                            canvas[off] = palette[ci * 3];
                            canvas[off + 1] = palette[ci * 3 + 1];
                            canvas[off + 2] = palette[ci * 3 + 2];
                            canvas[off + 3] = 255;
                        }
                    }
                }

                if first_frame_only {
                    frames.push(GifFrame {
                        left,
                        top,
                        width: fw,
                        height: fh,
                        delay_cs: gce_delay_cs,
                        disposal: gce_disposal,
                        transparent_index: gce_transparent,
                        rgba: canvas,
                    });
                    return Ok(GifImage {
                        version,
                        width,
                        height,
                        background_index,
                        frames,
                    });
                }

                cumulative_bytes = next_total;
                frames.push(GifFrame {
                    left,
                    top,
                    width: fw,
                    height: fh,
                    delay_cs: gce_delay_cs,
                    disposal: gce_disposal,
                    transparent_index: gce_transparent,
                    rgba: canvas.clone(),
                });

                match gce_disposal {
                    GifDisposal::RestoreBackground => {
                        for y in usize::from(top)..usize::from(top) + fh_usize {
                            let row_start = (y * canvas_w + usize::from(left)) * 4;
                            canvas[row_start..row_start + fw_usize * 4].fill(0);
                        }
                    }
                    GifDisposal::RestorePrevious => {
                        if let Some(prev) = prev_canvas.take() {
                            canvas = prev;
                        }
                    }
                    GifDisposal::Unspecified | GifDisposal::None => {}
                }

                gce_delay_cs = 0;
                gce_disposal = GifDisposal::Unspecified;
                gce_transparent = None;
            }
            other => {
                return Err(Error::InvalidField {
                    what: "GIF block introducer",
                    value: u64::from(other),
                });
            }
        }
    }

    if frames.is_empty() {
        return Err(Error::Malformed("GIF contains no image frames".into()));
    }

    Ok(GifImage {
        version,
        width,
        height,
        background_index,
        frames,
    })
}

/// Decode all frames of a GIF87a/89a stream into composited RGBA8888 frames.
///
/// Enforces `max_output_bytes` across the cumulative working canvas and all
/// emitted frame buffers to prevent multi-frame GIF memory bombs.
pub fn decode_gif(bytes: &[u8], max_output_bytes: usize) -> Result<GifImage> {
    decode_gif_inner(bytes, max_output_bytes, None, false)
}

/// Decode only the first frame of a GIF87a/89a stream into an RGBA8888 [`Image`],
/// enforcing `max_pixels` before allocating.
pub fn decode_gif_first_frame_rgba(bytes: &[u8], max_pixels: u64) -> Result<Image> {
    let max_output_bytes = usize::try_from(max_pixels.saturating_mul(4)).unwrap_or(usize::MAX);
    let mut img = decode_gif_inner(bytes, max_output_bytes, Some(max_pixels), true)?;
    let frame = img.frames.swap_remove(0);
    Image::try_new(u32::from(img.width), u32::from(img.height), frame.rgba)
}

fn check_gif_output_limit(current: usize, add: usize, max_bytes: usize) -> Result<usize> {
    let next = current.checked_add(add).ok_or(Error::ResourceLimit {
        resource: "GIF output bytes",
        requested: u64::MAX,
        limit: max_bytes as u64,
    })?;
    if next > max_bytes {
        return Err(Error::ResourceLimit {
            resource: "GIF output bytes",
            requested: next as u64,
            limit: max_bytes as u64,
        });
    }
    Ok(next)
}

struct LzwBitWriter {
    bytes: Vec<u8>,
    bit_buf: u32,
    bit_count: u32,
    base_out_len: usize,
    max_bytes: usize,
}

impl LzwBitWriter {
    fn new(base_out_len: usize, max_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            bit_buf: 0,
            bit_count: 0,
            base_out_len,
            max_bytes,
        }
    }

    #[inline]
    fn push_byte(&mut self, byte: u8) -> Result<()> {
        let next_lzw_len = self.bytes.len() + 1;
        let sub_block_bytes = next_lzw_len.saturating_add(next_lzw_len.div_ceil(255));
        check_gif_output_limit(self.base_out_len, sub_block_bytes, self.max_bytes)?;
        self.bytes.push(byte);
        Ok(())
    }

    #[inline]
    fn write_code(&mut self, code: u16, width: u32) -> Result<()> {
        self.bit_buf |= u32::from(code) << self.bit_count;
        self.bit_count += width;
        while self.bit_count >= 8 {
            self.push_byte((self.bit_buf & 0xFF) as u8)?;
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>> {
        if self.bit_count > 0 {
            self.push_byte((self.bit_buf & 0xFF) as u8)?;
        }
        Ok(self.bytes)
    }
}

fn encode_gif_lzw(
    indices: &[u8],
    min_code_size: u8,
    base_out_len: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    const TABLE_SIZE: usize = 8192;
    const EMPTY: u32 = u32::MAX;

    let clear_code = 1u16 << min_code_size;
    let eoi_code = clear_code + 1;
    let mut code_size = u32::from(min_code_size) + 1;
    let mut next_code = eoi_code + 1;

    // Open-addressed hash table mapping (prefix: u16, suffix: u8) -> code: u16.
    // Entry packs (key: 20 bits) in keys[slot], code in vals[slot].
    let mut keys = vec![EMPTY; TABLE_SIZE];
    let mut vals = vec![0u16; TABLE_SIZE];

    let mut writer = LzwBitWriter::new(base_out_len, max_bytes);
    writer.write_code(clear_code, code_size)?;

    if indices.is_empty() {
        writer.write_code(eoi_code, code_size)?;
        return writer.finish();
    }

    let mut prefix = u16::from(indices[0]);
    for &byte in &indices[1..] {
        let key = (u32::from(prefix) << 8) | u32::from(byte);
        let mut slot = ((key.wrapping_mul(2654435761)) >> 19) as usize & (TABLE_SIZE - 1);
        let mut found = None;
        loop {
            let k = keys[slot];
            if k == EMPTY {
                break;
            }
            if k == key {
                found = Some(vals[slot]);
                break;
            }
            slot = (slot + 1) & (TABLE_SIZE - 1);
        }

        if let Some(code) = found {
            prefix = code;
        } else {
            writer.write_code(prefix, code_size)?;
            if next_code < 4096 {
                keys[slot] = key;
                vals[slot] = next_code;
                next_code += 1;
                if next_code > (1u16 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            } else {
                writer.write_code(clear_code, code_size)?;
                keys.fill(EMPTY);
                code_size = u32::from(min_code_size) + 1;
                next_code = eoi_code + 1;
            }
            prefix = u16::from(byte);
        }
    }

    writer.write_code(prefix, code_size)?;
    writer.write_code(eoi_code, code_size)?;
    writer.finish()
}

/// Encode indexed frames with a global RGB palette into a standard GIF89a byte stream,
/// enforcing `max_bytes`.
///
/// Inverse of [`decode_gif`] for indexed inputs.
pub fn encode_gif(
    width: u16,
    height: u16,
    global_palette: &[[u8; 3]],
    frames: &[GifEncodeFrame<'_>],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if width == 0 || height == 0 {
        return Err(Error::InvalidField {
            what: "GIF logical screen dimensions",
            value: 0,
        });
    }
    if global_palette.is_empty() || global_palette.len() > 256 {
        return Err(Error::InvalidField {
            what: "GIF global palette length",
            value: global_palette.len() as u64,
        });
    }
    if frames.is_empty() {
        return Err(Error::InvalidField {
            what: "GIF frame count",
            value: 0,
        });
    }

    let table_entries = global_palette.len().next_power_of_two().max(2);
    let table_bits = table_entries.trailing_zeros() as u8; // 1..=8
    let gct_size_exp = table_bits - 1; // 0..=7
    let min_code_size = table_bits.max(2); // 2..=8

    let header_and_gct_len = 13usize + table_entries * 3;
    check_gif_output_limit(0, header_and_gct_len, max_bytes)?;

    let mut out = Vec::new();
    // Header
    out.extend_from_slice(b"GIF89a");
    // Logical Screen Descriptor
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    let lsd_packed = 0x80 | ((table_bits - 1) << 4) | gct_size_exp;
    out.push(lsd_packed);
    out.push(0); // background color index
    out.push(0); // pixel aspect ratio

    // Global Color Table
    for &[r, g, b] in global_palette {
        out.push(r);
        out.push(g);
        out.push(b);
    }
    for _ in global_palette.len()..table_entries {
        out.extend_from_slice(&[0, 0, 0]);
    }

    for frame in frames {
        if frame.width == 0 || frame.height == 0 {
            return Err(Error::InvalidField {
                what: "GIF frame dimensions",
                value: 0,
            });
        }
        if usize::from(frame.left) + usize::from(frame.width) > usize::from(width)
            || usize::from(frame.top) + usize::from(frame.height) > usize::from(height)
        {
            return Err(Error::Malformed(
                "GIF encode frame rectangle exceeds logical screen".into(),
            ));
        }
        let expected_pixels = usize::from(frame.width) * usize::from(frame.height);
        if frame.indices.len() != expected_pixels {
            return Err(Error::InvalidField {
                what: "GIF frame indices length",
                value: frame.indices.len() as u64,
            });
        }
        for &idx in frame.indices {
            if usize::from(idx) >= global_palette.len() {
                return Err(Error::InvalidField {
                    what: "GIF frame palette index",
                    value: u64::from(idx),
                });
            }
        }

        let has_gce = frame.delay_cs > 0
            || frame.transparent_index.is_some()
            || frame.disposal != GifDisposal::Unspecified;
        let frame_header_len = if has_gce { 8 } else { 0 } + 10 + 1;
        check_gif_output_limit(out.len(), frame_header_len, max_bytes)?;

        if has_gce {
            out.extend_from_slice(&[0x21, 0xF9, 0x04]);
            let trans_flag = u8::from(frame.transparent_index.is_some());
            out.push((frame.disposal.to_bits() << 2) | trans_flag);
            out.extend_from_slice(&frame.delay_cs.to_le_bytes());
            out.push(frame.transparent_index.unwrap_or(0));
            out.push(0x00);
        }

        // Image Descriptor
        out.push(0x2C);
        out.extend_from_slice(&frame.left.to_le_bytes());
        out.extend_from_slice(&frame.top.to_le_bytes());
        out.extend_from_slice(&frame.width.to_le_bytes());
        out.extend_from_slice(&frame.height.to_le_bytes());
        out.push(0x00); // no local color table, not interlaced

        // LZW Image Data
        out.push(min_code_size);
        let lzw = encode_gif_lzw(frame.indices, min_code_size, out.len(), max_bytes)?;
        for sub in lzw.chunks(255) {
            check_gif_output_limit(out.len(), 1 + sub.len(), max_bytes)?;
            out.push(sub.len() as u8);
            out.extend_from_slice(sub);
        }
        check_gif_output_limit(out.len(), 1, max_bytes)?;
        out.push(0x00); // block terminator
    }

    check_gif_output_limit(out.len(), 1, max_bytes)?;
    out.push(0x3B); // GIF trailer
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gif_round_trips_single_and_multi_frame_with_transparency_and_disposal() {
        let palette = [
            [0, 0, 0],   // 0: black (used as transparent on frame 1)
            [255, 0, 0], // 1: red
            [0, 255, 0], // 2: green
            [0, 0, 255], // 3: blue
        ];
        // Frame 0: 4x4 red with green diagonal
        let f0_idx = [2, 1, 1, 1, 1, 2, 1, 1, 1, 1, 2, 1, 1, 1, 1, 2];
        // Frame 1: 2x2 sub-rect at (1, 1) with index 0 transparent and index 3 blue
        let f1_idx = [0, 3, 3, 0];

        let encoded = encode_gif(
            4,
            4,
            &palette,
            &[
                GifEncodeFrame::new(4, 4, &f0_idx)
                    .with_delay_cs(10)
                    .with_disposal(GifDisposal::None),
                GifEncodeFrame::new(2, 2, &f1_idx)
                    .with_offset(1, 1)
                    .with_delay_cs(20)
                    .with_disposal(GifDisposal::RestoreBackground)
                    .with_transparent_index(Some(0)),
            ],
            4096,
        )
        .unwrap();

        let decoded = decode_gif(&encoded, 4 * 4 * 4 * 4).unwrap();
        assert_eq!(decoded.version, GifVersion::Gif89a);
        assert_eq!((decoded.width, decoded.height), (4, 4));
        assert_eq!(decoded.frames.len(), 2);
        assert_eq!(decoded.frames[0].delay_cs, 10);
        assert_eq!(decoded.frames[1].delay_cs, 20);
        assert_eq!(decoded.frames[1].transparent_index, Some(0));

        // Frame 0 pixel (0,0) is green, (1,0) is red.
        assert_eq!(&decoded.frames[0].rgba[0..4], &[0, 255, 0, 255]);
        assert_eq!(&decoded.frames[0].rgba[4..8], &[255, 0, 0, 255]);

        // Frame 1: (1,1) was transparent -> retains green from frame 0; (2,1) becomes blue.
        let p11 = (4 + 1) * 4;
        let p21 = (4 + 2) * 4;
        assert_eq!(&decoded.frames[1].rgba[p11..p11 + 4], &[0, 255, 0, 255]);
        assert_eq!(&decoded.frames[1].rgba[p21..p21 + 4], &[0, 0, 255, 255]);

        // First-frame helper succeeds with budget for 16 pixels and returns Image.
        let first = decode_gif_first_frame_rgba(&encoded, 16).unwrap();
        assert_eq!((first.width, first.height), (4, 4));
        assert_eq!(first.rgba, decoded.frames[0].rgba);
        assert!(matches!(
            decode_gif_first_frame_rgba(&encoded, 15),
            Err(Error::ResourceLimit { .. })
        ));
    }

    #[test]
    fn gif_enforces_cumulative_bomb_guard_and_min_code_size() {
        let palette = [[10, 20, 30], [40, 50, 60]];
        let idx = vec![0u8; 8 * 8];
        let frames = [
            GifEncodeFrame::new(8, 8, &idx),
            GifEncodeFrame::new(8, 8, &idx),
            GifEncodeFrame::new(8, 8, &idx),
        ];
        let encoded = encode_gif(8, 8, &palette, &frames, 4096).unwrap();
        assert!(matches!(
            encode_gif(8, 8, &palette, &frames, encoded.len() - 1),
            Err(Error::ResourceLimit { .. })
        ));
        // 1 canvas (256) + 3 frames (768) = 1024 bytes; budget 512 must reject.
        assert!(matches!(
            decode_gif(&encoded, 512),
            Err(Error::ResourceLimit { .. })
        ));
        assert!(decode_gif(&encoded, 1024).is_ok());

        // Bad min_code_size (9 > 8) rejected.
        let mut bad_lzw = encode_gif(
            2,
            2,
            &palette,
            &[GifEncodeFrame::new(2, 2, &[0, 1, 0, 1])],
            1024,
        )
        .unwrap();
        // Signature(6) + LSD(7) + GCT(6) + ImageDesc(10) = 29 is min_code_size.
        bad_lzw[29] = 9;
        assert!(matches!(
            decode_gif(&bad_lzw, 1024),
            Err(Error::InvalidField { .. })
        ));
    }

    #[test]
    fn gif_first_frame_rejects_oversized_logical_screen_before_allocating() {
        // Minimal GIF89a header declaring 10000x10000 logical screen with no frames.
        let mut header = Vec::new();
        header.extend_from_slice(b"GIF89a");
        header.extend_from_slice(&10_000u16.to_le_bytes());
        header.extend_from_slice(&10_000u16.to_le_bytes());
        header.extend_from_slice(&[0x00, 0x00, 0x00]); // packed, bg, aspect
        let err = decode_gif_first_frame_rgba(&header, 1024).unwrap_err();
        assert!(matches!(
            err,
            Error::ResourceLimit {
                resource: "GIF pixels",
                requested: 100_000_000,
                limit: 1024
            }
        ));
    }

    #[test]
    fn gif_encode_enforces_max_bytes_incrementally() {
        let palette = [[0, 0, 0], [255, 255, 255]];
        let idx = vec![0u8; 4 * 4];
        let frames = [GifEncodeFrame::new(4, 4, &idx)];
        // Even a limit smaller than header+GCT (19 bytes) fails immediately.
        assert!(matches!(
            encode_gif(4, 4, &palette, &frames, 10),
            Err(Error::ResourceLimit {
                resource: "GIF output bytes",
                ..
            })
        ));
    }

    #[test]
    fn decode_gif_lzw_raw_validates_bounds_and_partial_eof() {
        // Invalid min_code_size rejected before allocation.
        for bad in [0u8, 1, 9, 255] {
            assert!(matches!(
                decode_gif_lzw_raw(&[], &GifLzwConfig::new(bad, 16)),
                Err(Error::InvalidField {
                    what: "GIF LZW min_code_size",
                    ..
                })
            ));
        }

        // Valid stream: min_code_size = 2 (clear=4, eoi=5): codes 4, 0, 1, 2, 5 (4-bit EOI).
        let raw = [0x44u8, 0x54u8];
        assert_eq!(
            decode_gif_lzw_raw(&raw, &GifLzwConfig::new(2, 16)).unwrap(),
            vec![0, 1, 2]
        );

        // Exceeding max_output returns ResourceLimit.
        assert!(matches!(
            decode_gif_lzw_raw(&raw, &GifLzwConfig::new(2, 2)),
            Err(Error::ResourceLimit {
                resource: "GIF LZW output",
                requested: 3,
                limit: 2,
            })
        ));

        // Truncated before EOI: rejected when allow_partial_eof = false, accepted when true.
        let truncated = [0x44u8]; // 4 (clear), 0, and 2 bits left
        assert!(matches!(
            decode_gif_lzw_raw(&truncated, &GifLzwConfig::new(2, 16)),
            Err(Error::Truncated { .. })
        ));
        assert_eq!(
            decode_gif_lzw_raw(
                &truncated,
                &GifLzwConfig::new(2, 16).with_allow_partial_eof(true)
            )
            .unwrap(),
            vec![0]
        );

        // Reusable scratch matches one-shot decoding across multiple streams & code sizes,
        // and restores output buffer length on error.
        let mut scratch = GifLzwScratch::new();
        let mut out = vec![0xAAu8];
        let n = decode_gif_lzw_raw_into(&raw, &GifLzwConfig::new(2, 16), &mut scratch, &mut out)
            .unwrap();
        assert_eq!(n, 3);
        assert_eq!(out, vec![0xAA, 0, 1, 2]);
        assert!(
            decode_gif_lzw_raw_into(&raw, &GifLzwConfig::new(2, 2), &mut scratch, &mut out)
                .is_err()
        );
        assert_eq!(out, vec![0xAA, 0, 1, 2]);

        // Cross-check: encode a GIF frame and decode its raw LZW stream through both paths.
        let palette = [[10, 20, 30], [40, 50, 60], [70, 80, 90], [100, 110, 120]];
        let pixels = vec![0, 1, 2, 3, 0, 1, 2, 3, 3, 2, 1, 0, 1, 1, 2, 2];
        let gif_bytes =
            encode_gif(4, 4, &palette, &[GifEncodeFrame::new(4, 4, &pixels)], 4096).unwrap();
        let decoded_img = decode_gif(&gif_bytes, 4096).unwrap();
        assert_eq!(decoded_img.frames.len(), 1);
        // Locate the image descriptor (0x2C) and extract min_code_size + sub-blocks.
        let img_pos = gif_bytes.iter().position(|&b| b == 0x2C).unwrap();
        let mut p = img_pos + 10; // skip 0x2C + 9-byte image descriptor
        let min_cs = read_u8(&gif_bytes, &mut p).unwrap();
        let sub = read_sub_blocks(&gif_bytes, &mut p).unwrap();
        let mut raw_out = Vec::new();
        decode_gif_lzw_raw_into(
            &sub,
            &GifLzwConfig::new(min_cs, pixels.len()),
            &mut scratch,
            &mut raw_out,
        )
        .unwrap();
        assert_eq!(raw_out, pixels);
    }
}
