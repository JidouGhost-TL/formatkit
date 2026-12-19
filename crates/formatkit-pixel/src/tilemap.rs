//! Tile-mapped background mechanics: 16-bit text tilemap entries, 32×32
//! screen-block entry order, and 8×8 indexed tile blitting to RGBA.
//!
//! - [`TextTilemapEntry`] is the common 16-bit tilemap word: a 10-bit tile
//!   number (bits 0–9), horizontal flip (bit 10), vertical flip (bit 11) and a
//!   4-bit palette bank (bits 12–15).
//! - [`ScreenBlockLayout`] maps tile coordinates to entry indices for maps
//!   stored as 32×32-entry screen blocks, row-major within and between blocks,
//!   where a final band (or block column) shorter than 32 holds blocks of its
//!   own height (or width). Maps up to 32 tiles wide reduce to row-major order.
//! - [`blit_indexed_tile_8x8`] draws one 8×8 tile of palette indices into an
//!   RGBA8888 image through a palette with a bank base, flips, and optional
//!   index-0 transparency.
//!
//! ```
//! use formatkit_pixel::tilemap::{ScreenBlockLayout, TextTilemapEntry};
//!
//! let entry = TextTilemapEntry::from_raw(0x5C05);
//! assert_eq!((entry.tile, entry.h_flip, entry.v_flip, entry.palette), (5, true, true, 5));
//! assert_eq!(entry.to_raw(), 0x5C05);
//!
//! // 64×40 tiles: two 32×32 blocks, then two 32×8 blocks in the short last band.
//! let layout = ScreenBlockLayout::new(64, 40).unwrap();
//! assert_eq!(layout.index(32, 0), Some(1024));
//! assert_eq!(layout.index(0, 32), Some(2048));
//! assert_eq!(layout.index(32, 32), Some(2048 + 256));
//! ```

use crate::prelude::*;

use alloc::collections::BTreeMap;
use core::fmt::Write as _;

use crate::PackError;

/// One 16-bit text-mode tilemap entry.
#[doc(alias = "screen entry")]
#[doc(alias = "map entry")]
#[doc(alias = "nametable entry")]
#[doc(alias = "bg map")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TextTilemapEntry {
    /// Tile number, `0..=1023` (bits 0–9).
    pub tile: u16,
    /// Mirror the tile horizontally (bit 10).
    pub h_flip: bool,
    /// Mirror the tile vertically (bit 11).
    pub v_flip: bool,
    /// Palette bank, `0..=15` (bits 12–15).
    pub palette: u8,
}

impl TextTilemapEntry {
    /// Largest tile number.
    pub const MAX_TILE: u16 = 0x03ff;
    /// Largest palette bank.
    pub const MAX_PALETTE: u8 = 0x0f;

    /// Construct an entry, rejecting `tile > 1023` or `palette > 15`.
    pub fn new(tile: u16, h_flip: bool, v_flip: bool, palette: u8) -> Result<Self, PackError> {
        if tile > Self::MAX_TILE {
            return Err(PackError::InvalidLayout {
                reason: "tilemap tile number exceeds 10 bits",
            });
        }
        if palette > Self::MAX_PALETTE {
            return Err(PackError::InvalidLayout {
                reason: "tilemap palette bank exceeds 4 bits",
            });
        }
        Ok(Self {
            tile,
            h_flip,
            v_flip,
            palette,
        })
    }

    /// Decode a raw entry word.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self {
            tile: raw & 0x03ff,
            h_flip: raw & 0x0400 != 0,
            v_flip: raw & 0x0800 != 0,
            palette: (raw >> 12) as u8,
        }
    }

    /// Encode as a raw entry word. Out-of-range `tile` and `palette` values
    /// are masked to their field widths; use [`Self::new`] to reject them.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        (self.tile & 0x03ff)
            | if self.h_flip { 0x0400 } else { 0 }
            | if self.v_flip { 0x0800 } else { 0 }
            | ((self.palette as u16 & 0x0f) << 12)
    }
}

/// Decode little-endian 16-bit tilemap words (`bytes.len()` must be even).
pub fn decode_text_tilemap_le(bytes: &[u8]) -> Result<Vec<TextTilemapEntry>, PackError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(PackError::LengthMismatch {
            expected: bytes.len() + 1,
            actual: bytes.len(),
        });
    }
    Ok(bytes
        .chunks_exact(2)
        .map(|c| TextTilemapEntry::from_raw(u16::from_le_bytes([c[0], c[1]])))
        .collect())
}

/// Encode entries as little-endian 16-bit words (fields masked as in
/// [`TextTilemapEntry::to_raw`]).
#[must_use]
pub fn encode_text_tilemap_le(entries: &[TextTilemapEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 2);
    for e in entries {
        out.extend_from_slice(&e.to_raw().to_le_bytes());
    }
    out
}

/// Entry order of a tilemap stored as 32×32-entry screen blocks.
///
/// Blocks are row-major within and between themselves. Every band of block
/// rows is 32 tiles tall except a shorter final band, whose blocks are only
/// as tall as the band; likewise a final block column narrower than 32 holds
/// blocks of its own width. For maps at most 32 tiles wide this is plain
/// row-major order.
#[doc(alias = "screen block")]
#[doc(alias = "screenblock")]
#[doc(alias = "tilemap order")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScreenBlockLayout {
    width: u32,
    height: u32,
}

impl ScreenBlockLayout {
    /// Block edge length in entries.
    pub const BLOCK: u32 = 32;

    /// A layout for a `width` × `height` tile map. Rejects zero dimensions
    /// and entry counts that overflow `usize`.
    pub fn new(width: u32, height: u32) -> Result<Self, PackError> {
        if width == 0 || height == 0 {
            return Err(PackError::InvalidLayout {
                reason: "tilemap dimensions must be non-zero",
            });
        }
        (width as usize)
            .checked_mul(height as usize)
            .ok_or(PackError::InvalidLayout {
                reason: "tilemap entry count overflows usize",
            })?;
        Ok(Self { width, height })
    }

    /// Map width in tiles.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Map height in tiles.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Total entry count.
    #[must_use]
    pub const fn len(&self) -> usize {
        (self.width as usize) * (self.height as usize)
    }

    /// Always `false`: dimensions are non-zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Stored entry index of tile (`x`, `y`), or `None` outside the map.
    #[must_use]
    pub fn index(&self, x: u32, y: u32) -> Option<usize> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let b = Self::BLOCK as usize;
        let w = self.width as usize;
        let h = self.height as usize;
        let xu = x as usize;
        let yu = y as usize;
        let band = yu / b;
        let rows = b.min(h - band * b);
        let column = xu / b;
        let cols = b.min(w - column * b);
        Some(band * b * w + column * b * rows + (yu % b) * cols + xu % b)
    }

    /// Reorder entries from this block order into row-major order.
    pub fn blocks_to_row_major<T: Copy>(&self, blocked: &[T]) -> Result<Vec<T>, PackError> {
        self.check_len(blocked.len())?;
        let mut out = Vec::with_capacity(self.len());
        for y in 0..self.height {
            for x in 0..self.width {
                out.push(blocked[self.index(x, y).expect("in bounds")]);
            }
        }
        Ok(out)
    }

    /// Reorder row-major entries into this block order.
    pub fn row_major_to_blocks<T: Copy>(&self, row_major: &[T]) -> Result<Vec<T>, PackError> {
        self.check_len(row_major.len())?;
        let mut out = row_major.to_vec();
        let w = self.width as usize;
        for y in 0..self.height {
            for x in 0..self.width {
                out[self.index(x, y).expect("in bounds")] =
                    row_major[(y as usize) * w + (x as usize)];
            }
        }
        Ok(out)
    }

    fn check_len(&self, actual: usize) -> Result<(), PackError> {
        if actual != self.len() {
            return Err(PackError::LengthMismatch {
                expected: self.len(),
                actual,
            });
        }
        Ok(())
    }
}

/// Drawing options for [`blit_indexed_tile_8x8`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IndexedTileBlit {
    /// Mirror horizontally.
    pub h_flip: bool,
    /// Mirror vertically.
    pub v_flip: bool,
    /// Added to every pixel index before the palette lookup (for example
    /// `16 * bank` for 4-bit tiles).
    pub palette_base: usize,
    /// Leave the destination unchanged where the pixel index (before adding
    /// `palette_base`) is `0`.
    pub transparent_zero: bool,
}

/// Draw one 8×8 tile of palette indices (row-major, 64 entries) into an
/// RGBA8888 image of `dst_w` × `dst_h` pixels at (`x`, `y`).
///
/// Pixels outside the destination are clipped. Rejects a destination whose
/// length is not `dst_w * dst_h * 4`, and any drawn pixel whose
/// `palette_base + index` falls outside `palette` (reported as
/// [`PackError::IndexOutOfRange`] with the tile pixel position).
///
/// ```
/// use formatkit_pixel::tilemap::{blit_indexed_tile_8x8, IndexedTileBlit};
///
/// let mut tile = [0u8; 64];
/// tile[0] = 1; // top-left pixel
/// let palette = [[0, 0, 0, 0], [9, 9, 9, 255], [0, 0, 0, 0], [7, 7, 7, 255]];
/// let mut dst = vec![0u8; 8 * 8 * 4];
/// let opts = IndexedTileBlit { h_flip: true, palette_base: 2, transparent_zero: true, ..Default::default() };
/// blit_indexed_tile_8x8(&mut dst, 8, 8, 0, 0, &tile, &palette, &opts).unwrap();
/// assert_eq!(&dst[7 * 4..8 * 4], &[7, 7, 7, 255]); // flipped to the top-right
/// assert_eq!(&dst[..4], &[0, 0, 0, 0]); // index 0 left transparent
/// ```
#[allow(clippy::too_many_arguments)]
pub fn blit_indexed_tile_8x8(
    dst: &mut [u8],
    dst_w: u32,
    dst_h: u32,
    x: i64,
    y: i64,
    tile: &[u8; 64],
    palette: &[[u8; 4]],
    options: &IndexedTileBlit,
) -> Result<(), PackError> {
    let expected = (dst_w as usize)
        .checked_mul(dst_h as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or(PackError::InvalidLayout {
            reason: "RGBA image dimensions overflow usize",
        })?;
    if dst.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: dst.len(),
        });
    }
    for ty in 0..8usize {
        let Some(dy) = y.checked_add(ty as i64) else {
            continue;
        };
        if dy < 0 || dy >= i64::from(dst_h) {
            continue;
        }
        let sy = if options.v_flip { 7 - ty } else { ty };
        for tx in 0..8usize {
            let Some(dx) = x.checked_add(tx as i64) else {
                continue;
            };
            if dx < 0 || dx >= i64::from(dst_w) {
                continue;
            }
            let sx = if options.h_flip { 7 - tx } else { tx };
            let pos = sy * 8 + sx;
            let index = tile[pos];
            if index == 0 && options.transparent_zero {
                continue;
            }
            let color = options
                .palette_base
                .checked_add(usize::from(index))
                .and_then(|i| palette.get(i))
                .ok_or(PackError::IndexOutOfRange {
                    index: pos,
                    value: index,
                })?;
            let at = (dy as usize * dst_w as usize + dx as usize) * 4;
            dst[at..at + 4].copy_from_slice(color);
        }
    }
    Ok(())
}

/// Reference count and uniqueness summary for tile indices in a tilemap.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TileUsage {
    /// Total number of tile cells inspected.
    pub total_cells: usize,
    /// Reference count for each distinct tile index, ordered by index.
    pub counts: BTreeMap<u32, usize>,
    /// Sorted list of tile indices referenced exactly once (`count == 1`).
    pub unique_tiles: Vec<u32>,
    /// Sorted list of tile indices referenced multiple times (`count > 1`).
    pub shared_tiles: Vec<u32>,
    /// Highest referenced tile index, or `None` when `indices` is empty.
    pub max_index: Option<u32>,
}

/// Analyze how many times each tile index appears in `indices`, partitioning
/// distinct indices into unique (`count == 1`) and shared (`count > 1`) sets.
#[must_use]
pub fn analyze_tile_usage(indices: &[u32]) -> TileUsage {
    let mut counts = BTreeMap::new();
    let mut max_index: Option<u32> = None;
    for &idx in indices {
        *counts.entry(idx).or_insert(0usize) += 1;
        max_index = Some(max_index.map_or(idx, |m| m.max(idx)));
    }
    let mut unique_tiles = Vec::new();
    let mut shared_tiles = Vec::new();
    for (&tile, &count) in &counts {
        if count > 1 {
            shared_tiles.push(tile);
        } else {
            unique_tiles.push(tile);
        }
    }
    TileUsage {
        total_cells: indices.len(),
        counts,
        unique_tiles,
        shared_tiles,
        max_index,
    }
}

/// Tiled TMX horizontal flip flag (bit 31 of a 32-bit global tile ID).
pub const TILED_FLIP_H: u32 = 0x8000_0000;

/// Tiled TMX vertical flip flag (bit 30 of a 32-bit global tile ID).
pub const TILED_FLIP_V: u32 = 0x4000_0000;

/// Tiled TMX diagonal (anti-diagonal) flip flag (bit 29 of a 32-bit global
/// tile ID).
pub const TILED_FLIP_D: u32 = 0x2000_0000;

/// Tiled TMX rotated hexagonal 120° flag (bit 28 of a 32-bit global tile ID).
///
/// Per the Tiled global tile ID specification, all four high bits (28..=31)
/// are reserved for transform flags and must be cleared before resolving the
/// numeric tile ID.
pub const TILED_ROTATE_HEX_120: u32 = 0x1000_0000;

const TILED_GID_MASK: u32 = 0x0FFF_FFFF;

/// One decoded tile cell from a Tiled `.tmx` CSV layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TiledCell {
    /// Zero-based local tile index relative to the tileset's `firstgid`, or
    /// `None` for an empty cell (raw GID `0`).
    pub tile_id: Option<u32>,
    /// Mirror horizontally ([`TILED_FLIP_H`]).
    pub flip_h: bool,
    /// Mirror vertically ([`TILED_FLIP_V`]).
    pub flip_v: bool,
    /// Mirror diagonally ([`TILED_FLIP_D`]).
    pub flip_d: bool,
    /// Hexagonal 120° rotation flag ([`TILED_ROTATE_HEX_120`]).
    pub rotate_hex_120: bool,
}

impl TiledCell {
    /// Construct an empty cell (`tile_id: None`, no flips).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            tile_id: None,
            flip_h: false,
            flip_v: false,
            flip_d: false,
            rotate_hex_120: false,
        }
    }

    /// Construct a non-empty cell with `tile_id` and no flip flags.
    #[must_use]
    pub const fn new(tile_id: u32) -> Self {
        Self {
            tile_id: Some(tile_id),
            flip_h: false,
            flip_v: false,
            flip_d: false,
            rotate_hex_120: false,
        }
    }

    /// Decode a raw 32-bit Tiled global tile ID using `firstgid` (`>= 1`).
    ///
    /// Clears all four high transform bits (`0xF000_0000`) before resolving the
    /// numeric GID. A resolved GID of `0` yields [`TiledCell::empty()`].
    pub const fn from_raw_gid(raw: u32, firstgid: u32) -> Result<Self, PackError> {
        if firstgid == 0 {
            return Err(PackError::InvalidLayout {
                reason: "Tiled firstgid must be >= 1",
            });
        }
        let gid = raw & TILED_GID_MASK;
        if gid == 0 {
            return Ok(Self::empty());
        }
        if gid < firstgid {
            return Err(PackError::InvalidLayout {
                reason: "Tiled GID is smaller than firstgid",
            });
        }
        Ok(Self {
            tile_id: Some(gid - firstgid),
            flip_h: (raw & TILED_FLIP_H) != 0,
            flip_v: (raw & TILED_FLIP_V) != 0,
            flip_d: (raw & TILED_FLIP_D) != 0,
            rotate_hex_120: (raw & TILED_ROTATE_HEX_120) != 0,
        })
    }

    /// Encode this cell as a raw 32-bit Tiled global tile ID using `firstgid`
    /// (`>= 1`).
    ///
    /// Rejects `firstgid == 0` and any `firstgid + tile_id` that overflows or
    /// collides with the four reserved high transform bits (`0xF000_0000`).
    pub const fn to_raw_gid(self, firstgid: u32) -> Result<u32, PackError> {
        if firstgid == 0 {
            return Err(PackError::InvalidLayout {
                reason: "Tiled firstgid must be >= 1",
            });
        }
        let Some(tile_id) = self.tile_id else {
            return Ok(0);
        };
        let Some(gid) = firstgid.checked_add(tile_id) else {
            return Err(PackError::InvalidLayout {
                reason: "Tiled GID overflow",
            });
        };
        if (gid & !TILED_GID_MASK) != 0 {
            return Err(PackError::InvalidLayout {
                reason: "Tiled GID collides with transform flag bits",
            });
        }
        let mut raw = gid;
        if self.flip_h {
            raw |= TILED_FLIP_H;
        }
        if self.flip_v {
            raw |= TILED_FLIP_V;
        }
        if self.flip_d {
            raw |= TILED_FLIP_D;
        }
        if self.rotate_hex_120 {
            raw |= TILED_ROTATE_HEX_120;
        }
        Ok(raw)
    }
}

/// Parse a Tiled `.tmx` `<data encoding="csv">` payload into `width * height`
/// [`TiledCell`] entries relative to `firstgid` (`>= 1`).
///
/// Tolerates ASCII whitespace and newlines around comma-separated integers and
/// an optional trailing comma at the end of the CSV payload.
///
/// # Examples
///
/// ```
/// use formatkit_pixel::{
///     format_tmx, parse_tmx_csv, TiledCell, TILED_FLIP_H,
/// };
///
/// let csv = format!("0, {},\n2, 3\n", 1 | TILED_FLIP_H);
/// let cells = parse_tmx_csv(&csv, 2, 2, 1).unwrap();
/// assert_eq!(cells[0], TiledCell::empty());
/// assert_eq!(cells[1].tile_id, Some(0));
/// assert!(cells[1].flip_h);
/// assert_eq!(cells[2].tile_id, Some(1));
///
/// let tmx = format_tmx(2, 2, 8, 8, "tiles.tsx", 1, "Layer 1", &cells).unwrap();
/// assert!(tmx.contains("<data encoding=\"csv\">"));
/// ```
pub fn parse_tmx_csv(
    csv: &str,
    width: u32,
    height: u32,
    firstgid: u32,
) -> Result<Vec<TiledCell>, PackError> {
    if width == 0 || height == 0 {
        return Err(PackError::InvalidLayout {
            reason: "TMX dimensions must be non-zero",
        });
    }
    if firstgid == 0 {
        return Err(PackError::InvalidLayout {
            reason: "Tiled firstgid must be >= 1",
        });
    }
    let expected =
        (width as usize)
            .checked_mul(height as usize)
            .ok_or(PackError::InvalidLayout {
                reason: "TMX cell count overflows usize",
            })?;

    let trimmed = csv.trim();
    let trimmed = trimmed.strip_suffix(',').unwrap_or(trimmed);
    let mut cells = Vec::with_capacity(expected.min(64 * 1024));

    if !trimmed.is_empty() {
        for token in trimmed.split(',') {
            let tok = token.trim();
            if tok.is_empty() {
                return Err(PackError::InvalidLayout {
                    reason: "empty token in TMX CSV data",
                });
            }
            let raw: u32 = tok.parse().map_err(|_| PackError::InvalidLayout {
                reason: "invalid integer in TMX CSV data",
            })?;
            cells.push(TiledCell::from_raw_gid(raw, firstgid)?);
            if cells.len() > expected {
                return Err(PackError::LengthMismatch {
                    expected,
                    actual: cells.len(),
                });
            }
        }
    }

    if cells.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: cells.len(),
        });
    }
    Ok(cells)
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

/// Format a Tiled `.tsx` external tileset XML document.
#[allow(clippy::too_many_arguments)]
pub fn format_tsx(
    name: &str,
    tile_width: u32,
    tile_height: u32,
    tile_count: u32,
    columns: u32,
    image_source: &str,
    image_width: u32,
    image_height: u32,
) -> Result<String, PackError> {
    if tile_width == 0 || tile_height == 0 || columns == 0 || image_width == 0 || image_height == 0
    {
        return Err(PackError::InvalidLayout {
            reason: "TSX tile, column, and image dimensions must be non-zero",
        });
    }
    let mut out = String::with_capacity(256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<tileset version=\"1.10\" name=\"");
    push_xml_escaped(&mut out, name);
    let _ = writeln!(
        &mut out,
        "\" tilewidth=\"{tile_width}\" tileheight=\"{tile_height}\" tilecount=\"{tile_count}\" columns=\"{columns}\">"
    );
    out.push_str(" <image source=\"");
    push_xml_escaped(&mut out, image_source);
    let _ = writeln!(
        &mut out,
        "\" width=\"{image_width}\" height=\"{image_height}\"/>"
    );
    out.push_str("</tileset>\n");
    Ok(out)
}

/// Format a single-layer orthogonal Tiled `.tmx` map XML document with CSV
/// tile data.
#[allow(clippy::too_many_arguments)]
pub fn format_tmx(
    width: u32,
    height: u32,
    tile_width: u32,
    tile_height: u32,
    tileset_source: &str,
    firstgid: u32,
    layer_name: &str,
    cells: &[TiledCell],
) -> Result<String, PackError> {
    if width == 0 || height == 0 || tile_width == 0 || tile_height == 0 {
        return Err(PackError::InvalidLayout {
            reason: "TMX map and tile dimensions must be non-zero",
        });
    }
    if firstgid == 0 {
        return Err(PackError::InvalidLayout {
            reason: "Tiled firstgid must be >= 1",
        });
    }
    let expected =
        (width as usize)
            .checked_mul(height as usize)
            .ok_or(PackError::InvalidLayout {
                reason: "TMX cell count overflows usize",
            })?;
    if cells.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: cells.len(),
        });
    }

    let mut out = String::with_capacity(256 + expected.saturating_mul(4));
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        &mut out,
        "<map version=\"1.10\" orientation=\"orthogonal\" renderorder=\"right-down\" width=\"{width}\" height=\"{height}\" tilewidth=\"{tile_width}\" tileheight=\"{tile_height}\" infinite=\"0\">"
    );
    let _ = write!(&mut out, " <tileset firstgid=\"{firstgid}\" source=\"");
    push_xml_escaped(&mut out, tileset_source);
    out.push_str("\"/>\n");
    out.push_str(" <layer id=\"1\" name=\"");
    push_xml_escaped(&mut out, layer_name);
    let _ = writeln!(&mut out, "\" width=\"{width}\" height=\"{height}\">");
    out.push_str("  <data encoding=\"csv\">\n");

    let w = width as usize;
    let h = height as usize;
    for y in 0..h {
        for x in 0..w {
            let raw = cells[y * w + x].to_raw_gid(firstgid)?;
            if x > 0 {
                out.push(',');
            }
            let _ = write!(&mut out, "{raw}");
        }
        if y + 1 < h {
            out.push(',');
        }
        out.push('\n');
    }

    out.push_str("  </data>\n");
    out.push_str(" </layer>\n");
    out.push_str("</map>\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_bits_round_trip_and_validate() {
        for raw in [0u16, 0x03ff, 0x0400, 0x0800, 0xf000, 0xabcd, 0xffff] {
            assert_eq!(TextTilemapEntry::from_raw(raw).to_raw(), raw);
        }
        let e = TextTilemapEntry::new(1023, false, true, 15).unwrap();
        assert_eq!(e.to_raw(), 0xfbff);
        assert!(TextTilemapEntry::new(1024, false, false, 0).is_err());
        assert!(TextTilemapEntry::new(0, false, false, 16).is_err());
        let masked = TextTilemapEntry {
            tile: 0x0fff,
            palette: 0x1f,
            ..Default::default()
        };
        assert_eq!(masked.to_raw(), 0xf3ff);

        let bytes = [0x05, 0x5c, 0xff, 0x03];
        let entries = decode_text_tilemap_le(&bytes).unwrap();
        assert_eq!(entries[1].tile, 1023);
        assert_eq!(encode_text_tilemap_le(&entries), bytes);
        assert!(decode_text_tilemap_le(&bytes[..3]).is_err());
    }

    #[test]
    fn screen_blocks_match_row_major_blocks_and_short_band() {
        // Square two-by-two block map.
        let l = ScreenBlockLayout::new(64, 64).unwrap();
        assert_eq!(l.index(0, 0), Some(0));
        assert_eq!(l.index(31, 0), Some(31));
        assert_eq!(l.index(0, 1), Some(32));
        assert_eq!(l.index(32, 0), Some(1024));
        assert_eq!(l.index(0, 32), Some(2048));
        assert_eq!(l.index(63, 63), Some(4095));
        assert_eq!(l.index(64, 0), None);

        // Short final band of 8 rows.
        let l = ScreenBlockLayout::new(64, 40).unwrap();
        assert_eq!(l.index(0, 33), Some(2048 + 32));
        assert_eq!(l.index(32, 32), Some(2048 + 256));
        assert_eq!(l.index(63, 39), Some(64 * 40 - 1));

        // Narrow maps reduce to row-major; a short last block column is
        // packed to its own width.
        let narrow = ScreenBlockLayout::new(20, 50).unwrap();
        for y in 0..50u32 {
            for x in 0..20u32 {
                assert_eq!(narrow.index(x, y), Some((y as usize) * 20 + (x as usize)));
            }
        }
        let ragged = ScreenBlockLayout::new(40, 8).unwrap();
        assert_eq!(ragged.index(32, 0), Some(256));
        assert_eq!(ragged.index(32, 1), Some(256 + 8));
        assert!(ScreenBlockLayout::new(0, 1).is_err());
    }

    #[test]
    fn screen_block_index_is_a_bijection_and_reorders_round_trip() {
        for (w, h) in [(64, 64), (96, 40), (40, 70), (33, 1), (1, 1), (128, 33)] {
            let l = ScreenBlockLayout::new(w, h).unwrap();
            let mut seen = vec![false; l.len()];
            for y in 0..h {
                for x in 0..w {
                    let i = l.index(x, y).unwrap();
                    assert!(!seen[i], "{w}x{h} duplicate at {x},{y}");
                    seen[i] = true;
                }
            }
            let row_major: Vec<usize> = (0..l.len()).collect();
            let blocked = l.row_major_to_blocks(&row_major).unwrap();
            assert_eq!(l.blocks_to_row_major(&blocked).unwrap(), row_major);
        }
        let l = ScreenBlockLayout::new(64, 32).unwrap();
        assert!(l.blocks_to_row_major(&[0u16; 10]).is_err());
    }

    #[test]
    fn tile_blit_flips_clips_and_reports_palette_overrun() {
        let mut tile = [0u8; 64];
        for (i, t) in tile.iter_mut().enumerate() {
            *t = (i % 4) as u8;
        }
        let palette: Vec<[u8; 4]> = (0..8u8).map(|i| [i, i, i, 255]).collect();
        let mut dst = vec![0xeeu8; 10 * 10 * 4];
        let opts = IndexedTileBlit {
            v_flip: true,
            palette_base: 4,
            transparent_zero: true,
            ..Default::default()
        };
        blit_indexed_tile_8x8(&mut dst, 10, 10, 4, -2, &tile, &palette, &opts).unwrap();
        // Destination row 0 is tile row 2 (y = -2), read from source row 5
        // under the vertical flip; source index = column % 4.
        let px = |x: usize, y: usize| &dst[(y * 10 + x) * 4..(y * 10 + x) * 4 + 4];
        assert_eq!(px(4, 0), &[0xee; 4]); // source index 0: transparent
        assert_eq!(px(5, 0), &[5, 5, 5, 255]);
        assert_eq!(px(9, 0), &[5, 5, 5, 255]); // tx 5 -> index 1
        assert_eq!(px(3, 0), &[0xee; 4]); // left of the tile
        assert_eq!(px(4, 6), &[0xee; 4]); // below the clipped tile

        let opaque = IndexedTileBlit {
            palette_base: 5,
            ..Default::default()
        };
        assert!(matches!(
            blit_indexed_tile_8x8(&mut dst, 10, 10, 0, 0, &tile, &palette, &opaque),
            Err(PackError::IndexOutOfRange { index: 3, value: 3 })
        ));
        assert!(
            blit_indexed_tile_8x8(&mut dst[..4], 10, 10, 0, 0, &tile, &palette, &opaque).is_err()
        );
    }

    #[test]
    fn tile_blit_extreme_coordinates_clip_without_overflow() {
        let tile = [1u8; 64];
        let palette = [[0, 0, 0, 0], [0xff, 0, 0, 255]];
        let opts = IndexedTileBlit::default();
        let sentinel = vec![0xabu8; 8 * 8 * 4];
        let mut dst = sentinel.clone();
        for (x, y) in [
            (i64::MAX - 2, i64::MAX - 2),
            (i64::MAX - 2, 0),
            (0, i64::MAX - 2),
            (i64::MIN, i64::MIN),
            (i64::MIN, 0),
            (0, i64::MIN),
        ] {
            blit_indexed_tile_8x8(&mut dst, 8, 8, x, y, &tile, &palette, &opts).unwrap();
            assert_eq!(dst, sentinel);
        }
    }

    #[test]
    fn analyze_tile_usage_partitions_unique_and_shared_indices() {
        let empty = analyze_tile_usage(&[]);
        assert_eq!(empty.total_cells, 0);
        assert!(empty.counts.is_empty());
        assert!(empty.unique_tiles.is_empty());
        assert!(empty.shared_tiles.is_empty());
        assert_eq!(empty.max_index, None);

        let usage = analyze_tile_usage(&[5, 2, 5, 9, 2, 5, 0]);
        assert_eq!(usage.total_cells, 7);
        assert_eq!(usage.counts.len(), 4);
        assert_eq!(usage.counts.get(&0), Some(&1));
        assert_eq!(usage.counts.get(&2), Some(&2));
        assert_eq!(usage.counts.get(&5), Some(&3));
        assert_eq!(usage.counts.get(&9), Some(&1));
        assert_eq!(usage.unique_tiles, vec![0, 9]);
        assert_eq!(usage.shared_tiles, vec![2, 5]);
        assert_eq!(usage.max_index, Some(9));
    }

    #[test]
    fn tiled_tmx_and_tsx_round_trip_and_validate() {
        let cells = vec![
            TiledCell::empty(),
            TiledCell {
                tile_id: Some(0),
                flip_h: true,
                flip_v: false,
                flip_d: false,
                rotate_hex_120: false,
            },
            TiledCell {
                tile_id: Some(5),
                flip_h: false,
                flip_v: true,
                flip_d: true,
                rotate_hex_120: true,
            },
            TiledCell::new(12),
        ];

        let tsx = format_tsx("demo&<tiles>", 8, 8, 64, 8, "atlas\"1\".png", 64, 64).unwrap();
        assert!(tsx.contains("name=\"demo&amp;&lt;tiles&gt;\""));
        assert!(tsx.contains("source=\"atlas&quot;1&quot;.png\""));

        let tmx = format_tmx(2, 2, 8, 8, "tiles.tsx", 1, "Main", &cells).unwrap();
        let start =
            tmx.find("<data encoding=\"csv\">\n").unwrap() + "<data encoding=\"csv\">\n".len();
        let end = tmx.find("  </data>").unwrap();
        let parsed = parse_tmx_csv(&tmx[start..end], 2, 2, 1).unwrap();
        assert_eq!(parsed, cells);

        // Rejects wrong cell count, invalid GID < firstgid, and zero dimensions.
        assert!(matches!(
            parse_tmx_csv("1,2,3", 2, 2, 1),
            Err(PackError::LengthMismatch {
                expected: 4,
                actual: 3
            })
        ));
        assert!(parse_tmx_csv("1,2,3,4", 2, 2, 2).is_err());
        assert!(format_tsx("bad", 0, 8, 1, 1, "a.png", 8, 8).is_err());
        assert!(format_tmx(2, 2, 8, 8, "a.tsx", 1, "L", &cells[..3]).is_err());
    }

    #[test]
    fn tiled_gid_masks_all_four_high_bits_and_handles_edge_cases() {
        // firstgid == 0 must be rejected everywhere.
        assert!(TiledCell::from_raw_gid(1, 0).is_err());
        assert!(TiledCell::new(0).to_raw_gid(0).is_err());
        assert!(parse_tmx_csv("0", 1, 1, 0).is_err());
        assert!(format_tmx(1, 1, 8, 8, "t.tsx", 0, "L", &[TiledCell::empty()]).is_err());

        // Empty cell (resolved GID 0) ignores stray transform bits and encodes back to 0.
        assert_eq!(TiledCell::from_raw_gid(0, 1).unwrap(), TiledCell::empty());
        assert_eq!(
            TiledCell::from_raw_gid(TILED_ROTATE_HEX_120 | TILED_FLIP_H, 1).unwrap(),
            TiledCell::empty()
        );
        assert_eq!(TiledCell::empty().to_raw_gid(10).unwrap(), 0);

        // All 16 combinations of the 4 transform flags round-trip with non-1 firstgid.
        let firstgid = 100;
        let tile_id = 42;
        for bits in 0u32..16 {
            let cell = TiledCell {
                tile_id: Some(tile_id),
                flip_h: (bits & 1) != 0,
                flip_v: (bits & 2) != 0,
                flip_d: (bits & 4) != 0,
                rotate_hex_120: (bits & 8) != 0,
            };
            let raw = cell.to_raw_gid(firstgid).unwrap();
            assert_eq!(raw & 0x0FFF_FFFF, firstgid + tile_id);
            assert_eq!(TiledCell::from_raw_gid(raw, firstgid).unwrap(), cell);
        }

        // Bit 28 (TILED_ROTATE_HEX_120) must NOT leak into tile_id and must be rejected on encode.
        let raw_hex = (firstgid + 7) | TILED_ROTATE_HEX_120 | TILED_FLIP_D;
        let decoded = TiledCell::from_raw_gid(raw_hex, firstgid).unwrap();
        assert_eq!(decoded.tile_id, Some(7));
        assert!(decoded.rotate_hex_120);
        assert!(decoded.flip_d);
        assert!(!decoded.flip_h);
        assert!(!decoded.flip_v);
        assert_eq!(decoded.to_raw_gid(firstgid).unwrap(), raw_hex);

        // Max valid GID is 0x0FFF_FFFF; 0x1000_0000 collides with bit 28.
        let max_valid = TiledCell::new(0x0FFF_FFFE);
        assert_eq!(max_valid.to_raw_gid(1).unwrap(), 0x0FFF_FFFF);
        assert!(TiledCell::new(0x0FFF_FFFF).to_raw_gid(1).is_err());
        assert!(TiledCell::new(u32::MAX).to_raw_gid(1).is_err());
    }
}
