//! Planar 8×8 tile and arbitrary rectangular bitplane packing and unpacking.

use crate::{BitOrder, IndexPolicy, PackError};

/// Supported bitplane counts for interleaved-row planar 8×8 tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PlanarPlanes {
    /// 1 bitplane (8 bytes per 8×8 tile, indices `0..=1`).
    One = 1,
    /// 2 bitplanes (16 bytes per 8×8 tile, indices `0..=3`).
    Two = 2,
    /// 4 bitplanes (32 bytes per 8×8 tile, indices `0..=15`).
    Four = 4,
}

impl PlanarPlanes {
    /// Number of bitplanes (`1`, `2`, or `4`).
    #[must_use]
    pub const fn count(self) -> u8 {
        self as u8
    }

    /// Number of packed bytes per 8×8 tile (`8`, `16`, or `32`).
    #[must_use]
    pub const fn tile_bytes(self) -> usize {
        (self as usize) * 8
    }

    /// Maximum valid palette index for this bitplane count (`1`, `3`, or `15`).
    #[must_use]
    pub const fn max_index(self) -> u8 {
        (1u8 << (self as u8)) - 1
    }
}

/// Unpack an interleaved-row planar 8x8 tile into 64 row-major palette indices.
///
/// Supported bitplane depths via [`PlanarPlanes`]:
/// - [`PlanarPlanes::One`]: 8 bytes total (1 byte per row: plane 0), indices in `0..=1`.
/// - [`PlanarPlanes::Two`]: 16 bytes total (2 bytes per row: plane 0, plane 1), indices in `0..=3`.
/// - [`PlanarPlanes::Four`]: 32 bytes total (4 bytes per row: planes 0..=3), indices in `0..=15`.
pub fn unpack_planar_tile_8x8_into(
    src: &[u8],
    planes: PlanarPlanes,
    bit_order: BitOrder,
    out: &mut [u8; 64],
) -> Result<(), PackError> {
    let expected = planes.tile_bytes();
    if src.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: src.len(),
        });
    }

    let stride = usize::from(planes.count());
    for row in 0..8 {
        let row_bytes = &src[row * stride..(row + 1) * stride];
        for col in 0..8 {
            let shift = match bit_order {
                BitOrder::MsbFirst => 7 - col,
                BitOrder::LsbFirst => col,
            };
            let mut idx = 0u8;
            for (plane, &byte) in row_bytes.iter().enumerate() {
                idx |= ((byte >> shift) & 1) << plane;
            }
            out[row * 8 + col] = idx;
        }
    }
    Ok(())
}

/// Pack 64 row-major palette indices into an interleaved-row planar 8x8 tile.
///
/// Supported bitplane depths via [`PlanarPlanes`]:
/// - [`PlanarPlanes::One`]: writes 8 bytes (1 byte per row), valid index range `0..=1`.
/// - [`PlanarPlanes::Two`]: writes 16 bytes (2 bytes per row), valid index range `0..=3`.
/// - [`PlanarPlanes::Four`]: writes 32 bytes (4 bytes per row), valid index range `0..=15`.
pub fn pack_planar_tile_8x8_into(
    indices: &[u8; 64],
    planes: PlanarPlanes,
    bit_order: BitOrder,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let expected = planes.tile_bytes();
    if out.len() != expected {
        return Err(PackError::LengthMismatch {
            expected,
            actual: out.len(),
        });
    }

    let max_index = planes.max_index();
    if policy == IndexPolicy::Reject {
        for (i, &value) in indices.iter().enumerate() {
            if value > max_index {
                return Err(PackError::IndexOutOfRange { index: i, value });
            }
        }
    }

    let stride = usize::from(planes.count());
    for row in 0..8 {
        let row_bytes = &mut out[row * stride..(row + 1) * stride];
        row_bytes.fill(0);
        for col in 0..8 {
            let shift = match bit_order {
                BitOrder::MsbFirst => 7 - col,
                BitOrder::LsbFirst => col,
            };
            let value = indices[row * 8 + col] & max_index;
            for (plane, byte) in row_bytes.iter_mut().enumerate() {
                *byte |= ((value >> plane) & 1) << shift;
            }
        }
    }
    Ok(())
}

/// Default identity plane-to-bit-position mapping: stored plane `p` maps to bit `p`.
const DEFAULT_PLANE_BITS: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

/// Layout descriptor for rectangular bitplane packing and unpacking via
/// [`pack_planar_rows_into`] and [`unpack_planar_rows_into`].
///
/// The byte offset of bitplane `plane` (`0..planes`), row `row` (`0..height`),
/// and 8-pixel byte column `byte_col` (`0..width / 8`) is:
///
/// `plane * plane_stride + row * row_stride + byte_col`
///
/// Stored bitplane `plane` contributes bit `plane_bits[plane]` (`0..8`) of each
/// unpacked palette index. By default `plane_bits` is `[0, 1, 2, 3, 4, 5, 6, 7]`
/// (stored plane `p` maps to bit `p`); call [`Self::with_plane_bits`] to
/// configure reversed, permuted, or sparse bit-position mappings.
///
/// This covers both separate-plane surfaces (`row_stride = width / 8`,
/// `plane_stride = (width / 8) * height`), interleaved-row surfaces
/// (`plane_stride = width / 8`, `row_stride = (width / 8) * planes`), and
/// padded stride layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PlanarRowLayout {
    /// Image width in pixels (must be a multiple of 8).
    pub width: usize,
    /// Image height in pixels.
    pub height: usize,
    /// Number of bitplanes (`1..=8`).
    pub planes: u8,
    /// Byte stride between consecutive rows within a bitplane.
    pub row_stride: usize,
    /// Byte stride between consecutive bitplanes.
    pub plane_stride: usize,
    /// Bit ordering within each 8-pixel planar byte.
    pub bit_order: BitOrder,
    /// Output/input palette-index bit position (`0..8`) for each stored
    /// bitplane `0..planes`. Defaults to `[0, 1, 2, 3, 4, 5, 6, 7]`. Entries
    /// at indices `planes..8` are ignored.
    pub plane_bits: [u8; 8],
}

impl PlanarRowLayout {
    /// Construct and validate a [`PlanarRowLayout`] with explicit strides.
    ///
    /// Rejects layouts whose `(plane, row)` byte spans
    /// `[plane * plane_stride + row * row_stride .. + width / 8)` overlap or
    /// overflow.
    ///
    /// # Examples
    ///
    /// ```
    /// use formatkit_pixel::{
    ///     BitOrder, IndexPolicy, PlanarRowLayout, pack_planar_rows_into, unpack_planar_rows_into,
    /// };
    ///
    /// let layout = PlanarRowLayout::separate_planes(8, 2, 2, BitOrder::MsbFirst).unwrap();
    /// let pixels = [0, 1, 2, 3, 3, 2, 1, 0, 1, 1, 2, 2, 3, 3, 0, 0];
    /// let mut packed = vec![0u8; layout.min_planar_bytes().unwrap()];
    /// pack_planar_rows_into(&pixels, layout, IndexPolicy::Reject, &mut packed).unwrap();
    /// let mut unpacked = vec![0u8; pixels.len()];
    /// unpack_planar_rows_into(&packed, layout, &mut unpacked).unwrap();
    /// assert_eq!(unpacked, pixels);
    /// ```
    pub fn new(
        width: usize,
        height: usize,
        planes: u8,
        row_stride: usize,
        plane_stride: usize,
        bit_order: BitOrder,
    ) -> Result<Self, PackError> {
        let layout = Self {
            width,
            height,
            planes,
            row_stride,
            plane_stride,
            bit_order,
            plane_bits: DEFAULT_PLANE_BITS,
        };
        let _ = layout.min_planar_bytes()?;
        let _ = layout.pixel_count()?;
        layout.validate_non_overlapping()?;
        Ok(layout)
    }

    /// Set the palette-index bit position (`0..8`) for each stored bitplane
    /// `0..self.planes`.
    ///
    /// `bits.len()` must equal `self.planes as usize`, every entry must be
    /// `< 8`, and all entries must be distinct.
    ///
    /// # Examples
    ///
    /// ```
    /// use formatkit_pixel::{
    ///     BitOrder, IndexPolicy, PlanarRowLayout, pack_planar_rows_into, unpack_planar_rows_into,
    /// };
    ///
    /// let layout = PlanarRowLayout::separate_planes(8, 1, 4, BitOrder::MsbFirst)
    ///     .unwrap()
    ///     .with_plane_bits(&[2, 0, 3, 1])
    ///     .unwrap();
    /// let pixels = [0, 1, 2, 4, 8, 5, 10, 15];
    /// let mut packed = vec![0u8; layout.min_planar_bytes().unwrap()];
    /// pack_planar_rows_into(&pixels, layout, IndexPolicy::Reject, &mut packed).unwrap();
    /// // Stored plane 0 holds bit 2 (pixels with bit 2 set: indices 3, 5, 7 -> 0b0001_0101).
    /// assert_eq!(packed[0], 0b0001_0101);
    /// let mut unpacked = vec![0u8; pixels.len()];
    /// unpack_planar_rows_into(&packed, layout, &mut unpacked).unwrap();
    /// assert_eq!(unpacked, pixels);
    /// ```
    pub fn with_plane_bits(mut self, bits: &[u8]) -> Result<Self, PackError> {
        if self.planes == 0 || self.planes > 8 {
            return Err(PackError::InvalidLayout {
                reason: "planar plane count must be in 1..=8",
            });
        }
        if bits.len() != usize::from(self.planes) {
            return Err(PackError::InvalidLayout {
                reason: "planar plane_bits length must equal planes",
            });
        }
        let mut next = DEFAULT_PLANE_BITS;
        next[..bits.len()].copy_from_slice(bits);
        self.plane_bits = next;
        self.validate_plane_bits()?;
        Ok(self)
    }

    /// Validate that `self.plane_bits[..self.planes]` contains distinct bit
    /// positions in `0..8`.
    pub fn validate_plane_bits(self) -> Result<(), PackError> {
        let _ = self.validated_active_bit_mask()?;
        Ok(())
    }

    fn validated_active_bit_mask(self) -> Result<u8, PackError> {
        if self.planes == 0 || self.planes > 8 {
            return Err(PackError::InvalidLayout {
                reason: "planar plane count must be in 1..=8",
            });
        }
        let mut seen = 0u8;
        for &bit in &self.plane_bits[..usize::from(self.planes)] {
            if bit >= 8 {
                return Err(PackError::InvalidLayout {
                    reason: "planar plane_bits entries must be in 0..8",
                });
            }
            let mask_bit = 1u8 << bit;
            if (seen & mask_bit) != 0 {
                return Err(PackError::InvalidLayout {
                    reason: "planar plane_bits entries must be distinct",
                });
            }
            seen |= mask_bit;
        }
        Ok(seen)
    }

    /// Validate that all `(plane, row)` byte spans
    /// `[plane * plane_stride + row * row_stride .. + width / 8)` are pairwise
    /// disjoint.
    pub fn validate_non_overlapping(self) -> Result<(), PackError> {
        let _ = self.min_planar_bytes()?;
        if self.width == 0 || self.height == 0 {
            return Ok(());
        }
        let row_bytes = self.width / 8;
        if self.height > 1 && self.row_stride < row_bytes {
            return Err(PackError::InvalidLayout {
                reason: "planar row_stride must be at least width / 8 when height > 1",
            });
        }
        if self.planes > 1 && self.plane_stride < row_bytes {
            return Err(PackError::InvalidLayout {
                reason: "planar plane_stride must be at least width / 8 when planes > 1",
            });
        }
        if self.planes > 1 && self.height > 1 {
            let rs = self.row_stride as u128;
            let ps = self.plane_stride as u128;
            let rb = row_bytes as u128;
            let max_k = (self.height - 1) as u128;
            for dp in 1..u128::from(self.planes) {
                let x = dp * ps;
                let q = x / rs;
                let k_lo = q.clamp(1, max_k);
                let k_hi = q.saturating_add(1).clamp(1, max_k);
                if x.abs_diff(k_lo * rs) < rb || x.abs_diff(k_hi * rs) < rb {
                    return Err(PackError::InvalidLayout {
                        reason: "planar row and plane spans overlap",
                    });
                }
            }
        }
        Ok(())
    }

    /// Construct a separate-plane layout where each full bitplane is stored
    /// contiguously (`row_stride = width / 8`, `plane_stride = (width / 8) * height`).
    pub fn separate_planes(
        width: usize,
        height: usize,
        planes: u8,
        bit_order: BitOrder,
    ) -> Result<Self, PackError> {
        if !width.is_multiple_of(8) {
            return Err(PackError::InvalidLayout {
                reason: "planar width must be a multiple of 8",
            });
        }
        let row_stride = width / 8;
        let plane_stride = row_stride
            .checked_mul(height)
            .ok_or(PackError::InvalidLayout {
                reason: "planar plane stride overflow",
            })?;
        Self::new(width, height, planes, row_stride, plane_stride, bit_order)
    }

    /// Construct an interleaved-row layout where all bitplanes for row `y` are
    /// stored back-to-back (`plane_stride = width / 8`, `row_stride = (width / 8) * planes`).
    pub fn interleaved_rows(
        width: usize,
        height: usize,
        planes: u8,
        bit_order: BitOrder,
    ) -> Result<Self, PackError> {
        if !width.is_multiple_of(8) {
            return Err(PackError::InvalidLayout {
                reason: "planar width must be a multiple of 8",
            });
        }
        if planes == 0 || planes > 8 {
            return Err(PackError::InvalidLayout {
                reason: "planar plane count must be in 1..=8",
            });
        }
        let plane_stride = width / 8;
        let row_stride =
            plane_stride
                .checked_mul(usize::from(planes))
                .ok_or(PackError::InvalidLayout {
                    reason: "planar row stride overflow",
                })?;
        Self::new(width, height, planes, row_stride, plane_stride, bit_order)
    }

    /// Total number of unpacked pixels (`width * height`).
    pub fn pixel_count(self) -> Result<usize, PackError> {
        self.width
            .checked_mul(self.height)
            .ok_or(PackError::InvalidLayout {
                reason: "planar pixel count overflow",
            })
    }

    /// Minimum byte length required in the planar buffer for this layout.
    pub fn min_planar_bytes(self) -> Result<usize, PackError> {
        if !self.width.is_multiple_of(8) {
            return Err(PackError::InvalidLayout {
                reason: "planar width must be a multiple of 8",
            });
        }
        if self.planes == 0 || self.planes > 8 {
            return Err(PackError::InvalidLayout {
                reason: "planar plane count must be in 1..=8",
            });
        }
        if self.width == 0 || self.height == 0 {
            return Ok(0);
        }
        let row_bytes = self.width / 8;
        let max_plane_off = usize::from(self.planes - 1)
            .checked_mul(self.plane_stride)
            .ok_or(PackError::InvalidLayout {
                reason: "planar plane offset overflow",
            })?;
        let max_row_off =
            (self.height - 1)
                .checked_mul(self.row_stride)
                .ok_or(PackError::InvalidLayout {
                    reason: "planar row offset overflow",
                })?;
        max_plane_off
            .checked_add(max_row_off)
            .and_then(|off| off.checked_add(row_bytes))
            .ok_or(PackError::InvalidLayout {
                reason: "planar buffer length overflow",
            })
    }

    /// Bitmask of palette-index bits covered by `self.plane_bits[..self.planes]`.
    ///
    /// For the default identity mapping `[0, 1, ..., planes - 1]` (or any
    /// permutation of `0..planes`), this equals `(1 << planes) - 1`. For sparse
    /// mappings such as `[1, 4]`, this returns `0b0001_0010` (`0x12`).
    ///
    /// Returns `0` if `self.planes` is outside `1..=8`.
    #[must_use]
    pub const fn active_bit_mask(self) -> u8 {
        if self.planes == 0 || self.planes > 8 {
            return 0;
        }
        let mut mask = 0u8;
        let mut i = 0usize;
        let n = self.planes as usize;
        while i < n {
            let bit = self.plane_bits[i];
            if bit < 8 {
                mask |= 1u8 << bit;
            }
            i += 1;
        }
        mask
    }

    /// Maximum valid palette index representable by `self.plane_bits[..self.planes]`.
    ///
    /// Equals `(1 << planes) - 1` for contiguous `0..planes` mappings and
    /// [`Self::active_bit_mask`] in general.
    #[must_use]
    pub const fn max_index(self) -> u8 {
        self.active_bit_mask()
    }
}

/// Unpack a rectangular bitplane buffer into row-major palette indices in `out`.
///
/// `out.len()` must equal `layout.width * layout.height`, and `src.len()` must
/// be at least `layout.min_planar_bytes()`. Stored bitplane `plane` contributes
/// bit `layout.plane_bits[plane]` of each unpacked palette index.
pub fn unpack_planar_rows_into(
    src: &[u8],
    layout: PlanarRowLayout,
    out: &mut [u8],
) -> Result<(), PackError> {
    let min_bytes = layout.min_planar_bytes()?;
    let pixel_count = layout.pixel_count()?;
    layout.validate_non_overlapping()?;
    let _ = layout.validated_active_bit_mask()?;
    if out.len() != pixel_count {
        return Err(PackError::LengthMismatch {
            expected: pixel_count,
            actual: out.len(),
        });
    }
    if src.len() < min_bytes {
        return Err(PackError::LengthMismatch {
            expected: min_bytes,
            actual: src.len(),
        });
    }
    if layout.width == 0 || layout.height == 0 {
        return Ok(());
    }

    let row_bytes = layout.width / 8;
    let planes = usize::from(layout.planes);

    for row in 0..layout.height {
        let row_out = &mut out[row * layout.width..(row + 1) * layout.width];
        row_out.fill(0);
        for plane in 0..planes {
            let base = plane * layout.plane_stride + row * layout.row_stride;
            let plane_row = &src[base..base + row_bytes];
            let plane_bit = 1u8 << layout.plane_bits[plane];
            for (byte_col, &byte) in plane_row.iter().enumerate() {
                let px_base = byte_col * 8;
                for bit in 0..8 {
                    let shift = match layout.bit_order {
                        BitOrder::MsbFirst => 7 - bit,
                        BitOrder::LsbFirst => bit,
                    };
                    if ((byte >> shift) & 1) != 0 {
                        row_out[px_base + bit] |= plane_bit;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Pack row-major palette `indices` into a rectangular bitplane buffer `out`.
///
/// `indices.len()` must equal `layout.width * layout.height`, and `out.len()`
/// must be at least `layout.min_planar_bytes()`. Stored bitplane `plane`
/// receives bit `layout.plane_bits[plane]` of each input index. Under
/// [`IndexPolicy::Reject`], any index with bits set outside
/// [`PlanarRowLayout::active_bit_mask`] is rejected; under
/// [`IndexPolicy::Mask`], unmapped bits are ignored. Stride padding bytes in
/// `out` are left untouched. All layout, length, and `IndexPolicy::Reject`
/// checks run before `out` is modified.
pub fn pack_planar_rows_into(
    indices: &[u8],
    layout: PlanarRowLayout,
    policy: IndexPolicy,
    out: &mut [u8],
) -> Result<(), PackError> {
    let min_bytes = layout.min_planar_bytes()?;
    let pixel_count = layout.pixel_count()?;
    layout.validate_non_overlapping()?;
    let active_mask = layout.validated_active_bit_mask()?;
    let row_bytes = layout.width / 8;
    if indices.len() != pixel_count {
        return Err(PackError::LengthMismatch {
            expected: pixel_count,
            actual: indices.len(),
        });
    }
    if out.len() < min_bytes {
        return Err(PackError::LengthMismatch {
            expected: min_bytes,
            actual: out.len(),
        });
    }

    if policy == IndexPolicy::Reject {
        for (i, &value) in indices.iter().enumerate() {
            if (value & !active_mask) != 0 {
                return Err(PackError::IndexOutOfRange { index: i, value });
            }
        }
    }
    if layout.width == 0 || layout.height == 0 {
        return Ok(());
    }

    let planes = usize::from(layout.planes);
    for plane in 0..planes {
        let bit_pos = layout.plane_bits[plane];
        for row in 0..layout.height {
            let base = plane * layout.plane_stride + row * layout.row_stride;
            let row_in = &indices[row * layout.width..(row + 1) * layout.width];
            for byte_col in 0..row_bytes {
                let px_base = byte_col * 8;
                let mut byte = 0u8;
                for bit in 0..8 {
                    let value = row_in[px_base + bit];
                    let shift = match layout.bit_order {
                        BitOrder::MsbFirst => 7 - bit,
                        BitOrder::LsbFirst => bit,
                    };
                    byte |= ((value >> bit_pos) & 1) << shift;
                }
                out[base + byte_col] = byte;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::*;

    #[test]
    fn round_trip_1bpp_2bpp_and_4bpp_both_bit_orders() {
        for planes in [PlanarPlanes::One, PlanarPlanes::Two, PlanarPlanes::Four] {
            let max_val = planes.max_index();
            let mut tile = [0u8; 64];
            for (i, px) in tile.iter_mut().enumerate() {
                *px = (i as u8) % (max_val + 1);
            }
            for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
                let mut packed = vec![0u8; planes.tile_bytes()];
                pack_planar_tile_8x8_into(&tile, planes, order, IndexPolicy::Reject, &mut packed)
                    .unwrap();

                let mut unpacked = [0u8; 64];
                unpack_planar_tile_8x8_into(&packed, planes, order, &mut unpacked).unwrap();
                assert_eq!(unpacked, tile);
            }
        }
    }

    #[test]
    fn known_2bpp_msb_first_row_pattern() {
        // Row 0: plane 0 = 0b1010_0000, plane 1 = 0b1100_0000
        // Pixels 0..4 => [3, 2, 1, 0], pixels 4..8 => [0, 0, 0, 0]
        let mut src = [0u8; 16];
        src[0] = 0b1010_0000;
        src[1] = 0b1100_0000;

        let mut out = [0u8; 64];
        unpack_planar_tile_8x8_into(&src, PlanarPlanes::Two, BitOrder::MsbFirst, &mut out).unwrap();
        assert_eq!(&out[0..8], &[3, 2, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn rejects_bad_length_and_out_of_range_indices() {
        let mut out = [0u8; 64];
        assert_eq!(
            unpack_planar_tile_8x8_into(
                &[0u8; 15],
                PlanarPlanes::Two,
                BitOrder::MsbFirst,
                &mut out
            ),
            Err(PackError::LengthMismatch {
                expected: 16,
                actual: 15
            })
        );

        let mut indices = [0u8; 64];
        indices[5] = 4;
        let mut packed = [0xAAu8; 16];
        assert_eq!(
            pack_planar_tile_8x8_into(
                &indices,
                PlanarPlanes::Two,
                BitOrder::MsbFirst,
                IndexPolicy::Reject,
                &mut packed
            ),
            Err(PackError::IndexOutOfRange { index: 5, value: 4 })
        );
        // Output slice left untouched when Reject fails.
        assert_eq!(packed, [0xAAu8; 16]);

        // Mask policy truncates index 4 -> 0 for 2-plane tile.
        pack_planar_tile_8x8_into(
            &indices,
            PlanarPlanes::Two,
            BitOrder::MsbFirst,
            IndexPolicy::Mask,
            &mut packed,
        )
        .unwrap();
        assert_eq!(packed, [0u8; 16]);
    }

    #[test]
    fn planar_rows_round_trip_separate_interleaved_and_padded() {
        for planes in 1u8..=8 {
            let max_val = u8::MAX >> (8 - planes);
            let width = 24;
            let height = 5;
            let pixels: Vec<u8> = (0..(width * height))
                .map(|i| ((i * 7 + 3) as u8) & max_val)
                .collect();

            for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
                for layout in [
                    PlanarRowLayout::separate_planes(width, height, planes, order).unwrap(),
                    PlanarRowLayout::interleaved_rows(width, height, planes, order).unwrap(),
                ] {
                    let needed = layout.min_planar_bytes().unwrap();
                    let mut packed = vec![0xEE; needed];
                    pack_planar_rows_into(&pixels, layout, IndexPolicy::Reject, &mut packed)
                        .unwrap();

                    let mut unpacked = vec![0xAA; width * height];
                    unpack_planar_rows_into(&packed, layout, &mut unpacked).unwrap();
                    assert_eq!(unpacked, pixels);
                }
            }
        }

        // Padded row_stride preserves untouched padding bytes.
        let layout = PlanarRowLayout::new(16, 2, 4, 4, 8, BitOrder::MsbFirst).unwrap();
        let pixels: Vec<u8> = (0u8..32).map(|i| i & 0x0F).collect();
        let mut packed = vec![0x55; layout.min_planar_bytes().unwrap()];
        pack_planar_rows_into(&pixels, layout, IndexPolicy::Reject, &mut packed).unwrap();
        // Bytes 2..4 of each 4-byte row stride remain 0x55.
        assert_eq!(&packed[2..4], &[0x55, 0x55]);
        assert_eq!(&packed[6..8], &[0x55, 0x55]);

        let mut unpacked = vec![0u8; 32];
        unpack_planar_rows_into(&packed, layout, &mut unpacked).unwrap();
        assert_eq!(unpacked, pixels);
    }

    #[test]
    fn planar_rows_matches_8x8_tile_and_checks_bounds() {
        let mut tile = [0u8; 64];
        for (i, px) in tile.iter_mut().enumerate() {
            *px = (i as u8) & 0x0F;
        }
        let mut tile_packed = [0u8; 32];
        pack_planar_tile_8x8_into(
            &tile,
            PlanarPlanes::Four,
            BitOrder::MsbFirst,
            IndexPolicy::Reject,
            &mut tile_packed,
        )
        .unwrap();

        let layout = PlanarRowLayout::interleaved_rows(8, 8, 4, BitOrder::MsbFirst).unwrap();
        let mut rows_packed = [0u8; 32];
        pack_planar_rows_into(&tile, layout, IndexPolicy::Reject, &mut rows_packed).unwrap();
        assert_eq!(rows_packed, tile_packed);

        // Reject invalid width / planes.
        assert!(matches!(
            PlanarRowLayout::separate_planes(7, 4, 4, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));
        assert!(matches!(
            PlanarRowLayout::separate_planes(8, 4, 0, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));
        assert!(matches!(
            PlanarRowLayout::separate_planes(8, 4, 9, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));

        // Reject out-of-range index without mutating output.
        let mut bad = vec![0u8; 64];
        bad[10] = 16;
        let mut untouched = [0xCC; 32];
        assert_eq!(
            pack_planar_rows_into(&bad, layout, IndexPolicy::Reject, &mut untouched),
            Err(PackError::IndexOutOfRange {
                index: 10,
                value: 16
            })
        );
        assert_eq!(untouched, [0xCC; 32]);

        // Reject short planar buffer.
        assert!(matches!(
            unpack_planar_rows_into(&tile_packed[..31], layout, &mut tile),
            Err(PackError::LengthMismatch {
                expected: 32,
                actual: 31
            })
        ));
    }

    #[test]
    fn planar_rows_rejects_overlapping_layouts_without_mutating_output() {
        // Cross-plane row collision: (plane 0, row 1) and (plane 1, row 0) both at offset 1.
        assert!(matches!(
            PlanarRowLayout::new(8, 2, 2, 1, 1, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));

        // Overlapping rows within a single plane (row_bytes = 2, row_stride = 1).
        assert!(matches!(
            PlanarRowLayout::new(16, 2, 1, 1, 0, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));

        // Overlapping planes within a single row (row_bytes = 2, plane_stride = 1).
        assert!(matches!(
            PlanarRowLayout::new(16, 1, 2, 0, 1, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));

        // Subtle cross-plane collision: 4 planes of 2 bytes with row_stride = 7
        // causes (plane 3, row 0) [6..8) to overlap (plane 0, row 1) [7..9).
        assert!(matches!(
            PlanarRowLayout::new(16, 5, 4, 7, 2, BitOrder::MsbFirst),
            Err(PackError::InvalidLayout { .. })
        ));

        // Valid padded plane-major and row-interleaved layouts succeed.
        let padded_plane_major = PlanarRowLayout::new(16, 3, 4, 3, 12, BitOrder::MsbFirst).unwrap();
        assert_eq!(padded_plane_major.min_planar_bytes().unwrap(), 44);
        let padded_interleaved = PlanarRowLayout::new(16, 3, 4, 12, 3, BitOrder::MsbFirst).unwrap();
        assert_eq!(padded_interleaved.min_planar_bytes().unwrap(), 35);

        // Mutating a constructed layout to overlap must still be rejected by
        // both pack_planar_rows_into and unpack_planar_rows_into before
        // touching the destination buffer.
        let mut mutated = PlanarRowLayout::separate_planes(8, 2, 2, BitOrder::MsbFirst).unwrap();
        mutated.plane_stride = 1;
        let pixels = [1u8; 16];
        let mut dst = [0xA5u8; 4];
        assert!(matches!(
            pack_planar_rows_into(&pixels, mutated, IndexPolicy::Reject, &mut dst),
            Err(PackError::InvalidLayout { .. })
        ));
        assert_eq!(dst, [0xA5u8; 4]);

        let src = [0xFFu8; 4];
        let mut unpacked = [0x5Au8; 16];
        assert!(matches!(
            unpack_planar_rows_into(&src, mutated, &mut unpacked),
            Err(PackError::InvalidLayout { .. })
        ));
        assert_eq!(unpacked, [0x5Au8; 16]);
    }

    #[test]
    fn planar_rows_default_plane_bits_matches_explicit_identity() {
        let default_layout =
            PlanarRowLayout::separate_planes(16, 2, 4, BitOrder::MsbFirst).unwrap();
        let explicit_layout = default_layout.with_plane_bits(&[0, 1, 2, 3]).unwrap();
        assert_eq!(default_layout, explicit_layout);
        assert_eq!(default_layout.active_bit_mask(), 0x0F);
        assert_eq!(default_layout.max_index(), 0x0F);

        let pixels: Vec<u8> = (0u8..32).map(|i| (i * 5 + 1) & 0x0F).collect();
        let mut packed_default = vec![0u8; default_layout.min_planar_bytes().unwrap()];
        let mut packed_explicit = vec![0u8; explicit_layout.min_planar_bytes().unwrap()];
        pack_planar_rows_into(
            &pixels,
            default_layout,
            IndexPolicy::Reject,
            &mut packed_default,
        )
        .unwrap();
        pack_planar_rows_into(
            &pixels,
            explicit_layout,
            IndexPolicy::Reject,
            &mut packed_explicit,
        )
        .unwrap();
        assert_eq!(packed_default, packed_explicit);

        let mut unpacked = vec![0u8; pixels.len()];
        unpack_planar_rows_into(&packed_explicit, explicit_layout, &mut unpacked).unwrap();
        assert_eq!(unpacked, pixels);
    }

    #[test]
    fn planar_rows_reversed_and_permuted_plane_bits() {
        // 8 pixels with distinct 4-bit patterns:
        // bit 0: [0,1,0,0,0,1,0,1] -> 0b0100_0101 (MSB first)
        // bit 1: [0,0,1,0,0,0,1,1] -> 0b0010_0011
        // bit 2: [0,0,0,1,0,1,0,1] -> 0b0001_0101
        // bit 3: [0,0,0,0,1,0,1,1] -> 0b0000_1011
        let pixels = [0u8, 1, 2, 4, 8, 5, 10, 15];
        let expected_bit_planes = [0b0100_0101u8, 0b0010_0011, 0b0001_0101, 0b0000_1011];

        for mapping in [[3u8, 2, 1, 0], [2, 0, 3, 1]] {
            let sep = PlanarRowLayout::separate_planes(8, 1, 4, BitOrder::MsbFirst)
                .unwrap()
                .with_plane_bits(&mapping)
                .unwrap();
            assert_eq!(sep.active_bit_mask(), 0x0F);

            let mut packed = [0u8; 4];
            pack_planar_rows_into(&pixels, sep, IndexPolicy::Reject, &mut packed).unwrap();
            for (stored_plane, &bit_pos) in mapping.iter().enumerate() {
                assert_eq!(
                    packed[stored_plane],
                    expected_bit_planes[usize::from(bit_pos)]
                );
            }

            let mut unpacked = [0u8; 8];
            unpack_planar_rows_into(&packed, sep, &mut unpacked).unwrap();
            assert_eq!(unpacked, pixels);

            // Round-trip across both bit orders and both separate/interleaved layouts on multi-row data.
            let multi_pixels: Vec<u8> = (0u8..48).map(|i| (i * 3 + 7) & 0x0F).collect();
            for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
                for base in [
                    PlanarRowLayout::separate_planes(16, 3, 4, order).unwrap(),
                    PlanarRowLayout::interleaved_rows(16, 3, 4, order).unwrap(),
                ] {
                    let layout = base.with_plane_bits(&mapping).unwrap();
                    let mut buf = vec![0xEE; layout.min_planar_bytes().unwrap()];
                    pack_planar_rows_into(&multi_pixels, layout, IndexPolicy::Reject, &mut buf)
                        .unwrap();
                    let mut out = vec![0xAA; multi_pixels.len()];
                    unpack_planar_rows_into(&buf, layout, &mut out).unwrap();
                    assert_eq!(out, multi_pixels);
                }
            }
        }
    }

    #[test]
    fn planar_rows_sparse_plane_bits_and_index_policies() {
        let layout = PlanarRowLayout::separate_planes(8, 2, 2, BitOrder::MsbFirst)
            .unwrap()
            .with_plane_bits(&[1, 4])
            .unwrap();
        assert_eq!(layout.active_bit_mask(), 0b0001_0010);
        assert_eq!(layout.max_index(), 0b0001_0010);

        // Valid sparse indices only use bits 1 and 4: 0x00, 0x02, 0x10, 0x12.
        let valid_pixels = [
            0x00, 0x02, 0x10, 0x12, 0x12, 0x10, 0x02, 0x00, 0x02, 0x02, 0x10, 0x10, 0x12, 0x00,
            0x12, 0x00,
        ];
        let mut packed = [0u8; 4];
        pack_planar_rows_into(&valid_pixels, layout, IndexPolicy::Reject, &mut packed).unwrap();
        // Plane 0 (bit 1): row 0 = [0,1,0,1,1,0,1,0] = 0b0101_1010, row 1 = [1,1,0,0,1,0,1,0] = 0b1100_1010
        // Plane 1 (bit 4): row 0 = [0,0,1,1,1,1,0,0] = 0b0011_1100, row 1 = [0,0,1,1,1,0,1,0] = 0b0011_1010
        assert_eq!(packed, [0b0101_1010, 0b1100_1010, 0b0011_1100, 0b0011_1010]);

        let mut unpacked = [0u8; 16];
        unpack_planar_rows_into(&packed, layout, &mut unpacked).unwrap();
        assert_eq!(unpacked, valid_pixels);

        // IndexPolicy::Reject must reject unmapped bits (even values < 0x12 like 0x01 or 0x04)
        // without touching the destination buffer.
        for (bad_idx, bad_val) in [(0, 0x01u8), (3, 0x04), (7, 0x13), (15, 0xFF)] {
            let mut bad = valid_pixels;
            bad[bad_idx] = bad_val;
            let mut untouched = [0xA5u8; 4];
            assert_eq!(
                pack_planar_rows_into(&bad, layout, IndexPolicy::Reject, &mut untouched),
                Err(PackError::IndexOutOfRange {
                    index: bad_idx,
                    value: bad_val,
                })
            );
            assert_eq!(untouched, [0xA5u8; 4]);
        }

        // IndexPolicy::Mask ignores unmapped bits and preserves only active_bit_mask().
        let noisy_pixels: [u8; 16] = [
            0x01, 0x03, 0x11, 0x17, 0xFF, 0xF0, 0x0E, 0xEC, 0x02, 0x10, 0x12, 0x00, 0x55, 0xAA,
            0x33, 0xCC,
        ];
        let mut masked_packed = [0u8; 4];
        pack_planar_rows_into(&noisy_pixels, layout, IndexPolicy::Mask, &mut masked_packed)
            .unwrap();
        let mut masked_unpacked = [0u8; 16];
        unpack_planar_rows_into(&masked_packed, layout, &mut masked_unpacked).unwrap();
        let expected_masked: Vec<u8> = noisy_pixels
            .iter()
            .map(|&v| v & layout.active_bit_mask())
            .collect();
        assert_eq!(masked_unpacked, expected_masked.as_slice());
    }

    #[test]
    fn planar_rows_rejects_invalid_plane_bits_and_mutated_layouts() {
        let base = PlanarRowLayout::separate_planes(8, 2, 4, BitOrder::MsbFirst).unwrap();

        // Wrong length (empty, too short, too long).
        assert!(matches!(
            base.with_plane_bits(&[]),
            Err(PackError::InvalidLayout { .. })
        ));
        assert!(matches!(
            base.with_plane_bits(&[0, 1, 2]),
            Err(PackError::InvalidLayout { .. })
        ));
        assert!(matches!(
            base.with_plane_bits(&[0, 1, 2, 3, 4]),
            Err(PackError::InvalidLayout { .. })
        ));

        // Duplicate bit position.
        assert!(matches!(
            base.with_plane_bits(&[0, 1, 1, 2]),
            Err(PackError::InvalidLayout { .. })
        ));

        // Out-of-range bit position (>= 8).
        assert!(matches!(
            base.with_plane_bits(&[0, 1, 2, 8]),
            Err(PackError::InvalidLayout { .. })
        ));
        assert!(matches!(
            base.with_plane_bits(&[255, 0, 1, 2]),
            Err(PackError::InvalidLayout { .. })
        ));

        // Mutating plane_bits after construction must still be rejected by pack and unpack
        // without touching the destination buffer.
        for bad_bits in [[0, 0, 2, 3, 4, 5, 6, 7], [0, 1, 2, 8, 4, 5, 6, 7]] {
            let mut mutated = base;
            mutated.plane_bits = bad_bits;
            assert!(matches!(
                mutated.validate_plane_bits(),
                Err(PackError::InvalidLayout { .. })
            ));

            let pixels = [0u8; 16];
            let mut dst = [0x5Au8; 8];
            assert!(matches!(
                pack_planar_rows_into(&pixels, mutated, IndexPolicy::Reject, &mut dst),
                Err(PackError::InvalidLayout { .. })
            ));
            assert_eq!(dst, [0x5Au8; 8]);

            let src = [0xFFu8; 8];
            let mut unpacked = [0xA5u8; 16];
            assert!(matches!(
                unpack_planar_rows_into(&src, mutated, &mut unpacked),
                Err(PackError::InvalidLayout { .. })
            ));
            assert_eq!(unpacked, [0xA5u8; 16]);
        }
    }
}
