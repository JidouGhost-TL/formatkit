//! Bounded Netpbm binary RGB8 (`P6`) image encoder.
//!
//! Emits deterministic `P6\n{width} {height}\n255\n` headers followed by raw
//! row-major 8-bit RGB pixel data, with checked dimensions, exact input length
//! validation, and an explicit `max_output` byte ceiling enforced before
//! allocation.

use crate::prelude::*;

use formatkit_core::{Error, Result};

fn checked_pixel_count(width: u32, height: u32) -> Result<usize> {
    if width == 0 {
        return Err(Error::InvalidField {
            what: "PPM width",
            value: 0,
        });
    }
    if height == 0 {
        return Err(Error::InvalidField {
            what: "PPM height",
            value: 0,
        });
    }
    let w = usize::try_from(width).map_err(|_| Error::InvalidField {
        what: "PPM width",
        value: u64::from(width),
    })?;
    let h = usize::try_from(height).map_err(|_| Error::InvalidField {
        what: "PPM height",
        value: u64::from(height),
    })?;
    w.checked_mul(h).ok_or(Error::InvalidField {
        what: "PPM pixel count",
        value: u64::from(width).saturating_mul(u64::from(height)),
    })
}

/// Encode tightly-packed row-major RGB8 pixel bytes into a binary Netpbm `P6`
/// PPM image, enforcing `max_output` before allocating.
///
/// `width` and `height` must be non-zero, and `rgb.len()` must equal
/// `width * height * 3`.
///
/// # Examples
///
/// ```
/// use formatkit_image::encode_ppm_p6_rgb;
///
/// let rgb = [255, 0, 0, 0, 255, 0];
/// let ppm = encode_ppm_p6_rgb(2, 1, &rgb, 64).unwrap();
/// assert_eq!(ppm, b"P6\n2 1\n255\n\xFF\x00\x00\x00\xFF\x00");
/// ```
pub fn encode_ppm_p6_rgb(
    width: u32,
    height: u32,
    rgb: &[u8],
    max_output: usize,
) -> Result<Vec<u8>> {
    let pixels = checked_pixel_count(width, height)?;
    let expected_rgb = pixels.checked_mul(3).ok_or(Error::InvalidField {
        what: "PPM RGB byte length",
        value: pixels as u64,
    })?;
    if rgb.len() != expected_rgb {
        return Err(Error::Malformed(format!(
            "PPM RGB buffer length {} does not match {width}x{height}x3 ({expected_rgb})",
            rgb.len()
        )));
    }

    let header = format!("P6\n{width} {height}\n255\n");
    let total_len = header
        .len()
        .checked_add(expected_rgb)
        .ok_or(Error::ResourceLimit {
            resource: "PPM output bytes",
            requested: u64::MAX,
            limit: max_output as u64,
        })?;
    if total_len > max_output {
        return Err(Error::ResourceLimit {
            resource: "PPM output bytes",
            requested: total_len as u64,
            limit: max_output as u64,
        });
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| Error::Malformed("PPM output allocation failed".into()))?;
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(rgb);
    Ok(out)
}

/// Encode tightly-packed row-major RGBA8 pixel bytes into a binary Netpbm `P6`
/// PPM image (discarding the alpha channel), enforcing `max_output` before
/// allocating.
///
/// `width` and `height` must be non-zero, and `rgba.len()` must equal
/// `width * height * 4`.
///
/// # Examples
///
/// ```
/// use formatkit_image::encode_ppm_p6_rgba;
///
/// let rgba = [10, 20, 30, 255, 40, 50, 60, 128];
/// let ppm = encode_ppm_p6_rgba(2, 1, &rgba, 64).unwrap();
/// assert_eq!(ppm, b"P6\n2 1\n255\n\x0A\x14\x1E\x28\x32\x3C");
/// ```
pub fn encode_ppm_p6_rgba(
    width: u32,
    height: u32,
    rgba: &[u8],
    max_output: usize,
) -> Result<Vec<u8>> {
    let pixels = checked_pixel_count(width, height)?;
    let expected_rgba = pixels.checked_mul(4).ok_or(Error::InvalidField {
        what: "PPM RGBA byte length",
        value: pixels as u64,
    })?;
    if rgba.len() != expected_rgba {
        return Err(Error::Malformed(format!(
            "PPM RGBA buffer length {} does not match {width}x{height}x4 ({expected_rgba})",
            rgba.len()
        )));
    }
    let expected_rgb = pixels.checked_mul(3).ok_or(Error::InvalidField {
        what: "PPM RGB byte length",
        value: pixels as u64,
    })?;

    let header = format!("P6\n{width} {height}\n255\n");
    let total_len = header
        .len()
        .checked_add(expected_rgb)
        .ok_or(Error::ResourceLimit {
            resource: "PPM output bytes",
            requested: u64::MAX,
            limit: max_output as u64,
        })?;
    if total_len > max_output {
        return Err(Error::ResourceLimit {
            resource: "PPM output bytes",
            requested: total_len as u64,
            limit: max_output as u64,
        });
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| Error::Malformed("PPM output allocation failed".into()))?;
    out.extend_from_slice(header.as_bytes());
    for px in rgba.chunks_exact(4) {
        out.extend_from_slice(&px[..3]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_rgb_and_rgba_p6_deterministically() {
        let rgb = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let ppm = encode_ppm_p6_rgb(2, 2, &rgb, 64).unwrap();
        let mut expected = b"P6\n2 2\n255\n".to_vec();
        expected.extend_from_slice(&rgb);
        assert_eq!(ppm, expected);

        let rgba = [1, 2, 3, 255, 4, 5, 6, 0, 7, 8, 9, 128, 10, 11, 12, 42];
        let ppm_from_rgba = encode_ppm_p6_rgba(2, 2, &rgba, 64).unwrap();
        assert_eq!(ppm_from_rgba, expected);
    }

    #[test]
    fn rejects_zero_dimensions_bad_lengths_and_max_output() {
        assert!(matches!(
            encode_ppm_p6_rgb(0, 2, &[], 64),
            Err(Error::InvalidField {
                what: "PPM width",
                value: 0,
            })
        ));
        assert!(matches!(
            encode_ppm_p6_rgba(2, 0, &[], 64),
            Err(Error::InvalidField {
                what: "PPM height",
                value: 0,
            })
        ));

        // Length mismatch
        assert!(matches!(
            encode_ppm_p6_rgb(2, 2, &[0; 11], 64),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            encode_ppm_p6_rgba(2, 2, &[0; 15], 64),
            Err(Error::Malformed(_))
        ));

        // Max output enforced before allocation (header 11 + 12 = 23 bytes).
        assert!(matches!(
            encode_ppm_p6_rgb(2, 2, &[0; 12], 22),
            Err(Error::ResourceLimit {
                resource: "PPM output bytes",
                requested: 23,
                limit: 22,
            })
        ));
        assert!(encode_ppm_p6_rgb(2, 2, &[0; 12], 23).is_ok());

        assert!(matches!(
            encode_ppm_p6_rgba(2, 2, &[0; 16], 22),
            Err(Error::ResourceLimit {
                resource: "PPM output bytes",
                requested: 23,
                limit: 22,
            })
        ));
        assert!(encode_ppm_p6_rgba(2, 2, &[0; 16], 23).is_ok());
    }
}
