//! Fixed-point 3-D transform math shared by the model coordinate hierarchy and
//! animation evaluation.
//!
//! The console's geometry unit represents a transform as a 3×3 rotation/scale
//! matrix whose elements are fixed-point with `4096 == 1.0`, plus an integer
//! translation. Products of two such matrices (and of a matrix by a vector)
//! carry an extra `4096` factor that is removed with an arithmetic `>> 12`
//! shift — the convention every consumer here follows. All arithmetic is done
//! in `i64` intermediates and the shift is a floor-toward-negative-infinity
//! arithmetic shift, matching the hardware's `sra`.

/// Fixed-point scale where `ONE == 1.0`.
pub const ONE: i32 = 4096;

/// Binary-point shift for signed Q12 values (`4096 == 1.0`).
///
/// This is public so integer-domain evaluators can remove one multiplied Q12
/// factor without duplicating the representation constant.
pub const Q12_SHIFT: u32 = 12;

/// Convert a signed 16-bit Q12 scalar to `f32` without changing the owner's
/// rounding policy: conversion happens before division by the exactly
/// representable power-of-two scale.
#[inline]
pub fn q12_i16_to_f32(value: i16) -> f32 {
    value as f32 / ONE as f32
}

/// Convert a signed 16-bit fixed-point scalar with `frac_bits` fractional bits to `f32`.
///
/// Pure `no_std`. Values with `frac_bits > 1022` underflow to signed zero.
#[inline]
pub fn q_i16_to_f32(value: i16, frac_bits: u32) -> f32 {
    if frac_bits == 0 {
        return value as f32;
    }
    if frac_bits > 1022 {
        return if value < 0 { -0.0 } else { 0.0 };
    }
    let scale = f64::from_bits((1023u64 - u64::from(frac_bits)) << 52);
    ((value as f64) * scale) as f32
}

/// Convert a signed 32-bit fixed-point scalar with `frac_bits` fractional bits to `f32`.
///
/// Pure `no_std`. Uses an `f64` intermediate so every `i32` is scaled without
/// double rounding. Values with `frac_bits > 1022` underflow to signed zero.
#[inline]
pub fn q_i32_to_f32(value: i32, frac_bits: u32) -> f32 {
    if frac_bits == 0 {
        return value as f32;
    }
    if frac_bits > 1022 {
        return if value < 0 { -0.0 } else { 0.0 };
    }
    let scale = f64::from_bits((1023u64 - u64::from(frac_bits)) << 52);
    ((value as f64) * scale) as f32
}

/// Quantize `value` to a signed 16-bit fixed-point scalar with `frac_bits` fractional bits.
///
/// Pure `no_std` (no `std`/`libm` dependency). Rounds to nearest integer (ties away
/// from zero), saturates to `i16::MIN..=i16::MAX`, and maps `NaN` to `0`.
#[inline]
pub fn f32_to_q_i16(value: f32, frac_bits: u32) -> i16 {
    if value.is_nan() || value == 0.0 {
        return 0;
    }
    if frac_bits >= 165 {
        return if value > 0.0 { i16::MAX } else { i16::MIN };
    }
    let scale = f64::from_bits((1023u64 + u64::from(frac_bits)) << 52);
    let scaled = (value as f64) * scale;
    if scaled >= i16::MAX as f64 {
        return i16::MAX;
    }
    if scaled <= i16::MIN as f64 {
        return i16::MIN;
    }
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5) as i32
    } else {
        (scaled - 0.5) as i32
    };
    rounded.clamp(i16::MIN as i32, i16::MAX as i32) as i16
}

/// Quantize `value` to a signed 32-bit fixed-point scalar with `frac_bits` fractional bits.
///
/// Pure `no_std` (no `std`/`libm` dependency). Rounds to nearest integer (ties away
/// from zero), saturates to `i32::MIN..=i32::MAX`, and maps `NaN` to `0`.
#[inline]
pub fn f32_to_q_i32(value: f32, frac_bits: u32) -> i32 {
    if value.is_nan() || value == 0.0 {
        return 0;
    }
    if frac_bits >= 181 {
        return if value > 0.0 { i32::MAX } else { i32::MIN };
    }
    let scale = f64::from_bits((1023u64 + u64::from(frac_bits)) << 52);
    let scaled = (value as f64) * scale;
    if scaled >= i32::MAX as f64 {
        return i32::MAX;
    }
    if scaled <= i32::MIN as f64 {
        return i32::MIN;
    }
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5) as i64
    } else {
        (scaled - 0.5) as i64
    };
    rounded.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// A fixed-point rigid/scale transform: a 3×3 rotation-scale matrix `m` (each
/// element `4096 == 1.0`, row-major) and an integer translation `t`.
///
/// The fixed-point convention is: `m` composes with the `>> 12`
/// fixed-point convention and `t` is an integer world offset applied after the
/// matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Matrix {
    /// Row-major 3×3 rotation/scale, `4096 == 1.0`.
    pub m: [[i16; 3]; 3],
    /// Integer translation, applied after `m`.
    pub t: [i32; 3],
}

impl Default for Matrix {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// Saturating narrow of an `i64` to `i16` (the matrix element type). A composed
/// rotation stays within `±ONE`, but a scaled or crafted transform can exceed
/// the range; saturating (rather than wrapping or panicking) keeps a malformed
/// input bounded.
pub fn saturating_i16(v: i64) -> i16 {
    v.clamp(i16::MIN as i64, i16::MAX as i64) as i16
}

/// How an IEEE-754 binary16 NaN is represented after widening to `f32`.
///
/// Both policies preserve every finite value, signed zero, and infinity bit
/// exactly. The choice exists because some format owners historically retain
/// the stored NaN sign/payload while others deliberately canonicalize it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binary16Nan {
    /// Retain the binary16 sign and payload in the corresponding `f32` lanes.
    PreservePayload,
    /// Return Rust's canonical positive quiet NaN.
    Canonical,
}

/// Widen one IEEE-754 binary16 bit pattern to `f32` under an explicit NaN
/// policy.
///
/// This is a scalar conversion only: byte order and format-level acceptance of
/// non-finite values remain with the caller.
pub fn binary16_to_f32(value: u16, nan: Binary16Nan) -> f32 {
    let sign = (u32::from(value) & 0x8000) << 16;
    let exponent = (value >> 10) & 0x1f;
    let fraction = value & 0x03ff;
    let bits = match exponent {
        0 if fraction == 0 => sign,
        0 => {
            let leading = 15 - fraction.leading_zeros() as i32;
            let exponent = leading - 24 + 127;
            let mantissa = (u32::from(fraction) << (23 - leading)) & 0x7f_ffff;
            sign | ((exponent as u32) << 23) | mantissa
        }
        0x1f if fraction != 0 && nan == Binary16Nan::Canonical => f32::NAN.to_bits(),
        0x1f => sign | 0x7f80_0000 | (u32::from(fraction) << 13),
        _ => sign | ((u32::from(exponent) + 112) << 23) | (u32::from(fraction) << 13),
    };
    f32::from_bits(bits)
}

/// Narrow an `f32` to an IEEE-754 binary16 bit pattern using round-to-nearest-even.
///
/// Pure `no_std`:
/// - Preserves signed zero (`-0.0 -> 0x8000`, `+0.0 -> 0x0000`) and signed infinity.
/// - Handles subnormal rounding (including subnormal-to-normal carry `0x0400`) and
///   normal-to-infinity overflow (`0x7C00`).
/// - Preserves NaN sign and sets the quiet NaN bit (`0x0200`) so signaling NaNs
///   never become infinity.
#[must_use]
pub fn f32_to_binary16(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let frac = bits & 0x007f_ffff;

    if exp == 0xff {
        if frac == 0 {
            return sign | 0x7c00;
        }
        return sign | 0x7e00 | ((frac >> 13) as u16);
    }

    let unbiased = exp - 127;
    if exp == 0 || unbiased < -25 {
        return sign;
    }

    if unbiased <= -15 {
        let mant = frac | 0x0080_0000;
        let shift = (-14 - unbiased) as u32 + 13;
        let truncated = mant >> shift;
        let half = 1u32 << (shift - 1);
        let rem = mant & ((1u32 << shift) - 1);
        let round_up = rem > half || (rem == half && (truncated & 1) != 0);
        let rounded = truncated + u32::from(round_up);
        return sign | (rounded as u16);
    }

    if unbiased <= 15 {
        let h_exp = (unbiased + 15) as u32;
        let truncated = frac >> 13;
        let rem = frac & 0x1fff;
        let round_up = rem > 0x1000 || (rem == 0x1000 && (truncated & 1) != 0);
        let rounded = ((h_exp << 10) | truncated) + u32::from(round_up);
        return sign | (rounded as u16);
    }

    sign | 0x7c00
}

/// Saturating narrow of an `i64` to `i32` (the translation/world-coordinate
/// type).
fn sat_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

impl Matrix {
    /// The identity transform: `m` is the `4096`-scaled 3×3 identity, `t` is
    /// zero.
    pub const IDENTITY: Matrix = Matrix {
        m: [[ONE as i16, 0, 0], [0, ONE as i16, 0], [0, 0, ONE as i16]],
        t: [0, 0, 0],
    };

    /// Builds a translation-only transform (identity rotation).
    pub fn from_translation(t: [i32; 3]) -> Matrix {
        Matrix {
            m: Matrix::IDENTITY.m,
            t,
        }
    }

    /// Composes `parent ∘ local`: the result maps a vector from `local`'s space
    /// all the way out through `parent`'s space. Rotation is `parent.m · local.m`
    /// (`>> 12`); translation is `parent.m · local.t` (`>> 12`) offset by
    /// `parent.t` — i.e. `local`'s origin expressed in `parent`'s parent space.
    #[allow(clippy::needless_range_loop)] // `k` indexes both operands' arrays.
    pub fn compose(parent: &Matrix, local: &Matrix) -> Matrix {
        let mut m = [[0i16; 3]; 3];
        for (i, row) in m.iter_mut().enumerate() {
            for (j, out) in row.iter_mut().enumerate() {
                let mut acc = 0i64;
                for k in 0..3 {
                    acc += parent.m[i][k] as i64 * local.m[k][j] as i64;
                }
                *out = saturating_i16(acc >> Q12_SHIFT);
            }
        }
        let mut t = [0i32; 3];
        for (i, out) in t.iter_mut().enumerate() {
            let mut acc = 0i64;
            for k in 0..3 {
                acc += parent.m[i][k] as i64 * local.t[k] as i64;
            }
            *out = sat_i32((acc >> Q12_SHIFT) + parent.t[i] as i64);
        }
        Matrix { m, t }
    }

    /// Applies this transform to a 16-bit vector, returning full-range 32-bit
    /// world coordinates: `v' = (m · v) >> 12 + t`.
    #[allow(clippy::needless_range_loop)] // `k` indexes both the row and `v`.
    pub fn apply(&self, v: [i16; 3]) -> [i32; 3] {
        let mut out = [0i32; 3];
        for (i, o) in out.iter_mut().enumerate() {
            let mut acc = 0i64;
            for k in 0..3 {
                acc += self.m[i][k] as i64 * v[k] as i64;
            }
            *o = sat_i32((acc >> Q12_SHIFT) + self.t[i] as i64);
        }
        out
    }

    /// Applies this transform to a 16-bit vector and saturates the result back
    /// to 16-bit — the console vertex type. Matches the geometry unit's own
    /// `i16` clamp on transformed vertices; use [`Matrix::apply`] when the full
    /// 32-bit range must be preserved.
    pub fn apply_i16(&self, v: [i16; 3]) -> [i16; 3] {
        let w = self.apply(v);
        [
            saturating_i16(w[0] as i64),
            saturating_i16(w[1] as i64),
            saturating_i16(w[2] as i64),
        ]
    }

    /// Builds a local transform from an animation object's translation/rotation/
    /// scale triple. `rot` is Euler angles in the console convention where
    /// `4096 == one full turn` per axis; `scale` is fixed-point (`4096 == 1.0`);
    /// `trans` is integer.
    ///
    /// The rotation is `Rz · Ry · Rx` (X applied first), matching the geometry
    /// unit's `RotMatrix` ordering, and each axis rotation is scaled in-place by
    /// the corresponding scale factor. The rotation entries are computed from a
    /// floating sine and rounded to the `4096` fixed-point grid — exact for the
    /// axis-aligned angles the golden tests assert (0°, 90°) and a close
    /// approximation elsewhere; translation and scale are exact integers.
    ///
    /// Requires the `std` or `libm` feature.
    #[cfg(any(feature = "std", feature = "libm"))]
    #[allow(clippy::needless_range_loop)] // fixed-size matrix index math
    pub fn from_trs(rot: [i32; 3], scale: [i16; 3], trans: [i32; 3]) -> Matrix {
        let (sx, cx) = fixed_turn_sin_cos(rot[0]);
        let (sy, cy) = fixed_turn_sin_cos(rot[1]);
        let (sz, cz) = fixed_turn_sin_cos(rot[2]);

        // Rz · Ry · Rx in fixed point (each factor 4096 = 1.0), products >> 12.
        let mul = |a: i32, b: i32| -> i32 { ((a as i64 * b as i64) >> Q12_SHIFT) as i32 };
        // Ry · Rx first.
        let r = [
            [cy, mul(sy, sx), mul(sy, cx)],
            [0, cx, -sx],
            [-sy, mul(cy, sx), mul(cy, cx)],
        ];
        // Rz · (Ry·Rx).
        let mut rot_m = [[0i32; 3]; 3];
        let rz = [[cz, -sz, 0], [sz, cz, 0], [0, 0, ONE]];
        for i in 0..3 {
            for j in 0..3 {
                let mut acc = 0i64;
                for k in 0..3 {
                    acc += rz[i][k] as i64 * r[k][j] as i64;
                }
                rot_m[i][j] = (acc >> Q12_SHIFT) as i32;
            }
        }
        // Scale each column by its axis scale factor.
        let mut m = [[0i16; 3]; 3];
        for (i, row) in m.iter_mut().enumerate() {
            for (j, out) in row.iter_mut().enumerate() {
                let scaled = (rot_m[i][j] as i64 * scale[j] as i64) >> Q12_SHIFT;
                *out = saturating_i16(scaled);
            }
        }
        Matrix { m, t: trans }
    }
}

/// Fixed-point sine/cosine for an angle where `4096 == one full turn`, returned
/// scaled by `4096`.
///
/// Evaluation remains in `f64` and each component is rounded independently to
/// the fixed grid. This is the shared console-animation convention, not a
/// general radians API or a lookup-table approximation.
///
/// Requires the `std` or `libm` feature.
#[cfg(any(feature = "std", feature = "libm"))]
pub fn fixed_turn_sin_cos(angle: i32) -> (i32, i32) {
    let turns = angle as f64 / ONE as f64;
    let rad = turns * core::f64::consts::TAU;
    let s = float::round(float::sin(rad) * ONE as f64) as i32;
    let c = float::round(float::cos(rad) * ONE as f64) as i32;
    (s, c)
}

/// Hamilton product of two floating-point quaternions in `[x, y, z, w]`
/// component order.
///
/// This operation does not normalize either operand or the result. Hemisphere,
/// normalization thresholds and interpolation policy remain with the caller.
pub fn quaternion_multiply(left: [f32; 4], right: [f32; 4]) -> [f32; 4] {
    let [left_x, left_y, left_z, left_w] = left;
    let [right_x, right_y, right_z, right_w] = right;
    [
        left_w * right_x + left_x * right_w + left_y * right_z - left_z * right_y,
        left_w * right_y - left_x * right_z + left_y * right_w + left_z * right_x,
        left_w * right_z + left_x * right_y - left_y * right_x + left_z * right_w,
        left_w * right_w - left_x * right_x - left_y * right_y - left_z * right_z,
    ]
}

/// Normalize an `[x, y, z, w]` quaternion using an owner-selected minimum
/// length and fallback.
///
/// The threshold is deliberately data, not policy hidden in this helper:
/// console runtimes disagree on whether tiny but nonzero quaternions survive.
/// Any non-finite lane (`NaN` or `±Inf`) or non-finite result returns
/// `fallback`. The Euclidean norm is computed in `f64` so large finite lanes
/// (such as `[f32::MAX, 0.0, 0.0, 0.0]`) normalize without overflowing `f32`.
///
/// Requires the `std` or `libm` feature.
#[cfg(any(feature = "std", feature = "libm"))]
pub fn normalize_quaternion(
    quaternion: [f32; 4],
    minimum_length: f32,
    fallback: [f32; 4],
) -> [f32; 4] {
    if !quaternion.iter().all(|c| c.is_finite()) {
        return fallback;
    }
    let x = f64::from(quaternion[0]);
    let y = f64::from(quaternion[1]);
    let z = f64::from(quaternion[2]);
    let w = f64::from(quaternion[3]);
    let length = float::sqrt(x * x + y * y + z * z + w * w);
    if length > 0.0 && length > f64::from(minimum_length) {
        let result = [
            (x / length) as f32,
            (y / length) as f32,
            (z / length) as f32,
            (w / length) as f32,
        ];
        if result.iter().all(|c| c.is_finite()) {
            result
        } else {
            fallback
        }
    } else {
        fallback
    }
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`), rounded to six decimal places.
///
/// Returns `0.0` for empty or uniform-byte slices and `8.0` when all 256 byte
/// values appear with equal frequency. Requires the `std` or `libm` feature.
#[cfg(any(feature = "std", feature = "libm"))]
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * float::log2(p);
        }
    }
    let clamped = entropy.clamp(0.0, 8.0);
    let rounded = float::round(clamped * 1_000_000.0) / 1_000_000.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

/// Float functions from `std` when it is enabled, otherwise from `libm`.
#[cfg(any(feature = "std", feature = "libm"))]
mod float {
    #[cfg(feature = "std")]
    pub(super) fn sin(x: f64) -> f64 {
        x.sin()
    }
    #[cfg(feature = "std")]
    pub(super) fn cos(x: f64) -> f64 {
        x.cos()
    }
    #[cfg(feature = "std")]
    pub(super) fn round(x: f64) -> f64 {
        x.round()
    }
    #[cfg(feature = "std")]
    pub(super) fn sqrt(x: f64) -> f64 {
        x.sqrt()
    }
    #[cfg(feature = "std")]
    pub(super) fn log2(x: f64) -> f64 {
        x.log2()
    }
    #[cfg(not(feature = "std"))]
    pub(super) use libm::{cos, log2, round, sin, sqrt};
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `libm` route used without `std` gives the same fixed-point table.
    #[cfg(feature = "libm")]
    #[test]
    fn libm_sin_cos_matches_std_for_every_turn_fraction() {
        for angle in -8192..=8192 {
            let rad = angle as f64 / ONE as f64 * core::f64::consts::TAU;
            let libm = (
                libm::round(libm::sin(rad) * ONE as f64) as i32,
                libm::round(libm::cos(rad) * ONE as f64) as i32,
            );
            assert_eq!(fixed_turn_sin_cos(angle), libm, "angle {angle}");
        }
    }

    #[test]
    fn q12_i16_float_conversion_matches_the_owner_expression_exhaustively() {
        for value in i16::MIN..=i16::MAX {
            assert_eq!(
                q12_i16_to_f32(value).to_bits(),
                (value as f32 / 4096.0).to_bits(),
                "Q12 value {value}"
            );
        }
        assert_eq!(Q12_SHIFT, 12);
    }

    #[test]
    fn binary16_widening_matches_both_legacy_owner_policies_exhaustively() {
        fn legacy_canonical(value: u16) -> f32 {
            let sign = if value & 0x8000 != 0 { -1.0 } else { 1.0 };
            let exponent = (value >> 10) & 0x1f;
            let fraction = (value & 0x03ff) as f32;
            match exponent {
                0 => sign * fraction * 2.0f32.powi(-24),
                0x1f if fraction == 0.0 => sign * f32::INFINITY,
                0x1f => f32::NAN,
                _ => sign * (1024.0 + fraction) * 2.0f32.powi(exponent as i32 - 25),
            }
        }

        fn legacy_preserved(value: u16) -> f32 {
            let sign = (u32::from(value) & 0x8000) << 16;
            let exponent = (value >> 10) & 0x1f;
            let fraction = value & 0x03ff;
            let bits = match exponent {
                0 if fraction == 0 => sign,
                0 => {
                    let leading = 15 - fraction.leading_zeros() as i32;
                    let exponent = leading - 24 + 127;
                    let mantissa = (u32::from(fraction) << (23 - leading)) & 0x7f_ffff;
                    sign | ((exponent as u32) << 23) | mantissa
                }
                0x1f => sign | 0x7f80_0000 | (u32::from(fraction) << 13),
                _ => sign | ((u32::from(exponent) + 112) << 23) | (u32::from(fraction) << 13),
            };
            f32::from_bits(bits)
        }

        for value in 0..=u16::MAX {
            assert_eq!(
                binary16_to_f32(value, Binary16Nan::Canonical).to_bits(),
                legacy_canonical(value).to_bits(),
                "canonical binary16 {value:#06x}"
            );
            assert_eq!(
                binary16_to_f32(value, Binary16Nan::PreservePayload).to_bits(),
                legacy_preserved(value).to_bits(),
                "payload-preserving binary16 {value:#06x}"
            );
        }
    }

    #[test]
    fn saturating_i16_pins_boundaries_and_full_i32_input_domain_shape() {
        for value in [
            i32::MIN,
            i16::MIN as i32 - 1,
            i16::MIN as i32,
            -1,
            0,
            1,
            i16::MAX as i32,
            i16::MAX as i32 + 1,
            i32::MAX,
        ] {
            assert_eq!(
                saturating_i16(i64::from(value)),
                value.clamp(i16::MIN as i32, i16::MAX as i32) as i16
            );
        }
        assert_eq!(saturating_i16(i64::MIN), i16::MIN);
        assert_eq!(saturating_i16(i64::MAX), i16::MAX);
    }

    #[test]
    fn fixed_turn_sine_cosine_pins_axes_turns_and_integer_extremes() {
        assert_eq!(fixed_turn_sin_cos(0), (0, ONE));
        assert_eq!(fixed_turn_sin_cos(ONE / 4), (ONE, 0));
        assert_eq!(fixed_turn_sin_cos(-(ONE / 4)), (-ONE, 0));
        assert_eq!(fixed_turn_sin_cos(ONE / 2), (0, -ONE));
        assert_eq!(fixed_turn_sin_cos(ONE), (0, ONE));
        assert_eq!(fixed_turn_sin_cos(ONE * 9), (0, ONE));
        assert_eq!(fixed_turn_sin_cos(-ONE * 7), (0, ONE));

        for angle in [i32::MIN, i32::MIN + 1, i32::MAX - 1, i32::MAX] {
            let (sin, cos) = fixed_turn_sin_cos(angle);
            assert!((-ONE..=ONE).contains(&sin), "sine at {angle}");
            assert!((-ONE..=ONE).contains(&cos), "cosine at {angle}");
        }
    }

    #[test]
    fn quaternion_product_preserves_order_and_does_not_normalize() {
        let x = [1.0, 0.0, 0.0, 0.0];
        let y = [0.0, 1.0, 0.0, 0.0];
        assert_eq!(quaternion_multiply(x, y), [0.0, 0.0, 1.0, 0.0]);
        assert_eq!(quaternion_multiply(y, x), [0.0, 0.0, -1.0, 0.0]);
        assert_eq!(
            quaternion_multiply([2.0, 0.0, 0.0, 0.0], y),
            [0.0, 0.0, 2.0, 0.0]
        );
    }

    #[test]
    fn quaternion_normalization_keeps_threshold_and_fallback_as_owner_policy() {
        let fallback = [0.0, 0.0, 0.0, 1.0];
        assert_eq!(
            normalize_quaternion([f32::EPSILON, 0.0, 0.0, 0.0], f32::EPSILON, fallback),
            fallback
        );
        assert_eq!(
            normalize_quaternion([5.0e-7, 0.0, 0.0, 0.0], f32::EPSILON, fallback),
            [1.0, 0.0, 0.0, 0.0]
        );
        assert_eq!(
            normalize_quaternion([5.0e-7, 0.0, 0.0, 0.0], 1.0e-6, fallback),
            fallback
        );
        assert_eq!(
            normalize_quaternion([f32::NAN, 1.0, 0.0, 0.0], 0.0, fallback),
            fallback
        );
        assert_eq!(
            normalize_quaternion([f32::INFINITY, 0.0, 0.0, 0.0], 0.0, fallback),
            fallback
        );
        assert_eq!(
            normalize_quaternion([f32::NEG_INFINITY, 1.0, 0.0, 0.0], 0.0, fallback),
            fallback
        );
        assert_eq!(
            normalize_quaternion([f32::MAX, 0.0, 0.0, 0.0], 0.0, fallback),
            [1.0, 0.0, 0.0, 0.0]
        );
        assert_eq!(
            normalize_quaternion([0.0, 0.0, 0.0, 0.0], -1.0, fallback),
            fallback
        );
    }

    #[test]
    fn identity_compose_is_identity() {
        let i = Matrix::IDENTITY;
        assert_eq!(Matrix::compose(&i, &i), i);
    }

    #[test]
    fn identity_apply_is_passthrough() {
        let i = Matrix::IDENTITY;
        assert_eq!(i.apply([10, -20, 300]), [10, -20, 300]);
    }

    #[test]
    fn compose_places_child_translation_in_parent_space() {
        // Parent: identity rotation, translated by (0,0,-300); child: identity
        // rotation at its own origin. Composed origin = (0,0,-300).
        let parent = Matrix::from_translation([0, 0, -300]);
        let child = Matrix::IDENTITY;
        let world = Matrix::compose(&parent, &child);
        assert_eq!(world.t, [0, 0, -300]);
        assert_eq!(world.m, Matrix::IDENTITY.m);
    }

    #[test]
    fn compose_rotates_child_translation_by_parent() {
        // Parent = +quarter-turn about Z (maps +X -> +Y): m = [[0,-1,0],
        // [1,0,0],[0,0,1]] scaled by 4096. Child translated +100 on X.
        let parent = Matrix {
            m: [
                [0, -(ONE as i16), 0],
                [ONE as i16, 0, 0],
                [0, 0, ONE as i16],
            ],
            t: [0, 0, 0],
        };
        let child = Matrix::from_translation([100, 0, 0]);
        let world = Matrix::compose(&parent, &child);
        // parent.m · (100,0,0) >> 12 = (0, 100, 0).
        assert_eq!(world.t, [0, 100, 0]);
    }

    #[test]
    fn apply_uses_floor_shift_on_negative() {
        // m row 0 = (1, 0, 0) scaled: 4096 * v >> 12 == v. A fractional-scale
        // row exercises the arithmetic (floor) shift on a negative product.
        let m = Matrix {
            m: [[2048, 0, 0], [0, ONE as i16, 0], [0, 0, ONE as i16]],
            t: [0, 0, 0],
        };
        // 2048 * -3 = -6144; -6144 >> 12 = -2 (floor), not -1 (truncation).
        assert_eq!(m.apply([-3, 0, 0])[0], -2);
    }

    #[test]
    fn from_trs_identity_rotation_is_scale_translation() {
        let m = Matrix::from_trs([0, 0, 0], [ONE as i16, ONE as i16, ONE as i16], [7, 8, 9]);
        assert_eq!(m.m, Matrix::IDENTITY.m);
        assert_eq!(m.t, [7, 8, 9]);
    }

    #[test]
    fn from_trs_quarter_turn_z_is_exact() {
        // +quarter turn about Z = angle 1024 (4096 == full turn), unit scale.
        let m = Matrix::from_trs(
            [0, 0, 1024],
            [ONE as i16, ONE as i16, ONE as i16],
            [0, 0, 0],
        );
        // Rz(+90°): [[0,-1,0],[1,0,0],[0,0,1]] * 4096.
        assert_eq!(
            m.m,
            [
                [0, -(ONE as i16), 0],
                [ONE as i16, 0, 0],
                [0, 0, ONE as i16]
            ]
        );
    }

    #[test]
    fn apply_i16_saturates() {
        let m = Matrix::from_translation([40000, 0, 0]);
        // 100 + 40000 = 40100 -> clamped to i16::MAX.
        assert_eq!(m.apply_i16([100, 0, 0])[0], i16::MAX);
    }

    #[test]
    fn f32_to_binary16_round_trips_all_65536_values_and_handles_edge_cases() {
        for raw in 0..=u16::MAX {
            let f = binary16_to_f32(raw, Binary16Nan::PreservePayload);
            let back = f32_to_binary16(f);
            let exp = (raw >> 10) & 0x1f;
            let frac = raw & 0x03ff;
            if exp == 0x1f && frac != 0 {
                // NaN: must remain quiet NaN with same sign.
                assert_eq!(back & 0x8000, raw & 0x8000);
                assert_eq!(back & 0x7e00, 0x7e00);
                assert_ne!(back & 0x03ff, 0);
            } else {
                assert_eq!(back, raw, "round-trip failed for {raw:#06x}");
            }
        }

        // Signed zero.
        assert_eq!(f32_to_binary16(0.0), 0x0000);
        assert_eq!(f32_to_binary16(-0.0), 0x8000);

        // Signaling NaN (payload bit 0 only, quiet bit 0) must not become Inf.
        let snan = f32::from_bits(0x7f80_0001);
        let h_snan = f32_to_binary16(snan);
        assert_eq!(h_snan & 0x7e00, 0x7e00);

        // Subnormal -> normal carry (0x0400): midpoint between max subnormal (0x03ff) and min normal (0x0400).
        let max_sub = binary16_to_f32(0x03ff, Binary16Nan::Canonical);
        let min_norm = binary16_to_f32(0x0400, Binary16Nan::Canonical);
        let mid_sub_norm = 0.5 * (max_sub + min_norm);
        assert_eq!(f32_to_binary16(mid_sub_norm), 0x0400);

        // Normal -> Inf overflow (0x7c00): 65520.0 is midpoint between 65504 (max f16) and 65536.
        assert_eq!(f32_to_binary16(65520.0), 0x7c00);
        assert_eq!(f32_to_binary16(-65520.0), 0xfc00);
        assert_eq!(f32_to_binary16(65519.0), 0x7bff);

        // Ties-to-even at smallest subnormal (2^-25 ties to 0; slightly above rounds to 1).
        assert_eq!(f32_to_binary16(f32::from_bits((127 - 25) << 23)), 0x0000);
        assert_eq!(
            f32_to_binary16(f32::from_bits(((127 - 25) << 23) | 1)),
            0x0001
        );
    }

    #[test]
    fn fixed_point_q_conversions_round_trip_and_handle_edge_cases() {
        for v in [i16::MIN, -4096, -1, 0, 1, 4096, i16::MAX] {
            assert_eq!(q_i16_to_f32(v, 12).to_bits(), q12_i16_to_f32(v).to_bits());
            assert_eq!(f32_to_q_i16(q_i16_to_f32(v, 12), 12), v);
        }
        assert_eq!(q_i16_to_f32(100, 0), 100.0);
        assert_eq!(q_i16_to_f32(-1, 2000).to_bits(), (-0.0f32).to_bits());
        assert_eq!(q_i16_to_f32(1, 2000).to_bits(), 0.0f32.to_bits());

        assert_eq!(f32_to_q_i16(f32::NAN, 12), 0);
        assert_eq!(f32_to_q_i16(f32::INFINITY, 12), i16::MAX);
        assert_eq!(f32_to_q_i16(f32::NEG_INFINITY, 12), i16::MIN);
        assert_eq!(f32_to_q_i16(1.0, 200), i16::MAX);
        assert_eq!(f32_to_q_i16(-1.0, 200), i16::MIN);
        assert_eq!(f32_to_q_i16(0.49999997, 0), 0);
        assert_eq!(f32_to_q_i16(0.5, 0), 1);
        assert_eq!(f32_to_q_i16(-0.5, 0), -1);

        assert_eq!(q_i32_to_f32(1 << 16, 16), 1.0);
        assert_eq!(f32_to_q_i32(1.5, 16), 98_304);
        assert_eq!(f32_to_q_i32(-1.5, 16), -98_304);
        assert_eq!(f32_to_q_i32(f32::NAN, 16), 0);
        assert_eq!(f32_to_q_i32(f32::INFINITY, 16), i32::MAX);
        assert_eq!(f32_to_q_i32(f32::NEG_INFINITY, 16), i32::MIN);
        assert_eq!(f32_to_q_i32(1.0, 200), i32::MAX);
        assert_eq!(f32_to_q_i32(-1.0, 200), i32::MIN);
        assert_eq!(q_i32_to_f32(1, 2000).to_bits(), 0.0f32.to_bits());
    }

    #[cfg(any(feature = "std", feature = "libm"))]
    #[test]
    fn shannon_entropy_matches_expected_bounds() {
        assert_eq!(shannon_entropy(&[]).to_bits(), 0.0f64.to_bits());
        assert_eq!(shannon_entropy(&[0xaa; 32]).to_bits(), 0.0f64.to_bits());
        assert_eq!(shannon_entropy(&[0x00, 0xFF]), 1.0);
        let all_bytes: crate::prelude::Vec<u8> = (0..=255).collect();
        assert_eq!(shannon_entropy(&all_bytes), 8.0);
    }
}
