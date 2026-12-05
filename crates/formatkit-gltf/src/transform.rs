//! Transform decomposition, composition, sanitization, and skin-weight helpers
//! shared by glTF exporters.
//!
//! These need the `std` or `libm` feature for `sqrt`, `sin`, and `cos`; both
//! give correctly rounded IEEE results.

use crate::prelude::*;

pub use formatkit_core::math::{normalize_quaternion, quaternion_multiply};

#[cfg(feature = "std")]
fn sqrtf(x: f32) -> f32 {
    x.sqrt()
}

#[cfg(feature = "std")]
fn sinf(x: f32) -> f32 {
    x.sin()
}

#[cfg(feature = "std")]
fn cosf(x: f32) -> f32 {
    x.cos()
}

#[cfg(not(feature = "std"))]
use libm::{cosf, sinf, sqrtf};

/// Caller policy for a zero or tiny basis-column length during TRS
/// decomposition.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DegenerateColumnScale {
    /// Preserve the measured scale and substitute a unit divisor only for an
    /// exact zero. `NaN` remains a divisor.
    PreserveExactZero,
    /// Substitute unit scale and unit divisor at or below the given threshold.
    /// `NaN` is preserved as output scale and uses a unit divisor.
    UnitAtOrBelow(f32),
}

/// Measure and normalize the three columns of a 3×3 basis.
///
/// The input is `columns[column][row]`; the returned rotation is conventional
/// `rotation[row][column]`. Translation extraction, matrix storage convention,
/// quaternion conversion, and reflection/shear policy stay with the caller.
#[must_use]
pub fn normalize_basis_columns(
    columns: [[f32; 3]; 3],
    policy: DegenerateColumnScale,
) -> ([[f32; 3]; 3], [f32; 3]) {
    let mut scale = [0.0f32; 3];
    let mut rotation = [[0.0f32; 3]; 3];
    for column in 0..3 {
        let length = sqrtf(
            columns[column][0] * columns[column][0]
                + columns[column][1] * columns[column][1]
                + columns[column][2] * columns[column][2],
        );
        let (divisor, output_scale) = match policy {
            DegenerateColumnScale::PreserveExactZero => {
                (if length == 0.0 { 1.0 } else { length }, length)
            }
            DegenerateColumnScale::UnitAtOrBelow(threshold) => (
                if length > threshold { length } else { 1.0 },
                if length <= threshold { 1.0 } else { length },
            ),
        };
        scale[column] = output_scale;
        for row in 0..3 {
            rotation[row][column] = columns[column][row] / divisor;
        }
    }
    (rotation, scale)
}

/// Compute Shepperd's numerically stable quaternion candidate for a normalized
/// rotation matrix, using row/column indexing and glTF `[x, y, z, w]` order.
///
/// The result is intentionally not normalized so callers can apply their own
/// policy for zero, tiny, or non-finite inputs.
#[must_use]
pub fn shepperd_quaternion_unnormalized(matrix: &[[f32; 3]; 3]) -> [f32; 4] {
    let trace = matrix[0][0] + matrix[1][1] + matrix[2][2];
    if trace > 0.0 {
        let scale = 0.5 / sqrtf(trace + 1.0);
        [
            (matrix[2][1] - matrix[1][2]) * scale,
            (matrix[0][2] - matrix[2][0]) * scale,
            (matrix[1][0] - matrix[0][1]) * scale,
            0.25 / scale,
        ]
    } else if matrix[0][0] > matrix[1][1] && matrix[0][0] > matrix[2][2] {
        let scale = 2.0 * sqrtf(1.0 + matrix[0][0] - matrix[1][1] - matrix[2][2]);
        [
            0.25 * scale,
            (matrix[0][1] + matrix[1][0]) / scale,
            (matrix[0][2] + matrix[2][0]) / scale,
            (matrix[2][1] - matrix[1][2]) / scale,
        ]
    } else if matrix[1][1] > matrix[2][2] {
        let scale = 2.0 * sqrtf(1.0 + matrix[1][1] - matrix[0][0] - matrix[2][2]);
        [
            (matrix[0][1] + matrix[1][0]) / scale,
            0.25 * scale,
            (matrix[1][2] + matrix[2][1]) / scale,
            (matrix[0][2] - matrix[2][0]) / scale,
        ]
    } else {
        let scale = 2.0 * sqrtf(1.0 + matrix[2][2] - matrix[0][0] - matrix[1][1]);
        [
            (matrix[0][2] + matrix[2][0]) / scale,
            (matrix[1][2] + matrix[2][1]) / scale,
            0.25 * scale,
            (matrix[1][0] - matrix[0][1]) / scale,
        ]
    }
}

/// Intrinsic Euler-angle multiplication order for [`euler_to_quat`].
///
/// Each variant `Abc` multiplies single-axis quaternions in left-to-right order
/// `q_a * q_b * q_c` (using Hamilton product [`quaternion_multiply`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EulerOrder {
    /// `q_x * q_y * q_z`
    Xyz,
    /// `q_x * q_z * q_y`
    Xzy,
    /// `q_y * q_x * q_z`
    Yxz,
    /// `q_y * q_z * q_x`
    Yzx,
    /// `q_z * q_x * q_y`
    Zxy,
    /// `q_z * q_y * q_x`
    Zyx,
}

/// Convert Euler angles `(rx, ry, rz)` in radians to a unit glTF `[x, y, z, w]`
/// quaternion according to `order`.
#[must_use]
pub fn euler_to_quat(order: EulerOrder, rx: f32, ry: f32, rz: f32) -> [f32; 4] {
    let qx = [sinf(rx * 0.5), 0.0, 0.0, cosf(rx * 0.5)];
    let qy = [0.0, sinf(ry * 0.5), 0.0, cosf(ry * 0.5)];
    let qz = [0.0, 0.0, sinf(rz * 0.5), cosf(rz * 0.5)];
    let q = match order {
        EulerOrder::Xyz => quaternion_multiply(quaternion_multiply(qx, qy), qz),
        EulerOrder::Xzy => quaternion_multiply(quaternion_multiply(qx, qz), qy),
        EulerOrder::Yxz => quaternion_multiply(quaternion_multiply(qy, qx), qz),
        EulerOrder::Yzx => quaternion_multiply(quaternion_multiply(qy, qz), qx),
        EulerOrder::Zxy => quaternion_multiply(quaternion_multiply(qz, qx), qy),
        EulerOrder::Zyx => quaternion_multiply(quaternion_multiply(qz, qy), qx),
    };
    normalize_quaternion(q, 1e-12, [0.0, 0.0, 0.0, 1.0])
}

/// Normalize a 3D vector, returning `fallback` when the length is zero or non-finite.
#[must_use]
pub fn normalize_vec3(v: [f32; 3], fallback: [f32; 3]) -> [f32; 3] {
    let len_sq = v[0] * v[0] + v[1] * v[1] + v[2] * v[2];
    if !len_sq.is_finite() || len_sq <= 0.0 {
        return fallback;
    }
    let inv = 1.0 / sqrtf(len_sq);
    if !inv.is_finite() {
        return fallback;
    }
    [v[0] * inv, v[1] * inv, v[2] * inv]
}

/// Compose a column-major 4×4 glTF transform matrix (`M = T * R * S`,
/// glTF 2.0 §3.7.3.1) from translation, `[x, y, z, w]` rotation quaternion, and scale.
#[must_use]
pub fn mat4_from_trs(translation: [f32; 3], rotation: [f32; 4], scale: [f32; 3]) -> [f32; 16] {
    let [x, y, z, w] = normalize_quaternion(rotation, 1e-12, [0.0, 0.0, 0.0, 1.0]);
    let x2 = x + x;
    let y2 = y + y;
    let z2 = z + z;
    let xx = x * x2;
    let xy = x * y2;
    let xz = x * z2;
    let yy = y * y2;
    let yz = y * z2;
    let zz = z * z2;
    let wx = w * x2;
    let wy = w * y2;
    let wz = w * z2;
    let [sx, sy, sz] = scale;
    [
        (1.0 - (yy + zz)) * sx,
        (xy + wz) * sx,
        (xz - wy) * sx,
        0.0,
        (xy - wz) * sy,
        (1.0 - (xx + zz)) * sy,
        (yz + wx) * sy,
        0.0,
        (xz + wy) * sz,
        (yz - wx) * sz,
        (1.0 - (xx + yy)) * sz,
        0.0,
        translation[0],
        translation[1],
        translation[2],
        1.0,
    ]
}

/// Decompose a column-major 4×4 glTF transform matrix into `(translation, rotation, scale)`.
///
/// If the normalized 3×3 basis has negative determinant (reflection), negates
/// `scale[0]` and basis column 0 before extracting the quaternion via
/// [`shepperd_quaternion_unnormalized`] so `det(R) == +1`.
#[must_use]
pub fn mat4_to_trs(
    matrix: &[f32; 16],
    policy: DegenerateColumnScale,
) -> ([f32; 3], [f32; 4], [f32; 3]) {
    let translation = [matrix[12], matrix[13], matrix[14]];
    let columns = [
        [matrix[0], matrix[1], matrix[2]],
        [matrix[4], matrix[5], matrix[6]],
        [matrix[8], matrix[9], matrix[10]],
    ];
    let (mut rot, mut scale) = normalize_basis_columns(columns, policy);
    let det = rot[0][0] * (rot[1][1] * rot[2][2] - rot[1][2] * rot[2][1])
        - rot[0][1] * (rot[1][0] * rot[2][2] - rot[1][2] * rot[2][0])
        + rot[0][2] * (rot[1][0] * rot[2][1] - rot[1][1] * rot[2][0]);
    if det < 0.0 {
        scale[0] = -scale[0];
        rot[0][0] = -rot[0][0];
        rot[1][0] = -rot[1][0];
        rot[2][0] = -rot[2][0];
    }
    let rotation = normalize_quaternion(
        shepperd_quaternion_unnormalized(&rot),
        1e-12,
        [0.0, 0.0, 0.0, 1.0],
    );
    (translation, rotation, scale)
}

/// Replace any non-finite lane in `v` with the corresponding lane of `fallback`.
#[must_use]
pub const fn sanitize_vec2(v: [f32; 2], fallback: [f32; 2]) -> [f32; 2] {
    [
        if v[0].is_finite() { v[0] } else { fallback[0] },
        if v[1].is_finite() { v[1] } else { fallback[1] },
    ]
}

/// Replace any non-finite lane in `v` with the corresponding lane of `fallback`.
#[must_use]
pub const fn sanitize_vec3(v: [f32; 3], fallback: [f32; 3]) -> [f32; 3] {
    [
        if v[0].is_finite() { v[0] } else { fallback[0] },
        if v[1].is_finite() { v[1] } else { fallback[1] },
        if v[2].is_finite() { v[2] } else { fallback[2] },
    ]
}

/// Replace any non-finite lane in `v` with the corresponding lane of `fallback`.
#[must_use]
pub const fn sanitize_vec4(v: [f32; 4], fallback: [f32; 4]) -> [f32; 4] {
    [
        if v[0].is_finite() { v[0] } else { fallback[0] },
        if v[1].is_finite() { v[1] } else { fallback[1] },
        if v[2].is_finite() { v[2] } else { fallback[2] },
        if v[3].is_finite() { v[3] } else { fallback[3] },
    ]
}

/// Return `m` unchanged if all 16 entries are finite; otherwise return the 4×4 identity matrix.
#[must_use]
pub fn sanitize_matrix(m: [f32; 16]) -> [f32; 16] {
    if m.iter().all(|v| v.is_finite()) {
        m
    } else {
        [
            1.0, 0.0, 0.0, 0.0, //
            0.0, 1.0, 0.0, 0.0, //
            0.0, 0.0, 1.0, 0.0, //
            0.0, 0.0, 0.0, 1.0,
        ]
    }
}

/// Select the top 4 positive finite skin-weight influences and normalize them
/// to sum to `1.0` in `f64` (overflow-safe) with deterministic tie-breaking
/// (descending weight, then ascending joint index).
///
/// If no positive finite influences are present, returns
/// `([fallback_joint, 0, 0, 0], [1.0, 0.0, 0.0, 0.0])`.
#[must_use]
pub fn normalize_top4_skin_weights(
    influences: &[(u16, f32)],
    fallback_joint: u16,
) -> ([u16; 4], [f32; 4]) {
    let mut valid: Vec<(u16, f32)> = influences
        .iter()
        .copied()
        .filter(|&(_, w)| w.is_finite() && w > 0.0)
        .collect();
    if valid.is_empty() {
        return ([fallback_joint, 0, 0, 0], [1.0, 0.0, 0.0, 0.0]);
    }
    valid.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    valid.truncate(4);

    let sum: f64 = valid.iter().map(|&(_, w)| f64::from(w)).sum();
    if !sum.is_finite() || sum <= 0.0 {
        return ([fallback_joint, 0, 0, 0], [1.0, 0.0, 0.0, 0.0]);
    }

    let mut joints = [0u16; 4];
    let mut weights = [0.0f32; 4];
    for (i, &(j, w)) in valid.iter().enumerate() {
        joints[i] = j;
        weights[i] = (f64::from(w) / sum) as f32;
    }
    (joints, weights)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rotation_matrix(quaternion: [f32; 4]) -> [[f32; 3]; 3] {
        let [x, y, z, w] = quaternion;
        [
            [
                1.0 - 2.0 * (y * y + z * z),
                2.0 * (x * y - z * w),
                2.0 * (x * z + y * w),
            ],
            [
                2.0 * (x * y + z * w),
                1.0 - 2.0 * (x * x + z * z),
                2.0 * (y * z - x * w),
            ],
            [
                2.0 * (x * z - y * w),
                2.0 * (y * z + x * w),
                1.0 - 2.0 * (x * x + y * y),
            ],
        ]
    }

    #[test]
    fn identity_and_half_turns_select_every_stable_branch() {
        assert_eq!(
            shepperd_quaternion_unnormalized(&[[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]),
            [0.0, 0.0, 0.0, 1.0]
        );
        assert_eq!(
            shepperd_quaternion_unnormalized(&[
                [1.0, 0.0, 0.0],
                [0.0, -1.0, 0.0],
                [0.0, 0.0, -1.0],
            ]),
            [1.0, 0.0, 0.0, 0.0]
        );
        assert_eq!(
            shepperd_quaternion_unnormalized(&[
                [-1.0, 0.0, 0.0],
                [0.0, 1.0, 0.0],
                [0.0, 0.0, -1.0],
            ]),
            [0.0, 1.0, 0.0, 0.0]
        );
        assert_eq!(
            shepperd_quaternion_unnormalized(&[
                [-1.0, 0.0, 0.0],
                [0.0, -1.0, 0.0],
                [0.0, 0.0, 1.0],
            ]),
            [0.0, 0.0, 1.0, 0.0]
        );
    }

    #[test]
    fn non_finite_input_is_left_for_caller_normalization_policy() {
        let quaternion = shepperd_quaternion_unnormalized(&[
            [f32::NAN, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [0.0, 0.0, 1.0],
        ]);
        assert!(quaternion.iter().any(|lane| lane.is_nan()));
    }

    #[test]
    fn off_axis_rotations_cover_signs_in_each_diagonal_branch() {
        let half_angle = 85.0_f32.to_radians();
        let (sin, cos) = half_angle.sin_cos();
        for axis in [[0.8_f32, 0.3, 0.5], [0.3, 0.8, 0.5], [0.3, 0.5, 0.8]] {
            let length = axis.iter().map(|lane| lane * lane).sum::<f32>().sqrt();
            let expected = [
                axis[0] / length * sin,
                axis[1] / length * sin,
                axis[2] / length * sin,
                cos,
            ];
            let actual = shepperd_quaternion_unnormalized(&rotation_matrix(expected));
            for lane in 0..4 {
                assert!(
                    (actual[lane] - expected[lane]).abs() < 2e-6,
                    "axis {axis:?}, lane {lane}: {actual:?} != {expected:?}"
                );
            }
        }
    }

    #[test]
    fn column_normalization_keeps_both_degenerate_policies() {
        let columns = [[0.0, 0.0, 0.0], [5.0e-7, 0.0, 0.0], [f32::NAN, 1.0, 0.0]];
        let (preserved_rotation, preserved_scale) =
            normalize_basis_columns(columns, DegenerateColumnScale::PreserveExactZero);
        assert_eq!(preserved_scale[0].to_bits(), 0.0f32.to_bits());
        assert_eq!(preserved_rotation[0][0].to_bits(), 0.0f32.to_bits());
        assert_eq!(preserved_scale[1].to_bits(), 5.0e-7f32.to_bits());
        assert_eq!(preserved_rotation[0][1].to_bits(), 1.0f32.to_bits());
        assert!(preserved_rotation[0][2].is_nan());

        let (unit_rotation, unit_scale) =
            normalize_basis_columns(columns, DegenerateColumnScale::UnitAtOrBelow(1.0e-6));
        assert_eq!(unit_scale[0].to_bits(), 1.0f32.to_bits());
        assert_eq!(unit_scale[1].to_bits(), 1.0f32.to_bits());
        assert_eq!(unit_rotation[0][1].to_bits(), 5.0e-7f32.to_bits());
        assert!(unit_scale[2].is_nan());
        assert!(unit_rotation[0][2].is_nan());
    }

    #[test]
    fn euler_trs_round_trip_and_negative_determinant_reflection() {
        let t = [3.0, -2.5, 7.25];
        let r = euler_to_quat(EulerOrder::Yxz, 0.3, -0.7, 0.45);
        let s = [2.0, 0.5, 3.0];
        let m = mat4_from_trs(t, r, s);
        let (dt, dr, ds) = mat4_to_trs(&m, DegenerateColumnScale::UnitAtOrBelow(1e-6));
        let recomposed = mat4_from_trs(dt, dr, ds);
        for i in 0..16 {
            assert!(
                (m[i] - recomposed[i]).abs() < 1e-5,
                "lane {i}: {} != {}",
                m[i],
                recomposed[i]
            );
        }

        // Reflection (negative determinant): det(R) must become +1 and mat4_from_trs must match!
        let m_refl = mat4_from_trs(t, r, [-2.0, 1.5, 0.75]);
        let (rt, rr, rs) = mat4_to_trs(&m_refl, DegenerateColumnScale::UnitAtOrBelow(1e-6));
        assert!(rs[0] < 0.0);
        let recomposed_refl = mat4_from_trs(rt, rr, rs);
        for i in 0..16 {
            assert!(
                (m_refl[i] - recomposed_refl[i]).abs() < 1e-5,
                "refl lane {i}: {} != {}",
                m_refl[i],
                recomposed_refl[i]
            );
        }
    }

    #[test]
    fn sanitize_and_top4_skin_weights_handle_extremes_and_ties() {
        assert_eq!(
            normalize_vec3([0.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
            [0.0, 1.0, 0.0]
        );
        assert_eq!(sanitize_vec2([f32::NAN, 2.0], [1.0, 0.0]), [1.0, 2.0]);
        assert_eq!(
            sanitize_vec3([1.0, f32::INFINITY, 3.0], [0.0, 5.0, 0.0]),
            [1.0, 5.0, 3.0]
        );
        assert_eq!(
            sanitize_vec4([1.0, 2.0, 3.0, f32::NEG_INFINITY], [0.0, 0.0, 0.0, 1.0]),
            [1.0, 2.0, 3.0, 1.0]
        );
        let mut bad_m = [0.0f32; 16];
        bad_m[5] = f32::NAN;
        assert_eq!(sanitize_matrix(bad_m)[0], 1.0);
        assert_eq!(sanitize_matrix(bad_m)[15], 1.0);

        // Overflow-safe f64 sum for f32::MAX weights + deterministic tie breaking.
        let (joints, weights) = normalize_top4_skin_weights(
            &[
                (5, f32::MAX),
                (2, f32::MAX),
                (9, 0.0),
                (1, f32::NAN),
                (8, 1.0),
            ],
            0,
        );
        assert_eq!(joints, [2, 5, 8, 0]);
        assert!((weights[0] - 0.5).abs() < 1e-6);
        assert!((weights[1] - 0.5).abs() < 1e-6);
        assert!(weights[2] < 1e-30);

        // Fallback when no positive finite weights exist.
        assert_eq!(
            normalize_top4_skin_weights(&[(3, 0.0), (4, -1.0)], 7),
            ([7, 0, 0, 0], [1.0, 0.0, 0.0, 0.0])
        );
    }
}
