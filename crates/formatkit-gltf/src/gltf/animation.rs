use crate::prelude::*;

use super::{GltfBuilder, GltfError, NodeId, NodeTransform, TimesId, IDENTITY_MATRIX};
use crate::json::Json;

/// glTF 2.0 animation sampler interpolation algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Interpolation {
    /// Linear interpolation between keyframes (`"LINEAR"`, default).
    #[default]
    Linear,
    /// Constant value until next keyframe (`"STEP"`).
    Step,
    /// Cubic Hermite spline (`"CUBICSPLINE"`), using `[in_tangent, value, out_tangent]` triplets.
    CubicSpline,
}

impl Interpolation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Linear => "LINEAR",
            Self::Step => "STEP",
            Self::CubicSpline => "CUBICSPLINE",
        }
    }
}

/// Target property and keyframe output values for an [`AnimationChannel`].
#[derive(Debug, Clone, PartialEq)]
pub enum AnimationTarget {
    /// Node `translation` track (`VEC3`).
    Translation(Vec<[f32; 3]>),
    /// Node `rotation` unit-quaternion track (`VEC4`).
    Rotation(Vec<[f32; 4]>),
    /// Node `scale` track (`VEC3`).
    Scale(Vec<[f32; 3]>),
    /// Morph-target `weights` track (`SCALAR`, `keyframe_count * target_count` floats,
    /// or `3 * keyframe_count * target_count` for `CubicSpline`).
    Weights(Vec<f32>),
}

impl AnimationTarget {
    fn path_str(&self) -> &'static str {
        match self {
            Self::Translation(_) => "translation",
            Self::Rotation(_) => "rotation",
            Self::Scale(_) => "scale",
            Self::Weights(_) => "weights",
        }
    }
}

/// One checked channel within a glTF 2.0 [`Animation`].
#[derive(Debug, Clone, PartialEq)]
pub struct AnimationChannel {
    /// Target scene node (must not carry a non-identity `NodeTransform::Matrix`).
    pub node: NodeId,
    /// Shared or per-channel keyframe timestamps created via [`GltfBuilder::add_animation_times`].
    pub times: TimesId,
    /// Sampler interpolation algorithm.
    pub interpolation: Interpolation,
    /// Target property and keyframe output values.
    pub target: AnimationTarget,
}

/// Declarative glTF 2.0 animation specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Animation {
    /// Optional animation name.
    pub name: Option<String>,
    /// Channels composing this animation.
    pub channels: Vec<AnimationChannel>,
}

impl GltfBuilder {
    /// Validate and append an [`Animation`], streaming its channel outputs into
    /// the binary buffer without retaining raw keyframe arrays.
    pub fn add_animation(&mut self, animation: Animation) -> Result<(), GltfError> {
        // Validate all channels up front so errors leave the builder untouched.
        for channel in &animation.channels {
            self.validate_channel(channel)?;
        }

        let mut json_channels = Vec::with_capacity(animation.channels.len());
        let mut json_samplers = Vec::with_capacity(animation.channels.len());

        for channel in animation.channels {
            let output_accessor = match &channel.target {
                AnimationTarget::Translation(v) | AnimationTarget::Scale(v) => {
                    self.add_vec3(v, None)
                }
                AnimationTarget::Rotation(v) => self.add_vec4(v, None),
                AnimationTarget::Weights(v) => self.add_scalar_f32(v),
            };
            let sampler_idx = json_samplers.len();
            json_samplers.push(Json::Obj(vec![
                ("input", Json::UInt(channel.times.accessor as u64)),
                ("output", Json::UInt(output_accessor as u64)),
                (
                    "interpolation",
                    Json::Str(channel.interpolation.as_str().to_string()),
                ),
            ]));
            json_channels.push(Json::Obj(vec![
                ("sampler", Json::UInt(sampler_idx as u64)),
                (
                    "target",
                    Json::Obj(vec![
                        ("node", Json::UInt(channel.node.0 as u64)),
                        ("path", Json::Str(channel.target.path_str().to_string())),
                    ]),
                ),
            ]));
        }

        let mut fields = Vec::new();
        if let Some(name) = animation.name {
            fields.push(("name", Json::Str(name)));
        }
        fields.push(("channels", Json::Arr(json_channels)));
        fields.push(("samplers", Json::Arr(json_samplers)));
        self.animations.push(Json::Obj(fields));
        Ok(())
    }

    fn validate_channel(&self, channel: &AnimationChannel) -> Result<(), GltfError> {
        let node_data = self
            .nodes
            .get(channel.node.0)
            .ok_or(GltfError::InvalidHandle {
                kind: "node",
                index: channel.node.0,
            })?;
        if let NodeTransform::Matrix(matrix) = node_data.transform {
            if matrix != IDENTITY_MATRIX {
                return Err(GltfError::AnimatedNodeHasMatrix(channel.node.0));
            }
        }
        if !self
            .times_accessors
            .contains(&(channel.times.accessor, channel.times.count))
        {
            return Err(GltfError::InvalidHandle {
                kind: "times",
                index: channel.times.accessor,
            });
        }
        let mult = if channel.interpolation == Interpolation::CubicSpline {
            3usize
        } else {
            1usize
        };
        let expected = channel
            .times
            .count
            .checked_mul(mult)
            .ok_or(GltfError::AttributeLength {
                attribute: "animation output",
                expected: usize::MAX,
                actual: 0,
            })?;

        match &channel.target {
            AnimationTarget::Translation(values) | AnimationTarget::Scale(values) => {
                if values.len() != expected {
                    return Err(GltfError::AttributeLength {
                        attribute: channel.target.path_str(),
                        expected,
                        actual: values.len(),
                    });
                }
                for value in values {
                    validate_finite_vec3(value, channel.target.path_str())?;
                }
            }
            AnimationTarget::Rotation(values) => {
                if values.len() != expected {
                    return Err(GltfError::AttributeLength {
                        attribute: "rotation",
                        expected,
                        actual: values.len(),
                    });
                }
                if channel.interpolation == Interpolation::CubicSpline {
                    for (index, value) in values.iter().enumerate() {
                        if index % 3 == 1 {
                            validate_quaternion(value)?;
                        } else if value.iter().any(|c| !c.is_finite()) {
                            return Err(GltfError::NonFinite("rotation tangent"));
                        }
                    }
                } else {
                    for value in values {
                        validate_quaternion(value)?;
                    }
                }
            }
            AnimationTarget::Weights(values) => {
                let target_count = node_data
                    .mesh
                    .and_then(|m| self.mesh_morph_targets.get(m.0).copied())
                    .unwrap_or(0);
                if target_count == 0 {
                    return Err(GltfError::AttributeLength {
                        attribute: "weights",
                        expected: 0,
                        actual: values.len(),
                    });
                }
                let expected_weights =
                    expected
                        .checked_mul(target_count)
                        .ok_or(GltfError::AttributeLength {
                            attribute: "weights",
                            expected: usize::MAX,
                            actual: values.len(),
                        })?;
                if values.len() != expected_weights {
                    return Err(GltfError::AttributeLength {
                        attribute: "weights",
                        expected: expected_weights,
                        actual: values.len(),
                    });
                }
                if values.iter().any(|v| !v.is_finite()) {
                    return Err(GltfError::NonFinite("weights"));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn validate_times(times: &[f32]) -> Result<(), GltfError> {
    if times.is_empty() {
        return Err(GltfError::EmptyAccessor("animation input"));
    }
    if times.iter().any(|time| !time.is_finite()) {
        return Err(GltfError::NonFinite("animation input"));
    }
    if times.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(GltfError::NonIncreasingTimes);
    }
    Ok(())
}

pub(super) fn validate_finite_vec3(values: &[f32; 3], name: &'static str) -> Result<(), GltfError> {
    if values.iter().any(|value| !value.is_finite()) {
        return Err(GltfError::NonFinite(name));
    }
    Ok(())
}

pub(super) fn validate_quaternion(value: &[f32; 4]) -> Result<(), GltfError> {
    if value.iter().any(|component| !component.is_finite()) {
        return Err(GltfError::NonFinite("rotation"));
    }
    let length_squared = value
        .iter()
        .map(|component| component * component)
        .sum::<f32>();
    if (length_squared - 1.0).abs() > 1.0e-3 {
        return Err(GltfError::NonUnitQuaternion);
    }
    Ok(())
}
