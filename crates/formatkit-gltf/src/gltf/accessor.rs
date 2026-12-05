use crate::prelude::*;

use super::{
    f, GltfBuilder, GltfError, TimesId, ARRAY_BUFFER, ELEMENT_ARRAY_BUFFER, FLOAT, UNSIGNED_INT,
    UNSIGNED_SHORT,
};
use crate::json::Json;

impl GltfBuilder {
    fn add_view_with(
        &mut self,
        byte_len: usize,
        target: Option<u64>,
        write_fn: impl FnOnce(&mut Vec<u8>),
    ) -> usize {
        while !self.buffer.len().is_multiple_of(4) {
            self.buffer.push(0);
        }
        let offset = self.buffer.len();
        self.buffer.reserve(byte_len);
        write_fn(&mut self.buffer);
        debug_assert_eq!(self.buffer.len() - offset, byte_len);
        let mut fields = vec![
            ("buffer", Json::UInt(0)),
            ("byteOffset", Json::UInt(offset as u64)),
            ("byteLength", Json::UInt(byte_len as u64)),
        ];
        if let Some(t) = target {
            fields.push(("target", Json::UInt(t)));
        }
        self.buffer_views.push(Json::Obj(fields));
        self.buffer_views.len() - 1
    }

    /// Append `data` at the next 4-byte-aligned offset and record a buffer
    /// view over it. `target` is set for vertex/index data (`ARRAY_BUFFER` /
    /// `ELEMENT_ARRAY_BUFFER`) and omitted for image and animation data.
    /// Returns the view index.
    pub(super) fn add_view(&mut self, data: &[u8], target: Option<u64>) -> usize {
        self.add_view_with(data.len(), target, |buf| buf.extend_from_slice(data))
    }

    fn add_accessor(
        &mut self,
        view: usize,
        component_type: u64,
        count: usize,
        ty: &'static str,
        min_max: Option<(Vec<f32>, Vec<f32>)>,
    ) -> usize {
        debug_assert!(count > 0, "glTF accessor.count must be >= 1");
        let mut fields = vec![
            ("bufferView", Json::UInt(view as u64)),
            ("componentType", Json::UInt(component_type)),
            ("count", Json::UInt(count as u64)),
            ("type", Json::Str(ty.to_string())),
        ];
        if let Some((min, max)) = min_max {
            fields.push(("min", Json::Arr(min.into_iter().map(f).collect())));
            fields.push(("max", Json::Arr(max.into_iter().map(f).collect())));
        }
        self.accessors.push(Json::Obj(fields));
        self.accessors.len() - 1
    }

    /// A `VEC3` float POSITION accessor, with the glTF-required `min`/`max`.
    pub(super) fn add_positions(&mut self, data: &[[f32; 3]]) -> usize {
        let view = self.add_view_with(data.len() * 12, Some(ARRAY_BUFFER), |buf| {
            for v in data {
                for c in v {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        let (min, max) = bounds3(data);
        self.add_accessor(view, FLOAT, data.len(), "VEC3", Some((min, max)))
    }

    pub(super) fn add_vec3(&mut self, data: &[[f32; 3]], target: Option<u64>) -> usize {
        let view = self.add_view_with(data.len() * 12, target, |buf| {
            for v in data {
                for c in v {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        self.add_accessor(view, FLOAT, data.len(), "VEC3", None)
    }

    pub(super) fn add_vec2(&mut self, data: &[[f32; 2]], target: Option<u64>) -> usize {
        let view = self.add_view_with(data.len() * 8, target, |buf| {
            for v in data {
                for c in v {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        self.add_accessor(view, FLOAT, data.len(), "VEC2", None)
    }

    pub(super) fn add_vec4(&mut self, data: &[[f32; 4]], target: Option<u64>) -> usize {
        let view = self.add_view_with(data.len() * 16, target, |buf| {
            for v in data {
                for c in v {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        self.add_accessor(view, FLOAT, data.len(), "VEC4", None)
    }

    pub(super) fn add_scalar_f32(&mut self, data: &[f32]) -> usize {
        let view = self.add_view_with(data.len() * 4, None, |buf| {
            for &v in data {
                buf.extend_from_slice(&v.to_le_bytes());
            }
        });
        self.add_accessor(view, FLOAT, data.len(), "SCALAR", None)
    }

    pub(super) fn add_indices(&mut self, data: &[u32]) -> usize {
        let view = self.add_view_with(data.len() * 4, Some(ELEMENT_ARRAY_BUFFER), |buf| {
            for &i in data {
                buf.extend_from_slice(&i.to_le_bytes());
            }
        });
        self.add_accessor(view, UNSIGNED_INT, data.len(), "SCALAR", None)
    }

    /// Append a checked `SCALAR` float keyframe-times accessor (`min`/`max`
    /// populated as required by glTF 2.0) and return its [`TimesId`] handle.
    ///
    /// Multiple animation channels can share the same [`TimesId`] without
    /// duplicating keyframe timestamps in the binary buffer.
    pub fn add_animation_times(&mut self, times: &[f32]) -> Result<TimesId, GltfError> {
        super::animation::validate_times(times)?;
        let view = self.add_view_with(times.len() * 4, None, |buf| {
            for &t in times {
                buf.extend_from_slice(&t.to_le_bytes());
            }
        });
        let min = times.iter().copied().fold(f32::INFINITY, f32::min);
        let max = times.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let accessor = self.add_accessor(
            view,
            FLOAT,
            times.len(),
            "SCALAR",
            Some((vec![min], vec![max])),
        );
        self.times_accessors.push((accessor, times.len()));
        Ok(TimesId {
            accessor,
            count: times.len(),
        })
    }

    /// An unsigned-short `VEC4` accessor (`JOINTS_0` / `JOINTS_1` skin joint indices).
    pub(super) fn add_u16x4(&mut self, data: &[[u16; 4]]) -> usize {
        let view = self.add_view_with(data.len() * 8, Some(ARRAY_BUFFER), |buf| {
            for v in data {
                for c in v {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        self.add_accessor(view, UNSIGNED_SHORT, data.len(), "VEC4", None)
    }

    /// A float `MAT4` accessor (skin inverse-bind matrices), column-major.
    pub(super) fn add_mat4(&mut self, data: &[[f32; 16]]) -> usize {
        let view = self.add_view_with(data.len() * 64, None, |buf| {
            for m in data {
                for c in m {
                    buf.extend_from_slice(&c.to_le_bytes());
                }
            }
        });
        self.add_accessor(view, FLOAT, data.len(), "MAT4", None)
    }
}

fn bounds3(data: &[[f32; 3]]) -> (Vec<f32>, Vec<f32>) {
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for v in data {
        for k in 0..3 {
            min[k] = min[k].min(v[k]);
            max[k] = max[k].max(v[k]);
        }
    }
    for k in 0..3 {
        if !min[k].is_finite() {
            min[k] = 0.0;
        }
        if !max[k].is_finite() {
            max[k] = 0.0;
        }
    }
    (min.to_vec(), max.to_vec())
}
