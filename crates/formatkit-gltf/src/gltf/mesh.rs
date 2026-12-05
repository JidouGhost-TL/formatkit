use crate::prelude::*;

use super::{GltfBuilder, GltfError, MaterialId, MeshId, ARRAY_BUFFER};
use crate::json::Json;

/// glTF 2.0 primitive topology mode (`primitive.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u64)]
pub enum PrimitiveMode {
    /// Individual points (`0`).
    Points = 0,
    /// Disjoint line segments (`1`).
    Lines = 1,
    /// Closed line loop (`2`).
    LineLoop = 2,
    /// Connected line strip (`3`).
    LineStrip = 3,
    /// Disjoint triangles (`4`, glTF default).
    #[default]
    Triangles = 4,
    /// Connected triangle strip (`5`).
    TriangleStrip = 5,
    /// Triangle fan (`6`).
    TriangleFan = 6,
}

/// Per-vertex `COLOR_0` attribute payload.
#[derive(Debug, Clone, PartialEq)]
pub enum VertexColors {
    /// Per-vertex RGB colors (`VEC3`).
    Rgb(Vec<[f32; 3]>),
    /// Per-vertex RGBA colors (`VEC4`).
    Rgba(Vec<[f32; 4]>),
}

/// One glTF morph target. At least one of `positions` or `normals` must be
/// present, and each present array must match the primitive's vertex count.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MorphTarget {
    /// Per-vertex position deltas (`POSITION`).
    pub positions: Option<Vec<[f32; 3]>>,
    /// Per-vertex normal deltas (`NORMAL`).
    pub normals: Option<Vec<[f32; 3]>>,
}

/// One checked mesh primitive: geometry attributes, optional material, mode,
/// optional index buffer, and optional morph targets.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MeshPrimitive {
    /// Optional material handle.
    pub material: Option<MaterialId>,
    /// Primitive topology mode (`PrimitiveMode::Triangles` by default).
    pub mode: PrimitiveMode,
    /// Per-vertex 3D positions (`POSITION`, required non-empty for emitted primitives).
    pub positions: Vec<[f32; 3]>,
    /// Optional per-vertex normals (`NORMAL`).
    pub normals: Option<Vec<[f32; 3]>>,
    /// Optional per-vertex UV coordinates (`TEXCOORD_0`).
    pub texcoords_0: Option<Vec<[f32; 2]>>,
    /// Optional per-vertex colors (`COLOR_0`, either `VEC3` RGB or `VEC4` RGBA).
    pub colors_0: Option<VertexColors>,
    /// Skin joint indices zero through three (`JOINTS_0`).
    pub joints_0: Option<Vec<[u16; 4]>>,
    /// Skin weights zero through three (`WEIGHTS_0`), paired with `joints_0`.
    pub weights_0: Option<Vec<[f32; 4]>>,
    /// Skin joint indices four through seven (`JOINTS_1`).
    pub joints_1: Option<Vec<[u16; 4]>>,
    /// Skin weights four through seven (`WEIGHTS_1`), paired with `joints_1`.
    pub weights_1: Option<Vec<[f32; 4]>>,
    /// Optional vertex indices (`SCALAR` `UNSIGNED_INT`).
    pub indices: Option<Vec<u32>>,
    /// Per-primitive morph targets (deltas). All primitives in one [`Mesh`]
    /// must have the same number of morph targets.
    pub morph_targets: Vec<MorphTarget>,
}

/// Declarative glTF 2.0 mesh specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Mesh {
    /// Optional mesh name.
    pub name: Option<String>,
    /// Primitives belonging to this mesh.
    pub primitives: Vec<MeshPrimitive>,
}

impl GltfBuilder {
    /// Validate and append a [`Mesh`] to the builder, streaming its vertex and
    /// index payloads incrementally into the binary buffer and returning its
    /// typed [`MeshId`].
    ///
    /// Every attribute, material handle, morph-target count, and index bound is
    /// validated before mutating the builder.
    pub fn add_mesh(&mut self, mesh: Mesh) -> Result<MeshId, GltfError> {
        let mut mesh_target_count = None;
        for prim in &mesh.primitives {
            if let Some(mat) = prim.material {
                if mat.0 >= self.materials.len() {
                    return Err(GltfError::InvalidHandle {
                        kind: "material",
                        index: mat.0,
                    });
                }
            }
            validate_prim(prim)?;
            if let Some(expected) = mesh_target_count {
                if prim.morph_targets.len() != expected {
                    return Err(GltfError::MorphTargetCount {
                        expected,
                        actual: prim.morph_targets.len(),
                    });
                }
            } else {
                mesh_target_count = Some(prim.morph_targets.len());
            }
        }

        let mut json_prims = Vec::with_capacity(mesh.primitives.len());
        for p in mesh.primitives {
            let pos = self.add_positions(&p.positions);
            let mut attrs = vec![("POSITION", Json::UInt(pos as u64))];
            if let Some(nrm) = &p.normals {
                let a = self.add_vec3(nrm, Some(ARRAY_BUFFER));
                attrs.push(("NORMAL", Json::UInt(a as u64)));
            }
            if let Some(uv) = &p.texcoords_0 {
                let a = self.add_vec2(uv, Some(ARRAY_BUFFER));
                attrs.push(("TEXCOORD_0", Json::UInt(a as u64)));
            }
            if let Some(col) = &p.colors_0 {
                let a = match col {
                    VertexColors::Rgb(rgb) => self.add_vec3(rgb, Some(ARRAY_BUFFER)),
                    VertexColors::Rgba(rgba) => self.add_vec4(rgba, Some(ARRAY_BUFFER)),
                };
                attrs.push(("COLOR_0", Json::UInt(a as u64)));
            }
            if let Some(j) = &p.joints_0 {
                let a = self.add_u16x4(j);
                attrs.push(("JOINTS_0", Json::UInt(a as u64)));
            }
            if let Some(wts) = &p.weights_0 {
                let a = self.add_vec4(wts, Some(ARRAY_BUFFER));
                attrs.push(("WEIGHTS_0", Json::UInt(a as u64)));
            }
            if let Some(joints) = &p.joints_1 {
                let a = self.add_u16x4(joints);
                attrs.push(("JOINTS_1", Json::UInt(a as u64)));
            }
            if let Some(weights) = &p.weights_1 {
                let a = self.add_vec4(weights, Some(ARRAY_BUFFER));
                attrs.push(("WEIGHTS_1", Json::UInt(a as u64)));
            }
            let mut fields = vec![("attributes", Json::Obj(attrs))];
            if let Some(indices) = &p.indices {
                let idx = self.add_indices(indices);
                fields.push(("indices", Json::UInt(idx as u64)));
            }
            if let Some(mat) = p.material {
                fields.push(("material", Json::UInt(mat.0 as u64)));
            }
            fields.push(("mode", Json::UInt(p.mode as u64)));
            if !p.morph_targets.is_empty() {
                let mut targets = Vec::with_capacity(p.morph_targets.len());
                for target in p.morph_targets {
                    let mut attributes = Vec::new();
                    if let Some(positions) = target.positions {
                        let accessor = self.add_vec3(&positions, Some(ARRAY_BUFFER));
                        attributes.push(("POSITION", Json::UInt(accessor as u64)));
                    }
                    if let Some(normals) = target.normals {
                        let accessor = self.add_vec3(&normals, Some(ARRAY_BUFFER));
                        attributes.push(("NORMAL", Json::UInt(accessor as u64)));
                    }
                    targets.push(Json::Obj(attributes));
                }
                fields.push(("targets", Json::Arr(targets)));
            }
            json_prims.push(Json::Obj(fields));
        }

        let mut mesh_fields = Vec::new();
        if let Some(mesh_name) = mesh.name {
            mesh_fields.push(("name", Json::Str(mesh_name)));
        }
        mesh_fields.push(("primitives", Json::Arr(json_prims)));
        self.meshes.push(Json::Obj(mesh_fields));
        self.mesh_morph_targets.push(mesh_target_count.unwrap_or(0));
        Ok(MeshId(self.meshes.len() - 1))
    }
}

fn validate_attribute_len<T>(
    values: Option<&[T]>,
    vertex_count: usize,
    attribute: &'static str,
) -> Result<(), GltfError> {
    if let Some(values) = values {
        if values.len() != vertex_count {
            return Err(GltfError::AttributeLength {
                attribute,
                expected: vertex_count,
                actual: values.len(),
            });
        }
    }
    Ok(())
}

fn validate_prim(prim: &MeshPrimitive) -> Result<(), GltfError> {
    let vertex_count = prim.positions.len();
    if vertex_count == 0 {
        return Err(GltfError::EmptyAccessor("POSITION"));
    }
    if prim
        .positions
        .iter()
        .flatten()
        .any(|component| !component.is_finite())
    {
        return Err(GltfError::NonFinite("POSITION"));
    }
    validate_attribute_len(prim.normals.as_deref(), vertex_count, "NORMAL")?;
    validate_attribute_len(prim.texcoords_0.as_deref(), vertex_count, "TEXCOORD_0")?;
    match &prim.colors_0 {
        Some(VertexColors::Rgb(v)) => {
            validate_attribute_len(Some(v.as_slice()), vertex_count, "COLOR_0")?
        }
        Some(VertexColors::Rgba(v)) => {
            validate_attribute_len(Some(v.as_slice()), vertex_count, "COLOR_0")?
        }
        None => {}
    }
    validate_attribute_len(prim.joints_0.as_deref(), vertex_count, "JOINTS_0")?;
    validate_attribute_len(prim.weights_0.as_deref(), vertex_count, "WEIGHTS_0")?;
    validate_attribute_len(prim.joints_1.as_deref(), vertex_count, "JOINTS_1")?;
    validate_attribute_len(prim.weights_1.as_deref(), vertex_count, "WEIGHTS_1")?;

    if prim.joints_0.is_some() != prim.weights_0.is_some() {
        return Err(GltfError::MissingPairedAttribute("JOINTS_0/WEIGHTS_0"));
    }
    if prim.joints_1.is_some() != prim.weights_1.is_some() {
        return Err(GltfError::MissingPairedAttribute("JOINTS_1/WEIGHTS_1"));
    }
    if prim.joints_1.is_some() && prim.joints_0.is_none() {
        return Err(GltfError::MissingBaseSkinAttributes);
    }

    if let Some(indices) = &prim.indices {
        if indices.is_empty() {
            return Err(GltfError::EmptyAccessor("indices"));
        }
        if let Some(&index) = indices
            .iter()
            .find(|&&index| index as usize >= vertex_count)
        {
            return Err(GltfError::IndexOutOfBounds {
                index,
                vertex_count,
            });
        }
    }

    let color_floats_valid = match &prim.colors_0 {
        Some(VertexColors::Rgb(v)) => v.iter().flatten().all(|c| c.is_finite()),
        Some(VertexColors::Rgba(v)) => v.iter().flatten().all(|c| c.is_finite()),
        None => true,
    };
    if !color_floats_valid {
        return Err(GltfError::NonFinite("COLOR_0"));
    }

    for values in prim
        .normals
        .iter()
        .flatten()
        .flatten()
        .chain(prim.texcoords_0.iter().flatten().flatten())
        .chain(prim.weights_0.iter().flatten().flatten())
        .chain(prim.weights_1.iter().flatten().flatten())
    {
        if !values.is_finite() {
            return Err(GltfError::NonFinite("vertex attribute"));
        }
    }

    for target in &prim.morph_targets {
        if target.positions.is_none() && target.normals.is_none() {
            return Err(GltfError::EmptyMorphTarget);
        }
        validate_attribute_len(target.positions.as_deref(), vertex_count, "morph POSITION")?;
        validate_attribute_len(target.normals.as_deref(), vertex_count, "morph NORMAL")?;
        let finite = target
            .positions
            .iter()
            .flatten()
            .flatten()
            .chain(target.normals.iter().flatten().flatten())
            .all(|component| component.is_finite());
        if !finite {
            return Err(GltfError::NonFinite("morph target"));
        }
    }
    Ok(())
}
