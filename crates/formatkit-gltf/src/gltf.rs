//! A checked, handle-typed declarative glTF 2.0 document builder that emits a
//! binary `.glb` container or split `.gltf` + `.bin` + texture files.
//!
//! The builder incrementally appends accessor payloads into one binary buffer
//! (avoiding duplicate vertex/animation arrays in memory) while staging
//! embedded image payloads separately so [`GltfBuilder::finish_split`] writes
//! zero dead image bytes into `.bin` and [`GltfBuilder::try_finish_glb`]
//! embeds them cleanly into the GLB binary chunk.
//!
//! All accessor data is 4-byte-scalar (`f32` / `u32`, or packed `u16x4`) and
//! every buffer view starts at a 4-byte-aligned buffer offset, so accessor
//! component alignment is satisfied without per-accessor offset math.

use crate::prelude::*;

mod accessor;
mod animation;
mod material;
mod mesh;
mod scene;
mod serialize;

pub use animation::{Animation, AnimationChannel, AnimationTarget, Interpolation};
pub use material::{AlphaMode, MagFilter, Material, MinFilter, Sampler, WrapMode};
pub use mesh::{Mesh, MeshPrimitive, MorphTarget, PrimitiveMode, VertexColors};
pub use scene::{Node, NodeTransform, Skin};
pub use serialize::GltfSplitOutput;

use crate::json::Json;
use core::fmt;

const FLOAT: u64 = 5126;
const UNSIGNED_INT: u64 = 5125;
const UNSIGNED_SHORT: u64 = 5123;

/// The glTF default node transform; emitting it is discouraged by the spec.
const IDENTITY_MATRIX: [f32; 16] = [
    1.0, 0.0, 0.0, 0.0, //
    0.0, 1.0, 0.0, 0.0, //
    0.0, 0.0, 1.0, 0.0, //
    0.0, 0.0, 0.0, 1.0,
];
const ARRAY_BUFFER: u64 = 34962;
const ELEMENT_ARRAY_BUFFER: u64 = 34963;

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub(crate) usize);

        impl $name {
            /// Return the zero-based glTF array index for this handle.
            #[inline]
            #[must_use]
            pub const fn index(self) -> usize {
                self.0
            }
        }
    };
}

define_id!(MeshId, "Typed handle to a mesh in [`GltfBuilder`].");
define_id!(MaterialId, "Typed handle to a material in [`GltfBuilder`].");
define_id!(NodeId, "Typed handle to a scene node in [`GltfBuilder`].");
define_id!(TextureId, "Typed handle to a texture in [`GltfBuilder`].");
define_id!(ImageId, "Typed handle to an image in [`GltfBuilder`].");
define_id!(
    SamplerId,
    "Typed handle to a texture sampler in [`GltfBuilder`]."
);
define_id!(SkinId, "Typed handle to a skin in [`GltfBuilder`].");

/// Typed handle to a keyframe-times accessor (`SCALAR` float) in [`GltfBuilder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimesId {
    pub(crate) accessor: usize,
    pub(crate) count: usize,
}

impl TimesId {
    /// Return the underlying glTF accessor index.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self.accessor
    }

    /// Return the number of keyframes in this times accessor.
    #[inline]
    #[must_use]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Always `false` because glTF animation input accessors are non-empty.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
}

/// A checked-builder error identifying data-shape issues that would otherwise
/// produce a glTF document rejected by validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GltfError {
    /// An accessor that glTF requires to be non-empty had zero elements.
    EmptyAccessor(&'static str),
    /// A floating-point attribute or parameter contained `NaN` or infinity.
    NonFinite(&'static str),
    /// Animation keyframe times were not strictly increasing.
    NonIncreasingTimes,
    /// An attribute array length did not match the expected vertex/keyframe count.
    AttributeLength {
        /// Attribute or track name.
        attribute: &'static str,
        /// Expected element count.
        expected: usize,
        /// Actual element count provided.
        actual: usize,
    },
    /// One half of a required attribute pair (e.g. `JOINTS_0`/`WEIGHTS_0`) was missing.
    MissingPairedAttribute(&'static str),
    /// `JOINTS_1`/`WEIGHTS_1` were supplied without `JOINTS_0`/`WEIGHTS_0`.
    MissingBaseSkinAttributes,
    /// A morph target had neither `positions` nor `normals`.
    EmptyMorphTarget,
    /// Primitives in the same mesh had differing morph-target counts.
    MorphTargetCount {
        /// Target count of the first primitive in the mesh.
        expected: usize,
        /// Target count of the mismatched primitive.
        actual: usize,
    },
    /// A primitive index referenced a vertex past the end of `positions`.
    IndexOutOfBounds {
        /// Offending index value.
        index: u32,
        /// Number of vertices in the primitive.
        vertex_count: usize,
    },
    /// A handle referenced an entity that does not exist in this builder.
    InvalidHandle {
        /// Entity kind (e.g. `"node"`, `"material"`, `"mesh"`).
        kind: &'static str,
        /// Out-of-range index.
        index: usize,
    },
    /// An animation channel targeted a node that uses a non-identity `matrix`.
    AnimatedNodeHasMatrix(usize),
    /// A rotation quaternion was not unit length.
    NonUnitQuaternion,
    /// Adding a parent-child edge would create a cycle in the node hierarchy.
    CyclicHierarchy,
    /// Encoding an embedded image (e.g. PNG) failed.
    ImageEncode(String),
}

impl fmt::Display for GltfError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAccessor(name) => write!(out, "{name} accessor is empty"),
            Self::NonFinite(name) => write!(out, "{name} contains a non-finite value"),
            Self::NonIncreasingTimes => write!(out, "animation times are not strictly increasing"),
            Self::AttributeLength {
                attribute,
                expected,
                actual,
            } => write!(
                out,
                "{attribute} has {actual} values but expected {expected}"
            ),
            Self::MissingPairedAttribute(name) => {
                write!(out, "{name} must be provided with its paired attribute")
            }
            Self::MissingBaseSkinAttributes => {
                write!(out, "JOINTS_1/WEIGHTS_1 require JOINTS_0/WEIGHTS_0")
            }
            Self::EmptyMorphTarget => write!(out, "morph target has no attributes"),
            Self::MorphTargetCount { expected, actual } => write!(
                out,
                "primitive has {actual} morph targets but the mesh expects {expected}"
            ),
            Self::IndexOutOfBounds {
                index,
                vertex_count,
            } => write!(
                out,
                "index {index} is outside the primitive's {vertex_count} vertices"
            ),
            Self::InvalidHandle { kind, index } => {
                write!(out, "{kind} handle index {index} does not exist")
            }
            Self::AnimatedNodeHasMatrix(node) => {
                write!(out, "animation node {node} has a non-TRS matrix transform")
            }
            Self::NonUnitQuaternion => write!(out, "rotation contains a non-unit quaternion"),
            Self::CyclicHierarchy => write!(out, "node hierarchy contains a cycle"),
            Self::ImageEncode(msg) => write!(out, "image encoding failed: {msg}"),
        }
    }
}

impl core::error::Error for GltfError {}

struct NodeData {
    name: Option<String>,
    transform: NodeTransform,
    mesh: Option<MeshId>,
    skin: Option<SkinId>,
    children: Vec<NodeId>,
}

enum ImageRecord {
    Embedded {
        mime_type: String,
        bytes: Vec<u8>,
    },
    External {
        uri: String,
        mime_type: Option<String>,
    },
}

/// Accumulates a glTF 2.0 document and its binary buffer.
#[derive(Default)]
pub struct GltfBuilder {
    generator: Option<String>,
    scene_name: Option<String>,
    buffer: Vec<u8>,
    buffer_views: Vec<Json>,
    accessors: Vec<Json>,
    times_accessors: Vec<(usize, usize)>,
    meshes: Vec<Json>,
    mesh_morph_targets: Vec<usize>,
    materials: Vec<Json>,
    image_records: Vec<ImageRecord>,
    textures: Vec<Json>,
    samplers: Vec<Json>,
    nodes: Vec<NodeData>,
    animations: Vec<Json>,
    skins: Vec<Json>,
    uses_unlit: bool,
}

impl GltfBuilder {
    /// Create an empty glTF 2.0 builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the `asset.generator` string (defaults to `"formatkit-gltf"`).
    pub fn set_generator(&mut self, generator: impl Into<String>) {
        self.generator = Some(generator.into());
    }

    /// Set an optional `name` on the default glTF scene (`scenes[0].name`).
    pub fn set_scene_name(&mut self, name: impl Into<String>) {
        self.scene_name = Some(name.into());
    }
}

fn f(x: f32) -> Json {
    Json::Num(x as f64)
}

#[cfg(test)]
mod tests;
