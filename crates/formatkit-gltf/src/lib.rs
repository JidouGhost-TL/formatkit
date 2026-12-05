//! Dependency-free glTF 2.0 binary (`.glb`) and split (`.gltf` + `.bin`)
//! writer, strict GLB container reader/writer, and transform helpers.
//!
//! [`gltf::GltfBuilder`] accumulates a glTF 2.0 document and its binary buffer
//! through a checked, handle-typed declarative API ([`Mesh`], [`MeshPrimitive`],
//! [`Material`], [`Sampler`], [`Node`], [`Skin`], [`Animation`]), then
//! serializes either a single self-contained `.glb`
//! ([`GltfBuilder::try_finish_glb`]) or a split `.gltf` + `.bin` + textures
//! bundle ([`GltfBuilder::finish_split`]) with zero dead image bytes in `.bin`.
//!
//! [`glb::read_glb`] and [`glb::write_glb`] provide strict, checked GLB 2.0
//! container framing without external JSON dependencies.
//!
//! # Example
//! ```
//! use formatkit_gltf::{read_glb, GltfBuilder, Node};
//!
//! let mut builder = GltfBuilder::new();
//! let root = builder
//!     .add_node(Node {
//!         name: Some("root".into()),
//!         ..Node::default()
//!     })
//!     .unwrap();
//! let glb = builder.try_finish_glb(&[root]).unwrap();
//! let (json, _bin) = read_glb(&glb).unwrap();
//! assert!(core::str::from_utf8(json).unwrap().contains("\"version\":\"2.0\""));
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// `alloc` types the `std` prelude would otherwise supply, so module code reads
/// the same with and without the `std` feature.
#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

/// Strict GLB 2.0 binary container reader and writer.
pub mod glb;
/// glTF 2.0 scene, mesh, material, skin, and animation document builder.
pub mod gltf;
/// Compact, dependency-free JSON value tree and serializer.
pub mod json;
/// Triangle strip and triangle fan topology iterators.
pub mod topology;
/// Basis-column normalization and quaternion extraction helpers (needs the
/// `std` or `libm` feature).
#[cfg(any(feature = "std", feature = "libm"))]
pub mod transform;

pub use glb::{read_glb, write_glb};
pub use gltf::{
    AlphaMode, Animation, AnimationChannel, AnimationTarget, GltfBuilder, GltfError,
    GltfSplitOutput, ImageId, Interpolation, MagFilter, Material, MaterialId, Mesh, MeshId,
    MeshPrimitive, MinFilter, MorphTarget, Node, NodeId, NodeTransform, PrimitiveMode, Sampler,
    SamplerId, Skin, SkinId, TextureId, TimesId, VertexColors, WrapMode,
};
pub use topology::{quad_list, triangle_fan, triangle_strip};
#[cfg(any(feature = "std", feature = "libm"))]
pub use transform::{
    euler_to_quat, mat4_from_trs, mat4_to_trs, normalize_basis_columns, normalize_quaternion,
    normalize_top4_skin_weights, normalize_vec3, quaternion_multiply, sanitize_matrix,
    sanitize_vec2, sanitize_vec3, sanitize_vec4, shepperd_quaternion_unnormalized,
    DegenerateColumnScale, EulerOrder,
};
