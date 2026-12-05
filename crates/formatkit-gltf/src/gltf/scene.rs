use crate::prelude::*;

use super::{animation, GltfBuilder, GltfError, MeshId, NodeData, NodeId, SkinId};
use crate::json::Json;

/// Local transform of a glTF 2.0 [`Node`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum NodeTransform {
    /// Identity transform (omitted from serialized JSON).
    #[default]
    Identity,
    /// Column-major 4×4 matrix transform (`matrix`).
    ///
    /// Note: glTF 2.0 forbids animating a node that carries a non-identity `matrix`.
    Matrix([f32; 16]),
    /// Decomposed translation / unit-quaternion rotation / scale (`TRS`).
    Trs {
        /// Local translation `[x, y, z]`.
        translation: [f32; 3],
        /// Local unit quaternion rotation `[x, y, z, w]`.
        rotation: [f32; 4],
        /// Local scale `[x, y, z]`.
        scale: [f32; 3],
    },
}

/// Declarative glTF 2.0 scene node specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    /// Optional node name.
    pub name: Option<String>,
    /// Local transform (`NodeTransform::Identity` by default).
    pub transform: NodeTransform,
    /// Optional mesh attached to this node.
    pub mesh: Option<MeshId>,
    /// Optional skin attached to this node.
    pub skin: Option<SkinId>,
    /// Initial child node handles (more may be added via [`GltfBuilder::add_child`]).
    pub children: Vec<NodeId>,
}

/// Declarative glTF 2.0 skin specification.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Skin {
    /// Optional skin name.
    pub name: Option<String>,
    /// Ordered joint node handles (must be non-empty).
    pub joints: Vec<NodeId>,
    /// Optional column-major inverse-bind matrices (if present, must match `joints.len()`).
    pub inverse_bind_matrices: Option<Vec<[f32; 16]>>,
    /// Optional skeleton root node handle.
    pub skeleton: Option<NodeId>,
}

impl GltfBuilder {
    /// Validate and add a [`Node`], returning its typed [`NodeId`].
    pub fn add_node(&mut self, node: Node) -> Result<NodeId, GltfError> {
        match node.transform {
            NodeTransform::Identity => {}
            NodeTransform::Matrix(matrix) => {
                if matrix.iter().any(|v| !v.is_finite()) {
                    return Err(GltfError::NonFinite("node matrix"));
                }
            }
            NodeTransform::Trs {
                translation,
                rotation,
                scale,
            } => {
                animation::validate_finite_vec3(&translation, "node translation")?;
                animation::validate_quaternion(&rotation)?;
                animation::validate_finite_vec3(&scale, "node scale")?;
            }
        }
        if let Some(mesh) = node.mesh {
            if mesh.0 >= self.meshes.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "mesh",
                    index: mesh.0,
                });
            }
        }
        if let Some(skin) = node.skin {
            if skin.0 >= self.skins.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "skin",
                    index: skin.0,
                });
            }
        }
        for &child in &node.children {
            if child.0 >= self.nodes.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "node",
                    index: child.0,
                });
            }
        }
        self.nodes.push(NodeData {
            name: node.name,
            transform: node.transform,
            mesh: node.mesh,
            skin: node.skin,
            children: node.children,
        });
        Ok(NodeId(self.nodes.len() - 1))
    }

    /// Attach `child` under `parent`.
    pub fn add_child(&mut self, parent: NodeId, child: NodeId) -> Result<(), GltfError> {
        if parent.0 >= self.nodes.len() {
            return Err(GltfError::InvalidHandle {
                kind: "node",
                index: parent.0,
            });
        }
        if child.0 >= self.nodes.len() {
            return Err(GltfError::InvalidHandle {
                kind: "node",
                index: child.0,
            });
        }
        if parent == child || self.is_descendant(child.0, parent.0) {
            return Err(GltfError::CyclicHierarchy);
        }
        self.nodes[parent.0].children.push(child);
        Ok(())
    }

    /// Return `true` if `target` is reachable by walking child edges from `start`.
    fn is_descendant(&self, start: usize, target: usize) -> bool {
        let mut visited = vec![false; self.nodes.len()];
        let mut stack = vec![start];
        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            if visited[cur] {
                continue;
            }
            visited[cur] = true;
            for &child in &self.nodes[cur].children {
                if child.0 < self.nodes.len() && !visited[child.0] {
                    stack.push(child.0);
                }
            }
        }
        false
    }

    /// Validate and add a [`Skin`], returning its typed [`SkinId`].
    pub fn add_skin(&mut self, skin: Skin) -> Result<SkinId, GltfError> {
        if skin.joints.is_empty() {
            return Err(GltfError::EmptyAccessor("skin joints"));
        }
        for &joint in &skin.joints {
            if joint.0 >= self.nodes.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "node",
                    index: joint.0,
                });
            }
        }
        if let Some(skeleton) = skin.skeleton {
            if skeleton.0 >= self.nodes.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "node",
                    index: skeleton.0,
                });
            }
        }
        if let Some(ibms) = &skin.inverse_bind_matrices {
            if ibms.len() != skin.joints.len() {
                return Err(GltfError::AttributeLength {
                    attribute: "inverseBindMatrices",
                    expected: skin.joints.len(),
                    actual: ibms.len(),
                });
            }
            if ibms.iter().flatten().any(|v| !v.is_finite()) {
                return Err(GltfError::NonFinite("inverseBindMatrices"));
            }
        }

        let mut fields = Vec::new();
        if let Some(name) = skin.name {
            fields.push(("name", Json::Str(name)));
        }
        if let Some(ibms) = &skin.inverse_bind_matrices {
            let ibm = self.add_mat4(ibms);
            fields.push(("inverseBindMatrices", Json::UInt(ibm as u64)));
        }
        if let Some(skeleton) = skin.skeleton {
            fields.push(("skeleton", Json::UInt(skeleton.0 as u64)));
        }
        fields.push((
            "joints",
            Json::Arr(skin.joints.iter().map(|n| Json::UInt(n.0 as u64)).collect()),
        ));
        self.skins.push(Json::Obj(fields));
        Ok(SkinId(self.skins.len() - 1))
    }

    /// Bind a [`SkinId`] to an existing [`NodeId`].
    pub fn set_node_skin(&mut self, node: NodeId, skin: SkinId) -> Result<(), GltfError> {
        if skin.0 >= self.skins.len() {
            return Err(GltfError::InvalidHandle {
                kind: "skin",
                index: skin.0,
            });
        }
        let n = self.nodes.get_mut(node.0).ok_or(GltfError::InvalidHandle {
            kind: "node",
            index: node.0,
        })?;
        n.skin = Some(skin);
        Ok(())
    }
}
