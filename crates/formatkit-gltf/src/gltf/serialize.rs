use crate::prelude::*;

use super::{f, GltfBuilder, ImageRecord, NodeId, NodeTransform, IDENTITY_MATRIX};
use crate::glb::write_glb;
use crate::json::Json;

/// Result of serializing a glTF 2.0 scene as a `.gltf` JSON document plus
/// external `.bin` buffer and texture image files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GltfSplitOutput {
    /// Compact `.gltf` JSON document.
    pub gltf_json: String,
    /// Binary `.bin` buffer bytes (contains only geometry/skin/animation data,
    /// never dead embedded image bytes).
    pub bin: Vec<u8>,
    /// External image files `(uri, bytes)` extracted from embedded images.
    pub textures: Vec<(String, Vec<u8>)>,
}

impl GltfBuilder {
    fn build_nodes_json(&self) -> Vec<Json> {
        self.nodes
            .iter()
            .map(|n| {
                let mut fields = Vec::new();
                if let Some(name) = &n.name {
                    fields.push(("name", Json::Str(name.clone())));
                }
                match n.transform {
                    NodeTransform::Identity => {}
                    NodeTransform::Matrix(m) => {
                        if m != IDENTITY_MATRIX {
                            fields.push(("matrix", Json::Arr(m.iter().map(|&x| f(x)).collect())));
                        }
                    }
                    NodeTransform::Trs {
                        translation,
                        rotation,
                        scale,
                    } => {
                        fields.push((
                            "translation",
                            Json::Arr(translation.iter().map(|&x| f(x)).collect()),
                        ));
                        fields.push((
                            "rotation",
                            Json::Arr(rotation.iter().map(|&x| f(x)).collect()),
                        ));
                        fields.push(("scale", Json::Arr(scale.iter().map(|&x| f(x)).collect())));
                    }
                }
                if let Some(mesh) = n.mesh {
                    fields.push(("mesh", Json::UInt(mesh.0 as u64)));
                }
                if let Some(skin) = n.skin {
                    fields.push(("skin", Json::UInt(skin.0 as u64)));
                }
                if !n.children.is_empty() {
                    fields.push((
                        "children",
                        Json::Arr(n.children.iter().map(|c| Json::UInt(c.0 as u64)).collect()),
                    ));
                }
                Json::Obj(fields)
            })
            .collect()
    }

    fn build_document_json(
        &mut self,
        scene_roots: &[NodeId],
        images: Vec<Json>,
        bin_uri: Option<&str>,
    ) -> String {
        let nodes_json = self.build_nodes_json();
        let buffer_len = self.buffer.len();
        let generator = self
            .generator
            .take()
            .unwrap_or_else(|| "formatkit-gltf".to_string());
        let mut scene_fields = Vec::new();
        if let Some(scene_name) = self.scene_name.take() {
            scene_fields.push(("name", Json::Str(scene_name)));
        }
        scene_fields.push((
            "nodes",
            Json::Arr(scene_roots.iter().map(|n| Json::UInt(n.0 as u64)).collect()),
        ));
        let mut root = vec![
            (
                "asset",
                Json::Obj(vec![
                    ("version", Json::Str("2.0".to_string())),
                    ("generator", Json::Str(generator)),
                ]),
            ),
            ("scene", Json::UInt(0)),
            ("scenes", Json::Arr(vec![Json::Obj(scene_fields)])),
            ("nodes", Json::Arr(nodes_json)),
        ];
        if self.uses_unlit {
            root.push((
                "extensionsUsed",
                Json::Arr(vec![Json::Str("KHR_materials_unlit".to_string())]),
            ));
        }
        if !self.meshes.is_empty() {
            root.push(("meshes", Json::Arr(core::mem::take(&mut self.meshes))));
        }
        if !self.materials.is_empty() {
            root.push(("materials", Json::Arr(core::mem::take(&mut self.materials))));
        }
        if !self.textures.is_empty() {
            root.push(("textures", Json::Arr(core::mem::take(&mut self.textures))));
        }
        if !images.is_empty() {
            root.push(("images", Json::Arr(images)));
        }
        if !self.samplers.is_empty() {
            root.push(("samplers", Json::Arr(core::mem::take(&mut self.samplers))));
        }
        if !self.animations.is_empty() {
            root.push((
                "animations",
                Json::Arr(core::mem::take(&mut self.animations)),
            ));
        }
        if !self.skins.is_empty() {
            root.push(("skins", Json::Arr(core::mem::take(&mut self.skins))));
        }
        if !self.accessors.is_empty() {
            root.push(("accessors", Json::Arr(core::mem::take(&mut self.accessors))));
        }
        if !self.buffer_views.is_empty() {
            root.push((
                "bufferViews",
                Json::Arr(core::mem::take(&mut self.buffer_views)),
            ));
        }
        if buffer_len > 0 {
            let mut buffer_fields = Vec::new();
            if let Some(uri) = bin_uri {
                buffer_fields.push(("uri", Json::Str(uri.to_string())));
            }
            buffer_fields.push(("byteLength", Json::UInt(buffer_len as u64)));
            root.push(("buffers", Json::Arr(vec![Json::Obj(buffer_fields)])));
        }

        Json::Obj(root).to_json_string()
    }

    fn validate_scene_graph(&self, scene_roots: &[NodeId]) -> formatkit_core::Result<()> {
        for &root in scene_roots {
            if root.0 >= self.nodes.len() {
                return Err(formatkit_core::Error::InvalidField {
                    what: "glTF scene root node",
                    value: root.0 as u64,
                });
            }
        }
        // 0 = unvisited, 1 = on current DFS path, 2 = fully visited
        let mut state = vec![0u8; self.nodes.len()];
        let mut stack = Vec::new();
        for start in 0..self.nodes.len() {
            if state[start] != 0 {
                continue;
            }
            stack.push((start, false));
            while let Some((node_idx, exiting)) = stack.pop() {
                if exiting {
                    state[node_idx] = 2;
                    continue;
                }
                match state[node_idx] {
                    2 => continue,
                    1 => {
                        return Err(formatkit_core::Error::Malformed(
                            "glTF node hierarchy contains a cycle".into(),
                        ));
                    }
                    _ => {
                        state[node_idx] = 1;
                        stack.push((node_idx, true));
                        for &child in &self.nodes[node_idx].children {
                            if child.0 >= self.nodes.len() {
                                return Err(formatkit_core::Error::InvalidField {
                                    what: "glTF child node",
                                    value: child.0 as u64,
                                });
                            }
                            if state[child.0] == 1 {
                                return Err(formatkit_core::Error::Malformed(
                                    "glTF node hierarchy contains a cycle".into(),
                                ));
                            }
                            if state[child.0] == 0 {
                                stack.push((child.0, false));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Serialize to a single self-contained `.glb` byte vector with
    /// `scene_roots` as the default scene's root nodes.
    ///
    /// Staged embedded images are appended to the binary buffer and wired to
    /// `bufferView` entries here. Returns an error if `scene_roots` contains
    /// an invalid handle, the node graph has a cycle, or the serialized GLB
    /// exceeds the 4 GiB `u32` container length limit.
    pub fn try_finish_glb(mut self, scene_roots: &[NodeId]) -> formatkit_core::Result<Vec<u8>> {
        self.validate_scene_graph(scene_roots)?;
        let records = core::mem::take(&mut self.image_records);
        let mut images = Vec::with_capacity(records.len());
        for record in records {
            match record {
                ImageRecord::Embedded { mime_type, bytes } => {
                    let view = self.add_view(&bytes, None);
                    images.push(Json::Obj(vec![
                        ("mimeType", Json::Str(mime_type)),
                        ("bufferView", Json::UInt(view as u64)),
                    ]));
                }
                ImageRecord::External { uri, mime_type } => {
                    let mut fields = vec![("uri", Json::Str(uri))];
                    if let Some(mime) = mime_type {
                        fields.push(("mimeType", Json::Str(mime)));
                    }
                    images.push(Json::Obj(fields));
                }
            }
        }
        let json = self.build_document_json(scene_roots, images, None);
        let bin = (!self.buffer.is_empty()).then_some(self.buffer.as_slice());
        write_glb(json.as_bytes(), bin)
    }

    /// Checked version of [`GltfBuilder::finish_split`] that validates
    /// `scene_roots` and node hierarchy acyclicity before serializing.
    pub fn try_finish_split(
        mut self,
        scene_roots: &[NodeId],
        bin_uri: &str,
        tex_prefix: &str,
    ) -> formatkit_core::Result<GltfSplitOutput> {
        self.validate_scene_graph(scene_roots)?;
        let sep = if tex_prefix.is_empty() || tex_prefix.ends_with(['_', '-', '/']) {
            ""
        } else {
            "_"
        };
        let records = core::mem::take(&mut self.image_records);
        let mut textures = Vec::new();
        let mut external_images = Vec::with_capacity(records.len());
        let mut embedded_idx = 0usize;
        for record in records {
            match record {
                ImageRecord::Embedded { mime_type, bytes } => {
                    let ext = match mime_type.as_str() {
                        "image/jpeg" => "jpg",
                        _ => "png",
                    };
                    let uri = format!("{tex_prefix}{sep}{embedded_idx}.{ext}");
                    embedded_idx += 1;
                    textures.push((uri.clone(), bytes));
                    external_images.push(Json::Obj(vec![
                        ("uri", Json::Str(uri)),
                        ("mimeType", Json::Str(mime_type)),
                    ]));
                }
                ImageRecord::External { uri, mime_type } => {
                    let mut fields = vec![("uri", Json::Str(uri))];
                    if let Some(mime) = mime_type {
                        fields.push(("mimeType", Json::Str(mime)));
                    }
                    external_images.push(Json::Obj(fields));
                }
            }
        }
        let gltf_json = self.build_document_json(scene_roots, external_images, Some(bin_uri));
        Ok(GltfSplitOutput {
            gltf_json,
            bin: self.buffer,
            textures,
        })
    }

    /// Serialize to a split `.gltf` JSON string, external `.bin` buffer, and
    /// external texture image files.
    ///
    /// Embedded images are emitted strictly into `GltfSplitOutput::textures`
    /// and never written into `GltfSplitOutput::bin`.
    #[must_use]
    pub fn finish_split(
        self,
        scene_roots: &[NodeId],
        bin_uri: &str,
        tex_prefix: &str,
    ) -> GltfSplitOutput {
        self.try_finish_split(scene_roots, bin_uri, tex_prefix)
            .expect("finish_split requires valid scene_roots and an acyclic node hierarchy")
    }
}
