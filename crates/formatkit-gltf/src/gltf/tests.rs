use crate::prelude::*;

use super::*;
use crate::glb::read_glb;

fn sample_primitive(material: Option<MaterialId>) -> MeshPrimitive {
    MeshPrimitive {
        material,
        mode: PrimitiveMode::Triangles,
        positions: vec![[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
        normals: Some(vec![[0.0, 0.0, 1.0]; 3]),
        texcoords_0: Some(vec![[0.0, 0.0], [1.0, 0.0], [0.0, 1.0]]),
        colors_0: Some(VertexColors::Rgba(vec![[1.0, 1.0, 1.0, 1.0]; 3])),
        indices: Some(vec![0, 1, 2]),
        ..MeshPrimitive::default()
    }
}

#[test]
fn minimal_scene_glb_and_handle_types() {
    let mut b = GltfBuilder::new();
    b.set_generator("synthetic-test");
    b.set_scene_name("main");

    let mat = b
        .add_material(Material {
            name: Some("unlit_mask".into()),
            alpha_mode: AlphaMode::Mask { cutoff: 0.4 },
            double_sided: true,
            unlit: true,
            ..Material::default()
        })
        .unwrap();
    let mesh = b
        .add_mesh(Mesh {
            name: Some("tri".into()),
            primitives: vec![sample_primitive(Some(mat))],
        })
        .unwrap();
    let root = b
        .add_node(Node {
            name: Some("root".into()),
            mesh: Some(mesh),
            ..Node::default()
        })
        .unwrap();

    let glb = b.try_finish_glb(&[root]).unwrap();
    let (json_bytes, bin_bytes) = read_glb(&glb).unwrap();
    let json = core::str::from_utf8(json_bytes).unwrap();
    assert!(json.contains("\"generator\":\"synthetic-test\""));
    assert!(json.contains("\"name\":\"main\""));
    assert!(json.contains("\"KHR_materials_unlit\""));
    assert!(json.contains("\"alphaMode\":\"MASK\""));
    assert!(json.contains("\"doubleSided\":true"));
    assert!(!bin_bytes.unwrap().is_empty());
}

#[test]
fn finish_split_has_zero_dead_image_bytes_in_bin() {
    let fake_png = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4, 5, 6, 7, 8];

    // Build once with an embedded image and serialize split.
    let mut split_builder = GltfBuilder::new();
    let sampler = split_builder.add_sampler(Sampler::NEAREST);
    let img = split_builder.add_encoded_image("image/png", fake_png.clone());
    let tex = split_builder.add_texture(img, Some(sampler)).unwrap();
    let mat = split_builder
        .add_material(Material {
            base_color_texture: Some(tex),
            ..Material::default()
        })
        .unwrap();
    let mesh = split_builder
        .add_mesh(Mesh {
            name: None,
            primitives: vec![sample_primitive(Some(mat))],
        })
        .unwrap();
    let root = split_builder
        .add_node(Node {
            mesh: Some(mesh),
            ..Node::default()
        })
        .unwrap();
    let split = split_builder.finish_split(&[root], "scene.bin", "tex");

    // Build an identical scene WITHOUT the embedded image: `.bin` must be identical!
    let mut no_img_builder = GltfBuilder::new();
    let mat2 = no_img_builder.add_material(Material::default()).unwrap();
    let mesh2 = no_img_builder
        .add_mesh(Mesh {
            name: None,
            primitives: vec![sample_primitive(Some(mat2))],
        })
        .unwrap();
    let root2 = no_img_builder
        .add_node(Node {
            mesh: Some(mesh2),
            ..Node::default()
        })
        .unwrap();
    let split_no_img = no_img_builder.finish_split(&[root2], "scene.bin", "tex");

    assert_eq!(
        split.bin, split_no_img.bin,
        "finish_split must not leak embedded image bytes into .bin"
    );
    assert_eq!(split.textures, vec![("tex_0.png".to_string(), fake_png)]);
    assert!(split.gltf_json.contains("\"uri\":\"tex_0.png\""));
    assert!(split.gltf_json.contains("\"uri\":\"scene.bin\""));
}

#[test]
fn glb_embeds_staged_images_as_buffer_views() {
    let fake_png = vec![0x89, b'P', b'N', b'G', 0xAA, 0xBB, 0xCC, 0xDD];
    let mut b = GltfBuilder::new();
    let img = b.add_encoded_image("image/png", fake_png.clone());
    let _tex = b.add_texture(img, None).unwrap();
    let root = b.add_node(Node::default()).unwrap();

    let glb = b.try_finish_glb(&[root]).unwrap();
    let (json_bytes, bin_bytes) = read_glb(&glb).unwrap();
    let json = core::str::from_utf8(json_bytes).unwrap();
    assert!(json.contains("\"mimeType\":\"image/png\""));
    assert!(json.contains("\"bufferView\":0"));
    assert_eq!(&bin_bytes.unwrap()[..fake_png.len()], fake_png.as_slice());
}

#[cfg(feature = "png")]
#[test]
fn add_png_image_encodes_stored_png_without_deflate() {
    use formatkit_core::Image;
    use formatkit_image::png::PngEncodeOptions;

    let mut b = GltfBuilder::new();
    let img = Image::try_new(2, 2, [255, 0, 0, 255].repeat(4)).unwrap();
    let img_id = b
        .add_png_image(&img, PngEncodeOptions::STORED, 4096)
        .unwrap();
    let tex_id = b.add_texture(img_id, None).unwrap();
    let _mat_id = b
        .add_material(Material {
            base_color_texture: Some(tex_id),
            ..Material::default()
        })
        .unwrap();
    let root = b.add_node(Node::default()).unwrap();
    let split = b.finish_split(&[root], "a.bin", "t");
    assert_eq!(split.textures.len(), 1);
    assert_eq!(
        &split.textures[0].1[..8],
        &[137, 80, 78, 71, 13, 10, 26, 10]
    );
    assert!(split.bin.is_empty());
}

#[test]
fn skinning_morph_targets_and_animations_validate_strictly() {
    let mut b = GltfBuilder::new();
    let mat = b.add_material(Material::default()).unwrap();

    let mut prim = sample_primitive(Some(mat));
    prim.colors_0 = Some(VertexColors::Rgb(vec![[1.0, 0.5, 0.25]; 3]));
    prim.joints_0 = Some(vec![[0, 0, 0, 0]; 3]);
    prim.weights_0 = Some(vec![[1.0, 0.0, 0.0, 0.0]; 3]);
    prim.morph_targets = vec![MorphTarget {
        positions: Some(vec![[0.0, 0.1, 0.0]; 3]),
        normals: None,
    }];
    let mesh = b
        .add_mesh(Mesh {
            name: Some("skinned".into()),
            primitives: vec![prim],
        })
        .unwrap();

    let joint = b
        .add_node(Node {
            name: Some("bone0".into()),
            transform: NodeTransform::Trs {
                translation: [0.0, 0.0, 0.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                scale: [1.0, 1.0, 1.0],
            },
            ..Node::default()
        })
        .unwrap();
    let mesh_node = b
        .add_node(Node {
            mesh: Some(mesh),
            ..Node::default()
        })
        .unwrap();
    let skin = b
        .add_skin(Skin {
            name: Some("armature".into()),
            joints: vec![joint],
            inverse_bind_matrices: Some(vec![IDENTITY_MATRIX]),
            skeleton: Some(joint),
        })
        .unwrap();
    b.set_node_skin(mesh_node, skin).unwrap();

    let times = b.add_animation_times(&[0.0, 1.0]).unwrap();
    assert_eq!(times.len(), 2);
    b.add_animation(Animation {
        name: Some("walk".into()),
        channels: vec![
            AnimationChannel {
                node: joint,
                times,
                interpolation: Interpolation::Linear,
                target: AnimationTarget::Translation(vec![[0.0, 0.0, 0.0], [1.0, 0.0, 0.0]]),
            },
            AnimationChannel {
                node: joint,
                times,
                interpolation: Interpolation::CubicSpline,
                target: AnimationTarget::Rotation(vec![
                    [0.0, 0.0, 0.0, 0.0],
                    [0.0, 0.0, 0.0, 1.0],
                    [0.0, 0.0, 0.0, 0.0],
                    [0.0, 0.0, 0.0, 0.0],
                    [0.0, 0.0, 0.0, 1.0],
                    [0.0, 0.0, 0.0, 0.0],
                ]),
            },
            AnimationChannel {
                node: mesh_node,
                times,
                interpolation: Interpolation::Step,
                target: AnimationTarget::Weights(vec![0.0, 1.0]),
            },
        ],
    })
    .unwrap();

    // Reject animating a matrix node.
    let mat_node = b
        .add_node(Node {
            transform: NodeTransform::Matrix([
                2.0, 0.0, 0.0, 0.0, //
                0.0, 2.0, 0.0, 0.0, //
                0.0, 0.0, 2.0, 0.0, //
                0.0, 0.0, 0.0, 1.0,
            ]),
            ..Node::default()
        })
        .unwrap();
    assert!(matches!(
        b.add_animation(Animation {
            name: None,
            channels: vec![AnimationChannel {
                node: mat_node,
                times,
                interpolation: Interpolation::Linear,
                target: AnimationTarget::Scale(vec![[1.0; 3], [2.0; 3]]),
            }],
        }),
        Err(GltfError::AnimatedNodeHasMatrix(_))
    ));

    let glb = b.try_finish_glb(&[joint, mesh_node]).unwrap();
    let (json_bytes, _) = read_glb(&glb).unwrap();
    let json = core::str::from_utf8(json_bytes).unwrap();
    assert!(json.contains("\"CUBICSPLINE\""));
    assert!(json.contains("\"STEP\""));
    assert!(json.contains("\"weights\""));
    assert!(json.contains("\"inverseBindMatrices\""));
}

#[test]
fn add_child_rejects_self_parenting_and_cycles_and_finish_validates_roots() {
    let mut b = GltfBuilder::new();
    let n0 = b.add_node(Node::default()).unwrap();
    let n1 = b.add_node(Node::default()).unwrap();
    let n2 = b.add_node(Node::default()).unwrap();

    // Self-parenting rejected.
    assert_eq!(b.add_child(n0, n0), Err(GltfError::CyclicHierarchy));

    // Valid chain n0 -> n1 -> n2.
    b.add_child(n0, n1).unwrap();
    b.add_child(n1, n2).unwrap();

    // Closing cycle n2 -> n0 rejected.
    assert_eq!(b.add_child(n2, n0), Err(GltfError::CyclicHierarchy));

    // Invalid root handle rejected by try_finish_glb and try_finish_split.
    let mut other = GltfBuilder::new();
    let _ = other.add_node(Node::default()).unwrap();
    let _ = other.add_node(Node::default()).unwrap();
    let _ = other.add_node(Node::default()).unwrap();
    let foreign = other.add_node(Node::default()).unwrap();
    assert!(matches!(
        b.try_finish_glb(&[foreign]),
        Err(formatkit_core::Error::InvalidField { .. })
    ));
}

#[test]
fn finish_split_omits_buffers_when_bin_is_empty() {
    let mut b = GltfBuilder::new();
    let root = b.add_node(Node::default()).unwrap();
    let split = b.finish_split(&[root], "empty.bin", "tex");
    assert!(split.bin.is_empty());
    assert!(!split.gltf_json.contains("\"buffers\""));
    assert!(!split.gltf_json.contains("\"byteLength\":0"));
}

#[test]
fn animation_rejects_foreign_times_and_mismatched_morph_weights() {
    let mut b1 = GltfBuilder::new();
    let mesh_no_morph = b1
        .add_mesh(Mesh {
            name: None,
            primitives: vec![sample_primitive(None)],
        })
        .unwrap();
    let node_no_morph = b1
        .add_node(Node {
            mesh: Some(mesh_no_morph),
            ..Node::default()
        })
        .unwrap();
    let times1 = b1.add_animation_times(&[0.0, 1.0]).unwrap();

    // Foreign TimesId from b2 whose accessor index 0 is NOT a times accessor in b1
    // (accessor 0 in b1 is POSITION!).
    let mut b2 = GltfBuilder::new();
    let foreign_times = b2.add_animation_times(&[0.0, 1.0]).unwrap();
    assert_eq!(foreign_times.index(), 0);
    assert!(matches!(
        b1.add_animation(Animation {
            name: None,
            channels: vec![AnimationChannel {
                node: node_no_morph,
                times: foreign_times,
                interpolation: Interpolation::Linear,
                target: AnimationTarget::Translation(vec![[0.0; 3], [1.0; 3]]),
            }],
        }),
        Err(GltfError::InvalidHandle { kind: "times", .. })
    ));

    // Weights channel on node with no morph targets rejected.
    assert!(matches!(
        b1.add_animation(Animation {
            name: None,
            channels: vec![AnimationChannel {
                node: node_no_morph,
                times: times1,
                interpolation: Interpolation::Linear,
                target: AnimationTarget::Weights(vec![0.0, 1.0]),
            }],
        }),
        Err(GltfError::AttributeLength {
            attribute: "weights",
            expected: 0,
            actual: 2,
        })
    ));

    // Weights channel on node with 2 morph targets requires 2 * 2 = 4 weights.
    let mut prim = sample_primitive(None);
    prim.morph_targets = vec![
        MorphTarget {
            positions: Some(vec![[0.0, 0.1, 0.0]; 3]),
            normals: None,
        },
        MorphTarget {
            positions: Some(vec![[0.0, 0.2, 0.0]; 3]),
            normals: None,
        },
    ];
    let mesh_2morph = b1
        .add_mesh(Mesh {
            name: None,
            primitives: vec![prim],
        })
        .unwrap();
    let node_2morph = b1
        .add_node(Node {
            mesh: Some(mesh_2morph),
            ..Node::default()
        })
        .unwrap();
    assert!(matches!(
        b1.add_animation(Animation {
            name: None,
            channels: vec![AnimationChannel {
                node: node_2morph,
                times: times1,
                interpolation: Interpolation::Linear,
                target: AnimationTarget::Weights(vec![0.0, 1.0]),
            }],
        }),
        Err(GltfError::AttributeLength {
            attribute: "weights",
            expected: 4,
            actual: 2,
        })
    ));
    b1.add_animation(Animation {
        name: None,
        channels: vec![AnimationChannel {
            node: node_2morph,
            times: times1,
            interpolation: Interpolation::Linear,
            target: AnimationTarget::Weights(vec![0.0, 0.5, 1.0, 0.25]),
        }],
    })
    .unwrap();
}
