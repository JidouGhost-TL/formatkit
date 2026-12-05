use crate::prelude::*;

use super::{f, GltfBuilder, GltfError, ImageId, ImageRecord, MaterialId, SamplerId, TextureId};
use crate::json::Json;
#[cfg(feature = "png")]
use formatkit_core::Image;
#[cfg(feature = "png")]
use formatkit_image::png::{encode_png_rgba, PngEncodeOptions};

/// glTF 2.0 magnification filter (`sampler.magFilter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum MagFilter {
    /// Nearest-neighbor texel sampling (`9728`).
    Nearest = 9728,
    /// Bilinear texel filtering (`9729`).
    Linear = 9729,
}

/// glTF 2.0 minification filter (`sampler.minFilter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum MinFilter {
    /// Nearest-neighbor texel sampling (`9728`).
    Nearest = 9728,
    /// Bilinear texel filtering (`9729`).
    Linear = 9729,
    /// Nearest texel from nearest mip level (`9984`).
    NearestMipmapNearest = 9984,
    /// Linear texel from nearest mip level (`9985`).
    LinearMipmapNearest = 9985,
    /// Nearest texel, linear between mip levels (`9986`).
    NearestMipmapLinear = 9986,
    /// Trilinear filtering (`9987`).
    LinearMipmapLinear = 9987,
}

/// glTF 2.0 texture wrap mode (`sampler.wrapS` / `sampler.wrapT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u32)]
pub enum WrapMode {
    /// Clamp coordinates to edge (`33071`).
    ClampToEdge = 33071,
    /// Mirrored repeat (`33648`).
    MirroredRepeat = 33648,
    /// Standard repeat (`10497`, glTF default).
    #[default]
    Repeat = 10497,
}

/// Texture sampler parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sampler {
    /// Optional magnification filter.
    pub mag_filter: Option<MagFilter>,
    /// Optional minification filter.
    pub min_filter: Option<MinFilter>,
    /// Horizontal wrap mode (`wrapS`).
    pub wrap_s: WrapMode,
    /// Vertical wrap mode (`wrapT`).
    pub wrap_t: WrapMode,
}

impl Sampler {
    /// Nearest-neighbor sampler with repeat wrapping on both axes.
    pub const NEAREST: Self = Self {
        mag_filter: Some(MagFilter::Nearest),
        min_filter: Some(MinFilter::Nearest),
        wrap_s: WrapMode::Repeat,
        wrap_t: WrapMode::Repeat,
    };

    /// Bilinear sampler with repeat wrapping on both axes.
    pub const LINEAR: Self = Self {
        mag_filter: Some(MagFilter::Linear),
        min_filter: Some(MinFilter::Linear),
        wrap_s: WrapMode::Repeat,
        wrap_t: WrapMode::Repeat,
    };
}

/// Alpha rendering behavior of a glTF 2.0 material.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum AlphaMode {
    /// Fully opaque (`"OPAQUE"`).
    #[default]
    Opaque,
    /// Alpha-tested cutout (`"MASK"`) with an explicit finite `cutoff`.
    Mask {
        /// Alpha threshold (glTF default is `0.5`).
        cutoff: f32,
    },
    /// Alpha-blended translucency (`"BLEND"`).
    Blend,
}

/// Declarative PBR metallic-roughness material specification.
#[derive(Debug, Clone, PartialEq)]
pub struct Material {
    /// Optional material name.
    pub name: Option<String>,
    /// Base color RGBA multiplier (`[1.0, 1.0, 1.0, 1.0]` by default).
    pub base_color_factor: [f32; 4],
    /// Optional base color texture handle.
    pub base_color_texture: Option<TextureId>,
    /// Metallic factor (`0.0` by default).
    pub metallic_factor: f32,
    /// Roughness factor (`1.0` by default).
    pub roughness_factor: f32,
    /// Alpha rendering mode (`AlphaMode::Opaque` by default).
    pub alpha_mode: AlphaMode,
    /// Disable back-face culling when `true`.
    pub double_sided: bool,
    /// Emit `KHR_materials_unlit` when `true`.
    pub unlit: bool,
}

impl Default for Material {
    fn default() -> Self {
        Self {
            name: None,
            base_color_factor: [1.0, 1.0, 1.0, 1.0],
            base_color_texture: None,
            metallic_factor: 0.0,
            roughness_factor: 1.0,
            alpha_mode: AlphaMode::Opaque,
            double_sided: false,
            unlit: false,
        }
    }
}

impl GltfBuilder {
    /// Add a texture sampler and return its typed [`SamplerId`].
    pub fn add_sampler(&mut self, sampler: Sampler) -> SamplerId {
        let mut fields = Vec::new();
        if let Some(mag) = sampler.mag_filter {
            fields.push(("magFilter", Json::UInt(u64::from(mag as u32))));
        }
        if let Some(min) = sampler.min_filter {
            fields.push(("minFilter", Json::UInt(u64::from(min as u32))));
        }
        fields.push(("wrapS", Json::UInt(u64::from(sampler.wrap_s as u32))));
        fields.push(("wrapT", Json::UInt(u64::from(sampler.wrap_t as u32))));
        self.samplers.push(Json::Obj(fields));
        SamplerId(self.samplers.len() - 1)
    }

    /// Stage pre-encoded image bytes (such as PNG or JPEG) and return its
    /// [`ImageId`].
    ///
    /// Embedded bytes are kept separate from the geometry buffer until
    /// [`GltfBuilder::try_finish_glb`] (which appends them to the GLB binary
    /// chunk) or [`GltfBuilder::finish_split`] (which emits them as external
    /// texture files without writing dead bytes into `.bin`).
    pub fn add_encoded_image(&mut self, mime_type: &str, bytes: Vec<u8>) -> ImageId {
        self.image_records.push(ImageRecord::Embedded {
            mime_type: mime_type.to_string(),
            bytes,
        });
        ImageId(self.image_records.len() - 1)
    }

    /// Reference an external image by URI (without embedding bytes) and return
    /// its [`ImageId`].
    pub fn add_external_image(&mut self, uri: &str, mime_type: Option<&str>) -> ImageId {
        self.image_records.push(ImageRecord::External {
            uri: uri.to_string(),
            mime_type: mime_type.map(ToString::to_string),
        });
        ImageId(self.image_records.len() - 1)
    }

    /// Encode an RGBA8 [`Image`] as PNG using [`encode_png_rgba`] and stage it
    /// as an embedded image, returning its [`ImageId`].
    #[cfg(feature = "png")]
    pub fn add_png_image(
        &mut self,
        image: &Image,
        options: PngEncodeOptions,
        max_bytes: usize,
    ) -> Result<ImageId, GltfError> {
        let png = encode_png_rgba(image, options, max_bytes)
            .map_err(|err| GltfError::ImageEncode(err.to_string()))?;
        Ok(self.add_encoded_image("image/png", png))
    }

    /// Add a texture referencing `source` and optional `sampler`, returning its
    /// typed [`TextureId`].
    pub fn add_texture(
        &mut self,
        source: ImageId,
        sampler: Option<SamplerId>,
    ) -> Result<TextureId, GltfError> {
        if source.0 >= self.image_records.len() {
            return Err(GltfError::InvalidHandle {
                kind: "image",
                index: source.0,
            });
        }
        if let Some(s) = sampler {
            if s.0 >= self.samplers.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "sampler",
                    index: s.0,
                });
            }
        }
        let mut fields = Vec::new();
        if let Some(s) = sampler {
            fields.push(("sampler", Json::UInt(s.0 as u64)));
        }
        fields.push(("source", Json::UInt(source.0 as u64)));
        self.textures.push(Json::Obj(fields));
        Ok(TextureId(self.textures.len() - 1))
    }

    /// Add a checked PBR metallic-roughness material and return its typed
    /// [`MaterialId`].
    pub fn add_material(&mut self, material: Material) -> Result<MaterialId, GltfError> {
        if let Some(tex) = material.base_color_texture {
            if tex.0 >= self.textures.len() {
                return Err(GltfError::InvalidHandle {
                    kind: "texture",
                    index: tex.0,
                });
            }
        }
        if material.base_color_factor.iter().any(|c| !c.is_finite()) {
            return Err(GltfError::NonFinite("material baseColorFactor"));
        }
        if !material.metallic_factor.is_finite() {
            return Err(GltfError::NonFinite("material metallicFactor"));
        }
        if !material.roughness_factor.is_finite() {
            return Err(GltfError::NonFinite("material roughnessFactor"));
        }
        if let AlphaMode::Mask { cutoff } = material.alpha_mode {
            if !cutoff.is_finite() {
                return Err(GltfError::NonFinite("material alphaCutoff"));
            }
        }

        if material.unlit {
            self.uses_unlit = true;
        }

        let mut pbr_fields = Vec::new();
        if let Some(tex) = material.base_color_texture {
            pbr_fields.push((
                "baseColorTexture",
                Json::Obj(vec![("index", Json::UInt(tex.0 as u64))]),
            ));
        }
        pbr_fields.push((
            "baseColorFactor",
            Json::Arr(material.base_color_factor.into_iter().map(f).collect()),
        ));
        pbr_fields.push(("metallicFactor", f(material.metallic_factor)));
        pbr_fields.push(("roughnessFactor", f(material.roughness_factor)));

        let mut fields = Vec::new();
        if let Some(name) = material.name {
            fields.push(("name", Json::Str(name)));
        }
        fields.push(("pbrMetallicRoughness", Json::Obj(pbr_fields)));
        match material.alpha_mode {
            AlphaMode::Opaque => {}
            AlphaMode::Mask { cutoff } => {
                fields.push(("alphaMode", Json::Str("MASK".to_string())));
                fields.push(("alphaCutoff", f(cutoff)));
            }
            AlphaMode::Blend => {
                fields.push(("alphaMode", Json::Str("BLEND".to_string())));
            }
        }
        if material.double_sided {
            fields.push(("doubleSided", Json::Bool(true)));
        }
        if material.unlit {
            fields.push((
                "extensions",
                Json::Obj(vec![("KHR_materials_unlit", Json::Obj(Vec::new()))]),
            ));
        }
        self.materials.push(Json::Obj(fields));
        Ok(MaterialId(self.materials.len() - 1))
    }
}
