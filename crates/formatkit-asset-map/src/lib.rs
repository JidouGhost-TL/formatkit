//! Canonical `formatkit.asset-map.v1` declarative asset-map schema and structural validator.
//!
//! Provides a `no_std + alloc`, zero-`unsafe` representation of the
//! `formatkit.asset-map.v1` document format shared across flat-ROM,
//! filesystem-disc, and filesystem-ROM asset-map producers and consumers.
//!
//! ## Features
//! - `std` (default): enables `std` support on dependencies.
//! - `serde`: derives `serde::Serialize` and `serde::Deserialize` on schema types.
//! - `json`: implies `serde` and adds [`FormatkitAssetMapV1::from_json`] /
//!   [`FormatkitAssetMapV1::to_json`] helpers.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod batch;
pub mod collision;

pub use batch::{
    BatchReplacePolicy, BatchValidationError, PlacementPolicy, ReplaceBatchEntry, ReplaceBatchV1,
    REPLACE_BATCH_SCHEMA_V1,
};
pub use collision::{
    analyze_write_plan, check_write_collisions, plan_non_overlapping_writes, CollisionError,
    CollisionPlan, OverlapPolicy, WriteCollision, WriteKind, WriteRegion,
};

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
#[cfg(feature = "json")]
use alloc::string::ToString;
use alloc::vec::Vec;
use formatkit_core::{Endian, Error, Result};

/// Canonical schema identifier for `formatkit.asset-map.v1` documents.
pub const FORMATKIT_ASSET_MAP_SCHEMA: &str = "formatkit.asset-map.v1";

/// Canonical integer schema version for `formatkit.asset-map.v1`.
pub const FORMATKIT_ASSET_MAP_VERSION: u32 = 1;

/// Maximum accepted JSON byte length when parsing an asset-map document (64 MiB).
pub const MAX_MAP_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of asset entries accepted in one document.
pub const MAX_ENTRIES: usize = 65_536;

fn malformed(msg: impl Into<String>) -> Error {
    Error::Malformed(msg.into())
}

fn check_sha256(field: &str, value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed(format!("{field} must be 64 hexadecimal digits")));
    }
    Ok(())
}

/// Carrier media kind per `formatkit.asset-map.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum FormatkitMediaKind {
    /// Monolithic flat ROM image addressed by byte offset.
    FlatRom,
    /// Optical/filesystem disc image addressed by path and/or LBA.
    FilesystemDisc,
    /// Filesystem-backed ROM carrier addressed by path and/or offset.
    FilesystemRom,
}

impl FormatkitMediaKind {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FlatRom => "flat-rom",
            Self::FilesystemDisc => "filesystem-disc",
            Self::FilesystemRom => "filesystem-rom",
        }
    }
}

/// Content-addressed fingerprint of the source carrier.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitFingerprint {
    /// Lowercase SHA-256 hex digest of a flat ROM carrier.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub rom_sha256: Option<String>,
    /// Lowercase SHA-256 hex digest of a filesystem primary volume descriptor.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub pvd_sha256: Option<String>,
    /// Lowercase SHA-256 hex digest of a carrier's main executable.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub main_exe_sha256: Option<String>,
}

/// Carrier media metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitMedia {
    /// Carrier geometry/addressing model.
    pub kind: FormatkitMediaKind,
    /// Content-addressed carrier digests.
    pub fingerprint: FormatkitFingerprint,
    /// Total carrier byte length, if known.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub total_bytes: Option<u64>,
    /// Total file count on filesystem carriers, if known.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub file_count: Option<u64>,
}

/// Classification state for a single asset-map entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum FormatkitStatus {
    /// Identified by an explicit container or signature.
    Identified,
    /// Headerless or compound entry explicitly mapped via [`FormatkitMapping`].
    Mapped,
    /// Known opaque region (script, collision, padding, bytecode, etc.).
    Opaque,
    /// Unclassified byte region.
    Unknown,
}

impl FormatkitStatus {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identified => "identified",
            Self::Mapped => "mapped",
            Self::Opaque => "opaque",
            Self::Unknown => "unknown",
        }
    }
}

/// Declarative mapping kind per `formatkit.asset-map.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum MappingKind {
    /// Headerless raw pixel/tile/palette image data.
    RawImage,
    /// Headerless raw PCM/ADPCM audio data.
    RawAudio,
    /// Compressed stream wrapping an inner asset payload.
    Compressed,
    /// Table or resource indexed through an executable or external pointer table.
    ExeIndexed,
    /// Asset paired with or overridden by companion resources.
    Companion,
    /// Declarative binary schema (`formatkit.schema/1`) entry.
    Schema,
    /// Intentionally opaque data region.
    Opaque,
}

impl MappingKind {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawImage => "raw-image",
            Self::RawAudio => "raw-audio",
            Self::Compressed => "compressed",
            Self::ExeIndexed => "exe-indexed",
            Self::Companion => "companion",
            Self::Schema => "schema",
            Self::Opaque => "opaque",
        }
    }
}

/// Opaque data classification per `formatkit.asset-map.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum FormatkitOpaqueClass {
    /// Event or dialog bytecode/script.
    Script,
    /// Physics or map collision geometry.
    Collision,
    /// Unparsed lookup or data table.
    Table,
    /// Alignment or free-space padding.
    Padding,
    /// Executable machine or VM bytecode.
    Bytecode,
    /// Other unclassified opaque data.
    Other,
}

impl FormatkitOpaqueClass {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::Collision => "collision",
            Self::Table => "table",
            Self::Padding => "padding",
            Self::Bytecode => "bytecode",
            Self::Other => "other",
        }
    }
}

/// A single non-empty string or a non-empty list of non-empty strings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(untagged)
)]
pub enum StringOrVec {
    /// Single string reference.
    One(String),
    /// Ordered list of string references.
    Many(Vec<String>),
}

impl StringOrVec {
    /// Construct from a vector of strings, returning `None` if empty.
    #[must_use]
    pub fn from_vec(mut items: Vec<String>) -> Option<Self> {
        match items.len() {
            0 => None,
            1 => Some(Self::One(items.pop().expect("len is 1"))),
            _ => Some(Self::Many(items)),
        }
    }

    /// Return the first string value, if any.
    #[must_use]
    pub fn first(&self) -> Option<&str> {
        match self {
            Self::One(s) => Some(s.as_str()),
            Self::Many(v) => v.first().map(String::as_str),
        }
    }

    /// Borrow all contained strings as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::One(s) => core::slice::from_ref(s),
            Self::Many(v) => v.as_slice(),
        }
    }

    /// Collect borrowed string slices into a vector.
    #[must_use]
    pub fn as_vec(&self) -> Vec<&str> {
        self.as_slice().iter().map(String::as_str).collect()
    }

    fn check(&self, field: &str) -> Result<()> {
        match self {
            Self::One(s) => {
                if s.is_empty() {
                    return Err(malformed(format!("{field} must not be empty")));
                }
            }
            Self::Many(v) => {
                if v.is_empty() {
                    return Err(malformed(format!("{field} must not be an empty array")));
                }
                if v.iter().any(String::is_empty) {
                    return Err(malformed(format!("{field} must not contain empty strings")));
                }
            }
        }
        Ok(())
    }
}

/// Neutral JSON-compatible value tree for `shared` and `mapping.params`.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(untagged)
)]
pub enum AssetMapValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Unsigned 64-bit integer.
    UInt(u64),
    /// Signed 64-bit integer.
    Int(i64),
    /// IEEE-754 floating-point scalar.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Ordered array of values.
    Array(Vec<AssetMapValue>),
    /// Key-ordered object map.
    Object(BTreeMap<String, AssetMapValue>),
}

impl AssetMapValue {
    /// Convert this value into a `serde_json::Value`.
    #[cfg(feature = "json")]
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::UInt(u) => serde_json::Value::Number((*u).into()),
            Self::Int(i) => serde_json::Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::String(s) => serde_json::Value::String(s.clone()),
            Self::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_json).collect())
            }
            Self::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), v.to_json());
                }
                serde_json::Value::Object(out)
            }
        }
    }

    /// Convert a `serde_json::Value` into an [`AssetMapValue`].
    #[cfg(feature = "json")]
    #[must_use]
    pub fn from_json(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Self::UInt(u)
                } else if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(f) = n.as_f64() {
                    Self::Float(f)
                } else {
                    Self::Null
                }
            }
            serde_json::Value::String(s) => Self::String(s.clone()),
            serde_json::Value::Array(items) => {
                Self::Array(items.iter().map(Self::from_json).collect())
            }
            serde_json::Value::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), Self::from_json(v));
                }
                Self::Object(out)
            }
        }
    }
}

/// Declared free-space region available for relocated assets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitFreeSpace {
    /// Start byte offset in the carrier.
    pub offset: u64,
    /// Byte length of the free region.
    pub size: u64,
    /// Optional bank index for banked ROM architectures.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub bank: Option<u64>,
    /// Optional human-readable provenance note.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub note: Option<String>,
}

/// Byte order for a structured pointer/offset reference (`"le"` or `"be"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum FormatkitEndian {
    /// Little-endian byte order (`"le"`).
    Le,
    /// Big-endian byte order (`"be"`).
    Be,
}

impl FormatkitEndian {
    /// Convert into [`formatkit_core::Endian`].
    #[must_use]
    pub const fn to_core(self) -> Endian {
        match self {
            Self::Le => Endian::Little,
            Self::Be => Endian::Big,
        }
    }

    /// Construct from [`formatkit_core::Endian`].
    #[must_use]
    pub const fn from_core(endian: Endian) -> Self {
        match endian {
            Endian::Little => Self::Le,
            Endian::Big => Self::Be,
        }
    }
}

/// Structured pointer/offset reference descriptor for relocation patching.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitReference {
    /// Byte offset where the pointer/reference is stored.
    pub at: u64,
    /// Stored reference width in bytes (`>= 1`).
    pub width: u32,
    /// Stored byte order.
    pub endian: FormatkitEndian,
    /// Addressing form identifier (e.g. `"linear"`, `"far"`, `"lba"`).
    pub form: String,
    /// Optional signed bit-shift applied when converting between stored value and offset.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub shift: Option<i64>,
    /// Optional signed additive bias applied when converting between stored value and offset.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub add: Option<i64>,
    /// Optional target bank index.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub bank: Option<u64>,
    /// Optional human-readable note.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub note: Option<String>,
}

/// Declarative mapping object for a mapped, paired, schema, or opaque entry.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitMapping {
    /// Mapping archetype.
    pub kind: MappingKind,
    /// Reference to a `formatkit.schema/1` definition (e.g. `"shared.schemas.<name>"` or relative schema path) when `kind == MappingKind::Schema`.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub schema_ref: Option<String>,
    /// Arbitrary format-specific parameters.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub params: Option<BTreeMap<String, AssetMapValue>>,
    /// Primary paired entry identifier(s).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub paired_with: Option<StringOrVec>,
    /// Named companion relations (e.g. `"palette"`, `"tiles"`, `"charmap"`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    pub relations: BTreeMap<String, StringOrVec>,
    /// Inner format or codec-target identifier.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub inner_format: Option<String>,
    /// Optional compression or container codec identifier.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub codec: Option<String>,
    /// Classification when `kind == MappingKind::Opaque`.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub opaque_class: Option<FormatkitOpaqueClass>,
    /// Provenance/evidence note explaining how the mapping was established.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub evidence: Option<String>,
    /// Optional free-form notes about the mapping.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub notes: Option<String>,
}

/// Single asset entry inside [`FormatkitAssetMapV1`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitEntry {
    /// Unique stable entry identifier.
    pub id: String,
    /// Canonical filesystem path, if applicable.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub path: Option<String>,
    /// Byte offset in a flat carrier, if applicable.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub offset: Option<u64>,
    /// Logical block address on disc media, if applicable.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub lba: Option<u64>,
    /// Stored byte size of the entry.
    pub size: u64,
    /// Optional reserved in-place capacity for replacement.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub reserved_capacity: Option<u64>,
    /// Optional 64-hex-digit SHA-256 digest of the original entry bytes.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub sha256: Option<String>,
    /// Classification state.
    pub status: FormatkitStatus,
    /// Optional neutral format identifier.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub format_id: Option<String>,
    /// Optional Shannon entropy in bits per byte (`0.0..=8.0`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub entropy: Option<f64>,
    /// Optional code cross-reference labels.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub code_refs: Option<Vec<String>>,
    /// Structured pointer/offset references targeting this entry.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub references: Vec<FormatkitReference>,
    /// Optional declarative mapping metadata.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub mapping: Option<FormatkitMapping>,
    /// Optional verification status flag.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub verified: Option<bool>,
}

impl FormatkitEntry {
    /// Return `path` when present, otherwise fall back to `id`.
    #[must_use]
    pub fn canonical_path(&self) -> &str {
        self.path.as_deref().unwrap_or(&self.id)
    }
}

/// Top-level `formatkit.asset-map.v1` declarative asset-map document.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FormatkitAssetMapV1 {
    /// Schema identifier (`"formatkit.asset-map.v1"`).
    pub schema: String,
    /// Schema version integer (`1`).
    pub schema_version: u32,
    /// Originating toolkit identifier (non-empty).
    pub kit: String,
    /// Carrier media descriptor and fingerprint.
    pub media: FormatkitMedia,
    /// Declared free-space regions for relocation.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub free_space: Vec<FormatkitFreeSpace>,
    /// Shared document-wide resources (charmaps, palettes, screens, etc.).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub shared: Option<BTreeMap<String, AssetMapValue>>,
    /// Ordered list of asset entries.
    pub entries: Vec<FormatkitEntry>,
}

impl FormatkitAssetMapV1 {
    /// Parse and structurally validate a `formatkit.asset-map.v1` JSON byte slice.
    #[cfg(feature = "json")]
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MAP_BYTES {
            return Err(Error::ResourceLimit {
                resource: "asset map json bytes",
                requested: bytes.len() as u64,
                limit: MAX_MAP_BYTES as u64,
            });
        }
        let doc: Self = serde_json::from_slice(bytes).map_err(|e| malformed(e.to_string()))?;
        doc.check_structure()?;
        Ok(doc)
    }

    /// Serialize this document as pretty-printed JSON terminated with a newline.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(self).map_err(|e| malformed(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }

    /// Validate structural invariants of this `formatkit.asset-map.v1` document.
    pub fn check_structure(&self) -> Result<()> {
        if self.schema != FORMATKIT_ASSET_MAP_SCHEMA {
            return Err(malformed(format!("unsupported schema {:?}", self.schema)));
        }
        if self.schema_version != FORMATKIT_ASSET_MAP_VERSION {
            return Err(malformed(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.kit.is_empty() {
            return Err(malformed("kit must not be empty"));
        }
        if let Some(sha) = &self.media.fingerprint.rom_sha256 {
            check_sha256("media.fingerprint.rom_sha256", sha)?;
        }
        if let Some(sha) = &self.media.fingerprint.pvd_sha256 {
            check_sha256("media.fingerprint.pvd_sha256", sha)?;
        }
        if let Some(sha) = &self.media.fingerprint.main_exe_sha256 {
            check_sha256("media.fingerprint.main_exe_sha256", sha)?;
        }
        if self.free_space.len() > MAX_ENTRIES {
            return Err(Error::ResourceLimit {
                resource: "asset map free_space regions",
                requested: self.free_space.len() as u64,
                limit: MAX_ENTRIES as u64,
            });
        }
        for (idx, fs) in self.free_space.iter().enumerate() {
            let end = fs
                .offset
                .checked_add(fs.size)
                .ok_or_else(|| malformed(format!("free_space[{idx}] offset + size overflow")))?;
            if let Some(total) = self.media.total_bytes {
                if end > total {
                    return Err(malformed(format!(
                        "free_space[{idx}] end {end} exceeds media.total_bytes {total}"
                    )));
                }
            }
        }
        if let Some(shared) = &self.shared {
            for key in ["schemas", "charmaps", "palettes"] {
                if let Some(val) = shared.get(key) {
                    if !matches!(val, AssetMapValue::Object(_)) {
                        return Err(malformed(format!("shared.{key} must be an object")));
                    }
                }
            }
            if let Some(screens) = shared.get("screens") {
                let valid_screens = match screens {
                    AssetMapValue::Object(_) => true,
                    AssetMapValue::Array(items) => {
                        items.iter().all(|v| matches!(v, AssetMapValue::Object(_)))
                    }
                    _ => false,
                };
                if !valid_screens {
                    return Err(malformed(
                        "shared.screens must be an object or an array of objects",
                    ));
                }
            }
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(Error::ResourceLimit {
                resource: "asset map entries",
                requested: self.entries.len() as u64,
                limit: MAX_ENTRIES as u64,
            });
        }

        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            if entry.id.is_empty() {
                return Err(malformed("entry id must not be empty"));
            }
            if !ids.insert(entry.id.as_str()) {
                return Err(malformed(format!("duplicate entry id {:?}", entry.id)));
            }
            if let Some(offset) = entry.offset {
                offset.checked_add(entry.size).ok_or_else(|| {
                    malformed(format!("entry {} offset + size overflow", entry.id))
                })?;
                if let Some(cap) = entry.reserved_capacity {
                    offset.checked_add(cap).ok_or_else(|| {
                        malformed(format!(
                            "entry {} offset + reserved_capacity overflow",
                            entry.id
                        ))
                    })?;
                }
            }
            if let Some(sha) = &entry.sha256 {
                check_sha256(&format!("entry {} sha256", entry.id), sha)?;
            }
            if let Some(h) = entry.entropy {
                if !h.is_finite() || !(0.0..=8.0).contains(&h) {
                    return Err(malformed(format!(
                        "entry {} entropy {} must be in 0.0..=8.0",
                        entry.id, h
                    )));
                }
            }
            for (idx, r) in entry.references.iter().enumerate() {
                if r.width < 1 {
                    return Err(malformed(format!(
                        "entry {} references[{idx}] width must be >= 1",
                        entry.id
                    )));
                }
                if r.form.is_empty() {
                    return Err(malformed(format!(
                        "entry {} references[{idx}] form must not be empty",
                        entry.id
                    )));
                }
                r.at.checked_add(u64::from(r.width)).ok_or_else(|| {
                    malformed(format!(
                        "entry {} references[{idx}] at + width overflow",
                        entry.id
                    ))
                })?;
            }
            if let Some(mapping) = &entry.mapping {
                if let Some(schema_ref) = &mapping.schema_ref {
                    if schema_ref.is_empty() {
                        return Err(malformed(format!(
                            "entry {} mapping.schema_ref must not be empty",
                            entry.id
                        )));
                    }
                }
                if let Some(paired) = &mapping.paired_with {
                    paired.check(&format!("entry {} mapping.paired_with", entry.id))?;
                }
                for (rel_key, rel_val) in &mapping.relations {
                    if rel_key.is_empty() {
                        return Err(malformed(format!(
                            "entry {} mapping.relations key must not be empty",
                            entry.id
                        )));
                    }
                    rel_val.check(&format!("entry {} mapping.relations.{rel_key}", entry.id))?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "json")]
impl core::str::FromStr for FormatkitAssetMapV1 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_json(s.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn minimal_doc() -> FormatkitAssetMapV1 {
        let mut relations = BTreeMap::new();
        relations.insert("palette".into(), StringOrVec::One("pal.main".into()));
        let mut params = BTreeMap::new();
        params.insert("stride".into(), AssetMapValue::UInt(16));
        params.insert("scale".into(), AssetMapValue::Float(1.5));

        FormatkitAssetMapV1 {
            schema: FORMATKIT_ASSET_MAP_SCHEMA.into(),
            schema_version: FORMATKIT_ASSET_MAP_VERSION,
            kit: "synthetic-kit".into(),
            media: FormatkitMedia {
                kind: FormatkitMediaKind::FilesystemRom,
                fingerprint: FormatkitFingerprint {
                    rom_sha256: Some("0".repeat(64)),
                    pvd_sha256: None,
                    main_exe_sha256: Some("a".repeat(64)),
                },
                total_bytes: Some(65536),
                file_count: Some(2),
            },
            free_space: vec![FormatkitFreeSpace {
                offset: 0x8000,
                size: 0x1000,
                bank: Some(1),
                note: Some("unused tail".into()),
            }],
            shared: Some({
                let mut m = BTreeMap::new();
                m.insert(
                    "tags".into(),
                    AssetMapValue::Array(vec![AssetMapValue::String("demo".into())]),
                );
                m
            }),
            entries: vec![
                FormatkitEntry {
                    id: "data.items".into(),
                    path: Some("/DATA/ITEMS.BIN".into()),
                    offset: Some(0x100),
                    lba: Some(12),
                    size: 128,
                    reserved_capacity: Some(256),
                    sha256: Some("b".repeat(64)),
                    status: FormatkitStatus::Mapped,
                    format_id: Some("synthetic.schema".into()),
                    entropy: Some(4.25),
                    code_refs: Some(vec!["0x1234".into()]),
                    references: vec![FormatkitReference {
                        at: 0x20,
                        width: 4,
                        endian: FormatkitEndian::Le,
                        form: "linear".into(),
                        shift: Some(-4),
                        add: Some(-16),
                        bank: Some(0),
                        note: Some("wide u32 ref and negative i64 shift".into()),
                    }],
                    mapping: Some(FormatkitMapping {
                        kind: MappingKind::Schema,
                        schema_ref: Some("shared.schemas.items".into()),
                        params: Some(params),
                        paired_with: Some(StringOrVec::Many(vec!["helper.a".into()])),
                        relations,
                        inner_format: Some("record-table".into()),
                        codec: None,
                        opaque_class: None,
                        evidence: Some("synthetic test".into()),
                        notes: None,
                    }),
                    verified: Some(true),
                },
                FormatkitEntry {
                    id: "opaque.script".into(),
                    path: None,
                    offset: None,
                    lba: None,
                    size: 64,
                    reserved_capacity: None,
                    sha256: None,
                    status: FormatkitStatus::Opaque,
                    format_id: None,
                    entropy: None,
                    code_refs: None,
                    references: Vec::new(),
                    mapping: Some(FormatkitMapping {
                        kind: MappingKind::Opaque,
                        schema_ref: None,
                        params: None,
                        paired_with: None,
                        relations: BTreeMap::new(),
                        inner_format: None,
                        codec: None,
                        opaque_class: Some(FormatkitOpaqueClass::Script),
                        evidence: None,
                        notes: None,
                    }),
                    verified: None,
                },
            ],
        }
    }

    #[test]
    fn check_structure_accepts_valid_doc_and_rejects_violations() {
        let valid = minimal_doc();
        valid.check_structure().expect("valid document");
        assert_eq!(valid.entries[0].canonical_path(), "/DATA/ITEMS.BIN");
        assert_eq!(valid.entries[1].canonical_path(), "opaque.script");
        assert_eq!(MappingKind::Schema.as_str(), "schema");
        assert_eq!(FormatkitMediaKind::FlatRom.as_str(), "flat-rom");
        assert_eq!(
            FormatkitMediaKind::FilesystemDisc.as_str(),
            "filesystem-disc"
        );
        assert_eq!(FormatkitMediaKind::FilesystemRom.as_str(), "filesystem-rom");

        // Reconciled types: u32 width > u8::MAX and i64 shift outside i32 range.
        let mut wide_ref = valid.clone();
        wide_ref.entries[0].references[0].width = 512;
        wide_ref.entries[0].references[0].shift = Some(i64::from(i32::MAX) + 1);
        wide_ref.check_structure().expect("wide u32 and i64 shift");

        // Bad schema name
        let mut bad_schema = valid.clone();
        bad_schema.schema = "wrong.schema".into();
        assert!(bad_schema.check_structure().is_err());

        // Bad schema_version
        let mut bad_ver = valid.clone();
        bad_ver.schema_version = 2;
        assert!(bad_ver.check_structure().is_err());

        // Empty kit
        let mut empty_kit = valid.clone();
        empty_kit.kit.clear();
        assert!(empty_kit.check_structure().is_err());

        // Bad fingerprint sha256
        let mut bad_fp = valid.clone();
        bad_fp.media.fingerprint.pvd_sha256 = Some("not-hex".into());
        assert!(bad_fp.check_structure().is_err());

        // Duplicate entry id
        let mut dup = valid.clone();
        dup.entries.push(valid.entries[1].clone());
        assert!(dup.check_structure().is_err());

        // Empty entry id
        let mut empty_id = valid.clone();
        empty_id.entries[0].id.clear();
        assert!(empty_id.check_structure().is_err());

        // Invalid entry entropy (> 8.0 and NaN)
        let mut bad_entropy = valid.clone();
        bad_entropy.entries[0].entropy = Some(8.5);
        assert!(bad_entropy.check_structure().is_err());
        bad_entropy.entries[0].entropy = Some(f64::NAN);
        assert!(bad_entropy.check_structure().is_err());

        // Invalid reference width == 0 or empty form
        let mut bad_ref_width = valid.clone();
        bad_ref_width.entries[0].references[0].width = 0;
        assert!(bad_ref_width.check_structure().is_err());

        let mut bad_ref_form = valid.clone();
        bad_ref_form.entries[0].references[0].form.clear();
        assert!(bad_ref_form.check_structure().is_err());

        // Empty paired_with / relation string
        let mut bad_paired = valid.clone();
        bad_paired.entries[0].mapping.as_mut().unwrap().paired_with =
            Some(StringOrVec::One(String::new()));
        assert!(bad_paired.check_structure().is_err());

        let mut bad_rel = valid.clone();
        bad_rel.entries[0]
            .mapping
            .as_mut()
            .unwrap()
            .relations
            .insert("bad".into(), StringOrVec::Many(vec![]));
        assert!(bad_rel.check_structure().is_err());

        // Empty schema_ref rejected
        let mut bad_schema_ref = valid.clone();
        bad_schema_ref.entries[0]
            .mapping
            .as_mut()
            .unwrap()
            .schema_ref = Some(String::new());
        assert!(bad_schema_ref.check_structure().is_err());

        // shared.schemas/charmaps/palettes must be objects; screens object or array of objects
        let mut good_shared = valid.clone();
        let sh = good_shared.shared.as_mut().unwrap();
        sh.insert("schemas".into(), AssetMapValue::Object(BTreeMap::new()));
        sh.insert("charmaps".into(), AssetMapValue::Object(BTreeMap::new()));
        sh.insert("palettes".into(), AssetMapValue::Object(BTreeMap::new()));
        sh.insert("screens".into(), AssetMapValue::Object(BTreeMap::new()));
        good_shared.check_structure().expect("shared objects valid");
        good_shared.shared.as_mut().unwrap().insert(
            "screens".into(),
            AssetMapValue::Array(vec![AssetMapValue::Object(BTreeMap::new())]),
        );
        good_shared
            .check_structure()
            .expect("shared screens array of objects valid");

        for key in ["schemas", "charmaps", "palettes"] {
            let mut bad_shared = valid.clone();
            bad_shared
                .shared
                .as_mut()
                .unwrap()
                .insert(key.into(), AssetMapValue::Array(vec![]));
            assert!(bad_shared.check_structure().is_err());
        }
        let mut bad_screens_scalar = valid.clone();
        bad_screens_scalar
            .shared
            .as_mut()
            .unwrap()
            .insert("screens".into(), AssetMapValue::UInt(1));
        assert!(bad_screens_scalar.check_structure().is_err());
        let mut bad_screens_arr = valid.clone();
        bad_screens_arr.shared.as_mut().unwrap().insert(
            "screens".into(),
            AssetMapValue::Array(vec![AssetMapValue::String("not-an-object".into())]),
        );
        assert!(bad_screens_arr.check_structure().is_err());

        // free_space overflow, bounds against total_bytes, and count cap
        let mut fs_overflow = valid.clone();
        fs_overflow.free_space[0].offset = u64::MAX - 4;
        fs_overflow.free_space[0].size = 16;
        assert!(fs_overflow.check_structure().is_err());

        let mut fs_oob = valid.clone();
        fs_oob.free_space[0].offset = 65500;
        fs_oob.free_space[0].size = 64;
        assert!(fs_oob.check_structure().is_err());

        let mut fs_too_many = valid.clone();
        fs_too_many.free_space = vec![
            FormatkitFreeSpace {
                offset: 0,
                size: 0,
                bank: None,
                note: None,
            };
            MAX_ENTRIES + 1
        ];
        assert!(matches!(
            fs_too_many.check_structure(),
            Err(Error::ResourceLimit { .. })
        ));

        // u64 overflow checks on entry.offset + size, entry.offset + reserved_capacity, ref.at + width
        let mut off_size_ov = valid.clone();
        off_size_ov.entries[0].offset = Some(u64::MAX - 10);
        off_size_ov.entries[0].size = 32;
        assert!(off_size_ov.check_structure().is_err());

        let mut off_cap_ov = valid.clone();
        off_cap_ov.entries[0].offset = Some(u64::MAX - 10);
        off_cap_ov.entries[0].size = 4;
        off_cap_ov.entries[0].reserved_capacity = Some(32);
        assert!(off_cap_ov.check_structure().is_err());

        let mut ref_ov = valid.clone();
        ref_ov.entries[0].references[0].at = u64::MAX - 1;
        ref_ov.entries[0].references[0].width = 4;
        assert!(ref_ov.check_structure().is_err());
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_round_trip_preserves_schema_kind_and_wide_references() {
        let mut doc = minimal_doc();
        doc.entries[0].references[0].width = 300;
        doc.entries[0].references[0].shift = Some(i64::from(i32::MIN) - 5);
        let bytes = doc.to_json().expect("serialize asset map");
        assert!(bytes.ends_with(b"\n"));
        let reparsed = FormatkitAssetMapV1::from_json(&bytes).expect("parse asset map");
        assert_eq!(reparsed, doc);
        let text = core::str::from_utf8(&bytes).expect("utf8 json");
        let via_str: FormatkitAssetMapV1 = text.parse().expect("FromStr parse");
        assert_eq!(via_str, doc);
        assert!(text.contains("\"kind\": \"schema\""));
        assert!(text.contains("\"schema_ref\": \"shared.schemas.items\""));
        assert!(text.contains("\"kind\": \"filesystem-rom\""));

        // AssetMapValue JSON round-trip
        let jval =
            serde_json::json!({"ok": true, "n": -7, "u": 42, "f": 1.25, "arr": [null, "hi"]});
        let mval = AssetMapValue::from_json(&jval);
        assert_eq!(mval.to_json(), jval);

        // Unknown field rejected by deny_unknown_fields (top-level and mapping)
        assert!(FormatkitAssetMapV1::from_json(br#"{"schema":"formatkit.asset-map.v1","schema_version":1,"kit":"k","media":{"kind":"flat-rom","fingerprint":{}},"entries":[],"bogus":1}"#).is_err());
        assert!(FormatkitAssetMapV1::from_json(br#"{"schema":"formatkit.asset-map.v1","schema_version":1,"kit":"k","media":{"kind":"flat-rom","fingerprint":{}},"entries":[{"id":"a","size":1,"status":"mapped","mapping":{"kind":"schema","unknown_field":true}}]}"#).is_err());
    }
}
