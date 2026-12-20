//! Declarative capability manifest contract (`formatkit.capabilities.v1`) with
//! deterministic JSON and Markdown renderers.
//!
//! Format-owning kits can describe their supported format families, tiers, and
//! five capability axes (`parse`, `decode`, `reproduce`, `edit`, `author`)
//! using a uniform schema without coupling to any host serializer.

use crate::catalog::{
    Confidence, DecoderRequirement, FormatCapabilities, FormatCatalog, FormatDescriptor,
};
use crate::collections::HashSet;
use crate::prelude::*;
use core::fmt::{self, Write as _};

/// Canonical schema identifier for [`CapabilitiesManifest`].
pub const CAPABILITIES_SCHEMA: &str = "formatkit.capabilities.v1";

/// Maturity tier for a declared format capability entry (`1..=3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CapabilityTier {
    /// Tier 1: core, byte-preserving, well-verified support.
    Tier1 = 1,
    /// Tier 2: functional support with bounded scope or partial axes.
    Tier2 = 2,
    /// Tier 3: experimental, read-only, or inspection-focused support.
    Tier3 = 3,
}

impl CapabilityTier {
    /// Numeric tier value (`1`, `2`, or `3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Construct a tier from its numeric level (`1..=3`).
    #[must_use]
    pub const fn from_u8(level: u8) -> Option<Self> {
        match level {
            1 => Some(Self::Tier1),
            2 => Some(Self::Tier2),
            3 => Some(Self::Tier3),
            _ => None,
        }
    }

    /// Short human-readable label (`"T1"`, `"T2"`, `"T3"`).
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Tier1 => "T1",
            Self::Tier2 => "T2",
            Self::Tier3 => "T3",
        }
    }

    /// Deterministically derive a maturity tier from [`FormatCapabilities`].
    ///
    /// - [`Self::Tier1`]: `parse`, `decode`, `round_trip`, and `corpus` are all
    ///   enabled and confidence is not [`Confidence::Ambiguous`].
    /// - [`Self::Tier2`]: `parse` and `decode` are enabled alongside at least
    ///   one mutation/verification axis (`edit`, `write`, `round_trip`,
    ///   `corpus`) or strong recognition confidence (`ExactMagic` /
    ///   `CorpusBacked`).
    /// - [`Self::Tier3`]: all remaining read-only, parse-only, structural, or
    ///   ambiguous descriptors.
    #[must_use]
    pub const fn from_format_capabilities(caps: FormatCapabilities) -> Self {
        if caps.parse
            && caps.decode
            && caps.round_trip
            && caps.corpus
            && !matches!(caps.confidence, Confidence::Ambiguous)
        {
            Self::Tier1
        } else if caps.parse
            && caps.decode
            && (caps.edit
                || caps.write
                || caps.round_trip
                || caps.corpus
                || matches!(
                    caps.confidence,
                    Confidence::ExactMagic | Confidence::CorpusBacked
                ))
        {
            Self::Tier2
        } else {
            Self::Tier3
        }
    }
}

impl fmt::Display for CapabilityTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_label())
    }
}

/// Five boolean capability axes for a format entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CapabilityAxes {
    /// Recognizes headers/structure and validates bounds without full decode.
    pub parse: bool,
    /// Decodes payload data into structured or neutral representations.
    pub decode: bool,
    /// Re-encodes or repacks existing inputs byte-for-byte or losslessly.
    pub reproduce: bool,
    /// Applies validated in-place or relayout edits to existing inputs.
    pub edit: bool,
    /// Creates new valid instances from scratch.
    pub author: bool,
}

impl CapabilityAxes {
    /// All capability axes disabled.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            parse: false,
            decode: false,
            reproduce: false,
            edit: false,
            author: false,
        }
    }

    /// All five capability axes enabled.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            parse: true,
            decode: true,
            reproduce: true,
            edit: true,
            author: true,
        }
    }

    /// Set [`Self::parse`].
    #[must_use]
    pub const fn with_parse(mut self, parse: bool) -> Self {
        self.parse = parse;
        self
    }

    /// Set [`Self::decode`].
    #[must_use]
    pub const fn with_decode(mut self, decode: bool) -> Self {
        self.decode = decode;
        self
    }

    /// Set [`Self::reproduce`].
    #[must_use]
    pub const fn with_reproduce(mut self, reproduce: bool) -> Self {
        self.reproduce = reproduce;
        self
    }

    /// Set [`Self::edit`].
    #[must_use]
    pub const fn with_edit(mut self, edit: bool) -> Self {
        self.edit = edit;
        self
    }

    /// Set [`Self::author`].
    #[must_use]
    pub const fn with_author(mut self, author: bool) -> Self {
        self.author = author;
        self
    }

    /// Number of enabled axes (`0..=5`).
    #[must_use]
    pub const fn enabled_count(self) -> usize {
        (self.parse as usize)
            + (self.decode as usize)
            + (self.reproduce as usize)
            + (self.edit as usize)
            + (self.author as usize)
    }

    /// Project a descriptor's [`FormatCapabilities`] onto the five manifest
    /// capability axes (`round_trip` maps to `reproduce`, `write` maps to
    /// `author`).
    #[must_use]
    pub const fn from_format_capabilities(caps: FormatCapabilities) -> Self {
        Self {
            parse: caps.parse,
            decode: caps.decode,
            reproduce: caps.round_trip,
            edit: caps.edit,
            author: caps.write,
        }
    }
}

impl From<FormatCapabilities> for CapabilityAxes {
    fn from(caps: FormatCapabilities) -> Self {
        Self::from_format_capabilities(caps)
    }
}

/// One format capability record inside a [`CapabilitiesManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEntry {
    /// Stable format identifier (for example `"demo.archive"`).
    pub id: String,
    /// Format family or category (for example `"archive"`, `"image"`, `"codec"`).
    pub family: String,
    /// Maturity tier (`1..=3`).
    pub tier: CapabilityTier,
    /// Supported capability axes.
    pub axes: CapabilityAxes,
    /// Concise single-line summary of the entry's scope.
    pub summary: String,
    /// Optional additional constraints or caveats.
    pub notes: Option<String>,
}

impl CapabilityEntry {
    /// Construct a capability entry without extra notes.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        family: impl Into<String>,
        tier: CapabilityTier,
        axes: CapabilityAxes,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            family: family.into(),
            tier,
            axes,
            summary: summary.into(),
            notes: None,
        }
    }

    /// Attach optional notes to this entry.
    #[must_use]
    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    /// Deterministically project a [`FormatDescriptor`] into a
    /// [`CapabilityEntry`].
    #[must_use]
    pub fn from_descriptor(desc: &FormatDescriptor) -> Self {
        let family = desc.category.label();
        let tier = CapabilityTier::from_format_capabilities(desc.capabilities);
        let axes = CapabilityAxes::from_format_capabilities(desc.capabilities);

        let mut summary = format!("{family} ({})", desc.capabilities.confidence.label());
        if let Some(decoder) = desc.decoder {
            let _ = write!(summary, "; decoder: {decoder}");
        }
        let mut wrote_ext = false;
        for ext in desc.extension_hints {
            let trimmed = ext.trim_start_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            if !wrote_ext {
                summary.push_str("; extensions: .");
                wrote_ext = true;
            } else {
                summary.push_str(", .");
            }
            summary.push_str(trimmed);
        }

        let mut notes = String::new();
        if desc.requirement != DecoderRequirement::None {
            let _ = write!(notes, "requirement: {}", desc.requirement.label());
        }
        if let Some(group) = desc.ambiguity_group {
            if !notes.is_empty() {
                notes.push_str("; ");
            }
            let _ = write!(notes, "ambiguity-group: {group}");
        }

        Self {
            id: desc.id.as_str().to_owned(),
            family: family.to_owned(),
            tier,
            axes,
            summary,
            notes: (!notes.is_empty()).then_some(notes),
        }
    }
}

impl From<&FormatDescriptor> for CapabilityEntry {
    fn from(desc: &FormatDescriptor) -> Self {
        Self::from_descriptor(desc)
    }
}

/// Validation or projection error for [`CapabilitiesManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityManifestError {
    /// Manifest `schema` does not equal [`CAPABILITIES_SCHEMA`].
    UnsupportedSchema(String),
    /// Manifest `kit` name is empty or whitespace-only.
    EmptyKit,
    /// Manifest `version` string is empty or whitespace-only.
    EmptyVersion,
    /// An entry has an empty or lexically invalid format ID.
    InvalidFormatId(String),
    /// An entry has an empty or whitespace-only family label.
    EmptyFamily(String),
    /// An entry has an empty or whitespace-only summary.
    EmptySummary(String),
    /// Two or more entries share the same format ID.
    DuplicateId(String),
}

impl fmt::Display for CapabilityManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema(schema) => {
                write!(
                    f,
                    "unsupported capability manifest schema {schema:?}; expected {CAPABILITIES_SCHEMA:?}"
                )
            }
            Self::EmptyKit => f.write_str("capability manifest kit must not be empty"),
            Self::EmptyVersion => f.write_str("capability manifest version must not be empty"),
            Self::InvalidFormatId(id) => {
                write!(f, "invalid capability manifest format id: {id:?}")
            }
            Self::EmptyFamily(id) => {
                write!(f, "capability manifest entry {id:?} has an empty family")
            }
            Self::EmptySummary(id) => {
                write!(f, "capability manifest entry {id:?} has an empty summary")
            }
            Self::DuplicateId(id) => {
                write!(f, "duplicate capability manifest format id: {id:?}")
            }
        }
    }
}

impl core::error::Error for CapabilityManifestError {}

/// Top-level capability manifest following [`CAPABILITIES_SCHEMA`].
///
/// # Examples
///
/// ```
/// use formatkit_catalog::{
///     CAPABILITIES_SCHEMA, CapabilitiesManifest, CapabilityAxes, CapabilityEntry, CapabilityTier,
/// };
///
/// let manifest = CapabilitiesManifest::new("demo-kit", "0.1.0").with_entry(
///     CapabilityEntry::new(
///         "demo.pack",
///         "archive",
///         CapabilityTier::Tier1,
///         CapabilityAxes::none().with_parse(true).with_decode(true).with_reproduce(true),
///         "Indexed binary archive",
///     ),
/// );
/// assert_eq!(manifest.schema, CAPABILITIES_SCHEMA);
/// let md = manifest.render_markdown();
/// assert!(md.contains("| `demo.pack` | archive | T1 |"));
/// let json = manifest.render_json();
/// assert!(json.contains("\"schema\":\"formatkit.capabilities.v1\""));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitiesManifest {
    /// Schema version string (defaults to [`CAPABILITIES_SCHEMA`]).
    pub schema: String,
    /// Name of the owning kit or product.
    pub kit: String,
    /// Semantic version of the owning kit or product.
    pub version: String,
    /// Ordered capability entries.
    pub entries: Vec<CapabilityEntry>,
}

impl CapabilitiesManifest {
    /// Create an empty manifest stamped with [`CAPABILITIES_SCHEMA`].
    #[must_use]
    pub fn new(kit: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            schema: CAPABILITIES_SCHEMA.to_owned(),
            kit: kit.into(),
            version: version.into(),
            entries: Vec::new(),
        }
    }

    /// Append a [`CapabilityEntry`] in builder style.
    #[must_use]
    pub fn with_entry(mut self, entry: CapabilityEntry) -> Self {
        self.entries.push(entry);
        self
    }

    /// Append a [`CapabilityEntry`] in place.
    pub fn push(&mut self, entry: CapabilityEntry) {
        self.entries.push(entry);
    }

    /// Validate manifest invariants (schema, non-empty kit/version, valid
    /// format IDs, non-empty family/summary, and unique entry IDs).
    pub fn validate(&self) -> Result<(), CapabilityManifestError> {
        if self.schema != CAPABILITIES_SCHEMA {
            return Err(CapabilityManifestError::UnsupportedSchema(
                self.schema.clone(),
            ));
        }
        if self.kit.trim().is_empty() {
            return Err(CapabilityManifestError::EmptyKit);
        }
        if self.version.trim().is_empty() {
            return Err(CapabilityManifestError::EmptyVersion);
        }
        let mut seen = HashSet::new();
        for entry in &self.entries {
            if !is_valid_format_id_str(&entry.id) {
                return Err(CapabilityManifestError::InvalidFormatId(entry.id.clone()));
            }
            if entry.family.trim().is_empty() {
                return Err(CapabilityManifestError::EmptyFamily(entry.id.clone()));
            }
            if entry.summary.trim().is_empty() {
                return Err(CapabilityManifestError::EmptySummary(entry.id.clone()));
            }
            if !seen.insert(entry.id.as_str()) {
                return Err(CapabilityManifestError::DuplicateId(entry.id.clone()));
            }
        }
        Ok(())
    }

    /// Project a slice of [`FormatDescriptor`] values into a deterministically
    /// sorted, validated [`CapabilitiesManifest`].
    ///
    /// Returns [`CapabilityManifestError::DuplicateId`] if two descriptors
    /// share the same format ID, or [`CapabilityManifestError::InvalidFormatId`]
    /// if a descriptor carries an invalid ID.
    pub fn from_descriptors(
        kit: impl Into<String>,
        version: impl Into<String>,
        descriptors: &[FormatDescriptor],
    ) -> Result<Self, CapabilityManifestError> {
        project_descriptors_to_manifest(kit, version, descriptors)
    }

    /// Project all descriptors of a validated [`FormatCatalog`] into a
    /// deterministically sorted, validated [`CapabilitiesManifest`].
    pub fn from_catalog(
        kit: impl Into<String>,
        version: impl Into<String>,
        catalog: &FormatCatalog,
    ) -> Result<Self, CapabilityManifestError> {
        project_catalog_to_manifest(kit, version, catalog)
    }

    /// Render this manifest as a deterministic GitHub-Flavored Markdown table.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# {} {} Capabilities", self.kit, self.version);
        let _ = writeln!(out);
        let _ = writeln!(out, "Schema: `{}`", self.schema);
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| ID | Family | Tier | Parse | Decode | Reproduce | Edit | Author | Summary |"
        );
        let _ = writeln!(
            out,
            "| --- | --- | --- | :---: | :---: | :---: | :---: | :---: | --- |"
        );
        for entry in &self.entries {
            let summary = escape_md_cell(&entry.summary);
            let family = escape_md_cell(&entry.family);
            let id = escape_md_cell(&entry.id);
            let _ = writeln!(
                out,
                "| `{id}` | {family} | {} | {} | {} | {} | {} | {} | {summary} |",
                entry.tier.short_label(),
                yes_no(entry.axes.parse),
                yes_no(entry.axes.decode),
                yes_no(entry.axes.reproduce),
                yes_no(entry.axes.edit),
                yes_no(entry.axes.author),
            );
        }
        out
    }

    /// Render this manifest as deterministic compact JSON matching
    /// [`CAPABILITIES_SCHEMA`].
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"schema\":");
        push_json_str(&mut out, &self.schema);
        out.push_str(",\"kit\":");
        push_json_str(&mut out, &self.kit);
        out.push_str(",\"version\":");
        push_json_str(&mut out, &self.version);
        out.push_str(",\"entries\":[");
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"id\":");
            push_json_str(&mut out, &entry.id);
            out.push_str(",\"family\":");
            push_json_str(&mut out, &entry.family);
            let _ = write!(out, ",\"tier\":{}", entry.tier.as_u8());
            let _ = write!(
                out,
                ",\"axes\":{{\"parse\":{},\"decode\":{},\"reproduce\":{},\"edit\":{},\"author\":{}}}",
                entry.axes.parse,
                entry.axes.decode,
                entry.axes.reproduce,
                entry.axes.edit,
                entry.axes.author,
            );
            out.push_str(",\"summary\":");
            push_json_str(&mut out, &entry.summary);
            if let Some(notes) = &entry.notes {
                out.push_str(",\"notes\":");
                push_json_str(&mut out, notes);
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

/// Deterministically project one [`FormatDescriptor`] into a
/// [`CapabilityEntry`].
///
/// # Examples
///
/// ```
/// use formatkit_catalog::{
///     project_descriptor_capability, CapabilityTier, Category, Confidence,
///     DecoderRequirement, FormatCapabilities, FormatDescriptor, FormatId, Probe,
/// };
///
/// const DESC: FormatDescriptor = FormatDescriptor {
///     id: FormatId::new("demo.pack"),
///     category: Category::Archive,
///     decoder: Some("demo-pack"),
///     precedence: 100,
///     probes: &[Probe::Magic { offset: 0, bytes: b"DMPK" }],
///     extension_hints: &["dpk"],
///     requirement: DecoderRequirement::None,
///     ambiguity_group: None,
///     capabilities: FormatCapabilities {
///         parse: true,
///         decode: true,
///         edit: true,
///         write: true,
///         round_trip: true,
///         corpus: true,
///         bindings: false,
///         confidence: Confidence::ExactMagic,
///     },
/// };
///
/// let entry = project_descriptor_capability(&DESC);
/// assert_eq!(entry.id, "demo.pack");
/// assert_eq!(entry.family, "archive");
/// assert_eq!(entry.tier, CapabilityTier::Tier1);
/// assert!(entry.axes.reproduce && entry.axes.author);
/// assert!(entry.summary.contains(".dpk"));
/// ```
#[must_use]
pub fn project_descriptor_capability(desc: &FormatDescriptor) -> CapabilityEntry {
    CapabilityEntry::from_descriptor(desc)
}

/// Deterministically project a slice of [`FormatDescriptor`] values into a
/// validated [`CapabilitiesManifest`] sorted by format ID.
///
/// Rejects duplicate format IDs, lexically invalid format IDs, and empty
/// `kit` or `version` strings. Any `Ok(manifest)` returned by this function
/// is guaranteed to pass [`CapabilitiesManifest::validate`].
///
/// # Examples
///
/// ```
/// use formatkit_catalog::{
///     project_descriptors_to_manifest, Category, Confidence, DecoderRequirement,
///     FormatCapabilities, FormatDescriptor, FormatId, Probe,
/// };
///
/// const SECOND: FormatDescriptor = FormatDescriptor {
///     id: FormatId::new("demo.z-blob"),
///     category: Category::Data,
///     decoder: None,
///     precedence: 50,
///     probes: &[Probe::Magic { offset: 0, bytes: b"ZBLB" }],
///     extension_hints: &["zbl"],
///     requirement: DecoderRequirement::None,
///     ambiguity_group: None,
///     capabilities: FormatCapabilities {
///         parse: true,
///         decode: false,
///         edit: false,
///         write: false,
///         round_trip: false,
///         corpus: false,
///         bindings: false,
///         confidence: Confidence::Structural,
///     },
/// };
///
/// const FIRST: FormatDescriptor = FormatDescriptor {
///     id: FormatId::new("demo.a-image"),
///     category: Category::Image,
///     decoder: Some("demo-img"),
///     precedence: 80,
///     probes: &[Probe::Magic { offset: 0, bytes: b"AIMG" }],
///     extension_hints: &["aim"],
///     requirement: DecoderRequirement::None,
///     ambiguity_group: None,
///     capabilities: FormatCapabilities {
///         parse: true,
///         decode: true,
///         edit: false,
///         write: false,
///         round_trip: false,
///         corpus: false,
///         bindings: false,
///         confidence: Confidence::ExactMagic,
///     },
/// };
///
/// let manifest = project_descriptors_to_manifest("demo-kit", "0.2.0", &[SECOND, FIRST])
///     .expect("valid projection");
/// assert!(manifest.validate().is_ok());
/// assert_eq!(manifest.entries[0].id, "demo.a-image");
/// assert_eq!(manifest.entries[1].id, "demo.z-blob");
/// ```
pub fn project_descriptors_to_manifest(
    kit: impl Into<String>,
    version: impl Into<String>,
    descriptors: &[FormatDescriptor],
) -> Result<CapabilitiesManifest, CapabilityManifestError> {
    let mut entries = Vec::with_capacity(descriptors.len());
    let mut seen = HashSet::new();
    for desc in descriptors {
        if !desc.id.is_valid() {
            return Err(CapabilityManifestError::InvalidFormatId(
                desc.id.as_str().to_owned(),
            ));
        }
        if !seen.insert(desc.id.as_str()) {
            return Err(CapabilityManifestError::DuplicateId(
                desc.id.as_str().to_owned(),
            ));
        }
        entries.push(project_descriptor_capability(desc));
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    let mut manifest = CapabilitiesManifest::new(kit, version);
    manifest.entries = entries;
    manifest.validate()?;
    Ok(manifest)
}

/// Deterministically project all descriptors of a [`FormatCatalog`] into a
/// validated [`CapabilitiesManifest`] sorted by format ID.
pub fn project_catalog_to_manifest(
    kit: impl Into<String>,
    version: impl Into<String>,
    catalog: &FormatCatalog,
) -> Result<CapabilitiesManifest, CapabilityManifestError> {
    project_descriptors_to_manifest(kit, version, catalog.descriptors())
}

fn is_valid_format_id_str(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut previous_was_separator = true;
    for &byte in bytes {
        let separator = byte == b'-' || byte == b'.';
        if separator {
            if previous_was_separator {
                return false;
            }
        } else if !(byte.is_ascii_lowercase() || byte.is_ascii_digit()) {
            return false;
        }
        previous_was_separator = separator;
    }
    !previous_was_separator
}

#[inline]
const fn yes_no(flag: bool) -> &'static str {
    if flag {
        "yes"
    } else {
        "no"
    }
}

fn escape_md_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_json_and_markdown_for_synthetic_manifest() {
        let manifest = CapabilitiesManifest::new("synthetic-kit", "1.2.3")
            .with_entry(
                CapabilityEntry::new(
                    "synth.archive",
                    "archive",
                    CapabilityTier::Tier1,
                    CapabilityAxes::all(),
                    "Flat table archive with \"quoted\" & piped | metadata",
                )
                .with_notes("Bounded extraction\nand repack"),
            )
            .with_entry(CapabilityEntry::new(
                "synth.stream",
                "codec",
                CapabilityTier::Tier3,
                CapabilityAxes::none().with_parse(true).with_decode(true),
                "Read-only bitstream",
            ));

        assert_eq!(manifest.schema, CAPABILITIES_SCHEMA);
        assert_eq!(CapabilityTier::from_u8(1), Some(CapabilityTier::Tier1));
        assert_eq!(CapabilityTier::from_u8(4), None);
        assert_eq!(manifest.entries[0].axes.enabled_count(), 5);
        assert_eq!(manifest.entries[1].axes.enabled_count(), 2);

        let md = manifest.render_markdown();
        assert!(md.contains("# synthetic-kit 1.2.3 Capabilities"));
        assert!(md.contains("Schema: `formatkit.capabilities.v1`"));
        assert!(md.contains("| `synth.archive` | archive | T1 | yes | yes | yes | yes | yes | Flat table archive with \"quoted\" & piped \\| metadata |"));
        assert!(md.contains(
            "| `synth.stream` | codec | T3 | yes | yes | no | no | no | Read-only bitstream |"
        ));

        let json_str = manifest.render_json();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["schema"], CAPABILITIES_SCHEMA);
        assert_eq!(parsed["kit"], "synthetic-kit");
        assert_eq!(parsed["version"], "1.2.3");
        assert_eq!(parsed["entries"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["entries"][0]["tier"], 1);
        assert_eq!(parsed["entries"][0]["axes"]["author"], true);
        assert_eq!(
            parsed["entries"][0]["notes"],
            "Bounded extraction\nand repack"
        );
        assert_eq!(parsed["entries"][1]["tier"], 3);
        assert_eq!(parsed["entries"][1]["axes"]["edit"], false);
        assert!(parsed["entries"][1].get("notes").is_none());
        assert!(manifest.validate().is_ok());
    }

    const SYNTH_ARCHIVE_DESC: FormatDescriptor = FormatDescriptor {
        id: crate::FormatId::new("synth.archive"),
        category: crate::Category::Archive,
        decoder: Some("synth-archive"),
        precedence: 100,
        probes: &[crate::Probe::Magic {
            offset: 0,
            bytes: b"SARC",
        }],
        extension_hints: &["sar", "pak"],
        requirement: DecoderRequirement::None,
        ambiguity_group: None,
        capabilities: FormatCapabilities {
            parse: true,
            decode: true,
            edit: true,
            write: true,
            round_trip: true,
            corpus: true,
            bindings: true,
            confidence: Confidence::ExactMagic,
        },
    };

    const SYNTH_INDEX_DESC: FormatDescriptor = FormatDescriptor {
        id: crate::FormatId::new("synth.index"),
        category: crate::Category::Data,
        decoder: Some("synth-index"),
        precedence: 80,
        probes: &[crate::Probe::Magic {
            offset: 0,
            bytes: b"SIDX",
        }],
        extension_hints: &["idx"],
        requirement: DecoderRequirement::PairedData,
        ambiguity_group: Some("synth-shared"),
        capabilities: FormatCapabilities {
            parse: true,
            decode: true,
            edit: true,
            write: false,
            round_trip: false,
            corpus: false,
            bindings: false,
            confidence: Confidence::Structural,
        },
    };

    const SYNTH_AMBIG_DESC: FormatDescriptor = FormatDescriptor {
        id: crate::FormatId::new("synth.alpha"),
        category: crate::Category::Compression,
        decoder: None,
        precedence: 40,
        probes: &[crate::Probe::Magic {
            offset: 0,
            bytes: b"SALP",
        }],
        extension_hints: &[],
        requirement: DecoderRequirement::AuthenticatedCarrierMember,
        ambiguity_group: Some("synth-shared"),
        capabilities: FormatCapabilities {
            parse: true,
            decode: false,
            edit: false,
            write: false,
            round_trip: false,
            corpus: false,
            bindings: false,
            confidence: Confidence::Ambiguous,
        },
    };

    #[test]
    fn projects_single_descriptor_across_tiers_and_metadata() {
        let tier1 = project_descriptor_capability(&SYNTH_ARCHIVE_DESC);
        assert_eq!(tier1, CapabilityEntry::from(&SYNTH_ARCHIVE_DESC));
        assert_eq!(tier1.id, "synth.archive");
        assert_eq!(tier1.family, "archive");
        assert_eq!(tier1.tier, CapabilityTier::Tier1);
        assert_eq!(tier1.axes, CapabilityAxes::all());
        assert_eq!(
            tier1.summary,
            "archive (exact-magic); decoder: synth-archive; extensions: .sar, .pak"
        );
        assert_eq!(tier1.notes, None);

        let tier2 = project_descriptor_capability(&SYNTH_INDEX_DESC);
        assert_eq!(tier2.id, "synth.index");
        assert_eq!(tier2.family, "data");
        assert_eq!(tier2.tier, CapabilityTier::Tier2);
        assert_eq!(
            tier2.axes,
            CapabilityAxes::none()
                .with_parse(true)
                .with_decode(true)
                .with_edit(true)
        );
        assert_eq!(
            tier2.summary,
            "data (structural); decoder: synth-index; extensions: .idx"
        );
        assert_eq!(
            tier2.notes.as_deref(),
            Some("requirement: paired-data; ambiguity-group: synth-shared")
        );

        let tier3 = project_descriptor_capability(&SYNTH_AMBIG_DESC);
        assert_eq!(tier3.id, "synth.alpha");
        assert_eq!(tier3.family, "compression");
        assert_eq!(tier3.tier, CapabilityTier::Tier3);
        assert_eq!(tier3.axes, CapabilityAxes::none().with_parse(true));
        assert_eq!(tier3.summary, "compression (ambiguous)");
        assert_eq!(
            tier3.notes.as_deref(),
            Some("requirement: authenticated-carrier-member; ambiguity-group: synth-shared")
        );
    }

    #[test]
    fn projects_multiple_descriptors_deterministically_and_validates() {
        let forward = project_descriptors_to_manifest(
            "synthetic-kit",
            "0.2.5",
            &[SYNTH_INDEX_DESC, SYNTH_ARCHIVE_DESC, SYNTH_AMBIG_DESC],
        )
        .expect("projection should succeed");
        let reversed = CapabilitiesManifest::from_descriptors(
            "synthetic-kit",
            "0.2.5",
            &[SYNTH_AMBIG_DESC, SYNTH_ARCHIVE_DESC, SYNTH_INDEX_DESC],
        )
        .expect("projection should succeed");

        assert_eq!(forward, reversed);
        assert!(forward.validate().is_ok());

        let ids: Vec<&str> = forward.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["synth.alpha", "synth.archive", "synth.index"]);

        let catalog = FormatCatalog::new([SYNTH_INDEX_DESC, SYNTH_ARCHIVE_DESC, SYNTH_AMBIG_DESC])
            .expect("valid catalog");
        let from_catalog =
            project_catalog_to_manifest("synthetic-kit", "0.2.5", &catalog).expect("valid");
        assert_eq!(from_catalog, forward);
        assert_eq!(
            CapabilitiesManifest::from_catalog("synthetic-kit", "0.2.5", &catalog).expect("valid"),
            forward
        );
    }

    #[test]
    fn rejects_duplicate_and_invalid_descriptor_ids_and_manifest_invariants() {
        let dup_err = project_descriptors_to_manifest(
            "synthetic-kit",
            "0.2.5",
            &[SYNTH_ARCHIVE_DESC, SYNTH_ARCHIVE_DESC],
        )
        .unwrap_err();
        assert_eq!(
            dup_err,
            CapabilityManifestError::DuplicateId("synth.archive".to_owned())
        );

        let mut bad_desc = SYNTH_ARCHIVE_DESC;
        bad_desc.id = crate::FormatId::new("Bad..ID");
        let invalid_err =
            project_descriptors_to_manifest("synthetic-kit", "0.2.5", &[bad_desc]).unwrap_err();
        assert_eq!(
            invalid_err,
            CapabilityManifestError::InvalidFormatId("Bad..ID".to_owned())
        );

        assert_eq!(
            project_descriptors_to_manifest("   ", "0.2.5", &[SYNTH_ARCHIVE_DESC]).unwrap_err(),
            CapabilityManifestError::EmptyKit
        );
        assert_eq!(
            project_descriptors_to_manifest("synthetic-kit", "", &[SYNTH_ARCHIVE_DESC])
                .unwrap_err(),
            CapabilityManifestError::EmptyVersion
        );

        let mut bad_schema = CapabilitiesManifest::new("synthetic-kit", "0.2.5");
        bad_schema.schema = "other.schema.v9".to_owned();
        assert_eq!(
            bad_schema.validate().unwrap_err(),
            CapabilityManifestError::UnsupportedSchema("other.schema.v9".to_owned())
        );

        let manual_dup = CapabilitiesManifest::new("synthetic-kit", "0.2.5")
            .with_entry(project_descriptor_capability(&SYNTH_ARCHIVE_DESC))
            .with_entry(project_descriptor_capability(&SYNTH_ARCHIVE_DESC));
        assert_eq!(
            manual_dup.validate().unwrap_err(),
            CapabilityManifestError::DuplicateId("synth.archive".to_owned())
        );

        let empty_family =
            CapabilitiesManifest::new("synthetic-kit", "0.2.5").with_entry(CapabilityEntry::new(
                "synth.ok",
                " ",
                CapabilityTier::Tier3,
                CapabilityAxes::none(),
                "ok",
            ));
        assert_eq!(
            empty_family.validate().unwrap_err(),
            CapabilityManifestError::EmptyFamily("synth.ok".to_owned())
        );

        let empty_summary =
            CapabilitiesManifest::new("synthetic-kit", "0.2.5").with_entry(CapabilityEntry::new(
                "synth.ok",
                "data",
                CapabilityTier::Tier3,
                CapabilityAxes::none(),
                "",
            ));
        assert_eq!(
            empty_summary.validate().unwrap_err(),
            CapabilityManifestError::EmptySummary("synth.ok".to_owned())
        );
    }

    #[test]
    fn projected_manifest_round_trips_through_json_and_renders_markdown() {
        let manifest = project_descriptors_to_manifest(
            "synthetic-kit",
            "0.2.5",
            &[SYNTH_INDEX_DESC, SYNTH_ARCHIVE_DESC, SYNTH_AMBIG_DESC],
        )
        .expect("projection should succeed");

        let json_str = manifest.render_json();
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("projected manifest must emit valid JSON");
        assert_eq!(parsed["schema"], CAPABILITIES_SCHEMA);
        assert_eq!(parsed["kit"], "synthetic-kit");
        assert_eq!(parsed["version"], "0.2.5");

        let entries = parsed["entries"].as_array().expect("entries array");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["id"], "synth.alpha");
        assert_eq!(entries[0]["tier"], 3);
        assert_eq!(entries[0]["axes"]["parse"], true);
        assert_eq!(entries[0]["axes"]["decode"], false);
        assert_eq!(
            entries[0]["notes"],
            "requirement: authenticated-carrier-member; ambiguity-group: synth-shared"
        );

        assert_eq!(entries[1]["id"], "synth.archive");
        assert_eq!(entries[1]["tier"], 1);
        assert_eq!(entries[1]["axes"]["reproduce"], true);
        assert_eq!(entries[1]["axes"]["author"], true);
        assert!(entries[1].get("notes").is_none());

        assert_eq!(entries[2]["id"], "synth.index");
        assert_eq!(entries[2]["tier"], 2);
        assert_eq!(entries[2]["axes"]["edit"], true);
        assert_eq!(entries[2]["axes"]["author"], false);

        let md = manifest.render_markdown();
        assert!(md.contains("| `synth.alpha` | compression | T3 |"));
        assert!(md.contains("| `synth.archive` | archive | T1 |"));
        assert!(md.contains("| `synth.index` | data | T2 |"));
    }
}
