//! Declarative capability manifest contract (`formatkit.capabilities.v1`) with
//! deterministic JSON and Markdown renderers.
//!
//! Format-owning kits can describe their supported format families, tiers, and
//! five capability axes (`parse`, `decode`, `reproduce`, `edit`, `author`)
//! using a uniform schema without coupling to any host serializer.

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
}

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
    }
}
