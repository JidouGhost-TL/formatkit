//! Shared declarative asset replacement batch schema (`formatkit.replace_batch.v1`).
//!
//! Provides a platform-neutral, `no_std + alloc`, zero-`unsafe` schema and
//! validator for batch asset-replacement specifications shared across binary
//! toolchains.
//!
//! # Examples
//!
//! ```
//! use formatkit_asset_map::{
//!     PlacementPolicy, ReplaceBatchEntry, ReplaceBatchV1, REPLACE_BATCH_SCHEMA_V1,
//! };
//!
//! let batch = ReplaceBatchV1::new(vec![ReplaceBatchEntry {
//!     id: "data.table".into(),
//!     kind: Some("table".into()),
//!     source_path: Some("overrides/table.bin".into()),
//!     offset: Some(0x1000),
//!     max_len: Some(0x200),
//!     placement: None,
//!     expected_sha256: None,
//! }]);
//!
//! assert_eq!(batch.schema, REPLACE_BATCH_SCHEMA_V1);
//! assert_eq!(
//!     batch.effective_placement(&batch.entries[0]),
//!     PlacementPolicy::InPlaceOnly
//! );
//! batch.validate().unwrap();
//! ```

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
#[cfg(feature = "json")]
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt;
use formatkit_core::Error;
#[cfg(feature = "json")]
use formatkit_core::Result;

use crate::collision::{OverlapPolicy, WriteKind, WriteRegion};
use crate::MAX_ENTRIES;
#[cfg(feature = "json")]
use crate::MAX_MAP_BYTES;

/// Canonical schema identifier for `formatkit.replace_batch.v1` documents.
pub const REPLACE_BATCH_SCHEMA_V1: &str = "formatkit.replace_batch.v1";

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(feature = "serde")]
const fn default_true() -> bool {
    true
}

/// Placement strategy for a replacement entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum PlacementPolicy {
    /// Require the replacement payload to fit at the original location.
    #[default]
    InPlaceOnly,
    /// Write in place when the payload fits, otherwise relocate into free space.
    RelocateIfLarger,
    /// Always relocate the replacement payload into free space.
    RelocateAlways,
}

impl PlacementPolicy {
    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InPlaceOnly => "in-place-only",
            Self::RelocateIfLarger => "relocate-if-larger",
            Self::RelocateAlways => "relocate-always",
        }
    }
}

/// Batch-wide execution and safety policy for [`ReplaceBatchV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct BatchReplacePolicy {
    /// Default placement policy for entries that do not override placement.
    #[cfg_attr(feature = "serde", serde(default))]
    pub default_placement: PlacementPolicy,
    /// Whether overlapping write ranges are permitted during planning.
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_overlap: bool,
    /// Whether batch execution should stop on the first entry error.
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub fail_fast: bool,
    /// Whether [`ReplaceBatchV1::target_sha256`] is required to be present.
    #[cfg_attr(feature = "serde", serde(default))]
    pub require_target_sha256: bool,
}

impl Default for BatchReplacePolicy {
    fn default() -> Self {
        Self {
            default_placement: PlacementPolicy::InPlaceOnly,
            allow_overlap: false,
            fail_fast: true,
            require_target_sha256: false,
        }
    }
}

/// Single asset replacement item within a [`ReplaceBatchV1`] document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ReplaceBatchEntry {
    /// Unique stable identifier for the target entry.
    pub id: String,
    /// Optional neutral entry kind or format tag.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub kind: Option<String>,
    /// Optional path to the replacement payload file.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub source_path: Option<String>,
    /// Optional explicit byte offset in the target binary image.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub offset: Option<u64>,
    /// Optional maximum byte length available at `offset`.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub max_len: Option<u64>,
    /// Optional per-entry placement override; when `None`, inherits
    /// [`BatchReplacePolicy::default_placement`] via
    /// [`ReplaceBatchV1::effective_placement`].
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub placement: Option<PlacementPolicy>,
    /// Optional 64-hex-digit SHA-256 digest expected for the original target bytes.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub expected_sha256: Option<String>,
}

/// Top-level `formatkit.replace_batch.v1` replacement batch specification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ReplaceBatchV1 {
    /// Schema identifier (must equal [`REPLACE_BATCH_SCHEMA_V1`]).
    pub schema: String,
    /// Optional neutral target format identifier.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub format: Option<String>,
    /// Optional 64-hex-digit SHA-256 digest of the target binary image.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub target_sha256: Option<String>,
    /// Ordered list of replacement entries.
    pub entries: Vec<ReplaceBatchEntry>,
    /// Batch-wide execution policy.
    #[cfg_attr(feature = "serde", serde(default))]
    pub policy: BatchReplacePolicy,
    /// Arbitrary string key-value metadata.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    pub metadata: BTreeMap<String, String>,
}

/// Structural validation errors for [`ReplaceBatchV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchValidationError {
    /// `schema` does not match [`REPLACE_BATCH_SCHEMA_V1`].
    UnsupportedSchema {
        /// Schema string present in the document.
        found: String,
        /// Expected canonical schema string.
        expected: &'static str,
    },
    /// `entries` exceeds the maximum supported entry count.
    TooManyEntries {
        /// Number of entries supplied.
        count: usize,
        /// Maximum permitted entry count.
        limit: usize,
    },
    /// `format` was provided as an empty string.
    EmptyFormat,
    /// `policy.require_target_sha256` is enabled but `target_sha256` is absent.
    MissingTargetSha256,
    /// A SHA-256 digest field is not 64 ASCII hexadecimal digits.
    InvalidSha256 {
        /// Field name containing the invalid digest.
        field: String,
        /// Invalid value encountered.
        value: String,
    },
    /// An entry has an empty `id`.
    EmptyEntryId {
        /// Zero-based index of the entry.
        index: usize,
    },
    /// Two entries share the same `id`.
    DuplicateEntryId {
        /// Duplicated entry identifier.
        id: String,
        /// Zero-based index of the first occurrence.
        first_index: usize,
        /// Zero-based index of the duplicate occurrence.
        duplicate_index: usize,
    },
    /// An optional string field on an entry was provided as an empty string.
    EmptyEntryField {
        /// Identifier of the offending entry.
        id: String,
        /// Name of the empty field.
        field: &'static str,
    },
    /// `offset + max_len` overflowed `u64` on an entry.
    EntryRangeOverflow {
        /// Identifier of the offending entry.
        id: String,
        /// Entry starting byte offset.
        offset: u64,
        /// Entry maximum byte length.
        max_len: u64,
    },
    /// `metadata` contains an empty key.
    EmptyMetadataKey,
}

impl fmt::Display for BatchValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema { found, expected } => {
                write!(f, "unsupported schema {found:?}, expected {expected:?}")
            }
            Self::TooManyEntries { count, limit } => {
                write!(f, "batch has {count} entries, exceeding limit {limit}")
            }
            Self::EmptyFormat => f.write_str("format must not be empty when specified"),
            Self::MissingTargetSha256 => {
                f.write_str("target_sha256 is required by policy.require_target_sha256")
            }
            Self::InvalidSha256 { field, .. } => {
                write!(f, "{field} must be 64 hexadecimal digits")
            }
            Self::EmptyEntryId { index } => {
                write!(f, "entries[{index}].id must not be empty")
            }
            Self::DuplicateEntryId {
                id,
                first_index,
                duplicate_index,
            } => write!(
                f,
                "duplicate entry id {id:?} at indices {first_index} and {duplicate_index}"
            ),
            Self::EmptyEntryField { id, field } => {
                write!(f, "entry {id:?} {field} must not be empty when specified")
            }
            Self::EntryRangeOverflow {
                id,
                offset,
                max_len,
            } => write!(
                f,
                "entry {id:?} offset {offset:#x} + max_len {max_len:#x} overflows u64"
            ),
            Self::EmptyMetadataKey => f.write_str("metadata key must not be empty"),
        }
    }
}

impl core::error::Error for BatchValidationError {}

impl From<BatchValidationError> for Error {
    fn from(err: BatchValidationError) -> Self {
        match err {
            BatchValidationError::TooManyEntries { count, limit } => Error::ResourceLimit {
                resource: "replace batch entries",
                requested: count as u64,
                limit: limit as u64,
            },
            other => Error::Malformed(format!("{other}")),
        }
    }
}

impl ReplaceBatchV1 {
    /// Construct a new [`ReplaceBatchV1`] with the canonical schema identifier
    /// and default policy.
    #[must_use]
    pub fn new(entries: Vec<ReplaceBatchEntry>) -> Self {
        Self {
            schema: REPLACE_BATCH_SCHEMA_V1.into(),
            format: None,
            target_sha256: None,
            entries,
            policy: BatchReplacePolicy::default(),
            metadata: BTreeMap::new(),
        }
    }

    /// Resolve the effective [`PlacementPolicy`] for `entry`, falling back to
    /// [`BatchReplacePolicy::default_placement`] when `entry.placement` is `None`.
    #[must_use]
    pub fn effective_placement(&self, entry: &ReplaceBatchEntry) -> PlacementPolicy {
        entry.placement.unwrap_or(self.policy.default_placement)
    }

    /// Validate structural invariants of this replacement batch specification.
    pub fn validate(&self) -> core::result::Result<(), BatchValidationError> {
        if self.schema != REPLACE_BATCH_SCHEMA_V1 {
            return Err(BatchValidationError::UnsupportedSchema {
                found: self.schema.clone(),
                expected: REPLACE_BATCH_SCHEMA_V1,
            });
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(BatchValidationError::TooManyEntries {
                count: self.entries.len(),
                limit: MAX_ENTRIES,
            });
        }
        if let Some(format_name) = &self.format {
            if format_name.is_empty() {
                return Err(BatchValidationError::EmptyFormat);
            }
        }
        match &self.target_sha256 {
            Some(sha) => {
                if !is_valid_sha256_hex(sha) {
                    return Err(BatchValidationError::InvalidSha256 {
                        field: "target_sha256".into(),
                        value: sha.clone(),
                    });
                }
            }
            None if self.policy.require_target_sha256 => {
                return Err(BatchValidationError::MissingTargetSha256);
            }
            None => {}
        }
        if self.metadata.contains_key("") {
            return Err(BatchValidationError::EmptyMetadataKey);
        }

        let mut seen_ids: BTreeMap<&str, usize> = BTreeMap::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.id.is_empty() {
                return Err(BatchValidationError::EmptyEntryId { index });
            }
            if let Some(&first_index) = seen_ids.get(entry.id.as_str()) {
                return Err(BatchValidationError::DuplicateEntryId {
                    id: entry.id.clone(),
                    first_index,
                    duplicate_index: index,
                });
            }
            seen_ids.insert(entry.id.as_str(), index);

            if let Some(kind) = &entry.kind {
                if kind.is_empty() {
                    return Err(BatchValidationError::EmptyEntryField {
                        id: entry.id.clone(),
                        field: "kind",
                    });
                }
            }
            if let Some(source_path) = &entry.source_path {
                if source_path.is_empty() {
                    return Err(BatchValidationError::EmptyEntryField {
                        id: entry.id.clone(),
                        field: "source_path",
                    });
                }
            }
            if let (Some(offset), Some(max_len)) = (entry.offset, entry.max_len) {
                if offset.checked_add(max_len).is_none() {
                    return Err(BatchValidationError::EntryRangeOverflow {
                        id: entry.id.clone(),
                        offset,
                        max_len,
                    });
                }
            }
            if let Some(sha) = &entry.expected_sha256 {
                if !is_valid_sha256_hex(sha) {
                    return Err(BatchValidationError::InvalidSha256 {
                        field: format!("entries[{index}].expected_sha256"),
                        value: sha.clone(),
                    });
                }
            }
        }

        Ok(())
    }

    /// Build [`WriteRegion`] descriptors for all entries that specify both
    /// `offset` and `max_len`, applying [`BatchReplacePolicy::allow_overlap`].
    #[must_use]
    pub fn write_regions(&self) -> Vec<WriteRegion> {
        let overlap = if self.policy.allow_overlap {
            OverlapPolicy::Allow
        } else {
            OverlapPolicy::Forbid
        };
        self.entries
            .iter()
            .filter_map(|entry| {
                let (offset, len) = (entry.offset?, entry.max_len?);
                Some(
                    WriteRegion::new(entry.id.clone(), WriteKind::AssetReplacement, offset, len)
                        .with_overlap(overlap),
                )
            })
            .collect()
    }

    /// Parse and validate a `formatkit.replace_batch.v1` JSON byte slice.
    #[cfg(feature = "json")]
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MAP_BYTES {
            return Err(Error::ResourceLimit {
                resource: "replace batch json bytes",
                requested: bytes.len() as u64,
                limit: MAX_MAP_BYTES as u64,
            });
        }
        let doc: Self =
            serde_json::from_slice(bytes).map_err(|e| Error::Malformed(e.to_string()))?;
        doc.validate()?;
        Ok(doc)
    }

    /// Serialize this document as pretty-printed JSON terminated with a newline.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let mut out =
            serde_json::to_vec_pretty(self).map_err(|e| Error::Malformed(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }
}

#[cfg(feature = "json")]
impl core::str::FromStr for ReplaceBatchV1 {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_json(s.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collision::{check_write_collisions, plan_non_overlapping_writes};
    use alloc::vec;

    fn sample_batch() -> ReplaceBatchV1 {
        let mut metadata = BTreeMap::new();
        metadata.insert("author".into(), "synthetic-test".into());
        ReplaceBatchV1 {
            schema: REPLACE_BATCH_SCHEMA_V1.into(),
            format: Some("synthetic.archive".into()),
            target_sha256: Some("0123456789abcdef".repeat(4)),
            entries: vec![
                ReplaceBatchEntry {
                    id: "asset.alpha".into(),
                    kind: Some("image".into()),
                    source_path: Some("in/alpha.bin".into()),
                    offset: Some(0x100),
                    max_len: Some(0x80),
                    placement: Some(PlacementPolicy::InPlaceOnly),
                    expected_sha256: Some("a".repeat(64)),
                },
                ReplaceBatchEntry {
                    id: "asset.beta".into(),
                    kind: Some("audio".into()),
                    source_path: Some("in/beta.bin".into()),
                    offset: Some(0x200),
                    max_len: Some(0x100),
                    placement: Some(PlacementPolicy::RelocateIfLarger),
                    expected_sha256: None,
                },
            ],
            policy: BatchReplacePolicy {
                default_placement: PlacementPolicy::RelocateIfLarger,
                allow_overlap: false,
                fail_fast: true,
                require_target_sha256: true,
            },
            metadata,
        }
    }

    #[test]
    fn validate_accepts_valid_batch_and_builds_write_regions() {
        let batch = sample_batch();
        batch.validate().expect("valid batch");
        assert_eq!(PlacementPolicy::InPlaceOnly.as_str(), "in-place-only");
        assert_eq!(
            PlacementPolicy::RelocateIfLarger.as_str(),
            "relocate-if-larger"
        );
        assert_eq!(PlacementPolicy::RelocateAlways.as_str(), "relocate-always");

        let regions = batch.write_regions();
        assert_eq!(regions.len(), 2);
        let ordered = plan_non_overlapping_writes(&regions, Some(0x400)).unwrap();
        assert_eq!(ordered[0].id, "asset.alpha");
        assert_eq!(ordered[1].id, "asset.beta");
    }

    #[test]
    fn validate_rejects_invalid_schema_ids_hashes_and_overflow() {
        let valid = sample_batch();

        let mut bad_schema = valid.clone();
        bad_schema.schema = "other.schema.v1".into();
        assert!(matches!(
            bad_schema.validate(),
            Err(BatchValidationError::UnsupportedSchema { .. })
        ));

        let mut empty_format = valid.clone();
        empty_format.format = Some(String::new());
        assert_eq!(
            empty_format.validate(),
            Err(BatchValidationError::EmptyFormat)
        );

        let mut missing_target_sha = valid.clone();
        missing_target_sha.target_sha256 = None;
        assert_eq!(
            missing_target_sha.validate(),
            Err(BatchValidationError::MissingTargetSha256)
        );

        let mut bad_target_sha = valid.clone();
        bad_target_sha.target_sha256 = Some("zz".repeat(32));
        assert!(matches!(
            bad_target_sha.validate(),
            Err(BatchValidationError::InvalidSha256 { .. })
        ));

        let mut empty_id = valid.clone();
        empty_id.entries[0].id.clear();
        assert_eq!(
            empty_id.validate(),
            Err(BatchValidationError::EmptyEntryId { index: 0 })
        );

        let mut dup_id = valid.clone();
        dup_id.entries[1].id = dup_id.entries[0].id.clone();
        assert_eq!(
            dup_id.validate(),
            Err(BatchValidationError::DuplicateEntryId {
                id: "asset.alpha".into(),
                first_index: 0,
                duplicate_index: 1,
            })
        );

        let mut empty_source = valid.clone();
        empty_source.entries[0].source_path = Some(String::new());
        assert_eq!(
            empty_source.validate(),
            Err(BatchValidationError::EmptyEntryField {
                id: "asset.alpha".into(),
                field: "source_path",
            })
        );

        let mut empty_kind = valid.clone();
        empty_kind.entries[0].kind = Some(String::new());
        assert_eq!(
            empty_kind.validate(),
            Err(BatchValidationError::EmptyEntryField {
                id: "asset.alpha".into(),
                field: "kind",
            })
        );

        let mut bad_entry_sha = valid.clone();
        bad_entry_sha.entries[0].expected_sha256 = Some("1234".into());
        assert!(matches!(
            bad_entry_sha.validate(),
            Err(BatchValidationError::InvalidSha256 { .. })
        ));

        let mut overflow = valid.clone();
        overflow.entries[0].offset = Some(u64::MAX - 4);
        overflow.entries[0].max_len = Some(16);
        assert_eq!(
            overflow.validate(),
            Err(BatchValidationError::EntryRangeOverflow {
                id: "asset.alpha".into(),
                offset: u64::MAX - 4,
                max_len: 16,
            })
        );

        let mut empty_meta = valid.clone();
        empty_meta.metadata.insert(String::new(), "v".into());
        assert_eq!(
            empty_meta.validate(),
            Err(BatchValidationError::EmptyMetadataKey)
        );
    }

    #[test]
    fn batch_write_regions_respect_allow_overlap_policy() {
        let mut batch = sample_batch();
        batch.entries[1].offset = Some(0x140);
        assert_eq!(
            check_write_collisions(&batch.write_regions(), Some(0x400))
                .unwrap()
                .len(),
            1
        );

        batch.policy.allow_overlap = true;
        assert!(check_write_collisions(&batch.write_regions(), Some(0x400))
            .unwrap()
            .is_empty());
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_round_trip_and_defaults() {
        let batch = sample_batch();
        let bytes = batch.to_json().expect("serialize batch");
        assert!(bytes.ends_with(b"\n"));
        let reparsed = ReplaceBatchV1::from_json(&bytes).expect("parse batch");
        assert_eq!(reparsed, batch);

        let text = core::str::from_utf8(&bytes).unwrap();
        let via_str: ReplaceBatchV1 = text.parse().expect("FromStr parse");
        assert_eq!(via_str, batch);
        assert!(text.contains("\"schema\": \"formatkit.replace_batch.v1\""));
        assert!(text.contains("\"relocate-if-larger\""));

        // Minimal JSON applies default policy and preserves omitted placement.
        let minimal = br#"{"schema":"formatkit.replace_batch.v1","entries":[{"id":"a"}]}"#;
        let parsed = ReplaceBatchV1::from_json(minimal).expect("minimal batch");
        assert_eq!(parsed.policy, BatchReplacePolicy::default());
        assert_eq!(parsed.entries[0].placement, None);
        assert_eq!(
            parsed.effective_placement(&parsed.entries[0]),
            PlacementPolicy::InPlaceOnly
        );

        // Unknown fields are rejected.
        let unknown = br#"{"schema":"formatkit.replace_batch.v1","entries":[],"extra":1}"#;
        assert!(ReplaceBatchV1::from_json(unknown).is_err());
    }

    #[test]
    fn effective_placement_inherits_default_and_honors_explicit_override() {
        let mut batch = ReplaceBatchV1::new(vec![
            ReplaceBatchEntry {
                id: "inherited".into(),
                kind: None,
                source_path: None,
                offset: None,
                max_len: None,
                placement: None,
                expected_sha256: None,
            },
            ReplaceBatchEntry {
                id: "override.in_place".into(),
                kind: None,
                source_path: None,
                offset: None,
                max_len: None,
                placement: Some(PlacementPolicy::InPlaceOnly),
                expected_sha256: None,
            },
        ]);

        // Default policy resolves omission to InPlaceOnly.
        assert_eq!(
            batch.effective_placement(&batch.entries[0]),
            PlacementPolicy::InPlaceOnly
        );
        assert_eq!(
            batch.effective_placement(&batch.entries[1]),
            PlacementPolicy::InPlaceOnly
        );

        // With RelocateAlways default, omitted placement inherits RelocateAlways
        // while explicit Some(InPlaceOnly) overrides it.
        batch.policy.default_placement = PlacementPolicy::RelocateAlways;
        assert_eq!(
            batch.effective_placement(&batch.entries[0]),
            PlacementPolicy::RelocateAlways
        );
        assert_eq!(
            batch.effective_placement(&batch.entries[1]),
            PlacementPolicy::InPlaceOnly
        );
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_round_trip_distinguishes_omitted_vs_explicit_in_place_only() {
        let input = br#"{
            "schema": "formatkit.replace_batch.v1",
            "policy": { "default_placement": "relocate-always" },
            "entries": [
                { "id": "omitted" },
                { "id": "explicit", "placement": "in-place-only" }
            ]
        }"#;

        let parsed = ReplaceBatchV1::from_json(input).expect("parse batch");
        assert_eq!(
            parsed.policy.default_placement,
            PlacementPolicy::RelocateAlways
        );
        assert_eq!(parsed.entries[0].placement, None);
        assert_eq!(
            parsed.entries[1].placement,
            Some(PlacementPolicy::InPlaceOnly)
        );
        assert_eq!(
            parsed.effective_placement(&parsed.entries[0]),
            PlacementPolicy::RelocateAlways
        );
        assert_eq!(
            parsed.effective_placement(&parsed.entries[1]),
            PlacementPolicy::InPlaceOnly
        );

        // Round-trip preserves None (key omitted) vs Some(InPlaceOnly) (key present).
        let encoded = parsed.to_json().expect("serialize batch");
        let reparsed = ReplaceBatchV1::from_json(&encoded).expect("reparse batch");
        assert_eq!(reparsed, parsed);
        assert_eq!(reparsed.entries[0].placement, None);
        assert_eq!(
            reparsed.entries[1].placement,
            Some(PlacementPolicy::InPlaceOnly)
        );

        let value: serde_json::Value = serde_json::from_slice(&encoded).expect("parse json value");
        assert!(value["entries"][0].get("placement").is_none());
        assert_eq!(value["entries"][1]["placement"], "in-place-only");
    }
}
