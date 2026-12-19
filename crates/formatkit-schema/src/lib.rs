//! Declarative binary schema IR, verifier, and round-trip editing engine.
//!
//! `formatkit-schema` sits directly above [`formatkit_core`] and
//! [`formatkit_layout`] to provide a `no_std + alloc`, zero-`unsafe` runtime
//! for decoding, verifying, and byte-preservingly patching structured binary
//! tables, pointer graphs, lookup tables, archives, and save files.
//!
//! ## Core Entry Points
//! - [`decode()`]: verify guards, run reversible transforms, decode the body into
//!   a neutral [`Value`] tree with claimed-byte provenance, verify checksums,
//!   and run optional host validators.
//! - [`patch()`]: validate edits against bounds/conditions/capacity, apply
//!   in-place [`formatkit_layout::EditPlan`] edits or pointer-table relayout via
//!   [`formatkit_layout::PlacementCanvas`], synchronize mirror [`CopyGroup`]s,
//!   re-sign [`ChecksumSpec`]s in order, invert transforms, and verify byte
//!   conservation in [`CoverageMode::Sparse`] mode.
//! - [`verify()`]: produce a structured [`VerificationReport`] covering guards,
//!   checksums, coverage/tiling, field bounds, and LUT invariants.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::collections::BTreeMap;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

use crate::prelude::*;
use formatkit_core::{DigestProvider, SourceRange};
use formatkit_layout::{Charmap, UnclaimedGap};
use thiserror::Error;

/// Multi-range checksum computation, verification, and re-signing.
pub mod checksum;
/// Schema decoding, guard evaluation, transforms, and coverage audits.
pub mod decode;
/// Declarative schema intermediate representation (`formatkit.schema/1`).
pub mod ir;
/// Validated in-place and canvas-relayout patching with conservation checks.
pub mod patch;
/// Declarative multi-slot validity, inactive-field masks, and copy-group arbitration.
pub mod slot_validity;
/// Neutral value tree plus optional JSON and zero-dependency CSV adapters.
pub mod value;
/// Structured schema verification reports.
pub mod verify;

pub use checksum::{
    compute_checksum, order_checksums_dag, repair_checksums_converge, repair_checksums_ordered,
    resign_checksums, verify_checksum, ChecksumRepairReceipt, ChecksumRepairReport, ChecksumStatus,
};
pub use decode::{decode, evaluate_field_condition, DecodedDoc};
pub use ir::*;
pub use patch::{patch, FieldEdit};
pub use slot_validity::{
    evaluate_slot_validity, resolve_copy_group, CopyGroupPolicy, CopyGroupResolution,
    InactiveFieldMask, SlotChecksumRule, SlotState, SlotValiditySpec,
};
#[cfg(feature = "csv")]
pub use value::{
    csv_to_edits, csv_to_edits_for_schema, format_csv_cell, lut_to_csv, object_csv_to_edits,
    object_csv_to_edits_for_schema, object_to_csv, parse_csv_rows, records_to_csv,
    value_to_csv_cell,
};
pub use value::{diff_value_edits, Value};
pub use verify::{verify, VerificationIssue, VerificationReport};

/// Error returned by schema decoding, patching, or serialization operations.
#[derive(Debug, Clone, Error, PartialEq)]
#[non_exhaustive]
pub enum SchemaError {
    /// Error originating in [`formatkit_core`].
    #[error(transparent)]
    Core(#[from] formatkit_core::Error),
    /// Error originating in [`formatkit_layout`].
    #[error(transparent)]
    Layout(#[from] formatkit_layout::LayoutError),
    /// Schema document itself is structurally invalid or unsupported.
    #[error("invalid schema: {0}")]
    InvalidSchema(String),
    /// A pre-parse or post-transform guard failed.
    #[error("{kind} guard failed: {detail}")]
    GuardFailed {
        /// Guard category (`"magic"`, `"exact_size"`, `"min_size"`, `"version"`,
        /// `"any_of"`, `"all_of"`, `"non_blank"`).
        kind: &'static str,
        /// Human-readable mismatch detail.
        detail: String,
    },
    /// A declared checksum did not match the stored bytes.
    #[error("checksum `{name}` mismatch: expected {expected:02x?}, computed {actual:02x?}")]
    ChecksumMismatch {
        /// Logical checksum name.
        name: String,
        /// Bytes stored in the carrier.
        expected: Vec<u8>,
        /// Bytes computed from the covered ranges.
        actual: Vec<u8>,
    },
    /// Two or more checksums form a cyclic dependency that cannot be topologically ordered.
    #[error("checksum dependency cycle involving: {}", names.join(", "))]
    ChecksumCycle {
        /// Names of checksums participating in or blocked by the cycle.
        names: Vec<String>,
    },
    /// A named host hook or provider was required but not supplied.
    #[error("missing {kind} hook `{name}`")]
    HookMissing {
        /// Hook category (`"digest"`, `"checksum"`, `"transform"`, `"codec"`, `"validator"`, `"charmap"`).
        kind: &'static str,
        /// Requested hook or provider name.
        name: String,
    },
    /// A host hook returned an error.
    #[error("{kind} hook `{name}` failed: {detail}")]
    HookFailed {
        /// Hook category.
        kind: &'static str,
        /// Hook name.
        name: String,
        /// Failure description.
        detail: String,
    },
    /// An edit path or value could not be applied.
    #[error("edit `{path}` failed: {detail}")]
    EditFailed {
        /// Target field path.
        path: String,
        /// Failure detail.
        detail: String,
    },
    /// A field value violated declared bounds, allow-list, or LUT invariants.
    #[error("bounds violation at `{path}`: {detail}")]
    BoundsViolation {
        /// Field or element path.
        path: String,
        /// Violation description.
        detail: String,
    },
    /// Carrier bytes violated [`CoverageMode::Exact`] tiling.
    #[error("coverage violation: {0}")]
    CoverageViolation(String),
    /// A sparse patch mutated a byte outside any authorized edit, mirror, or checksum slot.
    #[error(
        "conservation violation at offset {offset:#x}: expected {expected:#04x}, found {actual:#04x}"
    )]
    ConservationViolation {
        /// Byte offset that changed unexpectedly.
        offset: usize,
        /// Original byte value.
        expected: u8,
        /// Unexpected mutated byte value.
        actual: u8,
    },
    /// Text encoding or decoding error.
    #[error("text encoding error: {0}")]
    Encoding(String),
    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(String),
    /// CSV encoding or decoding error.
    #[error("CSV error: {0}")]
    Csv(String),
}

impl From<SchemaError> for formatkit_core::Error {
    fn from(err: SchemaError) -> Self {
        match err {
            SchemaError::Core(core_err) => core_err,
            other => formatkit_core::Error::Malformed(other.to_string()),
        }
    }
}

/// Host extension hooks supplied to [`decode()`], [`patch()`], and [`verify()`].
///
/// Every method has a safe default returning `None` or [`SchemaError::HookMissing`],
/// so callers only implement the hooks their schemas actually reference.
pub trait SchemaHooks {
    /// Optional provider for variable-width byte digests (for example MD5, SHA-1, SHA-256).
    fn digest_provider(&self) -> Option<&dyn DigestProvider> {
        None
    }

    /// Compute a custom integer checksum using a named host hook.
    fn checksum(
        &self,
        name: &str,
        params: Option<&Value>,
        data: &[u8],
    ) -> Result<u64, SchemaError> {
        let _ = (params, data);
        Err(SchemaError::HookMissing {
            kind: "checksum",
            name: name.to_owned(),
        })
    }

    /// Apply a named forward byte transform (on decode / before patching).
    fn transform_forward(
        &self,
        name: &str,
        bytes: &[u8],
        params: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, SchemaError> {
        let _ = (bytes, params);
        Err(SchemaError::HookMissing {
            kind: "transform",
            name: name.to_owned(),
        })
    }

    /// Apply the inverse of a named byte transform (after patching).
    fn transform_reverse(
        &self,
        name: &str,
        bytes: &[u8],
        params: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, SchemaError> {
        let _ = (bytes, params);
        Err(SchemaError::HookMissing {
            kind: "transform",
            name: name.to_owned(),
        })
    }

    /// Decompress a container member payload using a named codec hook.
    fn codec_decode(
        &self,
        name: &str,
        input: &[u8],
        raw_size: Option<usize>,
    ) -> Result<Vec<u8>, SchemaError> {
        let _ = (input, raw_size);
        Err(SchemaError::HookMissing {
            kind: "codec",
            name: name.to_owned(),
        })
    }

    /// Compress a container member payload using a named codec hook.
    fn codec_encode(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, SchemaError> {
        let _ = input;
        Err(SchemaError::HookMissing {
            kind: "codec",
            name: name.to_owned(),
        })
    }

    /// Run a named host-level semantic validator against a decoded document.
    fn validate(&self, name: &str, doc: &DecodedDoc) -> Result<(), SchemaError> {
        let _ = doc;
        Err(SchemaError::HookMissing {
            kind: "validator",
            name: name.to_owned(),
        })
    }

    /// Look up a named [`Charmap`] for custom multi-byte text decoding/encoding.
    fn charmap(&self, name: &str) -> Option<&Charmap> {
        let _ = name;
        None
    }
}

/// Default [`SchemaHooks`] implementation that supplies no external hooks.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopHooks;

impl SchemaHooks for NoopHooks {}

/// Convert a half-open `usize` range into a [`SourceRange`].
pub(crate) fn range_to_source_range(start: usize, len: usize) -> SourceRange {
    SourceRange::new(start as u64, len as u64)
}

/// Merge overlapping or adjacent [`SourceRange`]s into sorted disjoint runs.
pub(crate) fn normalize_ranges(mut ranges: Vec<SourceRange>) -> Vec<SourceRange> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|r| (r.start, r.length));
    let mut merged: Vec<SourceRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if r.length == 0 {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            let last_end = last.start.saturating_add(last.length);
            let r_end = r.start.saturating_add(r.length);
            if r.start <= last_end {
                let new_end = last_end.max(r_end);
                last.length = new_end - last.start;
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Compute unclaimed gaps across `bytes` given already-claimed ranges.
pub(crate) fn compute_unclaimed_gaps(bytes: &[u8], claimed: &[SourceRange]) -> Vec<UnclaimedGap> {
    let merged = normalize_ranges(claimed.to_vec());
    let mut gaps = Vec::new();
    let mut cursor = 0usize;
    for r in merged {
        let start = usize::try_from(r.start)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = usize::try_from(r.start.saturating_add(r.length))
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        if start > cursor {
            gaps.push(UnclaimedGap {
                offset: cursor,
                bytes: bytes[cursor..start].to_vec(),
            });
        }
        if end > cursor {
            cursor = end;
        }
    }
    if cursor < bytes.len() {
        gaps.push(UnclaimedGap {
            offset: cursor,
            bytes: bytes[cursor..].to_vec(),
        });
    }
    gaps
}
