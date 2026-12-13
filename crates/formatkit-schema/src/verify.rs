//! Structured schema verification reports.

use crate::checksum::{checksum_condition_holds, verify_checksum, ChecksumStatus};
use crate::decode::{
    apply_transforms_forward, audit_coverage, check_guards, decode_body_with_issues,
};
use crate::ir::SchemaDoc;
use crate::prelude::*;
use crate::{SchemaHooks, SCHEMA_VERSION_1};

/// One issue recorded during [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VerificationIssue {
    /// Issue category (`"schema"`, `"outer_guard"`, `"transform"`, `"inner_guard"`,
    /// `"body"`, `"bounds"`, `"lut_invariant"`, `"coverage"`, `"checksum"`, `"validator"`).
    pub category: String,
    /// Optional field or element path.
    pub path: Option<String>,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Structured report returned by [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VerificationReport {
    /// Schema identifier.
    pub schema_id: String,
    /// Whether every check passed with zero issues.
    pub ok: bool,
    /// Whether all outer guards passed.
    pub outer_guards_ok: bool,
    /// Whether all inner guards passed.
    pub inner_guards_ok: bool,
    /// Per-checksum verification results.
    pub checksums: Vec<ChecksumStatus>,
    /// Whether the coverage/tiling audit passed.
    pub coverage_ok: bool,
    /// Total number of bytes claimed by the schema.
    pub claimed_bytes: usize,
    /// Total carrier length in bytes.
    pub total_bytes: usize,
    /// All issues encountered during verification.
    pub issues: Vec<VerificationIssue>,
}

/// Verify `bytes` against `schema` and collect a structured [`VerificationReport`]
/// without aborting on the first checksum, bounds, or coverage failure.
#[must_use]
pub fn verify(schema: &SchemaDoc, bytes: &[u8], hooks: &dyn SchemaHooks) -> VerificationReport {
    let mut report = VerificationReport {
        schema_id: schema.id.clone(),
        ok: true,
        outer_guards_ok: true,
        inner_guards_ok: true,
        checksums: Vec::new(),
        coverage_ok: true,
        claimed_bytes: 0,
        total_bytes: bytes.len(),
        issues: Vec::new(),
    };

    if schema.schema_version != SCHEMA_VERSION_1 {
        report.ok = false;
        report.issues.push(VerificationIssue {
            category: "schema".into(),
            path: None,
            message: format!(
                "unsupported schema_version `{}`, expected `{SCHEMA_VERSION_1}`",
                schema.schema_version
            ),
        });
        return report;
    }

    if let Err(err) = check_guards(&schema.outer_guards, bytes, schema.endian) {
        report.ok = false;
        report.outer_guards_ok = false;
        report.issues.push(VerificationIssue {
            category: "outer_guard".into(),
            path: None,
            message: err.to_string(),
        });
        return report;
    }

    let transformed = match apply_transforms_forward(&schema.transforms, bytes, hooks) {
        Ok(buf) => buf,
        Err(err) => {
            report.ok = false;
            report.issues.push(VerificationIssue {
                category: "transform".into(),
                path: None,
                message: err.to_string(),
            });
            return report;
        }
    };
    report.total_bytes = transformed.len();

    if let Err(err) = check_guards(&schema.inner_guards, &transformed, schema.endian) {
        report.ok = false;
        report.inner_guards_ok = false;
        report.issues.push(VerificationIssue {
            category: "inner_guard".into(),
            path: None,
            message: err.to_string(),
        });
        return report;
    }

    // Verify checksums even if body issues exist (skipping inactive conditional checksums).
    for spec in &schema.checksums {
        match checksum_condition_holds(spec, &transformed, schema.endian) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(err) => {
                report.ok = false;
                report.issues.push(VerificationIssue {
                    category: "checksum".into(),
                    path: Some(spec.name.clone()),
                    message: err.to_string(),
                });
                continue;
            }
        }
        match verify_checksum(spec, &transformed, schema.endian, hooks) {
            Ok(status) => {
                if !status.ok {
                    report.ok = false;
                    report.issues.push(VerificationIssue {
                        category: "checksum".into(),
                        path: Some(spec.name.clone()),
                        message: format!(
                            "checksum `{}` mismatch: expected {:02x?}, computed {:02x?}",
                            spec.name, status.expected, status.actual
                        ),
                    });
                }
                report.checksums.push(status);
            }
            Err(err) => {
                report.ok = false;
                report.issues.push(VerificationIssue {
                    category: "checksum".into(),
                    path: Some(spec.name.clone()),
                    message: err.to_string(),
                });
            }
        }
    }

    match decode_body_with_issues(schema, &transformed, hooks, &mut report.issues, 0) {
        Ok((doc, claimed)) => {
            let normalized = crate::normalize_ranges(claimed.ranges.clone());
            report.claimed_bytes = normalized.iter().fold(0usize, |acc, r| {
                acc.saturating_add(usize::try_from(r.length).unwrap_or(usize::MAX))
            });
            if let Err(err) = audit_coverage(schema.coverage, &claimed, transformed.len()) {
                report.ok = false;
                report.coverage_ok = false;
                report.issues.push(VerificationIssue {
                    category: "coverage".into(),
                    path: None,
                    message: err.to_string(),
                });
            }
            if let Some(validator_name) = &schema.metadata.validator_hook {
                if let Err(err) = hooks.validate(validator_name, &doc) {
                    report.ok = false;
                    report.issues.push(VerificationIssue {
                        category: "validator".into(),
                        path: Some(validator_name.clone()),
                        message: err.to_string(),
                    });
                }
            }
        }
        Err(err) => {
            report.ok = false;
            report.issues.push(VerificationIssue {
                category: "body".into(),
                path: None,
                message: err.to_string(),
            });
        }
    }

    if !report.issues.is_empty() {
        report.ok = false;
    }
    report
}
