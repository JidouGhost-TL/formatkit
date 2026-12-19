//! Neutral value tree and optional JSON / RFC-4180 CSV adapters.

use crate::prelude::*;
use crate::{
    BodySpec, FieldEdit, FieldSpec, FieldType, ScalarType, SchemaDoc, SchemaError,
    TargetPayloadSpec,
};

#[cfg(feature = "csv")]
use crate::DecodedDoc;
#[cfg(feature = "csv")]
use alloc::collections::BTreeSet;
#[cfg(feature = "csv")]
use core::fmt::Write as _;

/// Neutral decoded value tree produced by [`crate::decode()`] and consumed by [`crate::patch()`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Value {
    /// Explicit NULL value (for example a NULL pointer sentinel).
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    UInt(u64),
    /// IEEE-754 floating-point or decoded fixed-point value.
    Float(f64),
    /// Decoded UTF-8 string.
    String(String),
    /// Raw byte sequence.
    Bytes(Vec<u8>),
    /// Decoupled raw byte payload paired with an optional decoded string view.
    ///
    /// Preserves the exact raw framing bytes independently of character-map
    /// decoding so untouched entries round-trip byte-identically even when a
    /// charmap is incomplete.
    TextEntry {
        /// Exact raw payload bytes (excluding framing terminator).
        raw: Vec<u8>,
        /// Decoded text when decoding succeeded; `None` if raw-only.
        text: Option<String>,
    },
    /// Decoded bitflags word paired with active flag names.
    Flags {
        /// Raw integer bitmask.
        raw: u64,
        /// Names of all bits currently set.
        active: Vec<String>,
    },
    /// Ordered sequence of values.
    Array(Vec<Value>),
    /// Key-ordered map of named child values.
    Object(BTreeMap<String, Value>),
}

impl Value {
    /// Extract this value as an `i64` if it is an integer or boolean.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::UInt(v) => i64::try_from(*v).ok(),
            Self::Bool(b) => Some(i64::from(*b)),
            Self::Flags { raw, .. } => i64::try_from(*raw).ok(),
            _ => None,
        }
    }

    /// Extract this value as a `u64` if it is a non-negative integer, bool, or flags.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::UInt(v) => Some(*v),
            Self::Int(v) => u64::try_from(*v).ok(),
            Self::Bool(b) => Some(u64::from(*b)),
            Self::Flags { raw, .. } => Some(*raw),
            _ => None,
        }
    }

    /// Extract this value as an `f64` if it is numeric.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            Self::Int(v) => Some(*v as f64),
            Self::UInt(v) => Some(*v as f64),
            _ => None,
        }
    }

    /// Extract this value as a string slice if it is [`Self::String`] or [`Self::TextEntry`] with text.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            Self::TextEntry { text: Some(s), .. } => Some(s.as_str()),
            _ => None,
        }
    }

    /// Extract this value as an object map.
    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Extract this value as an array slice.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Convert this [`Value`] into a `serde_json::Value`.
    #[cfg(feature = "json")]
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Int(v) => serde_json::Value::Number((*v).into()),
            Self::UInt(v) => serde_json::Value::Number((*v).into()),
            Self::Float(v) => serde_json::Number::from_f64(*v)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::String(s) => serde_json::Value::String(s.clone()),
            Self::Bytes(b) => serde_json::Value::Array(
                b.iter()
                    .map(|&byte| serde_json::Value::Number(byte.into()))
                    .collect(),
            ),
            Self::TextEntry { raw, text } => {
                let mut map = serde_json::Map::new();
                map.insert(
                    "raw".into(),
                    serde_json::Value::Array(
                        raw.iter()
                            .map(|&byte| serde_json::Value::Number(byte.into()))
                            .collect(),
                    ),
                );
                map.insert(
                    "text".into(),
                    match text {
                        Some(s) => serde_json::Value::String(s.clone()),
                        None => serde_json::Value::Null,
                    },
                );
                serde_json::Value::Object(map)
            }
            Self::Flags { raw, active } => {
                let mut map = serde_json::Map::new();
                map.insert("raw".into(), serde_json::Value::Number((*raw).into()));
                map.insert(
                    "active".into(),
                    serde_json::Value::Array(
                        active
                            .iter()
                            .map(|s| serde_json::Value::String(s.clone()))
                            .collect(),
                    ),
                );
                serde_json::Value::Object(map)
            }
            Self::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_json).collect())
            }
            Self::Object(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json());
                }
                serde_json::Value::Object(map)
            }
        }
    }

    /// Convert a `serde_json::Value` into a neutral [`Value`].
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

    /// Compute the minimal [`FieldEdit`] list required to transform a decoded
    /// value (`self`) into `target` according to `schema`.
    ///
    /// Uses `schema` structure rather than key-name heuristics so `Bytes`,
    /// `TextEntry`, `Flags`, `BitfieldArray`, `Array`, `Struct`, `RecordTable`,
    /// `Lut`, `PointerTable`, and `Segmented` bodies all produce exact,
    /// patchable [`FieldEdit`] paths.
    pub fn diff_edits(
        &self,
        schema: &SchemaDoc,
        target: &Self,
    ) -> Result<Vec<FieldEdit>, SchemaError> {
        diff_value_edits(schema, self, target)
    }

    /// Compute the minimal [`FieldEdit`] list required to transform a decoded
    /// value (`self`) into JSON `target` according to `schema`.
    #[cfg(feature = "json")]
    pub fn diff_json_edits(
        &self,
        schema: &SchemaDoc,
        target: &serde_json::Value,
    ) -> Result<Vec<FieldEdit>, SchemaError> {
        let target_val = Self::from_json(target);
        diff_value_edits(schema, self, &target_val)
    }
}

/// Compute the minimal [`FieldEdit`] list required to transform `original`
/// (produced by [`crate::decode()`]) into `target` according to `schema`.
pub fn diff_value_edits(
    schema: &SchemaDoc,
    original: &Value,
    target: &Value,
) -> Result<Vec<FieldEdit>, SchemaError> {
    let mut edits = Vec::new();
    diff_body(&schema.body, original, target, "", &mut edits, 0)?;
    Ok(edits)
}

fn join_path(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.to_owned()
    } else {
        format!("{prefix}.{segment}")
    }
}

fn join_indexed(prefix: &str, name: &str, idx: usize) -> String {
    if prefix.is_empty() {
        format!("{name}[{idx}]")
    } else {
        format!("{prefix}.{name}[{idx}]")
    }
}

fn edit_err(path: &str, detail: impl Into<String>) -> SchemaError {
    SchemaError::EditFailed {
        path: if path.is_empty() {
            "<root>".into()
        } else {
            path.to_owned()
        },
        detail: detail.into(),
    }
}

fn as_byte_vec(val: &Value, path: &str) -> Result<Vec<u8>, SchemaError> {
    let parse_items = |items: &[Value]| -> Result<Vec<u8>, SchemaError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let b = item
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| edit_err(path, "byte array contains value outside 0..=255"))?;
            out.push(b);
        }
        Ok(out)
    };
    match val {
        Value::Bytes(b) => Ok(b.clone()),
        Value::Array(items) => parse_items(items),
        Value::Object(map) if map.len() == 1 => match map.get("bytes") {
            Some(Value::Array(items)) => parse_items(items),
            Some(Value::Bytes(b)) => Ok(b.clone()),
            _ => Err(edit_err(path, "expected byte array")),
        },
        _ => Err(edit_err(path, "expected byte array")),
    }
}

fn diff_bytes(
    orig: Option<&Value>,
    target: &Value,
    expected_len: Option<usize>,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    let new_bytes = as_byte_vec(target, path)?;
    if let Some(len) = expected_len {
        if new_bytes.len() != len {
            return Err(edit_err(
                path,
                format!("expected {len} bytes, got {}", new_bytes.len()),
            ));
        }
    }
    if let Some(Value::Bytes(orig_bytes)) = orig {
        if orig_bytes == &new_bytes {
            return Ok(None);
        }
    }
    Ok(Some(Value::Bytes(new_bytes)))
}

fn diff_text_entry(
    orig: Option<&Value>,
    target: &Value,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    let (orig_raw, orig_text) = match orig {
        Some(Value::TextEntry { raw, text }) => (Some(raw.as_slice()), Some(text)),
        _ => (None, None),
    };
    match target {
        Value::String(s) => {
            if orig_text.and_then(|t| t.as_deref()) == Some(s.as_str()) {
                Ok(None)
            } else {
                Ok(Some(Value::String(s.clone())))
            }
        }
        Value::Bytes(b) => {
            if orig_raw == Some(b.as_slice()) {
                Ok(None)
            } else {
                Ok(Some(Value::Bytes(b.clone())))
            }
        }
        Value::TextEntry {
            raw: new_raw,
            text: new_text,
        } => {
            let text_changed = orig_text != Some(new_text);
            let raw_changed = orig_raw != Some(new_raw.as_slice());
            if !text_changed && !raw_changed {
                return Ok(None);
            }
            match new_text {
                Some(_) if text_changed && raw_changed => Err(edit_err(
                    path,
                    "conflicting `text` and `raw` text entry edits",
                )),
                Some(s) if text_changed => Ok(Some(Value::String(s.clone()))),
                None if text_changed && !raw_changed => Err(edit_err(
                    path,
                    "cannot clear text entry `text` without providing raw bytes",
                )),
                _ => Ok(Some(Value::Bytes(new_raw.clone()))),
            }
        }
        Value::Object(map) => {
            for k in map.keys() {
                if k != "text" && k != "raw" {
                    return Err(edit_err(
                        path,
                        format!("unknown key `{k}` in text entry replacement"),
                    ));
                }
            }
            let new_text = match map.get("text") {
                None => None,
                Some(Value::String(s)) => Some(Some(s.clone())),
                Some(Value::Null) => Some(None),
                Some(_) => return Err(edit_err(path, "text entry `text` must be string or null")),
            };
            let new_raw = match map.get("raw") {
                None => None,
                Some(v) => Some(as_byte_vec(v, path)?),
            };
            if new_text.is_none() && new_raw.is_none() {
                return Err(edit_err(
                    path,
                    "text entry object must contain `text` or `raw`",
                ));
            }
            let text_changed = new_text.as_ref().is_some_and(|nt| orig_text != Some(nt));
            let raw_changed = new_raw
                .as_ref()
                .is_some_and(|nr| orig_raw != Some(nr.as_slice()));
            if !text_changed && !raw_changed {
                return Ok(None);
            }
            match new_text {
                Some(Some(_)) if text_changed && raw_changed => Err(edit_err(
                    path,
                    "conflicting `text` and `raw` text entry edits",
                )),
                Some(Some(s)) if text_changed => Ok(Some(Value::String(s))),
                Some(None) if text_changed => {
                    if let Some(nr) = new_raw.filter(|_| raw_changed) {
                        Ok(Some(Value::Bytes(nr)))
                    } else {
                        Err(edit_err(
                            path,
                            "cannot set text entry `text` to null without modifying `raw`",
                        ))
                    }
                }
                _ => Ok(Some(Value::Bytes(new_raw.expect("raw changed")))),
            }
        }
        _ => Err(edit_err(path, "unsupported replacement for text entry")),
    }
}

fn flag_mask_from_names(
    items: &[Value],
    flags: &BTreeMap<u8, String>,
    path: &str,
) -> Result<u64, SchemaError> {
    let mut mask = 0u64;
    for item in items {
        let name = item
            .as_str()
            .ok_or_else(|| edit_err(path, "flag array entries must be strings"))?;
        let bit = flags
            .iter()
            .find_map(|(&b, n)| (n == name).then_some(b))
            .ok_or_else(|| edit_err(path, format!("unknown flag `{name}`")))?;
        if bit >= 64 {
            return Err(SchemaError::InvalidSchema(format!(
                "Bitflags bit index {bit} must be < 64"
            )));
        }
        mask |= 1u64 << bit;
    }
    Ok(mask)
}

fn named_flags_mask(flags: &BTreeMap<u8, String>) -> Result<u64, SchemaError> {
    let mut mask = 0u64;
    for &bit in flags.keys() {
        if bit >= 64 {
            return Err(SchemaError::InvalidSchema(format!(
                "Bitflags bit index {bit} must be < 64"
            )));
        }
        mask |= 1u64 << bit;
    }
    Ok(mask)
}

fn diff_flags(
    orig: Option<&Value>,
    target: &Value,
    flags: &BTreeMap<u8, String>,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    let (orig_raw, orig_active) = match orig {
        Some(Value::Flags { raw, active }) => (Some(*raw), Some(active.as_slice())),
        _ => (None, None),
    };
    match target {
        Value::UInt(u) => Ok((orig_raw != Some(*u)).then_some(Value::UInt(*u))),
        Value::Int(i) => {
            let u = u64::try_from(*i)
                .map_err(|_| edit_err(path, "bitflags integer must be non-negative"))?;
            Ok((orig_raw != Some(u)).then_some(Value::UInt(u)))
        }
        Value::Array(items) => {
            let named_mask = named_flags_mask(flags)?;
            let active_mask = flag_mask_from_names(items, flags, path)?;
            let merged = (orig_raw.unwrap_or(0) & !named_mask) | active_mask;
            Ok((orig_raw != Some(merged)).then_some(Value::UInt(merged)))
        }
        Value::Flags {
            raw: new_raw,
            active: new_active,
        } => {
            let raw_changed = orig_raw != Some(*new_raw);
            let active_changed = orig_active != Some(new_active.as_slice());
            if !raw_changed && !active_changed {
                return Ok(None);
            }
            let named_mask = named_flags_mask(flags)?;
            let active_vals: Vec<Value> = new_active.iter().cloned().map(Value::String).collect();
            let active_mask = flag_mask_from_names(&active_vals, flags, path)?;
            if raw_changed && active_changed && (*new_raw & named_mask) != active_mask {
                return Err(edit_err(
                    path,
                    "conflicting `raw` and `active` bitflags edits",
                ));
            }
            let chosen = if raw_changed {
                *new_raw
            } else {
                (orig_raw.unwrap_or(0) & !named_mask) | active_mask
            };
            Ok((orig_raw != Some(chosen)).then_some(Value::UInt(chosen)))
        }
        Value::Object(map) => {
            for k in map.keys() {
                if k != "raw" && k != "active" {
                    return Err(edit_err(
                        path,
                        format!("unknown key `{k}` in bitflags replacement"),
                    ));
                }
            }
            let new_raw = match map.get("raw") {
                None => None,
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| edit_err(path, "bitflags `raw` must be unsigned integer"))?,
                ),
            };
            let new_active = match map.get("active") {
                None => None,
                Some(Value::Array(items)) => {
                    let mut names = Vec::with_capacity(items.len());
                    for item in items {
                        names.push(
                            item.as_str()
                                .ok_or_else(|| edit_err(path, "bitflags `active` must be strings"))?
                                .to_owned(),
                        );
                    }
                    let mask = flag_mask_from_names(items, flags, path)?;
                    Some((names, mask))
                }
                Some(_) => return Err(edit_err(path, "bitflags `active` must be an array")),
            };
            if new_raw.is_none() && new_active.is_none() {
                return Err(edit_err(
                    path,
                    "bitflags object must contain `raw` or `active`",
                ));
            }
            let raw_changed = new_raw.is_some_and(|r| orig_raw != Some(r));
            let active_changed = new_active
                .as_ref()
                .is_some_and(|(names, _)| orig_active != Some(names.as_slice()));
            if !raw_changed && !active_changed {
                return Ok(None);
            }
            let named_mask = named_flags_mask(flags)?;
            if let (Some(r), Some((_, a_mask))) = (new_raw, &new_active) {
                if raw_changed && active_changed && (r & named_mask) != *a_mask {
                    return Err(edit_err(
                        path,
                        "conflicting `raw` and `active` bitflags edits",
                    ));
                }
            }
            let chosen = if raw_changed {
                new_raw.expect("raw changed")
            } else {
                (orig_raw.unwrap_or(0) & !named_mask) | new_active.expect("active changed").1
            };
            Ok((orig_raw != Some(chosen)).then_some(Value::UInt(chosen)))
        }
        _ => Err(edit_err(path, "unsupported replacement for bitflags")),
    }
}

fn diff_scalar(
    orig: Option<&Value>,
    target: &Value,
    scalar: ScalarType,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    match scalar {
        ScalarType::U8 | ScalarType::U16 | ScalarType::U24 | ScalarType::U32 | ScalarType::U64 => {
            let new_v = target
                .as_u64()
                .ok_or_else(|| edit_err(path, "expected unsigned integer"))?;
            Ok((orig.and_then(Value::as_u64) != Some(new_v)).then_some(Value::UInt(new_v)))
        }
        ScalarType::I8 | ScalarType::I16 | ScalarType::I24 | ScalarType::I32 | ScalarType::I64 => {
            let new_v = target
                .as_i64()
                .ok_or_else(|| edit_err(path, "expected signed integer"))?;
            Ok((orig.and_then(Value::as_i64) != Some(new_v)).then_some(Value::Int(new_v)))
        }
        ScalarType::F32 | ScalarType::F64 => {
            let new_v = target
                .as_f64()
                .ok_or_else(|| edit_err(path, "expected float"))?;
            if !new_v.is_finite() {
                return Err(edit_err(path, "float value must be finite"));
            }
            Ok((orig.and_then(Value::as_f64) != Some(new_v)).then_some(Value::Float(new_v)))
        }
    }
}

fn diff_uint(
    orig: Option<&Value>,
    target: &Value,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    let new_v = target
        .as_u64()
        .ok_or_else(|| edit_err(path, "expected unsigned integer"))?;
    Ok((orig.and_then(Value::as_u64) != Some(new_v)).then_some(Value::UInt(new_v)))
}

fn diff_int(
    orig: Option<&Value>,
    target: &Value,
    path: &str,
) -> Result<Option<Value>, SchemaError> {
    let new_v = target
        .as_i64()
        .ok_or_else(|| edit_err(path, "expected signed integer"))?;
    Ok((orig.and_then(Value::as_i64) != Some(new_v)).then_some(Value::Int(new_v)))
}

fn normalize_field_value(
    field_type: &FieldType,
    orig: Option<&Value>,
    target: &Value,
    path: &str,
    depth: usize,
) -> Result<Option<Value>, SchemaError> {
    crate::decode::check_depth(depth)?;
    match field_type {
        FieldType::U8
        | FieldType::U16
        | FieldType::U24
        | FieldType::U32
        | FieldType::U64
        | FieldType::PackedBcd { .. } => diff_uint(orig, target, path),
        FieldType::I8 | FieldType::I16 | FieldType::I24 | FieldType::I32 | FieldType::I64 => {
            diff_int(orig, target, path)
        }
        FieldType::F32 | FieldType::F64 | FieldType::FixedPoint { .. } => {
            let new_v = target
                .as_f64()
                .ok_or_else(|| edit_err(path, "expected numeric value"))?;
            if !new_v.is_finite() {
                return Err(edit_err(path, "numeric value must be finite"));
            }
            Ok((orig.and_then(Value::as_f64) != Some(new_v)).then_some(Value::Float(new_v)))
        }
        FieldType::Bool => {
            let b = match target {
                Value::Bool(b) => *b,
                Value::Int(i) => *i != 0,
                Value::UInt(u) => *u != 0,
                _ => return Err(edit_err(path, "expected boolean")),
            };
            let orig_b = orig.and_then(|v| match v {
                Value::Bool(b) => Some(*b),
                _ => None,
            });
            Ok((orig_b != Some(b)).then_some(Value::Bool(b)))
        }
        FieldType::Bitfield { signed, .. } => {
            if *signed {
                diff_int(orig, target, path)
            } else {
                diff_uint(orig, target, path)
            }
        }
        FieldType::Bitflags { flags, .. } => diff_flags(orig, target, flags, path),
        FieldType::BitfieldArray { count, .. } => {
            let items = target
                .as_array()
                .ok_or_else(|| edit_err(path, "expected array for BitfieldArray"))?;
            if items.len() != *count {
                return Err(edit_err(
                    path,
                    format!("expected {count} elements, got {}", items.len()),
                ));
            }
            let orig_items = orig.and_then(Value::as_array);
            let mut normalized = Vec::with_capacity(*count);
            let mut changed = orig_items.is_none_or(|oa| oa.len() != *count);
            for (i, item) in items.iter().enumerate() {
                let u = item
                    .as_u64()
                    .ok_or_else(|| edit_err(path, "BitfieldArray entries must be unsigned"))?;
                if let Some(oa) = orig_items {
                    if oa.get(i).and_then(Value::as_u64) != Some(u) {
                        changed = true;
                    }
                }
                normalized.push(Value::UInt(u));
            }
            Ok(changed.then_some(Value::Array(normalized)))
        }
        FieldType::FixedString { .. } => match target {
            Value::String(s) => {
                let unchanged = orig
                    .and_then(|v| match v {
                        Value::String(os) => Some(os == s),
                        _ => None,
                    })
                    .unwrap_or(false);
                Ok((!unchanged).then(|| Value::String(s.clone())))
            }
            Value::Bytes(b) => Ok(Some(Value::Bytes(b.clone()))),
            Value::TextEntry { .. } => diff_text_entry(orig, target, path),
            _ => Err(edit_err(path, "expected string or bytes for FixedString")),
        },
        FieldType::TerminatedString { .. } => diff_text_entry(orig, target, path),
        FieldType::Bytes { len } | FieldType::OpaqueBytes { len } => {
            diff_bytes(orig, target, Some(*len), path)
        }
        FieldType::Array { elem, count, .. } => {
            let items = target
                .as_array()
                .ok_or_else(|| edit_err(path, "expected array"))?;
            if items.len() != *count {
                return Err(edit_err(
                    path,
                    format!("expected {count} elements, got {}", items.len()),
                ));
            }
            let orig_items = orig.and_then(Value::as_array);
            let mut out_items = Vec::with_capacity(*count);
            let mut changed = orig_items.is_none_or(|oa| oa.len() != *count);
            for (i, tv) in items.iter().enumerate() {
                let ov = orig_items.and_then(|oa| oa.get(i));
                let elem_path = format!("{path}[{i}]");
                match normalize_field_value(elem, ov, tv, &elem_path, depth + 1)? {
                    Some(norm) => {
                        changed = true;
                        out_items.push(norm);
                    }
                    None => out_items.push(ov.expect("unchanged implies orig present").clone()),
                }
            }
            Ok(changed.then_some(Value::Array(out_items)))
        }
        FieldType::Struct { fields, .. } => {
            let map = target
                .as_object()
                .ok_or_else(|| edit_err(path, "expected object for Struct"))?;
            for k in map.keys() {
                if !fields.iter().any(|f| &f.name == k) {
                    return Err(edit_err(path, format!("unknown struct field `{k}`")));
                }
            }
            let orig_map = orig.and_then(Value::as_object);
            let mut out_map = BTreeMap::new();
            let mut changed = orig_map.is_none();
            for f in fields {
                let ov = orig_map.and_then(|m| m.get(&f.name));
                let sub_path = join_path(path, &f.name);
                if let Some(tv) = map.get(&f.name) {
                    match normalize_field_value(&f.field_type, ov, tv, &sub_path, depth + 1)? {
                        Some(norm) => {
                            changed = true;
                            out_map.insert(f.name.clone(), norm);
                        }
                        None => {
                            out_map.insert(
                                f.name.clone(),
                                ov.expect("unchanged implies orig").clone(),
                            );
                        }
                    }
                } else if let Some(ov) = ov {
                    out_map.insert(f.name.clone(), ov.clone());
                }
            }
            Ok(changed.then_some(Value::Object(out_map)))
        }
        FieldType::Pointer {
            target: ptr_tgt, ..
        } => {
            if pointer_value_unchanged(orig, target, ptr_tgt, path, depth + 1)? {
                Ok(None)
            } else {
                Err(edit_err(
                    path,
                    "direct patching of inline Pointer fields is not supported",
                ))
            }
        }
    }
}

fn pointer_value_unchanged(
    orig: Option<&Value>,
    target: &Value,
    ptr_tgt: &TargetPayloadSpec,
    path: &str,
    depth: usize,
) -> Result<bool, SchemaError> {
    let Some(ov) = orig else {
        return Ok(false);
    };
    if ov == &Value::Null || target == &Value::Null {
        return Ok(ov == target);
    }
    match ptr_tgt {
        TargetPayloadSpec::TerminatedString { .. } => {
            Ok(diff_text_entry(Some(ov), target, path)?.is_none())
        }
        TargetPayloadSpec::RawBytes { len } => {
            Ok(diff_bytes(Some(ov), target, *len, path)?.is_none())
        }
        TargetPayloadSpec::FixedStruct { fields, .. } => {
            let mut tmp = Vec::new();
            diff_field_list(fields, ov, target, path, &mut tmp, depth + 1)?;
            Ok(tmp.is_empty())
        }
        TargetPayloadSpec::CountedRecords { fields, .. } => {
            diff_counted_records(fields, ov, target, path, depth + 1).map(|v| v.is_empty())
        }
    }
}

fn diff_field(
    field_type: &FieldType,
    orig: Option<&Value>,
    target: &Value,
    path: &str,
    out: &mut Vec<FieldEdit>,
    depth: usize,
) -> Result<(), SchemaError> {
    crate::decode::check_depth(depth)?;
    match field_type {
        FieldType::Struct { fields, .. } => {
            let map = target
                .as_object()
                .ok_or_else(|| edit_err(path, "expected object for Struct"))?;
            for k in map.keys() {
                if !fields.iter().any(|f| &f.name == k) {
                    return Err(edit_err(path, format!("unknown struct field `{k}`")));
                }
            }
            let orig_map = orig.and_then(Value::as_object);
            for f in fields {
                if let Some(tv) = map.get(&f.name) {
                    let ov = orig_map.and_then(|m| m.get(&f.name));
                    let sub_path = join_path(path, &f.name);
                    diff_field(&f.field_type, ov, tv, &sub_path, out, depth + 1)?;
                }
            }
            Ok(())
        }
        FieldType::Array { elem, count, .. } => {
            let items = target
                .as_array()
                .ok_or_else(|| edit_err(path, "expected array"))?;
            if items.len() != *count {
                return Err(edit_err(
                    path,
                    format!("expected {count} elements, got {}", items.len()),
                ));
            }
            let orig_items = orig.and_then(Value::as_array);
            if orig_items.is_some_and(|oa| oa.len() != *count) {
                return Err(edit_err(path, "original array length mismatch"));
            }
            for (i, tv) in items.iter().enumerate() {
                let ov = orig_items.and_then(|oa| oa.get(i));
                let elem_path = format!("{path}[{i}]");
                if matches!(
                    elem.as_ref(),
                    FieldType::Struct { .. } | FieldType::Array { .. }
                ) {
                    diff_field(elem, ov, tv, &elem_path, out, depth + 1)?;
                } else if let Some(norm) =
                    normalize_field_value(elem, ov, tv, &elem_path, depth + 1)?
                {
                    out.push(FieldEdit::new(elem_path, norm));
                }
            }
            Ok(())
        }
        other => {
            if let Some(norm) = normalize_field_value(other, orig, target, path, depth + 1)? {
                out.push(FieldEdit::new(path, norm));
            }
            Ok(())
        }
    }
}

fn diff_field_list(
    fields: &[FieldSpec],
    orig: &Value,
    target: &Value,
    prefix: &str,
    out: &mut Vec<FieldEdit>,
    depth: usize,
) -> Result<(), SchemaError> {
    let orig_map = orig
        .as_object()
        .ok_or_else(|| edit_err(prefix, "original decoded value is not an object"))?;
    let target_map = target
        .as_object()
        .ok_or_else(|| edit_err(prefix, "expected object for schema fields"))?;
    for k in target_map.keys() {
        if !fields.iter().any(|f| &f.name == k) {
            return Err(edit_err(
                &join_path(prefix, k),
                format!("unknown field `{k}`"),
            ));
        }
    }
    for f in fields {
        if let Some(tv) = target_map.get(&f.name) {
            let ov = orig_map.get(&f.name);
            let f_path = join_path(prefix, &f.name);
            diff_field(&f.field_type, ov, tv, &f_path, out, depth + 1)?;
        }
    }
    Ok(())
}

fn diff_counted_records(
    fields: &[FieldSpec],
    orig: &Value,
    target: &Value,
    entry_path: &str,
    depth: usize,
) -> Result<Vec<FieldEdit>, SchemaError> {
    let orig_map = orig
        .as_object()
        .ok_or_else(|| edit_err(entry_path, "original counted records is not an object"))?;
    let target_map = target
        .as_object()
        .ok_or_else(|| edit_err(entry_path, "expected object for CountedRecords"))?;
    for k in target_map.keys() {
        if k != "count" && k != "records" {
            return Err(edit_err(
                &join_path(entry_path, k),
                format!("unknown CountedRecords key `{k}`"),
            ));
        }
    }
    if let Some(target_count) = target_map.get("count") {
        let orig_count = orig_map.get("count").and_then(Value::as_u64);
        if target_count.as_u64() != orig_count || orig_count.is_none() {
            return Err(edit_err(
                &join_path(entry_path, "count"),
                "CountedRecords `count` cannot be edited directly",
            ));
        }
    }
    let Some(target_records_val) = target_map.get("records") else {
        return Ok(Vec::new());
    };
    let orig_records = orig_map
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(|| edit_err(entry_path, "original `records` is not an array"))?;
    let target_records = target_records_val
        .as_array()
        .ok_or_else(|| edit_err(&join_path(entry_path, "records"), "expected records array"))?;
    if target_records.len() != orig_records.len() {
        return Err(edit_err(
            &join_path(entry_path, "records"),
            format!(
                "record count mismatch ({} vs original {})",
                target_records.len(),
                orig_records.len()
            ),
        ));
    }
    let mut out = Vec::new();
    for (j, (orec, trec)) in orig_records.iter().zip(target_records.iter()).enumerate() {
        let rec_prefix = join_indexed(entry_path, "records", j);
        diff_field_list(fields, orec, trec, &rec_prefix, &mut out, depth + 1)?;
    }
    Ok(out)
}

fn diff_body(
    body: &BodySpec,
    orig: &Value,
    target: &Value,
    prefix: &str,
    out: &mut Vec<FieldEdit>,
    depth: usize,
) -> Result<(), SchemaError> {
    crate::decode::check_depth(depth)?;
    match body {
        BodySpec::SparseFields { fields } => {
            diff_field_list(fields, orig, target, prefix, out, depth + 1)
        }
        BodySpec::RecordTable {
            fields,
            discriminator,
            ..
        } => {
            let orig_map = orig
                .as_object()
                .ok_or_else(|| edit_err(prefix, "original RecordTable is not an object"))?;
            let target_map = target
                .as_object()
                .ok_or_else(|| edit_err(prefix, "expected object for RecordTable"))?;
            for k in target_map.keys() {
                if k != "rows" {
                    return Err(edit_err(
                        &join_path(prefix, k),
                        format!("unknown RecordTable key `{k}`"),
                    ));
                }
            }
            let Some(target_rows_val) = target_map.get("rows") else {
                return Ok(());
            };
            let orig_rows = orig_map
                .get("rows")
                .and_then(Value::as_array)
                .ok_or_else(|| edit_err(prefix, "original `rows` is not an array"))?;
            let target_rows = target_rows_val
                .as_array()
                .ok_or_else(|| edit_err(&join_path(prefix, "rows"), "expected rows array"))?;
            if target_rows.len() != orig_rows.len() {
                return Err(edit_err(
                    &join_path(prefix, "rows"),
                    format!(
                        "row count mismatch ({} vs original {})",
                        target_rows.len(),
                        orig_rows.len()
                    ),
                ));
            }
            for (i, (orig_row, target_row)) in orig_rows.iter().zip(target_rows.iter()).enumerate()
            {
                let row_prefix = join_indexed(prefix, "rows", i);
                let orig_row_map = orig_row
                    .as_object()
                    .ok_or_else(|| edit_err(&row_prefix, "original row is not an object"))?;
                let target_row_map = target_row
                    .as_object()
                    .ok_or_else(|| edit_err(&row_prefix, "expected object for table row"))?;

                let mut active_variant = None;
                let mut variant_switched = false;
                if let Some(disc) = discriminator {
                    let orig_variant_name = orig_row_map.get("_variant").and_then(Value::as_str);
                    let orig_variant = orig_variant_name
                        .and_then(|name| disc.variants.values().find(|v| v.name == name));
                    let tag_field = fields.iter().find(|f| f.offset == disc.tag_offset);
                    if let Some(tf) = tag_field {
                        if let Some(new_tag_val) = target_row_map.get(&tf.name) {
                            let new_tag = new_tag_val.as_u64();
                            let old_tag = orig_row_map.get(&tf.name).and_then(Value::as_u64);
                            if new_tag != old_tag {
                                let new_tag_u64 = new_tag.ok_or_else(|| {
                                    edit_err(
                                        &join_path(&row_prefix, &tf.name),
                                        "expected unsigned discriminator tag",
                                    )
                                })?;
                                let v = disc.variants.get(&new_tag_u64).ok_or_else(|| {
                                    edit_err(
                                        &join_path(&row_prefix, &tf.name),
                                        format!("unknown tagged-union discriminator {new_tag_u64}"),
                                    )
                                })?;
                                active_variant = Some(v);
                                variant_switched = true;
                            } else {
                                active_variant = orig_variant;
                            }
                        } else {
                            active_variant = orig_variant;
                        }
                    } else {
                        active_variant = orig_variant;
                    }

                    if let Some(tv) = target_row_map.get("_variant") {
                        let expected_name = active_variant.map(|v| v.name.as_str());
                        if !variant_switched && tv.as_str() != expected_name {
                            return Err(edit_err(
                                &join_path(&row_prefix, "_variant"),
                                "`_variant` cannot be changed without changing the discriminator tag",
                            ));
                        }
                        if variant_switched
                            && tv.as_str() != expected_name
                            && tv.as_str() != orig_variant_name
                        {
                            return Err(edit_err(
                                &join_path(&row_prefix, "_variant"),
                                "replacement `_variant` does not match discriminator tag",
                            ));
                        }
                    }
                }

                let variant_fields: &[FieldSpec] =
                    active_variant.map_or(&[], |v| v.fields.as_slice());
                for k in target_row_map.keys() {
                    if k == "_variant" && discriminator.is_some() {
                        continue;
                    }
                    if !fields.iter().any(|f| &f.name == k)
                        && !variant_fields.iter().any(|f| &f.name == k)
                    {
                        return Err(edit_err(
                            &join_path(&row_prefix, k),
                            format!("unknown row field `{k}`"),
                        ));
                    }
                }

                for f in fields {
                    if let Some(tv) = target_row_map.get(&f.name) {
                        let ov = orig_row_map.get(&f.name);
                        let f_path = join_path(&row_prefix, &f.name);
                        diff_field(&f.field_type, ov, tv, &f_path, out, depth + 1)?;
                    }
                }
                for vf in variant_fields {
                    if let Some(tv) = target_row_map.get(&vf.name) {
                        let ov = if variant_switched {
                            None
                        } else {
                            orig_row_map.get(&vf.name)
                        };
                        let f_path = join_path(&row_prefix, &vf.name);
                        diff_field(&vf.field_type, ov, tv, &f_path, out, depth + 1)?;
                    }
                }
            }
            Ok(())
        }
        BodySpec::Lut { elem, .. } => {
            let orig_map = orig
                .as_object()
                .ok_or_else(|| edit_err(prefix, "original Lut is not an object"))?;
            let target_map = target
                .as_object()
                .ok_or_else(|| edit_err(prefix, "expected object for Lut"))?;
            for k in target_map.keys() {
                if k != "lut" {
                    return Err(edit_err(
                        &join_path(prefix, k),
                        format!("unknown Lut key `{k}`"),
                    ));
                }
            }
            let Some(target_lut_val) = target_map.get("lut") else {
                return Ok(());
            };
            let orig_lut = orig_map
                .get("lut")
                .and_then(Value::as_array)
                .ok_or_else(|| edit_err(prefix, "original `lut` is not an array"))?;
            let target_lut = target_lut_val
                .as_array()
                .ok_or_else(|| edit_err(&join_path(prefix, "lut"), "expected lut array"))?;
            if target_lut.len() != orig_lut.len() {
                return Err(edit_err(
                    &join_path(prefix, "lut"),
                    format!(
                        "LUT length mismatch ({} vs original {})",
                        target_lut.len(),
                        orig_lut.len()
                    ),
                ));
            }
            for (i, (ov, tv)) in orig_lut.iter().zip(target_lut.iter()).enumerate() {
                let elem_path = join_indexed(prefix, "lut", i);
                if let Some(norm) = diff_scalar(Some(ov), tv, *elem, &elem_path)? {
                    out.push(FieldEdit::new(elem_path, norm));
                }
            }
            Ok(())
        }
        BodySpec::PointerTable {
            target: payload_spec,
            ..
        } => {
            let orig_map = orig
                .as_object()
                .ok_or_else(|| edit_err(prefix, "original PointerTable is not an object"))?;
            let target_map = target
                .as_object()
                .ok_or_else(|| edit_err(prefix, "expected object for PointerTable"))?;
            for k in target_map.keys() {
                if k != "entries" {
                    return Err(edit_err(
                        &join_path(prefix, k),
                        format!("unknown PointerTable key `{k}`"),
                    ));
                }
            }
            let Some(target_entries_val) = target_map.get("entries") else {
                return Ok(());
            };
            let orig_entries = orig_map
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| edit_err(prefix, "original `entries` is not an array"))?;
            let target_entries = target_entries_val
                .as_array()
                .ok_or_else(|| edit_err(&join_path(prefix, "entries"), "expected entries array"))?;
            if target_entries.len() != orig_entries.len() {
                return Err(edit_err(
                    &join_path(prefix, "entries"),
                    format!(
                        "entries count mismatch ({} vs original {})",
                        target_entries.len(),
                        orig_entries.len()
                    ),
                ));
            }
            for (i, (ov, tv)) in orig_entries.iter().zip(target_entries.iter()).enumerate() {
                let entry_path = join_indexed(prefix, "entries", i);
                if tv == &Value::Null {
                    if ov != &Value::Null {
                        out.push(FieldEdit::new(entry_path, Value::Null));
                    }
                    continue;
                }
                if ov == &Value::Null {
                    match payload_spec {
                        TargetPayloadSpec::TerminatedString { .. } => {
                            if let Some(norm) = diff_text_entry(None, tv, &entry_path)? {
                                out.push(FieldEdit::new(entry_path, norm));
                            }
                        }
                        TargetPayloadSpec::RawBytes { len } => {
                            if let Some(norm) = diff_bytes(None, tv, *len, &entry_path)? {
                                out.push(FieldEdit::new(entry_path, norm));
                            }
                        }
                        TargetPayloadSpec::FixedStruct { .. }
                        | TargetPayloadSpec::CountedRecords { .. } => {
                            return Err(edit_err(
                                &entry_path,
                                "cannot materialize NULL struct or counted-records pointer entry",
                            ));
                        }
                    }
                    continue;
                }
                match payload_spec {
                    TargetPayloadSpec::TerminatedString { .. } => {
                        if let Some(norm) = diff_text_entry(Some(ov), tv, &entry_path)? {
                            out.push(FieldEdit::new(entry_path, norm));
                        }
                    }
                    TargetPayloadSpec::RawBytes { len } => {
                        if let Some(norm) = diff_bytes(Some(ov), tv, *len, &entry_path)? {
                            out.push(FieldEdit::new(entry_path, norm));
                        }
                    }
                    TargetPayloadSpec::FixedStruct { fields, .. } => {
                        diff_field_list(fields, ov, tv, &entry_path, out, depth + 1)?;
                    }
                    TargetPayloadSpec::CountedRecords { fields, .. } => {
                        out.extend(diff_counted_records(
                            fields,
                            ov,
                            tv,
                            &entry_path,
                            depth + 1,
                        )?);
                    }
                }
            }
            Ok(())
        }
        BodySpec::Container { .. } => {
            if !values_json_equiv(orig, target, depth + 1)? {
                return Err(edit_err(
                    prefix,
                    "container archive repacking must be performed at the member level",
                ));
            }
            Ok(())
        }
        BodySpec::Segmented { segments } => {
            let orig_map = orig
                .as_object()
                .ok_or_else(|| edit_err(prefix, "original Segmented value is not an object"))?;
            let target_map = target
                .as_object()
                .ok_or_else(|| edit_err(prefix, "expected object for Segmented"))?;
            for k in target_map.keys() {
                if !segments.iter().any(|s| &s.name == k) {
                    return Err(edit_err(
                        &join_path(prefix, k),
                        format!("unknown segment `{k}`"),
                    ));
                }
            }
            for seg in segments {
                if let Some(tv) = target_map.get(&seg.name) {
                    let seg_prefix = join_path(prefix, &seg.name);
                    let ov = orig_map.get(&seg.name).ok_or_else(|| {
                        edit_err(&seg_prefix, "original segment missing from decoded value")
                    })?;
                    diff_body(&seg.body, ov, tv, &seg_prefix, out, depth + 1)?;
                }
            }
            Ok(())
        }
    }
}

fn float_eq_u64(f: f64, u: u64) -> bool {
    // 2^64 is exact in IEEE-754 f64; any finite f in [0, 2^64) casts to u64 without saturation.
    const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
    if !f.is_finite() || !(0.0..TWO_POW_64).contains(&f) {
        return false;
    }
    let from_f = f as u64;
    from_f == u && (from_f as f64) == f
}

fn float_eq_i64(f: f64, i: i64) -> bool {
    if i >= 0 {
        return float_eq_u64(f, i as u64);
    }
    // -2^63 is exact in IEEE-754 f64.
    const NEG_TWO_POW_63: f64 = -9_223_372_036_854_775_808.0;
    if !f.is_finite() || !(NEG_TWO_POW_63..0.0).contains(&f) {
        return false;
    }
    let from_f = f as i64;
    from_f == i && (from_f as f64) == f
}

fn bytes_eq_array(bytes: &[u8], items: &[Value]) -> bool {
    bytes.len() == items.len()
        && bytes
            .iter()
            .zip(items.iter())
            .all(|(&byte, item)| item.as_u64() == Some(u64::from(byte)))
}

fn bytes_eq_value(bytes: &[u8], val: &Value) -> bool {
    match val {
        Value::Bytes(other) => bytes == other.as_slice(),
        Value::Array(items) => bytes_eq_array(bytes, items),
        _ => false,
    }
}

fn values_json_equiv(a: &Value, b: &Value, depth: usize) -> Result<bool, SchemaError> {
    crate::decode::check_depth(depth)?;
    Ok(match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::UInt(x), Value::UInt(y)) => x == y,
        (Value::Int(x), Value::UInt(y)) | (Value::UInt(y), Value::Int(x)) => {
            u64::try_from(*x).ok() == Some(*y)
        }
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::Float(f), Value::UInt(u)) | (Value::UInt(u), Value::Float(f)) => {
            float_eq_u64(*f, *u)
        }
        (Value::Float(f), Value::Int(i)) | (Value::Int(i), Value::Float(f)) => float_eq_i64(*f, *i),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Bytes(x), Value::Bytes(y)) => x == y,
        (Value::Bytes(bytes), Value::Array(items)) | (Value::Array(items), Value::Bytes(bytes)) => {
            bytes_eq_array(bytes, items)
        }
        (Value::TextEntry { raw: r1, text: t1 }, Value::TextEntry { raw: r2, text: t2 }) => {
            r1 == r2 && t1 == t2
        }
        (Value::TextEntry { raw, text }, Value::Object(map))
        | (Value::Object(map), Value::TextEntry { raw, text }) => {
            map.len() == 2
                && map.get("raw").is_some_and(|rv| bytes_eq_value(raw, rv))
                && map.get("text").is_some_and(|tv| match (text, tv) {
                    (Some(s1), Value::String(s2)) => s1 == s2,
                    (None, Value::Null) => true,
                    _ => false,
                })
        }
        (
            Value::Flags {
                raw: r1,
                active: a1,
            },
            Value::Flags {
                raw: r2,
                active: a2,
            },
        ) => r1 == r2 && a1 == a2,
        (Value::Flags { raw, active }, Value::Object(map))
        | (Value::Object(map), Value::Flags { raw, active }) => {
            if map.len() != 2 {
                return Ok(false);
            }
            let Some(rv) = map.get("raw") else {
                return Ok(false);
            };
            if !values_json_equiv(&Value::UInt(*raw), rv, depth + 1)? {
                return Ok(false);
            }
            let Some(Value::Array(items)) = map.get("active") else {
                return Ok(false);
            };
            items.len() == active.len()
                && items
                    .iter()
                    .zip(active.iter())
                    .all(|(item, name)| item.as_str() == Some(name.as_str()))
        }
        (Value::Array(xs), Value::Array(ys)) => {
            if xs.len() != ys.len() {
                return Ok(false);
            }
            for (x, y) in xs.iter().zip(ys.iter()) {
                if !values_json_equiv(x, y, depth + 1)? {
                    return Ok(false);
                }
            }
            true
        }
        (Value::Object(xm), Value::Object(ym)) => {
            if xm.len() != ym.len() {
                return Ok(false);
            }
            for (k, xv) in xm {
                let Some(yv) = ym.get(k) else {
                    return Ok(false);
                };
                if !values_json_equiv(xv, yv, depth + 1)? {
                    return Ok(false);
                }
            }
            true
        }
        _ => false,
    })
}

#[cfg(feature = "json")]
impl crate::SchemaDoc {
    /// Deserialize a [`crate::SchemaDoc`] from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, SchemaError> {
        serde_json::from_str(json).map_err(|e| SchemaError::Json(e.to_string()))
    }

    /// Serialize this [`crate::SchemaDoc`] to compact JSON.
    pub fn to_json(&self) -> Result<String, SchemaError> {
        serde_json::to_string(self).map_err(|e| SchemaError::Json(e.to_string()))
    }

    /// Serialize this [`crate::SchemaDoc`] to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, SchemaError> {
        serde_json::to_string_pretty(self).map_err(|e| SchemaError::Json(e.to_string()))
    }
}

#[cfg(feature = "csv")]
fn escape_csv_cell(cell: &str, out: &mut String) {
    let needs_quotes =
        cell.contains(',') || cell.contains('"') || cell.contains('\n') || cell.contains('\r');
    if !needs_quotes {
        out.push_str(cell);
        return;
    }
    out.push('"');
    for ch in cell.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

/// Format a single CSV cell according to RFC-4180 quoting rules.
///
/// Wraps `cell` in double quotes and doubles embedded `"` characters whenever
/// `cell` contains `,`, `"`, `\n`, or `\r`; otherwise returns `cell` unchanged.
#[cfg(feature = "csv")]
#[must_use]
pub fn format_csv_cell(cell: &str) -> String {
    let mut out = String::with_capacity(cell.len());
    escape_csv_cell(cell, &mut out);
    out
}

/// Format a schema [`Value`] as an unescaped CSV cell string.
///
/// - `Null` formats as `""`.
/// - `Bool`, `Int`, `UInt`, `Float`, and `Flags` (raw bitmask) format as decimal/keyword text.
/// - `String` and decoded `TextEntry` format as their text content.
/// - `Bytes` and raw `TextEntry` format as lowercase hexadecimal.
/// - `Array` and `Object` format as `;`-separated compact summaries.
///
/// Pass the result to [`format_csv_cell`] when emitting RFC-4180 CSV rows.
#[cfg(feature = "csv")]
#[must_use]
pub fn value_to_csv_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => {
            if *b {
                "true".into()
            } else {
                "false".into()
            }
        }
        Value::Int(v) => v.to_string(),
        Value::UInt(v) => v.to_string(),
        Value::Float(v) => v.to_string(),
        Value::String(s) => s.clone(),
        Value::TextEntry { text: Some(s), .. } => s.clone(),
        Value::TextEntry { raw, text: None } | Value::Bytes(raw) => {
            formatkit_layout::format_hex_bytes(raw)
        }
        Value::Flags { raw, .. } => raw.to_string(),
        Value::Array(items) => {
            let mut s = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    s.push(';');
                }
                s.push_str(&value_to_csv_cell(item));
            }
            s
        }
        Value::Object(map) => {
            let mut s = String::new();
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    s.push(';');
                }
                s.push_str(k);
                s.push('=');
                s.push_str(&value_to_csv_cell(v));
            }
            s
        }
    }
}

/// Export a decoded `RecordTable` document to RFC-4180 CSV text.
///
/// The first row contains column headers (sorted union of all row keys, with
/// `row_index` prepended). Row objects must not contain a field named
/// `row_index`, which is reserved for the prepended row-index column.
///
/// To distinguish an explicit empty string from an absent field or `Value::Null`:
/// - Absent fields and `Value::Null` are emitted as unquoted empty cells (`,`),
///   which importers treat as unchanged.
/// - Explicit empty strings (`Value::String("")` and empty decoded `TextEntry`)
///   are emitted as RFC-4180 quoted empty cells (`""`), which importers treat as
///   an explicit empty-string edit.
///
/// When a [`SchemaDoc`] is available, prefer [`csv_to_edits_for_schema`] for
/// lossless typed reimport.
#[cfg(feature = "csv")]
pub fn records_to_csv(doc: &DecodedDoc) -> Result<String, SchemaError> {
    let rows = doc
        .value
        .as_object()
        .and_then(|obj| obj.get("rows"))
        .and_then(Value::as_array)
        .ok_or_else(|| SchemaError::Csv("document does not contain a `rows` array".into()))?;

    let mut columns: BTreeSet<&str> = BTreeSet::new();
    for row in rows {
        let map = row
            .as_object()
            .ok_or_else(|| SchemaError::Csv("table row is not an object".into()))?;
        for key in map.keys() {
            if key == "row_index" {
                return Err(SchemaError::Csv(
                    "table row contains reserved column name `row_index`".into(),
                ));
            }
            columns.insert(key.as_str());
        }
    }

    let mut out = String::new();
    out.push_str("row_index");
    for col in &columns {
        out.push(',');
        escape_csv_cell(col, &mut out);
    }
    out.push('\n');

    for (idx, row) in rows.iter().enumerate() {
        let map = row
            .as_object()
            .ok_or_else(|| SchemaError::Csv("table row is not an object".into()))?;
        let _ = write!(&mut out, "{idx}");
        for col in &columns {
            out.push(',');
            if let Some(val) = map.get(*col) {
                match val {
                    Value::Null => {}
                    Value::String(s) if s.is_empty() => out.push_str("\"\""),
                    Value::TextEntry { text: Some(s), .. } if s.is_empty() => out.push_str("\"\""),
                    other => {
                        let cell = value_to_csv_cell(other);
                        escape_csv_cell(&cell, &mut out);
                    }
                }
            }
        }
        out.push('\n');
    }
    Ok(out)
}

/// Export a decoded `Lut` document to two-column RFC-4180 CSV (`index,value`).
#[cfg(feature = "csv")]
pub fn lut_to_csv(doc: &DecodedDoc) -> Result<String, SchemaError> {
    let values = doc
        .value
        .as_object()
        .and_then(|obj| obj.get("lut"))
        .and_then(Value::as_array)
        .ok_or_else(|| SchemaError::Csv("document does not contain a `lut` array".into()))?;

    let mut out = String::from("index,value\n");
    for (idx, val) in values.iter().enumerate() {
        let _ = write!(&mut out, "{idx},");
        let cell = value_to_csv_cell(val);
        escape_csv_cell(&cell, &mut out);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(feature = "csv")]
fn validate_object_csv_key(key: &str) -> Result<(), SchemaError> {
    if key.is_empty() || key.contains('.') || key.contains('[') || key.contains(']') {
        return Err(SchemaError::Csv(format!(
            "object key `{key}` cannot be represented unambiguously as a patch path"
        )));
    }
    Ok(())
}

#[cfg(feature = "csv")]
fn flatten_object_csv_rows(
    prefix: &str,
    value: &Value,
    out: &mut String,
) -> Result<(), SchemaError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                validate_object_csv_key(k)?;
                let next = join_path(prefix, k);
                flatten_object_csv_rows(&next, v, out)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let next = format!("{prefix}[{i}]");
                flatten_object_csv_rows(&next, item, out)?;
            }
            Ok(())
        }
        other => {
            escape_csv_cell(prefix, out);
            out.push(',');
            let cell = value_to_csv_cell(other);
            escape_csv_cell(&cell, out);
            out.push('\n');
            Ok(())
        }
    }
}

/// Export a decoded object-root document to two-column RFC-4180 CSV (`path,value`).
///
/// Nested [`Value::Object`] and [`Value::Array`] values are flattened into
/// dot/index field paths (for example `header.version` or `slots[0].id`) in
/// deterministic sorted key / index order.
///
/// - Object keys must be non-empty and must not contain `.`, `[`, or `]` so
///   that exported paths remain unambiguous under the schema patch grammar.
/// - Empty [`Value::Object`] and empty [`Value::Array`] containers emit no CSV
///   rows because they contain no leaf values.
///
/// To convert the CSV back into [`FieldEdit`]s, use [`object_csv_to_edits_for_schema`]
/// (recommended for lossless typed round-tripping) or [`object_csv_to_edits`].
#[cfg(feature = "csv")]
pub fn object_to_csv(doc: &DecodedDoc) -> Result<String, SchemaError> {
    let root = doc
        .value
        .as_object()
        .ok_or_else(|| SchemaError::Csv("document root is not an object".into()))?;
    let mut out = String::from("path,value\n");
    for (k, v) in root {
        validate_object_csv_key(k)?;
        flatten_object_csv_rows(k, v, &mut out)?;
    }
    Ok(out)
}

#[cfg(feature = "csv")]
struct ParsedCsvCell {
    value: String,
    quoted: bool,
}

#[cfg(feature = "csv")]
fn parse_csv_rows_detailed(input: &str) -> Result<Vec<Vec<ParsedCsvCell>>, SchemaError> {
    let mut rows: Vec<Vec<ParsedCsvCell>> = Vec::new();
    let mut row: Vec<ParsedCsvCell> = Vec::new();
    let mut cell = String::new();
    let mut cell_quoted = false;
    let mut in_quotes = false;
    let mut after_quote = false;
    let mut cell_started = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cell.push('"');
                } else {
                    in_quotes = false;
                    after_quote = true;
                }
            } else {
                cell.push(ch);
            }
        } else if after_quote {
            match ch {
                ',' => {
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    cell_quoted = false;
                    after_quote = false;
                    cell_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    rows.push(core::mem::take(&mut row));
                    cell_quoted = false;
                    after_quote = false;
                    cell_started = false;
                }
                '\n' => {
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    rows.push(core::mem::take(&mut row));
                    cell_quoted = false;
                    after_quote = false;
                    cell_started = false;
                }
                other => {
                    return Err(SchemaError::Csv(format!(
                        "unexpected character `{other}` after closing CSV quote"
                    )));
                }
            }
        } else {
            match ch {
                '"' if !cell_started => {
                    in_quotes = true;
                    cell_quoted = true;
                    cell_started = true;
                }
                ',' => {
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    cell_quoted = false;
                    cell_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    rows.push(core::mem::take(&mut row));
                    cell_quoted = false;
                    cell_started = false;
                }
                '\n' => {
                    row.push(ParsedCsvCell {
                        value: core::mem::take(&mut cell),
                        quoted: cell_quoted,
                    });
                    rows.push(core::mem::take(&mut row));
                    cell_quoted = false;
                    cell_started = false;
                }
                other => {
                    cell.push(other);
                    cell_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err(SchemaError::Csv("unterminated quoted CSV field".into()));
    }
    if cell_started || !row.is_empty() {
        row.push(ParsedCsvCell {
            value: cell,
            quoted: cell_quoted,
        });
        rows.push(row);
    }
    Ok(rows)
}

/// Parse CSV text into rows of unescaped cell strings.
///
/// Accepts RFC-4180 quoted fields (containing commas, newlines, and doubled
/// `""` quotes) along with permissive line endings (`\n`, `\r\n`, and bare
/// `\r`) and bare `"` characters appearing inside already-started unquoted
/// fields. Rejects unterminated quoted fields and unexpected characters
/// following a closing quote.
#[cfg(feature = "csv")]
pub fn parse_csv_rows(input: &str) -> Result<Vec<Vec<String>>, SchemaError> {
    Ok(parse_csv_rows_detailed(input)?
        .into_iter()
        .map(|row| row.into_iter().map(|c| c.value).collect())
        .collect())
}

#[cfg(feature = "csv")]
fn parse_csv_scalar(cell: &str) -> Value {
    if cell.is_empty() {
        return Value::String(String::new());
    }
    if cell == "true" {
        return Value::Bool(true);
    }
    if cell == "false" {
        return Value::Bool(false);
    }
    if let Ok(v) = cell.parse::<i64>() {
        return Value::Int(v);
    }
    if let Ok(v) = cell.parse::<u64>() {
        return Value::UInt(v);
    }
    if let Ok(v) = cell.parse::<f64>() {
        if v.is_finite() {
            return Value::Float(v);
        }
    }
    Value::String(cell.to_owned())
}

/// Parse RFC-4180 CSV exported by [`records_to_csv`] or [`lut_to_csv`] into
/// [`FieldEdit`]s using untyped scalar inference.
///
/// - When the header is `index,value`, emits `lut[<i>]` edits.
/// - Otherwise, expects a `row_index` column (or falls back to 0-based row order)
///   and emits `rows[<i>].<col>` edits. Unquoted empty cells are skipped
///   (unchanged), while quoted empty cells (`""`) emit an explicit empty
///   [`Value::String`].
///
/// Because CSV cells carry no type tags, numeric-looking strings (e.g. `"0012"`),
/// boolean-looking strings (e.g. `"true"`), and hex byte fields cannot be
/// distinguished without schema context. When a [`SchemaDoc`] is available,
/// prefer [`csv_to_edits_for_schema`] for lossless typed conversion.
///
/// For `path,value` CSV exported by [`object_to_csv`], use
/// [`object_csv_to_edits`] or [`object_csv_to_edits_for_schema`].
#[cfg(feature = "csv")]
pub fn csv_to_edits(csv: &str) -> Result<Vec<FieldEdit>, SchemaError> {
    let rows = parse_csv_rows_detailed(csv)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    if header.len() == 2 && header[0].value == "index" && header[1].value == "value" {
        let mut edits = Vec::new();
        for (line_no, row) in rows.iter().enumerate().skip(1) {
            if row.len() != 2 {
                return Err(SchemaError::Csv(format!(
                    "row {} has {} columns, expected 2",
                    line_no + 1,
                    row.len()
                )));
            }
            let idx: usize = row[0]
                .value
                .parse()
                .map_err(|_| SchemaError::Csv(format!("invalid LUT index `{}`", row[0].value)))?;
            edits.push(FieldEdit {
                path: format!("lut[{idx}]"),
                value: parse_csv_scalar(&row[1].value),
            });
        }
        return Ok(edits);
    }

    let row_index_col = header.iter().position(|h| h.value == "row_index");
    let mut edits = Vec::new();
    for (seq_idx, row) in rows.iter().enumerate().skip(1) {
        if row.len() != header.len() {
            return Err(SchemaError::Csv(format!(
                "row {} has {} columns, expected {}",
                seq_idx + 1,
                row.len(),
                header.len()
            )));
        }
        let target_row = if let Some(col_idx) = row_index_col {
            row[col_idx].value.parse::<usize>().map_err(|_| {
                SchemaError::Csv(format!("invalid row_index `{}`", row[col_idx].value))
            })?
        } else {
            seq_idx - 1
        };
        for (col_idx, col_hdr) in header.iter().enumerate() {
            let col_name = col_hdr.value.as_str();
            if Some(col_idx) == row_index_col || col_name.starts_with('_') {
                continue;
            }
            let cell = &row[col_idx];
            if cell.value.is_empty() && !cell.quoted {
                continue;
            }
            edits.push(FieldEdit {
                path: format!("rows[{target_row}].{col_name}"),
                value: parse_csv_scalar(&cell.value),
            });
        }
    }
    Ok(edits)
}

/// Parse RFC-4180 CSV exported by [`records_to_csv`] or [`lut_to_csv`] into
/// schema-typed [`FieldEdit`]s using `doc`'s declared field types.
///
/// Unlike [`csv_to_edits`]:
/// - Parses every cell according to its declared schema field type (preserving
///   strings such as `"00123"` or `"true"`, exact signed/unsigned integers,
///   floats, booleans, and hex byte fields).
/// - Resolves `_variant` metadata columns in discriminated `RecordTable`
///   schemas without skipping real schema fields whose names start with `_`.
/// - Distinguishes unquoted empty cells (skipped / unchanged) from quoted empty
///   cells (`""`, parsed as an explicit empty string edit for string fields).
#[cfg(feature = "csv")]
pub fn csv_to_edits_for_schema(csv: &str, doc: &SchemaDoc) -> Result<Vec<FieldEdit>, SchemaError> {
    let rows = parse_csv_rows_detailed(csv)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    let empty_variants: BTreeMap<String, String> = BTreeMap::new();

    if header.len() == 2 && header[0].value == "index" && header[1].value == "value" {
        let mut edits = Vec::with_capacity(rows.len().saturating_sub(1));
        for (line_no, row) in rows.iter().enumerate().skip(1) {
            if row.len() != 2 {
                return Err(SchemaError::Csv(format!(
                    "row {} has {} columns, expected 2",
                    line_no + 1,
                    row.len()
                )));
            }
            let idx: usize = row[0]
                .value
                .parse()
                .map_err(|_| SchemaError::Csv(format!("invalid LUT index `{}`", row[0].value)))?;
            let path = format!("lut[{idx}]");
            match resolve_body_path(&doc.body, &path, &path, &empty_variants)? {
                ResolvedBodyLeaf::ReadOnlyMetadata => {}
                ResolvedBodyLeaf::Field(leaf) => {
                    let value = parse_csv_cell_for_leaf(&row[1].value, leaf, &path)?;
                    edits.push(FieldEdit { path, value });
                }
            }
        }
        return Ok(edits);
    }

    let row_index_col = header.iter().position(|h| h.value == "row_index");
    let variant_col = header.iter().position(|h| h.value == "_variant");
    let mut row_variants: BTreeMap<String, String> = BTreeMap::new();
    let mut parsed_rows: Vec<(usize, &[ParsedCsvCell])> =
        Vec::with_capacity(rows.len().saturating_sub(1));

    for (seq_idx, row) in rows.iter().enumerate().skip(1) {
        if row.len() != header.len() {
            return Err(SchemaError::Csv(format!(
                "row {} has {} columns, expected {}",
                seq_idx + 1,
                row.len(),
                header.len()
            )));
        }
        let target_row = if let Some(col_idx) = row_index_col {
            row[col_idx].value.parse::<usize>().map_err(|_| {
                SchemaError::Csv(format!("invalid row_index `{}`", row[col_idx].value))
            })?
        } else {
            seq_idx - 1
        };
        if let Some(v_col) = variant_col {
            let v_name = row[v_col].value.as_str();
            if !v_name.is_empty() {
                row_variants.insert(format!("rows[{target_row}]"), v_name.to_owned());
            }
        }
        parsed_rows.push((target_row, row.as_slice()));
    }

    let mut edits = Vec::new();
    for (target_row, row) in parsed_rows {
        for (col_idx, col_hdr) in header.iter().enumerate() {
            if Some(col_idx) == row_index_col {
                continue;
            }
            let cell = &row[col_idx];
            if cell.value.is_empty() && !cell.quoted {
                continue;
            }
            let path = format!("rows[{target_row}].{}", col_hdr.value);
            match resolve_body_path(&doc.body, &path, &path, &row_variants)? {
                ResolvedBodyLeaf::ReadOnlyMetadata => {}
                ResolvedBodyLeaf::Field(leaf) => {
                    let value = parse_csv_cell_for_leaf(&cell.value, leaf, &path)?;
                    edits.push(FieldEdit { path, value });
                }
            }
        }
    }
    Ok(edits)
}

/// Parse two-column `path,value` CSV exported by [`object_to_csv`] into
/// [`FieldEdit`]s using untyped scalar inference.
///
/// Because CSV cells carry no type tags, numeric-looking strings (e.g. `"0012"`),
/// boolean-looking strings (e.g. `"true"`), and hex byte fields cannot be
/// distinguished without schema context. When a [`SchemaDoc`] is available,
/// prefer [`object_csv_to_edits_for_schema`] for lossless typed conversion.
#[cfg(feature = "csv")]
pub fn object_csv_to_edits(csv: &str) -> Result<Vec<FieldEdit>, SchemaError> {
    let rows = parse_csv_rows(csv)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    if header.len() != 2 || header[0] != "path" || header[1] != "value" {
        return Err(SchemaError::Csv(
            "expected `path,value` header for object CSV".into(),
        ));
    }
    let mut edits = Vec::with_capacity(rows.len().saturating_sub(1));
    for (line_no, row) in rows.iter().enumerate().skip(1) {
        if row.len() != 2 {
            return Err(SchemaError::Csv(format!(
                "row {} has {} columns, expected 2",
                line_no + 1,
                row.len()
            )));
        }
        if row[0].is_empty() {
            return Err(SchemaError::Csv(format!(
                "row {} has an empty field path",
                line_no + 1
            )));
        }
        edits.push(FieldEdit {
            path: row[0].clone(),
            value: parse_csv_scalar(&row[1]),
        });
    }
    Ok(edits)
}

#[cfg(feature = "csv")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedLeafType {
    Unsigned,
    Signed,
    Float,
    Bool,
    String,
    Bytes(usize),
}

#[cfg(feature = "csv")]
fn parse_path_segment_index(segment: &str) -> Result<(&str, Vec<usize>), SchemaError> {
    let Some(bracket) = segment.find('[') else {
        return Ok((segment, Vec::new()));
    };
    let name = &segment[..bracket];
    let mut rem = &segment[bracket..];
    let mut indices = Vec::new();
    while !rem.is_empty() {
        let after_open = rem
            .strip_prefix('[')
            .ok_or_else(|| SchemaError::Csv(format!("invalid path segment `{segment}`")))?;
        let close = after_open
            .find(']')
            .ok_or_else(|| SchemaError::Csv(format!("invalid path segment `{segment}`")))?;
        let idx = after_open[..close]
            .parse::<usize>()
            .map_err(|_| SchemaError::Csv(format!("invalid array index in `{segment}`")))?;
        indices.push(idx);
        rem = &after_open[close + 1..];
    }
    Ok((name, indices))
}

#[cfg(feature = "csv")]
fn resolve_scalar_type(scalar: ScalarType) -> ResolvedLeafType {
    match scalar {
        ScalarType::U8 | ScalarType::U16 | ScalarType::U24 | ScalarType::U32 | ScalarType::U64 => {
            ResolvedLeafType::Unsigned
        }
        ScalarType::I8 | ScalarType::I16 | ScalarType::I24 | ScalarType::I32 | ScalarType::I64 => {
            ResolvedLeafType::Signed
        }
        ScalarType::F32 | ScalarType::F64 => ResolvedLeafType::Float,
    }
}

#[cfg(feature = "csv")]
fn resolve_field_type(
    field_type: &FieldType,
    indices: &[usize],
    rest: Option<&str>,
    full_path: &str,
) -> Result<ResolvedLeafType, SchemaError> {
    if let Some((&_idx, tail_indices)) = indices.split_first() {
        return match field_type {
            FieldType::Array { elem, .. } => {
                resolve_field_type(elem, tail_indices, rest, full_path)
            }
            FieldType::BitfieldArray { .. } if tail_indices.is_empty() && rest.is_none() => {
                Ok(ResolvedLeafType::Unsigned)
            }
            _ => Err(SchemaError::Csv(format!(
                "path `{full_path}` indexes a non-array field"
            ))),
        };
    }

    if let Some(subpath) = rest {
        return match field_type {
            FieldType::Struct { fields, .. } => resolve_fields_path(fields, subpath, full_path),
            FieldType::Pointer { target, .. } => match target.as_ref() {
                TargetPayloadSpec::FixedStruct { fields, .. } => {
                    resolve_fields_path(fields, subpath, full_path)
                }
                _ => Err(SchemaError::Csv(format!(
                    "path `{full_path}` descends into non-struct pointer target"
                ))),
            },
            _ => Err(SchemaError::Csv(format!(
                "path `{full_path}` descends into scalar field"
            ))),
        };
    }

    match field_type {
        FieldType::U8
        | FieldType::U16
        | FieldType::U24
        | FieldType::U32
        | FieldType::U64
        | FieldType::PackedBcd { .. }
        | FieldType::Bitflags { .. } => Ok(ResolvedLeafType::Unsigned),
        FieldType::I8 | FieldType::I16 | FieldType::I24 | FieldType::I32 | FieldType::I64 => {
            Ok(ResolvedLeafType::Signed)
        }
        FieldType::F32 | FieldType::F64 | FieldType::FixedPoint { .. } => {
            Ok(ResolvedLeafType::Float)
        }
        FieldType::Bool => Ok(ResolvedLeafType::Bool),
        FieldType::Bitfield { signed, .. } => Ok(if *signed {
            ResolvedLeafType::Signed
        } else {
            ResolvedLeafType::Unsigned
        }),
        FieldType::FixedString { .. } | FieldType::TerminatedString { .. } => {
            Ok(ResolvedLeafType::String)
        }
        FieldType::Bytes { len } | FieldType::OpaqueBytes { len } => {
            Ok(ResolvedLeafType::Bytes(*len))
        }
        FieldType::Pointer { target, .. } => match target.as_ref() {
            TargetPayloadSpec::TerminatedString { .. } => Ok(ResolvedLeafType::String),
            TargetPayloadSpec::RawBytes { len: Some(len) } => Ok(ResolvedLeafType::Bytes(*len)),
            _ => Err(SchemaError::Csv(format!(
                "path `{full_path}` targets non-scalar pointer payload"
            ))),
        },
        FieldType::Array { .. } | FieldType::BitfieldArray { .. } | FieldType::Struct { .. } => {
            Err(SchemaError::Csv(format!(
                "path `{full_path}` targets a container rather than a leaf field"
            )))
        }
    }
}

#[cfg(feature = "csv")]
fn resolve_fields_path(
    fields: &[FieldSpec],
    path: &str,
    full_path: &str,
) -> Result<ResolvedLeafType, SchemaError> {
    let (head, rest) = match path.find('.') {
        Some(pos) => (&path[..pos], Some(&path[pos + 1..])),
        None => (path, None),
    };
    let (name, indices) = parse_path_segment_index(head)?;
    let spec = fields
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| SchemaError::Csv(format!("unknown schema field path `{full_path}`")))?;
    resolve_field_type(&spec.field_type, &indices, rest, full_path)
}

#[cfg(feature = "csv")]
#[cfg(feature = "csv")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedBodyLeaf {
    Field(ResolvedLeafType),
    ReadOnlyMetadata,
}

#[cfg(feature = "csv")]
fn resolve_body_path(
    body: &BodySpec,
    path: &str,
    full_path: &str,
    row_variants: &BTreeMap<String, String>,
) -> Result<ResolvedBodyLeaf, SchemaError> {
    match body {
        BodySpec::SparseFields { fields } => {
            resolve_fields_path(fields, path, full_path).map(ResolvedBodyLeaf::Field)
        }
        BodySpec::RecordTable {
            fields,
            discriminator,
            ..
        } => {
            let (head, rest) = match path.find('.') {
                Some(pos) => (&path[..pos], Some(&path[pos + 1..])),
                None => (path, None),
            };
            let (name, indices) = parse_path_segment_index(head)?;
            if name != "rows" || indices.len() != 1 {
                return Err(SchemaError::Csv(format!(
                    "expected `rows[<i>].<field>` path, got `{full_path}`"
                )));
            }
            let subpath = rest.ok_or_else(|| {
                SchemaError::Csv(format!(
                    "expected `rows[<i>].<field>` path, got `{full_path}`"
                ))
            })?;
            let row_key_len = full_path
                .len()
                .checked_sub(subpath.len() + 1)
                .ok_or_else(|| {
                    SchemaError::Csv(format!("invalid record table path `{full_path}`"))
                })?;
            let row_key = &full_path[..row_key_len];

            if subpath == "_variant" {
                if let Some(disc) = discriminator {
                    if let Some(variant_name) = row_variants.get(row_key) {
                        if !disc.variants.values().any(|v| v.name == *variant_name) {
                            return Err(SchemaError::Csv(format!(
                                "unknown variant `{variant_name}` at `{full_path}`"
                            )));
                        }
                    }
                    return Ok(ResolvedBodyLeaf::ReadOnlyMetadata);
                }
            }

            if let Ok(resolved) = resolve_fields_path(fields, subpath, full_path) {
                return Ok(ResolvedBodyLeaf::Field(resolved));
            }
            if let Some(disc) = discriminator {
                if let Some(variant_name) = row_variants.get(row_key) {
                    let variant = disc
                        .variants
                        .values()
                        .find(|v| v.name == *variant_name)
                        .ok_or_else(|| {
                            SchemaError::Csv(format!(
                                "unknown variant `{variant_name}` for row `{row_key}`"
                            ))
                        })?;
                    return resolve_fields_path(&variant.fields, subpath, full_path)
                        .map(ResolvedBodyLeaf::Field);
                }

                let mut matched: Option<ResolvedLeafType> = None;
                for variant in disc.variants.values() {
                    if let Ok(resolved) = resolve_fields_path(&variant.fields, subpath, full_path) {
                        if let Some(prev) = matched {
                            if prev != resolved {
                                return Err(SchemaError::Csv(format!(
                                    "ambiguous variant field path `{full_path}`; include `{row_key}._variant` to disambiguate"
                                )));
                            }
                        } else {
                            matched = Some(resolved);
                        }
                    }
                }
                if let Some(resolved) = matched {
                    return Ok(ResolvedBodyLeaf::Field(resolved));
                }
            }
            Err(SchemaError::Csv(format!(
                "unknown record table field path `{full_path}`"
            )))
        }
        BodySpec::Lut { elem, .. } => {
            let (name, indices) = parse_path_segment_index(path)?;
            if name != "lut" || indices.len() != 1 {
                return Err(SchemaError::Csv(format!(
                    "expected `lut[<i>]` path, got `{full_path}`"
                )));
            }
            Ok(ResolvedBodyLeaf::Field(resolve_scalar_type(*elem)))
        }
        BodySpec::Segmented { segments } => {
            let (head, rest) = match path.find('.') {
                Some(pos) => (&path[..pos], Some(&path[pos + 1..])),
                None => (path, None),
            };
            let seg = segments.iter().find(|s| s.name == head).ok_or_else(|| {
                SchemaError::Csv(format!("unknown segment `{head}` in path `{full_path}`"))
            })?;
            let subpath = rest.ok_or_else(|| {
                SchemaError::Csv(format!("segment path `{full_path}` is missing a field"))
            })?;
            resolve_body_path(&seg.body, subpath, full_path, row_variants)
        }
        _ => Err(SchemaError::Csv(format!(
            "schema-typed object CSV is not supported for path `{full_path}`"
        ))),
    }
}

#[cfg(feature = "csv")]
fn parse_csv_cell_for_leaf(
    cell: &str,
    leaf: ResolvedLeafType,
    path: &str,
) -> Result<Value, SchemaError> {
    match leaf {
        ResolvedLeafType::Unsigned => cell.parse::<u64>().map(Value::UInt).map_err(|_| {
            SchemaError::Csv(format!("invalid unsigned integer `{cell}` at `{path}`"))
        }),
        ResolvedLeafType::Signed => cell
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| SchemaError::Csv(format!("invalid signed integer `{cell}` at `{path}`"))),
        ResolvedLeafType::Float => {
            let v = cell
                .parse::<f64>()
                .map_err(|_| SchemaError::Csv(format!("invalid float `{cell}` at `{path}`")))?;
            if !v.is_finite() {
                return Err(SchemaError::Csv(format!(
                    "non-finite float `{cell}` at `{path}`"
                )));
            }
            Ok(Value::Float(v))
        }
        ResolvedLeafType::Bool => match cell {
            "true" | "1" => Ok(Value::Bool(true)),
            "false" | "0" => Ok(Value::Bool(false)),
            _ => Err(SchemaError::Csv(format!(
                "invalid boolean `{cell}` at `{path}`"
            ))),
        },
        ResolvedLeafType::String => Ok(Value::String(cell.to_owned())),
        ResolvedLeafType::Bytes(expected_len) => {
            let opts = formatkit_layout::HexParseOptions::new(expected_len);
            let bytes =
                formatkit_layout::parse_hex_bytes_with_options(cell, &opts).map_err(|e| {
                    SchemaError::Csv(format!("invalid hex bytes `{cell}` at `{path}`: {e}"))
                })?;
            if bytes.len() != expected_len {
                return Err(SchemaError::Csv(format!(
                    "expected {expected_len} hex bytes at `{path}`, got {}",
                    bytes.len()
                )));
            }
            Ok(Value::Bytes(bytes))
        }
    }
}

/// Parse two-column `path,value` CSV exported by [`object_to_csv`] into
/// schema-typed [`FieldEdit`]s using `doc`'s declared field types.
///
/// Unlike [`object_csv_to_edits`], this preserves string fields whose text looks
/// like numbers or booleans (e.g. `"0012"`, `"true"`), parses `Bytes` /
/// `OpaqueBytes` fields from hex into [`Value::Bytes`], and emits exact
/// [`Value::UInt`], [`Value::Int`], [`Value::Float`], or [`Value::Bool`]
/// variants matching `doc` so the resulting edits apply cleanly with
/// [`crate::patch()`].
///
/// # Examples
///
/// ```
/// use formatkit_core::Endian;
/// use formatkit_schema::{
///     BodySpec, FieldSpec, FieldType, NoopHooks, SchemaDoc, TextEncoding, decode,
///     object_csv_to_edits_for_schema, object_to_csv, patch,
/// };
///
/// let schema = SchemaDoc::new(
///     "demo.obj",
///     Endian::Little,
///     BodySpec::SparseFields {
///         fields: vec![
///             FieldSpec::new("id", 0, FieldType::U16),
///             FieldSpec::new(
///                 "code",
///                 2,
///                 FieldType::FixedString {
///                     len: 4,
///                     encoding: TextEncoding::Ascii,
///                     pad: 0,
///                     trim: true,
///                     on_error: Default::default(),
///                 },
///             ),
///             FieldSpec::new("tag", 6, FieldType::Bytes { len: 2 }),
///         ],
///     },
/// );
/// let raw = [0x2A, 0x00, b'0', b'0', b'1', b'2', 0xDE, 0xAD];
/// let decoded = decode(&schema, &raw, &NoopHooks).unwrap();
/// let csv = object_to_csv(&decoded).unwrap();
/// let edits = object_csv_to_edits_for_schema(&csv, &schema).unwrap();
/// let patched = patch(&schema, &raw, &edits, &NoopHooks).unwrap();
/// assert_eq!(patched, raw);
/// ```
#[cfg(feature = "csv")]
pub fn object_csv_to_edits_for_schema(
    csv: &str,
    doc: &SchemaDoc,
) -> Result<Vec<FieldEdit>, SchemaError> {
    let rows = parse_csv_rows(csv)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    if header.len() != 2 || header[0] != "path" || header[1] != "value" {
        return Err(SchemaError::Csv(
            "expected `path,value` header for object CSV".into(),
        ));
    }
    let mut row_variants: BTreeMap<String, String> = BTreeMap::new();
    for (line_no, row) in rows.iter().enumerate().skip(1) {
        if row.len() != 2 {
            return Err(SchemaError::Csv(format!(
                "row {} has {} columns, expected 2",
                line_no + 1,
                row.len()
            )));
        }
        let path = &row[0];
        if path.is_empty() {
            return Err(SchemaError::Csv(format!(
                "row {} has an empty field path",
                line_no + 1
            )));
        }
        if let Some(row_key) = path.strip_suffix("._variant") {
            row_variants.insert(row_key.to_owned(), row[1].clone());
        }
    }

    let mut edits = Vec::with_capacity(rows.len().saturating_sub(1));
    for row in rows.iter().skip(1) {
        let path = &row[0];
        match resolve_body_path(&doc.body, path, path, &row_variants)? {
            ResolvedBodyLeaf::ReadOnlyMetadata => {}
            ResolvedBodyLeaf::Field(leaf) => {
                let value = parse_csv_cell_for_leaf(&row[1], leaf, path)?;
                edits.push(FieldEdit {
                    path: path.clone(),
                    value,
                });
            }
        }
    }
    Ok(edits)
}

#[cfg(all(test, feature = "csv"))]
mod csv_tests {
    use super::*;
    use crate::{decode, patch, NoopHooks, TextEncoding};
    use formatkit_core::Endian;

    #[test]
    fn format_and_parse_csv_cells_and_rows() {
        assert_eq!(format_csv_cell("plain"), "plain");
        assert_eq!(format_csv_cell("a,b"), "\"a,b\"");
        assert_eq!(format_csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(format_csv_cell("line1\nline2"), "\"line1\nline2\"");

        let csv = "k,v\r\n\"a,b\",\"say \"\"hi\"\"\"\n\"multi\nline\",42\r\"\",tail\n";
        let rows = parse_csv_rows(csv).unwrap();
        assert_eq!(
            rows,
            vec![
                vec!["k".to_string(), "v".to_string()],
                vec!["a,b".to_string(), "say \"hi\"".to_string()],
                vec!["multi\nline".to_string(), "42".to_string()],
                vec!["".to_string(), "tail".to_string()],
            ]
        );

        // Permissive extensions: bare quote inside unquoted field, empty trailing field.
        let permissive = parse_csv_rows("a\"b,\n").unwrap();
        assert_eq!(permissive, vec![vec!["a\"b".to_string(), String::new()]]);

        assert!(parse_csv_rows("\"unterminated").is_err());
        assert!(parse_csv_rows("\"bad\"x,1").is_err());
    }

    #[test]
    fn value_to_csv_cell_formats_all_variants() {
        assert_eq!(value_to_csv_cell(&Value::Null), "");
        assert_eq!(value_to_csv_cell(&Value::Bool(true)), "true");
        assert_eq!(value_to_csv_cell(&Value::Bool(false)), "false");
        assert_eq!(value_to_csv_cell(&Value::Int(-7)), "-7");
        assert_eq!(value_to_csv_cell(&Value::UInt(99)), "99");
        assert_eq!(value_to_csv_cell(&Value::Float(1.5)), "1.5");
        assert_eq!(value_to_csv_cell(&Value::String("abc".into())), "abc");
        assert_eq!(
            value_to_csv_cell(&Value::TextEntry {
                raw: vec![0x41, 0x42],
                text: Some("AB".into()),
            }),
            "AB"
        );
        assert_eq!(
            value_to_csv_cell(&Value::TextEntry {
                raw: vec![0xbe, 0xef],
                text: None,
            }),
            "beef"
        );
        assert_eq!(value_to_csv_cell(&Value::Bytes(vec![0xde, 0xad])), "dead");
        assert_eq!(
            value_to_csv_cell(&Value::Flags {
                raw: 5,
                active: vec!["flag_a".into()],
            }),
            "5"
        );
        assert_eq!(
            value_to_csv_cell(&Value::Array(vec![
                Value::UInt(1),
                Value::String("x".into())
            ])),
            "1;x"
        );
        let mut map = BTreeMap::new();
        map.insert("a".into(), Value::Int(1));
        map.insert("b".into(), Value::Bool(false));
        assert_eq!(value_to_csv_cell(&Value::Object(map)), "a=1;b=false");
    }

    #[test]
    fn csv_to_edits_preserves_legacy_two_column_record_table_named_path_value() {
        let csv = "path,value\nname,42\n";
        let edits = csv_to_edits(csv).unwrap();
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].path, "rows[0].path");
        assert_eq!(edits[0].value, Value::String("name".into()));
        assert_eq!(edits[1].path, "rows[0].value");
        assert_eq!(edits[1].value, Value::Int(42));
    }

    #[test]
    fn object_to_csv_rejects_ambiguous_keys_and_skips_empty_containers() {
        let mut bad_dot = BTreeMap::new();
        bad_dot.insert("a.b".into(), Value::UInt(1));
        let doc_dot = DecodedDoc {
            schema_id: "test.bad".into(),
            value: Value::Object(bad_dot),
            claimed_ranges: Vec::new(),
            unclaimed_gaps: Vec::new(),
            checksum_results: Vec::new(),
        };
        assert!(object_to_csv(&doc_dot).is_err());

        let mut bad_bracket = BTreeMap::new();
        bad_bracket.insert("arr[0]".into(), Value::UInt(1));
        let doc_bracket = DecodedDoc {
            schema_id: "test.bad".into(),
            value: Value::Object(bad_bracket),
            claimed_ranges: Vec::new(),
            unclaimed_gaps: Vec::new(),
            checksum_results: Vec::new(),
        };
        assert!(object_to_csv(&doc_bracket).is_err());

        let mut root = BTreeMap::new();
        root.insert("empty_obj".into(), Value::Object(BTreeMap::new()));
        root.insert("empty_arr".into(), Value::Array(Vec::new()));
        root.insert("leaf".into(), Value::UInt(7));
        let doc = DecodedDoc {
            schema_id: "test.empty".into(),
            value: Value::Object(root),
            claimed_ranges: Vec::new(),
            unclaimed_gaps: Vec::new(),
            checksum_results: Vec::new(),
        };
        assert_eq!(object_to_csv(&doc).unwrap(), "path,value\nleaf,7\n");
    }

    #[test]
    fn object_to_csv_flattens_nested_paths_and_round_trips_edits() {
        let mut header = BTreeMap::new();
        header.insert("version".into(), Value::UInt(2));
        header.insert("label".into(), Value::String("A, \"B\"".into()));

        let mut root = BTreeMap::new();
        root.insert("header".into(), Value::Object(header));
        root.insert("enabled".into(), Value::Bool(true));
        root.insert(
            "scores".into(),
            Value::Array(vec![Value::UInt(10), Value::UInt(20)]),
        );

        let doc = DecodedDoc {
            schema_id: "test.obj".into(),
            value: Value::Object(root),
            claimed_ranges: Vec::new(),
            unclaimed_gaps: Vec::new(),
            checksum_results: Vec::new(),
        };

        let csv = object_to_csv(&doc).unwrap();
        assert_eq!(
            csv,
            "path,value\nenabled,true\nheader.label,\"A, \"\"B\"\"\"\nheader.version,2\nscores[0],10\nscores[1],20\n"
        );

        let edits = object_csv_to_edits(&csv).unwrap();
        assert_eq!(edits.len(), 5);
        assert_eq!(edits[0].path, "enabled");
        assert_eq!(edits[0].value, Value::Bool(true));
        assert_eq!(edits[1].path, "header.label");
        assert_eq!(edits[1].value, Value::String("A, \"B\"".into()));
        assert_eq!(edits[2].path, "header.version");
        assert_eq!(edits[2].value, Value::Int(2));
        assert_eq!(edits[3].path, "scores[0]");
        assert_eq!(edits[4].path, "scores[1]");
    }

    #[test]
    fn object_csv_to_edits_for_schema_round_trips_losslessly_through_patch() {
        let schema = SchemaDoc::new(
            "test.typed_csv",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![
                    FieldSpec::new("count", 0, FieldType::U16),
                    FieldSpec::new("flag", 2, FieldType::Bool),
                    FieldSpec::new("ratio", 3, FieldType::F32),
                    FieldSpec::new(
                        "numeric_str",
                        7,
                        FieldType::FixedString {
                            len: 4,
                            encoding: TextEncoding::Ascii,
                            pad: 0,
                            trim: true,
                            on_error: Default::default(),
                        },
                    ),
                    FieldSpec::new(
                        "bool_str",
                        11,
                        FieldType::FixedString {
                            len: 4,
                            encoding: TextEncoding::Ascii,
                            pad: 0,
                            trim: true,
                            on_error: Default::default(),
                        },
                    ),
                    FieldSpec::new("sig", 15, FieldType::Bytes { len: 2 }),
                ],
            },
        );

        let mut raw = Vec::new();
        raw.extend_from_slice(&42u16.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&1.0f32.to_le_bytes());
        raw.extend_from_slice(b"0012");
        raw.extend_from_slice(b"true");
        raw.extend_from_slice(&[0xDE, 0xAD]);

        let decoded = decode(&schema, &raw, &NoopHooks).unwrap();
        let csv = object_to_csv(&decoded).unwrap();
        let edits = object_csv_to_edits_for_schema(&csv, &schema).unwrap();

        // Verify exact preserved Value variants.
        assert!(edits
            .iter()
            .any(|e| e.path == "count" && e.value == Value::UInt(42)));
        assert!(edits
            .iter()
            .any(|e| e.path == "flag" && e.value == Value::Bool(true)));
        assert!(edits
            .iter()
            .any(|e| e.path == "ratio" && e.value == Value::Float(1.0)));
        assert!(edits
            .iter()
            .any(|e| e.path == "numeric_str" && e.value == Value::String("0012".into())));
        assert!(edits
            .iter()
            .any(|e| e.path == "bool_str" && e.value == Value::String("true".into())));
        assert!(edits
            .iter()
            .any(|e| e.path == "sig" && e.value == Value::Bytes(vec![0xDE, 0xAD])));

        let patched = patch(&schema, &raw, &edits, &NoopHooks).unwrap();
        assert_eq!(patched, raw);

        // Mutate via CSV and confirm patch + re-decode reflects the changes.
        let modified_csv = csv
            .replace("numeric_str,0012", "numeric_str,0099")
            .replace("sig,dead", "sig,beef");
        let mod_edits = object_csv_to_edits_for_schema(&modified_csv, &schema).unwrap();
        let mod_bytes = patch(&schema, &raw, &mod_edits, &NoopHooks).unwrap();
        let redecoded = decode(&schema, &mod_bytes, &NoopHooks).unwrap();
        let obj = redecoded.value.as_object().unwrap();
        assert_eq!(obj.get("numeric_str"), Some(&Value::String("0099".into())));
        assert_eq!(obj.get("sig"), Some(&Value::Bytes(vec![0xBE, 0xEF])));
    }

    #[test]
    fn object_csv_round_trips_discriminated_records_with_variant_specific_types() {
        use crate::{CountSpec, ScalarWidth, TaggedUnionSpec, VariantSpec};

        let mut variants = BTreeMap::new();
        variants.insert(
            1u64,
            VariantSpec {
                name: "text_entry".into(),
                fields: vec![FieldSpec::new(
                    "payload",
                    2,
                    FieldType::FixedString {
                        len: 4,
                        encoding: TextEncoding::Ascii,
                        pad: 0,
                        trim: true,
                        on_error: Default::default(),
                    },
                )],
            },
        );
        variants.insert(
            2u64,
            VariantSpec {
                name: "numeric_entry".into(),
                fields: vec![FieldSpec::new("payload", 2, FieldType::U32)],
            },
        );

        let schema = SchemaDoc::new(
            "test.discriminated_csv",
            Endian::Little,
            BodySpec::RecordTable {
                header_bytes: 0,
                trailer_bytes: 0,
                stride: 6,
                count: CountSpec::Fixed { count: 2 },
                terminator: None,
                fields: vec![FieldSpec::new("tag", 0, FieldType::U16)],
                discriminator: Some(TaggedUnionSpec {
                    tag_offset: 0,
                    tag_width: ScalarWidth::U16,
                    endian: None,
                    variants,
                }),
            },
        );

        // Row 0: tag=1 ("text_entry"), payload="0042" (FixedString)
        // Row 1: tag=2 ("numeric_entry"), payload=42u32 (U32)
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(b"0042");
        raw.extend_from_slice(&2u16.to_le_bytes());
        raw.extend_from_slice(&42u32.to_le_bytes());

        let decoded = decode(&schema, &raw, &NoopHooks).unwrap();
        let csv = object_to_csv(&decoded).unwrap();
        assert!(csv.contains("rows[0]._variant,text_entry\n"));
        assert!(csv.contains("rows[1]._variant,numeric_entry\n"));

        let edits = object_csv_to_edits_for_schema(&csv, &schema).unwrap();
        // `_variant` metadata rows are skipped rather than emitted as edits.
        assert!(!edits.iter().any(|e| e.path.ends_with("._variant")));
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[0].payload" && e.value == Value::String("0042".into())));
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[1].payload" && e.value == Value::UInt(42)));

        let patched = patch(&schema, &raw, &edits, &NoopHooks).unwrap();
        assert_eq!(patched, raw);

        // Edit both rows via CSV, patch, and re-decode.
        let modified_csv = csv
            .replace("rows[0].payload,0042", "rows[0].payload,0099")
            .replace("rows[1].payload,42", "rows[1].payload,1234");
        let mod_edits = object_csv_to_edits_for_schema(&modified_csv, &schema).unwrap();
        let mod_bytes = patch(&schema, &raw, &mod_edits, &NoopHooks).unwrap();
        let redecoded = decode(&schema, &mod_bytes, &NoopHooks).unwrap();
        let rows = redecoded
            .value
            .as_object()
            .unwrap()
            .get("rows")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            rows[0].as_object().unwrap().get("payload"),
            Some(&Value::String("0099".into()))
        );
        assert_eq!(
            rows[1].as_object().unwrap().get("payload"),
            Some(&Value::UInt(1234))
        );

        // Omitting `_variant` for a shared field with differing types must fail explicitly.
        let ambiguous_csv = "path,value\nrows[0].payload,0042\n";
        assert!(matches!(
            object_csv_to_edits_for_schema(ambiguous_csv, &schema),
            Err(SchemaError::Csv(_))
        ));
    }

    #[cfg(feature = "csv")]
    #[test]
    fn csv_to_edits_for_schema_preserves_types_empty_strings_and_underscore_fields() {
        use crate::{decode, patch, NoopHooks, TextEncoding};
        use formatkit_core::Endian;

        let schema = SchemaDoc::new(
            "demo.records",
            Endian::Little,
            BodySpec::RecordTable {
                header_bytes: 0,
                trailer_bytes: 0,
                stride: 8,
                count: crate::CountSpec::Fixed { count: 2 },
                terminator: None,
                fields: vec![
                    FieldSpec::new("id", 0, FieldType::U16),
                    FieldSpec::new("_flags", 2, FieldType::U8),
                    FieldSpec::new(
                        "code",
                        3,
                        FieldType::FixedString {
                            len: 5,
                            encoding: TextEncoding::Ascii,
                            pad: 0,
                            trim: true,
                            on_error: Default::default(),
                        },
                    ),
                ],
                discriminator: None,
            },
        );
        // Row 0: id=42, _flags=7, code="00123"
        // Row 1: id=99, _flags=3, code="" (empty string)
        let raw = [
            42, 0, 7, b'0', b'0', b'1', b'2', b'3', // row 0
            99, 0, 3, 0, 0, 0, 0, 0, // row 1
        ];
        let doc = decode(&schema, &raw, &NoopHooks).unwrap();
        let csv = records_to_csv(&doc).unwrap();
        // Empty string in row 1 is emitted as `""` (quoted empty) to distinguish from absent/unchanged.
        assert!(csv.contains("1,3,\"\",99\n"), "csv was:\n{csv}");

        let edits = csv_to_edits_for_schema(&csv, &schema).unwrap();
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[0].code" && e.value == Value::String("00123".into())));
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[0].id" && e.value == Value::UInt(42)));
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[0]._flags" && e.value == Value::UInt(7)));
        assert!(edits
            .iter()
            .any(|e| e.path == "rows[1].code" && e.value == Value::String(String::new())));

        let patched = patch(&schema, &raw, &edits, &NoopHooks).unwrap();
        assert_eq!(patched, raw);

        // Clearing row 0's `code` with `""` while leaving `_flags` unquoted-empty (unchanged) works.
        let clear_csv = "row_index,_flags,code,id\n0,,\"\",42\n";
        let clear_edits = csv_to_edits_for_schema(clear_csv, &schema).unwrap();
        assert_eq!(clear_edits.len(), 2);
        let cleared = patch(&schema, &raw, &clear_edits, &NoopHooks).unwrap();
        assert_eq!(&cleared[0..8], &[42, 0, 7, 0, 0, 0, 0, 0]);

        // Reject reserved `row_index` column collision on export.
        let mut bad_row = BTreeMap::new();
        bad_row.insert("row_index".into(), Value::UInt(1));
        let mut root = BTreeMap::new();
        root.insert("rows".into(), Value::Array(vec![Value::Object(bad_row)]));
        let bad_doc = DecodedDoc {
            schema_id: "bad".into(),
            value: Value::Object(root),
            claimed_ranges: Vec::new(),
            unclaimed_gaps: Vec::new(),
            checksum_results: Vec::new(),
        };
        assert!(matches!(records_to_csv(&bad_doc), Err(SchemaError::Csv(_))));
    }
}
