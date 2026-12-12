//! Neutral value tree and optional JSON / RFC-4180 CSV adapters.

use crate::prelude::*;
#[cfg(any(feature = "json", feature = "csv"))]
use crate::SchemaError;

#[cfg(feature = "csv")]
use crate::{DecodedDoc, FieldEdit};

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

#[cfg(feature = "csv")]
fn value_to_csv_cell(value: &Value) -> String {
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
/// `row_index` prepended).
#[cfg(feature = "csv")]
pub fn records_to_csv(doc: &DecodedDoc) -> Result<String, SchemaError> {
    let rows = doc
        .value
        .as_object()
        .and_then(|obj| obj.get("rows"))
        .and_then(Value::as_array)
        .ok_or_else(|| SchemaError::Csv("document does not contain a `rows` array".into()))?;

    let mut columns: Vec<String> = Vec::new();
    for row in rows {
        let map = row
            .as_object()
            .ok_or_else(|| SchemaError::Csv("table row is not an object".into()))?;
        for key in map.keys() {
            if !columns.iter().any(|c| c == key) {
                columns.push(key.clone());
            }
        }
    }
    columns.sort();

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
        out.push_str(&idx.to_string());
        for col in &columns {
            out.push(',');
            if let Some(val) = map.get(col) {
                let cell = value_to_csv_cell(val);
                escape_csv_cell(&cell, &mut out);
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
        out.push_str(&idx.to_string());
        out.push(',');
        let cell = value_to_csv_cell(val);
        escape_csv_cell(&cell, &mut out);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(feature = "csv")]
fn parse_csv_rows(input: &str) -> Result<Vec<Vec<String>>, SchemaError> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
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
                    row.push(core::mem::take(&mut cell));
                    after_quote = false;
                    cell_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(core::mem::take(&mut cell));
                    rows.push(core::mem::take(&mut row));
                    after_quote = false;
                    cell_started = false;
                }
                '\n' => {
                    row.push(core::mem::take(&mut cell));
                    rows.push(core::mem::take(&mut row));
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
                    cell_started = true;
                }
                ',' => {
                    row.push(core::mem::take(&mut cell));
                    cell_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(core::mem::take(&mut cell));
                    rows.push(core::mem::take(&mut row));
                    cell_started = false;
                }
                '\n' => {
                    row.push(core::mem::take(&mut cell));
                    rows.push(core::mem::take(&mut row));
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
        row.push(cell);
        rows.push(row);
    }
    Ok(rows)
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

/// Parse RFC-4180 CSV exported by [`records_to_csv`] or [`lut_to_csv`] into [`FieldEdit`]s.
///
/// - When the header is `index,value`, emits `lut[<i>]` edits.
/// - Otherwise, expects a `row_index` column (or falls back to 0-based row order)
///   and emits `rows[<i>].<col>` edits for every non-empty cell.
#[cfg(feature = "csv")]
pub fn csv_to_edits(csv: &str) -> Result<Vec<FieldEdit>, SchemaError> {
    let rows = parse_csv_rows(csv)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    if header.len() == 2 && header[0] == "index" && header[1] == "value" {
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
                .parse()
                .map_err(|_| SchemaError::Csv(format!("invalid LUT index `{}`", row[0])))?;
            edits.push(FieldEdit {
                path: format!("lut[{idx}]"),
                value: parse_csv_scalar(&row[1]),
            });
        }
        return Ok(edits);
    }

    let row_index_col = header.iter().position(|h| h == "row_index");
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
            row[col_idx]
                .parse::<usize>()
                .map_err(|_| SchemaError::Csv(format!("invalid row_index `{}`", row[col_idx])))?
        } else {
            seq_idx - 1
        };
        for (col_idx, col_name) in header.iter().enumerate() {
            if Some(col_idx) == row_index_col || col_name.starts_with('_') {
                continue;
            }
            if row[col_idx].is_empty() {
                continue;
            }
            edits.push(FieldEdit {
                path: format!("rows[{target_row}].{col_name}"),
                value: parse_csv_scalar(&row[col_idx]),
            });
        }
    }
    Ok(edits)
}
