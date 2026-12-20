//! Declarative binary schema intermediate representation (`formatkit.schema/1`).

use crate::prelude::*;
use alloc::collections::BTreeMap;
use formatkit_core::Endian;

/// Canonical version identifier for SchemaDoc v1.
pub const SCHEMA_VERSION_1: &str = "formatkit.schema/1";

/// Maximum allowed structural nesting depth for recursive schemas (`Segmented`,
/// `Container::child_schema`, `Array`, `Struct`, and `Pointer`).
pub const MAX_SCHEMA_DEPTH: usize = 32;

#[cfg(feature = "serde")]
pub(crate) mod endian_serde {
    use formatkit_core::Endian;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(endian: &Endian, serializer: S) -> Result<S::Ok, S::Error> {
        match endian {
            Endian::Little => serializer.serialize_str("little"),
            Endian::Big => serializer.serialize_str("big"),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Endian, D::Error> {
        let s = alloc::string::String::deserialize(deserializer)?;
        match s.as_str() {
            "little" | "le" | "LE" => Ok(Endian::Little),
            "big" | "be" | "BE" => Ok(Endian::Big),
            _ => Err(serde::de::Error::custom(
                "expected \"little\"/\"le\" or \"big\"/\"be\"",
            )),
        }
    }
}

#[cfg(feature = "serde")]
mod opt_endian_serde {
    use formatkit_core::Endian;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        endian: &Option<Endian>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match endian {
            Some(Endian::Little) => serializer.serialize_some("little"),
            Some(Endian::Big) => serializer.serialize_some("big"),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Endian>, D::Error> {
        let opt = Option::<alloc::string::String>::deserialize(deserializer)?;
        match opt.as_deref() {
            None => Ok(None),
            Some("little" | "le" | "LE") => Ok(Some(Endian::Little)),
            Some("big" | "be" | "BE") => Ok(Some(Endian::Big)),
            Some(_) => Err(serde::de::Error::custom(
                "expected \"little\"/\"le\" or \"big\"/\"be\"",
            )),
        }
    }
}

#[cfg(feature = "serde")]
mod int_map_serde {
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString};
    use core::fmt::Display;
    use core::str::FromStr;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, K, V>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Display,
        V: Serialize,
    {
        use serde::ser::SerializeMap;
        let mut s = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            s.serialize_entry(&k.to_string(), v)?;
        }
        s.end()
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: FromStr + Ord,
        K::Err: Display,
        V: Deserialize<'de>,
    {
        let raw = BTreeMap::<String, V>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let parsed = k.parse::<K>().map_err(serde::de::Error::custom)?;
            out.insert(parsed, v);
        }
        Ok(out)
    }
}

#[cfg(feature = "serde")]
mod opt_int_map_serde {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use core::fmt::Display;
    use core::str::FromStr;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct SerializeIntMap<'a, K, V>(&'a BTreeMap<K, V>);

    impl<K, V> Serialize for SerializeIntMap<'_, K, V>
    where
        K: Display,
        V: Serialize,
    {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::int_map_serde::serialize(self.0, serializer)
        }
    }

    pub fn serialize<S, K, V>(
        opt: &Option<BTreeMap<K, V>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Display,
        V: Serialize,
    {
        match opt {
            Some(map) => serializer.serialize_some(&SerializeIntMap(map)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<Option<BTreeMap<K, V>>, D::Error>
    where
        D: Deserializer<'de>,
        K: FromStr + Ord,
        K::Err: Display,
        V: Deserialize<'de>,
    {
        let raw = Option::<BTreeMap<String, V>>::deserialize(deserializer)?;
        match raw {
            None => Ok(None),
            Some(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    let parsed = k.parse::<K>().map_err(serde::de::Error::custom)?;
                    out.insert(parsed, v);
                }
                Ok(Some(out))
            }
        }
    }
}

fn default_schema_version() -> String {
    SCHEMA_VERSION_1.into()
}

#[cfg(feature = "serde")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "serde")]
fn default_one() -> usize {
    1
}

/// Top-level declarative binary schema document.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct SchemaDoc {
    /// Schema format version (expected: [`SCHEMA_VERSION_1`]).
    #[cfg_attr(feature = "serde", serde(default = "default_schema_version"))]
    pub schema_version: String,
    /// Stable identifier for this schema document.
    pub id: String,
    /// Default byte order for fields, headers, and checksums.
    #[cfg_attr(feature = "serde", serde(with = "endian_serde"))]
    pub endian: Endian,
    /// Coverage discipline for the carrier bytes.
    #[cfg_attr(feature = "serde", serde(default))]
    pub coverage: CoverageMode,
    /// Guards verified on the raw input bytes before transforms run.
    #[cfg_attr(feature = "serde", serde(default))]
    pub outer_guards: Vec<GuardSpec>,
    /// Reversible byte transforms applied in order before decoding and reversed on encode.
    #[cfg_attr(feature = "serde", serde(default))]
    pub transforms: Vec<TransformSpec>,
    /// Guards verified on the transformed bytes before decoding the body.
    #[cfg_attr(feature = "serde", serde(default))]
    pub inner_guards: Vec<GuardSpec>,
    /// Named byte slots and optional mirror copy groups.
    #[cfg_attr(feature = "serde", serde(default))]
    pub slots: Vec<SlotSpec>,
    /// Root structural layout model.
    pub body: BodySpec,
    /// Checksums verified on decode and recomputed in order on patch.
    #[cfg_attr(feature = "serde", serde(default))]
    pub checksums: Vec<ChecksumSpec>,
    /// Non-normative metadata, provenance, and optional validator hook name.
    #[cfg_attr(feature = "serde", serde(default))]
    pub metadata: SchemaMetadata,
}

impl SchemaDoc {
    /// Create a minimal [`SchemaDoc`] with sensible defaults (`Sparse` coverage,
    /// no guards, transforms, slots, or checksums).
    #[must_use]
    pub fn new(id: impl Into<String>, endian: Endian, body: BodySpec) -> Self {
        Self {
            schema_version: default_schema_version(),
            id: id.into(),
            endian,
            coverage: CoverageMode::Sparse,
            outer_guards: Vec::new(),
            transforms: Vec::new(),
            inner_guards: Vec::new(),
            slots: Vec::new(),
            body,
            checksums: Vec::new(),
            metadata: SchemaMetadata::default(),
        }
    }

    /// Return all mirror [`CopyGroup`]s implied by [`Self::slots`].
    #[must_use]
    pub fn copy_groups(&self) -> Vec<CopyGroup> {
        let mut grouped: BTreeMap<String, Vec<SlotSpec>> = BTreeMap::new();
        for slot in &self.slots {
            if let Some(group) = &slot.copy_group {
                grouped.entry(group.clone()).or_default().push(slot.clone());
            }
        }
        grouped
            .into_iter()
            .map(|(name, slots)| CopyGroup { name, slots })
            .collect()
    }
}

/// Coverage mode for a schema carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum CoverageMode {
    /// Every byte in the carrier must be claimed without gaps or overlap.
    Exact,
    /// Unmapped bytes are allowed and must be preserved verbatim on patch.
    #[default]
    Sparse,
}

/// Integer storage width in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum ScalarWidth {
    /// 1-byte integer.
    U8,
    /// 2-byte integer.
    U16,
    /// 3-byte integer.
    U24,
    /// 4-byte integer.
    U32,
    /// 8-byte integer.
    U64,
}

impl ScalarWidth {
    /// Byte length of this integer width.
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U24 => 3,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }

    /// Convert to [`formatkit_layout::IntWidth`].
    #[must_use]
    pub const fn to_layout(self) -> formatkit_layout::IntWidth {
        match self {
            Self::U8 => formatkit_layout::IntWidth::U8,
            Self::U16 => formatkit_layout::IntWidth::U16,
            Self::U24 => formatkit_layout::IntWidth::U24,
            Self::U32 => formatkit_layout::IntWidth::U32,
            Self::U64 => formatkit_layout::IntWidth::U64,
        }
    }
}

/// Pre-parse or post-transform structural guard.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum GuardSpec {
    /// Exact byte sequence expected at `offset`.
    Magic {
        /// Byte offset from the start of the buffer.
        offset: usize,
        /// Expected literal bytes.
        bytes: Vec<u8>,
    },
    /// Exact carrier byte length.
    ExactSize {
        /// Required length in bytes.
        bytes: usize,
    },
    /// Minimum carrier byte length.
    MinSize {
        /// Minimum required length in bytes.
        bytes: usize,
    },
    /// Integer version field that must match one of `allowed`.
    Version {
        /// Byte offset of the version integer.
        offset: usize,
        /// Integer width of the version field.
        width: ScalarWidth,
        /// Optional endianness override (defaults to schema endian).
        #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
        endian: Option<Endian>,
        /// Permitted version numbers.
        allowed: Vec<u64>,
    },
    /// Satisfied when at least one inner guard group passes completely (`OR` of `AND` groups).
    ///
    /// An empty `groups` list fails because no alternative matched; an empty inner
    /// group `vec![]` passes vacuously.
    AnyOf {
        /// Alternative guard lists; at least one list must have every guard pass.
        groups: Vec<Vec<GuardSpec>>,
    },
    /// Satisfied when every guard in `guards` passes (`AND`).
    AllOf {
        /// Guards that must all pass.
        guards: Vec<GuardSpec>,
    },
    /// Satisfied when `[range.start, range.end)` is non-empty, in bounds, and not
    /// uniformly filled with any byte listed in `blank_bytes`.
    NonBlank {
        /// Half-open byte range to inspect.
        range: ByteRange,
        /// Fill byte values considered blank (for example `[0x00, 0xFF]`).
        blank_bytes: Vec<u8>,
    },
    /// Satisfied when a raw scalar read directly from the buffer satisfies `predicate`.
    RawScalar(RawScalarPredicate),
}

impl GuardSpec {
    /// Construct an [`Self::AnyOf`] guard from alternative AND-guard groups.
    #[must_use]
    pub fn any_of(groups: Vec<Vec<Self>>) -> Self {
        Self::AnyOf { groups }
    }

    /// Construct an [`Self::AllOf`] guard requiring every child guard to pass.
    #[must_use]
    pub fn all_of(guards: Vec<Self>) -> Self {
        Self::AllOf { guards }
    }

    /// Construct a [`Self::NonBlank`] guard rejecting uniform fills of any byte in `blank_bytes`.
    #[must_use]
    pub fn non_blank(range: ByteRange, blank_bytes: impl Into<Vec<u8>>) -> Self {
        Self::NonBlank {
            range,
            blank_bytes: blank_bytes.into(),
        }
    }

    /// Construct a [`Self::RawScalar`] guard from a [`RawScalarPredicate`].
    #[must_use]
    pub const fn raw_scalar(predicate: RawScalarPredicate) -> Self {
        Self::RawScalar(predicate)
    }
}

/// Reversible byte transform applied before decoding and inverted after patching.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum TransformSpec {
    /// Repeating-key XOR over `[offset .. offset + length]` (or to EOF when `length` is `None`).
    XorKeyMask {
        /// Starting byte offset.
        offset: usize,
        /// Optional byte count; `None` transforms through the end of the buffer.
        #[cfg_attr(feature = "serde", serde(default))]
        length: Option<usize>,
        /// Repeating XOR key bytes (must be non-empty).
        key: Vec<u8>,
    },
    /// Per-byte bit rotation: forward rotates left by `(seed + i * step) & 7`,
    /// reverse rotates right by the same amount.
    DynamicRotate {
        /// Starting byte offset.
        offset: usize,
        /// Optional byte count; `None` transforms through the end of the buffer.
        #[cfg_attr(feature = "serde", serde(default))]
        length: Option<usize>,
        /// Initial rotation seed.
        seed: u8,
        /// Per-byte rotation step.
        step: u8,
    },
    /// Reverses each 8-byte block in place (self-inverse EEPROM byte-order swap).
    EepromRev8 {
        /// Starting byte offset.
        offset: usize,
        /// Optional byte count (must be a multiple of 8); `None` transforms through EOF.
        #[cfg_attr(feature = "serde", serde(default))]
        length: Option<usize>,
    },
    /// Named host-supplied reversible transform hook.
    Hook {
        /// Hook identifier resolved via [`crate::SchemaHooks`].
        name: String,
        /// Optional string parameters passed to the hook.
        #[cfg_attr(feature = "serde", serde(default))]
        params: BTreeMap<String, String>,
    },
}

/// Named region within a carrier, optionally participating in a mirror copy group.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct SlotSpec {
    /// Logical slot name.
    pub name: String,
    /// Byte offset of the slot.
    pub offset: usize,
    /// Byte length of the slot.
    pub length: usize,
    /// Optional mirror group name; all slots in the same group stay synchronized on patch.
    #[cfg_attr(feature = "serde", serde(default))]
    pub copy_group: Option<String>,
}

/// Group of mirror slots that must remain synchronized when any member is patched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct CopyGroup {
    /// Mirror group identifier.
    pub name: String,
    /// Slots belonging to this mirror group.
    pub slots: Vec<SlotSpec>,
}

/// Half-open byte range `[start, end)` used by checksum coverage specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ByteRange {
    /// Inclusive start byte offset.
    pub start: usize,
    /// Exclusive end byte offset.
    pub end: usize,
}

impl ByteRange {
    /// Construct a new half-open byte range `[start, end)`.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// Declarative checksum descriptor verified on decode and re-signed on patch.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ChecksumSpec {
    /// Logical checksum name.
    pub name: String,
    /// Checksum or digest algorithm.
    pub algorithm: ChecksumAlgorithm,
    /// Ordered byte ranges covered by this checksum.
    pub covered_ranges: Vec<ByteRange>,
    /// Byte offset where the checksum/digest is stored.
    pub stored_offset: usize,
    /// Stored byte width (`1..=32`).
    pub stored_width: usize,
    /// Optional endianness override for integer checksums.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
    /// When `true`, bytes overlapping `[stored_offset, stored_offset + stored_width)`
    /// are fed as `0x00` during computation.
    #[cfg_attr(feature = "serde", serde(default))]
    pub zero_stored_field: bool,
    /// Optional algorithm seed / initial accumulator override.
    #[cfg_attr(feature = "serde", serde(default))]
    pub seed: Option<u64>,
    /// Optional final XOR mask applied to integer checksums.
    #[cfg_attr(feature = "serde", serde(default))]
    pub xor_out: Option<u64>,
    /// Optional guard condition; when present and not satisfied against the
    /// logical buffer, verification and re-signing for this checksum are skipped.
    #[cfg_attr(feature = "serde", serde(default))]
    pub condition: Option<GuardSpec>,
}

/// Supported checksum and digest algorithms.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum ChecksumAlgorithm {
    /// Wrapping 8-bit sum of bytes.
    Sum8,
    /// Wrapping 16-bit sum of bytes.
    Sum16,
    /// Wrapping 32-bit sum of bytes.
    Sum32,
    /// Wrapping 16-bit sum of 16-bit words (in checksum endianness).
    SumU16Words,
    /// Wrapping 32-bit sum of 32-bit words (in checksum endianness).
    SumU32Words,
    /// Two's complement of wrapping 8-bit byte sum (`0u8.wrapping_sub(sum)`).
    TwosComplement8,
    /// Two's complement of wrapping 16-bit byte sum (`0u16.wrapping_sub(sum)`).
    TwosComplement16,
    /// Two's complement of wrapping 32-bit byte sum (`0u32.wrapping_sub(sum)`).
    TwosComplement32,
    /// Bitwise NOT of wrapping 32-bit byte sum (`!sum`).
    NotSum32,
    /// Wrapping 32-bit sum of bitwise-NOT 32-bit words (`sum(!word)` in checksum endianness).
    NotSumU32Words,
    /// 8-bit XOR fold of bytes.
    Xor8,
    /// 16-bit XOR fold of 16-bit words.
    Xor16,
    /// 32-bit XOR fold of 32-bit words.
    Xor32,
    /// Little-endian 32-bit word sum folded once into 16 bits.
    FoldedLe32,
    /// Fletcher-16 checksum.
    Fletcher16,
    /// Fletcher-32 checksum.
    Fletcher32,
    /// One's-complement 16-bit sum.
    OnesComplement16,
    /// RFC 1071 Internet checksum.
    Rfc1071,
    /// Adler-32 checksum (`seed` overrides initial state; defaults to `1`).
    Adler32,
    /// CRC-8/SMBUS.
    Crc8Smbus,
    /// CRC-8/MAXIM-DOW.
    Crc8Maxim,
    /// CRC-8/AUTOSAR.
    Crc8Autosar,
    /// CRC-8/SAE-J1850.
    Crc8SaeJ1850,
    /// Custom 8-bit CRC parameters.
    Crc8Custom {
        /// Normal or reflected polynomial.
        polynomial: u8,
        /// Whether input/output bits are reflected.
        reflected: bool,
    },
    /// CRC-16/ARC.
    Crc16Arc,
    /// CRC-16/KERMIT.
    Crc16Kermit,
    /// CRC-16/X-25.
    Crc16X25,
    /// CRC-16/BUYPASS.
    Crc16Buypass,
    /// CRC-16/XMODEM.
    Crc16Xmodem,
    /// CRC-16/CCITT-FALSE.
    Crc16CcittFalse,
    /// CRC-16/MODBUS.
    Crc16Modbus,
    /// Custom 16-bit CRC parameters.
    Crc16Custom {
        /// Normal or reflected polynomial.
        polynomial: u16,
        /// Whether input/output bits are reflected.
        reflected: bool,
        /// Whether to swap the final two bytes.
        #[cfg_attr(feature = "serde", serde(default))]
        swap_bytes: bool,
    },
    /// CRC-32/ISO-HDLC (Ethernet / ZIP / PNG).
    Crc32IsoHdlc,
    /// CRC-32/JAMCRC.
    Crc32Jamcrc,
    /// CRC-32/MPEG-2.
    Crc32Mpeg2,
    /// CRC-32/BZIP2.
    Crc32Bzip2,
    /// MSB-first CRC-32 with polynomial `0x04C1_1DB7` and zero seed.
    Crc32MsbInit0,
    /// CRC-32C (Castagnoli).
    Crc32C,
    /// Custom 32-bit CRC parameters.
    Crc32Custom {
        /// Normal or reflected polynomial.
        polynomial: u32,
        /// Whether input/output bits are reflected.
        reflected: bool,
        /// Whether to swap the final four bytes.
        #[cfg_attr(feature = "serde", serde(default))]
        swap_bytes: bool,
    },
    /// Pluggable variable-width byte digest resolved via [`formatkit_core::DigestProvider`].
    Digest {
        /// Lowercase algorithm name (for example `"md5"`, `"sha1"`, `"sha256"`).
        algorithm: String,
        /// Optional salt prepended to the covered bytes before hashing.
        #[cfg_attr(feature = "serde", serde(default))]
        salt: Option<Vec<u8>>,
        /// Optional salt appended to the covered bytes before hashing.
        #[cfg_attr(feature = "serde", serde(default))]
        salt_suffix: Option<Vec<u8>>,
        /// Optional key for keyed digests (for example HMAC).
        #[cfg_attr(feature = "serde", serde(default))]
        key: Option<Vec<u8>>,
    },
    /// Pluggable custom integer checksum resolved via [`crate::SchemaHooks::checksum`].
    Hook {
        /// Hook identifier resolved via [`crate::SchemaHooks::checksum`].
        name: String,
        /// Optional structured parameters passed to the hook.
        #[cfg_attr(feature = "serde", serde(default))]
        params: Option<crate::Value>,
    },
}

/// Root structural model of a schema document or segment.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum BodySpec {
    /// Sparse or dense collection of positioned fields.
    SparseFields {
        /// Positioned fields within the region.
        fields: Vec<FieldSpec>,
    },
    /// Fixed-stride table of structured records with optional sentinel and tagged union.
    RecordTable {
        /// Leading header byte count before row 0.
        #[cfg_attr(feature = "serde", serde(default))]
        header_bytes: usize,
        /// Trailing byte count reserved after the last row.
        #[cfg_attr(feature = "serde", serde(default))]
        trailer_bytes: usize,
        /// Byte stride of each record row.
        stride: usize,
        /// How the row count is determined.
        count: CountSpec,
        /// Optional sentinel rule terminating or ignoring rows.
        #[cfg_attr(feature = "serde", serde(default))]
        terminator: Option<SentinelSpec>,
        /// Common fields present in every row.
        fields: Vec<FieldSpec>,
        /// Optional tagged-union discriminator adding variant-specific fields per row.
        #[cfg_attr(feature = "serde", serde(default))]
        discriminator: Option<TaggedUnionSpec>,
    },
    /// Contiguous scalar lookup table with optional mathematical invariants.
    Lut {
        /// Leading header byte count before element 0.
        #[cfg_attr(feature = "serde", serde(default))]
        header_bytes: usize,
        /// Trailing byte count reserved after the final element.
        #[cfg_attr(feature = "serde", serde(default))]
        trailer_bytes: usize,
        /// Element scalar type.
        elem: ScalarType,
        /// Optional element endianness override.
        #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
        endian: Option<Endian>,
        /// How the element count is determined.
        count: CountSpec,
        /// Invariants verified on decode/verify.
        #[cfg_attr(feature = "serde", serde(default))]
        invariants: LutInvariants,
    },
    /// Pointer-indexed table resolving entries into a shared target pool.
    PointerTable {
        /// Pointer index table specification.
        index: PointerIndexSpec,
        /// Target payload specification at each resolved pointer.
        target: TargetPayloadSpec,
        /// Relayout policy used when patching pointer targets.
        #[cfg_attr(feature = "serde", serde(default))]
        write_policy: RelayoutPolicy,
    },
    /// Flat or conditionally compressed archive container directory.
    Container {
        /// Directory table specification.
        directory: DirectorySpec,
        /// Optional conditional codec dispatch for member payloads.
        #[cfg_attr(feature = "serde", serde(default))]
        codec_column: Option<CodecDispatchSpec>,
        /// Optional nested schema applied to each decoded member payload.
        #[cfg_attr(feature = "serde", serde(default))]
        child_schema: Option<Box<SchemaDoc>>,
    },
    /// Ordered composition of contiguous or offset-pinned named segments.
    Segmented {
        /// Ordered segments composing this body.
        segments: Vec<NamedSegment>,
    },
}

/// How an array, table, or LUT element count is determined.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum CountSpec {
    /// Fixed compile-time/schema-time element count.
    Fixed {
        /// Exact number of elements.
        count: usize,
    },
    /// Fill all bytes between header and trailer.
    FillRemaining,
    /// Read element count from an integer field at `offset`.
    HeaderField {
        /// Byte offset of the count integer relative to the body start.
        offset: usize,
        /// Integer width of the count field.
        width: ScalarWidth,
        /// Optional endianness override.
        #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
        endian: Option<Endian>,
    },
    /// Consume rows until the table's [`SentinelSpec`] matches.
    UntilSentinel,
}

/// Sentinel rule for terminating or excluding rows in a record table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum SentinelSpec {
    /// Stop when the integer at `offset` within a row equals `value`.
    FieldEquals {
        /// Field offset within the row.
        offset: usize,
        /// Integer width.
        width: ScalarWidth,
        /// Optional endianness override.
        #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
        endian: Option<Endian>,
        /// Sentinel value that terminates the table.
        value: u64,
    },
    /// Stop when an entire row matches `bytes`.
    RowBytes {
        /// Exact sentinel row bytes.
        bytes: Vec<u8>,
    },
    /// Treat the final row as a reserved sentinel row and omit it from decoded rows.
    IgnoreLastRow,
}

/// Discriminated (tagged-union) row extension for a [`BodySpec::RecordTable`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct TaggedUnionSpec {
    /// Byte offset of the tag integer within each row.
    pub tag_offset: usize,
    /// Width of the tag integer.
    pub tag_width: ScalarWidth,
    /// Optional endianness override for the tag.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
    /// Mapping from tag value to variant definition.
    #[cfg_attr(feature = "serde", serde(with = "int_map_serde"))]
    pub variants: BTreeMap<u64, VariantSpec>,
}

/// One variant of a [`TaggedUnionSpec`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct VariantSpec {
    /// Logical name of this variant.
    pub name: String,
    /// Variant-specific fields decoded when the row's tag matches.
    pub fields: Vec<FieldSpec>,
}

/// Scalar element type for [`BodySpec::Lut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum ScalarType {
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 8-bit integer.
    I8,
    /// Unsigned 16-bit integer.
    U16,
    /// Signed 16-bit integer.
    I16,
    /// Unsigned 24-bit integer.
    U24,
    /// Signed 24-bit integer.
    I24,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 64-bit integer.
    I64,
    /// IEEE-754 32-bit float.
    F32,
    /// IEEE-754 64-bit float.
    F64,
}

impl ScalarType {
    /// Encoded byte width of this scalar.
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U24 | Self::I24 => 3,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }
}

/// Monotonicity invariant for a [`BodySpec::Lut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum Monotonicity {
    /// Every element is `>=` the previous element.
    NonDecreasing,
    /// Every element is `>` the previous element.
    StrictlyIncreasing,
    /// Every element is `<=` the previous element.
    NonIncreasing,
    /// Every element is `<` the previous element.
    StrictlyDecreasing,
}

/// Mathematical invariants verified over a [`BodySpec::Lut`].
#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct LutInvariants {
    /// Optional inclusive minimum element value.
    #[cfg_attr(feature = "serde", serde(default))]
    pub min: Option<f64>,
    /// Optional inclusive maximum element value.
    #[cfg_attr(feature = "serde", serde(default))]
    pub max: Option<f64>,
    /// Optional monotonicity requirement.
    #[cfg_attr(feature = "serde", serde(default))]
    pub monotonic: Option<Monotonicity>,
    /// Optional periodicity: `lut[i] == lut[i + period]` for all `i + period < len`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub periodic: Option<usize>,
}

/// Pointer table index specification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct PointerIndexSpec {
    /// Byte offset where the pointer index table starts.
    #[cfg_attr(feature = "serde", serde(default))]
    pub table_offset: usize,
    /// Byte stride of each entry in the pointer table.
    pub entry_stride: usize,
    /// Offset of the pointer integer within each entry.
    #[cfg_attr(feature = "serde", serde(default))]
    pub pointer_offset: usize,
    /// Width of the stored pointer integer.
    pub pointer_width: ScalarWidth,
    /// Optional endianness override for pointer reads/writes.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
    /// How the number of index entries is determined.
    pub count: CountSpec,
    /// Addressing arithmetic mapping raw stored pointer values to file offsets.
    pub encoding: PointerEncoding,
    /// Optional raw pointer value representing NULL (strictly distinct from an empty payload).
    #[cfg_attr(feature = "serde", serde(default))]
    pub null_value: Option<u64>,
    /// Optional required alignment for resolved target offsets (`1` = unaligned).
    #[cfg_attr(feature = "serde", serde(default = "default_one"))]
    pub alignment: usize,
}

/// One virtual-to-file segment mapping for [`PointerEncoding::SegmentMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct SegmentMapping {
    /// Virtual address start of this segment.
    pub vaddr: u64,
    /// File byte offset corresponding to `vaddr`.
    pub file_offset: usize,
    /// Segment length in bytes.
    pub size: usize,
}

/// Addressing mode converting between raw stored pointer integers and byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum PointerEncoding {
    /// Raw value is an offset from byte 0 of the carrier.
    FileRelative,
    /// Raw value is an offset from `section_base`.
    SectionRelative {
        /// Base offset of the enclosing section.
        section_base: usize,
    },
    /// Raw value is an offset from the start of the pointer table.
    TableStartRelative,
    /// Raw value is an offset from the byte immediately after the pointer table.
    TableEndRelative,
    /// Raw value is an offset from `pool_base`.
    PoolRelative {
        /// Base offset of the payload pool.
        pool_base: usize,
    },
    /// General linear pointer transform:
    /// `raw_masked = raw & mask.unwrap_or(!0)`,
    /// `shifted = if shift >= 0 { raw_masked << shift } else { raw_masked >> (-shift) }`,
    /// `offset = anchor + shifted + add`.
    Linear {
        /// Signed anchor offset.
        anchor: i64,
        /// Signed additive adjustment.
        #[cfg_attr(feature = "serde", serde(default))]
        add: i64,
        /// Bit shift applied to the masked raw value (positive = left, negative = right).
        #[cfg_attr(feature = "serde", serde(default))]
        shift: i8,
        /// Bit width of the raw pointer value (informational / range check).
        width: u8,
        /// Optional bitmask applied before shifting.
        #[cfg_attr(feature = "serde", serde(default))]
        mask: Option<u64>,
        /// Required alignment of the resolved offset (`1` = unaligned).
        #[cfg_attr(feature = "serde", serde(default = "default_one"))]
        align: usize,
        /// Optional exclusive upper bound on resolved offsets.
        #[cfg_attr(feature = "serde", serde(default))]
        below: Option<usize>,
    },
    /// 16-bit offset + 16-bit segment far pointer (`((seg << paragraph_shift) + off) + base_offset`).
    FarSegment16 {
        /// Paragraph shift for the high 16-bit segment word (typically `4`).
        paragraph_shift: u8,
        /// Signed base offset subtracted or added to map linear address into file offset.
        #[cfg_attr(feature = "serde", serde(default))]
        base_offset: i64,
    },
    /// Virtual-address to file-offset mapping table.
    SegmentMap {
        /// Ordered virtual-to-file segment descriptors.
        segments: Vec<SegmentMapping>,
    },
    /// Entries store cumulative sizes rather than offsets; payload `i` starts at
    /// `pool_base + sum(aligned_size[0..i])`.
    SizeTable {
        /// Start offset of the concatenated payload pool.
        pool_base: usize,
        /// Byte alignment rounded up after each entry's size (`1` = packed).
        #[cfg_attr(feature = "serde", serde(default = "default_one"))]
        align: usize,
    },
}

/// Target payload layout pointed to by a [`BodySpec::PointerTable`] or [`FieldType::Pointer`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum TargetPayloadSpec {
    /// Delimiter-terminated string payload with decoupled raw-byte framing.
    TerminatedString {
        /// Text encoding or named charmap.
        encoding: TextEncoding,
        /// Terminator byte sequence (for example `[0x00]` or `[0x00, 0x00]`).
        terminator: Vec<u8>,
        /// Optional maximum byte length before terminator.
        #[cfg_attr(feature = "serde", serde(default))]
        max_len: Option<usize>,
        /// Error handling policy for invalid byte sequences on decode.
        #[cfg_attr(feature = "serde", serde(default))]
        on_error: TextErrorPolicy,
    },
    /// Count-prefixed array of fixed-stride structured records.
    CountedRecords {
        /// Width of the leading record count integer.
        count_width: ScalarWidth,
        /// Optional endianness override for the count integer.
        #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
        endian: Option<Endian>,
        /// Byte stride of each record following the count.
        record_stride: usize,
        /// Fields inside each record.
        fields: Vec<FieldSpec>,
    },
    /// Fixed-size structured record at the target offset.
    FixedStruct {
        /// Total byte size of the target struct.
        size: usize,
        /// Fields inside the target struct.
        fields: Vec<FieldSpec>,
    },
    /// Opaque raw bytes (fixed length or derived from a size table).
    RawBytes {
        /// Optional fixed byte length; `None` uses the size from a `SizeTable`.
        #[cfg_attr(feature = "serde", serde(default))]
        len: Option<usize>,
    },
}

/// Policy controlling how pointer-table edits are written back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum RelayoutPolicy {
    /// Only allow edits whose encoded length fits within the original target slot.
    InPlace,
    /// Rebuild the target pool sequentially starting at `pool_base` and rewrite pointers.
    RebuildPool {
        /// Starting byte offset of the rebuilt payload pool.
        pool_base: usize,
        /// Byte alignment for each placed target (`1` = packed).
        #[cfg_attr(feature = "serde", serde(default = "default_one"))]
        alignment: usize,
        /// Padding byte written between aligned targets.
        #[cfg_attr(feature = "serde", serde(default))]
        pad_byte: u8,
    },
    /// Exact canvas placement preserving unclaimed gaps and shared targets via `PlacementCanvas`.
    Canvas {
        /// Default fill byte for newly initialized canvas bytes.
        #[cfg_attr(feature = "serde", serde(default))]
        fill_byte: u8,
    },
}

impl Default for RelayoutPolicy {
    fn default() -> Self {
        Self::Canvas { fill_byte: 0 }
    }
}

/// Integer column descriptor inside a [`DirectorySpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct DirectoryIntField {
    /// Byte offset within each directory entry.
    pub offset: usize,
    /// Integer width.
    pub width: ScalarWidth,
    /// Optional endianness override.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
}

/// Optional name column descriptor inside a [`DirectorySpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct DirectoryNameField {
    /// Byte offset within each directory entry.
    pub offset: usize,
    /// Fixed byte length of the name field.
    pub len: usize,
    /// Text encoding for decoding the entry name.
    pub encoding: TextEncoding,
    /// Padding byte trimmed from the end of the name.
    #[cfg_attr(feature = "serde", serde(default))]
    pub pad: u8,
}

/// Directory table layout for [`BodySpec::Container`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct DirectorySpec {
    /// Byte offset of the first directory entry.
    #[cfg_attr(feature = "serde", serde(default))]
    pub table_offset: usize,
    /// Byte stride of each directory entry.
    pub stride: usize,
    /// How the number of directory entries is determined.
    pub count: CountSpec,
    /// Offset column locating each member payload.
    pub offset_field: DirectoryIntField,
    /// Stored (possibly compressed) byte length column.
    pub size_field: DirectoryIntField,
    /// Optional uncompressed byte length column (used with [`CodecDispatchSpec`]).
    #[cfg_attr(feature = "serde", serde(default))]
    pub raw_size_field: Option<DirectoryIntField>,
    /// Optional fixed-width member name column.
    #[cfg_attr(feature = "serde", serde(default))]
    pub name_field: Option<DirectoryNameField>,
    /// Addressing mode mapping `offset_field` to carrier byte offsets.
    pub pointer_encoding: PointerEncoding,
}

/// Conditional codec dispatch rule for [`BodySpec::Container`] members.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct CodecDispatchSpec {
    /// Codec hook name resolved via [`crate::SchemaHooks`].
    pub codec_name: String,
    /// When `true`, entries with `raw_size == 0` are treated as uncompressed raw bytes.
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub raw_when_raw_size_zero: bool,
}

/// One named segment within [`BodySpec::Segmented`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct NamedSegment {
    /// Segment identifier.
    pub name: String,
    /// Optional explicit byte offset; `None` places the segment immediately after the previous one.
    #[cfg_attr(feature = "serde", serde(default))]
    pub offset: Option<usize>,
    /// Optional explicit byte length; `None` consumes through the segment's natural end or EOF.
    #[cfg_attr(feature = "serde", serde(default))]
    pub length: Option<usize>,
    /// Optional endianness override for this segment.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
    /// Structural layout of this segment.
    pub body: BodySpec,
}

/// Declarative descriptor for a single positioned field.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FieldSpec {
    /// Logical field name.
    pub name: String,
    /// Byte offset relative to the enclosing struct, record, or carrier.
    pub offset: usize,
    /// Data type of the field.
    pub field_type: FieldType,
    /// Optional endianness override.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_endian_serde"))]
    pub endian: Option<Endian>,
    /// Optional inclusive numeric bounds.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bounds: Option<Bounds>,
    /// Optional allow-list of discrete integer values.
    #[cfg_attr(feature = "serde", serde(default))]
    pub allowed_values: Option<Vec<i64>>,
    /// Optional mapping from integer values to human-readable enum labels.
    #[cfg_attr(feature = "serde", serde(default, with = "opt_int_map_serde"))]
    pub enum_labels: Option<BTreeMap<i64, String>>,
    /// Optional foreign-key reference to another schema/field.
    #[cfg_attr(feature = "serde", serde(default))]
    pub foreign_key: Option<ForeignKeyRef>,
    /// Optional condition governing whether this field is active/editable.
    #[cfg_attr(feature = "serde", serde(default))]
    pub condition: Option<FieldCondition>,
    /// Optional UI and provenance hints.
    #[cfg_attr(feature = "serde", serde(default))]
    pub ui: Option<FieldUiMeta>,
}

impl FieldSpec {
    /// Construct a minimal [`FieldSpec`] with default modifiers.
    #[must_use]
    pub fn new(name: impl Into<String>, offset: usize, field_type: FieldType) -> Self {
        Self {
            name: name.into(),
            offset,
            field_type,
            endian: None,
            bounds: None,
            allowed_values: None,
            enum_labels: None,
            foreign_key: None,
            condition: None,
            ui: None,
        }
    }
}

/// Unified field type hierarchy.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum FieldType {
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 8-bit integer.
    I8,
    /// Unsigned 16-bit integer.
    U16,
    /// Signed 16-bit integer.
    I16,
    /// Unsigned 24-bit integer.
    U24,
    /// Signed 24-bit integer.
    I24,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 64-bit integer.
    I64,
    /// IEEE-754 32-bit float.
    F32,
    /// IEEE-754 64-bit float.
    F64,
    /// Single-byte boolean (`0` = `false`, non-zero = `true`).
    Bool,
    /// Binary fixed-point scalar (`Q(bits - frac_bits).frac_bits`).
    FixedPoint {
        /// Carrier bit width (`8`, `16`, `24`, `32`, or `64`).
        bits: u8,
        /// Number of fractional bits (`0..=bits`).
        frac_bits: u8,
        /// Whether the carrier is two's-complement signed.
        signed: bool,
    },
    /// Multi-byte packed binary-coded decimal (BCD) unsigned integer.
    PackedBcd {
        /// Number of packed BCD bytes (2 decimal digits per byte).
        bytes: usize,
        /// Optional logical decimal digit count (`1..=bytes*2`). When smaller than
        /// `bytes * 2` (for example an odd digit count), unused high nibbles must
        /// be `0` on decode/verify and encoded values must be `< 10^digits`.
        #[cfg_attr(feature = "serde", serde(default))]
        digits: Option<u8>,
    },
    /// Bitfield slice inside an integer carrier of width `width`.
    Bitfield {
        /// Enclosing integer width.
        width: ScalarWidth,
        /// Bit shift from LSB.
        shift: u8,
        /// Number of bits (`1..=64`).
        bits: u8,
        /// Whether to sign-extend from `bits`.
        #[cfg_attr(feature = "serde", serde(default))]
        signed: bool,
    },
    /// Named bitflags inside an integer carrier of width `width`.
    Bitflags {
        /// Enclosing integer width.
        width: ScalarWidth,
        /// Mapping from bit index (`0..width*8`) to flag name.
        #[cfg_attr(feature = "serde", serde(with = "int_map_serde"))]
        flags: BTreeMap<u8, String>,
    },
    /// Contiguous packed array of `count` unsigned `bits_per_entry`-bit integers (LSB-first).
    BitfieldArray {
        /// Number of packed entries.
        count: usize,
        /// Bit width per entry (`1..=32`).
        bits_per_entry: u8,
    },
    /// Fixed-width encoded string field.
    FixedString {
        /// Total byte width of the field.
        len: usize,
        /// Text encoding or named charmap.
        encoding: TextEncoding,
        /// Padding byte (`0x00` or `0x20`).
        #[cfg_attr(feature = "serde", serde(default))]
        pad: u8,
        /// Whether to strip trailing `pad` bytes on decode.
        #[cfg_attr(feature = "serde", serde(default = "default_true"))]
        trim: bool,
        /// Error handling policy for invalid byte sequences on decode.
        #[cfg_attr(feature = "serde", serde(default))]
        on_error: TextErrorPolicy,
    },
    /// Delimiter-terminated string field bounded by `max_len`.
    TerminatedString {
        /// Text encoding or named charmap.
        encoding: TextEncoding,
        /// Terminator byte sequence.
        terminator: Vec<u8>,
        /// Maximum total bytes consumed (including terminator).
        max_len: usize,
        /// Error handling policy for invalid byte sequences on decode.
        #[cfg_attr(feature = "serde", serde(default))]
        on_error: TextErrorPolicy,
    },
    /// Editable fixed-length raw byte array.
    Bytes {
        /// Exact byte length.
        len: usize,
    },
    /// Opaque preserved byte region (decoded as raw bytes, skipped on edit unless targeted).
    OpaqueBytes {
        /// Exact byte length.
        len: usize,
    },
    /// Fixed-length array (or nested matrix) of `elem`.
    Array {
        /// Element type.
        elem: Box<FieldType>,
        /// Element count.
        count: usize,
        /// Optional explicit byte stride between elements (defaults to `elem.byte_len()`).
        #[cfg_attr(feature = "serde", serde(default))]
        stride: Option<usize>,
    },
    /// Nested composite struct.
    Struct {
        /// Optional explicit byte size of the struct.
        #[cfg_attr(feature = "serde", serde(default))]
        size: Option<usize>,
        /// Member fields relative to the struct's start offset.
        fields: Vec<FieldSpec>,
    },
    /// Inline pointer field referencing a target payload elsewhere in the carrier.
    Pointer {
        /// Width of the stored pointer integer.
        width: ScalarWidth,
        /// Addressing mode mapping the stored pointer to a carrier offset.
        encoding: PointerEncoding,
        /// Optional raw pointer value representing NULL.
        #[cfg_attr(feature = "serde", serde(default))]
        null_value: Option<u64>,
        /// Target payload descriptor.
        target: Box<TargetPayloadSpec>,
    },
}

impl FieldType {
    /// Return the static byte length of this field type, if fixed and within
    /// [`MAX_SCHEMA_DEPTH`].
    #[must_use]
    pub fn byte_len(&self) -> Option<usize> {
        self.checked_byte_len(0)
    }

    /// Return the static byte length of this field type while enforcing
    /// [`MAX_SCHEMA_DEPTH`] against deeply nested recursive schemas.
    #[must_use]
    pub fn checked_byte_len(&self, depth: usize) -> Option<usize> {
        if depth > MAX_SCHEMA_DEPTH {
            return None;
        }
        match self {
            Self::U8 | Self::I8 | Self::Bool => Some(1),
            Self::U16 | Self::I16 => Some(2),
            Self::U24 | Self::I24 => Some(3),
            Self::U32 | Self::I32 | Self::F32 => Some(4),
            Self::U64 | Self::I64 | Self::F64 => Some(8),
            Self::FixedPoint { bits, .. } => match bits {
                8 => Some(1),
                16 => Some(2),
                24 => Some(3),
                32 => Some(4),
                64 => Some(8),
                _ => None,
            },
            Self::PackedBcd { bytes, .. } => Some(*bytes),
            Self::Bitfield { width, .. } | Self::Bitflags { width, .. } => Some(width.byte_len()),
            Self::BitfieldArray {
                count,
                bits_per_entry,
            } => count
                .checked_mul(usize::from(*bits_per_entry))
                .map(|bits| bits.div_ceil(8)),
            Self::FixedString { len, .. } | Self::Bytes { len } | Self::OpaqueBytes { len } => {
                Some(*len)
            }
            Self::TerminatedString { max_len, .. } => Some(*max_len),
            Self::Array {
                elem,
                count,
                stride,
            } => {
                let elem_stride = (*stride).or_else(|| elem.checked_byte_len(depth + 1))?;
                elem_stride.checked_mul(*count)
            }
            Self::Struct { size, fields } => {
                if let Some(s) = size {
                    return Some(*s);
                }
                let mut max_end = 0usize;
                for f in fields {
                    let flen = f.field_type.checked_byte_len(depth + 1)?;
                    let end = f.offset.checked_add(flen)?;
                    if end > max_end {
                        max_end = end;
                    }
                }
                Some(max_end)
            }
            Self::Pointer { width, .. } => Some(width.byte_len()),
        }
    }
}

/// Policy governing how invalid byte sequences are handled during text decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum TextErrorPolicy {
    /// Reject invalid byte sequences with a decode error (default).
    #[default]
    Strict,
    /// Replace each invalid byte sequence with `U+FFFD` (replacement character).
    Replace,
    /// Skip invalid byte sequences.
    Ignore,
}

/// Supported text encodings for string fields and pointer targets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum TextEncoding {
    /// 7-bit ASCII.
    Ascii,
    /// ISO-8859-1 / Latin-1 (lossless 1:1 byte-to-Unicode-scalar mapping).
    Latin1,
    /// UTF-8.
    #[default]
    Utf8,
    /// UTF-16 little-endian.
    Utf16Le,
    /// UTF-16 big-endian.
    Utf16Be,
    /// JIS X 0208 Shift-JIS (standard JIS mappings without Windows-31J extensions).
    ShiftJis,
    /// CP932 / Windows-31J / WHATWG `shift_jis`.
    Cp932,
    /// EUC-JP (ASCII + JIS X 0208 + JIS X 0201 half-width katakana).
    EucJp,
    /// Custom multi-byte [`formatkit_layout::Charmap`] resolved by name via [`crate::SchemaHooks`].
    Charmap {
        /// Charmap identifier.
        name: String,
    },
}

/// Inclusive numeric bounds for a scalar or fixed-point field.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Bounds {
    /// Optional inclusive minimum value.
    #[cfg_attr(feature = "serde", serde(default))]
    pub min: Option<f64>,
    /// Optional inclusive maximum value.
    #[cfg_attr(feature = "serde", serde(default))]
    pub max: Option<f64>,
}

/// Reference to a key field in another schema.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct ForeignKeyRef {
    /// Target schema identifier.
    pub target_schema: String,
    /// Target field name.
    pub target_field: String,
}

/// Fixed-width integer type read directly from raw image bytes for [`RawScalarPredicate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum RawScalarType {
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit little-endian integer.
    U16Le,
    /// Unsigned 16-bit big-endian integer.
    U16Be,
    /// Unsigned 32-bit little-endian integer.
    U32Le,
    /// Unsigned 32-bit big-endian integer.
    U32Be,
    /// Signed 8-bit integer.
    I8,
    /// Signed 16-bit little-endian integer.
    I16Le,
    /// Signed 16-bit big-endian integer.
    I16Be,
    /// Signed 32-bit little-endian integer.
    I32Le,
    /// Signed 32-bit big-endian integer.
    I32Be,
}

impl RawScalarType {
    /// Byte length of this raw scalar type (`1`, `2`, or `4`).
    #[must_use]
    pub const fn byte_len(self) -> usize {
        match self {
            Self::U8 | Self::I8 => 1,
            Self::U16Le | Self::U16Be | Self::I16Le | Self::I16Be => 2,
            Self::U32Le | Self::U32Be | Self::I32Le | Self::I32Be => 4,
        }
    }

    /// Return `true` if this scalar type is signed.
    #[must_use]
    pub const fn is_signed(self) -> bool {
        matches!(
            self,
            Self::I8 | Self::I16Le | Self::I16Be | Self::I32Le | Self::I32Be
        )
    }

    /// Read this scalar as a sign-extended (or zero-extended for unsigned) `i64`
    /// from `bytes` at `offset`, returning `None` if out of bounds.
    #[must_use]
    pub fn read_i64(self, bytes: &[u8], offset: u64) -> Option<i64> {
        let off = usize::try_from(offset).ok()?;
        let end = off.checked_add(self.byte_len())?;
        let raw = bytes.get(off..end)?;
        Some(match self {
            Self::U8 => i64::from(raw[0]),
            Self::U16Le => i64::from(u16::from_le_bytes([raw[0], raw[1]])),
            Self::U16Be => i64::from(u16::from_be_bytes([raw[0], raw[1]])),
            Self::U32Le => i64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
            Self::U32Be => i64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
            Self::I8 => i64::from(raw[0] as i8),
            Self::I16Le => i64::from(i16::from_le_bytes([raw[0], raw[1]])),
            Self::I16Be => i64::from(i16::from_be_bytes([raw[0], raw[1]])),
            Self::I32Le => i64::from(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
            Self::I32Be => i64::from(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
        })
    }

    /// Read the zero-extended raw bit pattern of this scalar from `bytes` at
    /// `offset`, returning `None` if out of bounds.
    #[must_use]
    pub fn read_bits(self, bytes: &[u8], offset: u64) -> Option<u64> {
        let off = usize::try_from(offset).ok()?;
        let end = off.checked_add(self.byte_len())?;
        let raw = bytes.get(off..end)?;
        Some(match self {
            Self::U8 | Self::I8 => u64::from(raw[0]),
            Self::U16Le | Self::I16Le => u64::from(u16::from_le_bytes([raw[0], raw[1]])),
            Self::U16Be | Self::I16Be => u64::from(u16::from_be_bytes([raw[0], raw[1]])),
            Self::U32Le | Self::I32Le => {
                u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
            }
            Self::U32Be | Self::I32Be => {
                u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            }
        })
    }
}

/// Comparison or bitmask operator used by [`RawScalarPredicate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum ConditionOp {
    /// Equal (`lhs == value`).
    Eq,
    /// Not equal (`lhs != value`).
    Ne,
    /// Strictly greater than (`lhs > value`).
    Gt,
    /// Greater than or equal (`lhs >= value`).
    Gte,
    /// Strictly less than (`lhs < value`).
    Lt,
    /// Less than or equal (`lhs <= value`).
    Lte,
    /// At least one bit in `mask` (or `value` when `mask` is `None`) is set.
    BitSet,
    /// All bits in `mask` (or `value` when `mask` is `None`) are clear.
    BitClear,
    /// Masked equality: `(bits & mask) == value` (`mask` defaults to `u64::MAX`).
    MaskedEq,
}

/// Predicate that reads a fixed-width integer directly from raw image bytes at
/// `offset` without requiring a decoded sibling field.
///
/// # Example
///
/// ```
/// use formatkit_schema::{ConditionOp, RawScalarPredicate, RawScalarType};
///
/// let image = [0x34u8, 0x12, 0x85, 0xFF];
/// let eq_u16 = RawScalarPredicate::new(0, RawScalarType::U16Le, ConditionOp::Eq, 0x1234);
/// assert!(eq_u16.evaluate(&image));
///
/// let masked = RawScalarPredicate::new(2, RawScalarType::U8, ConditionOp::MaskedEq, 0x05)
///     .with_mask(0x0F);
/// assert!(masked.evaluate(&image));
///
/// // Out-of-bounds reads evaluate cleanly to `false`.
/// let oob = RawScalarPredicate::new(10, RawScalarType::U32Le, ConditionOp::Eq, 0);
/// assert!(!oob.evaluate(&image));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct RawScalarPredicate {
    /// Byte offset from the start of the backing image/buffer.
    pub offset: u64,
    /// Integer width, signedness, and endianness.
    pub scalar: RawScalarType,
    /// Comparison or bitmask operator.
    pub op: ConditionOp,
    /// Comparison operand (for `BitSet`/`BitClear`, used as the bitmask when `mask` is `None`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub value: i64,
    /// Optional bitmask applied before testing.
    #[cfg_attr(feature = "serde", serde(default))]
    pub mask: Option<u64>,
}

impl RawScalarPredicate {
    /// Construct a [`RawScalarPredicate`] with `mask: None`.
    #[must_use]
    pub const fn new(offset: u64, scalar: RawScalarType, op: ConditionOp, value: i64) -> Self {
        Self {
            offset,
            scalar,
            op,
            value,
            mask: None,
        }
    }

    /// Attach an explicit bitmask to this predicate.
    #[must_use]
    pub const fn with_mask(mut self, mask: u64) -> Self {
        self.mask = Some(mask);
        self
    }

    /// Evaluate this predicate against `bytes`, returning `false` if the scalar
    /// read is out of bounds.
    #[must_use]
    pub fn evaluate(&self, bytes: &[u8]) -> bool {
        let Some(bits) = self.scalar.read_bits(bytes, self.offset) else {
            return false;
        };
        let Some(signed) = self.scalar.read_i64(bytes, self.offset) else {
            return false;
        };
        let lhs = match self.mask {
            Some(m) => (bits & m) as i64,
            None => signed,
        };
        match self.op {
            ConditionOp::Eq => lhs == self.value,
            ConditionOp::Ne => lhs != self.value,
            ConditionOp::Gt => lhs > self.value,
            ConditionOp::Gte => lhs >= self.value,
            ConditionOp::Lt => lhs < self.value,
            ConditionOp::Lte => lhs <= self.value,
            ConditionOp::BitSet => {
                let m = self.mask.unwrap_or(self.value as u64);
                (bits & m) != 0
            }
            ConditionOp::BitClear => {
                let m = self.mask.unwrap_or(self.value as u64);
                (bits & m) == 0
            }
            ConditionOp::MaskedEq => {
                let m = self.mask.unwrap_or(u64::MAX);
                (bits & m) == (self.value as u64)
            }
        }
    }

    /// Evaluate this predicate against `bytes`, returning
    /// [`formatkit_core::Error::Truncated`] if the raw scalar read is out of bounds.
    pub fn evaluate_checked(&self, bytes: &[u8]) -> Result<bool, crate::SchemaError> {
        let needed = self.scalar.byte_len();
        let off = usize::try_from(self.offset).map_err(|_| {
            crate::SchemaError::Core(formatkit_core::Error::Truncated {
                offset: usize::MAX,
                needed,
                available: 0,
            })
        })?;
        let end = off.checked_add(needed).ok_or(crate::SchemaError::Core(
            formatkit_core::Error::Truncated {
                offset: off,
                needed,
                available: bytes.len().saturating_sub(off),
            },
        ))?;
        if end > bytes.len() {
            return Err(crate::SchemaError::Core(formatkit_core::Error::Truncated {
                offset: off,
                needed,
                available: bytes.len().saturating_sub(off),
            }));
        }
        Ok(self.evaluate(bytes))
    }
}

/// Predicate controlling whether a field is active based on sibling field values
/// and/or raw scalar reads from the backing image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)
)]
#[non_exhaustive]
pub enum FieldCondition {
    /// Field is active when sibling `field` equals `value`.
    Equals {
        /// Sibling field name.
        field: String,
        /// Expected integer value.
        value: i64,
    },
    /// Field is active when sibling `field` does not equal `value`.
    NotEquals {
        /// Sibling field name.
        field: String,
        /// Excluded integer value.
        value: i64,
    },
    /// Field is active when `(sibling_value & mask) != 0`.
    BitSet {
        /// Sibling field name.
        field: String,
        /// Bitmask to test.
        mask: u64,
    },
    /// Field is active when `(sibling_value & mask) == 0`.
    BitClear {
        /// Sibling field name.
        field: String,
        /// Bitmask to test.
        mask: u64,
    },
    /// Field is active when `sibling_value < value`.
    LessThan {
        /// Sibling field name.
        field: String,
        /// Exclusive upper bound.
        value: i64,
    },
    /// Field is active when `sibling_value > value`.
    GreaterThan {
        /// Sibling field name.
        field: String,
        /// Exclusive lower bound.
        value: i64,
    },
    /// Field is active when `(sibling_value & mask) == value`.
    MaskedEquals {
        /// Sibling field name.
        field: String,
        /// Bitmask applied before comparison.
        mask: u64,
        /// Expected masked value.
        value: u64,
    },
    /// Field is active when a raw scalar read from the backing image satisfies the predicate.
    RawScalar(RawScalarPredicate),
    /// Field is active when every child condition is satisfied (`AND`).
    All {
        /// Child conditions that must all hold.
        conditions: Vec<FieldCondition>,
    },
    /// Field is active when at least one child condition is satisfied (`OR`).
    Any {
        /// Child conditions of which at least one must hold.
        conditions: Vec<FieldCondition>,
    },
    /// Field is active when the inner condition is not satisfied (`NOT`).
    Not {
        /// Negated child condition.
        condition: Box<FieldCondition>,
    },
    /// Always active.
    Always,
}

impl FieldCondition {
    /// Construct a [`Self::RawScalar`] condition.
    #[must_use]
    pub const fn raw_scalar(predicate: RawScalarPredicate) -> Self {
        Self::RawScalar(predicate)
    }

    /// Construct a [`Self::All`] conjunction (`AND`) of child conditions.
    #[must_use]
    pub fn all(conditions: Vec<Self>) -> Self {
        Self::All { conditions }
    }

    /// Construct a [`Self::Any`] disjunction (`OR`) of child conditions.
    #[must_use]
    pub fn any(conditions: Vec<Self>) -> Self {
        Self::Any { conditions }
    }

    /// Construct a [`Self::Not`] negation (`NOT`) of a child condition.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn not(condition: Self) -> Self {
        Self::Not {
            condition: Box::new(condition),
        }
    }
}

impl core::ops::Not for FieldCondition {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self::Not {
            condition: Box::new(self),
        }
    }
}

/// Optional UI, confidence, and display hints for editors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct FieldUiMeta {
    /// Human-readable field label.
    #[cfg_attr(feature = "serde", serde(default))]
    pub label: Option<String>,
    /// Whether editors should allow modifying this field.
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub editable: bool,
    /// Confidence classification (for example `"verified"`, `"inferred"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub confidence: Option<String>,
    /// Short provenance note.
    #[cfg_attr(feature = "serde", serde(default))]
    pub evidence: Option<String>,
    /// Display hint (for example `"hex"`, `"percent"`, `"flags"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub display: Option<String>,
}

impl Default for FieldUiMeta {
    fn default() -> Self {
        Self {
            label: None,
            editable: true,
            confidence: None,
            evidence: None,
            display: None,
        }
    }
}

/// Non-normative schema document metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct SchemaMetadata {
    /// Human-readable summary of the schema.
    #[cfg_attr(feature = "serde", serde(default))]
    pub description: Option<String>,
    /// Provenance note.
    #[cfg_attr(feature = "serde", serde(default))]
    pub provenance: Option<String>,
    /// Confidence classification.
    #[cfg_attr(feature = "serde", serde(default))]
    pub confidence: Option<String>,
    /// Free-form tags for indexing or filtering.
    #[cfg_attr(feature = "serde", serde(default))]
    pub tags: Vec<String>,
    /// Optional host validator hook name invoked during `decode` and `verify`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub validator_hook: Option<String>,
}

#[cfg(test)]
mod raw_predicate_tests {
    use super::*;
    use crate::{
        decode, evaluate_field_condition, evaluate_slot_validity, patch, verify, FieldEdit,
        InactiveFieldMask, NoopHooks, SchemaError, SlotChecksumRule, SlotState, SlotValiditySpec,
        Value,
    };

    #[test]
    fn raw_scalar_types_and_relational_bitmask_ops() {
        // Layout:
        //   0:     U8 / I8 = 0xFE (254u8 / -2i8)
        //   1..3:  U16Le / I16Le = [0x34, 0x12] -> 0x1234
        //   3..5:  U16Be / I16Be = [0xFF, 0xF6] -> 0xFFF6u16 / -10i16
        //   5..9:  U32Le / I32Le = [0x78, 0x56, 0x34, 0x12] -> 0x12345678
        //   9..13: U32Be / I32Be = [0xFF, 0xFF, 0xFF, 0xFC] -> 0xFFFFFFFCu32 / -4i32
        let buf = [
            0xFEu8, 0x34, 0x12, 0xFF, 0xF6, 0x78, 0x56, 0x34, 0x12, 0xFF, 0xFF, 0xFF, 0xFC,
        ];

        // U8 / I8
        assert!(
            RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::Eq, 0xFE).evaluate(&buf)
        );
        assert!(RawScalarPredicate::new(0, RawScalarType::I8, ConditionOp::Eq, -2).evaluate(&buf));
        assert!(RawScalarPredicate::new(0, RawScalarType::I8, ConditionOp::Lt, 0).evaluate(&buf));
        assert!(RawScalarPredicate::new(0, RawScalarType::I8, ConditionOp::Lte, -2).evaluate(&buf));
        assert!(!RawScalarPredicate::new(0, RawScalarType::I8, ConditionOp::Lt, -2).evaluate(&buf));
        assert!(RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::Gt, 200).evaluate(&buf));
        assert!(
            RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::Gte, 254).evaluate(&buf)
        );
        assert!(RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::Ne, 0).evaluate(&buf));

        // U16Le / I16Le / U16Be / I16Be
        assert!(
            RawScalarPredicate::new(1, RawScalarType::U16Le, ConditionOp::Eq, 0x1234)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(1, RawScalarType::I16Le, ConditionOp::Eq, 0x1234)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(3, RawScalarType::U16Be, ConditionOp::Eq, 0xFFF6)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(3, RawScalarType::I16Be, ConditionOp::Eq, -10).evaluate(&buf)
        );

        // U32Le / I32Le / U32Be / I32Be
        assert!(
            RawScalarPredicate::new(5, RawScalarType::U32Le, ConditionOp::Eq, 0x1234_5678)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(5, RawScalarType::I32Le, ConditionOp::Eq, 0x1234_5678)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(9, RawScalarType::U32Be, ConditionOp::Eq, 0xFFFF_FFFC)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(9, RawScalarType::I32Be, ConditionOp::Eq, -4).evaluate(&buf)
        );

        // BitSet / BitClear / MaskedEq (both with explicit mask and with value-as-mask)
        assert!(
            RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::BitSet, 0)
                .with_mask(0x80)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(0, RawScalarType::U8, ConditionOp::BitClear, 0)
                .with_mask(0x01)
                .evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(0, RawScalarType::I8, ConditionOp::BitSet, 0x80).evaluate(&buf)
        );
        assert!(
            RawScalarPredicate::new(1, RawScalarType::U16Le, ConditionOp::MaskedEq, 0x0234)
                .with_mask(0x0FFF)
                .evaluate(&buf)
        );
        assert!(
            !RawScalarPredicate::new(1, RawScalarType::U16Le, ConditionOp::MaskedEq, 0x0235)
                .with_mask(0x0FFF)
                .evaluate(&buf)
        );

        // Out-of-bounds handling
        let oob = RawScalarPredicate::new(12, RawScalarType::U16Le, ConditionOp::Eq, 0);
        assert!(!oob.evaluate(&buf));
        assert!(matches!(
            oob.evaluate_checked(&buf),
            Err(SchemaError::Core(formatkit_core::Error::Truncated { .. }))
        ));

        let huge_off = RawScalarPredicate::new(u64::MAX, RawScalarType::U8, ConditionOp::Eq, 0);
        assert!(!huge_off.evaluate(&buf));
        assert!(huge_off.evaluate_checked(&buf).is_err());
    }

    #[test]
    fn field_condition_trees_compose_raw_and_sibling_predicates_in_decode_and_patch() {
        // Image layout (10 bytes):
        //   0..2: raw header magic/version (U16Le) -- NOT declared as a decoded field!
        //   2:    raw flags byte -- NOT declared as a decoded field!
        //   3:    decoded `mode` field (U8)
        //   4:    conditional `bonus` field (U8), active when:
        //         All([RawScalar(off=0, U16Le >= 2), Any([RawScalar(off=2, BitSet 0x04), Equals(mode == 9)]), Not(RawScalar(off=2, BitSet 0x80))])
        //   5:    sum8 checksum over 0..5, guarded by GuardSpec::RawScalar(off=0, U16Le >= 2)
        let bonus_cond = FieldCondition::all(vec![
            FieldCondition::raw_scalar(RawScalarPredicate::new(
                0,
                RawScalarType::U16Le,
                ConditionOp::Gte,
                2,
            )),
            FieldCondition::any(vec![
                FieldCondition::raw_scalar(
                    RawScalarPredicate::new(2, RawScalarType::U8, ConditionOp::BitSet, 0)
                        .with_mask(0x04),
                ),
                FieldCondition::Equals {
                    field: "mode".into(),
                    value: 9,
                },
            ]),
            FieldCondition::not(FieldCondition::raw_scalar(
                RawScalarPredicate::new(2, RawScalarType::U8, ConditionOp::BitSet, 0)
                    .with_mask(0x80),
            )),
        ]);

        let mut bonus_field = FieldSpec::new("bonus", 4, FieldType::U8);
        bonus_field.condition = Some(bonus_cond.clone());

        let mut schema = SchemaDoc::new(
            "test.raw_predicates",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new("mode", 3, FieldType::U8), bonus_field],
            },
        );
        schema.checksums.push(ChecksumSpec {
            name: "v2_sum".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 5)],
            stored_offset: 5,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: Some(GuardSpec::raw_scalar(RawScalarPredicate::new(
                0,
                RawScalarType::U16Le,
                ConditionOp::Gte,
                2,
            ))),
        });

        // Case 1: version = 2, flags = 0x04 (bit 2 set, bit 7 clear), mode = 1, bonus = 77
        let mut img = [2u8, 0, 0x04, 1, 77, 0];
        img[5] = img[0..5].iter().fold(0u8, |a, &b| a.wrapping_add(b));

        let doc = decode(&schema, &img, &NoopHooks).unwrap();
        let obj = doc.value.as_object().unwrap();
        assert_eq!(obj.get("bonus"), Some(&Value::UInt(77)));
        assert_eq!(doc.checksum_results.len(), 1);
        assert!(doc.checksum_results[0].ok);

        // Patch `bonus` -> allowed, and checksum is re-signed.
        let patched = patch(
            &schema,
            &img,
            &[FieldEdit::new("bonus", Value::UInt(99))],
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(patched[4], 99);
        assert!(verify(&schema, &patched, &NoopHooks).ok);

        // Case 2: bit 0x80 set -> Not(...) fails -> `bonus` inactive on decode & rejected on patch.
        let mut img_blocked = [2u8, 0, 0x84, 1, 77, 0];
        img_blocked[5] = img_blocked[0..5]
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(b));
        let doc2 = decode(&schema, &img_blocked, &NoopHooks).unwrap();
        assert!(!doc2.value.as_object().unwrap().contains_key("bonus"));
        assert!(patch(
            &schema,
            &img_blocked,
            &[FieldEdit::new("bonus", Value::UInt(12))],
            &NoopHooks,
        )
        .is_err());

        // Case 3: version = 1 -> checksum guard false -> skipped even with bad stored byte 0xFF.
        let img_v1 = [1u8, 0, 0x04, 9, 77, 0xFF];
        let doc3 = decode(&schema, &img_v1, &NoopHooks).unwrap();
        assert!(!doc3.value.as_object().unwrap().contains_key("bonus"));
        assert!(doc3.checksum_results.is_empty());

        // Direct evaluation helper and InactiveFieldMask::is_active_with_bytes.
        let mut siblings = BTreeMap::new();
        siblings.insert("mode".into(), Value::UInt(1));
        assert!(evaluate_field_condition(&bonus_cond, &siblings, Some(&img)));
        assert!(!evaluate_field_condition(&bonus_cond, &siblings, None));

        let mask = InactiveFieldMask::new("bonus", ByteRange::new(4, 5)).with_condition(bonus_cond);
        assert!(mask.is_active_with_bytes(&siblings, &img));
        assert!(!mask.is_active_with_bytes(&siblings, &img_blocked));

        // SlotValiditySpec guard using GuardSpec::RawScalar.
        let mut slot_spec = SlotValiditySpec::new("slot0", ByteRange::new(0, 6));
        slot_spec
            .guards
            .push(GuardSpec::raw_scalar(RawScalarPredicate::new(
                0,
                RawScalarType::U16Le,
                ConditionOp::Eq,
                2,
            )));
        slot_spec.checksum_rule = SlotChecksumRule::AllOf(Vec::new());
        assert!(matches!(
            evaluate_slot_validity(&img, &slot_spec, Endian::Little, &NoopHooks).unwrap(),
            SlotState::Valid { .. }
        ));
        assert!(matches!(
            evaluate_slot_validity(&img_v1, &slot_spec, Endian::Little, &NoopHooks).unwrap(),
            SlotState::Invalid { .. }
        ));
    }

    #[cfg(feature = "json")]
    #[test]
    fn raw_scalar_predicate_and_condition_tree_serde_roundtrip() {
        let cond = FieldCondition::all(vec![
            FieldCondition::raw_scalar(
                RawScalarPredicate::new(0x10, RawScalarType::U32Be, ConditionOp::MaskedEq, 0x00AA)
                    .with_mask(0x00FF),
            ),
            FieldCondition::any(vec![
                FieldCondition::not(FieldCondition::raw_scalar(RawScalarPredicate::new(
                    0x20,
                    RawScalarType::I16Le,
                    ConditionOp::Lt,
                    0,
                ))),
                FieldCondition::Equals {
                    field: "override_flag".into(),
                    value: 1,
                },
            ]),
        ]);

        let json = serde_json::to_string(&cond).unwrap();
        let decoded: FieldCondition = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cond);

        let guard = GuardSpec::raw_scalar(RawScalarPredicate::new(
            4,
            RawScalarType::U16Le,
            ConditionOp::Gte,
            3,
        ));
        let g_json = serde_json::to_string(&guard).unwrap();
        let g_decoded: GuardSpec = serde_json::from_str(&g_json).unwrap();
        assert_eq!(g_decoded, guard);
    }
}
