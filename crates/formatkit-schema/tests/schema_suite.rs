//! Clean-room synthetic test suite for `formatkit-schema`.

use std::collections::BTreeMap;

use formatkit_core::{DigestProvider, Endian};
use formatkit_layout::{Charmap, CharmapEntry};
#[cfg(feature = "csv")]
use formatkit_schema::csv_to_edits;
use formatkit_schema::{
    compute_checksum, decode, patch, verify, BodySpec, Bounds, ByteRange, ChecksumAlgorithm,
    ChecksumSpec, CodecDispatchSpec, CountSpec, CoverageMode, DecodedDoc, DirectoryIntField,
    DirectoryNameField, DirectorySpec, FieldCondition, FieldEdit, FieldSpec, FieldType,
    FieldUiMeta, GuardSpec, LutInvariants, Monotonicity, NamedSegment, NoopHooks, PointerEncoding,
    PointerIndexSpec, RelayoutPolicy, ScalarType, ScalarWidth, SchemaDoc, SchemaError, SchemaHooks,
    SegmentMapping, SentinelSpec, SlotSpec, TaggedUnionSpec, TargetPayloadSpec, TextEncoding,
    TextErrorPolicy, TransformSpec, Value, VariantSpec,
};

/// 1. Fixed-stride record table + tagged union + sentinel row + Exact tiling + in-place patch
///    (+ JSON & CSV round-trip when features are enabled).
#[test]
fn record_table_tagged_union_sentinel_exact_tiling_and_patch() {
    let mut variants = BTreeMap::new();
    variants.insert(
        1,
        VariantSpec {
            name: "consumable".into(),
            fields: vec![
                FieldSpec::new("heal_hp", 2, FieldType::U16),
                FieldSpec::new("flags", 4, FieldType::U16),
                FieldSpec::new("price", 6, FieldType::U16),
            ],
        },
    );
    variants.insert(
        2,
        VariantSpec {
            name: "weapon".into(),
            fields: vec![
                FieldSpec::new("atk", 2, FieldType::I16),
                FieldSpec::new("elem_id", 4, FieldType::U8),
                FieldSpec::new("weight", 5, FieldType::U8),
                FieldSpec::new("price", 6, FieldType::U16),
            ],
        },
    );

    let mut id_field = FieldSpec::new("id", 0, FieldType::U8);
    id_field.bounds = Some(Bounds {
        min: Some(1.0),
        max: Some(250.0),
    });

    let mut schema = SchemaDoc::new(
        "synthetic.record_table.items",
        Endian::Little,
        BodySpec::RecordTable {
            header_bytes: 4,
            trailer_bytes: 0,
            stride: 8,
            count: CountSpec::UntilSentinel,
            terminator: Some(SentinelSpec::FieldEquals {
                offset: 0,
                width: ScalarWidth::U8,
                endian: None,
                value: 0xFF,
            }),
            fields: vec![id_field, FieldSpec::new("kind", 1, FieldType::U8)],
            discriminator: Some(TaggedUnionSpec {
                tag_offset: 1,
                tag_width: ScalarWidth::U8,
                endian: None,
                variants,
            }),
        },
    );
    schema.coverage = CoverageMode::Exact;
    schema.outer_guards.push(GuardSpec::Magic {
        offset: 0,
        bytes: b"TBL0".to_vec(),
    });

    // Header "TBL0" + 2 data rows + 1 sentinel row (0xFF at offset 0) = 28 bytes exact
    let mut blob = Vec::new();
    blob.extend_from_slice(b"TBL0");
    // Row 0: id=10, kind=1 (consumable), heal_hp=50, flags=3, price=100
    blob.extend_from_slice(&[10, 1, 50, 0, 3, 0, 100, 0]);
    // Row 1: id=20, kind=2 (weapon), atk=-5 (0xFFFB), elem_id=4, weight=12, price=450
    blob.extend_from_slice(&[20, 2]);
    blob.extend_from_slice(&(-5i16).to_le_bytes());
    blob.extend_from_slice(&[4, 12]);
    blob.extend_from_slice(&450u16.to_le_bytes());
    // Sentinel row: id=0xFF
    blob.extend_from_slice(&[0xFF, 0, 0, 0, 0, 0, 0, 0]);

    let doc = decode(&schema, &blob, &NoopHooks).expect("exact record table decode");
    assert!(doc.unclaimed_gaps.is_empty());

    let rows = doc
        .value
        .as_object()
        .unwrap()
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].as_object().unwrap().get("_variant"),
        Some(&Value::String("consumable".into()))
    );
    assert_eq!(
        rows[0].as_object().unwrap().get("heal_hp"),
        Some(&Value::UInt(50))
    );
    assert_eq!(
        rows[1].as_object().unwrap().get("_variant"),
        Some(&Value::String("weapon".into()))
    );
    assert_eq!(
        rows[1].as_object().unwrap().get("atk"),
        Some(&Value::Int(-5))
    );

    // Patch both a common field and a tagged-union variant field in place
    let patched = patch(
        &schema,
        &blob,
        &[
            FieldEdit::new("rows[0].heal_hp", Value::UInt(99)),
            FieldEdit::new("rows[1].atk", Value::Int(42)),
        ],
        &NoopHooks,
    )
    .expect("in-place record table patch");
    assert_eq!(patched.len(), blob.len());
    assert_eq!(&patched[0..4], b"TBL0");
    assert_eq!(&patched[20..28], &blob[20..28]); // sentinel untouched

    let redecoded = decode(&schema, &patched, &NoopHooks).expect("redecode patched table");
    let rows2 = redecoded
        .value
        .as_object()
        .unwrap()
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        rows2[0].as_object().unwrap().get("heal_hp"),
        Some(&Value::UInt(99))
    );
    assert_eq!(
        rows2[1].as_object().unwrap().get("atk"),
        Some(&Value::Int(42))
    );

    // Bounds check failure on patch
    let err = patch(
        &schema,
        &blob,
        &[FieldEdit::new("rows[0].id", Value::UInt(254))],
        &NoopHooks,
    )
    .unwrap_err();
    assert!(matches!(err, SchemaError::BoundsViolation { .. }));

    // JSON round-trip of schema + values
    #[cfg(feature = "json")]
    {
        let json_str = schema.to_json_pretty().expect("schema to json");
        let parsed_schema = SchemaDoc::from_json(&json_str).expect("schema from json");
        assert_eq!(parsed_schema, schema);
        let val_json = doc.value.to_json();
        assert_eq!(val_json["rows"][1]["atk"], -5);
    }

    // CSV export -> edit -> patch round-trip
    #[cfg(feature = "csv")]
    {
        let csv = formatkit_schema::records_to_csv(&doc).expect("records to csv");
        assert!(csv.contains("row_index,"));
        let edited_csv = csv.replace(",50,", ",77,");
        let edits = formatkit_schema::csv_to_edits(&edited_csv).expect("csv to edits");
        let patched_from_csv = patch(&schema, &blob, &edits, &NoopHooks).expect("patch from csv");
        let check = decode(&schema, &patched_from_csv, &NoopHooks).expect("decode csv-patched");
        assert_eq!(
            check.value.as_object().unwrap()["rows"].as_array().unwrap()[0]
                .as_object()
                .unwrap()["heal_hp"],
            Value::UInt(77)
        );
    }
}

/// 2. Dual-width segmented LUT (`i16` monotonic + `i8` periodic contiguous) + verification.
#[test]
fn segmented_dual_width_lut_monotonic_and_periodic() {
    let mut schema = SchemaDoc::new(
        "synthetic.lut.dual_width",
        Endian::Little,
        BodySpec::Segmented {
            segments: vec![
                NamedSegment {
                    name: "ramp_i16".into(),
                    offset: None,
                    length: Some(8), // 4 x i16
                    endian: Some(Endian::Little),
                    body: BodySpec::Lut {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        elem: ScalarType::I16,
                        endian: None,
                        count: CountSpec::Fixed { count: 4 },
                        invariants: LutInvariants {
                            min: Some(-100.0),
                            max: Some(1000.0),
                            monotonic: Some(Monotonicity::StrictlyIncreasing),
                            periodic: None,
                        },
                    },
                },
                NamedSegment {
                    name: "wave_i8".into(),
                    offset: None,
                    length: Some(8), // 8 x i8 with period 4
                    endian: None,
                    body: BodySpec::Lut {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        elem: ScalarType::I8,
                        endian: None,
                        count: CountSpec::Fixed { count: 8 },
                        invariants: LutInvariants {
                            min: Some(-128.0),
                            max: Some(127.0),
                            monotonic: None,
                            periodic: Some(4),
                        },
                    },
                },
            ],
        },
    );
    schema.coverage = CoverageMode::Exact;

    let mut blob = Vec::new();
    for v in [-50i16, 0, 120, 500] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0i8, 64, 0, -64, 0, 64, 0, -64] {
        blob.push(v as u8);
    }

    let report = verify(&schema, &blob, &NoopHooks);
    assert!(report.ok, "unexpected issues: {:?}", report.issues);
    assert_eq!(report.claimed_bytes, 16);

    // Patching a LUT value in a segment works
    let patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new("ramp_i16.lut[2]", Value::Int(250))],
        &NoopHooks,
    )
    .expect("patch segmented LUT");
    assert!(verify(&schema, &patched, &NoopHooks).ok);

    // Breaking monotonicity is caught by verify()
    let mut bad = blob.clone();
    bad[4..6].copy_from_slice(&(-10i16).to_le_bytes());
    let bad_report = verify(&schema, &bad, &NoopHooks);
    assert!(!bad_report.ok);
    assert!(bad_report
        .issues
        .iter()
        .any(|i| i.category == "lut_invariant"));

    // Breaking periodicity is caught by verify()
    let mut bad_period = blob.clone();
    bad_period[12] = 5;
    let bad_p_report = verify(&schema, &bad_period, &NoopHooks);
    assert!(!bad_p_report.ok);
    assert!(bad_p_report
        .issues
        .iter()
        .any(|i| i.category == "lut_invariant"));
}

/// 3. Pointer-table metasprite/OAM frames (`u16` pointer table -> counted `u16 count + N * 4 B`)
///    with shared/aliased targets + `UnclaimedGap` bit-exact round-trip via `PlacementCanvas`.
#[test]
fn pointer_table_counted_records_shared_targets_and_canvas_roundtrip() {
    let schema = SchemaDoc::new(
        "synthetic.pointer_table.frames",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 2,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U16,
                endian: None,
                count: CountSpec::Fixed { count: 3 },
                encoding: PointerEncoding::TableStartRelative,
                null_value: None,
                alignment: 2,
            },
            target: TargetPayloadSpec::CountedRecords {
                count_width: ScalarWidth::U16,
                endian: None,
                record_stride: 4,
                fields: vec![
                    FieldSpec::new("tile", 0, FieldType::U16),
                    FieldSpec::new("x", 2, FieldType::I8),
                    FieldSpec::new("y", 3, FieldType::I8),
                ],
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );

    // Pointer table (6 bytes): entry 0 -> 8, entry 1 -> 20, entry 2 -> 8 (shared with entry 0!)
    // Gap at bytes 6..8 = [0xDE, 0xAD] (unclaimed padding!)
    // Offset 8: count=2 + 2*4 = 10 bytes (8..18)
    // Gap at bytes 18..20 = [0xBE, 0xEF] (unclaimed padding!)
    // Offset 20: count=1 + 1*4 = 6 bytes (20..26)
    let mut blob = Vec::new();
    blob.extend_from_slice(&8u16.to_le_bytes());
    blob.extend_from_slice(&20u16.to_le_bytes());
    blob.extend_from_slice(&8u16.to_le_bytes());
    blob.extend_from_slice(&[0xDE, 0xAD]); // unclaimed gap #1
    blob.extend_from_slice(&2u16.to_le_bytes());
    blob.extend_from_slice(&[0x01, 0x00, (-4i8) as u8, 8]);
    blob.extend_from_slice(&[0x02, 0x00, 12, (-8i8) as u8]);
    blob.extend_from_slice(&[0xBE, 0xEF]); // unclaimed gap #2
    blob.extend_from_slice(&1u16.to_le_bytes());
    blob.extend_from_slice(&[0x09, 0x00, 0, 0]);

    let doc = decode(&schema, &blob, &NoopHooks).expect("decode pointer table");
    assert_eq!(doc.unclaimed_gaps.len(), 2);
    assert_eq!(doc.unclaimed_gaps[0].offset, 6);
    assert_eq!(doc.unclaimed_gaps[0].bytes, vec![0xDE, 0xAD]);
    assert_eq!(doc.unclaimed_gaps[1].offset, 18);
    assert_eq!(doc.unclaimed_gaps[1].bytes, vec![0xBE, 0xEF]);

    // No-op patch via PlacementCanvas reproduces every byte including unclaimed gaps
    let roundtrip = patch(&schema, &blob, &[], &NoopHooks).expect("canvas noop roundtrip");
    assert_eq!(roundtrip, blob);

    // Edit non-shared entry 1; unclaimed gaps and shared entries 0/2 remain bit-identical!
    let patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new(
            "entries[1].records[0].tile",
            Value::UInt(0x1234),
        )],
        &NoopHooks,
    )
    .expect("canvas edit entry 1");
    assert_eq!(&patched[6..8], &[0xDE, 0xAD]);
    assert_eq!(&patched[18..20], &[0xBE, 0xEF]);
    assert_eq!(&patched[22..24], &0x1234u16.to_le_bytes());
    assert_eq!(&patched[8..18], &blob[8..18]);
}

struct TestCharmapHooks {
    charmap: Charmap,
}

impl SchemaHooks for TestCharmapHooks {
    fn charmap(&self, name: &str) -> Option<&Charmap> {
        (name == "custom_tbl").then_some(&self.charmap)
    }
}

/// 4. String-pointer table with NULL sentinel (`0` distinct from `""`), alignment padding,
///    decoupled raw-byte framing, and `RebuildPool` relayout.
#[test]
fn string_pointer_table_null_vs_empty_and_decoupled_raw_bytes() {
    let charmap = Charmap::new(
        vec![
            CharmapEntry::new(vec![0x81], "A"),
            CharmapEntry::new(vec![0x82], "B"),
        ],
        Vec::new(),
    )
    .expect("compile charmap");
    let hooks = TestCharmapHooks { charmap };

    let schema = SchemaDoc::new(
        "synthetic.strings.table",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 4 },
                encoding: PointerEncoding::FileRelative,
                null_value: Some(0),
                alignment: 4,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Charmap {
                    name: "custom_tbl".into(),
                },
                terminator: vec![0x00],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::RebuildPool {
                pool_base: 16,
                alignment: 4,
                pad_byte: 0x00,
            },
        },
    );

    // 4 pointers (16 bytes):
    // [0] = 0 (NULL!)
    // [1] = 16 -> empty string "" (just [0x00], padded to 4)
    // [2] = 20 -> [0x81, 0x82, 0x00, 0xCC] ("AB")
    // [3] = 24 -> [0x81, 0xFF, 0x00, 0x00] (contains unmapped byte 0xFF -> raw preserved, text=None!)
    let mut blob = Vec::new();
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&16u32.to_le_bytes());
    blob.extend_from_slice(&20u32.to_le_bytes());
    blob.extend_from_slice(&24u32.to_le_bytes());
    blob.extend_from_slice(&[0x00, 0xAA, 0xAA, 0xAA]); // "" at 16
    blob.extend_from_slice(&[0x81, 0x82, 0x00, 0xCC]); // "AB" at 20
    blob.extend_from_slice(&[0x81, 0xFF, 0x00, 0x00]); // raw-only at 24

    let doc = decode(&schema, &blob, &hooks).expect("decode string pointer table");
    let entries = doc.value.as_object().unwrap()["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries[0], Value::Null);
    assert_eq!(
        entries[1],
        Value::TextEntry {
            raw: vec![],
            text: Some(String::new())
        }
    );
    assert_eq!(
        entries[2],
        Value::TextEntry {
            raw: vec![0x81, 0x82],
            text: Some("AB".into())
        }
    );
    assert_eq!(
        entries[3],
        Value::TextEntry {
            raw: vec![0x81, 0xFF],
            text: None
        }
    );

    // RebuildPool grows entry[2] to "ABBA" while keeping entry[0]=NULL, entry[1]="", and
    // entry[3] raw bytes [0x81, 0xFF] completely intact!
    let rebuilt = patch(
        &schema,
        &blob,
        &[FieldEdit::new("entries[2]", Value::String("ABBA".into()))],
        &hooks,
    )
    .expect("rebuild string pool");
    let redecoded = decode(&schema, &rebuilt, &hooks).expect("redecode rebuilt pool");
    let entries2 = redecoded.value.as_object().unwrap()["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries2[0], Value::Null);
    assert_eq!(
        entries2[1],
        Value::TextEntry {
            raw: vec![],
            text: Some(String::new())
        }
    );
    assert_eq!(
        entries2[2],
        Value::TextEntry {
            raw: vec![0x81, 0x82, 0x82, 0x81],
            text: Some("ABBA".into())
        }
    );
    assert_eq!(
        entries2[3],
        Value::TextEntry {
            raw: vec![0x81, 0xFF],
            text: None
        }
    );
}

struct ReverseCodecHooks;

impl SchemaHooks for ReverseCodecHooks {
    fn codec_decode(
        &self,
        name: &str,
        input: &[u8],
        raw_size: Option<usize>,
    ) -> Result<Vec<u8>, SchemaError> {
        if name != "rev_rle" {
            return Err(SchemaError::HookMissing {
                kind: "codec",
                name: name.into(),
            });
        }
        let mut out = input.to_vec();
        out.reverse();
        if let Some(rs) = raw_size {
            if out.len() != rs {
                return Err(SchemaError::HookFailed {
                    kind: "codec",
                    name: name.into(),
                    detail: "decompressed length mismatch".into(),
                });
            }
        }
        Ok(out)
    }
}

/// 5. Container directory + conditional codec hook (`raw_size == 0` raw vs compressed) + nested schema.
#[test]
fn container_directory_conditional_codec_and_nested_schema() {
    let child_schema = SchemaDoc::new(
        "synthetic.child.header",
        Endian::Big,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("tag", 0, FieldType::U16),
                FieldSpec::new("value", 2, FieldType::U16),
            ],
        },
    );

    let schema = SchemaDoc::new(
        "synthetic.container.archive",
        Endian::Little,
        BodySpec::Container {
            directory: DirectorySpec {
                table_offset: 4,
                stride: 20,
                count: CountSpec::HeaderField {
                    offset: 0,
                    width: ScalarWidth::U32,
                    endian: Some(Endian::Little),
                },
                offset_field: DirectoryIntField {
                    offset: 0,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                size_field: DirectoryIntField {
                    offset: 4,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                raw_size_field: Some(DirectoryIntField {
                    offset: 8,
                    width: ScalarWidth::U32,
                    endian: None,
                }),
                name_field: Some(DirectoryNameField {
                    offset: 12,
                    len: 8,
                    encoding: TextEncoding::Ascii,
                    pad: 0,
                }),
                pointer_encoding: PointerEncoding::FileRelative,
            },
            codec_column: Some(CodecDispatchSpec {
                codec_name: "rev_rle".into(),
                raw_when_raw_size_zero: true,
            }),
            child_schema: Some(Box::new(child_schema)),
        },
    );

    // Header: count=2 (LE)
    // Entry 0 (raw, raw_size=0): offset=44, size=4, raw_size=0, name="RAW0"
    // Entry 1 (compressed via rev_rle): offset=48, size=4, raw_size=4, name="CMP1"
    let mut blob = Vec::new();
    blob.extend_from_slice(&2u32.to_le_bytes());
    // Entry 0
    blob.extend_from_slice(&44u32.to_le_bytes());
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(b"RAW0\0\0\0\0");
    // Entry 1
    blob.extend_from_slice(&48u32.to_le_bytes());
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(b"CMP1\0\0\0\0");
    // Member 0 payload (BE child: tag=0x1122, value=0x3344)
    blob.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    // Member 1 payload (reversed of [0xAA, 0xBB, 0xCC, 0xDD])
    blob.extend_from_slice(&[0xDD, 0xCC, 0xBB, 0xAA]);

    let doc = decode(&schema, &blob, &ReverseCodecHooks).expect("decode container");
    let members = doc.value.as_object().unwrap()["members"]
        .as_array()
        .unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(
        members[0].as_object().unwrap()["name"],
        Value::String("RAW0".into())
    );
    assert_eq!(
        members[0].as_object().unwrap()["decoded"]
            .as_object()
            .unwrap()["tag"],
        Value::UInt(0x1122)
    );
    assert_eq!(
        members[1].as_object().unwrap()["name"],
        Value::String("CMP1".into())
    );
    assert_eq!(
        members[1].as_object().unwrap()["decoded"]
            .as_object()
            .unwrap()["tag"],
        Value::UInt(0xAABB)
    );
    assert_eq!(
        members[1].as_object().unwrap()["decoded"]
            .as_object()
            .unwrap()["value"],
        Value::UInt(0xCCDD)
    );
}

struct SyntheticDigest;

impl DigestProvider for SyntheticDigest {
    fn digest(&self, algorithm: &str, data: &[u8]) -> formatkit_core::Result<Vec<u8>> {
        if algorithm != "synth8" {
            return Err(formatkit_core::Error::Unsupported(algorithm.into()));
        }
        // Simple deterministic 8-byte synthetic digest
        let mut out = [0x5Au8; 8];
        for (i, &b) in data.iter().enumerate() {
            out[i % 8] = out[i % 8].wrapping_add(b).rotate_left(1);
        }
        Ok(out.to_vec())
    }
}

struct SaveHooks {
    digest: SyntheticDigest,
}

impl SchemaHooks for SaveHooks {
    fn digest_provider(&self) -> Option<&dyn DigestProvider> {
        Some(&self.digest)
    }
}

/// 6. Sparse save file with multiple magic guards, reversible `XorKeyMask` transform,
///    `CopyGroup` mirror slot, multi-range checksums (`zero_stored_field`, `Adler32` init 0,
///    `Crc32Bzip2`, `FoldedLe32`, `Sum16`, custom `DigestProvider`), bitfields, `PackedBcd`,
///    `BitfieldArray`, `FixedPoint`, `Bitflags`, `FieldCondition`, and untouched-byte conservation.
#[test]
fn sparse_save_transforms_copy_group_multi_checksums_and_conservation() {
    let mut flag_names = BTreeMap::new();
    flag_names.insert(0, "hard_mode".into());
    flag_names.insert(2, "new_game_plus".into());

    let mut conditional_bonus = FieldSpec::new("bonus_score", 24, FieldType::U16);
    conditional_bonus.condition = Some(FieldCondition::BitSet {
        field: "mode_flags".into(),
        mask: 0x04,
    });

    let mut schema = SchemaDoc::new(
        "synthetic.save.sparse",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("gold", 8, FieldType::U32),
                FieldSpec::new(
                    "bcd_time",
                    12,
                    FieldType::PackedBcd {
                        bytes: 3,
                        digits: None,
                    },
                ),
                FieldSpec::new(
                    "signed_bit",
                    16,
                    FieldType::Bitfield {
                        width: ScalarWidth::U16,
                        shift: 0,
                        bits: 9,
                        signed: true,
                    },
                ),
                FieldSpec::new(
                    "unsigned_bit",
                    16,
                    FieldType::Bitfield {
                        width: ScalarWidth::U16,
                        shift: 9,
                        bits: 7,
                        signed: false,
                    },
                ),
                FieldSpec::new(
                    "mode_flags",
                    18,
                    FieldType::Bitflags {
                        width: ScalarWidth::U16,
                        flags: flag_names,
                    },
                ),
                FieldSpec::new(
                    "inventory_bits",
                    20,
                    FieldType::BitfieldArray {
                        count: 4,
                        bits_per_entry: 6,
                    },
                ),
                conditional_bonus,
                FieldSpec::new(
                    "scale_q12",
                    26,
                    FieldType::FixedPoint {
                        bits: 16,
                        frac_bits: 12,
                        signed: true,
                    },
                ),
            ],
        },
    );
    schema.coverage = CoverageMode::Sparse;
    schema.outer_guards = vec![
        GuardSpec::ExactSize { bytes: 128 },
        GuardSpec::Magic {
            offset: 0,
            bytes: b"SAV1".to_vec(),
        },
    ];
    schema.transforms = vec![TransformSpec::XorKeyMask {
        offset: 4,
        length: None,
        key: vec![0xA5, 0x3C],
    }];
    schema.inner_guards = vec![GuardSpec::Magic {
        offset: 4,
        bytes: b"INNR".to_vec(),
    }];
    // Mirror slot: bytes 8..40 mirrored to 48..80
    schema.slots = vec![
        SlotSpec {
            name: "primary".into(),
            offset: 8,
            length: 32,
            copy_group: Some("main_copy".into()),
        },
        SlotSpec {
            name: "backup".into(),
            offset: 48,
            length: 32,
            copy_group: Some("main_copy".into()),
        },
    ];
    // Multi-range checksums stored in 88..108 (ordered so outer checksums cover inner ones)
    schema.checksums = vec![
        ChecksumSpec {
            name: "adler_init0".into(),
            algorithm: ChecksumAlgorithm::Adler32,
            covered_ranges: vec![ByteRange::new(4, 40), ByteRange::new(48, 80)],
            stored_offset: 88,
            stored_width: 4,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: Some(0),
            xor_out: None,
            condition: None,
        },
        ChecksumSpec {
            name: "folded".into(),
            algorithm: ChecksumAlgorithm::FoldedLe32,
            covered_ranges: vec![ByteRange::new(8, 40)],
            stored_offset: 96,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
        ChecksumSpec {
            name: "sum16".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(8, 40)],
            stored_offset: 98,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
        ChecksumSpec {
            name: "bzip2_zeroed".into(),
            algorithm: ChecksumAlgorithm::Crc32Bzip2,
            covered_ranges: vec![ByteRange::new(4, 100)],
            stored_offset: 92,
            stored_width: 4,
            endian: Some(Endian::Big),
            zero_stored_field: true,
            seed: None,
            xor_out: None,
            condition: None,
        },
        ChecksumSpec {
            name: "digest8".into(),
            algorithm: ChecksumAlgorithm::Digest {
                algorithm: "synth8".into(),
                salt: Some(b"SALT".to_vec()),
                salt_suffix: None,
                key: None,
            },
            covered_ranges: vec![ByteRange::new(4, 100)],
            stored_offset: 100,
            stored_width: 8,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
    ];

    let hooks = SaveHooks {
        digest: SyntheticDigest,
    };

    // Build initial logical save buffer with unknown/unmapped sentinel bytes (0xEE) preserved
    let mut logical = vec![0xEEu8; 128];
    logical[0..4].copy_from_slice(b"SAV1");
    logical[4..8].copy_from_slice(b"INNR");
    logical[8..12].copy_from_slice(&1000u32.to_le_bytes()); // gold
    logical[12..15].copy_from_slice(&[0x56, 0x34, 0x12]); // BCD LE = 123456
                                                          // signed 9-bit = -10 (0x1F6), unsigned 7-bit = 42 -> (42 << 9) | 0x1F6
    let packed_bits: u16 = (42u16 << 9) | ((-10i16 as u16) & 0x1FF);
    logical[16..18].copy_from_slice(&packed_bits.to_le_bytes());
    logical[18..20].copy_from_slice(&0x0005u16.to_le_bytes()); // hard_mode + new_game_plus
    logical[20..23].copy_from_slice(&[0x01, 0x00, 0x00]); // BitfieldArray
    logical[24..26].copy_from_slice(&777u16.to_le_bytes()); // bonus_score
    logical[26..28].copy_from_slice(&(-2048i16).to_le_bytes()); // -0.5 in Q3.12
                                                                // Mirror primary slot into backup slot
    let primary_copy = logical[8..40].to_vec();
    logical[48..80].copy_from_slice(&primary_copy);
    // Sign checksums on logical buffer
    formatkit_schema::resign_checksums(&schema.checksums, &mut logical, schema.endian, &hooks)
        .expect("initial resign");

    // Apply XOR mask to produce raw on-disk save bytes
    let mut raw_save = logical.clone();
    for (i, b) in raw_save[4..].iter_mut().enumerate() {
        *b ^= [0xA5, 0x3C][i % 2];
    }

    let doc = decode(&schema, &raw_save, &hooks).expect("decode sparse save");
    let obj = doc.value.as_object().unwrap();
    assert_eq!(obj["gold"], Value::UInt(1000));
    assert_eq!(obj["bcd_time"], Value::UInt(123_456));
    assert_eq!(obj["signed_bit"], Value::Int(-10));
    assert_eq!(obj["unsigned_bit"], Value::UInt(42));
    assert_eq!(obj["bonus_score"], Value::UInt(777));
    assert_eq!(obj["scale_q12"], Value::Float(-0.5));
    assert!(doc.checksum_results.iter().all(|c| c.ok));

    // Patch gold, BCD, signed bitfield, BitfieldArray, and FixedPoint
    let patched_raw = patch(
        &schema,
        &raw_save,
        &[
            FieldEdit::new("gold", Value::UInt(999_999)),
            FieldEdit::new("bcd_time", Value::UInt(654_321)),
            FieldEdit::new("signed_bit", Value::Int(-123)),
            FieldEdit::new(
                "inventory_bits",
                Value::Array(vec![
                    Value::UInt(5),
                    Value::UInt(17),
                    Value::UInt(33),
                    Value::UInt(63),
                ]),
            ),
            FieldEdit::new("scale_q12", Value::Float(1.25)),
        ],
        &hooks,
    )
    .expect("patch sparse save");

    // Verify patched raw save decodes cleanly with all 5 checksums valid!
    let report = verify(&schema, &patched_raw, &hooks);
    assert!(report.ok, "verify failed: {:?}", report.issues);
    assert_eq!(report.checksums.len(), 5);
    assert!(report.checksums.iter().all(|c| c.ok));

    let redecoded = decode(&schema, &patched_raw, &hooks).expect("redecode patched save");
    let obj2 = redecoded.value.as_object().unwrap();
    assert_eq!(obj2["gold"], Value::UInt(999_999));
    assert_eq!(obj2["bcd_time"], Value::UInt(654_321));
    assert_eq!(obj2["signed_bit"], Value::Int(-123));
    assert_eq!(obj2["unsigned_bit"], Value::UInt(42)); // sibling bits preserved!
    assert_eq!(
        obj2["inventory_bits"],
        Value::Array(vec![
            Value::UInt(5),
            Value::UInt(17),
            Value::UInt(33),
            Value::UInt(63),
        ])
    );
    assert_eq!(obj2["scale_q12"], Value::Float(1.25));

    // Unmask patched save and verify:
    // 1) Mirror CopyGroup backup slot (48..80) equals primary slot (8..40)
    // 2) Unmapped sparse bytes (40..48, 80..88, 108..128) remained 0xEE verbatim!
    let mut unmasked = patched_raw.clone();
    for (i, b) in unmasked[4..].iter_mut().enumerate() {
        *b ^= [0xA5, 0x3C][i % 2];
    }
    assert_eq!(&unmasked[8..40], &unmasked[48..80]);
    assert!(unmasked[40..48].iter().all(|&b| b == 0xEE));
    assert!(unmasked[80..88].iter().all(|&b| b == 0xEE));
    assert!(unmasked[108..128].iter().all(|&b| b == 0xEE));
}

/// 7. Verify extra addressing modes (`Linear`, `FarSegment16`, `SegmentMap`, `SizeTable`)
///    and reversible `DynamicRotate` + `EepromRev8` transforms.
#[test]
fn extra_pointer_encodings_and_reversible_transforms() {
    // DynamicRotate + EepromRev8 round-trip
    let mut schema = SchemaDoc::new(
        "synthetic.transforms.extra",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("a", 0, FieldType::U32),
                FieldSpec::new("b", 4, FieldType::U32),
            ],
        },
    );
    schema.transforms = vec![
        TransformSpec::EepromRev8 {
            offset: 0,
            length: Some(8),
        },
        TransformSpec::DynamicRotate {
            offset: 0,
            length: Some(8),
            seed: 3,
            step: 1,
        },
    ];
    let raw = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let patched = patch(
        &schema,
        &raw,
        &[FieldEdit::new("a", Value::UInt(0x1122_3344))],
        &NoopHooks,
    )
    .expect("patch with EepromRev8 + DynamicRotate");
    let decoded =
        decode(&schema, &patched, &NoopHooks).expect("decode after reversible transforms");
    assert_eq!(
        decoded.value.as_object().unwrap()["a"],
        Value::UInt(0x1122_3344)
    );

    // SegmentMap VA -> file offset + SizeTable pointer encodings
    let seg_schema = SchemaDoc::new(
        "synthetic.pointers.segmap",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::SegmentMap {
                    segments: vec![SegmentMapping {
                        vaddr: 0x8001_0000,
                        file_offset: 4,
                        size: 16,
                    }],
                },
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::InPlace,
        },
    );
    let mut seg_blob = Vec::new();
    seg_blob.extend_from_slice(&0x8001_0000u32.to_le_bytes());
    seg_blob.extend_from_slice(b"HELLO\0");
    let seg_doc = decode(&seg_schema, &seg_blob, &NoopHooks).expect("decode SegmentMap");
    assert_eq!(
        seg_doc.value.as_object().unwrap()["entries"]
            .as_array()
            .unwrap()[0]
            .as_str(),
        Some("HELLO")
    );

    // SizeTable encoding
    let size_schema = SchemaDoc::new(
        "synthetic.pointers.sizetable",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 2,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U16,
                endian: None,
                count: CountSpec::Fixed { count: 2 },
                encoding: PointerEncoding::SizeTable {
                    pool_base: 4,
                    align: 4,
                },
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::RawBytes { len: None },
            write_policy: RelayoutPolicy::InPlace,
        },
    );
    let mut size_blob = Vec::new();
    size_blob.extend_from_slice(&3u16.to_le_bytes()); // 3 bytes at 4..7 (aligned step -> 8)
    size_blob.extend_from_slice(&2u16.to_le_bytes()); // 2 bytes at 8..10
    size_blob.extend_from_slice(&[0x11, 0x22, 0x33, 0x00, 0x44, 0x55]);
    let size_doc = decode(&size_schema, &size_blob, &NoopHooks).expect("decode SizeTable");
    let s_entries = size_doc.value.as_object().unwrap()["entries"]
        .as_array()
        .unwrap();
    assert_eq!(s_entries[0], Value::Bytes(vec![0x11, 0x22, 0x33]));
    assert_eq!(s_entries[1], Value::Bytes(vec![0x44, 0x55]));
}

/// 8. Host validator hook is invoked during `decode` and `verify`.
#[test]
fn validator_hook_integration() {
    struct SumValidator;
    impl SchemaHooks for SumValidator {
        fn validate(&self, name: &str, doc: &DecodedDoc) -> Result<(), SchemaError> {
            if name != "check_pair" {
                return Err(SchemaError::HookMissing {
                    kind: "validator",
                    name: name.into(),
                });
            }
            let obj = doc.value.as_object().unwrap();
            let a = obj["a"].as_u64().unwrap();
            let b = obj["b"].as_u64().unwrap();
            if a + b != 10 {
                return Err(SchemaError::HookFailed {
                    kind: "validator",
                    name: name.into(),
                    detail: "a + b must equal 10".into(),
                });
            }
            Ok(())
        }
    }

    let mut schema = SchemaDoc::new(
        "synthetic.validator",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("a", 0, FieldType::U8),
                FieldSpec::new("b", 1, FieldType::U8),
            ],
        },
    );
    schema.metadata.validator_hook = Some("check_pair".into());

    assert!(decode(&schema, &[3, 7], &SumValidator).is_ok());
    assert!(verify(&schema, &[3, 7], &SumValidator).ok);
    let rep = verify(&schema, &[3, 8], &SumValidator);
    assert!(!rep.ok);
    assert!(rep.issues.iter().any(|i| i.category == "validator"));
}

/// 9. `NotSumU32Words` and suffix-salted `Digest` checksums verify, re-sign, and JSON round-trip.
#[test]
fn not_sum_u32_words_and_suffix_salted_digest() {
    struct TailDigest;
    impl DigestProvider for TailDigest {
        fn digest(&self, algorithm: &str, data: &[u8]) -> Result<Vec<u8>, formatkit_core::Error> {
            assert_eq!(algorithm, "tail4");
            // Simple synthetic 4-byte FNV-1a-like accumulator sensitive to byte order.
            let mut h: u32 = 0x811C_9DC5;
            for &b in data {
                h ^= u32::from(b);
                h = h.wrapping_mul(0x0100_0193);
            }
            Ok(h.to_le_bytes().to_vec())
        }
    }

    struct Hooks;
    impl SchemaHooks for Hooks {
        fn digest_provider(&self) -> Option<&dyn DigestProvider> {
            Some(&TailDigest)
        }
    }

    let mut schema = SchemaDoc::new(
        "synthetic.not_sum_and_suffix_salt",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("val", 0, FieldType::U32)],
        },
    );
    schema.checksums = vec![
        ChecksumSpec {
            name: "not_sum".into(),
            algorithm: ChecksumAlgorithm::NotSumU32Words,
            covered_ranges: vec![ByteRange::new(0, 6)], // 1 full word + 2-byte padded tail
            stored_offset: 8,
            stored_width: 4,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
        ChecksumSpec {
            name: "suffix_digest".into(),
            algorithm: ChecksumAlgorithm::Digest {
                algorithm: "tail4".into(),
                salt: None,
                salt_suffix: Some(b"END!".to_vec()),
                key: None,
            },
            covered_ranges: vec![ByteRange::new(0, 8)],
            stored_offset: 12,
            stored_width: 4,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
    ];

    // JSON round-trip preserves both new checksum variants/fields.
    #[cfg(feature = "json")]
    let reloaded = {
        let json = schema.to_json().expect("schema to_json");
        let reloaded = SchemaDoc::from_json(&json).expect("schema from_json");
        assert_eq!(reloaded, schema);
        reloaded
    };
    #[cfg(not(feature = "json"))]
    let reloaded = schema;

    let mut buf = vec![0u8; 16];
    buf[0..4].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    buf[4] = 0x55;
    buf[5] = 0x66;
    let w0 = 0x1122_3344u32;
    let w1 = u32::from_le_bytes([0x55, 0x66, 0x00, 0x00]);
    let expected_not_sum = (!w0).wrapping_add(!w1);
    buf[8..12].copy_from_slice(&expected_not_sum.to_le_bytes());
    let mut digest_input = buf[0..8].to_vec();
    digest_input.extend_from_slice(b"END!");
    let expected_digest = TailDigest.digest("tail4", &digest_input).unwrap();
    buf[12..16].copy_from_slice(&expected_digest);

    let rep = verify(&reloaded, &buf, &Hooks);
    assert!(rep.ok, "verify failed: {:?}", rep.issues);

    // Patching `val` must re-sign both `not_sum` and `suffix_digest`.
    let patched = patch(
        &reloaded,
        &buf,
        &[FieldEdit {
            path: "val".into(),
            value: Value::UInt(0xAABB_CCDD),
        }],
        &Hooks,
    )
    .expect("patch");
    assert!(verify(&reloaded, &patched, &Hooks).ok);
    assert_ne!(&patched[8..12], &buf[8..12]);
    assert_ne!(&patched[12..16], &buf[12..16]);
}

/// P0.1: Invalid bit widths and shift values return `InvalidSchema` without panicking.
#[test]
fn p0_1_invalid_bit_widths_and_shifts_return_error_without_panic() {
    // Bitfield bits == 0 and bits == 65 on patch
    for bad_bits in [0u8, 65u8] {
        let schema = SchemaDoc::new(
            "synthetic.bad_bitfield",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new(
                    "bf",
                    0,
                    FieldType::Bitfield {
                        width: ScalarWidth::U32,
                        shift: 0,
                        bits: bad_bits,
                        signed: false,
                    },
                )],
            },
        );
        let buf = [0u8; 4];
        assert!(matches!(
            decode(&schema, &buf, &NoopHooks),
            Err(SchemaError::InvalidSchema(_))
        ));
        assert!(matches!(
            patch(
                &schema,
                &buf,
                &[FieldEdit::new("bf", Value::UInt(1))],
                &NoopHooks
            ),
            Err(SchemaError::InvalidSchema(_))
        ));
    }

    // BitfieldArray bits_per_entry == 0 and 33 on patch
    for bad_bpe in [0u8, 33u8] {
        let schema = SchemaDoc::new(
            "synthetic.bad_bfa",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new(
                    "arr",
                    0,
                    FieldType::BitfieldArray {
                        count: 2,
                        bits_per_entry: bad_bpe,
                    },
                )],
            },
        );
        let buf = [0u8; 16];
        assert!(matches!(
            patch(
                &schema,
                &buf,
                &[FieldEdit::new(
                    "arr",
                    Value::Array(vec![Value::UInt(1), Value::UInt(2)])
                )],
                &NoopHooks
            ),
            Err(SchemaError::InvalidSchema(_))
        ));
    }

    // Bitflags bit >= 64 on decode and patch
    let mut bad_flags = BTreeMap::new();
    bad_flags.insert(64u8, "overflow_flag".into());
    let bf_schema = SchemaDoc::new(
        "synthetic.bad_bitflags",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "fl",
                0,
                FieldType::Bitflags {
                    width: ScalarWidth::U64,
                    flags: bad_flags,
                },
            )],
        },
    );
    let buf8 = [0u8; 8];
    assert!(matches!(
        decode(&bf_schema, &buf8, &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));
    assert!(matches!(
        patch(
            &bf_schema,
            &buf8,
            &[FieldEdit::new(
                "fl",
                Value::Array(vec![Value::String("overflow_flag".into())])
            )],
            &NoopHooks
        ),
        Err(SchemaError::InvalidSchema(_))
    ));

    // Linear pointer shift <= -64 or >= 64 and FarSegment16 paragraph_shift >= 64
    let bad_encodings = [
        PointerEncoding::Linear {
            anchor: 0,
            add: 0,
            shift: -64,
            width: 32,
            mask: None,
            align: 1,
            below: None,
        },
        PointerEncoding::Linear {
            anchor: 0,
            add: 0,
            shift: 64,
            width: 32,
            mask: None,
            align: 1,
            below: None,
        },
        PointerEncoding::FarSegment16 {
            paragraph_shift: 64,
            base_offset: 0,
        },
    ];
    for enc in bad_encodings {
        let ptr_schema = SchemaDoc::new(
            "synthetic.bad_ptr_shift",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: None,
                    count: CountSpec::Fixed { count: 1 },
                    encoding: enc,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::RawBytes { len: Some(2) },
                write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
            },
        );
        let blob = [4, 0, 0, 0, 0xAA, 0xBB];
        assert!(matches!(
            decode(&ptr_schema, &blob, &NoopHooks),
            Err(SchemaError::InvalidSchema(_))
        ));
    }
}

/// P0.2: Empty terminator in `patch_pointer_table` returns `InvalidSchema` instead of panicking.
#[test]
fn p0_2_empty_terminator_in_patch_pointer_table_returns_invalid_schema() {
    let schema = SchemaDoc::new(
        "synthetic.empty_term",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: Vec::new(),
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::InPlace,
        },
    );
    let blob = [4, 0, 0, 0, b'A', b'B', 0];
    assert!(matches!(
        patch(
            &schema,
            &blob,
            &[FieldEdit::new("entries[0]", Value::String("X".into()))],
            &NoopHooks
        ),
        Err(SchemaError::InvalidSchema(_))
    ));
}

/// P0.3: Huge counts are bounds-checked BEFORE `Vec::with_capacity`, preventing OOM DoS.
#[test]
fn p0_3_pre_bounds_check_prevents_oom_and_overflow() {
    let huge = 1_000_000_000usize;
    let tiny_buf = [0u8; 8];

    // Array
    let arr_schema = SchemaDoc::new(
        "synthetic.oom_array",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "a",
                0,
                FieldType::Array {
                    elem: Box::new(FieldType::U8),
                    count: huge,
                    stride: None,
                },
            )],
        },
    );
    assert!(matches!(
        decode(&arr_schema, &tiny_buf, &NoopHooks),
        Err(SchemaError::Core(_))
    ));

    // PointerTable decode + patch
    let ptr_schema = SchemaDoc::new(
        "synthetic.oom_ptr",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: huge },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::RawBytes { len: Some(1) },
            write_policy: RelayoutPolicy::InPlace,
        },
    );
    assert!(matches!(
        decode(&ptr_schema, &tiny_buf, &NoopHooks),
        Err(SchemaError::Core(_))
    ));
    assert!(matches!(
        patch(
            &ptr_schema,
            &tiny_buf,
            &[FieldEdit::new("entries[0]", Value::Bytes(vec![1]))],
            &NoopHooks
        ),
        Err(SchemaError::Core(_))
    ));

    // Container decode
    let ctr_schema = SchemaDoc::new(
        "synthetic.oom_container",
        Endian::Little,
        BodySpec::Container {
            directory: DirectorySpec {
                table_offset: 0,
                stride: 8,
                count: CountSpec::Fixed { count: huge },
                offset_field: DirectoryIntField {
                    offset: 0,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                size_field: DirectoryIntField {
                    offset: 4,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                raw_size_field: None,
                name_field: None,
                pointer_encoding: PointerEncoding::FileRelative,
            },
            codec_column: None,
            child_schema: None,
        },
    );
    assert!(matches!(
        decode(&ctr_schema, &tiny_buf, &NoopHooks),
        Err(SchemaError::Core(_))
    ));
}

/// P0.4: Deeply nested recursive schemas hit `MAX_SCHEMA_DEPTH` cleanly without stack overflow.
#[test]
fn p0_4_deeply_nested_schemas_hit_max_depth_without_stack_overflow() {
    let depth = formatkit_schema::MAX_SCHEMA_DEPTH + 4;

    // 1. Deeply nested FieldType::Array
    let mut ft = FieldType::U8;
    for _ in 0..depth {
        ft = FieldType::Array {
            elem: Box::new(ft),
            count: 1,
            stride: None,
        };
    }
    assert_eq!(ft.byte_len(), None);
    let arr_schema = SchemaDoc::new(
        "synthetic.deep_array",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("nested", 0, ft)],
        },
    );
    assert!(matches!(
        decode(&arr_schema, &[1u8], &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));

    // 2. Deeply nested BodySpec::Segmented
    let mut body = BodySpec::SparseFields {
        fields: vec![FieldSpec::new("leaf", 0, FieldType::U8)],
    };
    let mut path = String::from("leaf");
    for _ in 0..depth {
        body = BodySpec::Segmented {
            segments: vec![NamedSegment {
                name: "s".into(),
                offset: Some(0),
                length: Some(1),
                endian: None,
                body,
            }],
        };
        path = format!("s.{path}");
    }
    let seg_schema = SchemaDoc::new("synthetic.deep_seg", Endian::Little, body);
    assert!(matches!(
        decode(&seg_schema, &[1u8], &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));
    assert!(matches!(
        patch(
            &seg_schema,
            &[1u8],
            &[FieldEdit::new(path, Value::UInt(2))],
            &NoopHooks
        ),
        Err(SchemaError::InvalidSchema(_))
    ));
}

/// P0.5: `BodySpec::Segmented` patching computes auto-cursor accurately and rejects unmatched edits.
#[test]
fn p0_5_segmented_patch_unmatched_edit_and_auto_cursor() {
    let schema = SchemaDoc::new(
        "synthetic.seg_auto_cursor",
        Endian::Little,
        BodySpec::Segmented {
            segments: vec![
                NamedSegment {
                    name: "first".into(),
                    offset: None,
                    length: None,
                    endian: None,
                    body: BodySpec::Lut {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        elem: ScalarType::U8,
                        endian: None,
                        count: CountSpec::Fixed { count: 4 },
                        invariants: LutInvariants::default(),
                    },
                },
                NamedSegment {
                    name: "second".into(),
                    offset: None,
                    length: None,
                    endian: None,
                    body: BodySpec::Lut {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        elem: ScalarType::U16,
                        endian: None,
                        count: CountSpec::Fixed { count: 3 },
                        invariants: LutInvariants::default(),
                    },
                },
            ],
        },
    );

    // 4 bytes for `first` + 6 bytes for `second` = 10 bytes contiguous
    let mut blob = vec![10, 20, 30, 40];
    blob.extend_from_slice(&100u16.to_le_bytes());
    blob.extend_from_slice(&200u16.to_le_bytes());
    blob.extend_from_slice(&300u16.to_le_bytes());

    // Patch segment #2 element #1 (byte offset 4 + 2 = 6..8)
    let patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new("second.lut[1]", Value::UInt(999))],
        &NoopHooks,
    )
    .expect("patch second contiguous segment");
    assert_eq!(&patched[0..4], &blob[0..4]);
    assert_eq!(&patched[4..6], &100u16.to_le_bytes());
    assert_eq!(&patched[6..8], &999u16.to_le_bytes());
    assert_eq!(&patched[8..10], &300u16.to_le_bytes());

    // Unmatched edit must fail loudly instead of silently returning Ok
    let err = patch(
        &schema,
        &blob,
        &[FieldEdit::new("nonexistent.lut[0]", Value::UInt(1))],
        &NoopHooks,
    )
    .expect_err("unmatched segment edit must fail");
    assert!(matches!(err, SchemaError::EditFailed { .. }));
}

/// P1.1: `#[serde(deny_unknown_fields)]` rejects unknown fields in JSON schemas.
#[cfg(feature = "json")]
#[test]
fn p1_1_serde_deny_unknown_fields_rejects_typos() {
    let schema = SchemaDoc::new(
        "synthetic.serde_strict",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("hp", 0, FieldType::U16)],
        },
    );
    let json = schema.to_json().expect("serialize valid schema");
    let reloaded = SchemaDoc::from_json(&json).expect("deserialize valid schema");
    assert_eq!(reloaded, schema);

    // Inject an unknown top-level key
    let bad_top = json.replacen('{', r#"{"unknown_top_key": 123,"#, 1);
    assert!(SchemaDoc::from_json(&bad_top).is_err());

    // Inject an unknown key inside FieldSpec
    let bad_field = if json.contains(r#""name": "hp""#) {
        json.replacen(r#""name": "hp""#, r#""name": "hp", "typo_field": true"#, 1)
    } else {
        json.replacen(r#""name":"hp""#, r#""name":"hp","typo_field":true"#, 1)
    };
    assert_ne!(bad_field, json);
    assert!(SchemaDoc::from_json(&bad_field).is_err());
}

/// P1.2: `CoverageMode::Exact` rejects overlapping field claims in both `decode` and `verify`.
#[test]
fn p1_2_exact_coverage_rejects_overlapping_claims() {
    let mut schema = SchemaDoc::new(
        "synthetic.overlap_exact",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("a", 0, FieldType::U16), // claims 0..2
                FieldSpec::new("b", 1, FieldType::U16), // claims 1..3 (overlaps byte 1!)
                FieldSpec::new("c", 3, FieldType::U8),  // claims 3..4
            ],
        },
    );
    schema.coverage = CoverageMode::Exact;
    let buf = [1u8, 2, 3, 4];

    assert!(matches!(
        decode(&schema, &buf, &NoopHooks),
        Err(SchemaError::CoverageViolation(_))
    ));
    let rep = verify(&schema, &buf, &NoopHooks);
    assert!(!rep.ok);
    assert!(!rep.coverage_ok);

    // Non-overlapping Struct with explicit padded size still passes Exact mode
    let mut struct_schema = SchemaDoc::new(
        "synthetic.struct_exact",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "hdr",
                0,
                FieldType::Struct {
                    size: Some(4),
                    fields: vec![FieldSpec::new("x", 0, FieldType::U16)],
                },
            )],
        },
    );
    struct_schema.coverage = CoverageMode::Exact;
    assert!(decode(&struct_schema, &buf, &NoopHooks).is_ok());
    assert!(verify(&struct_schema, &buf, &NoopHooks).ok);
}

/// P1.3: `patch()` evaluates `FieldCondition` on post-transform bytes even with stale checksums,
/// and does not double-run forward transforms.
#[test]
fn p1_3_patch_evaluates_field_condition_on_stale_checksum_without_double_transform() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountingXorHooks {
        forward_calls: AtomicUsize,
    }
    impl SchemaHooks for CountingXorHooks {
        fn transform_forward(
            &self,
            _name: &str,
            bytes: &[u8],
            _params: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, SchemaError> {
            self.forward_calls.fetch_add(1, Ordering::SeqCst);
            Ok(bytes.iter().map(|b| b ^ 0x5A).collect())
        }
        fn transform_reverse(
            &self,
            _name: &str,
            bytes: &[u8],
            _params: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, SchemaError> {
            Ok(bytes.iter().map(|b| b ^ 0x5A).collect())
        }
    }

    let mut gated = FieldSpec::new("secret", 1, FieldType::U16);
    gated.condition = Some(FieldCondition::Equals {
        field: "flag".into(),
        value: 1,
    });
    let mut schema = SchemaDoc::new(
        "synthetic.cond_stale_cksum",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("flag", 0, FieldType::U8), gated],
        },
    );
    schema.transforms.push(TransformSpec::Hook {
        name: "xor5a".into(),
        params: BTreeMap::new(),
    });
    schema.checksums.push(ChecksumSpec {
        name: "sum8".into(),
        algorithm: ChecksumAlgorithm::Sum8,
        covered_ranges: vec![ByteRange::new(0, 3)],
        stored_offset: 3,
        stored_width: 1,
        endian: None,
        zero_stored_field: false,
        seed: None,
        xor_out: None,
        condition: None,
    });

    // Logical bytes: flag=0, secret=0x0001, stale checksum=0xFF (wrong!)
    let raw_flag0: Vec<u8> = [0u8, 1, 0, 0xFF].iter().map(|b| b ^ 0x5A).collect();
    let hooks0 = CountingXorHooks {
        forward_calls: AtomicUsize::new(0),
    };
    let err = patch(
        &schema,
        &raw_flag0,
        &[FieldEdit::new("secret", Value::UInt(42))],
        &hooks0,
    )
    .expect_err("condition must block edit even when checksum is stale");
    assert!(matches!(err, SchemaError::EditFailed { .. }));
    assert_eq!(
        hooks0.forward_calls.load(Ordering::SeqCst),
        1,
        "forward transform must run only once"
    );

    // Logical bytes: flag=1, secret=0x0001, stale checksum=0xFF -> edit succeeds & repairs checksum
    let raw_flag1: Vec<u8> = [1u8, 1, 0, 0xFF].iter().map(|b| b ^ 0x5A).collect();
    let hooks1 = CountingXorHooks {
        forward_calls: AtomicUsize::new(0),
    };
    let patched = patch(
        &schema,
        &raw_flag1,
        &[FieldEdit::new("secret", Value::UInt(42))],
        &hooks1,
    )
    .expect("patch should succeed when condition is satisfied");
    assert_eq!(hooks1.forward_calls.load(Ordering::SeqCst), 1);
    let rep = verify(&schema, &patched, &hooks1);
    assert!(rep.ok, "repaired checksum should verify: {:?}", rep.issues);
}

/// P1.4: `RelayoutPolicy::Canvas` decouples an edited shared-pointer alias from unmodified siblings.
#[test]
fn p1_4_canvas_relayout_decouples_shared_pointer_alias() {
    let schema = SchemaDoc::new(
        "synthetic.canvas_shared_alias",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 2 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 4,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0x00 },
        },
    );

    // Both entries point to offset 8 ("HI\0")
    let mut blob = Vec::new();
    blob.extend_from_slice(&8u32.to_le_bytes());
    blob.extend_from_slice(&8u32.to_le_bytes());
    blob.extend_from_slice(b"HI\0");

    // Edit ONLY entries[0] to a different (and longer) string; entries[1] must stay "HI".
    let patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("HELLO".into()))],
        &NoopHooks,
    )
    .expect("canvas patch should decouple shared alias");

    let decoded = decode(&schema, &patched, &NoopHooks).expect("decode patched canvas");
    let entries = decoded
        .value
        .as_object()
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        entries[0],
        Value::TextEntry {
            raw: b"HELLO".to_vec(),
            text: Some("HELLO".into()),
        }
    );
    assert_eq!(
        entries[1],
        Value::TextEntry {
            raw: b"HI".to_vec(),
            text: Some("HI".into()),
        }
    );
}

/// P1.5: `BodySpec::Lut` patching enforces `LutInvariants` before committing.
#[test]
fn p1_5_lut_patch_enforces_invariants() {
    let schema = SchemaDoc::new(
        "synthetic.lut_invariants_patch",
        Endian::Little,
        BodySpec::Lut {
            header_bytes: 0,
            trailer_bytes: 0,
            elem: ScalarType::U16,
            endian: None,
            count: CountSpec::Fixed { count: 4 },
            invariants: LutInvariants {
                min: Some(0.0),
                max: Some(100.0),
                monotonic: Some(Monotonicity::NonDecreasing),
                periodic: None,
            },
        },
    );
    let mut blob = Vec::new();
    for v in [10u16, 20, 30, 40] {
        blob.extend_from_slice(&v.to_le_bytes());
    }

    // Breaking monotonicity (lut[2] = 15 < 20) must be rejected
    assert!(matches!(
        patch(
            &schema,
            &blob,
            &[FieldEdit::new("lut[2]", Value::UInt(15))],
            &NoopHooks
        ),
        Err(SchemaError::BoundsViolation { .. })
    ));

    // Exceeding max (lut[3] = 150 > 100) must be rejected
    assert!(matches!(
        patch(
            &schema,
            &blob,
            &[FieldEdit::new("lut[3]", Value::UInt(150))],
            &NoopHooks
        ),
        Err(SchemaError::BoundsViolation { .. })
    ));

    // Valid monotonic in-bounds edit succeeds
    let ok_patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new("lut[2]", Value::UInt(25))],
        &NoopHooks,
    )
    .expect("valid lut edit");
    assert!(verify(&schema, &ok_patched, &NoopHooks).ok);
}

/// P1.6: Non-finite floats (`NaN`, `inf`) are rejected by `Bounds` and `LutInvariants`.
#[test]
fn p1_6_nan_rejected_by_bounds_and_lut_invariants() {
    let mut f = FieldSpec::new("ratio", 0, FieldType::F32);
    f.bounds = Some(Bounds {
        min: Some(0.0),
        max: Some(10.0),
    });
    let schema = SchemaDoc::new(
        "synthetic.nan_bounds",
        Endian::Little,
        BodySpec::SparseFields { fields: vec![f] },
    );

    let nan_bytes = f32::NAN.to_le_bytes();
    assert!(matches!(
        decode(&schema, &nan_bytes, &NoopHooks),
        Err(SchemaError::BoundsViolation { .. })
    ));
    assert!(!verify(&schema, &nan_bytes, &NoopHooks).ok);

    let ok_bytes = 5.0f32.to_le_bytes();
    assert!(matches!(
        patch(
            &schema,
            &ok_bytes,
            &[FieldEdit::new("ratio", Value::Float(f64::NAN))],
            &NoopHooks
        ),
        Err(SchemaError::BoundsViolation { .. })
    ));

    // Also test NaN in LutInvariants
    let lut_schema = SchemaDoc::new(
        "synthetic.nan_lut",
        Endian::Little,
        BodySpec::Lut {
            header_bytes: 0,
            trailer_bytes: 0,
            elem: ScalarType::F32,
            endian: None,
            count: CountSpec::Fixed { count: 1 },
            invariants: LutInvariants {
                min: Some(0.0),
                max: Some(10.0),
                monotonic: None,
                periodic: None,
            },
        },
    );
    assert!(matches!(
        decode(&lut_schema, &nan_bytes, &NoopHooks),
        Err(SchemaError::BoundsViolation { .. })
    ));
    assert!(matches!(
        patch(
            &lut_schema,
            &ok_bytes,
            &[FieldEdit::new("lut[0]", Value::Float(f64::NAN))],
            &NoopHooks
        ),
        Err(SchemaError::BoundsViolation { .. })
    ));
}

/// P1.7: Conflicting edits to distinct mirror slots in the same `CopyGroup` fail loudly.
#[test]
fn p1_7_copy_group_rejects_conflicting_edits() {
    let mut schema = SchemaDoc::new(
        "synthetic.copy_group_conflict",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("slot_a_val", 0, FieldType::U32),
                FieldSpec::new("slot_b_val", 4, FieldType::U32),
            ],
        },
    );
    schema.slots = vec![
        SlotSpec {
            name: "slot_a".into(),
            offset: 0,
            length: 4,
            copy_group: Some("mirror".into()),
        },
        SlotSpec {
            name: "slot_b".into(),
            offset: 4,
            length: 4,
            copy_group: Some("mirror".into()),
        },
    ];

    let mut buf = Vec::new();
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());

    // Conflicting edits across slot_a and slot_b must fail
    let err = patch(
        &schema,
        &buf,
        &[
            FieldEdit::new("slot_a_val", Value::UInt(10)),
            FieldEdit::new("slot_b_val", Value::UInt(20)),
        ],
        &NoopHooks,
    )
    .expect_err("conflicting CopyGroup edits must fail");
    assert!(matches!(err, SchemaError::EditFailed { .. }));

    // Consistent edits to both slots succeed
    let ok = patch(
        &schema,
        &buf,
        &[
            FieldEdit::new("slot_a_val", Value::UInt(10)),
            FieldEdit::new("slot_b_val", Value::UInt(10)),
        ],
        &NoopHooks,
    )
    .expect("consistent CopyGroup edits should succeed");
    assert_eq!(&ok[0..4], &10u32.to_le_bytes());
    assert_eq!(&ok[4..8], &10u32.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Round 2 Hardening Regression Tests
// ---------------------------------------------------------------------------

/// R2 P0.1: `RecordTable` patching enforces `terminator` (`IgnoreLastRow` and `FieldEquals`).
#[test]
fn r2_p0_1_record_table_patch_enforces_terminator() {
    // 1. IgnoreLastRow: 3 physical rows -> only rows 0 and 1 are active.
    let schema_ignore = SchemaDoc::new(
        "synthetic.rt_ignore_last",
        Endian::Little,
        BodySpec::RecordTable {
            header_bytes: 0,
            trailer_bytes: 0,
            stride: 2,
            count: CountSpec::Fixed { count: 3 },
            terminator: Some(SentinelSpec::IgnoreLastRow),
            fields: vec![FieldSpec::new("val", 0, FieldType::U16)],
            discriminator: None,
        },
    );
    let blob = [1u8, 0, 2, 0, 0xFF, 0xFF];
    let err = patch(
        &schema_ignore,
        &blob,
        &[FieldEdit::new("rows[2].val", Value::UInt(99))],
        &NoopHooks,
    )
    .expect_err("editing ignored last row must fail");
    assert!(matches!(err, SchemaError::EditFailed { .. }));

    let ok = patch(
        &schema_ignore,
        &blob,
        &[FieldEdit::new("rows[1].val", Value::UInt(42))],
        &NoopHooks,
    )
    .expect("editing active row must succeed");
    assert_eq!(&ok[2..4], &42u16.to_le_bytes());

    // 2. FieldEquals sentinel at row 1: only row 0 is active.
    let schema_sent = SchemaDoc::new(
        "synthetic.rt_field_sentinel",
        Endian::Little,
        BodySpec::RecordTable {
            header_bytes: 0,
            trailer_bytes: 0,
            stride: 2,
            count: CountSpec::UntilSentinel,
            terminator: Some(SentinelSpec::FieldEquals {
                offset: 0,
                width: ScalarWidth::U16,
                endian: None,
                value: 0xFFFF,
            }),
            fields: vec![FieldSpec::new("val", 0, FieldType::U16)],
            discriminator: None,
        },
    );
    let blob2 = [10u8, 0, 0xFF, 0xFF, 20, 0];
    let err_sent = patch(
        &schema_sent,
        &blob2,
        &[FieldEdit::new("rows[1].val", Value::UInt(5))],
        &NoopHooks,
    )
    .expect_err("editing sentinel row must fail");
    assert!(matches!(err_sent, SchemaError::EditFailed { .. }));
    let err_after = patch(
        &schema_sent,
        &blob2,
        &[FieldEdit::new("rows[2].val", Value::UInt(5))],
        &NoopHooks,
    )
    .expect_err("editing row after sentinel must fail");
    assert!(matches!(err_after, SchemaError::EditFailed { .. }));
}

/// R2 P0.2: UTF-16LE/BE terminator alignment, empty terminator rejection, and embedded terminator rejection.
#[test]
fn r2_p0_2_utf16_terminator_alignment_and_embedded_rejection() {
    // UTF-16LE code units: 0x0041 ('A' = [0x41, 0x00]), 0x0100 ([0x00, 0x01]), 0x0000 ([0x00, 0x00])
    // Notice bytes 1..3 are [0x00, 0x00] across a code-unit boundary!
    // Stepping by 2 must NOT stop at byte 1; it must stop at byte 4.
    let blob: [u8; 6] = [0x41, 0x00, 0x00, 0x01, 0x00, 0x00];
    let schema = SchemaDoc::new(
        "synthetic.utf16_term",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "label",
                0,
                FieldType::TerminatedString {
                    encoding: TextEncoding::Utf16Le,
                    terminator: vec![0x00, 0x00],
                    max_len: 6,
                    on_error: TextErrorPolicy::Strict,
                },
            )],
        },
    );
    let doc = decode(&schema, &blob, &NoopHooks).expect("decode aligned UTF-16LE");
    assert_eq!(
        doc.value
            .as_object()
            .unwrap()
            .get("label")
            .unwrap()
            .as_str(),
        Some("A\u{0100}")
    );

    // Embedded NUL in UTF-16LE edit must be rejected.
    let err_emb = patch(
        &schema,
        &blob,
        &[FieldEdit::new("label", Value::String("A\0".into()))],
        &NoopHooks,
    )
    .expect_err("embedded terminator must be rejected");
    assert!(matches!(err_emb, SchemaError::EditFailed { .. }));

    // Empty terminator in FieldType::TerminatedString must be rejected on decode and patch.
    let bad_schema = SchemaDoc::new(
        "synthetic.empty_term_field",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "s",
                0,
                FieldType::TerminatedString {
                    encoding: TextEncoding::Ascii,
                    terminator: vec![],
                    max_len: 4,
                    on_error: TextErrorPolicy::Strict,
                },
            )],
        },
    );
    assert!(matches!(
        decode(&bad_schema, b"ABCD", &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));
    assert!(matches!(
        patch(
            &bad_schema,
            b"ABCD",
            &[FieldEdit::new("s", Value::String("X".into()))],
            &NoopHooks
        ),
        Err(SchemaError::InvalidSchema(_))
    ));
}

/// R2 P0.3: `SegmentMap` `u64` overflow in `encode_pointer` returns `EditFailed` without panic.
#[test]
fn r2_p0_3_segment_map_encode_pointer_overflow() {
    let schema = SchemaDoc::new(
        "synthetic.segmap_overflow",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 8,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U64,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::SegmentMap {
                    segments: vec![SegmentMapping {
                        vaddr: u64::MAX - 2,
                        file_offset: 8,
                        size: 32,
                    }],
                },
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );
    // Entry 0 points to vaddr u64::MAX - 2 -> file_offset 8 ("A\0")
    let mut blob = Vec::new();
    blob.extend_from_slice(&(u64::MAX - 2).to_le_bytes());
    blob.extend_from_slice(b"A\0");
    // Growing string relocates to file_offset 10 -> delta 2 -> vaddr u64::MAX (ok)
    // Add 2 more bytes so relocation lands at file_offset 12 -> delta 4 -> overflows u64!
    blob.extend_from_slice(&[0, 0]);
    let err = patch(
        &schema,
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("LONG".into()))],
        &NoopHooks,
    )
    .expect_err("SegmentMap u64 overflow must return EditFailed");
    assert!(matches!(err, SchemaError::EditFailed { .. }));
}

/// R2 P0.4: Out-of-bounds checksum claim does not panic or overflow `claimed_bytes` in `verify`.
#[test]
fn r2_p0_4_verify_out_of_bounds_checksum_safe() {
    let mut schema = SchemaDoc::new(
        "synthetic.oob_checksum",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("x", 0, FieldType::U16)],
        },
    );
    schema.checksums.push(ChecksumSpec {
        name: "bad".into(),
        algorithm: ChecksumAlgorithm::Sum16,
        covered_ranges: vec![ByteRange::new(0, 2)],
        stored_offset: usize::MAX - 1,
        stored_width: 4,
        endian: None,
        zero_stored_field: false,
        seed: None,
        xor_out: None,
        condition: None,
    });
    let report = verify(&schema, &[1, 2], &NoopHooks);
    assert!(!report.ok);
    assert_eq!(report.claimed_bytes, 2);
}

/// R2 P0.5: Unbounded `pool_base` / `alignment` rejected before OOM allocation.
#[test]
fn r2_p0_5_pointer_table_unbounded_pool_base_and_alignment_rejected() {
    let mut blob = Vec::new();
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(b"HI\0");

    let schema_big_pool = SchemaDoc::new(
        "synthetic.big_pool_base",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::RebuildPool {
                pool_base: 512 * 1024 * 1024,
                alignment: 1,
                pad_byte: 0,
            },
        },
    );
    let err_pool = patch(
        &schema_big_pool,
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("OK".into()))],
        &NoopHooks,
    )
    .expect_err("huge pool_base must be rejected");
    assert!(matches!(
        err_pool,
        SchemaError::Core(formatkit_core::Error::ResourceLimit { .. })
    ));

    let schema_big_align = SchemaDoc::new(
        "synthetic.big_align",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1 << 20,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );
    let err_align = patch(
        &schema_big_align,
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("LONGER".into()))],
        &NoopHooks,
    )
    .expect_err("excessive alignment must be rejected");
    assert!(matches!(err_align, SchemaError::InvalidSchema(_)));
}

/// R2 P1.6: UTF-16LE/BE `FixedString` trims 2-byte pad code units cleanly.
#[test]
fn r2_p1_utf16_fixed_string_pad_trim_and_patch() {
    // U+2020 ('†' in UTF-16LE = [0x20, 0x20]) followed by UTF-16LE space pad [0x20, 0x00].
    // Single-byte trimming would strip 0x20 from U+2020 or leave an odd byte!
    let blob: [u8; 6] = [0x20, 0x20, 0x20, 0x00, 0x20, 0x00];
    let schema = SchemaDoc::new(
        "synthetic.utf16_fixed_pad",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "name",
                0,
                FieldType::FixedString {
                    len: 6,
                    encoding: TextEncoding::Utf16Le,
                    pad: 0x20,
                    trim: true,
                    on_error: TextErrorPolicy::Strict,
                },
            )],
        },
    );
    let doc = decode(&schema, &blob, &NoopHooks).expect("decode UTF-16LE FixedString");
    assert_eq!(
        doc.value.as_object().unwrap().get("name").unwrap().as_str(),
        Some("\u{2020}")
    );

    let patched = patch(
        &schema,
        &blob,
        &[FieldEdit::new("name", Value::String("A".into()))],
        &NoopHooks,
    )
    .expect("patch UTF-16LE FixedString");
    assert_eq!(patched, vec![0x41, 0x00, 0x20, 0x00, 0x20, 0x00]);
    let redecoded = decode(&schema, &patched, &NoopHooks).expect("redecode UTF-16LE FixedString");
    assert_eq!(
        redecoded
            .value
            .as_object()
            .unwrap()
            .get("name")
            .unwrap()
            .as_str(),
        Some("A")
    );
}

/// R2 P1.7: `PointerEncoding::SizeTable` supports `InPlace` same-size and `RebuildPool` variable-size patching.
#[test]
fn r2_p1_size_table_in_place_and_rebuild_pool_patch() {
    let make_schema = |policy| {
        SchemaDoc::new(
            "synthetic.size_table_patch",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: None,
                    count: CountSpec::Fixed { count: 2 },
                    encoding: PointerEncoding::SizeTable {
                        pool_base: 8,
                        align: 4,
                    },
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::RawBytes { len: None },
                write_policy: policy,
            },
        )
    };
    // Sizes: 3 (padded to 4), 2 (padded to 4).
    let mut blob = Vec::new();
    blob.extend_from_slice(&3u32.to_le_bytes());
    blob.extend_from_slice(&2u32.to_le_bytes());
    blob.extend_from_slice(&[1, 2, 3, 0]);
    blob.extend_from_slice(&[4, 5, 0, 0]);

    // InPlace same-size edit succeeds.
    let inplace = make_schema(RelayoutPolicy::InPlace);
    let p_same = patch(
        &inplace,
        &blob,
        &[FieldEdit::new("entries[0]", Value::Bytes(vec![9, 8, 7]))],
        &NoopHooks,
    )
    .expect("InPlace same-size SizeTable edit");
    assert_eq!(&p_same[8..11], &[9, 8, 7]);

    // InPlace different-size edit fails.
    assert!(matches!(
        patch(
            &inplace,
            &blob,
            &[FieldEdit::new("entries[0]", Value::Bytes(vec![9, 8]))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));

    // RebuildPool variable-size edit updates sizes and re-aligns pool.
    let rebuild = make_schema(RelayoutPolicy::RebuildPool {
        pool_base: 8,
        alignment: 4,
        pad_byte: 0xAA,
    });
    let p_rebuilt = patch(
        &rebuild,
        &blob,
        &[FieldEdit::new(
            "entries[0]",
            Value::Bytes(vec![10, 20, 30, 40, 50]),
        )],
        &NoopHooks,
    )
    .expect("RebuildPool SizeTable edit");
    let decoded = decode(&rebuild, &p_rebuilt, &NoopHooks).expect("decode rebuilt SizeTable");
    let entries = decoded
        .value
        .as_object()
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(entries[0], Value::Bytes(vec![10, 20, 30, 40, 50]));
    assert_eq!(entries[1], Value::Bytes(vec![4, 5]));
}

/// R2 P1.8 & P1.9: `InPlace` rejects aliased/overlapping conflicts; `Canvas` relocates suffix-shared overlaps.
#[test]
fn r2_p1_in_place_and_canvas_overlap_conflicts() {
    // Entry 0 -> offset 8 ("FOOBAR\0"), Entry 1 -> offset 11 ("BAR\0") (suffix-shared!)
    let mut blob = Vec::new();
    blob.extend_from_slice(&8u32.to_le_bytes());
    blob.extend_from_slice(&11u32.to_le_bytes());
    blob.extend_from_slice(b"FOOBAR\0");

    let make_schema = |policy| {
        SchemaDoc::new(
            "synthetic.suffix_share",
            Endian::Little,
            BodySpec::PointerTable {
                index: PointerIndexSpec {
                    table_offset: 0,
                    entry_stride: 4,
                    pointer_offset: 0,
                    pointer_width: ScalarWidth::U32,
                    endian: None,
                    count: CountSpec::Fixed { count: 2 },
                    encoding: PointerEncoding::FileRelative,
                    null_value: None,
                    alignment: 1,
                },
                target: TargetPayloadSpec::TerminatedString {
                    encoding: TextEncoding::Ascii,
                    terminator: vec![0],
                    max_len: None,
                    on_error: TextErrorPolicy::Strict,
                },
                write_policy: policy,
            },
        )
    };

    // InPlace editing entries[0] to "FOOBAZ" conflicts with unedited entries[1] ("BAR\0").
    let err_ip = patch(
        &make_schema(RelayoutPolicy::InPlace),
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("FOOBAZ".into()))],
        &NoopHooks,
    )
    .expect_err("InPlace must reject suffix-sharing conflict");
    assert!(matches!(err_ip, SchemaError::EditFailed { .. }));

    // Canvas editing entries[0] to "FOOBAZ" relocates entries[0] while keeping entries[1] = "BAR".
    let canvas_schema = make_schema(RelayoutPolicy::Canvas { fill_byte: 0 });
    let patched = patch(
        &canvas_schema,
        &blob,
        &[FieldEdit::new("entries[0]", Value::String("FOOBAZ".into()))],
        &NoopHooks,
    )
    .expect("Canvas must relocate conflicting suffix-shared entry");
    let decoded = decode(&canvas_schema, &patched, &NoopHooks).expect("decode canvas");
    let entries = decoded
        .value
        .as_object()
        .unwrap()
        .get("entries")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(entries[0].as_str(), Some("FOOBAZ"));
    assert_eq!(entries[1].as_str(), Some("BAR"));
}

/// R2 P1.10 & P1.11: `TerminatedString::max_len`, `RawBytes::len`, and `Linear` `align`/`below`.
#[test]
fn r2_p1_pointer_table_max_len_raw_bytes_len_and_linear_constraints() {
    // 1. TerminatedString::max_len enforced on PointerTable patch.
    let mut blob = Vec::new();
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(b"HI\0\0");
    let schema_max = SchemaDoc::new(
        "synthetic.pt_max_len",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: Some(4),
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );
    assert!(matches!(
        patch(
            &schema_max,
            &blob,
            &[FieldEdit::new(
                "entries[0]",
                Value::String("TOOLONG".into())
            )],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));

    // 2. RawBytes::len enforced on PointerTable patch.
    let schema_raw = SchemaDoc::new(
        "synthetic.pt_raw_len",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::RawBytes { len: Some(4) },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );
    assert!(matches!(
        patch(
            &schema_raw,
            &blob,
            &[FieldEdit::new("entries[0]", Value::Bytes(vec![1, 2]))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));

    // 3. Linear pointer `align` & `below` enforced on encode_pointer and Canvas alignment.
    let mut lin_blob = Vec::new();
    lin_blob.extend_from_slice(&4u32.to_le_bytes());
    lin_blob.extend_from_slice(b"A\0\0\0");
    let schema_lin = SchemaDoc::new(
        "synthetic.pt_linear_below",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count: 1 },
                encoding: PointerEncoding::Linear {
                    anchor: 0,
                    add: 0,
                    shift: 0,
                    width: 32,
                    mask: None,
                    align: 4,
                    below: Some(8),
                },
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::TerminatedString {
                encoding: TextEncoding::Ascii,
                terminator: vec![0],
                max_len: None,
                on_error: TextErrorPolicy::Strict,
            },
            write_policy: RelayoutPolicy::Canvas { fill_byte: 0 },
        },
    );
    // Growing string relocates to offset 8, which violates `below: Some(8)`.
    assert!(matches!(
        patch(
            &schema_lin,
            &lin_blob,
            &[FieldEdit::new("entries[0]", Value::String("ABCDEF".into()))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));
}

/// R2 P1.12: Live `FieldCondition` evaluation across multi-edit sequences and nested structs/arrays.
#[test]
fn r2_p1_live_field_condition_multi_edit_and_nested_contexts() {
    let conditional_fields = || {
        let mut bonus = FieldSpec::new("bonus", 1, FieldType::U8);
        bonus.condition = Some(FieldCondition::Equals {
            field: "flag".into(),
            value: 1,
        });
        vec![FieldSpec::new("flag", 0, FieldType::U8), bonus]
    };

    // 1. Multi-edit sequence in SparseFields: flag = 1 then bonus = 50 succeeds!
    let sparse = SchemaDoc::new(
        "synthetic.live_cond_sparse",
        Endian::Little,
        BodySpec::SparseFields {
            fields: conditional_fields(),
        },
    );
    let blob = [0u8, 0u8];
    // Editing bonus while flag == 0 fails.
    assert!(matches!(
        patch(
            &sparse,
            &blob,
            &[FieldEdit::new("bonus", Value::UInt(50))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));
    // Enabling flag first then editing bonus in the same patch call succeeds!
    let patched = patch(
        &sparse,
        &blob,
        &[
            FieldEdit::new("flag", Value::UInt(1)),
            FieldEdit::new("bonus", Value::UInt(50)),
        ],
        &NoopHooks,
    )
    .expect("live condition should see prior edit to flag");
    assert_eq!(patched, vec![1, 50]);

    // 2. Array<Struct> enforces FieldCondition.
    let arr_schema = SchemaDoc::new(
        "synthetic.live_cond_arr_struct",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "items",
                0,
                FieldType::Array {
                    elem: Box::new(FieldType::Struct {
                        size: Some(2),
                        fields: conditional_fields(),
                    }),
                    count: 2,
                    stride: Some(2),
                },
            )],
        },
    );
    let arr_blob = [0u8, 0, 0, 0];
    assert!(matches!(
        patch(
            &arr_schema,
            &arr_blob,
            &[FieldEdit::new("items[0].bonus", Value::UInt(7))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));
    let arr_ok = patch(
        &arr_schema,
        &arr_blob,
        &[
            FieldEdit::new("items[0].flag", Value::UInt(1)),
            FieldEdit::new("items[0].bonus", Value::UInt(7)),
        ],
        &NoopHooks,
    )
    .expect("Array<Struct> live condition multi-edit");
    assert_eq!(arr_ok, vec![1, 7, 0, 0]);

    // 3. Whole-Struct edit enforces FieldCondition.
    let struct_schema = SchemaDoc::new(
        "synthetic.live_cond_whole_struct",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "rec",
                0,
                FieldType::Struct {
                    size: Some(2),
                    fields: conditional_fields(),
                },
            )],
        },
    );
    let mut bad_obj = BTreeMap::new();
    bad_obj.insert("flag".into(), Value::UInt(0));
    bad_obj.insert("bonus".into(), Value::UInt(9));
    assert!(matches!(
        patch(
            &struct_schema,
            &[0, 0],
            &[FieldEdit::new("rec", Value::Object(bad_obj))],
            &NoopHooks,
        ),
        Err(SchemaError::EditFailed { .. })
    ));
}

/// R2 P1.13: Packed `FieldType::Bitfield` sharing a carrier word passes `CoverageMode::Exact` when disjoint, fails when overlapping.
#[test]
fn r2_p1_packed_bitfields_exact_coverage() {
    let mut ok_schema = SchemaDoc::new(
        "synthetic.packed_bitfields_ok",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new(
                    "lo",
                    0,
                    FieldType::Bitfield {
                        width: ScalarWidth::U16,
                        shift: 0,
                        bits: 4,
                        signed: false,
                    },
                ),
                FieldSpec::new(
                    "hi",
                    0,
                    FieldType::Bitfield {
                        width: ScalarWidth::U16,
                        shift: 4,
                        bits: 12,
                        signed: false,
                    },
                ),
            ],
        },
    );
    ok_schema.coverage = CoverageMode::Exact;
    let doc = decode(&ok_schema, &[0x35, 0x12], &NoopHooks)
        .expect("disjoint packed bitfields should pass Exact coverage");
    assert_eq!(
        doc.value.as_object().unwrap().get("lo"),
        Some(&Value::UInt(5))
    );
    assert_eq!(
        doc.value.as_object().unwrap().get("hi"),
        Some(&Value::UInt(0x123))
    );

    let mut bad_schema = ok_schema.clone();
    bad_schema.body = BodySpec::SparseFields {
        fields: vec![
            FieldSpec::new(
                "a",
                0,
                FieldType::Bitfield {
                    width: ScalarWidth::U16,
                    shift: 0,
                    bits: 6,
                    signed: false,
                },
            ),
            FieldSpec::new(
                "b",
                0,
                FieldType::Bitfield {
                    width: ScalarWidth::U16,
                    shift: 4,
                    bits: 6,
                    signed: false,
                },
            ),
        ],
    };
    assert!(matches!(
        decode(&bad_schema, &[0x35, 0x12], &NoopHooks),
        Err(SchemaError::CoverageViolation(_))
    ));
}

/// R2 P1.14 & P1.16: Checksum OOM amplification budget and PointerTable aliasing amplification budget.
#[test]
fn r2_p1_checksum_and_aliasing_resource_limits() {
    // 1. Checksum covered bytes budget exceeded by repeating the same range many times.
    let buf = vec![0xAAu8; 4096];
    let spec = ChecksumSpec {
        name: "amp".into(),
        algorithm: ChecksumAlgorithm::Sum32,
        covered_ranges: vec![ByteRange::new(0, 4096); 100],
        stored_offset: 0,
        stored_width: 4,
        endian: None,
        zero_stored_field: false,
        seed: None,
        xor_out: None,
        condition: None,
    };
    assert!(matches!(
        compute_checksum(&spec, &buf, Endian::Little, &NoopHooks),
        Err(SchemaError::Core(
            formatkit_core::Error::ResourceLimit { .. }
        ))
    ));

    // 2. PointerTable aliasing amplification: 512 pointers all referencing the same 4096-byte payload
    // (> 2 MB decoded from a ~6 KB carrier, exceeding 16*carrier + 1 MiB).
    let count = 512usize;
    let payload_off = count * 4;
    let mut pt_buf = Vec::with_capacity(payload_off + 4096);
    for _ in 0..count {
        pt_buf.extend_from_slice(&(payload_off as u32).to_le_bytes());
    }
    pt_buf.resize(payload_off + 4096, 0x42);

    let pt_schema = SchemaDoc::new(
        "synthetic.alias_amp",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                entry_stride: 4,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U32,
                endian: None,
                count: CountSpec::Fixed { count },
                encoding: PointerEncoding::FileRelative,
                null_value: None,
                alignment: 1,
            },
            target: TargetPayloadSpec::RawBytes { len: Some(4096) },
            write_policy: RelayoutPolicy::InPlace,
        },
    );
    assert!(matches!(
        decode(&pt_schema, &pt_buf, &NoopHooks),
        Err(SchemaError::Core(
            formatkit_core::Error::ResourceLimit { .. }
        ))
    ));
}

/// R2 P1.17, P1.18 & P2s: `FieldUiMeta::default`, CSV post-quote garbage, LUT `i128` precision, CRC `xor_out` override, zero-stride Array patch, and Segmented bounds.
#[test]
fn r2_p1_p2_misc_hardening_checks() {
    // FieldUiMeta::default() matches serde default_true.
    assert!(FieldUiMeta::default().editable);

    // CRC-32/ISO-HDLC with `xor_out: Some(0)` overrides built-in 0xFFFF_FFFF xor_out.
    let data = b"123456789\0\0\0\0";
    let crc_default = compute_checksum(
        &ChecksumSpec {
            name: "c1".into(),
            algorithm: ChecksumAlgorithm::Crc32IsoHdlc,
            covered_ranges: vec![ByteRange::new(0, 9)],
            stored_offset: 9,
            stored_width: 4,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        },
        data,
        Endian::Little,
        &NoopHooks,
    )
    .unwrap();
    let crc_no_xor = compute_checksum(
        &ChecksumSpec {
            name: "c2".into(),
            algorithm: ChecksumAlgorithm::Crc32IsoHdlc,
            covered_ranges: vec![ByteRange::new(0, 9)],
            stored_offset: 9,
            stored_width: 4,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: Some(0),
            condition: None,
        },
        data,
        Endian::Little,
        &NoopHooks,
    )
    .unwrap();
    let v_def = u32::from_le_bytes(crc_default.try_into().unwrap());
    let v_no = u32::from_le_bytes(crc_no_xor.try_into().unwrap());
    assert_eq!(v_def, 0xCBF4_3926);
    assert_eq!(v_no, !0xCBF4_3926);

    // LUT i128 exact comparison distinguishes u64::MAX - 1 and u64::MAX under StrictlyIncreasing.
    let lut_schema = SchemaDoc::new(
        "synthetic.lut_u64_exact",
        Endian::Little,
        BodySpec::Lut {
            header_bytes: 0,
            trailer_bytes: 0,
            elem: ScalarType::U64,
            endian: None,
            count: CountSpec::Fixed { count: 2 },
            invariants: LutInvariants {
                min: None,
                max: None,
                monotonic: Some(Monotonicity::StrictlyIncreasing),
                periodic: None,
            },
        },
    );
    let mut lut_buf = Vec::new();
    lut_buf.extend_from_slice(&(u64::MAX - 1).to_le_bytes());
    lut_buf.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(verify(&lut_schema, &lut_buf, &NoopHooks).ok);

    // CSV post-quote garbage rejected.
    #[cfg(feature = "csv")]
    {
        assert!(matches!(
            csv_to_edits("index,value\n0,\"1\"garbage\n"),
            Err(SchemaError::Csv(_))
        ));
    }

    // Array zero-stride rejected in patch.
    let zero_stride_schema = SchemaDoc::new(
        "synthetic.zero_stride_arr",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "a",
                0,
                FieldType::Array {
                    elem: Box::new(FieldType::U8),
                    count: 2,
                    stride: Some(0),
                },
            )],
        },
    );
    assert!(matches!(
        patch(
            &zero_stride_schema,
            &[1, 2],
            &[FieldEdit::new("a[0]", Value::UInt(9))],
            &NoopHooks,
        ),
        Err(SchemaError::InvalidSchema(_))
    ));

    // Segmented child length exceeding parent region_len is rejected.
    let seg_oob = SchemaDoc::new(
        "synthetic.seg_oob",
        Endian::Little,
        BodySpec::Segmented {
            segments: vec![NamedSegment {
                name: "outer".into(),
                offset: Some(0),
                length: Some(2),
                endian: None,
                body: BodySpec::Segmented {
                    segments: vec![NamedSegment {
                        name: "inner".into(),
                        offset: Some(0),
                        length: Some(4),
                        endian: None,
                        body: BodySpec::SparseFields {
                            fields: vec![FieldSpec::new("x", 0, FieldType::U32)],
                        },
                    }],
                },
            }],
        },
    );
    assert!(matches!(
        patch(
            &seg_oob,
            &[1, 2, 3, 4],
            &[FieldEdit::new("outer.inner.x", Value::UInt(5))],
            &NoopHooks,
        ),
        Err(SchemaError::Core(formatkit_core::Error::Truncated { .. }))
    ));
}

/// 0.2.2 Extension 1: Conditional checksums skip inactive slots on verify, decode, and patch.
#[test]
fn conditional_checksum_skips_inactive_slot_on_verify_decode_and_patch() {
    // 32-byte carrier: Slot A at 0..16 (active, magic b"SL"), Slot B at 16..32 (empty all-0x00).
    let mut schema = SchemaDoc::new(
        "synthetic.conditional_checksums",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("slot_a_score", 4, FieldType::U32),
                FieldSpec::new("slot_b_score", 20, FieldType::U32),
            ],
        },
    );
    schema.checksums = vec![
        ChecksumSpec {
            name: "slot_a_sum".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(0, 14)],
            stored_offset: 14,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: Some(0x1000),
            xor_out: None,
            condition: Some(GuardSpec::Magic {
                offset: 0,
                bytes: b"SL".to_vec(),
            }),
        },
        ChecksumSpec {
            name: "slot_b_sum".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(16, 30)],
            stored_offset: 30,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: Some(0x1000),
            xor_out: None,
            condition: Some(GuardSpec::Magic {
                offset: 16,
                bytes: b"SL".to_vec(),
            }),
        },
    ];

    let mut buf = vec![0u8; 32];
    buf[0..2].copy_from_slice(b"SL");
    buf[4..8].copy_from_slice(&42u32.to_le_bytes());
    let slot_a_ck = compute_checksum(&schema.checksums[0], &buf, Endian::Little, &NoopHooks)
        .expect("compute slot A checksum");
    buf[14..16].copy_from_slice(&slot_a_ck);
    // Slot B stays all 0x00 (which would fail seed=0x1000 Sum16 if verified).

    let report = verify(&schema, &buf, &NoopHooks);
    assert!(report.ok, "unexpected issues: {:?}", report.issues);
    assert_eq!(report.checksums.len(), 1);
    assert_eq!(report.checksums[0].name, "slot_a_sum");
    assert!(report.checksums[0].ok);

    let decoded = decode(&schema, &buf, &NoopHooks).expect("decode with inactive slot B");
    assert_eq!(decoded.checksum_results.len(), 1);
    assert_eq!(
        decoded
            .value
            .as_object()
            .unwrap()
            .get("slot_a_score")
            .unwrap()
            .as_u64(),
        Some(42)
    );

    // Patching Slot A re-signs Slot A and leaves Slot B (including bytes 30..32) untouched.
    let patched = patch(
        &schema,
        &buf,
        &[FieldEdit::new("slot_a_score", Value::UInt(999))],
        &NoopHooks,
    )
    .expect("patch active slot A");
    assert_eq!(&patched[16..32], &[0u8; 16]);
    let report2 = verify(&schema, &patched, &NoopHooks);
    assert!(
        report2.ok,
        "unexpected issues after patch: {:?}",
        report2.issues
    );
    assert_eq!(report2.checksums.len(), 1);
}

/// 0.2.2 Extension 2: Pluggable `ChecksumAlgorithm::Hook` with `zero_stored_field`, `params`, and `xor_out`.
#[test]
fn hook_checksum_with_zero_stored_field_params_and_xor_out() {
    struct WeightedSumHooks;
    impl SchemaHooks for WeightedSumHooks {
        fn checksum(
            &self,
            name: &str,
            params: Option<&Value>,
            data: &[u8],
        ) -> Result<u64, SchemaError> {
            if name != "weighted_sum" {
                return Err(SchemaError::HookMissing {
                    kind: "checksum",
                    name: name.to_owned(),
                });
            }
            let mult = params.and_then(Value::as_u64).unwrap_or(1);
            let mut acc = 0u64;
            for (i, &b) in data.iter().enumerate() {
                acc = acc.wrapping_add(u64::from(b).wrapping_mul(mult.wrapping_add(i as u64)));
            }
            Ok(acc & 0xFFFF)
        }
    }

    let mut schema = SchemaDoc::new(
        "synthetic.hook_checksum",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("payload", 0, FieldType::U32)],
        },
    );
    schema.checksums.push(ChecksumSpec {
        name: "custom_ck".into(),
        algorithm: ChecksumAlgorithm::Hook {
            name: "weighted_sum".into(),
            params: Some(Value::UInt(3)),
        },
        covered_ranges: vec![ByteRange::new(0, 8)],
        stored_offset: 6,
        stored_width: 2,
        endian: Some(Endian::Little),
        zero_stored_field: true,
        seed: None,
        xor_out: Some(0x55AA),
        condition: None,
    });

    let mut buf = vec![0u8; 8];
    buf[0..4].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    buf[4] = 0xAB;
    buf[5] = 0xCD;
    // Deliberately put non-zero bytes in stored_offset 6..8 before computing to prove zero_stored_field.
    buf[6..8].copy_from_slice(&[0xFF, 0xFF]);
    let expected_ck = compute_checksum(
        &schema.checksums[0],
        &buf,
        Endian::Little,
        &WeightedSumHooks,
    )
    .expect("compute hook checksum");
    buf[6..8].copy_from_slice(&expected_ck);

    // NoopHooks must reject the missing checksum hook cleanly.
    let missing = compute_checksum(&schema.checksums[0], &buf, Endian::Little, &NoopHooks)
        .expect_err("missing hook must fail");
    assert!(matches!(
        missing,
        SchemaError::HookMissing {
            kind: "checksum",
            ..
        }
    ));

    // Verify, decode, and patch with WeightedSumHooks.
    let report = verify(&schema, &buf, &WeightedSumHooks);
    assert!(report.ok, "issues: {:?}", report.issues);
    assert_eq!(report.checksums.len(), 1);
    assert!(report.checksums[0].ok);

    let _doc = decode(&schema, &buf, &WeightedSumHooks).expect("decode with hook checksum");
    let patched = patch(
        &schema,
        &buf,
        &[FieldEdit::new("payload", Value::UInt(0xDEAD_BEEF))],
        &WeightedSumHooks,
    )
    .expect("patch with hook checksum");
    assert_ne!(&patched[6..8], &buf[6..8]);
    let report2 = verify(&schema, &patched, &WeightedSumHooks);
    assert!(report2.ok, "issues after patch: {:?}", report2.issues);

    #[cfg(feature = "json")]
    {
        let json = serde_json::to_string(&schema).expect("serialize hook schema");
        let parsed: SchemaDoc = serde_json::from_str(&json).expect("deserialize hook schema");
        assert_eq!(parsed, schema);
    }
}

/// 0.2.2 Extension 3: `TextErrorPolicy` (`Strict` | `Replace` | `Ignore`) and
/// `TextEncoding::{ShiftJis, Cp932, EucJp}`.
#[test]
fn text_error_policy_and_japanese_encodings() {
    // 1. Shift-JIS (JIS X 0208), CP932, and EUC-JP valid round-trip + patch.
    let jp_schema = SchemaDoc::new(
        "synthetic.japanese_text",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new(
                    "sjis",
                    0,
                    FieldType::FixedString {
                        len: 8,
                        encoding: TextEncoding::ShiftJis,
                        pad: 0,
                        trim: true,
                        on_error: TextErrorPolicy::Strict,
                    },
                ),
                FieldSpec::new(
                    "cp932",
                    8,
                    FieldType::FixedString {
                        len: 8,
                        encoding: TextEncoding::Cp932,
                        pad: 0,
                        trim: true,
                        on_error: TextErrorPolicy::Strict,
                    },
                ),
                FieldSpec::new(
                    "eucjp",
                    16,
                    FieldType::TerminatedString {
                        encoding: TextEncoding::EucJp,
                        terminator: vec![0x00],
                        max_len: 12,
                        on_error: TextErrorPolicy::Strict,
                    },
                ),
            ],
        },
    );

    let mut buf = vec![0u8; 28];
    // Shift-JIS: 0x81 0x60 (U+301C WAVE DASH) + 0x82 0xA0 ('あ') + 0xB6 0xDE ('ｶﾞ')
    buf[0..6].copy_from_slice(&[0x81, 0x60, 0x82, 0xA0, 0xB6, 0xDE]);
    // CP932: 0x87 0x40 ('①') + 0x80 ('\u{0080}') + 0x82 0xA2 ('い')
    buf[8..13].copy_from_slice(&[0x87, 0x40, 0x80, 0x82, 0xA2]);
    // EUC-JP: 'A' + 0xA4 0xA2 ('あ') + 0x8E 0xB6 0x8E 0xDE ('ｶﾞ') + NUL
    buf[16..24].copy_from_slice(&[b'A', 0xA4, 0xA2, 0x8E, 0xB6, 0x8E, 0xDE, 0x00]);

    let doc = decode(&jp_schema, &buf, &NoopHooks).expect("decode Japanese encodings");
    let obj = doc.value.as_object().unwrap();
    assert_eq!(obj.get("sjis").unwrap().as_str(), Some("\u{301C}あｶﾞ"));
    assert_eq!(obj.get("cp932").unwrap().as_str(), Some("①\u{0080}い"));
    assert_eq!(obj.get("eucjp").unwrap().as_str(), Some("Aあｶﾞ"));

    // Patch all three fields and verify round-trip.
    let patched = patch(
        &jp_schema,
        &buf,
        &[
            FieldEdit::new("sjis", Value::String("あい".into())),
            FieldEdit::new("cp932", Value::String("①あ".into())),
            FieldEdit::new("eucjp", Value::String("いｶ".into())),
        ],
        &NoopHooks,
    )
    .expect("patch Japanese encodings");
    assert_eq!(&patched[0..4], &[0x82, 0xA0, 0x82, 0xA2]);
    assert_eq!(&patched[8..12], &[0x87, 0x40, 0x82, 0xA0]);
    assert_eq!(&patched[16..21], &[0xA4, 0xA4, 0x8E, 0xB6, 0x00]);
    let redecoded = decode(&jp_schema, &patched, &NoopHooks).expect("redecode patched Japanese");
    let robj = redecoded.value.as_object().unwrap();
    assert_eq!(robj.get("sjis").unwrap().as_str(), Some("あい"));
    assert_eq!(robj.get("cp932").unwrap().as_str(), Some("①あ"));
    assert_eq!(robj.get("eucjp").unwrap().as_str(), Some("いｶ"));

    // 2. Error policies: Strict (error), Replace (U+FFFD), Ignore (skip).
    let make_single = |encoding: TextEncoding, on_error: TextErrorPolicy, len: usize| {
        SchemaDoc::new(
            "synthetic.text_policy",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new(
                    "s",
                    0,
                    FieldType::FixedString {
                        len,
                        encoding,
                        pad: 0,
                        trim: false,
                        on_error,
                    },
                )],
            },
        )
    };

    // ASCII with invalid 0xFF
    let bad_ascii = [b'A', 0xFF, b'B'];
    assert!(matches!(
        decode(
            &make_single(TextEncoding::Ascii, TextErrorPolicy::Strict, 3),
            &bad_ascii,
            &NoopHooks
        ),
        Err(SchemaError::Encoding(_))
    ));
    assert_eq!(
        decode(
            &make_single(TextEncoding::Ascii, TextErrorPolicy::Replace, 3),
            &bad_ascii,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("A\u{FFFD}B")
    );
    assert_eq!(
        decode(
            &make_single(TextEncoding::Ascii, TextErrorPolicy::Ignore, 3),
            &bad_ascii,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("AB")
    );

    // Shift-JIS with invalid 0x80 (CP932-only)
    let bad_sjis = [b'X', 0x80, 0x82, 0xA0];
    assert!(matches!(
        decode(
            &make_single(TextEncoding::ShiftJis, TextErrorPolicy::Strict, 4),
            &bad_sjis,
            &NoopHooks
        ),
        Err(SchemaError::Encoding(_))
    ));
    assert_eq!(
        decode(
            &make_single(TextEncoding::ShiftJis, TextErrorPolicy::Replace, 4),
            &bad_sjis,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("X\u{FFFD}あ")
    );
    assert_eq!(
        decode(
            &make_single(TextEncoding::ShiftJis, TextErrorPolicy::Ignore, 4),
            &bad_sjis,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("Xあ")
    );

    // CP932 with invalid 0xFD
    let bad_cp932 = [b'Y', 0xFD, b'Z'];
    assert!(matches!(
        decode(
            &make_single(TextEncoding::Cp932, TextErrorPolicy::Strict, 3),
            &bad_cp932,
            &NoopHooks
        ),
        Err(SchemaError::Encoding(_))
    ));
    assert_eq!(
        decode(
            &make_single(TextEncoding::Cp932, TextErrorPolicy::Replace, 3),
            &bad_cp932,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("Y\u{FFFD}Z")
    );
    assert_eq!(
        decode(
            &make_single(TextEncoding::Cp932, TextErrorPolicy::Ignore, 3),
            &bad_cp932,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("YZ")
    );

    // EUC-JP with invalid 0xFF
    let bad_euc = [b'E', 0xFF, 0xA4, 0xA2];
    assert!(matches!(
        decode(
            &make_single(TextEncoding::EucJp, TextErrorPolicy::Strict, 4),
            &bad_euc,
            &NoopHooks
        ),
        Err(SchemaError::Encoding(_))
    ));
    assert_eq!(
        decode(
            &make_single(TextEncoding::EucJp, TextErrorPolicy::Replace, 4),
            &bad_euc,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("E\u{FFFD}あ")
    );
    assert_eq!(
        decode(
            &make_single(TextEncoding::EucJp, TextErrorPolicy::Ignore, 4),
            &bad_euc,
            &NoopHooks
        )
        .unwrap()
        .value
        .as_object()
        .unwrap()
        .get("s")
        .unwrap()
        .as_str(),
        Some("Eあ")
    );

    // Backward-compatible JSON deserialization: omitted `on_error` defaults to Strict.
    #[cfg(feature = "json")]
    {
        let legacy_json = r#"{
            "id": "synthetic.legacy_string",
            "endian": "little",
            "body": {
                "kind": "sparse_fields",
                "fields": [
                    {
                        "name": "title",
                        "offset": 0,
                        "field_type": {
                            "kind": "fixed_string",
                            "len": 4,
                            "encoding": { "kind": "ascii" }
                        }
                    }
                ]
            }
        }"#;
        let parsed: SchemaDoc =
            serde_json::from_str(legacy_json).expect("legacy FixedString JSON must deserialize");
        if let BodySpec::SparseFields { fields } = &parsed.body {
            assert!(matches!(
                fields[0].field_type,
                FieldType::FixedString {
                    on_error: TextErrorPolicy::Strict,
                    ..
                }
            ));
        } else {
            panic!("expected SparseFields");
        }
    }
}

/// 0.2.2 Extension 4: Odd-digit `FieldType::PackedBcd { bytes, digits: Some(d) }`.
#[test]
fn packed_bcd_odd_digits_validation_on_decode_verify_and_patch() {
    let be_schema = SchemaDoc::new(
        "synthetic.packed_bcd_5digits_be",
        Endian::Big,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "score",
                0,
                FieldType::PackedBcd {
                    bytes: 3,
                    digits: Some(5),
                },
            )],
        },
    );

    // Valid 5-digit BE packed BCD: 99_999 -> [0x09, 0x99, 0x99] (unused high nibble is 0).
    let valid_be = [0x09u8, 0x99, 0x99];
    let doc = decode(&be_schema, &valid_be, &NoopHooks).expect("decode valid 5-digit BCD");
    assert_eq!(
        doc.value
            .as_object()
            .unwrap()
            .get("score")
            .unwrap()
            .as_u64(),
        Some(99_999)
    );
    assert!(verify(&be_schema, &valid_be, &NoopHooks).ok);

    // Non-zero unused high nibble: 123_456 -> [0x12, 0x34, 0x56] must fail decode and verify!
    let bad_be = [0x12u8, 0x34, 0x56];
    assert!(matches!(
        decode(&be_schema, &bad_be, &NoopHooks),
        Err(SchemaError::BoundsViolation { .. })
    ));
    assert!(!verify(&be_schema, &bad_be, &NoopHooks).ok);

    // Patching 100_000 (>= 10^5) must fail with BoundsViolation; 54_321 succeeds.
    assert!(matches!(
        patch(
            &be_schema,
            &valid_be,
            &[FieldEdit::new("score", Value::UInt(100_000))],
            &NoopHooks,
        ),
        Err(SchemaError::BoundsViolation { .. })
    ));
    let patched_be = patch(
        &be_schema,
        &valid_be,
        &[FieldEdit::new("score", Value::UInt(54_321))],
        &NoopHooks,
    )
    .expect("patch valid 5-digit BE BCD");
    assert_eq!(patched_be, vec![0x05, 0x43, 0x21]);

    // Little-endian 5-digit packed BCD: 54_321 -> [0x21, 0x43, 0x05]; high nibble of last byte is unused.
    let le_schema = SchemaDoc::new(
        "synthetic.packed_bcd_5digits_le",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "score",
                0,
                FieldType::PackedBcd {
                    bytes: 3,
                    digits: Some(5),
                },
            )],
        },
    );
    let valid_le = [0x21u8, 0x43, 0x05];
    assert_eq!(
        decode(&le_schema, &valid_le, &NoopHooks)
            .unwrap()
            .value
            .as_object()
            .unwrap()
            .get("score")
            .unwrap()
            .as_u64(),
        Some(54_321)
    );
    let bad_le = [0x21u8, 0x43, 0x15];
    assert!(matches!(
        decode(&le_schema, &bad_le, &NoopHooks),
        Err(SchemaError::BoundsViolation { .. })
    ));

    // Invalid digits values (0 or > bytes*2) fail with InvalidSchema.
    for bad_digits in [0u8, 7u8] {
        let invalid = SchemaDoc::new(
            "synthetic.packed_bcd_bad_digits",
            Endian::Big,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new(
                    "score",
                    0,
                    FieldType::PackedBcd {
                        bytes: 3,
                        digits: Some(bad_digits),
                    },
                )],
            },
        );
        assert!(matches!(
            decode(&invalid, &valid_be, &NoopHooks),
            Err(SchemaError::InvalidSchema(_))
        ));
        assert!(matches!(
            patch(
                &invalid,
                &valid_be,
                &[FieldEdit::new("score", Value::UInt(1))],
                &NoopHooks,
            ),
            Err(SchemaError::InvalidSchema(_))
        ));
    }

    // Backward-compatible JSON deserialization: omitted `digits` defaults to None.
    #[cfg(feature = "json")]
    {
        let legacy_json = r#"{
            "id": "synthetic.legacy_bcd",
            "endian": "big",
            "body": {
                "kind": "sparse_fields",
                "fields": [
                    {
                        "name": "score",
                        "offset": 0,
                        "field_type": { "kind": "packed_bcd", "bytes": 3 }
                    }
                ]
            }
        }"#;
        let parsed: SchemaDoc =
            serde_json::from_str(legacy_json).expect("legacy PackedBcd JSON must deserialize");
        if let BodySpec::SparseFields { fields } = &parsed.body {
            assert_eq!(
                fields[0].field_type,
                FieldType::PackedBcd {
                    bytes: 3,
                    digits: None
                }
            );
        } else {
            panic!("expected SparseFields");
        }
    }
}

#[test]
fn guard_spec_any_of_all_of_and_non_blank_semantics() {
    // AnyOf outer guard accepting either magic "V1" + exact size 16 OR magic "V2" + min size 16,
    // combined with NonBlank outer guard rejecting all-0x00 and all-0xFF.
    let mut schema = SchemaDoc::new(
        "synthetic.guards_any_of_non_blank",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new("tag", 0, FieldType::U16),
                FieldSpec::new("slot0_val", 2, FieldType::U16),
                FieldSpec::new("slot1_val", 8, FieldType::U16),
            ],
        },
    );
    schema.outer_guards = vec![
        GuardSpec::any_of(vec![
            vec![
                GuardSpec::Magic {
                    offset: 0,
                    bytes: b"V1".to_vec(),
                },
                GuardSpec::ExactSize { bytes: 16 },
            ],
            vec![
                GuardSpec::Magic {
                    offset: 0,
                    bytes: b"V2".to_vec(),
                },
                GuardSpec::MinSize { bytes: 16 },
            ],
        ]),
        GuardSpec::non_blank(ByteRange::new(2, 16), [0x00, 0xFF]),
    ];
    schema.checksums = vec![
        ChecksumSpec {
            name: "slot0".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(2, 6)],
            stored_offset: 6,
            stored_width: 2,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: Some(GuardSpec::non_blank(ByteRange::new(2, 6), [0x00, 0xFF])),
        },
        ChecksumSpec {
            name: "slot1".into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: vec![ByteRange::new(8, 12)],
            stored_offset: 12,
            stored_width: 2,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: Some(GuardSpec::all_of(vec![
                GuardSpec::non_blank(ByteRange::new(8, 12), [0x00, 0xFF]),
                GuardSpec::Magic {
                    offset: 14,
                    bytes: vec![0xA5],
                },
            ])),
        },
    ];

    // All-FF body after "V1" fails NonBlank outer guard.
    let mut blank_ff = [0xFFu8; 16];
    blank_ff[0..2].copy_from_slice(b"V1");
    assert!(matches!(
        decode(&schema, &blank_ff, &NoopHooks),
        Err(SchemaError::GuardFailed {
            kind: "non_blank",
            ..
        })
    ));

    // All-00 body after "V1" also fails NonBlank outer guard.
    let mut blank_00 = [0x00u8; 16];
    blank_00[0..2].copy_from_slice(b"V1");
    assert!(matches!(
        decode(&schema, &blank_00, &NoopHooks),
        Err(SchemaError::GuardFailed {
            kind: "non_blank",
            ..
        })
    ));

    // Valid V2 carrier (len 20, slot0 = 0x00FF surrounded by 0xFF bytes, slot1 blank all-0xFF).
    let mut img = [0xFFu8; 20];
    img[0..2].copy_from_slice(b"V2");
    img[2..4].copy_from_slice(&0x00FFu16.to_le_bytes());
    let s0_sum = compute_checksum(&schema.checksums[0], &img, Endian::Little, &NoopHooks).unwrap();
    img[6..8].copy_from_slice(&s0_sum);

    // slot0 has [0xFF, 0x00, 0xFF, 0xFF] which is non-blank (neither uniform 0x00 nor uniform 0xFF).
    let report = verify(&schema, &img, &NoopHooks);
    assert!(report.ok, "unexpected verify failure: {:?}", report.issues);
    assert_eq!(report.checksums.len(), 1);
    assert_eq!(report.checksums[0].name, "slot0");

    let doc = decode(&schema, &img, &NoopHooks).expect("decode V2 with active slot0 only");
    assert_eq!(doc.checksum_results.len(), 1);

    // Patch slot0_val; inactive slot1 remains untouched (still 0xFF).
    let patched0 = patch(
        &schema,
        &img,
        &[FieldEdit::new("slot0_val", Value::UInt(0x1234))],
        &NoopHooks,
    )
    .expect("patch slot0");
    assert_eq!(&patched0[8..16], &[0xFF; 8]);
    assert!(verify(&schema, &patched0, &NoopHooks).ok);

    // Now write non-blank value into slot1_val while magic byte [14] is still 0xFF (AllOf keeps slot1 inactive).
    let patched_half = patch(
        &schema,
        &patched0,
        &[FieldEdit::new("slot1_val", Value::UInt(0x2222))],
        &NoopHooks,
    )
    .expect("patch slot1_val before marker");
    assert_eq!(
        verify(&schema, &patched_half, &NoopHooks).checksums.len(),
        1
    );

    // Activate marker byte at offset 14 in a copy; verify checks both slot0 and slot1, and patch re-signs slot1.
    let mut activated = patched_half.clone();
    activated[14] = 0xA5;
    assert!(!verify(&schema, &activated, &NoopHooks).ok);
    let resigned = patch(
        &schema,
        &activated,
        &[FieldEdit::new("slot1_val", Value::UInt(0x3333))],
        &NoopHooks,
    )
    .expect("patch re-signs newly active slot1");
    let final_rep = verify(&schema, &resigned, &NoopHooks);
    assert!(final_rep.ok, "final verify failed: {:?}", final_rep.issues);
    assert_eq!(final_rep.checksums.len(), 2);

    // Bad magic fails AnyOf.
    let mut bad_magic = img;
    bad_magic[0..2].copy_from_slice(b"XX");
    assert!(matches!(
        decode(&schema, &bad_magic, &NoopHooks),
        Err(SchemaError::GuardFailed { kind: "any_of", .. })
    ));

    // Empty AnyOf fails.
    let mut empty_any = schema.clone();
    empty_any.outer_guards = vec![GuardSpec::any_of(vec![])];
    assert!(matches!(
        decode(&empty_any, &img, &NoopHooks),
        Err(SchemaError::GuardFailed { kind: "any_of", .. })
    ));

    // Excessive nesting hits MAX_SCHEMA_DEPTH cleanly.
    let mut deep = GuardSpec::ExactSize { bytes: 20 };
    for _ in 0..40 {
        deep = GuardSpec::any_of(vec![vec![deep]]);
    }
    let mut deep_schema = schema.clone();
    deep_schema.outer_guards = vec![deep];
    assert!(matches!(
        decode(&deep_schema, &img, &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));

    #[cfg(feature = "json")]
    {
        let json_str = schema
            .to_json()
            .expect("serialize schema with AnyOf/AllOf/NonBlank");
        let reparsed = SchemaDoc::from_json(&json_str).expect("deserialize schema");
        assert_eq!(reparsed, schema);
    }
}

#[test]
fn value_diff_edits_round_trip_without_key_heuristics() {
    let mut flags_map = BTreeMap::new();
    flags_map.insert(0, "ACTIVE".into());
    flags_map.insert(1, "LOCKED".into());
    flags_map.insert(2, "HIDDEN".into());

    let mut variants = BTreeMap::new();
    variants.insert(
        1,
        VariantSpec {
            name: "potion".into(),
            fields: vec![FieldSpec::new("heal", 2, FieldType::U16)],
        },
    );
    variants.insert(
        2,
        VariantSpec {
            name: "blade".into(),
            fields: vec![FieldSpec::new("atk", 2, FieldType::I16)],
        },
    );

    // Note the BitfieldArray field inside SparseFields deliberately named `lut`
    // to prove diff_edits does NOT rely on key-name heuristics!
    let header_fields = vec![
        FieldSpec::new("hp", 0, FieldType::I16),
        FieldSpec::new(
            "ratio",
            2,
            FieldType::FixedPoint {
                bits: 16,
                frac_bits: 8,
                signed: false,
            },
        ),
        FieldSpec::new(
            "bcd",
            4,
            FieldType::PackedBcd {
                bytes: 2,
                digits: Some(3),
            },
        ),
        FieldSpec::new(
            "flags",
            6,
            FieldType::Bitflags {
                width: ScalarWidth::U8,
                flags: flags_map,
            },
        ),
        FieldSpec::new("enabled", 7, FieldType::Bool),
        FieldSpec::new(
            "lut",
            8,
            FieldType::BitfieldArray {
                count: 4,
                bits_per_entry: 4,
            },
        ),
        FieldSpec::new(
            "label",
            10,
            FieldType::FixedString {
                len: 6,
                encoding: TextEncoding::Ascii,
                pad: 0,
                trim: true,
                on_error: TextErrorPolicy::Strict,
            },
        ),
        FieldSpec::new(
            "note",
            16,
            FieldType::TerminatedString {
                encoding: TextEncoding::Utf8,
                terminator: vec![0],
                max_len: 8,
                on_error: TextErrorPolicy::Strict,
            },
        ),
        FieldSpec::new("raw_tag", 24, FieldType::Bytes { len: 3 }),
        FieldSpec::new(
            "matrix",
            27,
            FieldType::Array {
                elem: Box::new(FieldType::Array {
                    elem: Box::new(FieldType::U8),
                    count: 2,
                    stride: None,
                }),
                count: 2,
                stride: None,
            },
        ),
        FieldSpec::new(
            "pair",
            31,
            FieldType::Struct {
                size: Some(4),
                fields: vec![
                    FieldSpec::new("x", 0, FieldType::U16),
                    FieldSpec::new("y", 2, FieldType::U16),
                ],
            },
        ),
    ];

    let schema = SchemaDoc::new(
        "synthetic.diff_edits_all",
        Endian::Little,
        BodySpec::Segmented {
            segments: vec![
                NamedSegment {
                    name: "hdr".into(),
                    offset: Some(0),
                    length: Some(35),
                    endian: None,
                    body: BodySpec::SparseFields {
                        fields: header_fields,
                    },
                },
                NamedSegment {
                    name: "items".into(),
                    offset: Some(35),
                    length: Some(8),
                    endian: None,
                    body: BodySpec::RecordTable {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        stride: 4,
                        count: CountSpec::Fixed { count: 2 },
                        terminator: None,
                        fields: vec![
                            FieldSpec::new("id", 0, FieldType::U8),
                            FieldSpec::new("kind", 1, FieldType::U8),
                        ],
                        discriminator: Some(TaggedUnionSpec {
                            tag_offset: 1,
                            tag_width: ScalarWidth::U8,
                            endian: None,
                            variants,
                        }),
                    },
                },
                NamedSegment {
                    name: "curve".into(),
                    offset: Some(43),
                    length: Some(6),
                    endian: None,
                    body: BodySpec::Lut {
                        header_bytes: 0,
                        trailer_bytes: 0,
                        elem: ScalarType::U16,
                        endian: None,
                        count: CountSpec::Fixed { count: 3 },
                        invariants: LutInvariants::default(),
                    },
                },
                NamedSegment {
                    name: "strings".into(),
                    offset: Some(49),
                    length: None,
                    endian: None,
                    body: BodySpec::PointerTable {
                        index: PointerIndexSpec {
                            table_offset: 0,
                            count: CountSpec::Fixed { count: 2 },
                            entry_stride: 2,
                            pointer_offset: 0,
                            pointer_width: ScalarWidth::U16,
                            endian: None,
                            encoding: PointerEncoding::TableStartRelative,
                            null_value: Some(0xFFFF),
                            alignment: 1,
                        },
                        target: TargetPayloadSpec::TerminatedString {
                            encoding: TextEncoding::Utf8,
                            terminator: vec![0],
                            max_len: Some(16),
                            on_error: TextErrorPolicy::Strict,
                        },
                        write_policy: RelayoutPolicy::Canvas { fill_byte: 0x00 },
                    },
                },
            ],
        },
    );

    // Assemble carrier matching the segmented schema.
    let mut carrier = Vec::new();
    // hdr (35 bytes)
    carrier.extend_from_slice(&(-12i16).to_le_bytes()); // hp = -12
    carrier.extend_from_slice(&0x0180u16.to_le_bytes()); // ratio = 1.5
    carrier.extend_from_slice(&[0x45, 0x02]); // bcd = 245 (LE)
    carrier.push(0b001); // flags = ACTIVE
    carrier.push(1); // enabled = true
    carrier.extend_from_slice(&[0x21, 0x43]); // lut BitfieldArray = [1, 2, 3, 4]
    carrier.extend_from_slice(b"HERO\0\0"); // label
    carrier.extend_from_slice(b"OK\0\0\0\0\0\0"); // note
    carrier.extend_from_slice(&[7, 8, 9]); // raw_tag
    carrier.extend_from_slice(&[1, 2, 3, 4]); // matrix [[1,2],[3,4]]
    carrier.extend_from_slice(&10u16.to_le_bytes()); // pair.x
    carrier.extend_from_slice(&20u16.to_le_bytes()); // pair.y
    assert_eq!(carrier.len(), 35);
    // items (8 bytes): row 0 = potion(heal=50), row 1 = blade(atk=-5)
    carrier.extend_from_slice(&[1, 1]);
    carrier.extend_from_slice(&50u16.to_le_bytes());
    carrier.extend_from_slice(&[2, 2]);
    carrier.extend_from_slice(&(-5i16).to_le_bytes());
    // curve LUT (6 bytes): [100, 200, 300]
    for v in [100u16, 200, 300] {
        carrier.extend_from_slice(&v.to_le_bytes());
    }
    // strings PointerTable (RegionRelative base=0 inside segment starting at 49):
    // entry 0 -> offset 4 ("Hi\0"), entry 1 -> NULL (0xFFFF)
    carrier.extend_from_slice(&4u16.to_le_bytes());
    carrier.extend_from_slice(&0xFFFFu16.to_le_bytes());
    carrier.extend_from_slice(b"Hi\0");

    let decoded = decode(&schema, &carrier, &NoopHooks).expect("decode segmented carrier");

    // Unmodified round-trip emits 0 edits.
    assert!(decoded
        .value
        .diff_edits(&schema, &decoded.value)
        .unwrap()
        .is_empty());

    // Edit multiple fields using direct Value tree mutations:
    let mut edited = decoded.value.clone();
    let root = match &mut edited {
        Value::Object(m) => m,
        _ => panic!("expected root object"),
    };
    {
        let hdr = match root.get_mut("hdr").unwrap() {
            Value::Object(m) => m,
            _ => panic!("expected hdr object"),
        };
        hdr.insert("hp".into(), Value::Int(42));
        // Edit BitfieldArray named `lut` -> must emit `hdr.lut` (whole array), NOT `hdr.lut[0]`!
        hdr.insert(
            "lut".into(),
            Value::Array(vec![
                Value::UInt(9),
                Value::UInt(2),
                Value::UInt(3),
                Value::UInt(4),
            ]),
        );
        // Edit flags via active array
        hdr.insert(
            "flags".into(),
            Value::Flags {
                raw: 1, // intentionally unchanged raw while active changed -> resolves active!
                active: vec!["ACTIVE".into(), "HIDDEN".into()],
            },
        );
        hdr.insert("note".into(), Value::String("NEW".into()));
        hdr.insert("raw_tag".into(), Value::Bytes(vec![7, 99, 9]));
        hdr.insert(
            "matrix".into(),
            Value::Array(vec![
                Value::Array(vec![Value::UInt(1), Value::UInt(2)]),
                Value::Array(vec![Value::UInt(8), Value::UInt(4)]),
            ]),
        );
        if let Value::Object(pair) = hdr.get_mut("pair").unwrap() {
            pair.insert("y".into(), Value::UInt(999));
        }
    }
    if let Value::Object(items) = root.get_mut("items").unwrap() {
        if let Value::Array(rows) = items.get_mut("rows").unwrap() {
            // Switch row 0 from potion (kind=1) to blade (kind=2)
            if let Value::Object(row0) = &mut rows[0] {
                row0.remove("heal");
                row0.insert("kind".into(), Value::UInt(2));
                row0.insert("_variant".into(), Value::String("blade".into()));
                row0.insert("atk".into(), Value::Int(-33));
            }
        }
    }
    if let Value::Object(curve) = root.get_mut("curve").unwrap() {
        if let Value::Array(lut) = curve.get_mut("lut").unwrap() {
            lut[1] = Value::UInt(250);
        }
    }
    if let Value::Object(strings) = root.get_mut("strings").unwrap() {
        if let Value::Array(entries) = strings.get_mut("entries").unwrap() {
            entries[0] = Value::String("Hello!".into());
            entries[1] = Value::String("World".into());
        }
    }

    let edits = decoded
        .value
        .diff_edits(&schema, &edited)
        .expect("diff_edits");
    assert!(edits.iter().any(|e| e.path == "hdr.lut"));
    assert!(!edits.iter().any(|e| e.path.starts_with("hdr.lut[")));
    assert!(edits.iter().any(|e| e.path == "hdr.pair.y"));
    assert!(!edits.iter().any(|e| e.path == "hdr.pair.x"));
    assert!(edits.iter().any(|e| e.path == "hdr.matrix[1][0]"));
    assert!(!edits.iter().any(|e| e.path == "hdr.matrix[1][1]"));
    assert!(!edits.iter().any(|e| e.path.starts_with("hdr.matrix[0]")));
    assert!(edits.iter().any(|e| e.path == "curve.lut[1]"));
    assert!(edits.iter().any(|e| e.path == "strings.entries[0]"));
    assert!(edits.iter().any(|e| e.path == "strings.entries[1]"));

    let patched = patch(&schema, &carrier, &edits, &NoopHooks).expect("patch from diff_edits");
    let redecoded = decode(&schema, &patched, &NoopHooks).expect("decode patched");
    let re_hdr = redecoded.value.as_object().unwrap()["hdr"]
        .as_object()
        .unwrap();
    assert_eq!(re_hdr["hp"].as_i64(), Some(42));
    assert_eq!(re_hdr["flags"].as_u64(), Some(0b101));
    assert_eq!(re_hdr["note"].as_str(), Some("NEW"));
    assert_eq!(re_hdr["raw_tag"], Value::Bytes(vec![7, 99, 9]));
    assert_eq!(re_hdr["pair"].as_object().unwrap()["y"].as_u64(), Some(999));
    assert_eq!(re_hdr["pair"].as_object().unwrap()["x"].as_u64(), Some(10));
    assert_eq!(
        re_hdr["lut"].as_array().unwrap(),
        &[
            Value::UInt(9),
            Value::UInt(2),
            Value::UInt(3),
            Value::UInt(4)
        ]
    );
    let re_rows = redecoded.value.as_object().unwrap()["items"]
        .as_object()
        .unwrap()["rows"]
        .as_array()
        .unwrap();
    assert_eq!(
        re_rows[0].as_object().unwrap()["_variant"].as_str(),
        Some("blade")
    );
    assert_eq!(re_rows[0].as_object().unwrap()["atk"].as_i64(), Some(-33));
    assert_eq!(
        redecoded.value.as_object().unwrap()["curve"]
            .as_object()
            .unwrap()["lut"]
            .as_array()
            .unwrap()[1]
            .as_u64(),
        Some(250)
    );
    let re_strings = redecoded.value.as_object().unwrap()["strings"]
        .as_object()
        .unwrap()["entries"]
        .as_array()
        .unwrap();
    assert_eq!(re_strings[0].as_str(), Some("Hello!"));
    assert_eq!(re_strings[1].as_str(), Some("World"));

    // JSON round-trip test under `json` feature.
    #[cfg(feature = "json")]
    {
        let orig_json = decoded.value.to_json();
        // Unmodified JSON round-trip emits zero edits (even with Int vs UInt and Bytes vs Array!).
        let no_edits = decoded
            .value
            .diff_json_edits(&schema, &orig_json)
            .expect("json unmodified diff");
        assert!(
            no_edits.is_empty(),
            "expected zero edits on unmodified JSON round-trip, got {no_edits:?}"
        );

        let mut mod_json = orig_json.clone();
        mod_json["hdr"]["note"] = serde_json::json!({ "raw": [0x41, 0x42], "text": null });
        // Note: setting `text: null` without changing `raw` when orig text was Some("OK") must error,
        // whereas changing `raw` AND setting `text: null` selects raw bytes!
        mod_json["hdr"]["flags"] = serde_json::json!({ "raw": 0b110 });
        mod_json["hdr"]["raw_tag"] = serde_json::json!({ "bytes": [1, 2, 3] });
        let json_edits = decoded
            .value
            .diff_json_edits(&schema, &mod_json)
            .expect("diff_json_edits");
        let patched_json =
            patch(&schema, &carrier, &json_edits, &NoopHooks).expect("patch from diff_json_edits");
        let redec_json = decode(&schema, &patched_json, &NoopHooks).expect("decode json patched");
        let j_hdr = redec_json.value.as_object().unwrap()["hdr"]
            .as_object()
            .unwrap();
        assert_eq!(j_hdr["note"].as_str(), Some("AB"));
        assert_eq!(j_hdr["flags"].as_u64(), Some(0b110));
        assert_eq!(j_hdr["raw_tag"], Value::Bytes(vec![1, 2, 3]));
    }

    // Error checks: unknown field & conflicting bitflags & read-only _variant.
    let mut bad_unknown = Value::Object(BTreeMap::new());
    if let Value::Object(m) = &mut bad_unknown {
        let mut h = BTreeMap::new();
        h.insert("nonexistent".into(), Value::UInt(1));
        m.insert("hdr".into(), Value::Object(h));
    }
    assert!(matches!(
        decoded.value.diff_edits(&schema, &bad_unknown),
        Err(SchemaError::EditFailed { .. })
    ));

    let mut bad_flags = Value::Object(BTreeMap::new());
    if let Value::Object(m) = &mut bad_flags {
        let mut h = BTreeMap::new();
        let mut fobj = BTreeMap::new();
        fobj.insert("raw".into(), Value::UInt(2));
        fobj.insert(
            "active".into(),
            Value::Array(vec![
                Value::String("ACTIVE".into()),
                Value::String("HIDDEN".into()),
            ]),
        );
        h.insert("flags".into(), Value::Object(fobj));
        m.insert("hdr".into(), Value::Object(h));
    }
    assert!(matches!(
        decoded.value.diff_edits(&schema, &bad_flags),
        Err(SchemaError::EditFailed { .. })
    ));
}

#[test]
fn value_diff_edits_pointer_table_fixed_struct_and_counted_records() {
    let schema = SchemaDoc::new(
        "synthetic.diff_edits_ptr_counted",
        Endian::Little,
        BodySpec::PointerTable {
            index: PointerIndexSpec {
                table_offset: 0,
                count: CountSpec::Fixed { count: 2 },
                entry_stride: 2,
                pointer_offset: 0,
                pointer_width: ScalarWidth::U16,
                endian: None,
                encoding: PointerEncoding::FileRelative,
                null_value: Some(0),
                alignment: 1,
            },
            target: TargetPayloadSpec::CountedRecords {
                count_width: ScalarWidth::U8,
                endian: None,
                record_stride: 3,
                fields: vec![
                    FieldSpec::new("id", 0, FieldType::U8),
                    FieldSpec::new("power", 1, FieldType::U16),
                ],
            },
            write_policy: RelayoutPolicy::InPlace,
        },
    );

    // Table: entry 0 -> offset 4, entry 1 -> NULL (0)
    // Offset 4: count = 2, rec0 = (10, 100), rec1 = (20, 200)
    let mut blob = Vec::new();
    blob.extend_from_slice(&4u16.to_le_bytes());
    blob.extend_from_slice(&0u16.to_le_bytes());
    blob.push(2);
    blob.push(10);
    blob.extend_from_slice(&100u16.to_le_bytes());
    blob.push(20);
    blob.extend_from_slice(&200u16.to_le_bytes());

    let decoded = decode(&schema, &blob, &NoopHooks).expect("decode counted records");
    let mut edited = decoded.value.clone();
    if let Value::Object(root) = &mut edited {
        if let Value::Array(entries) = root.get_mut("entries").unwrap() {
            if let Value::Object(e0) = &mut entries[0] {
                if let Value::Array(recs) = e0.get_mut("records").unwrap() {
                    if let Value::Object(rec1) = &mut recs[1] {
                        rec1.insert("power".into(), Value::UInt(777));
                    }
                }
            }
        }
    }

    let edits = decoded.value.diff_edits(&schema, &edited).unwrap();
    assert_eq!(
        edits,
        vec![FieldEdit::new(
            "entries[0].records[1].power",
            Value::UInt(777)
        )]
    );
    let patched = patch(&schema, &blob, &edits, &NoopHooks).unwrap();
    let redecoded = decode(&schema, &patched, &NoopHooks).unwrap();
    assert_eq!(redecoded.value, edited);

    // Mutating read-only `count` fails.
    let mut bad_count = decoded.value.clone();
    if let Value::Object(root) = &mut bad_count {
        if let Value::Array(entries) = root.get_mut("entries").unwrap() {
            if let Value::Object(e0) = &mut entries[0] {
                e0.insert("count".into(), Value::UInt(9));
            }
        }
    }
    assert!(matches!(
        decoded.value.diff_edits(&schema, &bad_count),
        Err(SchemaError::EditFailed { .. })
    ));
}

#[test]
fn non_blank_empty_blank_bytes_and_checksum_condition_propagate_invalid_schema() {
    // 1. Direct GuardSpec::NonBlank with empty blank_bytes -> InvalidSchema
    let mut bad_guard_schema = SchemaDoc::new(
        "synthetic.non_blank_empty",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("a", 0, FieldType::U8)],
        },
    );
    bad_guard_schema.outer_guards.push(GuardSpec::NonBlank {
        range: ByteRange { start: 0, end: 4 },
        blank_bytes: vec![],
    });
    assert!(matches!(
        decode(&bad_guard_schema, &[1, 2, 3, 4], &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));

    // 2. ChecksumSpec::condition with InvalidSchema propagates across decode(), verify(), and patch()
    let mut bad_cond_schema = SchemaDoc::new(
        "synthetic.checksum_cond_invalid",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new("a", 0, FieldType::U8)],
        },
    );
    bad_cond_schema.checksums.push(ChecksumSpec {
        name: "csum".into(),
        algorithm: ChecksumAlgorithm::Sum8,
        covered_ranges: vec![ByteRange { start: 0, end: 3 }],
        stored_offset: 3,
        stored_width: 1,
        endian: None,
        zero_stored_field: false,
        seed: None,
        xor_out: None,
        condition: Some(GuardSpec::NonBlank {
            range: ByteRange { start: 0, end: 3 },
            blank_bytes: vec![],
        }),
    });
    let blob = [1u8, 2, 3, 6];
    assert!(matches!(
        decode(&bad_cond_schema, &blob, &NoopHooks),
        Err(SchemaError::InvalidSchema(_))
    ));
    let report = verify(&bad_cond_schema, &blob, &NoopHooks);
    assert!(!report.ok);
    assert!(report.issues.iter().any(|i| i.category == "checksum"));
    assert!(matches!(
        patch(
            &bad_cond_schema,
            &blob,
            &[FieldEdit::new("a", Value::UInt(9))],
            &NoopHooks
        ),
        Err(SchemaError::InvalidSchema(_))
    ));
}

#[test]
fn diff_edits_nested_array_of_arrays_of_structs_preserves_sparse_and_untouched_pointer() {
    let cell_struct = FieldType::Struct {
        size: Some(8),
        fields: vec![
            FieldSpec::new("val", 0, FieldType::U16),
            FieldSpec::new(
                "ptr",
                4,
                FieldType::Pointer {
                    width: ScalarWidth::U32,
                    encoding: PointerEncoding::FileRelative,
                    null_value: Some(0),
                    target: Box::new(TargetPayloadSpec::RawBytes { len: Some(2) }),
                },
            ),
        ],
    };
    let row_array = FieldType::Array {
        elem: Box::new(cell_struct),
        count: 2,
        stride: Some(8),
    };
    let schema = SchemaDoc::new(
        "synthetic.nested_grid_sparse",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![FieldSpec::new(
                "grid",
                0,
                FieldType::Array {
                    elem: Box::new(row_array),
                    count: 2,
                    stride: Some(16),
                },
            )],
        },
    );
    // 32-byte grid + 2-byte pointer target at offset 32 + untouched gap bytes at offsets 2..4, 10..12, etc.
    let mut blob = vec![0xAAu8; 36];
    // grid[0][0]: val=10, ptr=32
    blob[0..2].copy_from_slice(&10u16.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    // grid[0][1]: val=20, ptr=0 (null)
    blob[8..10].copy_from_slice(&20u16.to_le_bytes());
    blob[12..16].copy_from_slice(&0u32.to_le_bytes());
    // grid[1][0]: val=30, ptr=32
    blob[16..18].copy_from_slice(&30u16.to_le_bytes());
    blob[20..24].copy_from_slice(&32u32.to_le_bytes());
    // grid[1][1]: val=40, ptr=0 (null)
    blob[24..26].copy_from_slice(&40u16.to_le_bytes());
    blob[28..32].copy_from_slice(&0u32.to_le_bytes());
    // target at 32: 0x1234
    blob[32..34].copy_from_slice(&0x1234u16.to_le_bytes());

    let decoded = decode(&schema, &blob, &NoopHooks).expect("decode nested grid");
    let mut edited = decoded.value.clone();
    if let Value::Object(root) = &mut edited {
        if let Value::Array(rows) = root.get_mut("grid").unwrap() {
            if let Value::Array(row1) = &mut rows[1] {
                if let Value::Object(cell10) = &mut row1[0] {
                    cell10.insert("val".into(), Value::UInt(999));
                }
            }
        }
    }
    let edits = decoded
        .value
        .diff_edits(&schema, &edited)
        .expect("diff_edits nested array");
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0].path, "grid[1][0].val");
    assert_eq!(edits[0].value, Value::UInt(999));

    let patched = patch(&schema, &blob, &edits, &NoopHooks).expect("patch nested grid");
    assert_eq!(u16::from_le_bytes([patched[16], patched[17]]), 999);
    // Untouched padding/gap bytes and pointers preserved
    assert_eq!(patched[2..4], [0xAA, 0xAA]);
    assert_eq!(patched[18..20], [0xAA, 0xAA]);
    assert_eq!(patched[32..34], 0x1234u16.to_le_bytes());
}

#[test]
fn diff_edits_text_entry_conflict_and_flags_preserve_unnamed_bits() {
    let mut flag_map = BTreeMap::new();
    flag_map.insert(0u8, "poison".into());
    flag_map.insert(2u8, "haste".into());

    let schema = SchemaDoc::new(
        "synthetic.text_flags_hardening",
        Endian::Little,
        BodySpec::SparseFields {
            fields: vec![
                FieldSpec::new(
                    "label",
                    0,
                    FieldType::TerminatedString {
                        encoding: TextEncoding::Ascii,
                        terminator: vec![0],
                        max_len: 4,
                        on_error: TextErrorPolicy::Strict,
                    },
                ),
                FieldSpec::new(
                    "status",
                    4,
                    FieldType::Bitflags {
                        width: ScalarWidth::U8,
                        flags: flag_map,
                    },
                ),
            ],
        },
    );
    // label = "AB\0\0", status = 0x81 (bit 0 = poison, bit 7 = unnamed)
    let blob = [b'A', b'B', 0, 0, 0x81];
    let decoded = decode(&schema, &blob, &NoopHooks).expect("decode");

    // 1. Conflicting simultaneous non-null text + raw edit in Value::TextEntry rejected
    let mut conflict_te = decoded.value.clone();
    if let Value::Object(m) = &mut conflict_te {
        m.insert(
            "label".into(),
            Value::TextEntry {
                raw: vec![b'X', b'Y', 0, 0],
                text: Some("CD".into()),
            },
        );
    }
    assert!(matches!(
        decoded.value.diff_edits(&schema, &conflict_te),
        Err(SchemaError::EditFailed { .. })
    ));

    // 2. Conflicting simultaneous non-null text + raw edit in Value::Object rejected
    let mut conflict_obj = decoded.value.clone();
    if let Value::Object(m) = &mut conflict_obj {
        let mut obj = BTreeMap::new();
        obj.insert("text".into(), Value::String("CD".into()));
        obj.insert("raw".into(), Value::Bytes(vec![b'X', b'Y', 0, 0]));
        m.insert("label".into(), Value::Object(obj));
    }
    assert!(matches!(
        decoded.value.diff_edits(&schema, &conflict_obj),
        Err(SchemaError::EditFailed { .. })
    ));

    // 3. Clearing text to null while modifying raw is still allowed
    let mut clear_text = decoded.value.clone();
    if let Value::Object(m) = &mut clear_text {
        let mut obj = BTreeMap::new();
        obj.insert("text".into(), Value::Null);
        obj.insert("raw".into(), Value::Bytes(vec![b'Z', 0, 0, 0]));
        m.insert("label".into(), Value::Object(obj));
    }
    let clear_edits = decoded
        .value
        .diff_edits(&schema, &clear_text)
        .expect("null text + new raw");
    assert_eq!(clear_edits.len(), 1);
    assert_eq!(clear_edits[0].value, Value::Bytes(vec![b'Z', 0, 0, 0]));

    // 4. Editing `active` in Value::Flags preserves unnamed bit 7 (0x80 | 0x04 = 0x84)
    let mut edit_flags = decoded.value.clone();
    if let Value::Object(m) = &mut edit_flags {
        m.insert(
            "status".into(),
            Value::Flags {
                raw: 0x81,
                active: vec!["haste".into()],
            },
        );
    }
    let flag_edits = decoded
        .value
        .diff_edits(&schema, &edit_flags)
        .expect("preserve unnamed bits in Flags");
    assert_eq!(flag_edits.len(), 1);
    assert_eq!(flag_edits[0].value, Value::UInt(0x84));

    // 5. Editing `active` in Value::Object preserves unnamed bit 7
    let mut edit_flags_obj = decoded.value.clone();
    if let Value::Object(m) = &mut edit_flags_obj {
        let mut obj = BTreeMap::new();
        obj.insert("raw".into(), Value::UInt(0x81));
        obj.insert(
            "active".into(),
            Value::Array(vec![Value::String("haste".into())]),
        );
        m.insert("status".into(), Value::Object(obj));
    }
    let flag_obj_edits = decoded
        .value
        .diff_edits(&schema, &edit_flags_obj)
        .expect("preserve unnamed bits in Object");
    assert_eq!(flag_obj_edits.len(), 1);
    assert_eq!(flag_obj_edits[0].value, Value::UInt(0x84));

    // 6. Editing via Value::Array preserves unnamed bit 7
    let mut edit_flags_arr = decoded.value.clone();
    if let Value::Object(m) = &mut edit_flags_arr {
        m.insert(
            "status".into(),
            Value::Array(vec![Value::String("haste".into())]),
        );
    }
    let flag_arr_edits = decoded
        .value
        .diff_edits(&schema, &edit_flags_arr)
        .expect("preserve unnamed bits in Array");
    assert_eq!(flag_arr_edits.len(), 1);
    assert_eq!(flag_arr_edits[0].value, Value::UInt(0x84));
}

#[test]
fn container_diff_edits_depth_guard_and_value_equivalence() {
    let container_schema = SchemaDoc::new(
        "synthetic.container_equiv",
        Endian::Little,
        BodySpec::Container {
            directory: DirectorySpec {
                table_offset: 0,
                stride: 8,
                count: CountSpec::Fixed { count: 0 },
                offset_field: DirectoryIntField {
                    offset: 0,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                size_field: DirectoryIntField {
                    offset: 4,
                    width: ScalarWidth::U32,
                    endian: None,
                },
                raw_size_field: None,
                name_field: None,
                pointer_encoding: PointerEncoding::FileRelative,
            },
            codec_column: None,
            child_schema: None,
        },
    );

    // 1. Deeply nested Value::Array triggers InvalidSchema depth guard instead of stack overflow
    let mut deep_a = Value::Null;
    let mut deep_b = Value::Null;
    for _ in 0..100 {
        deep_a = Value::Array(vec![deep_a]);
        deep_b = Value::Array(vec![deep_b]);
    }
    assert!(matches!(
        deep_a.diff_edits(&container_schema, &deep_b),
        Err(SchemaError::InvalidSchema(_))
    ));

    // 2. Container equivalence handles TextEntry, Flags (direct & Object form), and Float vs Int/UInt
    let mut orig_map = BTreeMap::new();
    orig_map.insert(
        "te".into(),
        Value::TextEntry {
            raw: vec![0x41, 0x00],
            text: Some("A".into()),
        },
    );
    orig_map.insert(
        "fl".into(),
        Value::Flags {
            raw: 5,
            active: vec!["a".into(), "c".into()],
        },
    );
    orig_map.insert("f_pos".into(), Value::Float(42.0));
    orig_map.insert("f_neg".into(), Value::Float(-7.0));
    let orig = Value::Object(orig_map);

    // Direct Value equality
    assert!(orig
        .diff_edits(&container_schema, &orig)
        .unwrap()
        .is_empty());

    // JSON-decoded Object equivalent form
    let mut te_obj = BTreeMap::new();
    te_obj.insert(
        "raw".into(),
        Value::Array(vec![Value::UInt(0x41), Value::UInt(0x00)]),
    );
    te_obj.insert("text".into(), Value::String("A".into()));
    let mut fl_obj = BTreeMap::new();
    fl_obj.insert("raw".into(), Value::UInt(5));
    fl_obj.insert(
        "active".into(),
        Value::Array(vec![Value::String("a".into()), Value::String("c".into())]),
    );
    let mut target_map = BTreeMap::new();
    target_map.insert("te".into(), Value::Object(te_obj));
    target_map.insert("fl".into(), Value::Object(fl_obj));
    target_map.insert("f_pos".into(), Value::UInt(42));
    target_map.insert("f_neg".into(), Value::Int(-7));
    let target = Value::Object(target_map);

    assert!(orig
        .diff_edits(&container_schema, &target)
        .unwrap()
        .is_empty());

    // Non-equivalent float vs int is rejected
    let mut bad_target = target.clone();
    if let Value::Object(m) = &mut bad_target {
        m.insert("f_pos".into(), Value::UInt(43));
    }
    assert!(matches!(
        orig.diff_edits(&container_schema, &bad_target),
        Err(SchemaError::EditFailed { .. })
    ));
}
