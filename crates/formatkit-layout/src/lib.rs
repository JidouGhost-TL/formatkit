//! Configured, reusable descriptions of binary fields, declarative table/chunk/marker
//! specifications, symmetric writers, charmaps, offset-graph rewrites, and checked
//! layout ranges over resident byte slices.
//!
//! `formatkit-layout` describes repeatable relationships among resident bytes:
//! - [`spec`] — shared [`IntFieldSpec`], [`OffsetBase`], [`PackPolicy`], and [`LayoutError`]
//! - [`tables`] — declarative [`FixedRecordTableSpec`], [`CountedOffsetArraySpec`],
//!   [`CountedSizeArraySpec`], and [`SoaTableSpec`] (with zero-allocation iterators,
//!   metadata-only carrier validation, and symmetric `pack` writers), plus specialized
//!   offset/boundary/size tables
//! - [`chunks`] and [`marker_scan`] — declarative [`ChunkStreamSpec`] and
//!   [`MarkerScanStreamSpec`] scanners and symmetric packers
//! - [`offset_graph`] — [`ClaimedReader`] and [`PlacementCanvas`] for exact rewrites
//! - [`field`], [`records`], [`ranges`], [`iff`], [`text`], and [`edit`] (including [`EditPlan`])
//!
//! Raw checked reads, numeric decoding, and source coordinates remain in
//! [`formatkit_core`]; format identity, semantic validation, limits, diagnostics,
//! and capabilities remain with each format owner.
//!
//! The API deliberately contains only concrete field descriptors and checked
//! layout relationships. It is not a runtime schema language and performs no
//! source I/O.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

/// `alloc` types the `std` prelude would otherwise supply, so module code reads
/// the same with and without the `std` feature.
#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

/// Header-inclusive and payload-sized tagged or tagless chunk spans and streams.
pub mod chunks;
/// Checked in-place patching, same-size splicing, and batched [`EditPlan`]s on resident byte slices.
pub mod edit;
/// Typed scalar, array, and fixed-byte field descriptors.
pub mod field;
/// Aligned free-space scanning over resident binary images.
pub mod free_space;
/// Generic IFF `FORM` and RIFF container chunk parsing and packing.
pub mod iff;
/// Aligned magic-marker delimited stream scanning and packing.
pub mod marker_scan;
/// Claimed-byte reading and conflict-checked placement for exact rewrites of offset-linked regions.
#[doc(alias = "pointer graph")]
#[doc(alias = "claimed bytes")]
#[doc(alias = "exact write")]
pub mod offset_graph;
/// Extent tiling, ordered-run audits, and successor-range derivation.
pub mod ranges;
/// Fixed-stride record views with checked bounds.
pub mod records;
/// String-pool offset relocation and alias-preserving pointer-target rewrites.
pub mod relocate;
/// Exact stored-slot archive reconstruction planner.
pub mod slot_repack;
/// Shared declarative field, offset-base, pack-policy, and error types for layout specs.
pub mod spec;
/// Offset tables, boundary tables, size arrays, SoA tables, and aligned-size chains.
pub mod tables;
/// Fixed-width byte strings, hex formatting, and compiled multi-byte charmaps.
pub mod text;

pub use chunks::{
    iter_chunk_stream, pack_chunk_stream, parse_chunk_stream, parse_chunk_stream_with_extent,
    read_header_inclusive_chunk, read_payload_chunk, ChunkAlignmentBase, ChunkEntry, ChunkInput,
    ChunkSizeMode, ChunkStreamIter, ChunkStreamResult, ChunkStreamSpec, ChunkView,
    InclusiveChunkSpan, PayloadChunkSpan,
};
pub use edit::{patch_bytes, patched_bytes, same_size_splice, EditPlan};
pub use field::{
    BytesField, F32ArrayField, F32Field, F64Field, I16ArrayField, I16Field, I32ArrayField,
    I32Field, I64Field, I8Field, ScaledU32Field, U16ArrayField, U16Field, U32ArrayField, U32Field,
    U64Field, U8Field,
};
pub use free_space::{
    find_free_space, find_free_space_candidates, find_free_space_prefer_ff, FreeSpaceQuery,
};
pub use iff::{
    pack_iff_form, pack_iff_form_with_options, pack_iff_list, pack_riff_form,
    pack_riff_form_with_options, pack_riff_form_with_size_mode, pack_riff_list, parse_iff_form,
    parse_iff_form_with_options, parse_iff_tree, parse_riff_form, parse_riff_form_with_options,
    parse_riff_tree, IffChunk, IffForm, IffPackChunk, IffPackOptions, IffTreeNode, IffTreeOptions,
    RiffParseOptions, RiffSizeMode, IFF_CAT_MAGIC, IFF_FORM_MAGIC, IFF_LIST_MAGIC, IFF_PROP_MAGIC,
    RIFF_MAGIC,
};
pub use marker_scan::{
    iter_marker_scan_stream, pack_marker_scan_stream, parse_marker_scan_stream, MarkerScanIter,
    MarkerScanStreamSpec,
};
pub use offset_graph::{
    checked_element, checked_offset, ClaimedReader, OverlapPolicy, PlacementCanvas, UnclaimedGap,
};
pub use ranges::{
    audit_exact_tiling, audit_ordered_contiguous_run, audit_ordered_non_overlapping,
    checked_align_up_u64, child_run, nondecreasing_successor_ranges, strict_successor_ranges,
};
pub use records::{FixedRecords, RuntimeFixedRecords};
pub use relocate::{
    plan_pointer_rewrites, plan_string_pool_relocation, PointerRef, PointerRewriteConfig,
    PointerRewritePlan, PointerTarget, PointerUpdate, RelocatedEntry, RelocatedPool, SlotOverride,
    StringPoolEntry, StringPoolRelocator, StringPoolUpdate,
};
pub use slot_repack::{
    plan_slot_repack, PlannedSlot, SlotPlacementPolicy, SlotRepackConfig, SlotRepackPlan,
    SlotUpdate, StoredSlot,
};
pub use spec::{
    decode_packed_bcd, encode_packed_bcd, FixedPointSpec, IntFieldSpec, IntWidth, LayoutError,
    OffsetBase, PackPolicy,
};
pub use tables::{
    iter_var_name_dir, pack_counted_offset_array, pack_fixed_record_table,
    pack_fixed_record_table_with_post_table, parse_var_name_dir, AlignedSizeChain,
    AlignedSizeCursor, AlignedSizeExtent, CountedBoundaryTable, CountedOffsetArraySpec,
    CountedSizeArraySpec, CountedU16BoundaryTable, DerivedAlignedSizes, FirstWordOffsetTable,
    FixedRecordEntry, FixedRecordInput, FixedRecordTableIter, FixedRecordTableResult,
    FixedRecordTableSpec, FixedRecordView, FixedStrideOffsetTable, NameEncoding, NameFieldSpec,
    NamePoolFormat, NamePoolSpec, OffsetLengthRow, OffsetLengthRows, OffsetOrderPolicy, OffsetSpan,
    PositiveSizeExtent, PositiveSizeList, RowFieldPredicate, SizeAlignment, SizeMode, SoaTableSpec,
    TableParseOptions, TableSizeMode, TableTermination, TerminalOffsetTable,
    ValidatedCountedBoundaries, ValidatedCountedU16Boundaries, ValidatedPositiveSizes,
    ValidatedTerminalOffsets, VarNameDirEntry, VarNameDirIter, VarNameDirSpec, VarNameEncoding,
    VarNameEntryOrder,
};
pub use text::string_bank;
pub use text::wrap;
pub use text::{
    format_hex_bytes, pack_aligned_string_bank, parse_aligned_string_bank, parse_hex_bytes,
    parse_hex_bytes_with_options, splice_terminated_records, split_terminated_records,
    wrap_text_to_width, AlignedStringBankSpec, Charmap, CharmapControl, CharmapDecoded,
    CharmapEntry, CharmapLimits, CharmapToken, FixedByteStringField, GlyphAdvance, HexParseOptions,
    SplicedRecordSpan, SplicedStringBank, StringBankEncoding, StringBankEntry, StringBankLayout,
    StringBankResult, StringBankTermination, StringPool, StringRecordPad, StringRecordPatch,
    StringSpliceMode, TerminatedRecord, WrapOptions, DEFAULT_MAX_HEX_BYTES,
};
