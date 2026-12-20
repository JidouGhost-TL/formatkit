//! Configured table row descriptions and declarative directory specs without owner grammar policy.
//!
//! Prefer [`FixedRecordTableSpec`] (`iter`, `iter_with`, `parse`, `parse_with`, `pack`),
//! [`CountedOffsetArraySpec`] (`parse`, `parse_with`, `pack`), [`CountedSizeArraySpec`],
//! and [`SoaTableSpec`] for declarative directories, alongside specialized aligned-size,
//! counted-boundary, first-word, offset-length, positive-size, and terminal-offset
//! table helpers.

mod aligned_sizes;
mod counted_boundaries;
mod counted_offset_array;
mod counted_size_array;
mod counted_u16_boundaries;
mod first_word_offsets;
mod fixed_record_table;
mod fixed_stride_offset;
mod offset_length;
mod positive_sizes;
mod soa_table;
mod terminal_offsets;
mod var_name_dir;

pub use aligned_sizes::{
    AlignedSizeChain, AlignedSizeCursor, AlignedSizeExtent, DerivedAlignedSizes,
};
pub use counted_boundaries::{CountedBoundaryTable, ValidatedCountedBoundaries};
pub use counted_offset_array::{
    pack_counted_offset_array, CountedOffsetArraySpec, OffsetOrderPolicy, OffsetSpan,
};
pub use counted_size_array::CountedSizeArraySpec;
pub use counted_u16_boundaries::{CountedU16BoundaryTable, ValidatedCountedU16Boundaries};
pub use first_word_offsets::FirstWordOffsetTable;
pub use fixed_record_table::{
    pack_fixed_record_table, pack_fixed_record_table_with_post_table, FixedRecordEntry,
    FixedRecordInput, FixedRecordTableIter, FixedRecordTableResult, FixedRecordTableSpec,
    FixedRecordView, NameEncoding, NameFieldSpec, NamePoolFormat, NamePoolSpec, RowFieldPredicate,
    SizeMode, TableParseOptions, TableTermination,
};
pub use fixed_stride_offset::{FixedStrideOffsetTable, TableSizeMode};
pub use offset_length::{OffsetLengthRow, OffsetLengthRows};
pub use positive_sizes::{
    PositiveSizeExtent, PositiveSizeList, SizeAlignment, ValidatedPositiveSizes,
};
pub use soa_table::SoaTableSpec;
pub use terminal_offsets::{TerminalOffsetTable, ValidatedTerminalOffsets};
pub use var_name_dir::{
    iter_var_name_dir, parse_var_name_dir, VarNameDirEntry, VarNameDirIter, VarNameDirSpec,
    VarNameEncoding, VarNameEntryOrder,
};
