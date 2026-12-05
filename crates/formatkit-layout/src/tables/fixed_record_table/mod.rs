//! Declarative fixed-stride record table specification, checked parser, and symmetric writer.
//!
//! [`FixedRecordTableSpec`] describes fixed-stride directory tables with
//! configurable integer widths (`u8`/`u16`/`u24`/`u32`/`u64`), endianness,
//! optional embedded or pooled names, offset base/unit scaling, size derivation modes,
//! row predicates, and table termination rules.

mod pack;
mod parse;
mod spec;
#[cfg(test)]
mod tests;

pub use pack::{pack_fixed_record_table, pack_fixed_record_table_with_post_table};
pub use parse::{FixedRecordTableIter, FixedRecordTableResult};
pub use spec::{
    FixedRecordEntry, FixedRecordInput, FixedRecordTableSpec, FixedRecordView, NameEncoding,
    NameFieldSpec, NamePoolFormat, NamePoolSpec, RowFieldPredicate, SizeMode, TableParseOptions,
    TableTermination,
};
