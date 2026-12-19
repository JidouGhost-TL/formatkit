//! Checked binary data primitives, bounded sources, work budgets, and shared value types.
//!
//! # Key areas
//! - **Checked I/O & cursors**: [`Reader`], [`Writer`], byte-offset helpers (`u16_at`, `u32_at`, …),
//!   bit cursors ([`LsbBitCursor`], [`MsbBitCursor`]), and interleaved bit readers/writers.
//! - **Sources & namespaces**: [`RangeSource`], [`SourceBindings`], [`IndexedNamespace`],
//!   [`WorkBudget`], [`ResidentReservation`], and [`copy_source_range`].
//! - **Modules**:
//!   - [`audio`]: shared [`Pcm`] audio buffers
//!   - [`bcd`]: binary-coded decimal conversion
//!   - [`checksum`]: CRC-16, CRC-32, Adler-32, and configurable fold checksums
//!   - [`math`]: fixed-point 3-D transform arithmetic
//!   - [`padding`]: uniform padding classification and trailing-padding detection
//!   - [`pointer_table`]: contiguous aligned 32-bit pointer-table scanning
//!   - [`text`]: fixed, prefixed, and NUL-terminated strings (plus optional Shift-JIS via `shift-jis`)
//!   - [`topology`]: allocation-free triangle strip and fan iterators

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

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

/// Hash collections with `std`; ordered `alloc` collections without it, so the
/// crate needs no hashing dependency. Iteration order is never relied upon.
#[allow(unused_imports)]
mod collections {
    #[cfg(not(feature = "std"))]
    pub(crate) use alloc::collections::{
        btree_map as hash_map, BTreeMap as HashMap, BTreeSet as HashSet,
    };
    #[cfg(feature = "std")]
    pub(crate) use std::collections::{hash_map, HashMap, HashSet};

    /// `HashMap::with_capacity`, or an empty ordered map without `std`.
    #[cfg(feature = "std")]
    #[allow(dead_code)]
    pub(crate) fn map_with_capacity<K, V>(capacity: usize) -> HashMap<K, V> {
        HashMap::with_capacity(capacity)
    }

    #[cfg(not(feature = "std"))]
    #[allow(dead_code)]
    pub(crate) fn map_with_capacity<K, V>(_capacity: usize) -> HashMap<K, V> {
        HashMap::new()
    }

    /// `HashSet::with_capacity`, or an empty ordered set without `std`.
    #[cfg(feature = "std")]
    #[allow(dead_code)]
    pub(crate) fn set_with_capacity<T>(capacity: usize) -> HashSet<T> {
        HashSet::with_capacity(capacity)
    }

    #[cfg(not(feature = "std"))]
    #[allow(dead_code)]
    pub(crate) fn set_with_capacity<T>(_capacity: usize) -> HashSet<T> {
        HashSet::new()
    }
}

mod atomic_u64;

mod error;
pub use error::{Error, ErrorContext, Result, ResultExt};

mod reader;
pub use reader::Reader;

mod bytes;
pub use bytes::{
    bytes_at, bytes_at_mut, checked_align_up, checked_align_up_multiple, i16_at, i16_at_endian,
    i32_at, i32_at_endian, i64_at, i64_at_endian, i8_at, monotone_bounded, u16_at, u16_at_endian,
    u32_at, u32_at_endian, u64_at, u64_at_endian, u8_at, uint_be_at, uint_le_at, write_uint_be_at,
    write_uint_le_at, zero_tail_lt, Endian,
};

mod bits;
pub use bits::{Bit, BitRange, BitValueTooWide};

mod bit_cursor;
pub use bit_cursor::{
    bit_table_byte_len, pack_lsb_bit_table, pack_lsb_bit_table_into, pack_msb_bit_table,
    pack_msb_bit_table_into, unpack_lsb_bit_table, unpack_lsb_bit_table_into, unpack_msb_bit_table,
    unpack_msb_bit_table_into, BitOrder, EliasPolarity, LsbBitCursor, LsbBitWriter, MsbBitCursor,
    MsbBitWriter, WordBitReader, WordBitWidth, WordBitWriter,
};

mod interleaved_bits;
pub use interleaved_bits::{
    InterleavedBitReader, InterleavedBitWriter, InterleavedWordReader, InterleavedWordWidth,
    InterleavedWordWriter, LsbInterleavedBitReader, LsbInterleavedBitWriter,
    MsbInterleavedBitReader, MsbInterleavedBitWriter, RefillPolicy,
};

mod scalar;
pub use scalar::{NotZeroOne, ZeroOne};

mod writer;
pub use writer::Writer;

mod format;
pub use format::Format;

mod image;
pub use image::Image;

mod extent;
pub use extent::{audit_extent, Extent, ExtentAudit, ExtentStatus};

mod work_budget;
pub use work_budget::{
    CancellationToken, DepthScope, ResidentReservation, RetainedResidentPermit, WorkBudget,
    WorkLimits, WorkResource, WorkScope, WorkUsage,
};

mod resident_buffer;
#[cfg(feature = "std")]
mod source_copy;
pub use resident_buffer::ResidentBuffer;
#[cfg(feature = "std")]
pub use source_copy::{copy_source_range, SourceCopyError};

mod source_metadata;
pub use source_metadata::{SourceMetadataReader, SourceMetadataWindow};

mod range_source;
#[cfg(feature = "std")]
pub use range_source::FileRangeSource;
#[allow(deprecated)]
pub use range_source::ReadBudget;
pub use range_source::{
    read_exact_at, read_shared_exact_at, validate_exact_read_length, ArchiveMemberRangeSource,
    CompositeRangeSource, CompositeSegment, CoordinateMappingDescription,
    CoordinateSpaceDescription, ExactReadLengthMismatch, ExactReadLengthMismatchKind,
    ExactReadRoute, MappingPrecision, MaterializationPolicy, MaterializedContent,
    MemoryRangeSource, ObjectPackRangeSource, RangeSource, RevalidatedExactSliceErrorPolicy,
    RevalidatedExactSliceSource, SharedBytes, SliceRangeSource, SourceRange, StridedRangeSource,
    TransformedRangeSource,
};

#[cfg(feature = "std")]
#[doc(hidden)]
mod range_source_test_double;
#[cfg(feature = "std")]
#[doc(hidden)]
pub use range_source_test_double::{InjectedError, RangeSourceTestDouble, ReadFault};

mod namespace;
mod source_bindings;
pub use source_bindings::{SourceBindings, SourceHandle, SourceViewHandle};

pub use namespace::{
    ContextualMemberNamespace, IndexedNamespace, MemberAccessMode, MemberContentSource,
    MemberLayout, MemberSemanticView, MemberTransform, MountedMember, MountedMembers,
    NamespaceEntry, NamespaceTraversalContext, StoredRangeNamespace, StoredRangeNamespaceLimits,
    StoredRangeRevalidation, TransformKind, TransformRecipe,
};

mod transformed_member;
pub use transformed_member::{materialize_transformed_member, TransformMaterialization};

/// Fixed, prefixed, and NUL-terminated string helpers (plus optional Shift-JIS tables).
pub mod text;
pub use text::{
    decode_utf16_be, decode_utf16_le, encode_utf16_be, encode_utf16_le, fixed_field,
    nul_terminated, nul_terminated_len, nul_terminated_utf16_be, nul_terminated_utf16_le,
    u16_be_prefixed, u16_le_prefixed, u8_prefixed, write_nul_or_full, write_nul_padded,
    write_nul_terminated, write_nul_terminated_utf16_be, write_nul_terminated_utf16_le,
    write_u16_be_prefixed, write_u16_le_prefixed, write_u8_prefixed,
};

mod bounded_cstr;
pub use bounded_cstr::{
    apply_bounded_cstr_patches, verify_input_sha256, BoundedCstrApplied, BoundedCstrPatch,
    BoundedCstrReport,
};

/// Shared PCM audio buffers.
pub mod audio;
pub use audio::Pcm;

mod bit_rows;
pub use bit_rows::MsbFirst1bppRows;

/// Binary-coded decimal (BCD) byte conversions.
pub mod bcd;
pub use bcd::{bcd_to_u8, u8_to_bcd};

/// Incremental CRC-8, CRC-16, CRC-32, Adler-32, Fletcher, one's-complement, and configurable fold checksums.
pub mod checksum;
pub use checksum::{
    adler32, adler32_with_init, compute_with_segments_and_exclusions, compute_with_zeroed_range,
    crc32_iso_hdlc, crc32_mpeg2, feed_masked_segments, fletcher16, fletcher32, folded_le32,
    ones_complement_16, rfc1071_checksum, sum_bytes_u16, xor_bytes, Adler32, Crc16, Crc16Params,
    Crc32, Crc32IsoHdlc, Crc32Mpeg2, Crc32Params, Crc8, Crc8Params, DigestProvider, Fletcher16,
    Fletcher32, FoldChecksum, FoldOp, FoldTailPolicy, FoldUnit, FoldedLe32, MaskMode,
    OnesComplement16,
};

/// Scanner for contiguous and sparse aligned 32-bit pointer tables.
pub mod pointer_table;
pub use pointer_table::{
    scan_u32_pointer_tables, scan_u32_pointer_tables_with_options, PointerTable,
    SparsePointerTableOptions,
};

/// Uniform padding classification and trailing-padding detection.
pub mod padding;
pub use padding::{
    classify_padding, classify_padding_source, detect_trailing_padding, PaddingKind,
    PaddingSummary, TrailingPadding,
};

/// Fixed-point 3-D transform math (`Q12` scale).
pub mod math;
#[cfg(any(feature = "std", feature = "libm"))]
pub use math::shannon_entropy;

/// Allocation-free primitive-topology iterators (triangle strips and fans).
pub mod topology;
