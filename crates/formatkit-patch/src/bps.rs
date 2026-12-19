//! Beat Patching System (BPS) binary patch parser, applier, and encoder.
//!
//! Specification summary:
//! - Magic header: `BPS1` (`0x42, 0x50, 0x53, 0x31`)
//! - Source file size: variable-length integer (VLI)
//! - Target file size: variable-length integer (VLI)
//! - Metadata length: variable-length integer (VLI)
//! - Metadata payload: `[u8; metadata_len]`
//! - Action commands until `output_offset == target_size`:
//!   - Command header: `((length - 1) << 2) | action_type`
//!   - Action 0 (`SourceRead`): copy `length` bytes from source at `output_offset`
//!   - Action 1 (`TargetRead`): copy `length` literal bytes from the patch stream
//!   - Action 2 (`SourceCopy`): copy `length` bytes from source at relative signed offset
//!   - Action 3 (`TargetCopy`): copy `length` bytes from target at relative signed offset
//! - Trailer (final 12 bytes, little-endian):
//!   - Source CRC-32 (ISO-HDLC)
//!   - Target CRC-32 (ISO-HDLC)
//!   - Patch CRC-32 (ISO-HDLC of all preceding patch bytes)

use crate::prelude::*;

use formatkit_core::{Crc32Params, Error, Reader, Result};

use crate::vli::{decode_vli, encode_vli};

/// Magic header bytes for the BPS1 format.
pub const BPS_MAGIC: &[u8; 4] = b"BPS1";

/// Default maximum target output size in bytes for [`BpsApplyOptions`] (64 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = crate::ips::DEFAULT_MAX_OUTPUT_SIZE;

const MIN_PATCH_LEN: usize = 19;
const TRAILER_LEN: usize = 12;

/// Policy controlling verification and bounds in [`BpsPatch::parse_with_options`]
/// and [`BpsPatch::apply_with_options`].
///
/// ## Phase-Specific Application
/// - [`BpsPatch::parse_with_options`] consults [`Self::verify_patch_crc`].
///   Structural, magic, VLI, action-length, and trailing-byte checks remain
///   mandatory, and parsed allocations are bounded by the input patch length.
/// - [`BpsPatch::apply_with_options`] consults [`Self::verify_source_crc`],
///   [`Self::verify_target_crc`], [`Self::verify_source_size`], and
///   [`Self::max_output_bytes`] (enforced before allocating the target buffer).
///   It does not retroactively re-verify the raw patch CRC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BpsApplyOptions {
    /// Verify the trailer patch CRC-32 during parsing (default `true`).
    pub verify_patch_crc: bool,
    /// Verify the source buffer CRC-32 before applying (default `true`).
    pub verify_source_crc: bool,
    /// Verify the resulting target buffer CRC-32 after applying (default `true`).
    pub verify_target_crc: bool,
    /// Verify that `source.len() == patch.source_size` before applying (default `true`).
    pub verify_source_size: bool,
    /// Maximum permitted target output size in bytes (default [`DEFAULT_MAX_OUTPUT_BYTES`]).
    pub max_output_bytes: usize,
}

impl Default for BpsApplyOptions {
    fn default() -> Self {
        Self {
            verify_patch_crc: true,
            verify_source_crc: true,
            verify_target_crc: true,
            verify_source_size: true,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

impl BpsApplyOptions {
    /// Construct strict default options with all checks enabled and
    /// `max_output_bytes = DEFAULT_MAX_OUTPUT_BYTES`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            verify_patch_crc: true,
            verify_source_crc: true,
            verify_target_crc: true,
            verify_source_size: true,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    /// Set [`Self::verify_patch_crc`].
    #[must_use]
    pub const fn with_verify_patch_crc(mut self, verify: bool) -> Self {
        self.verify_patch_crc = verify;
        self
    }

    /// Set [`Self::verify_source_crc`].
    #[must_use]
    pub const fn with_verify_source_crc(mut self, verify: bool) -> Self {
        self.verify_source_crc = verify;
        self
    }

    /// Set [`Self::verify_target_crc`].
    #[must_use]
    pub const fn with_verify_target_crc(mut self, verify: bool) -> Self {
        self.verify_target_crc = verify;
        self
    }

    /// Set [`Self::verify_source_size`].
    #[must_use]
    pub const fn with_verify_source_size(mut self, verify: bool) -> Self {
        self.verify_source_size = verify;
        self
    }

    /// Set [`Self::max_output_bytes`].
    #[must_use]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    Crc32Params::ISO_HDLC.compute(bytes)
}

fn allocation_error() -> Error {
    Error::Malformed("BPS allocation could not be reserved".into())
}

fn decode_signed_delta(reader: &mut Reader<'_>) -> Result<i64> {
    let encoded = decode_vli(reader)?;
    let magnitude = encoded >> 1;
    let signed = i64::try_from(magnitude)
        .map_err(|_| Error::Malformed("BPS relative delta overflows i64".into()))?;
    if (encoded & 1) != 0 {
        signed
            .checked_neg()
            .ok_or_else(|| Error::Malformed("BPS negative relative delta overflow".into()))
    } else {
        Ok(signed)
    }
}

/// An individual action command in a BPS patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpsAction {
    /// Action 0: copy `length` bytes from the source buffer at the current output offset.
    SourceRead {
        /// Number of bytes to copy (must be `>= 1`).
        length: usize,
    },
    /// Action 1: write literal bytes from the patch stream.
    TargetRead {
        /// Literal bytes to append (must be non-empty).
        bytes: Vec<u8>,
    },
    /// Action 2: copy `length` bytes from source starting at `source_relative_offset + delta`.
    SourceCopy {
        /// Number of bytes to copy (must be `>= 1`).
        length: usize,
        /// Signed delta added to the running source cursor before copying.
        delta: i64,
    },
    /// Action 3: copy `length` bytes from already-written target starting at `target_relative_offset + delta`.
    TargetCopy {
        /// Number of bytes to copy (must be `>= 1`).
        length: usize,
        /// Signed delta added to the running target cursor before copying.
        delta: i64,
    },
}

/// Parsed Beat Patching System (BPS) patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpsPatch {
    /// Expected source byte length.
    pub source_size: usize,
    /// Expected target byte length.
    pub target_size: usize,
    /// Optional embedded metadata bytes.
    pub metadata: Vec<u8>,
    /// Expected CRC-32/ISO-HDLC of the source bytes.
    pub source_crc32: u32,
    /// Expected CRC-32/ISO-HDLC of the target bytes.
    pub target_crc32: u32,
    /// Expected CRC-32/ISO-HDLC of all patch bytes preceding this field.
    pub patch_crc32: u32,
    /// Decoded action sequence.
    pub actions: Vec<BpsAction>,
}

impl BpsPatch {
    /// Parse a BPS patch from raw bytes, verifying the patch integrity CRC-32.
    pub fn parse(patch_bytes: &[u8]) -> Result<Self> {
        Self::parse_with_options(patch_bytes, &BpsApplyOptions::default())
    }

    /// Parse a BPS patch from raw bytes according to `options`.
    ///
    /// Structural, magic, VLI, action-length, and trailing-byte checks remain
    /// mandatory even when `options.verify_patch_crc` is `false`.
    pub fn parse_with_options(patch_bytes: &[u8], options: &BpsApplyOptions) -> Result<Self> {
        if patch_bytes.len() < MIN_PATCH_LEN {
            return Err(Error::Truncated {
                offset: 0,
                needed: MIN_PATCH_LEN,
                available: patch_bytes.len(),
            });
        }

        if &patch_bytes[0..4] != BPS_MAGIC {
            return Err(Error::BadMagic {
                offset: 0,
                expected: u32::from_be_bytes(*BPS_MAGIC),
                found: u32::from_be_bytes([
                    patch_bytes[0],
                    patch_bytes[1],
                    patch_bytes[2],
                    patch_bytes[3],
                ]),
            });
        }

        let trailer_start = patch_bytes.len() - TRAILER_LEN;
        let expected_patch_crc32 = u32::from_le_bytes([
            patch_bytes[patch_bytes.len() - 4],
            patch_bytes[patch_bytes.len() - 3],
            patch_bytes[patch_bytes.len() - 2],
            patch_bytes[patch_bytes.len() - 1],
        ]);
        if options.verify_patch_crc {
            let computed_patch_crc32 = crc32(&patch_bytes[..patch_bytes.len() - 4]);
            if computed_patch_crc32 != expected_patch_crc32 {
                return Err(Error::Malformed(format!(
                    "BPS patch CRC-32 mismatch: expected {expected_patch_crc32:#010x}, actual {computed_patch_crc32:#010x}"
                )));
            }
        }

        let source_crc32 = u32::from_le_bytes([
            patch_bytes[trailer_start],
            patch_bytes[trailer_start + 1],
            patch_bytes[trailer_start + 2],
            patch_bytes[trailer_start + 3],
        ]);
        let target_crc32 = u32::from_le_bytes([
            patch_bytes[trailer_start + 4],
            patch_bytes[trailer_start + 5],
            patch_bytes[trailer_start + 6],
            patch_bytes[trailer_start + 7],
        ]);

        let mut reader = Reader::new(&patch_bytes[4..trailer_start]);
        let source_size = usize::try_from(decode_vli(&mut reader)?)
            .map_err(|_| Error::Malformed("BPS source size overflows usize".into()))?;
        let target_size = usize::try_from(decode_vli(&mut reader)?)
            .map_err(|_| Error::Malformed("BPS target size overflows usize".into()))?;
        let metadata_len = usize::try_from(decode_vli(&mut reader)?)
            .map_err(|_| Error::Malformed("BPS metadata length overflows usize".into()))?;

        let metadata = reader.bytes(metadata_len)?.to_vec();

        let mut actions = Vec::new();
        let mut output_offset: usize = 0;

        while output_offset < target_size {
            let data = decode_vli(&mut reader)?;
            let action = data & 3;
            let length_u64 = (data >> 2)
                .checked_add(1)
                .ok_or_else(|| Error::Malformed("BPS action length overflow".into()))?;
            let length = usize::try_from(length_u64)
                .map_err(|_| Error::Malformed("BPS action length overflows usize".into()))?;

            let next_output = output_offset
                .checked_add(length)
                .ok_or_else(|| Error::Malformed("BPS output offset overflow".into()))?;
            if next_output > target_size {
                return Err(Error::Malformed(format!(
                    "BPS action exceeds target size: {next_output} > {target_size}"
                )));
            }

            let decoded = match action {
                0 => BpsAction::SourceRead { length },
                1 => {
                    let bytes = reader.bytes(length)?.to_vec();
                    BpsAction::TargetRead { bytes }
                }
                2 => {
                    let delta = decode_signed_delta(&mut reader)?;
                    BpsAction::SourceCopy { length, delta }
                }
                3 => {
                    let delta = decode_signed_delta(&mut reader)?;
                    BpsAction::TargetCopy { length, delta }
                }
                _ => unreachable!(),
            };

            actions.try_reserve(1).map_err(|_| allocation_error())?;
            actions.push(decoded);
            output_offset = next_output;
        }

        if reader.remaining() != 0 {
            return Err(Error::Trailing(reader.remaining()));
        }

        Ok(Self {
            source_size,
            target_size,
            metadata,
            source_crc32,
            target_crc32,
            patch_crc32: expected_patch_crc32,
            actions,
        })
    }

    /// Apply this patch to `source`, enforcing `max_output` before allocating
    /// and validating both source and target CRC-32 checksums.
    pub fn apply(&self, source: &[u8], max_output: usize) -> Result<Vec<u8>> {
        let options = BpsApplyOptions::default().with_max_output_bytes(max_output);
        self.apply_with_options(source, &options)
    }

    /// Apply this patch to `source` according to `options`.
    ///
    /// Output-size limits, checked arithmetic, and source/target bounds checks
    /// remain mandatory even when checksum or source-size checks are disabled.
    pub fn apply_with_options(&self, source: &[u8], options: &BpsApplyOptions) -> Result<Vec<u8>> {
        if self.target_size > options.max_output_bytes {
            return Err(Error::ResourceLimit {
                resource: "BPS output bytes",
                requested: self.target_size as u64,
                limit: options.max_output_bytes as u64,
            });
        }

        if options.verify_source_size && source.len() != self.source_size {
            return Err(Error::Malformed(format!(
                "BPS source size mismatch: expected {}, actual {}",
                self.source_size,
                source.len()
            )));
        }

        if options.verify_source_crc {
            let actual_source_crc = crc32(source);
            if actual_source_crc != self.source_crc32 {
                return Err(Error::Malformed(format!(
                    "BPS source CRC-32 mismatch: expected {:#010x}, actual {actual_source_crc:#010x}",
                    self.source_crc32
                )));
            }
        }

        let mut target = Vec::new();
        target
            .try_reserve_exact(self.target_size)
            .map_err(|_| allocation_error())?;
        target.resize(self.target_size, 0);

        let mut output_offset: usize = 0;
        let mut source_relative_offset: i64 = 0;
        let mut target_relative_offset: i64 = 0;

        for action in &self.actions {
            match action {
                BpsAction::SourceRead { length } => {
                    let end = output_offset
                        .checked_add(*length)
                        .ok_or_else(|| Error::Malformed("BPS output offset overflow".into()))?;
                    if end > target.len() {
                        return Err(Error::Malformed(format!(
                            "BPS target size overflow: expected {}, produced {end}",
                            self.target_size
                        )));
                    }
                    if end > source.len() {
                        return Err(Error::Malformed(
                            "BPS SourceRead extends beyond source buffer".into(),
                        ));
                    }
                    target[output_offset..end].copy_from_slice(&source[output_offset..end]);
                    output_offset = end;
                }
                BpsAction::TargetRead { bytes } => {
                    let end = output_offset
                        .checked_add(bytes.len())
                        .ok_or_else(|| Error::Malformed("BPS output offset overflow".into()))?;
                    if end > target.len() {
                        return Err(Error::Malformed(format!(
                            "BPS target size overflow: expected {}, produced {end}",
                            self.target_size
                        )));
                    }
                    target[output_offset..end].copy_from_slice(bytes);
                    output_offset = end;
                }
                BpsAction::SourceCopy { length, delta } => {
                    source_relative_offset = source_relative_offset
                        .checked_add(*delta)
                        .ok_or_else(|| Error::Malformed("BPS source offset overflow".into()))?;

                    let s_start = usize::try_from(source_relative_offset).map_err(|_| {
                        Error::Malformed(format!(
                            "BPS source relative offset out of bounds: {source_relative_offset}"
                        ))
                    })?;
                    let s_end = s_start
                        .checked_add(*length)
                        .ok_or_else(|| Error::Malformed("BPS source copy overflow".into()))?;
                    if s_end > source.len() {
                        return Err(Error::Malformed(format!(
                            "BPS source copy out of bounds: {s_end} > {}",
                            source.len()
                        )));
                    }
                    let out_end = output_offset
                        .checked_add(*length)
                        .ok_or_else(|| Error::Malformed("BPS output offset overflow".into()))?;
                    if out_end > target.len() {
                        return Err(Error::Malformed(format!(
                            "BPS target size overflow: expected {}, produced {out_end}",
                            self.target_size
                        )));
                    }

                    target[output_offset..out_end].copy_from_slice(&source[s_start..s_end]);
                    output_offset = out_end;
                    source_relative_offset = i64::try_from(s_end)
                        .map_err(|_| Error::Malformed("BPS source cursor overflow".into()))?;
                }
                BpsAction::TargetCopy { length, delta } => {
                    target_relative_offset = target_relative_offset
                        .checked_add(*delta)
                        .ok_or_else(|| Error::Malformed("BPS target offset overflow".into()))?;

                    let mut t_pos = usize::try_from(target_relative_offset).map_err(|_| {
                        Error::Malformed(format!(
                            "BPS target relative offset out of bounds: {target_relative_offset}"
                        ))
                    })?;
                    if t_pos >= output_offset {
                        return Err(Error::Malformed(format!(
                            "BPS target copy references unwritten output: {t_pos} >= {output_offset}"
                        )));
                    }
                    let out_end = output_offset
                        .checked_add(*length)
                        .ok_or_else(|| Error::Malformed("BPS output offset overflow".into()))?;
                    if out_end > target.len() {
                        return Err(Error::Malformed(format!(
                            "BPS target size overflow: expected {}, produced {out_end}",
                            self.target_size
                        )));
                    }

                    let distance = output_offset - t_pos;
                    let len = *length;
                    if distance == 1 {
                        let byte = target[t_pos];
                        target[output_offset..out_end].fill(byte);
                    } else if distance >= len {
                        target.copy_within(t_pos..t_pos + len, output_offset);
                    } else {
                        let mut copied = distance;
                        target.copy_within(t_pos..t_pos + distance, output_offset);
                        while copied < len {
                            let chunk = copied.min(len - copied);
                            target.copy_within(
                                output_offset..output_offset + chunk,
                                output_offset + copied,
                            );
                            copied += chunk;
                        }
                    }
                    output_offset = out_end;
                    t_pos += len;
                    target_relative_offset = i64::try_from(t_pos)
                        .map_err(|_| Error::Malformed("BPS target cursor overflow".into()))?;
                }
            }
        }

        if output_offset != self.target_size {
            return Err(Error::Malformed(format!(
                "BPS output length mismatch: expected {}, produced {output_offset}",
                self.target_size
            )));
        }

        if options.verify_target_crc {
            let actual_target_crc = crc32(&target);
            if actual_target_crc != self.target_crc32 {
                return Err(Error::Malformed(format!(
                    "BPS target CRC-32 mismatch: expected {:#010x}, actual {actual_target_crc:#010x}",
                    self.target_crc32
                )));
            }
        }

        Ok(target)
    }

    /// Serialize this patch into raw BPS1 bytes with a freshly computed patch CRC-32.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(BPS_MAGIC);
        encode_vli(self.source_size as u64, &mut out);
        encode_vli(self.target_size as u64, &mut out);
        encode_vli(self.metadata.len() as u64, &mut out);
        out.extend_from_slice(&self.metadata);

        for action in &self.actions {
            match action {
                BpsAction::SourceRead { length } => {
                    let encoded_len = length.checked_sub(1).ok_or_else(|| {
                        Error::Malformed("BPS SourceRead length must be >= 1".into())
                    })?;
                    encode_vli((encoded_len as u64) << 2, &mut out);
                }
                BpsAction::TargetRead { bytes } => {
                    let encoded_len = bytes.len().checked_sub(1).ok_or_else(|| {
                        Error::Malformed("BPS TargetRead must be non-empty".into())
                    })?;
                    encode_vli(((encoded_len as u64) << 2) | 1, &mut out);
                    out.extend_from_slice(bytes);
                }
                BpsAction::SourceCopy { length, delta } => {
                    let encoded_len = length.checked_sub(1).ok_or_else(|| {
                        Error::Malformed("BPS SourceCopy length must be >= 1".into())
                    })?;
                    encode_vli(((encoded_len as u64) << 2) | 2, &mut out);
                    let mag = delta.unsigned_abs();
                    let offset_data = (mag << 1) | u64::from(*delta < 0);
                    encode_vli(offset_data, &mut out);
                }
                BpsAction::TargetCopy { length, delta } => {
                    let encoded_len = length.checked_sub(1).ok_or_else(|| {
                        Error::Malformed("BPS TargetCopy length must be >= 1".into())
                    })?;
                    encode_vli(((encoded_len as u64) << 2) | 3, &mut out);
                    let mag = delta.unsigned_abs();
                    let offset_data = (mag << 1) | u64::from(*delta < 0);
                    encode_vli(offset_data, &mut out);
                }
            }
        }

        out.extend_from_slice(&self.source_crc32.to_le_bytes());
        out.extend_from_slice(&self.target_crc32.to_le_bytes());
        let p_crc = crc32(&out);
        out.extend_from_slice(&p_crc.to_le_bytes());

        Ok(out)
    }

    /// Create a BPS1 patch encoding the binary difference between `source` and `target`.
    pub fn create(source: &[u8], target: &[u8], metadata: Option<&[u8]>) -> Vec<u8> {
        let mut actions = Vec::new();
        let mut output_offset: usize = 0;
        let mut cur_target_rel: i64 = 0;

        while output_offset < target.len() {
            if output_offset < source.len() && source[output_offset] == target[output_offset] {
                let mut match_len = 0;
                while output_offset + match_len < source.len()
                    && output_offset + match_len < target.len()
                    && source[output_offset + match_len] == target[output_offset + match_len]
                {
                    match_len += 1;
                }
                actions.push(BpsAction::SourceRead { length: match_len });
                output_offset += match_len;
                continue;
            }

            let mut rle_len = 1;
            let val = target[output_offset];
            while output_offset + rle_len < target.len() && target[output_offset + rle_len] == val {
                rle_len += 1;
            }

            if rle_len >= 4 {
                actions.push(BpsAction::TargetRead { bytes: vec![val] });
                output_offset += 1;

                let wanted_pos = (output_offset - 1) as i64;
                let delta = wanted_pos - cur_target_rel;
                let copy_len = rle_len - 1;
                actions.push(BpsAction::TargetCopy {
                    length: copy_len,
                    delta,
                });
                cur_target_rel = wanted_pos + copy_len as i64;
                output_offset += copy_len;
                continue;
            }

            let mut diff_len = 0;
            while output_offset + diff_len < target.len() {
                let curr = output_offset + diff_len;
                if curr < source.len() && source[curr] == target[curr] {
                    let mut lookahead = 0;
                    while curr + lookahead < source.len()
                        && curr + lookahead < target.len()
                        && source[curr + lookahead] == target[curr + lookahead]
                    {
                        lookahead += 1;
                    }
                    if lookahead >= 4 {
                        break;
                    }
                }
                diff_len += 1;
            }

            actions.push(BpsAction::TargetRead {
                bytes: target[output_offset..output_offset + diff_len].to_vec(),
            });
            output_offset += diff_len;
        }

        let patch = Self {
            source_size: source.len(),
            target_size: target.len(),
            metadata: metadata.unwrap_or(&[]).to_vec(),
            source_crc32: crc32(source),
            target_crc32: crc32(target),
            patch_crc32: 0,
            actions,
        };

        // All actions produced above have length >= 1.
        patch.serialize().expect("generated BPS actions are valid")
    }

    /// Apply this patch to `base` and return every contiguous changed byte span
    /// relative to `base` (including any appended tail beyond `base.len()`).
    pub fn diff_spans(&self, base: &[u8], max_output: usize) -> Result<Vec<BpsDiffSpan>> {
        let applied = self.apply(base, max_output)?;
        Ok(compute_diff_spans(base, &applied, &[]))
    }

    /// Apply this patch to its original `base` and splice all changed byte spans
    /// onto a modified `target` buffer, rejecting overlaps with `excluded` ranges
    /// and rejecting 3-way conflicts where `target` already altered a patched byte.
    pub fn splice_against_base(
        &self,
        base: &[u8],
        target: &[u8],
        excluded: &[core::ops::Range<usize>],
        max_output: usize,
    ) -> Result<BpsSpliceReport> {
        self.splice_against_base_with(
            base,
            target,
            BpsSpliceOptions {
                excluded,
                ..BpsSpliceOptions::default()
            },
            max_output,
        )
    }

    /// Apply this patch to its original `base` and splice its changed spans onto
    /// `target` according to `options`.
    pub fn splice_against_base_with(
        &self,
        base: &[u8],
        target: &[u8],
        options: BpsSpliceOptions<'_>,
        max_output: usize,
    ) -> Result<BpsSpliceReport> {
        let applied = self.apply(base, max_output)?;
        if target.len() < base.len() {
            return Err(Error::Malformed(format!(
                "BPS splice target length {} is smaller than base length {}",
                target.len(),
                base.len()
            )));
        }
        if applied.len() < base.len() && target != base {
            return Err(Error::Malformed(format!(
                "BPS splice cannot shrink modified buffer from {} to {} bytes",
                target.len(),
                applied.len()
            )));
        }
        if applied.len() < base.len() {
            let trunc_start = applied.len();
            let trunc_end = base.len();
            for ex in options.excluded {
                if ex.start < ex.end && trunc_start < ex.end && ex.start < trunc_end {
                    return Err(Error::Malformed(format!(
                        "BPS splice truncated tail {trunc_start:#x}..{trunc_end:#x} overlaps excluded range {:#x}..{:#x}",
                        ex.start, ex.end
                    )));
                }
            }
        }

        let spans = compute_diff_spans(base, &applied, options.ignored);

        for span in &spans {
            for ex in options.excluded {
                if ex.start < ex.end && span.start < ex.end && ex.start < span.end {
                    return Err(Error::Malformed(format!(
                        "BPS spliced span {:#x}..{:#x} overlaps excluded range {:#x}..{:#x}",
                        span.start, span.end, ex.start, ex.end
                    )));
                }
            }
            if options.reject_target_conflicts {
                for pos in span.start..span.end {
                    let patch_byte = span.bytes[pos - span.start];
                    if pos < base.len() {
                        if target[pos] != base[pos] && target[pos] != patch_byte {
                            return Err(Error::Malformed(format!(
                                "BPS splice conflict at offset {pos:#x}: target modified {:#04x} -> {:#04x}, patch writes {patch_byte:#04x}",
                                base[pos], target[pos]
                            )));
                        }
                    } else if pos < target.len() && target[pos] != patch_byte {
                        return Err(Error::Malformed(format!(
                            "BPS splice appended tail conflict at offset {pos:#x}: target has {:#04x}, patch writes {patch_byte:#04x}",
                            target[pos]
                        )));
                    }
                }
            }
        }

        let mut out = if applied.len() < base.len() {
            target[..applied.len()].to_vec()
        } else {
            let mut buf = Vec::new();
            let final_len = target.len().max(applied.len());
            buf.try_reserve_exact(final_len)
                .map_err(|_| allocation_error())?;
            buf.extend_from_slice(target);
            if final_len > buf.len() {
                buf.resize(final_len, 0);
            }
            buf
        };

        for span in &spans {
            out[span.start..span.end].copy_from_slice(&span.bytes);
        }

        Ok(BpsSpliceReport { bytes: out, spans })
    }
}

/// One contiguous changed byte span produced by [`BpsPatch::diff_spans`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpsDiffSpan {
    /// Inclusive start byte offset in the patched output.
    pub start: usize,
    /// Exclusive end byte offset (`start + bytes.len()`).
    pub end: usize,
    /// Patched replacement bytes covering `[start..end)`.
    pub bytes: Vec<u8>,
}

impl BpsDiffSpan {
    /// Return this span as a half-open `core::ops::Range<usize>`.
    #[must_use]
    pub const fn range(&self) -> core::ops::Range<usize> {
        self.start..self.end
    }
}

/// Policy controlling [`BpsPatch::splice_against_base_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpsSpliceOptions<'a> {
    /// Target byte ranges that must not overlap any spliced span.
    pub excluded: &'a [core::ops::Range<usize>],
    /// Optional byte ranges omitted from diff calculation and splicing
    /// (for example, trailing checksum slots re-signed by the caller).
    pub ignored: &'a [core::ops::Range<usize>],
    /// Reject splicing any byte where `target` already diverged from `base`
    /// to a different value than the patch produces (default `true`).
    pub reject_target_conflicts: bool,
}

impl Default for BpsSpliceOptions<'_> {
    fn default() -> Self {
        Self {
            excluded: &[],
            ignored: &[],
            reject_target_conflicts: true,
        }
    }
}

/// Result returned by [`BpsPatch::splice_against_base`] and
/// [`BpsPatch::splice_against_base_with`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpsSpliceReport {
    /// Resulting buffer after splicing all changed base spans onto `target`.
    pub bytes: Vec<u8>,
    /// Changed spans that were spliced into `bytes`.
    pub spans: Vec<BpsDiffSpan>,
}

fn compute_diff_spans(
    base: &[u8],
    applied: &[u8],
    ignored: &[core::ops::Range<usize>],
) -> Vec<BpsDiffSpan> {
    let mut spans = Vec::new();
    crate::diff::for_each_changed_range_excluding(
        base,
        applied,
        crate::diff::DiffExtent::Target,
        ignored,
        |range| {
            spans.push(BpsDiffSpan {
                start: range.start,
                end: range.end,
                bytes: applied[range].to_vec(),
            });
        },
    );
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bps_round_trip_identical() {
        let source = b"SyntheticSourceBytes123456789";
        let target = b"SyntheticSourceBytes123456789";

        let patch_bytes = BpsPatch::create(source, target, None);
        assert!(patch_bytes.starts_with(BPS_MAGIC));

        let patch = BpsPatch::parse(&patch_bytes).expect("parse identical");
        assert_eq!(patch.source_size, source.len());
        assert_eq!(patch.target_size, target.len());

        let applied = patch.apply(source, target.len()).expect("apply identical");
        assert_eq!(applied, target);
    }

    #[test]
    fn bps_round_trip_rle_metadata_and_modifications() {
        let mut source = vec![0x33; 2048];
        source[0x50..0x60].copy_from_slice(b"ORIGINAL_HEADER_");

        let mut target = source.clone();
        target[0x50..0x60].copy_from_slice(b"MODIFIED_HEADER_");
        target[1000..1200].fill(0xaa);

        let patch_bytes = BpsPatch::create(&source, &target, Some(b"<meta>Synthetic</meta>"));
        let patch = BpsPatch::parse(&patch_bytes).expect("parse bps");
        assert_eq!(patch.metadata, b"<meta>Synthetic</meta>");

        let applied = patch.apply(&source, target.len()).expect("apply bps");
        assert_eq!(applied, target);
    }

    #[test]
    fn bps_all_four_action_opcodes_and_negative_delta() {
        let source = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut target_expected = Vec::new();
        target_expected.extend_from_slice(b"ABC");
        target_expected.extend_from_slice(b"!!!");
        target_expected.extend_from_slice(b"XYZ");
        target_expected.extend_from_slice(b"!!!XYZ");
        target_expected.extend_from_slice(b"ABC");

        let actions = vec![
            BpsAction::SourceRead { length: 3 },
            BpsAction::TargetRead {
                bytes: b"!!!".to_vec(),
            },
            BpsAction::SourceCopy {
                length: 3,
                delta: 23,
            },
            BpsAction::TargetCopy {
                length: 6,
                delta: 3,
            },
            BpsAction::SourceCopy {
                length: 3,
                delta: -26,
            },
        ];

        let patch = BpsPatch {
            source_size: source.len(),
            target_size: target_expected.len(),
            metadata: Vec::new(),
            source_crc32: crc32(source),
            target_crc32: crc32(&target_expected),
            patch_crc32: 0,
            actions,
        };

        let patch_bytes = patch.serialize().expect("serialize");
        let parsed = BpsPatch::parse(&patch_bytes).expect("parse 4-action patch");
        assert_eq!(parsed.actions.len(), 5);

        let applied = parsed
            .apply(source, target_expected.len())
            .expect("apply 4-action patch");
        assert_eq!(applied, target_expected);
    }

    #[test]
    fn bps_crc_size_magic_and_limit_checks() {
        let source = b"AlphaImage";
        let target = b"OmegaImage";
        let mut patch_bytes = BpsPatch::create(source, target, None);

        // Truncated input
        assert!(matches!(
            BpsPatch::parse(&patch_bytes[..10]),
            Err(Error::Truncated { .. })
        ));

        // Bad magic
        let mut bad_magic = patch_bytes.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            BpsPatch::parse(&bad_magic),
            Err(Error::BadMagic { offset: 0, .. })
        ));

        // Corrupted patch CRC
        let last_idx = patch_bytes.len() - 1;
        patch_bytes[last_idx] ^= 0x55;
        assert!(matches!(
            BpsPatch::parse(&patch_bytes),
            Err(Error::Malformed(_))
        ));
        patch_bytes[last_idx] ^= 0x55;

        let patch = BpsPatch::parse(&patch_bytes).expect("valid patch");

        // Output limit exceeded
        assert!(matches!(
            patch.apply(source, target.len() - 1),
            Err(Error::ResourceLimit {
                resource: "BPS output bytes",
                ..
            })
        ));

        // Wrong source CRC
        assert!(matches!(
            patch.apply(b"Beta_Image", target.len()),
            Err(Error::Malformed(_))
        ));

        // Wrong source size
        assert!(matches!(
            patch.apply(b"Alpha", target.len()),
            Err(Error::Malformed(_))
        ));

        // Wrong target CRC
        let mut bad_target_crc = patch.clone();
        bad_target_crc.target_crc32 ^= 1;
        assert!(matches!(
            bad_target_crc.apply(source, target.len()),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn bps_diff_spans_and_clean_splice_equivalence() {
        let base = vec![0x11u8; 64];

        // Patch 1 changes [16..24] and [48..52]
        let mut patch_target = base.clone();
        patch_target[16..24].copy_from_slice(b"CODE_MOD");
        patch_target[48..52].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let patch_bytes = BpsPatch::create(&base, &patch_target, None);
        let patch = BpsPatch::parse(&patch_bytes).unwrap();

        let spans = patch.diff_spans(&base, 256).unwrap();
        assert_eq!(
            spans,
            vec![
                BpsDiffSpan {
                    start: 16,
                    end: 24,
                    bytes: b"CODE_MOD".to_vec(),
                },
                BpsDiffSpan {
                    start: 48,
                    end: 52,
                    bytes: vec![0xaa, 0xbb, 0xcc, 0xdd],
                },
            ]
        );
        assert_eq!(spans[0].range(), 16..24);

        // Round-trip equivalence when splicing onto unmodified base
        let base_spliced = patch.splice_against_base(&base, &base, &[], 256).unwrap();
        assert_eq!(base_spliced.bytes, patch.apply(&base, 256).unwrap());
        assert_eq!(base_spliced.spans, spans);

        // Clean splice onto target with disjoint prior edits at [0..8] and [32..40]
        let mut modified_target = base.clone();
        modified_target[0..8].copy_from_slice(b"ASSET_01");
        modified_target[32..40].copy_from_slice(b"ASSET_02");
        let clean = patch
            .splice_against_base(&base, &modified_target, &[0..8, 32..40], 256)
            .unwrap();
        assert_eq!(&clean.bytes[0..8], b"ASSET_01");
        assert_eq!(&clean.bytes[16..24], b"CODE_MOD");
        assert_eq!(&clean.bytes[32..40], b"ASSET_02");
        assert_eq!(&clean.bytes[48..52], &[0xaa, 0xbb, 0xcc, 0xdd]);
    }

    #[test]
    fn bps_splice_detects_excluded_overlaps_target_conflicts_and_growth() {
        let base = vec![0x22u8; 32];
        let mut patch_target = base.clone();
        patch_target[8..16].copy_from_slice(b"PATCHED!");
        patch_target.extend_from_slice(b"TAIL"); // grows 32 -> 36
        let patch = BpsPatch::parse(&BpsPatch::create(&base, &patch_target, None)).unwrap();

        // Excluded overlap rejected
        let mut mod_target = base.clone();
        mod_target[0..4].copy_from_slice(b"HDR!");
        let excluded_overlap = 12..20;
        assert!(patch
            .splice_against_base(
                &base,
                &mod_target,
                core::slice::from_ref(&excluded_overlap),
                256
            )
            .is_err());

        // 3-way byte conflict rejected even without excluded ranges
        let mut conflicting_target = base.clone();
        conflicting_target[10] = 0x99;
        assert!(patch
            .splice_against_base(&base, &conflicting_target, &[], 256)
            .is_err());

        // Ignored ranges skip checksum-style slots cleanly while preserving target's slot
        let mut ignored_target = base.clone();
        ignored_target[12..16].copy_from_slice(b"KEEP");
        let ignored_range = 12..16;
        let via_ignored = patch
            .splice_against_base_with(
                &base,
                &ignored_target,
                BpsSpliceOptions {
                    excluded: &[],
                    ignored: core::slice::from_ref(&ignored_range),
                    reject_target_conflicts: true,
                },
                256,
            )
            .unwrap();
        assert_eq!(&via_ignored.bytes[8..12], b"PATC");
        assert_eq!(&via_ignored.bytes[12..16], b"KEEP");
        assert_eq!(&via_ignored.bytes[32..36], b"TAIL");

        // Shrinking patch against modified target rejected
        let shrunk_patch = BpsPatch::parse(&BpsPatch::create(&base, &base[..16], None)).unwrap();
        assert!(shrunk_patch
            .splice_against_base(&base, &mod_target, &[], 256)
            .is_err());

        // Shrinking patch against unmodified base still checks excluded ranges against truncated tail
        let tail_excluded = 20..24;
        assert!(shrunk_patch
            .splice_against_base(&base, &base, core::slice::from_ref(&tail_excluded), 256)
            .is_err());
        let prefix_excluded = 0..8;
        let shrunk_ok = shrunk_patch
            .splice_against_base(&base, &base, core::slice::from_ref(&prefix_excluded), 256)
            .expect("excluded range outside truncated tail allowed");
        assert_eq!(shrunk_ok.bytes, base[..16]);
    }

    #[test]
    fn bps_configurable_verification_options() {
        let source = b"SyntheticBaseBuffer0123456789";
        let target = b"SyntheticEditBuffer0123456789";
        let mut patch_bytes = BpsPatch::create(source, target, None);

        // Corrupt trailer patch CRC.
        let last = patch_bytes.len() - 1;
        patch_bytes[last] ^= 0x55;
        assert!(BpsPatch::parse(&patch_bytes).is_err());

        let relaxed_parse = BpsApplyOptions::default().with_verify_patch_crc(false);
        let patch = BpsPatch::parse_with_options(&patch_bytes, &relaxed_parse)
            .expect("parse succeeds when patch CRC verification is disabled");

        // Modified source fails strict apply, succeeds when source+target CRCs are skipped.
        let mut modified_source = source.to_vec();
        modified_source[0] = b'X';
        assert!(patch.apply(&modified_source, 1024).is_err());

        let skip_crcs = BpsApplyOptions::default()
            .with_verify_source_crc(false)
            .with_verify_target_crc(false)
            .with_max_output_bytes(1024);
        let applied = patch
            .apply_with_options(&modified_source, &skip_crcs)
            .expect("apply succeeds with source/target CRC disabled");
        assert_eq!(applied[0], b'X');
        assert_eq!(&applied[9..13], b"Edit");

        // Larger source fails strict source-size check, succeeds when verify_source_size = false.
        let mut larger_source = source.to_vec();
        larger_source.extend_from_slice(b"EXTRA");
        assert!(patch
            .apply_with_options(&larger_source, &skip_crcs)
            .is_err());
        let skip_size = skip_crcs.with_verify_source_size(false);
        assert_eq!(
            patch
                .apply_with_options(&larger_source, &skip_size)
                .expect("larger source accepted when verify_source_size = false"),
            target
        );

        // Structural bounds remain mandatory even with all verification disabled:
        // 1. max_output_bytes cap still enforced.
        let tiny_cap = skip_size.with_max_output_bytes(target.len() - 1);
        assert!(matches!(
            patch.apply_with_options(source, &tiny_cap),
            Err(Error::ResourceLimit {
                resource: "BPS output bytes",
                ..
            })
        ));
        // 2. SourceRead past a too-short source is still rejected.
        assert!(matches!(
            patch.apply_with_options(&source[..4], &skip_size),
            Err(Error::Malformed(_))
        ));
    }
}
