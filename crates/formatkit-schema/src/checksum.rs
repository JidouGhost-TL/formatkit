//! Multi-range checksum computation, verification, and re-signing.

use crate::ir::{ByteRange, ChecksumAlgorithm, ChecksumSpec};
use crate::prelude::*;
use crate::{SchemaError, SchemaHooks};
use alloc::collections::BinaryHeap;
use core::cmp::Reverse;
use formatkit_core::{
    Adler32, Crc16, Crc16Params, Crc32, Crc32Params, Crc8, Crc8Params, Endian, Fletcher16,
    Fletcher32, FoldedLe32, OnesComplement16,
};

/// Result of verifying one [`ChecksumSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChecksumStatus {
    /// Logical checksum name from [`ChecksumSpec::name`].
    pub name: String,
    /// Whether stored bytes matched computed bytes.
    pub ok: bool,
    /// Bytes stored in the carrier at `stored_offset`.
    pub expected: Vec<u8>,
    /// Bytes computed over `covered_ranges`.
    pub actual: Vec<u8>,
}

/// Receipt describing the recomputation and repair of one [`ChecksumSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChecksumRepairReceipt {
    /// Logical checksum name from [`ChecksumSpec::name`].
    pub name: String,
    /// Declaration index of this checksum in the input slice.
    pub index: usize,
    /// Byte offset where the checksum was written.
    pub stored_offset: usize,
    /// Bytes previously stored at `stored_offset`.
    pub previous: Vec<u8>,
    /// Recomputed bytes written to `stored_offset`.
    pub computed: Vec<u8>,
    /// Whether the stored bytes changed (`previous != computed`).
    pub changed: bool,
}

/// Summary of a dependency-ordered or iterative checksum repair operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChecksumRepairReport {
    /// Per-checksum repair receipts in execution order.
    pub receipts: Vec<ChecksumRepairReceipt>,
    /// Number of passes executed (`0` if no active checksums, `1` for an acyclic
    /// DAG, or `1..=max_passes` for iterative convergence).
    pub passes: usize,
    /// Whether all active checksums converged to a fixed point.
    pub converged: bool,
}

/// Return `Ok(true)` when `spec.condition` is absent or satisfied against `bytes`,
/// `Ok(false)` when the guard fails, or propagate non-guard errors (such as
/// [`SchemaError::InvalidSchema`]).
pub(crate) fn checksum_condition_holds(
    spec: &ChecksumSpec,
    bytes: &[u8],
    default_endian: Endian,
) -> Result<bool, SchemaError> {
    match &spec.condition {
        None => Ok(true),
        Some(guard) => {
            match crate::decode::check_guards(core::slice::from_ref(guard), bytes, default_endian) {
                Ok(()) => Ok(true),
                Err(SchemaError::GuardFailed { .. }) => Ok(false),
                Err(err) => Err(err),
            }
        }
    }
}

/// Materialize the covered byte stream for `spec`, zeroing the stored field
/// bytes when `spec.zero_stored_field` is enabled.
fn collect_covered_bytes(spec: &ChecksumSpec, bytes: &[u8]) -> Result<Vec<u8>, SchemaError> {
    if spec.stored_width == 0 || spec.stored_width > 32 {
        return Err(SchemaError::InvalidSchema(format!(
            "checksum `{}` stored_width must be in 1..=32, got {}",
            spec.name, spec.stored_width
        )));
    }
    let stored_end = spec
        .stored_offset
        .checked_add(spec.stored_width)
        .ok_or_else(|| {
            SchemaError::InvalidSchema(format!("checksum `{}` stored_offset overflow", spec.name))
        })?;
    if stored_end > bytes.len() {
        return Err(SchemaError::Core(formatkit_core::Error::Truncated {
            offset: spec.stored_offset,
            needed: spec.stored_width,
            available: bytes.len().saturating_sub(spec.stored_offset),
        }));
    }

    let max_covered = bytes.len().saturating_mul(4).saturating_add(65_536);
    let mut total = 0usize;
    for r in &spec.covered_ranges {
        if r.start > r.end || r.end > bytes.len() {
            return Err(SchemaError::InvalidSchema(format!(
                "checksum `{}` covered range {}..{} out of bounds for len {}",
                spec.name,
                r.start,
                r.end,
                bytes.len()
            )));
        }
        total = total.checked_add(r.end - r.start).ok_or_else(|| {
            SchemaError::InvalidSchema(format!("checksum `{}` covered range overflow", spec.name))
        })?;
        if total > max_covered {
            return Err(SchemaError::Core(formatkit_core::Error::ResourceLimit {
                resource: "checksum covered bytes",
                requested: total as u64,
                limit: max_covered as u64,
            }));
        }
    }

    let mut buf = Vec::with_capacity(total);
    let stored_start = spec.stored_offset;
    for r in &spec.covered_ranges {
        let mut cursor = r.start;
        if spec.zero_stored_field && r.start < stored_end && r.end > stored_start {
            let zero_start = r.start.max(stored_start);
            let zero_end = r.end.min(stored_end);
            if cursor < zero_start {
                buf.extend_from_slice(&bytes[cursor..zero_start]);
            }
            buf.resize(buf.len() + (zero_end - zero_start), 0);
            cursor = zero_end;
        }
        if cursor < r.end {
            buf.extend_from_slice(&bytes[cursor..r.end]);
        }
    }
    Ok(buf)
}

fn encode_uint(value: u64, width: usize, endian: Endian) -> Result<Vec<u8>, SchemaError> {
    if width == 0 || width > 8 {
        return Err(SchemaError::InvalidSchema(format!(
            "integer checksum stored_width must be in 1..=8, got {width}"
        )));
    }
    let mut out = vec![0u8; width];
    match endian {
        Endian::Little => {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = ((value >> (i * 8)) & 0xFF) as u8;
            }
        }
        Endian::Big => {
            for (i, slot) in out.iter_mut().enumerate() {
                let shift = (width - 1 - i) * 8;
                *slot = ((value >> shift) & 0xFF) as u8;
            }
        }
    }
    Ok(out)
}

fn read_u16_word(word: [u8; 2], endian: Endian) -> u16 {
    match endian {
        Endian::Little => u16::from_le_bytes(word),
        Endian::Big => u16::from_be_bytes(word),
    }
}

fn read_u32_word(word: [u8; 4], endian: Endian) -> u32 {
    match endian {
        Endian::Little => u32::from_le_bytes(word),
        Endian::Big => u32::from_be_bytes(word),
    }
}

/// Compute the encoded checksum or digest bytes for `spec` over `bytes`.
pub fn compute_checksum(
    spec: &ChecksumSpec,
    bytes: &[u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<Vec<u8>, SchemaError> {
    let data = collect_covered_bytes(spec, bytes)?;
    let endian = spec.endian.unwrap_or(default_endian);

    if let ChecksumAlgorithm::Digest {
        algorithm,
        salt,
        salt_suffix,
        key,
    } = &spec.algorithm
    {
        let provider = hooks
            .digest_provider()
            .ok_or_else(|| SchemaError::HookMissing {
                kind: "digest",
                name: algorithm.clone(),
            })?;
        let payload = if salt.is_some() || salt_suffix.is_some() {
            let prefix_len = salt.as_ref().map_or(0, Vec::len);
            let suffix_len = salt_suffix.as_ref().map_or(0, Vec::len);
            let total_len = prefix_len
                .checked_add(data.len())
                .and_then(|n| n.checked_add(suffix_len))
                .ok_or_else(|| {
                    SchemaError::InvalidSchema(format!(
                        "checksum `{}` salted digest length overflow",
                        spec.name
                    ))
                })?;
            let mut combined = Vec::with_capacity(total_len);
            if let Some(prefix) = salt {
                combined.extend_from_slice(prefix);
            }
            combined.extend_from_slice(&data);
            if let Some(suffix) = salt_suffix {
                combined.extend_from_slice(suffix);
            }
            combined
        } else {
            data
        };
        let mut digest = if let Some(key_bytes) = key {
            provider.keyed_digest(algorithm, key_bytes, &payload)?
        } else {
            provider.digest(algorithm, &payload)?
        };
        if digest.len() < spec.stored_width {
            return Err(SchemaError::InvalidSchema(format!(
                "digest `{algorithm}` returned {} bytes, fewer than stored_width {}",
                digest.len(),
                spec.stored_width
            )));
        }
        digest.truncate(spec.stored_width);
        return Ok(digest);
    }

    let mut xor_applied = false;
    let raw_val: u64 = match &spec.algorithm {
        ChecksumAlgorithm::Sum8 => {
            let seed = spec.seed.unwrap_or(0) as u8;
            let sum = data.iter().fold(seed, |acc, &b| acc.wrapping_add(b));
            u64::from(sum)
        }
        ChecksumAlgorithm::Sum16 => {
            let seed = spec.seed.unwrap_or(0) as u16;
            let sum = data
                .iter()
                .fold(seed, |acc, &b| acc.wrapping_add(u16::from(b)));
            u64::from(sum)
        }
        ChecksumAlgorithm::Sum32 => {
            let seed = spec.seed.unwrap_or(0) as u32;
            let sum = data
                .iter()
                .fold(seed, |acc, &b| acc.wrapping_add(u32::from(b)));
            u64::from(sum)
        }
        ChecksumAlgorithm::SumU16Words => {
            let mut sum = spec.seed.unwrap_or(0) as u16;
            for chunk in data.chunks_exact(2) {
                sum = sum.wrapping_add(read_u16_word([chunk[0], chunk[1]], endian));
            }
            u64::from(sum)
        }
        ChecksumAlgorithm::SumU32Words => {
            let mut sum = spec.seed.unwrap_or(0) as u32;
            for chunk in data.chunks_exact(4) {
                sum = sum.wrapping_add(read_u32_word(
                    [chunk[0], chunk[1], chunk[2], chunk[3]],
                    endian,
                ));
            }
            u64::from(sum)
        }
        ChecksumAlgorithm::TwosComplement8 => {
            let seed = spec.seed.unwrap_or(0) as u8;
            let sum = data.iter().fold(seed, |acc, &b| acc.wrapping_add(b));
            u64::from(0u8.wrapping_sub(sum))
        }
        ChecksumAlgorithm::TwosComplement16 => {
            let seed = spec.seed.unwrap_or(0) as u16;
            let sum = data
                .iter()
                .fold(seed, |acc, &b| acc.wrapping_add(u16::from(b)));
            u64::from(0u16.wrapping_sub(sum))
        }
        ChecksumAlgorithm::TwosComplement32 => {
            let seed = spec.seed.unwrap_or(0) as u32;
            let sum = data
                .iter()
                .fold(seed, |acc, &b| acc.wrapping_add(u32::from(b)));
            u64::from(0u32.wrapping_sub(sum))
        }
        ChecksumAlgorithm::NotSum32 => {
            let seed = spec.seed.unwrap_or(0) as u32;
            let sum = data
                .iter()
                .fold(seed, |acc, &b| acc.wrapping_add(u32::from(b)));
            u64::from(!sum)
        }
        ChecksumAlgorithm::NotSumU32Words => {
            let mut sum = spec.seed.unwrap_or(0) as u32;
            let mut chunks = data.chunks_exact(4);
            for chunk in &mut chunks {
                let w = read_u32_word([chunk[0], chunk[1], chunk[2], chunk[3]], endian);
                sum = sum.wrapping_add(!w);
            }
            let rem = chunks.remainder();
            if !rem.is_empty() {
                let mut padded = [0u8; 4];
                padded[..rem.len()].copy_from_slice(rem);
                sum = sum.wrapping_add(!read_u32_word(padded, endian));
            }
            u64::from(sum)
        }
        ChecksumAlgorithm::Xor8 => {
            let seed = spec.seed.unwrap_or(0) as u8;
            let acc = data.iter().fold(seed, |a, &b| a ^ b);
            u64::from(acc)
        }
        ChecksumAlgorithm::Xor16 => {
            let mut acc = spec.seed.unwrap_or(0) as u16;
            for chunk in data.chunks_exact(2) {
                acc ^= read_u16_word([chunk[0], chunk[1]], endian);
            }
            u64::from(acc)
        }
        ChecksumAlgorithm::Xor32 => {
            let mut acc = spec.seed.unwrap_or(0) as u32;
            for chunk in data.chunks_exact(4) {
                acc ^= read_u32_word([chunk[0], chunk[1], chunk[2], chunk[3]], endian);
            }
            u64::from(acc)
        }
        ChecksumAlgorithm::FoldedLe32 => {
            let mut st = FoldedLe32::with_seed(spec.seed.unwrap_or(0) as u32);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Fletcher16 => {
            let mut st = Fletcher16::new();
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Fletcher32 => {
            let mut st = Fletcher32::new(endian);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::OnesComplement16 => {
            let mut st = OnesComplement16::new(endian);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Rfc1071 => u64::from(formatkit_core::rfc1071_checksum(&data)),
        ChecksumAlgorithm::Adler32 => {
            let init = spec.seed.unwrap_or(1) as u32;
            let mut st = Adler32::with_init(init);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Crc8Smbus
        | ChecksumAlgorithm::Crc8Maxim
        | ChecksumAlgorithm::Crc8Autosar
        | ChecksumAlgorithm::Crc8SaeJ1850
        | ChecksumAlgorithm::Crc8Custom { .. } => {
            let mut params = match spec.algorithm {
                ChecksumAlgorithm::Crc8Smbus => Crc8Params::SMBUS,
                ChecksumAlgorithm::Crc8Maxim => Crc8Params::MAXIM,
                ChecksumAlgorithm::Crc8Autosar => Crc8Params::AUTOSAR,
                ChecksumAlgorithm::Crc8SaeJ1850 => Crc8Params::SAE_J1850,
                ChecksumAlgorithm::Crc8Custom {
                    polynomial,
                    reflected,
                } => Crc8Params {
                    polynomial,
                    seed: 0,
                    xor_out: 0,
                    reflected,
                },
                _ => unreachable!(),
            };
            if let Some(seed) = spec.seed {
                params.seed = seed as u8;
            }
            if let Some(xor_out) = spec.xor_out {
                params.xor_out = xor_out as u8;
            }
            xor_applied = true;
            let mut st = Crc8::new(params);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Crc16Arc
        | ChecksumAlgorithm::Crc16Kermit
        | ChecksumAlgorithm::Crc16X25
        | ChecksumAlgorithm::Crc16Buypass
        | ChecksumAlgorithm::Crc16Xmodem
        | ChecksumAlgorithm::Crc16CcittFalse
        | ChecksumAlgorithm::Crc16Modbus
        | ChecksumAlgorithm::Crc16Custom { .. } => {
            let mut params = match spec.algorithm {
                ChecksumAlgorithm::Crc16Arc => Crc16Params::ARC,
                ChecksumAlgorithm::Crc16Kermit => Crc16Params::KERMIT,
                ChecksumAlgorithm::Crc16X25 => Crc16Params::X25,
                ChecksumAlgorithm::Crc16Buypass => Crc16Params::BUYPASS,
                ChecksumAlgorithm::Crc16Xmodem => Crc16Params::XMODEM,
                ChecksumAlgorithm::Crc16CcittFalse => Crc16Params::CCITT_FALSE,
                ChecksumAlgorithm::Crc16Modbus => Crc16Params::MODBUS,
                ChecksumAlgorithm::Crc16Custom {
                    polynomial,
                    reflected,
                    swap_bytes,
                } => Crc16Params {
                    polynomial,
                    seed: 0,
                    xor_out: 0,
                    reflected,
                    swap_bytes,
                },
                _ => unreachable!(),
            };
            if let Some(seed) = spec.seed {
                params.seed = seed as u16;
            }
            if let Some(xor_out) = spec.xor_out {
                params.xor_out = xor_out as u16;
            }
            xor_applied = true;
            let mut st = Crc16::new(params);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Crc32IsoHdlc
        | ChecksumAlgorithm::Crc32Jamcrc
        | ChecksumAlgorithm::Crc32Mpeg2
        | ChecksumAlgorithm::Crc32Bzip2
        | ChecksumAlgorithm::Crc32MsbInit0
        | ChecksumAlgorithm::Crc32C
        | ChecksumAlgorithm::Crc32Custom { .. } => {
            let mut params = match spec.algorithm {
                ChecksumAlgorithm::Crc32IsoHdlc => Crc32Params::ISO_HDLC,
                ChecksumAlgorithm::Crc32Jamcrc => Crc32Params::JAMCRC,
                ChecksumAlgorithm::Crc32Mpeg2 => Crc32Params::MPEG2,
                ChecksumAlgorithm::Crc32Bzip2 => Crc32Params::BZIP2,
                ChecksumAlgorithm::Crc32MsbInit0 => Crc32Params::MSB_INIT0,
                ChecksumAlgorithm::Crc32C => Crc32Params::CRC32C,
                ChecksumAlgorithm::Crc32Custom {
                    polynomial,
                    reflected,
                    swap_bytes,
                } => Crc32Params {
                    polynomial,
                    seed: 0,
                    xor_out: 0,
                    reflected,
                    swap_bytes,
                },
                _ => unreachable!(),
            };
            if let Some(seed) = spec.seed {
                params.seed = seed as u32;
            }
            if let Some(xor_out) = spec.xor_out {
                params.xor_out = xor_out as u32;
            }
            xor_applied = true;
            let mut st = Crc32::new(params);
            st.update(&data);
            u64::from(st.finish())
        }
        ChecksumAlgorithm::Hook { name, params } => hooks.checksum(name, params.as_ref(), &data)?,
        ChecksumAlgorithm::Digest { .. } => unreachable!(),
    };

    let final_val = if !xor_applied {
        if let Some(xor_out) = spec.xor_out {
            raw_val ^ xor_out
        } else {
            raw_val
        }
    } else {
        raw_val
    };
    encode_uint(final_val, spec.stored_width, endian)
}

/// Verify a single [`ChecksumSpec`] against `bytes` and return its [`ChecksumStatus`].
pub fn verify_checksum(
    spec: &ChecksumSpec,
    bytes: &[u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<ChecksumStatus, SchemaError> {
    let actual = compute_checksum(spec, bytes, default_endian, hooks)?;
    let expected = bytes[spec.stored_offset..spec.stored_offset + spec.stored_width].to_vec();
    let ok = expected == actual;
    Ok(ChecksumStatus {
        name: spec.name.clone(),
        ok,
        expected,
        actual,
    })
}

fn ranges_overlap(a: ByteRange, b: ByteRange) -> bool {
    a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end
}

fn stored_range(spec: &ChecksumSpec) -> Result<ByteRange, SchemaError> {
    let end = spec
        .stored_offset
        .checked_add(spec.stored_width)
        .ok_or_else(|| {
            SchemaError::InvalidSchema(format!("checksum `{}` stored_offset overflow", spec.name))
        })?;
    Ok(ByteRange::new(spec.stored_offset, end))
}

/// Topologically order `checksums` so inner checksums are always computed and
/// written before any outer checksum whose `covered_ranges` overlap their stored
/// target range.
///
/// Dependencies are inferred automatically: if checksum `A`'s `covered_ranges`
/// overlap checksum `B`'s `[stored_offset, stored_offset + stored_width)`, then
/// `B` must execute before `A`. Self-overlap (`A == B`) is excluded only when
/// [`ChecksumSpec::zero_stored_field`] is `true`; otherwise a self-overlapping
/// checksum forms a 1-node cycle and is rejected.
///
/// Uses Kahn's algorithm with deterministic tie-breaking by declaration index.
/// Returns [`SchemaError::ChecksumCycle`] if one or more checksums form a cycle.
///
/// # Example
///
/// ```
/// use formatkit_schema::{
///     order_checksums_dag, ByteRange, ChecksumAlgorithm, ChecksumSpec,
/// };
///
/// // Declared outer-first, inner-second:
/// let outer = ChecksumSpec {
///     name: "outer".into(),
///     algorithm: ChecksumAlgorithm::Sum16,
///     covered_ranges: vec![ByteRange::new(0, 6)], // covers inner's stored bytes at 4..6
///     stored_offset: 6,
///     stored_width: 2,
///     endian: None,
///     zero_stored_field: false,
///     seed: None,
///     xor_out: None,
///     condition: None,
/// };
/// let inner = ChecksumSpec {
///     name: "inner".into(),
///     algorithm: ChecksumAlgorithm::Sum16,
///     covered_ranges: vec![ByteRange::new(0, 4)],
///     stored_offset: 4,
///     stored_width: 2,
///     endian: None,
///     zero_stored_field: false,
///     seed: None,
///     xor_out: None,
///     condition: None,
/// };
///
/// // Inner (index 1) is ordered before outer (index 0).
/// assert_eq!(order_checksums_dag(&[outer, inner]).unwrap(), vec![1, 0]);
/// ```
pub fn order_checksums_dag(checksums: &[ChecksumSpec]) -> Result<Vec<usize>, SchemaError> {
    let n = checksums.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    let mut targets = Vec::with_capacity(n);
    for spec in checksums {
        targets.push(stored_range(spec)?);
    }

    // Edge `j -> i` means checksum `j` writes into `i`'s covered range, so `j` must run before `i`.
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];

    for (i, spec_i) in checksums.iter().enumerate() {
        for (j, &target_j) in targets.iter().enumerate() {
            if i == j && spec_i.zero_stored_field {
                continue;
            }
            if spec_i
                .covered_ranges
                .iter()
                .any(|&cov| ranges_overlap(cov, target_j))
            {
                dependents[j].push(i);
                in_degree[i] += 1;
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(Reverse(u)) = ready.pop() {
        order.push(u);
        for &v in &dependents[u] {
            in_degree[v] -= 1;
            if in_degree[v] == 0 {
                ready.push(Reverse(v));
            }
        }
    }

    if order.len() < n {
        let names = checksums
            .iter()
            .enumerate()
            .filter(|&(idx, _)| in_degree[idx] > 0)
            .map(|(_, spec)| spec.name.clone())
            .collect();
        return Err(SchemaError::ChecksumCycle { names });
    }

    Ok(order)
}

fn collect_active_checksums(
    checksums: &[ChecksumSpec],
    bytes: &[u8],
    default_endian: Endian,
) -> Result<(Vec<usize>, Vec<ChecksumSpec>), SchemaError> {
    let mut active_indices = Vec::new();
    let mut active_specs = Vec::new();
    for (idx, spec) in checksums.iter().enumerate() {
        if checksum_condition_holds(spec, bytes, default_endian)? {
            active_indices.push(idx);
            active_specs.push(spec.clone());
        }
    }
    Ok((active_indices, active_specs))
}

fn validate_disjoint_stored_ranges(checksums: &[ChecksumSpec]) -> Result<(), SchemaError> {
    let mut ranges = Vec::with_capacity(checksums.len());
    for spec in checksums {
        ranges.push(stored_range(spec)?);
    }
    for i in 0..ranges.len() {
        for j in (i + 1)..ranges.len() {
            if ranges_overlap(ranges[i], ranges[j]) {
                return Err(SchemaError::InvalidSchema(
                    "overlapping active checksum destinations".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Recompute and write all active `checksums` into `bytes` in dependency DAG
/// order, returning a [`ChecksumRepairReport`] with per-checksum receipts in
/// execution order.
///
/// Checksums whose [`ChecksumSpec::condition`] does not hold are skipped before
/// building the dependency DAG (so mutually exclusive conditional checksums do
/// not create false cycles or destination conflicts). Returns
/// [`SchemaError::InvalidSchema`] if two active checksums have overlapping
/// stored destinations or if writing checksums changes the active conditional
/// checksum set, and [`SchemaError::ChecksumCycle`] if active checksums form a
/// cycle (including self-dependent checksums with `zero_stored_field == false`).
pub fn repair_checksums_ordered(
    checksums: &[ChecksumSpec],
    bytes: &mut [u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<ChecksumRepairReport, SchemaError> {
    let (active_indices, active_specs) =
        collect_active_checksums(checksums, bytes, default_endian)?;

    if active_specs.is_empty() {
        return Ok(ChecksumRepairReport {
            receipts: Vec::new(),
            passes: 0,
            converged: true,
        });
    }

    validate_disjoint_stored_ranges(&active_specs)?;
    let dag_order = order_checksums_dag(&active_specs)?;
    let mut receipts = Vec::with_capacity(dag_order.len());
    let mut skipped_active = false;
    for local_idx in dag_order {
        let orig_idx = active_indices[local_idx];
        let spec = &checksums[orig_idx];
        if !checksum_condition_holds(spec, bytes, default_endian)? {
            skipped_active = true;
            continue;
        }
        let computed = compute_checksum(spec, bytes, default_endian, hooks)?;
        let stored_end = spec.stored_offset + spec.stored_width;
        let previous = bytes[spec.stored_offset..stored_end].to_vec();
        let changed = previous != computed;
        if changed {
            bytes[spec.stored_offset..stored_end].copy_from_slice(&computed);
        }
        receipts.push(ChecksumRepairReceipt {
            name: spec.name.clone(),
            index: orig_idx,
            stored_offset: spec.stored_offset,
            previous,
            computed,
            changed,
        });
    }

    let (post_active_indices, post_active_specs) =
        collect_active_checksums(checksums, bytes, default_endian)?;
    if skipped_active || post_active_indices != active_indices {
        return Err(SchemaError::InvalidSchema(
            "conditional checksum activation changed during ordered repair; use repair_checksums_converge".into(),
        ));
    }

    for spec in &post_active_specs {
        if !verify_checksum(spec, bytes, default_endian, hooks)?.ok {
            return Err(SchemaError::InvalidSchema(format!(
                "checksum `{}` failed post-repair verification; use repair_checksums_converge",
                spec.name
            )));
        }
    }

    Ok(ChecksumRepairReport {
        receipts,
        passes: 1,
        converged: true,
    })
}

/// Recompute and write all active `checksums` into `bytes` using bounded
/// iterative convergence up to `max_passes`.
///
/// On each pass, active checksums are validated for disjoint stored
/// destinations and executed in topological order when acyclic (or declaration
/// order when a cycle is present). Convergence (`converged == true`) is
/// reported only when both the active conditional checksum set stabilizes and
/// an immediate post-pass verification of every active checksum succeeds.
pub fn repair_checksums_converge(
    checksums: &[ChecksumSpec],
    bytes: &mut [u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
    max_passes: usize,
) -> Result<ChecksumRepairReport, SchemaError> {
    if max_passes == 0 {
        return Err(SchemaError::InvalidSchema(
            "repair_checksums_converge max_passes must be >= 1".into(),
        ));
    }

    let (mut active_indices, mut active_specs) =
        collect_active_checksums(checksums, bytes, default_endian)?;

    if active_specs.is_empty() {
        return Ok(ChecksumRepairReport {
            receipts: Vec::new(),
            passes: 0,
            converged: true,
        });
    }

    validate_disjoint_stored_ranges(&active_specs)?;

    let mut receipts: Vec<ChecksumRepairReceipt> = Vec::with_capacity(active_specs.len());
    let mut receipt_pos: BTreeMap<usize, usize> = BTreeMap::new();
    let mut passes = 0usize;
    let mut converged = false;

    for pass in 0..max_passes {
        passes = pass + 1;

        let exec_order = match order_checksums_dag(&active_specs) {
            Ok(order) => order,
            Err(SchemaError::ChecksumCycle { .. }) => (0..active_specs.len()).collect(),
            Err(err) => return Err(err),
        };

        for &local_idx in &exec_order {
            let orig_idx = active_indices[local_idx];
            let spec = &checksums[orig_idx];
            if !checksum_condition_holds(spec, bytes, default_endian)? {
                continue;
            }
            let computed = compute_checksum(spec, bytes, default_endian, hooks)?;
            let stored_end = spec.stored_offset + spec.stored_width;
            let current = &bytes[spec.stored_offset..stored_end];
            let step_changed = current != computed.as_slice();
            if let Some(&pos) = receipt_pos.get(&orig_idx) {
                if step_changed {
                    bytes[spec.stored_offset..stored_end].copy_from_slice(&computed);
                }
                let receipt = &mut receipts[pos];
                receipt.changed = receipt.previous != computed;
                receipt.computed = computed;
            } else {
                let previous = current.to_vec();
                if step_changed {
                    bytes[spec.stored_offset..stored_end].copy_from_slice(&computed);
                }
                let pos = receipts.len();
                receipt_pos.insert(orig_idx, pos);
                receipts.push(ChecksumRepairReceipt {
                    name: spec.name.clone(),
                    index: orig_idx,
                    stored_offset: spec.stored_offset,
                    previous,
                    computed,
                    changed: step_changed,
                });
            }
        }

        let (next_active_indices, next_active_specs) =
            collect_active_checksums(checksums, bytes, default_endian)?;
        if next_active_indices == active_indices {
            let mut all_verified = true;
            for spec in &next_active_specs {
                if !verify_checksum(spec, bytes, default_endian, hooks)?.ok {
                    all_verified = false;
                    break;
                }
            }
            if all_verified {
                converged = true;
                break;
            }
        } else {
            validate_disjoint_stored_ranges(&next_active_specs)?;
            active_indices = next_active_indices;
            active_specs = next_active_specs;
            if active_specs.is_empty() {
                converged = true;
                break;
            }
        }
    }

    Ok(ChecksumRepairReport {
        receipts,
        passes,
        converged,
    })
}

/// Recompute and write all active `checksums` in dependency DAG order into `bytes`.
///
/// Checksums whose [`ChecksumSpec::condition`] does not hold are skipped.
/// Returns [`SchemaError::ChecksumCycle`] if active checksums form a cycle.
pub fn resign_checksums(
    checksums: &[ChecksumSpec],
    bytes: &mut [u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<(), SchemaError> {
    repair_checksums_ordered(checksums, bytes, default_endian, hooks).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode, patch, verify, BodySpec, FieldEdit, FieldSpec, FieldType, GuardSpec, NoopHooks,
        SchemaDoc, Value,
    };

    fn make_sum16(name: &str, covered: Vec<ByteRange>, stored_offset: usize) -> ChecksumSpec {
        ChecksumSpec {
            name: name.into(),
            algorithm: ChecksumAlgorithm::Sum16,
            covered_ranges: covered,
            stored_offset,
            stored_width: 2,
            endian: Some(Endian::Little),
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        }
    }

    #[test]
    fn reverse_declared_nested_checksums_converge_in_one_pass() {
        // Buffer layout (18 bytes):
        //   0..8:   inner payload
        //   8..10:  inner sum16(0..8)
        //   10..16: outer extra payload
        //   16..18: outer sum16(0..16) -- covers inner's stored checksum at 8..10!
        let mut buf = [0u8; 18];
        buf[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        buf[10..16].copy_from_slice(&[10, 20, 30, 40, 50, 60]);

        // Declared in REVERSE order (outer first, inner second).
        let outer = make_sum16("outer", vec![ByteRange::new(0, 16)], 16);
        let inner = make_sum16("inner", vec![ByteRange::new(0, 8)], 8);
        let specs = [outer.clone(), inner.clone()];

        assert_eq!(order_checksums_dag(&specs).unwrap(), vec![1, 0]);

        let report =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap();
        assert_eq!(report.passes, 1);
        assert!(report.converged);
        assert_eq!(report.receipts.len(), 2);
        assert_eq!(report.receipts[0].name, "inner");
        assert_eq!(report.receipts[0].index, 1);
        assert_eq!(report.receipts[0].stored_offset, 8);
        assert!(report.receipts[0].changed);
        assert_eq!(report.receipts[1].name, "outer");
        assert_eq!(report.receipts[1].index, 0);
        assert_eq!(report.receipts[1].stored_offset, 16);
        assert!(report.receipts[1].changed);

        // Both checksums now verify cleanly.
        assert!(
            verify_checksum(&inner, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
        assert!(
            verify_checksum(&outer, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );

        // Also test through `patch()` + `decode()` + `verify()`.
        let mut schema = SchemaDoc::new(
            "test.nested_checksums",
            Endian::Little,
            BodySpec::SparseFields {
                fields: vec![FieldSpec::new("val", 0, FieldType::U8)],
            },
        );
        schema.checksums = specs.to_vec();

        let patched = patch(
            &schema,
            &buf,
            &[FieldEdit::new("val", Value::UInt(0x7F))],
            &NoopHooks,
        )
        .unwrap();
        let doc = decode(&schema, &patched, &NoopHooks).unwrap();
        assert_eq!(
            doc.value.as_object().unwrap().get("val"),
            Some(&Value::UInt(0x7F))
        );
        assert!(doc.checksum_results.iter().all(|c| c.ok));
        assert!(verify(&schema, &patched, &NoopHooks).ok);
    }

    #[test]
    fn self_overlap_zero_stored_field_does_not_cause_cycle() {
        let mut buf = [1u8; 12];
        let mut outer = make_sum16("outer", vec![ByteRange::new(0, 12)], 10);
        outer.zero_stored_field = true;
        let inner = make_sum16("inner", vec![ByteRange::new(0, 4)], 4);

        let specs = [outer.clone(), inner.clone()];
        assert_eq!(order_checksums_dag(&specs).unwrap(), vec![1, 0]);

        let report =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap();
        assert_eq!(report.passes, 1);
        assert!(report.converged);
        assert!(
            verify_checksum(&inner, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
        assert!(
            verify_checksum(&outer, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
    }

    #[test]
    fn diamond_dag_orders_deterministically_and_repairs_in_one_pass() {
        // Layout (24 bytes):
        //   0..4:   leaf payload
        //   4..6:   leaf checksum (covers 0..4)
        //   6..10:  left payload + leaf checksum (covers 4..10) -> stored at 10..12
        //   12..16: right payload + leaf checksum (covers 4..6, 12..16) -> stored at 16..18
        //   18..24: outer covers 10..12 and 16..18 -> stored at 20..22
        let mut buf = [0u8; 24];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(1);
        }

        let outer = make_sum16(
            "outer",
            vec![ByteRange::new(10, 12), ByteRange::new(16, 18)],
            20,
        );
        let left = make_sum16("left", vec![ByteRange::new(4, 10)], 10);
        let right = make_sum16(
            "right",
            vec![ByteRange::new(4, 6), ByteRange::new(12, 16)],
            16,
        );
        let leaf = make_sum16("leaf", vec![ByteRange::new(0, 4)], 4);

        // Declared: [outer(0), left(1), right(2), leaf(3)]
        let specs = [outer, left, right, leaf];
        // Tie-break between left(1) and right(2) picks declaration order: 1 then 2.
        assert_eq!(order_checksums_dag(&specs).unwrap(), vec![3, 1, 2, 0]);

        let report =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap();
        assert_eq!(report.passes, 1);
        assert!(report.converged);
        let exec_names: Vec<&str> = report.receipts.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(exec_names, vec!["leaf", "left", "right", "outer"]);

        for spec in &specs {
            assert!(
                verify_checksum(spec, &buf, Endian::Little, &NoopHooks)
                    .unwrap()
                    .ok
            );
        }
    }

    #[test]
    fn cycle_detection_returns_structured_error_and_converge_bounds_passes() {
        // a covers b's stored field (6..8), b covers a's stored field (2..4).
        let a = make_sum16("alpha", vec![ByteRange::new(4, 8)], 2);
        let b = make_sum16("beta", vec![ByteRange::new(0, 4)], 6);
        let specs = [a.clone(), b.clone()];

        let err = order_checksums_dag(&specs).unwrap_err();
        assert_eq!(
            err,
            SchemaError::ChecksumCycle {
                names: vec!["alpha".into(), "beta".into()],
            }
        );

        let mut buf = [0x11u8; 8];
        let err2 =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap_err();
        assert_eq!(err2, err);

        // Bounded iterative convergence rejects max_passes == 0.
        assert!(matches!(
            repair_checksums_converge(&specs, &mut buf, Endian::Little, &NoopHooks, 0),
            Err(SchemaError::InvalidSchema(_))
        ));

        // On a non-converging cycle (with nonzero seeds/data that keep oscillating),
        // repair_checksums_converge stops cleanly at max_passes.
        let mut osc_a = a;
        osc_a.seed = Some(1);
        let mut osc_b = b;
        osc_b.seed = Some(1);
        let report =
            repair_checksums_converge(&[osc_a, osc_b], &mut buf, Endian::Little, &NoopHooks, 4)
                .unwrap();
        assert_eq!(report.passes, 4);
        assert!(!report.converged);
    }

    #[test]
    fn mutually_exclusive_conditional_checksums_do_not_form_false_cycle() {
        let mut a = make_sum16("v1", vec![ByteRange::new(4, 8)], 2);
        a.condition = Some(GuardSpec::Magic {
            offset: 0,
            bytes: vec![1],
        });
        let mut b = make_sum16("v2", vec![ByteRange::new(0, 4)], 6);
        b.condition = Some(GuardSpec::Magic {
            offset: 0,
            bytes: vec![2],
        });

        let mut buf = [1u8, 0, 0, 0, 5, 6, 7, 8];
        let report =
            repair_checksums_ordered(&[a.clone(), b], &mut buf, Endian::Little, &NoopHooks)
                .unwrap();
        assert_eq!(report.passes, 1);
        assert!(report.converged);
        assert_eq!(report.receipts.len(), 1);
        assert_eq!(report.receipts[0].name, "v1");
        assert!(
            verify_checksum(&a, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
    }

    #[test]
    fn self_dependent_checksum_without_zero_stored_field_is_cycle() {
        let mut buf = [0u8; 8];
        buf[0..6].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        let before = buf;

        // Covers 0..8 including its own stored range 6..8, with zero_stored_field = false.
        let self_dep = make_sum16("self_dep", vec![ByteRange::new(0, 8)], 6);
        let specs = [self_dep.clone()];

        let err = order_checksums_dag(&specs).unwrap_err();
        assert_eq!(
            err,
            SchemaError::ChecksumCycle {
                names: vec!["self_dep".into()],
            }
        );

        let err2 =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap_err();
        assert_eq!(err2, err);
        assert_eq!(buf, before);

        // In repair_checksums_converge, Sum16 over nonzero payload + its own stored bytes
        // does not reach a fixed point within 4 passes, so converged MUST be false.
        let report =
            repair_checksums_converge(&specs, &mut buf, Endian::Little, &NoopHooks, 4).unwrap();
        assert_eq!(report.passes, 4);
        assert!(!report.converged);
        assert!(
            !verify_checksum(&self_dep, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
    }

    #[test]
    fn overlapping_active_checksum_destinations_rejected_without_mutation() {
        let mut buf = [0xAAu8; 10];
        let before = buf;

        // Partial overlap: 4..6 and 5..7 overlap at byte 5.
        let a = make_sum16("a", vec![ByteRange::new(0, 4)], 4);
        let b = make_sum16("b", vec![ByteRange::new(0, 4)], 5);
        let specs = [a, b];

        let err1 =
            repair_checksums_ordered(&specs, &mut buf, Endian::Little, &NoopHooks).unwrap_err();
        assert_eq!(
            err1,
            SchemaError::InvalidSchema("overlapping active checksum destinations".into())
        );
        assert_eq!(buf, before);

        let err2 =
            repair_checksums_converge(&specs, &mut buf, Endian::Little, &NoopHooks, 4).unwrap_err();
        assert_eq!(
            err2,
            SchemaError::InvalidSchema("overlapping active checksum destinations".into())
        );
        assert_eq!(buf, before);
    }

    #[test]
    fn mutually_exclusive_conditional_checksums_may_share_destination() {
        let mut a = make_sum16("v1", vec![ByteRange::new(0, 4)], 4);
        a.condition = Some(GuardSpec::Magic {
            offset: 0,
            bytes: vec![1],
        });
        let mut b = make_sum16("v2", vec![ByteRange::new(0, 4)], 4);
        b.condition = Some(GuardSpec::Magic {
            offset: 0,
            bytes: vec![2],
        });

        let mut buf = [1u8, 2, 3, 4, 0, 0];
        let report = repair_checksums_ordered(
            &[a.clone(), b.clone()],
            &mut buf,
            Endian::Little,
            &NoopHooks,
        )
        .unwrap();
        assert_eq!(report.passes, 1);
        assert!(report.converged);
        assert_eq!(report.receipts.len(), 1);
        assert_eq!(report.receipts[0].name, "v1");
        assert!(
            verify_checksum(&a, &buf, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );

        let mut buf2 = [2u8, 3, 4, 5, 0, 0];
        let report2 =
            repair_checksums_converge(&[a, b.clone()], &mut buf2, Endian::Little, &NoopHooks, 4)
                .unwrap();
        assert_eq!(report2.passes, 1);
        assert!(report2.converged);
        assert_eq!(report2.receipts.len(), 1);
        assert_eq!(report2.receipts[0].name, "v2");
        assert!(
            verify_checksum(&b, &buf2, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
    }

    #[test]
    fn conditional_checksum_activated_by_earlier_checksum_repair() {
        // Layout (8 bytes):
        //   0..4: payload [1, 2, 3, 4] -> sum16 = 10 (0x0A, 0x00)
        //   4..6: checksum A stored here
        //   6..8: checksum B stored here, active only when bytes[4..6] == [0x0A, 0x00]
        let a = make_sum16("a", vec![ByteRange::new(0, 4)], 4);
        let mut b = make_sum16("b", vec![ByteRange::new(0, 6)], 6);
        b.condition = Some(GuardSpec::Magic {
            offset: 4,
            bytes: vec![0x0A, 0x00],
        });
        let specs = [a.clone(), b.clone()];

        // repair_checksums_ordered must not silently leave B unrepaired.
        let mut buf_ordered = [1u8, 2, 3, 4, 0, 0, 0, 0];
        assert!(matches!(
            repair_checksums_ordered(&specs, &mut buf_ordered, Endian::Little, &NoopHooks),
            Err(SchemaError::InvalidSchema(_))
        ));

        // repair_checksums_converge iterates until active set and values stabilize.
        let mut buf_conv = [1u8, 2, 3, 4, 0, 0, 0, 0];
        let report =
            repair_checksums_converge(&specs, &mut buf_conv, Endian::Little, &NoopHooks, 4)
                .unwrap();
        assert_eq!(report.passes, 2);
        assert!(report.converged);
        assert_eq!(report.receipts.len(), 2);
        assert_eq!(report.receipts[0].name, "a");
        assert_eq!(report.receipts[1].name, "b");
        assert!(
            verify_checksum(&a, &buf_conv, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
        assert!(
            verify_checksum(&b, &buf_conv, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );
    }

    #[test]
    fn conditional_checksum_deactivated_mid_pass_leaves_destination_untouched() {
        // Layout (3 bytes): [1, 0, 0x7F]
        //   A: Sum8 over 0..1 stored at offset 1 (writes 1 to offset 1)
        //   B: Sum8 over 0..2 stored at offset 2, active only when byte 1 == 0
        // When A writes 1 to offset 1, B's guard becomes false immediately, so
        // offset 2 must remain 0x7F untouched.
        let a = ChecksumSpec {
            name: "a".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 1)],
            stored_offset: 1,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let b = ChecksumSpec {
            name: "b".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 2)],
            stored_offset: 2,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: Some(GuardSpec::Magic {
                offset: 1,
                bytes: vec![0],
            }),
        };
        let specs = [a.clone(), b];

        // repair_checksums_converge must skip B immediately, preserve 0x7F, and converge.
        let mut buf_conv = [1u8, 0, 0x7F];
        let report =
            repair_checksums_converge(&specs, &mut buf_conv, Endian::Little, &NoopHooks, 4)
                .unwrap();
        assert!(report.converged);
        assert_eq!(buf_conv, [1u8, 1, 0x7F]);
        assert_eq!(report.receipts.len(), 1);
        assert_eq!(report.receipts[0].name, "a");
        assert!(
            verify_checksum(&a, &buf_conv, Endian::Little, &NoopHooks)
                .unwrap()
                .ok
        );

        // repair_checksums_ordered must also skip B (preserving 0x7F) and report the
        // active set change cleanly.
        let mut buf_ord = [1u8, 0, 0x7F];
        assert!(matches!(
            repair_checksums_ordered(&specs, &mut buf_ord, Endian::Little, &NoopHooks),
            Err(SchemaError::InvalidSchema(_))
        ));
        assert_eq!(buf_ord, [1u8, 1, 0x7F]);
    }

    #[test]
    fn newly_activated_overlapping_destinations_rejected_on_final_pass() {
        // Layout (6 bytes):
        //   0..2: payload [1, 2] -> Sum8 = 3
        //   2..3: checksum A stored here (writes 3)
        //   4..6: checksums B and C both stored at 4..6 (mutually overlapping),
        //         activated only when byte 2 == 3.
        let a = ChecksumSpec {
            name: "a".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 2)],
            stored_offset: 2,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let mut b = make_sum16("b", vec![ByteRange::new(0, 3)], 4);
        b.condition = Some(GuardSpec::Magic {
            offset: 2,
            bytes: vec![3],
        });
        let mut c = make_sum16("c", vec![ByteRange::new(0, 4)], 4);
        c.condition = Some(GuardSpec::Magic {
            offset: 2,
            bytes: vec![3],
        });

        let mut buf = [1u8, 2, 0, 0, 0, 0];
        let err = repair_checksums_converge(&[a, b, c], &mut buf, Endian::Little, &NoopHooks, 1)
            .unwrap_err();
        assert_eq!(
            err,
            SchemaError::InvalidSchema("overlapping active checksum destinations".into())
        );
    }

    #[test]
    fn temporary_mid_pass_deactivation_and_reactivation_rejected_by_ordered_repair() {
        // Layout (4 bytes): [1, 0, 0, 0]
        //   A: Sum8 over 0..1 stored at offset 1 (writes 1)
        //   B: Sum8 over 0..1 stored at offset 3, active when U16Le @ 1 in {0, 257}
        //   C: Sum8 over 0..1 stored at offset 2 (writes 1)
        // Initially all 3 are active (U16Le @ 1 == 0). During pass 1:
        //   A writes 1 @ 1 -> U16Le @ 1 becomes 1 -> B is skipped!
        //   C writes 1 @ 2 -> U16Le @ 1 becomes 257 (0x0101) -> B reactivates!
        // Post-pass active set equals initial active set, so ordered repair must
        // detect the mid-pass skip and reject it, while converge repairs all 3.
        let a = ChecksumSpec {
            name: "a".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 1)],
            stored_offset: 1,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let b = ChecksumSpec {
            name: "b".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 1)],
            stored_offset: 3,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: Some(GuardSpec::Version {
                offset: 1,
                width: crate::ScalarWidth::U16,
                endian: Some(Endian::Little),
                allowed: vec![0, 257],
            }),
        };
        let c = ChecksumSpec {
            name: "c".into(),
            algorithm: ChecksumAlgorithm::Sum8,
            covered_ranges: vec![ByteRange::new(0, 1)],
            stored_offset: 2,
            stored_width: 1,
            endian: None,
            zero_stored_field: false,
            seed: None,
            xor_out: None,
            condition: None,
        };
        let specs = [a.clone(), b.clone(), c.clone()];

        let mut buf_ord = [1u8, 0, 0, 0];
        let err =
            repair_checksums_ordered(&specs, &mut buf_ord, Endian::Little, &NoopHooks).unwrap_err();
        assert_eq!(
            err,
            SchemaError::InvalidSchema(
                "conditional checksum activation changed during ordered repair; use repair_checksums_converge".into()
            )
        );

        let mut buf_conv = [1u8, 0, 0, 0];
        let report =
            repair_checksums_converge(&specs, &mut buf_conv, Endian::Little, &NoopHooks, 4)
                .unwrap();
        assert!(report.converged);
        assert_eq!(report.passes, 2);
        assert_eq!(buf_conv, [1u8, 1, 1, 1]);
        for spec in [&a, &b, &c] {
            assert!(
                verify_checksum(spec, &buf_conv, Endian::Little, &NoopHooks)
                    .unwrap()
                    .ok
            );
        }
    }

    #[cfg(feature = "json")]
    #[test]
    fn checksum_repair_report_serde_roundtrip() {
        let report = ChecksumRepairReport {
            receipts: vec![ChecksumRepairReceipt {
                name: "inner".into(),
                index: 1,
                stored_offset: 8,
                previous: vec![0, 0],
                computed: vec![0x24, 0x00],
                changed: true,
            }],
            passes: 1,
            converged: true,
        };
        let json = serde_json::to_string(&report).unwrap();
        let decoded: ChecksumRepairReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);
    }
}
