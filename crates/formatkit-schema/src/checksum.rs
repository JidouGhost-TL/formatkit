//! Multi-range checksum computation, verification, and re-signing.

use crate::ir::{ChecksumAlgorithm, ChecksumSpec};
use crate::prelude::*;
use crate::{SchemaError, SchemaHooks};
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

/// Recompute and write all active `checksums` in order into `bytes`.
///
/// Checksums whose [`ChecksumSpec::condition`] does not hold are skipped.
pub fn resign_checksums(
    checksums: &[ChecksumSpec],
    bytes: &mut [u8],
    default_endian: Endian,
    hooks: &dyn SchemaHooks,
) -> Result<(), SchemaError> {
    for spec in checksums {
        if !checksum_condition_holds(spec, bytes, default_endian)? {
            continue;
        }
        let computed = compute_checksum(spec, bytes, default_endian, hooks)?;
        bytes[spec.stored_offset..spec.stored_offset + spec.stored_width]
            .copy_from_slice(&computed);
    }
    Ok(())
}
