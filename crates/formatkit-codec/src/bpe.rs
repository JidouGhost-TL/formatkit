//! Pure `no_std + alloc` Philip Gage (1994) Byte Pair Encoding (BPE) codec.
//!
//! Decodes multi-block BPE streams with explicit pair-table cycle detection,
//! stack-depth bounds, and `max_output` enforcement, and provides a symmetric
//! stored-block encoder [`encode_bpe_stored`].

use crate::prelude::*;

use formatkit_core::{Error, Result};

use crate::DecodeOutcome;

#[inline]
fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *src.get(*pos).ok_or(Error::Truncated {
        offset: *pos,
        needed: 1,
        available: 0,
    })?;
    *pos += 1;
    Ok(b)
}

/// Verify that the 256-entry pair table contains no directed cycles (3-color DFS).
fn validate_pair_table_acyclic(left: &[u8; 256], right: &[u8; 256]) -> Result<()> {
    // 0 = unvisited, 1 = visiting (on current stack), 2 = verified acyclic.
    let mut state = [0u8; 256];
    let mut stack = Vec::with_capacity(64);
    for start in 0..256usize {
        if state[start] != 0 || usize::from(left[start]) == start {
            state[start] = 2;
            continue;
        }
        stack.clear();
        stack.push((start as u8, 0u8));
        while let Some((node, phase)) = stack.pop() {
            let idx = usize::from(node);
            if phase == 0 {
                if state[idx] == 2 {
                    continue;
                }
                if state[idx] == 1 {
                    return Err(Error::Malformed("BPE pair table contains a cycle".into()));
                }
                if usize::from(left[idx]) == idx {
                    state[idx] = 2;
                    continue;
                }
                state[idx] = 1;
                stack.push((node, 1));
                stack.push((right[idx], 0));
                stack.push((left[idx], 0));
            } else {
                state[idx] = 2;
            }
        }
    }
    Ok(())
}

/// Decode a Philip Gage (1994) BPE stream up to `max_output` bytes.
///
/// Reads consecutive blocks until `src` is exhausted. Rejects truncated pair
/// tables/blocks, cyclic pair tables, and output exceeding `max_output`.
pub fn decode_bpe(src: &[u8], max_output: usize) -> Result<DecodeOutcome> {
    let mut out = Vec::with_capacity(src.len().min(max_output).min(64 * 1024));
    let mut pos = 0usize;
    let mut stack = Vec::with_capacity(64);

    while pos < src.len() {
        let mut left = [0u8; 256];
        let mut right = [0u8; 256];
        for (i, slot) in left.iter_mut().enumerate() {
            *slot = i as u8;
        }

        let mut c = 0usize;
        loop {
            let mut count = usize::from(read_u8(src, &mut pos)?);
            if count > 127 {
                c += count - 127;
                count = 0;
            }
            if c == 256 {
                break;
            }
            if c > 256 {
                return Err(Error::Malformed("BPE pair table index overflow".into()));
            }
            for _ in 0..=count {
                if c >= 256 {
                    return Err(Error::Malformed("BPE pair table entry overflow".into()));
                }
                let l = read_u8(src, &mut pos)?;
                left[c] = l;
                if usize::from(l) != c {
                    right[c] = read_u8(src, &mut pos)?;
                }
                c += 1;
            }
            if c == 256 {
                break;
            }
        }

        validate_pair_table_acyclic(&left, &right)?;

        let hi = read_u8(src, &mut pos)?;
        let lo = read_u8(src, &mut pos)?;
        let block_len = usize::from(u16::from_be_bytes([hi, lo]));
        let block_end = pos
            .checked_add(block_len)
            .ok_or_else(|| Error::Malformed("BPE block offset overflow".into()))?;
        let block = src.get(pos..block_end).ok_or(Error::Truncated {
            offset: pos,
            needed: block_len,
            available: src.len().saturating_sub(pos),
        })?;
        pos = block_end;

        for &byte in block {
            stack.clear();
            stack.push(byte);
            while let Some(sym) = stack.pop() {
                let idx = usize::from(sym);
                if left[idx] == sym {
                    if out.len() >= max_output {
                        return Err(Error::ResourceLimit {
                            resource: "BPE output bytes",
                            requested: (out.len() + 1) as u64,
                            limit: max_output as u64,
                        });
                    }
                    out.push(sym);
                } else {
                    if stack.len() >= 256 {
                        return Err(Error::Malformed("BPE expansion stack overflow".into()));
                    }
                    stack.push(right[idx]);
                    stack.push(left[idx]);
                }
            }
        }
    }

    Ok(DecodeOutcome {
        bytes: out,
        consumed: pos,
    })
}

/// Encode `src` into valid Philip Gage BPE stored (identity-table) blocks of at
/// most `block_size` bytes (`1..=65535`).
///
/// Inverse of [`decode_bpe`].
pub fn encode_bpe_stored(src: &[u8], block_size: usize) -> Result<Vec<u8>> {
    if block_size == 0 || block_size > usize::from(u16::MAX) {
        return Err(Error::InvalidField {
            what: "BPE block_size",
            value: block_size as u64,
        });
    }
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let blocks = src.len().div_ceil(block_size);
    let mut out = Vec::with_capacity(src.len() + blocks * 5);
    for chunk in src.chunks(block_size) {
        // Minimal 3-byte identity pair table: skip 128, identity 128, skip 127 -> c == 256.
        out.extend_from_slice(&[255, 128, 254]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpe_stored_round_trips_and_decodes_real_pair_expansions() {
        let data = b"ABABABAB-hello-BPE-world-1234567890";
        let enc = encode_bpe_stored(data, 10).unwrap();
        let dec = decode_bpe(&enc, data.len()).unwrap();
        assert_eq!(dec.bytes, data);
        assert_eq!(dec.consumed, enc.len());

        // Hand-crafted BPE block with pair table: 0x00 -> ('A', 'B'), 0x01 -> (0x00, 'C')
        // Table: count=1 (entries 0 and 1): [1, b'A', b'B', 0x00, b'C'] -> c=2;
        // then skip 127 (254) -> c=129, identity left[129]=129 -> c=130;
        // then skip 126 (253) -> c=256.
        let mut compressed = vec![1, b'A', b'B', 0x00, b'C', 254, 129, 253];
        // Block size = 3 bytes: [0x01, 0x00, b'!'] -> "ABCAB!"
        compressed.extend_from_slice(&3u16.to_be_bytes());
        compressed.extend_from_slice(&[0x01, 0x00, b'!']);

        let expanded = decode_bpe(&compressed, 16).unwrap();
        assert_eq!(expanded.bytes, b"ABCAB!");
        assert_eq!(expanded.consumed, compressed.len());
    }

    #[test]
    fn bpe_rejects_cycles_truncation_invalid_block_size_and_limits() {
        // Cycle: 0x00 -> (0x01, 'A'), 0x01 -> (0x00, 'B')
        let mut cyclic = vec![1, 0x01, b'A', 0x00, b'B', 254, 129, 253];
        cyclic.extend_from_slice(&1u16.to_be_bytes());
        cyclic.push(0x00);
        assert!(matches!(decode_bpe(&cyclic, 16), Err(Error::Malformed(_))));

        assert!(encode_bpe_stored(b"abc", 0).is_err());
        assert!(encode_bpe_stored(b"abc", 65536).is_err());

        let enc = encode_bpe_stored(b"hello world", 16).unwrap();
        assert!(matches!(
            decode_bpe(&enc, 5),
            Err(Error::ResourceLimit { .. })
        ));
        assert!(matches!(
            decode_bpe(&enc[..enc.len() - 1], 16),
            Err(Error::Truncated { .. })
        ));
    }
}
