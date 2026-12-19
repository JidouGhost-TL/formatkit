//! Standard Microsoft ADPCM (WAV format tag `0x0002`) mono and stereo block
//! decoding.
//!
//! Each block starts with a `7 * channels`-byte header (`bPredictor[ch]`,
//! little-endian `i16 iDelta[ch]`, `i16 iSamp1[ch]`, `i16 iSamp2[ch]`),
//! followed by high-nibble-first 4-bit signed error codes. Initial samples are
//! emitted in chronological order (`iSamp2` before `iSamp1`), followed by the
//! decoded nibble samples (interleaved L, R for stereo).

use crate::prelude::*;

use formatkit_core::{Error, Result};

/// Standard Microsoft ADPCM 4-bit step-size adaptation multipliers (fixed-point
/// `Q8`, scaled by 256).
pub const MS_ADPCM_ADAPTATION_TABLE: [i32; 16] = [
    230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230,
];

/// Linear-predictor coefficient pair `(c1, c2)` in fixed-point `Q8` (scaled by
/// 256) for Microsoft ADPCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsAdpcmCoeff {
    /// Coefficient applied to the most recent sample (`iSamp1`).
    pub c1: i16,
    /// Coefficient applied to the second-most recent sample (`iSamp2`).
    pub c2: i16,
}

/// The seven standard Microsoft ADPCM predictor coefficient pairs defined by
/// the RIFF/WAVE MS ADPCM specification.
pub const MS_ADPCM_STANDARD_COEFFS: [MsAdpcmCoeff; 7] = [
    MsAdpcmCoeff { c1: 256, c2: 0 },
    MsAdpcmCoeff { c1: 512, c2: -256 },
    MsAdpcmCoeff { c1: 0, c2: 0 },
    MsAdpcmCoeff { c1: 192, c2: 64 },
    MsAdpcmCoeff { c1: 240, c2: 0 },
    MsAdpcmCoeff { c1: 460, c2: -208 },
    MsAdpcmCoeff { c1: 392, c2: -232 },
];

#[derive(Debug, Clone, Copy)]
struct ChannelState {
    coeff: MsAdpcmCoeff,
    delta: i32,
    samp1: i16,
    samp2: i16,
}

impl ChannelState {
    #[inline]
    fn decode_nibble(&mut self, nibble: u8) -> i16 {
        let code = nibble & 0x0F;
        let error_delta = if code >= 8 {
            i32::from(code) - 16
        } else {
            i32::from(code)
        };
        let linear = (i64::from(self.samp1) * i64::from(self.coeff.c1)
            + i64::from(self.samp2) * i64::from(self.coeff.c2))
            / 256;
        let predicted = linear + i64::from(error_delta) * i64::from(self.delta);
        let sample = predicted.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
        self.samp2 = self.samp1;
        self.samp1 = sample;

        let next_delta =
            (i64::from(MS_ADPCM_ADAPTATION_TABLE[usize::from(code)]) * i64::from(self.delta)) / 256;
        self.delta = next_delta.clamp(16, i64::from(i32::MAX)) as i32;
        sample
    }
}

/// Decode one Microsoft ADPCM mono (`channels == 1`) or stereo (`channels == 2`)
/// block into signed 16-bit PCM samples (interleaved L, R for stereo).
///
/// Validates channel count, header length, predictor indices against `coeffs`,
/// and total output sample count against `max_samples` before allocating the
/// output buffer.
///
/// # Examples
///
/// ```
/// use formatkit_audio::{decode_ms_adpcm_block, MS_ADPCM_STANDARD_COEFFS};
///
/// // Mono block: predictor=0 (256, 0), delta=16, samp1=100, samp2=50, codes=[+1, -1].
/// let mut block = Vec::new();
/// block.push(0);
/// block.extend_from_slice(&16i16.to_le_bytes());
/// block.extend_from_slice(&100i16.to_le_bytes());
/// block.extend_from_slice(&50i16.to_le_bytes());
/// block.push(0x1F);
///
/// let pcm = decode_ms_adpcm_block(&block, 1, &MS_ADPCM_STANDARD_COEFFS, 16).unwrap();
/// assert_eq!(pcm, [50, 100, 116, 100]);
/// ```
pub fn decode_ms_adpcm_block(
    block: &[u8],
    channels: u16,
    coeffs: &[MsAdpcmCoeff],
    max_samples: usize,
) -> Result<Vec<i16>> {
    let ch_count = match channels {
        1 | 2 => usize::from(channels),
        _ => {
            return Err(Error::InvalidField {
                what: "MS ADPCM channels",
                value: u64::from(channels),
            });
        }
    };
    if coeffs.is_empty() {
        return Err(Error::InvalidField {
            what: "MS ADPCM coefficient count",
            value: 0,
        });
    }

    let header_len = 7 * ch_count;
    if block.len() < header_len {
        return Err(Error::Truncated {
            offset: 0,
            needed: header_len,
            available: block.len(),
        });
    }

    let nibble_bytes = block.len() - header_len;
    let total_samples = (2 * ch_count)
        .checked_add(
            nibble_bytes
                .checked_mul(2)
                .ok_or_else(|| Error::Malformed("MS ADPCM sample count overflow".into()))?,
        )
        .ok_or_else(|| Error::Malformed("MS ADPCM sample count overflow".into()))?;
    if total_samples > max_samples {
        return Err(Error::ResourceLimit {
            resource: "MS ADPCM samples",
            requested: total_samples as u64,
            limit: max_samples as u64,
        });
    }

    let mut pos = 0usize;
    let mut pred_indices = [0usize; 2];
    for slot in pred_indices.iter_mut().take(ch_count) {
        let idx = usize::from(block[pos]);
        pos += 1;
        if idx >= coeffs.len() {
            return Err(Error::InvalidField {
                what: "MS ADPCM predictor index",
                value: idx as u64,
            });
        }
        *slot = idx;
    }

    let mut deltas = [0i32; 2];
    for slot in deltas.iter_mut().take(ch_count) {
        let raw = i16::from_le_bytes([block[pos], block[pos + 1]]);
        pos += 2;
        *slot = i32::from(raw);
    }

    let mut samp1 = [0i16; 2];
    for slot in samp1.iter_mut().take(ch_count) {
        *slot = i16::from_le_bytes([block[pos], block[pos + 1]]);
        pos += 2;
    }

    let mut samp2 = [0i16; 2];
    for slot in samp2.iter_mut().take(ch_count) {
        *slot = i16::from_le_bytes([block[pos], block[pos + 1]]);
        pos += 2;
    }

    let mut states = [
        ChannelState {
            coeff: coeffs[pred_indices[0]],
            delta: deltas[0],
            samp1: samp1[0],
            samp2: samp2[0],
        },
        ChannelState {
            coeff: coeffs[pred_indices[if ch_count == 2 { 1 } else { 0 }]],
            delta: deltas[if ch_count == 2 { 1 } else { 0 }],
            samp1: samp1[if ch_count == 2 { 1 } else { 0 }],
            samp2: samp2[if ch_count == 2 { 1 } else { 0 }],
        },
    ];

    let mut out = Vec::with_capacity(total_samples);
    for state in states.iter().take(ch_count) {
        out.push(state.samp2);
    }
    for state in states.iter().take(ch_count) {
        out.push(state.samp1);
    }

    for &byte in &block[header_len..] {
        let hi = byte >> 4;
        let lo = byte & 0x0F;
        if ch_count == 1 {
            out.push(states[0].decode_nibble(hi));
            out.push(states[0].decode_nibble(lo));
        } else {
            out.push(states[0].decode_nibble(hi));
            out.push(states[1].decode_nibble(lo));
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_mono_and_stereo_blocks_with_adaptation_and_clamping() {
        // Mono block with predictor 1 (512, -256), delta 32, samp1 200, samp2 100.
        let mut mono = Vec::new();
        mono.push(1);
        mono.extend_from_slice(&32i16.to_le_bytes());
        mono.extend_from_slice(&200i16.to_le_bytes());
        mono.extend_from_slice(&100i16.to_le_bytes());
        mono.push(0x48); // +4 then -8

        let pcm = decode_ms_adpcm_block(&mono, 1, &MS_ADPCM_STANDARD_COEFFS, 16).unwrap();
        // Initial: 100, 200
        // Nibble +4: (200*512 + 100*-256)/256 + 4*32 = 300 + 128 = 428; delta = (307*32)/256 = 38
        // Nibble -8: (428*512 + 200*-256)/256 + (-8)*38 = 656 - 304 = 352
        assert_eq!(pcm, vec![100, 200, 428, 352]);

        // Stereo block: L uses predictor 0 (256, 0), R uses predictor 2 (0, 0).
        let mut stereo = Vec::new();
        stereo.extend_from_slice(&[0, 2]); // predictors L, R
        stereo.extend_from_slice(&16i16.to_le_bytes()); // delta L
        stereo.extend_from_slice(&20i16.to_le_bytes()); // delta R
        stereo.extend_from_slice(&100i16.to_le_bytes()); // samp1 L
        stereo.extend_from_slice(&(-50i16).to_le_bytes()); // samp1 R
        stereo.extend_from_slice(&80i16.to_le_bytes()); // samp2 L
        stereo.extend_from_slice(&(-25i16).to_le_bytes()); // samp2 R
        stereo.push(0x2E); // L=+2, R=-2

        let stereo_pcm = decode_ms_adpcm_block(&stereo, 2, &MS_ADPCM_STANDARD_COEFFS, 16).unwrap();
        // L: 80, 100, 100 + 2*16 = 132
        // R: -25, -50, 0 + (-2)*20 = -40
        assert_eq!(stereo_pcm, vec![80, -25, 100, -50, 132, -40]);
    }

    #[test]
    fn rejects_invalid_channels_short_blocks_bad_predictor_and_sample_limit() {
        assert!(matches!(
            decode_ms_adpcm_block(&[0u8; 16], 0, &MS_ADPCM_STANDARD_COEFFS, 16),
            Err(Error::InvalidField {
                what: "MS ADPCM channels",
                value: 0,
            })
        ));
        assert!(matches!(
            decode_ms_adpcm_block(&[0u8; 16], 3, &MS_ADPCM_STANDARD_COEFFS, 16),
            Err(Error::InvalidField {
                what: "MS ADPCM channels",
                value: 3,
            })
        ));
        assert!(matches!(
            decode_ms_adpcm_block(&[0u8; 6], 1, &MS_ADPCM_STANDARD_COEFFS, 16),
            Err(Error::Truncated { needed: 7, .. })
        ));
        let mut bad_pred = [0u8; 8];
        bad_pred[0] = 7;
        assert!(matches!(
            decode_ms_adpcm_block(&bad_pred, 1, &MS_ADPCM_STANDARD_COEFFS, 16),
            Err(Error::InvalidField {
                what: "MS ADPCM predictor index",
                value: 7,
            })
        ));
        let ok_block = [0u8; 8]; // 2 header samples + 2 nibble samples = 4
        assert!(matches!(
            decode_ms_adpcm_block(&ok_block, 1, &MS_ADPCM_STANDARD_COEFFS, 3),
            Err(Error::ResourceLimit {
                resource: "MS ADPCM samples",
                requested: 4,
                limit: 3,
            })
        ));
    }
}
