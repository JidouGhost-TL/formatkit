//! Platform-neutral audio containers, codecs, and channel-block interleaving:
//! RIFF/WAVE, IMA ADPCM, Microsoft ADPCM, Standard MIDI Files (SMF 1.0), and
//! SoundFont 2.04 (`.sf2`).
//!
//! Channel-block deinterleaving and interleaving (`interleave`) is always
//! available. Each container/codec domain is independently feature-gated:
//! - `wav`: RIFF/WAVE headers, `smpl` loop chunks, and linear-PCM container parsing/encoding
//! - `ima-adpcm`: IMA ADPCM 4-bit decode, nearest encode, and exact re-encode
//! - `ms-adpcm`: Microsoft ADPCM mono/stereo 4-bit block decoder
//! - `smf`: Standard MIDI File 1.0 bounded reader and writer
//! - `sf2`: SoundFont 2.04 (`RIFF`/`sfbk`) writer and bounded validator
//!
//! Without the `std` feature, this crate is `#![no_std]` + `alloc`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

/// Channel-block deinterleaving and symmetric interleaving for multi-channel
/// byte streams.
pub mod interleave;
pub use interleave::{
    deinterleave_channel_blocks, interleave_channel_blocks, iter_channel_blocks, ChannelBlockIter,
    ChannelBlockLayout, TrailingBlockPolicy,
};

/// RIFF/WAVE container parsing, linear-PCM encoding, and `smpl` sampler loop chunks.
#[cfg(feature = "wav")]
pub mod wav;
#[cfg(all(feature = "wav", feature = "std"))]
pub use wav::write_wav_pcm;
#[cfg(feature = "wav")]
pub use wav::{
    decode_wav_pcm, encode_wav_pcm, encode_wav_pcm_with_loops, parse_wav, parse_wav_smpl_loops,
    wav_bytes_pcm_with_loops, wav_header_for_pcm, wav_header_pcm, wav_smpl_chunk, ParsedWav,
    WavFmt, WavFormatTag, WavLoop, WavLoopKind,
};

/// IMA ADPCM 4-bit block/stream decoding and encoding.
#[cfg(feature = "ima-adpcm")]
pub mod ima_adpcm;
#[cfg(feature = "ima-adpcm")]
pub use ima_adpcm::{
    decode_ima_adpcm_block, decode_ima_adpcm_codes, encode_ima_adpcm_block, encode_ima_adpcm_codes,
    encode_ima_adpcm_codes_exact, encode_ima_adpcm_codes_nearest, ImaAdpcmHeader, ImaAdpcmState,
    ImaHeaderSample, ImaNibbleOrder, IMA_INDEX_TABLE, IMA_MAX_STEP_INDEX, IMA_STEP_TABLE,
};

/// Microsoft ADPCM 4-bit mono and stereo block decoding.
#[cfg(feature = "ms-adpcm")]
pub mod ms_adpcm;
#[cfg(feature = "ms-adpcm")]
pub use ms_adpcm::{
    decode_ms_adpcm_block, MsAdpcmCoeff, MS_ADPCM_ADAPTATION_TABLE, MS_ADPCM_STANDARD_COEFFS,
};

/// Standard MIDI File (SMF 1.0) bounded reader and writer.
#[cfg(feature = "smf")]
pub mod smf;
#[cfg(feature = "smf")]
pub use smf::{
    read_smf, read_smf_vlq, write_smf, write_smf_vlq, SmfDivision, SmfEvent, SmfFile, SmfFormat,
    SmfLimits, SmfTimedEvent, SmfTrack, SmfWriteOptions, SMF_MAX_VLQ,
};

/// SoundFont 2.04 (`.sf2`) RIFF `sfbk` writer and bounded structural validator.
#[cfg(feature = "sf2")]
pub mod sf2;
#[cfg(feature = "sf2")]
pub use sf2::{
    validate_sf2, write_sf2, Sf2Font, Sf2Generator, Sf2Info, Sf2Instrument, Sf2Limits, Sf2Preset,
    Sf2Sample, Sf2SampleType, Sf2Summary, Sf2Zone,
};
