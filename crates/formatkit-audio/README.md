# formatkit-audio

Platform-neutral audio container and codec mechanisms for FormatKit:

- **`wav`**: RIFF/WAVE header/container encoding and parsing, `fact` chunk, and `smpl` sampler loop chunks.
- **`ima-adpcm`**: IMA ADPCM 4-bit block/stream decoding, nearest encoding, and exact re-encoding.
- **`smf`**: Standard MIDI File (SMF 1.0) bounded reader and writer.
- **`sf2`**: SoundFont 2.04 (`.sf2`) RIFF `sfbk` writer and bounded structural validator.

Every module is gated behind its own Cargo feature and supports `#![no_std]` + `alloc` (with `default-features = false`).
