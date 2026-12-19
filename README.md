# Formatkit

**Stop rebuilding checked binary I/O, bounded codecs, pixel/audio transforms, and schema engines for every format.**

Writing binary parsers, editors, and converters repeatedly requires validating offsets, rejecting truncated input, capping decompression output, preserving existing byte layouts, and verifying edits against golden fixtures. Reimplementing those mechanisms per format produces duplicated code and inconsistent error handling.

Formatkit provides reusable, pure-Rust libraries for checked binary I/O, resource budgets, layout-aware editing, compression, image and audio processing, declarative schemas, and regression testing. You keep full control over your format's structure, validation rules, diagnostics, and supported operations.

Requires **Rust 1.94.1** or newer. Most crates support `no_std` with `alloc` (see [`no_std`](#no_std)).

## Quick Start

```sh
cargo add formatkit
# Enable optional crates/features as needed:
cargo add formatkit --features archive,codec,image,dds,deflate
```

```rust
use formatkit::core::{Error, Reader, Result};

fn read_framed_payload(bytes: &[u8]) -> Result<([u8; 4], &[u8])> {
    let mut reader = Reader::new(bytes);
    let tag = reader.array::<4>()?;
    let len = usize::try_from(reader.u32_le()?).map_err(|_| Error::Truncated {
        offset: reader.pos(),
        needed: usize::MAX,
        available: reader.remaining(),
    })?;
    let payload = reader.bytes(len)?;
    Ok((tag, payload))
}
```

## Umbrella vs. Standalone Crates

`formatkit` enables `core`, `layout`, `catalog`, and `runtime` with `default = ["std"]` and no optional crates enabled by default. Enable additional crates by task, or depend on individual workspace packages directly:

| Task | Umbrella features | Standalone crate(s) |
| --- | --- | --- |
| Checked I/O, checksums, budgets, Shift-JIS | *(included)*, `shift-jis` | `formatkit-core` |
| Layouts, IFF/RIFF trees, text/charmaps, offset rewrites | *(included)* | `formatkit-layout` |
| Format identities, capability manifests, runtime dispatch | *(included)* | `formatkit-catalog`, `formatkit-runtime` |
| Mounted archive browsing and extraction | `archive` | `formatkit-archive` |
| Packed pixels, palettes, tilemaps, glyphs, DXT | `pixel` | `formatkit-pixel` |
| Bounded LZ/RLE/Huffman/RefPack/RNC2/DEFLATE/LZMA codecs | `codec`, `deflate`, `lzma` | `formatkit-codec` |
| Bounded PNG, GIF (and raw GIF-LZW), PCX, TGA, PPM, DDS | `image`, `dds`, `deflate` | `formatkit-image` |
| Bounded WAV, IMA/MS ADPCM, MIDI (SMF), SoundFont 2 | `audio` | `formatkit-audio` |
| glTF 2.0 / GLB building, reading, and 3D transforms | `gltf`, `gltf-png` | `formatkit-gltf` |
| IPS, BPS, UPS binary patching and range diffing | `patch` | `formatkit-patch` |
| Declarative binary schema decode, verify, patch, JSON/CSV | `schema`, `schema-serde`, `schema-json`, `schema-csv` | `formatkit-schema` |
| Declarative asset-map IR and structural validator | `asset-map`, `asset-map-serde`, `asset-map-json` | `formatkit-asset-map` |
| External corpus discovery and golden-digest test harness | `corpus` | `formatkit-corpus`, `formatkit-corpus-test` |

> **Default feature differences:** Standalone crates can enable defaults that are opt-in through the umbrella. In particular, `shift-jis` (in `formatkit-core`) and `lzma` (in `formatkit-codec`) are default-enabled when consumed directly, but opt-in on `formatkit`. In the umbrella, `deflate` uses weak dependency forwarding and only activates DEFLATE support when `codec` or `image` is also enabled.

## Documentation & Guides

- [CAPABILITIES.md](CAPABILITIES.md) — Complete crate-by-crate mechanism inventory and decision guide
- [docs/NEW-KIT-ONBOARDING.md](docs/NEW-KIT-ONBOARDING.md) — Guide for building a new format kit on Formatkit
- [docs/NEW-FORMAT-CHECKLIST.md](docs/NEW-FORMAT-CHECKLIST.md) — Checklist for adding a new format owner
- [docs/capabilities.json](docs/capabilities.json) — Machine-readable capability index

## Packages

| Package | Responsibility |
| --- | --- |
| `formatkit` | Umbrella facade re-exporting core foundations and opt-in crates |
| `formatkit-core` | Checked byte/bit I/O, random-access sources, work budgets, checksums, math, pointer tables, and optional Shift-JIS text |
| `formatkit-layout` | Configured fields, declarative layouts, tables, IFF/RIFF trees, charmaps, text wrapping, string pools, resident edits, and offset-graph rewrites |
| `formatkit-catalog` | Open typed format identities, detection catalogs, capability manifests, and executable operation contracts |
| `formatkit-runtime` | Explicit owner-module composition (`Strict`/`Legacy`), resident writers, and operation dispatch |
| `formatkit-archive` | Mounted archive browsing, caller-sink extraction, injected traversal, and paired-storage mounts |
| `formatkit-pixel` | Packed pixels, palettes, planar tiles, glyph grids, Morton ordering, atlases, tilemaps (including Tiled `.tmx`/`.tsx`), and DXT/S3TC |
| `formatkit-codec` | Bounded LZSS/LZ77, RefPack, LH5, RNC2, LZO1X, BPE, DEFLATE/inflate/gzip, LZMA, Huffman, RLE, delta, and bit-unpack codecs |
| `formatkit-image` | Bounded PNG, GIF (including raw GIF-LZW with reusable scratch), PCX, TGA, PPM (`P6`), and optional DDS image codecs |
| `formatkit-audio` | Bounded WAV, IMA ADPCM, Microsoft ADPCM, Standard MIDI (SMF), and SoundFont 2 (SF2) codecs |
| `formatkit-gltf` | glTF 2.0 and GLB builder, strict GLB reader/writer, and 3D transform helpers in pure Rust (`formatkit-core`, optional PNG via `formatkit-image`, optional `libm`) |
| `formatkit-patch` | Binary diffing and IPS, BPS, UPS, and VLI patch creation, serialization, and policy-controlled application |
| `formatkit-schema` | Declarative binary schema IR (`formatkit.schema/1`), slot validity, decode, verify, patch, diffing, and schema-typed JSON/CSV interchange |
| `formatkit-asset-map` | Canonical `formatkit.asset-map.v1` declarative asset-map schema, structural validator, and optional JSON serialization |
| `formatkit-corpus` | Explicit-root external corpus discovery without any built-in sample set |
| `formatkit-corpus-test` | JSON test specs, golden digests, codec round-trip pairs, and sealed test packages |

See [CAPABILITIES.md](CAPABILITIES.md) for exact module paths, symbols, and selection guidance.

## `no_std`

Every library crate except `formatkit-corpus` and `formatkit-corpus-test` builds `no_std` + `alloc` with `default-features = false` (verified on `thumbv7em-none-eabi`). Enabling `std` adds host I/O and caching APIs without changing core behavior:

```toml
[features]
default = ["std"]
std = ["formatkit-core/std", "formatkit-layout/std"]

[dependencies]
formatkit-core = { version = "0.2", default-features = false, features = ["shift-jis"] }
formatkit-layout = { version = "0.2", default-features = false }
```

Key `std` / `libm` notes:
- `formatkit-core`: host file sources, `Pcm::write_wav`, and external-read budget helpers need `std`; trigonometric/quaternion helpers in `math` need `std` or `libm`.
- `formatkit-codec`: `lzma` uses `lzma-rs` and requires `std`.
- `formatkit-gltf`: `transform` requires `std` or `libm`.
- `formatkit-archive::extract`, `formatkit-catalog::DetectionContext::with_path`, and `formatkit-runtime::ResidentWriteOutput::write_to` require `std`.

`tools/check-no-std.sh` checks each supported library against a matrix of `no_std` feature combinations on `thumbv7em-none-eabi`.

## Verification

Ordinary tests use neutral synthetic fixtures and temporary files:

```sh
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
tools/check-no-std.sh
```

External test corpora are never bundled in this repository. When running real-corpus checks from a consumer workspace, configure `FORMATKIT_CORPUS_DIR` explicitly, run through `tools/run-corpus-safe.sh` with `FORMATKIT_CORPUS_REQUIRED=1`, and never enable `FORMATKIT_CORPUS_WRITE=1` against a frozen corpus. See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor gates and workflow details.

## License

MIT OR Apache-2.0. See [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), and [NOTICE](NOTICE).
