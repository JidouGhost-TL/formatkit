# formatkit

**Stop rebuilding checked binary I/O, bounded codecs, pixel/audio transforms, and schema engines for every format.**

`formatkit` is the umbrella facade crate for the Formatkit binary data toolkit. It re-exports the four core foundation crates by default and lets you opt into additional domain crates via Cargo features.

Requires **Rust 1.94.1** or newer. With `default-features = false`, the facade builds `no_std` + `alloc` (except `corpus` and `lzma`, which require `std`).

## Quick Start

```sh
cargo add formatkit
# Or enable optional crates/features as needed:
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

## Included by Default (`default = ["std"]`)

- `formatkit::core` (`formatkit-core`) — checked byte/bit I/O, sources, work budgets, checksums, math, and shared values
- `formatkit::layout` (`formatkit-layout`) — configured fields, records, tables, IFF/RIFF trees, charmaps, text pools, and layout-aware edits
- `formatkit::catalog` (`formatkit-catalog`) — open format identities, detection catalogs, capability manifests, and operation contracts
- `formatkit::runtime` (`formatkit-runtime`) — explicit owner-module composition and dispatch

## Optional Features

- `std` *(default)* — enables standard-library services across every enabled crate
- `shift-jis` — enables Shift-JIS/CP932 conversion tables in `formatkit-core`
- `archive` — `formatkit::archive` (`formatkit-archive`)
- `pixel` — `formatkit::pixel` (`formatkit-pixel`)
- `codec` — `formatkit::codec` (`formatkit-codec`)
- `image` — `formatkit::image` (`formatkit-image`: `png`, `gif`, `pcx`, `tga`, `ppm`)
- `dds` — enables `image` and `formatkit-image/dds`
- `deflate` — weakly forwards `deflate` to `formatkit-codec` and `formatkit-image` when those features are enabled
- `lzma` — enables `std`, `codec`, and `formatkit-codec/lzma`
- `audio` — `formatkit::audio` (`formatkit-audio`: `wav`, `ima-adpcm`, `ms-adpcm`, `smf`, `sf2`)
- `patch` — `formatkit::patch` (`formatkit-patch`)
- `gltf` / `gltf-png` — `formatkit::gltf` (`formatkit-gltf`, optionally with embedded PNG encoding)
- `schema` / `schema-serde` / `schema-json` / `schema-csv` — `formatkit::schema` (`formatkit-schema`)
- `asset-map` / `asset-map-serde` / `asset-map-json` — `formatkit::asset_map` (`formatkit-asset-map`)
- `corpus` — enables `std`, `formatkit::corpus`, and `formatkit::corpus_test`

Individual workspace crates can also be depended on directly without the umbrella.

## License

MIT OR Apache-2.0.
