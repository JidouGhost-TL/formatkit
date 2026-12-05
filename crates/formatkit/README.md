# formatkit

Umbrella re-export crate for the Formatkit platform-neutral binary data toolkit.

With `default = ["std"]`, `formatkit` re-exports the four core foundation crates:

- `formatkit::core` (`formatkit-core`) — checked bytes/bits, sources, work budgets, checksums, and shared values
- `formatkit::layout` (`formatkit-layout`) — configured fields, records, tables, chunks, IFF/RIFF, charmaps, and edits
- `formatkit::catalog` (`formatkit-catalog`) — open format identities, detection catalogs, and operation contracts
- `formatkit::runtime` (`formatkit-runtime`) — explicit owner-module composition and dispatch

## Optional features

`std` (default) enables the standard-library services of every enabled crate.
Without it the facade is `no_std` + `alloc`; `corpus` turns it back on.

Enable additional crates as needed:

- `archive` — `formatkit::archive` (`formatkit-archive`)
- `pixel` — `formatkit::pixel` (`formatkit-pixel`)
- `codec` — `formatkit::codec` (`formatkit-codec`)
- `image` — `formatkit::image` (`formatkit-image`: `png`, `gif`, `pcx`, `tga`)
- `dds` — enables `formatkit-image/dds`
- `deflate` — enables DEFLATE compression in `formatkit-codec` and `formatkit-image`
- `audio` — `formatkit::audio` (`formatkit-audio`: `wav`, `ima-adpcm`, `smf`, `sf2`)
- `patch` — `formatkit::patch` (`formatkit-patch`)
- `gltf` — `formatkit::gltf` (`formatkit-gltf`)
- `gltf-png` — enables `formatkit-gltf/png` embedded PNG texture encoding
- `corpus` — `formatkit::corpus` (`formatkit-corpus`) and `formatkit::corpus_test` (`formatkit-corpus-test`)

Individual crates can also be depended on directly without the umbrella.

## License

MIT OR Apache-2.0.
