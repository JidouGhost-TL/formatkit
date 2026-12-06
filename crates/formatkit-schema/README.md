# formatkit-schema

Declarative binary schema intermediate representation (IR), verifier, and
round-trip editing engine built on top of `formatkit-core` and
`formatkit-layout`.

## Design Principles

- **`no_std` + `alloc`**, **`#![forbid(unsafe_code)]`**: works in native CLIs,
  WebAssembly workbenches, and embedded environments.
- **Exact and sparse coverage**: `CoverageMode::Exact` enforces gapless tiling
  via `formatkit_layout::audit_exact_tiling`; `CoverageMode::Sparse` preserves
  every unmapped byte verbatim and verifies byte conservation on patch.
- **Guards, reversible transforms, mirror slots, and multi-range checksums**:
  declarative pre-/post-transform guards, reversible byte transforms,
  `CopyGroup` mirror synchronization, and ordered checksum re-signing.
- **Six composable body archetypes**: `SparseFields`, `RecordTable` (with
  tagged unions and sentinel rows), `Lut` (with bounds, monotonicity, and
  periodicity invariants), `PointerTable` (with `ClaimedReader` +
  `PlacementCanvas` relayout), `Container` (directory + conditional codec
  dispatch), and `Segmented` composition.
- **Decoupled raw byte framing vs. text decoding**: raw bytes are preserved
  independently of character-map decoding so untouched entries round-trip
  identically.
- **Optional serialization**: `serde`, `json` (`serde_json`), and zero-dependency
  RFC-4180 `csv` features.
