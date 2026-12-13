# formatkit-asset-map

Canonical `formatkit.asset-map.v1` declarative asset-map schema types and
structural validator (`no_std` + `alloc`).

## Features

- `std` (default) — enables `std` support in `formatkit-core`, `serde`, and `serde_json`.
- `serde` — derives `Serialize` and `Deserialize` on all asset-map types.
- `json` — implies `serde` and enables `FormatkitAssetMapV1::from_json` / `to_json`
  and `AssetMapValue` JSON conversions.

## Scope

Contains only the platform-neutral `formatkit.asset-map.v1` schema model and
structural validation (`FormatkitAssetMapV1::check_structure`). Domain-specific
export, verification, and Markdown reporting live in downstream consumers.

## License

MIT OR Apache-2.0.
