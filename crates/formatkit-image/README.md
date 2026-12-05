# `formatkit-image`

Platform-neutral, bounded image container codecs (`no_std` + `alloc`, `#![forbid(unsafe_code)]`):

- `png` — PNG decoding (`decode_png_rgba`) and RGBA encoding (`encode_png_rgba`; stored PNG works without `deflate`, compressed PNG uses the optional `deflate` feature)
- `gif` — GIF87a/89a decoding (`decode_gif`, `decode_gif_first_frame_rgba`) and GIF89a LZW encoding (`encode_gif`)
- `pcx` — PCX decoding (`decode_pcx_rgba`) and indexed/RGBA encoding (`encode_pcx_rgba`, `encode_pcx_indexed`)
- `tga` — Truevision TGA decoding (`decode_tga_rgba`) and indexed/RGBA encoding (`encode_tga_rgba`, `encode_tga_indexed`)
- `dds` — DirectDraw Surface decoding (`Dds::decode_with_limit`, `decode_dds_rgba`), encoding (`encode_dds_level`, `encode_dds_like`), and rect patching (`patch_dds_rects`)
