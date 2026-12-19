//! Big-endian IFF-85 `"FORM"` and little-endian `"RIFF"` container walkers.
//!
//! Validates the outer `"FORM"` / `"RIFF"` header (`u32 body_len` + 4-byte
//! `form_type`) and walks nested `(id[4], u32 chunk_len, payload)` chunks
//! strictly within `8 + body_len`, consuming an optional 1-byte even-alignment
//! pad when `chunk_len` is odd.

use crate::prelude::*;

use formatkit_core::{Endian, Error, Result, SourceRange};

/// Four-byte magic identifying a standard big-endian IFF-85 `FORM` container.
pub const IFF_FORM_MAGIC: [u8; 4] = *b"FORM";

/// Four-byte magic identifying a standard IFF/RIFF `LIST` group container.
pub const IFF_LIST_MAGIC: [u8; 4] = *b"LIST";

/// Four-byte magic identifying a standard IFF-85 `CAT ` concatenation group container.
pub const IFF_CAT_MAGIC: [u8; 4] = *b"CAT ";

/// Four-byte magic identifying a standard IFF-85 `PROP` property group container.
pub const IFF_PROP_MAGIC: [u8; 4] = *b"PROP";

/// Four-byte magic identifying a standard little-endian `RIFF` container.
pub const RIFF_MAGIC: [u8; 4] = *b"RIFF";

/// One chunk discovered inside an IFF-85 [`IffForm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IffChunk {
    /// Four-byte chunk identifier.
    pub id: [u8; 4],
    /// Byte offset of the chunk payload relative to the start of the `FORM` buffer.
    pub payload_offset: usize,
    /// Declared payload length in bytes (excluding any odd-length pad byte).
    pub payload_len: usize,
}

impl IffChunk {
    /// Project this chunk's payload extent as a [`SourceRange`].
    #[must_use]
    pub const fn span(&self) -> SourceRange {
        SourceRange::new(self.payload_offset as u64, self.payload_len as u64)
    }

    /// Read the odd-length alignment pad byte immediately following this
    /// chunk's payload in `input`, or `None` when `self.payload_len` is even
    /// or no byte exists at `self.payload_offset + self.payload_len`.
    #[must_use]
    pub fn pad_byte_in(&self, input: &[u8]) -> Option<u8> {
        if (self.payload_len & 1) == 0 {
            return None;
        }
        self.payload_offset
            .checked_add(self.payload_len)
            .and_then(|idx| input.get(idx).copied())
    }
}

/// Parsed outer header and child chunk index of an IFF-85 `FORM` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IffForm {
    /// Four-byte form type immediately following the `FORM` length field.
    pub form_type: [u8; 4],
    /// Declared byte length of the `FORM` body (including `form_type`).
    pub body_len: u32,
    /// Child chunks found in order within `8..8 + body_len`.
    pub chunks: Vec<IffChunk>,
}

/// How outer container and child chunk size fields are interpreted in an IFF/RIFF container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RiffSizeMode {
    /// Standard IFF/RIFF framing: size fields exclude their 8-byte `(magic/id, u32 len)` header
    /// (default).
    #[default]
    Exclusive,
    /// Header-inclusive variant: size fields include their 8-byte `(magic/id, u32 len)` header
    /// (requiring outer `size >= 12` and child `size >= 8`).
    Inclusive,
    /// Automatically detect exclusive vs. header-inclusive framing by checking container bounds:
    /// prefers standard [`RiffSizeMode::Exclusive`], falling back to header-inclusive outer sizing
    /// (with exclusive or header-inclusive child chunks) when exclusive framing fails.
    Auto,
}

/// Options controlling [`parse_riff_form_with_options`] and [`parse_iff_form_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct RiffParseOptions {
    /// Whether outer and/or child chunk length fields exclude or include their 8-byte headers
    /// (default [`RiffSizeMode::Exclusive`]).
    pub size_mode: RiffSizeMode,
    /// When `true`, clamp a final chunk (or container body) whose declared length extends past
    /// the available slice instead of returning [`formatkit_core::Error::Truncated`] (default `false`).
    pub allow_truncated_final_chunk: bool,
}

impl RiffParseOptions {
    /// Construct default [`RiffParseOptions`] (`RiffSizeMode::Exclusive`,
    /// `allow_truncated_final_chunk: false`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            size_mode: RiffSizeMode::Exclusive,
            allow_truncated_final_chunk: false,
        }
    }

    /// Set [`RiffParseOptions::size_mode`].
    #[must_use]
    pub const fn with_size_mode(mut self, size_mode: RiffSizeMode) -> Self {
        self.size_mode = size_mode;
        self
    }

    /// Set [`RiffParseOptions::allow_truncated_final_chunk`].
    #[must_use]
    pub const fn with_allow_truncated_final_chunk(mut self, allow: bool) -> Self {
        self.allow_truncated_final_chunk = allow;
        self
    }
}

#[inline]
fn read_four(bytes: &[u8], offset: usize) -> [u8; 4] {
    [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]
}

#[inline]
fn decode_u32(raw: [u8; 4], endian: Endian) -> u32 {
    match endian {
        Endian::Big => u32::from_be_bytes(raw),
        Endian::Little => u32::from_le_bytes(raw),
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_form_explicit(
    bytes: &[u8],
    magic: [u8; 4],
    endian: Endian,
    body_what: &'static str,
    chunk_what: &'static str,
    outer_inclusive: bool,
    child_inclusive: bool,
    allow_truncated_final_chunk: bool,
) -> Result<IffForm> {
    if bytes.len() < 12 {
        return Err(Error::Truncated {
            offset: 0,
            needed: 12,
            available: bytes.len(),
        });
    }
    let found_magic = read_four(bytes, 0);
    if found_magic != magic {
        return Err(Error::BadMagic {
            offset: 0,
            expected: u32::from_be_bytes(magic),
            found: u32::from_be_bytes(found_magic),
        });
    }

    let raw_size = decode_u32(read_four(bytes, 4), endian);
    let (body_len, form_end) = if outer_inclusive {
        if raw_size < 12 {
            return Err(Error::InvalidField {
                what: body_what,
                value: u64::from(raw_size),
            });
        }
        let body = raw_size - 8;
        let end = raw_size as usize;
        if end > bytes.len() && !allow_truncated_final_chunk {
            return Err(Error::Truncated {
                offset: 8,
                needed: body as usize,
                available: bytes.len() - 8,
            });
        }
        (body, end.min(bytes.len()))
    } else {
        if raw_size < 4 {
            return Err(Error::InvalidField {
                what: body_what,
                value: u64::from(raw_size),
            });
        }
        let end = 8usize
            .checked_add(raw_size as usize)
            .ok_or(Error::InvalidField {
                what: body_what,
                value: u64::from(raw_size),
            })?;
        if end > bytes.len() && !allow_truncated_final_chunk {
            return Err(Error::Truncated {
                offset: 8,
                needed: raw_size as usize,
                available: bytes.len() - 8,
            });
        }
        (raw_size, end.min(bytes.len()))
    };

    let form_type = read_four(bytes, 8);
    let mut chunks = Vec::new();
    let mut pos = 12usize;

    while pos < form_end {
        if form_end - pos < 8 {
            if allow_truncated_final_chunk {
                break;
            }
            return Err(Error::Truncated {
                offset: pos,
                needed: 8,
                available: form_end - pos,
            });
        }
        let id = read_four(bytes, pos);
        let raw_chunk_len = decode_u32(read_four(bytes, pos + 4), endian);
        let chunk_len = if child_inclusive {
            if raw_chunk_len < 8 {
                return Err(Error::InvalidField {
                    what: chunk_what,
                    value: u64::from(raw_chunk_len),
                });
            }
            (raw_chunk_len - 8) as usize
        } else {
            raw_chunk_len as usize
        };
        let payload_offset = pos + 8;
        let payload_end = payload_offset
            .checked_add(chunk_len)
            .ok_or(Error::InvalidField {
                what: chunk_what,
                value: chunk_len as u64,
            })?;
        if payload_end > form_end {
            if allow_truncated_final_chunk {
                let clamped_len = form_end - payload_offset;
                chunks.push(IffChunk {
                    id,
                    payload_offset,
                    payload_len: clamped_len,
                });
                break;
            }
            return Err(Error::Truncated {
                offset: payload_offset,
                needed: chunk_len,
                available: form_end - payload_offset,
            });
        }

        let has_pad = (chunk_len & 1) == 1 && payload_end < form_end;

        chunks.push(IffChunk {
            id,
            payload_offset,
            payload_len: chunk_len,
        });

        pos = if has_pad {
            payload_end + 1
        } else {
            payload_end
        };
    }

    Ok(IffForm {
        form_type,
        body_len,
        chunks,
    })
}

fn parse_form_with_endian(
    bytes: &[u8],
    magic: [u8; 4],
    endian: Endian,
    body_what: &'static str,
    chunk_what: &'static str,
    options: RiffParseOptions,
) -> Result<IffForm> {
    match options.size_mode {
        RiffSizeMode::Exclusive => parse_form_explicit(
            bytes,
            magic,
            endian,
            body_what,
            chunk_what,
            false,
            false,
            options.allow_truncated_final_chunk,
        ),
        RiffSizeMode::Inclusive => parse_form_explicit(
            bytes,
            magic,
            endian,
            body_what,
            chunk_what,
            true,
            true,
            options.allow_truncated_final_chunk,
        ),
        RiffSizeMode::Auto => {
            // 1. Standard exclusive outer + exclusive children.
            match parse_form_explicit(
                bytes,
                magic,
                endian,
                body_what,
                chunk_what,
                false,
                false,
                options.allow_truncated_final_chunk,
            ) {
                Ok(form) => Ok(form),
                Err(exclusive_err) => {
                    // 2. Header-inclusive outer + exclusive children.
                    if let Ok(form) = parse_form_explicit(
                        bytes,
                        magic,
                        endian,
                        body_what,
                        chunk_what,
                        true,
                        false,
                        options.allow_truncated_final_chunk,
                    ) {
                        return Ok(form);
                    }
                    // 3. Header-inclusive outer + header-inclusive children.
                    if let Ok(form) = parse_form_explicit(
                        bytes,
                        magic,
                        endian,
                        body_what,
                        chunk_what,
                        true,
                        true,
                        options.allow_truncated_final_chunk,
                    ) {
                        return Ok(form);
                    }
                    Err(exclusive_err)
                }
            }
        }
    }
}

/// Parse a big-endian IFF-85 `"FORM"` container and index its child chunks.
///
/// Validates `"FORM"` magic, big-endian `body_len >= 4`, `8 + body_len <= bytes.len()`,
/// and every nested chunk header and payload strictly within `8 + body_len`.
/// When a chunk has an odd `payload_len` and at least one byte remains before
/// `8 + body_len`, the trailing alignment pad byte is skipped.
pub fn parse_iff_form(bytes: &[u8]) -> Result<IffForm> {
    parse_iff_form_with_options(bytes, RiffParseOptions::new())
}

/// Parse a big-endian IFF-85 `"FORM"` container using explicit [`RiffParseOptions`].
pub fn parse_iff_form_with_options(bytes: &[u8], options: RiffParseOptions) -> Result<IffForm> {
    parse_form_with_endian(
        bytes,
        IFF_FORM_MAGIC,
        Endian::Big,
        "IFF FORM body_len",
        "IFF chunk length",
        options,
    )
}

/// Parse a little-endian `"RIFF"` container and index its child chunks.
///
/// Mirror of [`parse_iff_form`]: validates `"RIFF"` magic, little-endian
/// `body_len >= 4`, `8 + body_len <= bytes.len()`, and every nested chunk
/// header and payload strictly within `8 + body_len`.
pub fn parse_riff_form(bytes: &[u8]) -> Result<IffForm> {
    parse_riff_form_with_options(bytes, RiffParseOptions::new())
}

/// Parse a little-endian `"RIFF"` container using explicit [`RiffParseOptions`].
pub fn parse_riff_form_with_options(bytes: &[u8], options: RiffParseOptions) -> Result<IffForm> {
    parse_form_with_endian(
        bytes,
        RIFF_MAGIC,
        Endian::Little,
        "RIFF body_len",
        "RIFF chunk length",
        options,
    )
}

#[inline]
fn encode_u32(value: u32, endian: Endian) -> [u8; 4] {
    match endian {
        Endian::Big => value.to_be_bytes(),
        Endian::Little => value.to_le_bytes(),
    }
}

/// One chunk input for [`pack_iff_form_with_options`] and
/// [`pack_riff_form_with_options`], carrying an optional original odd-length
/// alignment pad byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IffPackChunk<'a> {
    /// Four-byte chunk identifier.
    pub id: [u8; 4],
    /// Chunk payload bytes.
    pub payload: &'a [u8],
    /// Optional original pad byte preserved when `payload.len()` is odd and
    /// [`IffPackOptions::preserve_pad_bytes`] is `true`.
    pub pad_byte: Option<u8>,
}

impl<'a> IffPackChunk<'a> {
    /// Construct a chunk with no explicit pad byte (uses the pack options'
    /// default pad byte when odd-length).
    #[must_use]
    pub const fn new(id: [u8; 4], payload: &'a [u8]) -> Self {
        Self {
            id,
            payload,
            pad_byte: None,
        }
    }

    /// Set [`Self::pad_byte`].
    #[must_use]
    pub const fn with_pad_byte(mut self, pad_byte: Option<u8>) -> Self {
        self.pad_byte = pad_byte;
        self
    }
}

/// Options controlling [`pack_iff_form_with_options`] and
/// [`pack_riff_form_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IffPackOptions {
    /// Outer and child size-field convention (default [`RiffSizeMode::Exclusive`]).
    pub size_mode: RiffSizeMode,
    /// When `true`, odd-length chunks emit their [`IffPackChunk::pad_byte`] if
    /// present, falling back to [`Self::default_pad_byte`]. When `false`
    /// (default), all odd-length chunks emit [`Self::default_pad_byte`] (`0x00`).
    pub preserve_pad_bytes: bool,
    /// Pad byte emitted for odd-length chunks when no original pad byte is
    /// preserved (default `0x00`).
    pub default_pad_byte: u8,
}

impl Default for IffPackOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl IffPackOptions {
    /// Construct canonical [`IffPackOptions`] (`RiffSizeMode::Exclusive`,
    /// `preserve_pad_bytes: false`, `default_pad_byte: 0x00`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            size_mode: RiffSizeMode::Exclusive,
            preserve_pad_bytes: false,
            default_pad_byte: 0x00,
        }
    }

    /// Set [`Self::size_mode`].
    #[must_use]
    pub const fn with_size_mode(mut self, size_mode: RiffSizeMode) -> Self {
        self.size_mode = size_mode;
        self
    }

    /// Set [`Self::preserve_pad_bytes`].
    #[must_use]
    pub const fn with_preserve_pad_bytes(mut self, preserve: bool) -> Self {
        self.preserve_pad_bytes = preserve;
        self
    }

    /// Set [`Self::default_pad_byte`].
    #[must_use]
    pub const fn with_default_pad_byte(mut self, pad_byte: u8) -> Self {
        self.default_pad_byte = pad_byte;
        self
    }
}

fn pack_container_chunks(
    magic: [u8; 4],
    form_type: [u8; 4],
    chunks: &[IffPackChunk<'_>],
    endian: Endian,
    options: IffPackOptions,
) -> Result<Vec<u8>> {
    let inclusive = matches!(options.size_mode, RiffSizeMode::Inclusive);
    let mut body_len = 4usize;
    for chunk in chunks {
        let payload = chunk.payload;
        let declared = if inclusive {
            payload.len().checked_add(8).ok_or(Error::InvalidField {
                what: "IFF/RIFF chunk length",
                value: payload.len() as u64,
            })?
        } else {
            payload.len()
        };
        if u32::try_from(declared).is_err() {
            return Err(Error::InvalidField {
                what: "IFF/RIFF chunk length",
                value: declared as u64,
            });
        }
        let padded = payload
            .len()
            .checked_add(payload.len() & 1)
            .and_then(|n| n.checked_add(8))
            .ok_or(Error::InvalidField {
                what: "IFF/RIFF container length",
                value: body_len as u64,
            })?;
        body_len = body_len.checked_add(padded).ok_or(Error::InvalidField {
            what: "IFF/RIFF container length",
            value: body_len as u64,
        })?;
    }

    let outer_declared = if inclusive {
        body_len.checked_add(8).ok_or(Error::InvalidField {
            what: "IFF/RIFF container length",
            value: body_len as u64,
        })?
    } else {
        body_len
    };
    let outer_u32 = u32::try_from(outer_declared).map_err(|_| Error::InvalidField {
        what: "IFF/RIFF container length",
        value: outer_declared as u64,
    })?;
    let total_len = body_len.checked_add(8).ok_or(Error::InvalidField {
        what: "IFF/RIFF container length",
        value: body_len as u64,
    })?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&encode_u32(outer_u32, endian));
    out.extend_from_slice(&form_type);
    for chunk in chunks {
        let payload = chunk.payload;
        let declared = if inclusive {
            (payload.len() + 8) as u32
        } else {
            payload.len() as u32
        };
        out.extend_from_slice(&chunk.id);
        out.extend_from_slice(&encode_u32(declared, endian));
        out.extend_from_slice(payload);
        if (payload.len() & 1) == 1 {
            let pad = if options.preserve_pad_bytes {
                chunk.pad_byte.unwrap_or(options.default_pad_byte)
            } else {
                options.default_pad_byte
            };
            out.push(pad);
        }
    }
    Ok(out)
}

fn pack_container(
    magic: [u8; 4],
    form_type: [u8; 4],
    chunks: &[([u8; 4], &[u8])],
    endian: Endian,
    inclusive: bool,
) -> Result<Vec<u8>> {
    let pack_chunks: Vec<IffPackChunk<'_>> = chunks
        .iter()
        .map(|&(id, payload)| IffPackChunk::new(id, payload))
        .collect();
    let options = IffPackOptions::new().with_size_mode(if inclusive {
        RiffSizeMode::Inclusive
    } else {
        RiffSizeMode::Exclusive
    });
    pack_container_chunks(magic, form_type, &pack_chunks, endian, options)
}

/// Pack a big-endian IFF-85 `"FORM"` container from flat `(id, payload)` chunks.
///
/// Odd-length chunk payloads are followed by a `0x00` even-alignment pad byte.
pub fn pack_iff_form(form_type: [u8; 4], chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>> {
    pack_container(IFF_FORM_MAGIC, form_type, chunks, Endian::Big, false)
}

/// Pack a big-endian IFF-85 `"FORM"` container with explicit [`IffPackOptions`],
/// optionally preserving original odd-length chunk pad bytes.
///
/// # Examples
///
/// ```
/// use formatkit_layout::{
///     IffPackChunk, IffPackOptions, pack_iff_form_with_options, parse_iff_form,
/// };
///
/// let chunk = IffPackChunk::new(*b"ODD ", b"abc").with_pad_byte(Some(0xFF));
/// let opts = IffPackOptions::new().with_preserve_pad_bytes(true);
/// let packed = pack_iff_form_with_options(*b"TEST", &[chunk], opts).unwrap();
/// let parsed = parse_iff_form(&packed).unwrap();
/// assert_eq!(parsed.chunks[0].pad_byte_in(&packed), Some(0xFF));
/// ```
pub fn pack_iff_form_with_options(
    form_type: [u8; 4],
    chunks: &[IffPackChunk<'_>],
    options: IffPackOptions,
) -> Result<Vec<u8>> {
    pack_container_chunks(IFF_FORM_MAGIC, form_type, chunks, Endian::Big, options)
}

/// Pack a little-endian `"RIFF"` container with explicit [`IffPackOptions`],
/// optionally preserving original odd-length chunk pad bytes.
pub fn pack_riff_form_with_options(
    form_type: [u8; 4],
    chunks: &[IffPackChunk<'_>],
    options: IffPackOptions,
) -> Result<Vec<u8>> {
    pack_container_chunks(RIFF_MAGIC, form_type, chunks, Endian::Little, options)
}

/// Pack a big-endian IFF-85 `"LIST"` container from flat `(id, payload)` chunks.
///
/// Odd-length chunk payloads are followed by a `0x00` even-alignment pad byte.
pub fn pack_iff_list(list_type: [u8; 4], chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>> {
    pack_container(*b"LIST", list_type, chunks, Endian::Big, false)
}

/// Pack a little-endian `"RIFF"` container from flat `(id, payload)` chunks.
///
/// Odd-length chunk payloads are followed by a `0x00` even-alignment pad byte.
pub fn pack_riff_form(form_type: [u8; 4], chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>> {
    pack_riff_form_with_size_mode(form_type, chunks, RiffSizeMode::Exclusive)
}

/// Pack a little-endian `"RIFF"` container using the given [`RiffSizeMode`].
///
/// [`RiffSizeMode::Exclusive`] and [`RiffSizeMode::Auto`] emit standard
/// header-exclusive chunk lengths; [`RiffSizeMode::Inclusive`] includes the
/// 8-byte `(magic/id, u32 len)` header in both outer and child size fields.
pub fn pack_riff_form_with_size_mode(
    form_type: [u8; 4],
    chunks: &[([u8; 4], &[u8])],
    mode: RiffSizeMode,
) -> Result<Vec<u8>> {
    let inclusive = matches!(mode, RiffSizeMode::Inclusive);
    pack_container(RIFF_MAGIC, form_type, chunks, Endian::Little, inclusive)
}

/// Pack a little-endian `"LIST"` chunk from flat `(id, payload)` chunks.
///
/// Odd-length chunk payloads are followed by a `0x00` even-alignment pad byte.
pub fn pack_riff_list(list_type: [u8; 4], chunks: &[([u8; 4], &[u8])]) -> Result<Vec<u8>> {
    pack_container(*b"LIST", list_type, chunks, Endian::Little, false)
}

/// Options controlling bounded recursive IFF/RIFF group traversal in
/// [`parse_iff_tree`] and [`parse_riff_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IffTreeOptions {
    /// Maximum nesting depth allowed (root container is depth `0`; direct
    /// children are depth `1`; default `16`).
    pub max_depth: usize,
    /// Maximum total nodes (including the root container) allowed before
    /// returning [`Error::ResourceLimit`] (default `4096`).
    pub max_nodes: usize,
    /// How outer and child chunk size fields are interpreted (default
    /// [`RiffSizeMode::Exclusive`]).
    pub size_mode: RiffSizeMode,
    /// When `true`, clamp a final truncated chunk or group body to the
    /// enclosing boundary instead of returning [`Error::Truncated`] (default
    /// `false`).
    pub allow_truncated_final_chunk: bool,
}

impl Default for IffTreeOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl IffTreeOptions {
    /// Construct default [`IffTreeOptions`] (`max_depth: 16`, `max_nodes: 4096`,
    /// `size_mode: RiffSizeMode::Exclusive`, `allow_truncated_final_chunk: false`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_depth: 16,
            max_nodes: 4096,
            size_mode: RiffSizeMode::Exclusive,
            allow_truncated_final_chunk: false,
        }
    }

    /// Set [`Self::max_depth`].
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Set [`Self::max_nodes`].
    #[must_use]
    pub const fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    /// Set [`Self::size_mode`].
    #[must_use]
    pub const fn with_size_mode(mut self, size_mode: RiffSizeMode) -> Self {
        self.size_mode = size_mode;
        self
    }

    /// Set [`Self::allow_truncated_final_chunk`].
    #[must_use]
    pub const fn with_allow_truncated_final_chunk(mut self, allow: bool) -> Self {
        self.allow_truncated_final_chunk = allow;
        self
    }
}

/// One node in a recursively parsed IFF or RIFF container tree.
///
/// Group containers (`FORM`, `LIST`, `CAT `, `PROP`, and `RIFF` in RIFF trees)
/// populate [`Self::group_type`] and [`Self::children`]; leaf chunks leave
/// [`Self::group_type`] as `None` and [`Self::children`] empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IffTreeNode {
    /// Four-byte chunk or group identifier.
    pub id: [u8; 4],
    /// Four-byte group type (`formType` / `listType` / `catType` / `propType`)
    /// for group containers, or `None` for leaf chunks.
    pub group_type: Option<[u8; 4]>,
    /// Byte offset of the 8-byte `(id, size)` header in the input buffer.
    pub header_offset: usize,
    /// Byte offset of the payload in the input buffer (for group containers,
    /// this points to the 4-byte `group_type` and children begin at
    /// `payload_offset + 4`).
    pub payload_offset: usize,
    /// Payload length in bytes (excluding any odd-length pad byte).
    pub payload_len: usize,
    /// Child nodes for group containers; empty for leaf chunks.
    pub children: Vec<IffTreeNode>,
}

impl IffTreeNode {
    /// Project this node's payload extent as a [`SourceRange`].
    #[must_use]
    pub const fn span(&self) -> SourceRange {
        SourceRange::new(self.payload_offset as u64, self.payload_len as u64)
    }

    /// Project this node's 8-byte `(id, size)` header as a [`SourceRange`].
    #[must_use]
    pub const fn header_span(&self) -> SourceRange {
        SourceRange::new(self.header_offset as u64, 8)
    }

    /// Return `true` when this node is a group container (`FORM`, `LIST`,
    /// `CAT `, `PROP`, or `RIFF`).
    #[must_use]
    pub const fn is_group(&self) -> bool {
        self.group_type.is_some()
    }

    /// Read the odd-length alignment pad byte immediately following this
    /// node's payload in `input`, or `None` when `self.payload_len` is even
    /// or no byte exists at `self.payload_offset + self.payload_len`.
    #[must_use]
    pub fn pad_byte_in(&self, input: &[u8]) -> Option<u8> {
        if (self.payload_len & 1) == 0 {
            return None;
        }
        self.payload_offset
            .checked_add(self.payload_len)
            .and_then(|idx| input.get(idx).copied())
    }
}

#[inline]
const fn is_iff_group_id(id: [u8; 4]) -> bool {
    matches!(&id, b"FORM" | b"LIST" | b"CAT " | b"PROP")
}

#[inline]
const fn is_riff_group_id(id: [u8; 4]) -> bool {
    matches!(&id, b"RIFF" | b"LIST" | b"FORM" | b"CAT " | b"PROP")
}

#[allow(clippy::too_many_arguments)]
fn parse_tree_node(
    bytes: &[u8],
    offset: usize,
    bound_end: usize,
    endian: Endian,
    is_group: fn([u8; 4]) -> bool,
    size_inclusive: bool,
    child_inclusive: bool,
    allow_truncated_final_chunk: bool,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    node_count: &mut usize,
) -> Result<(IffTreeNode, usize)> {
    if depth > max_depth {
        return Err(Error::ResourceLimit {
            resource: "IFF/RIFF tree depth",
            requested: depth as u64,
            limit: max_depth as u64,
        });
    }
    let next_count = node_count.saturating_add(1);
    if next_count > max_nodes {
        return Err(Error::ResourceLimit {
            resource: "IFF/RIFF tree nodes",
            requested: next_count as u64,
            limit: max_nodes as u64,
        });
    }
    *node_count = next_count;

    if bound_end - offset < 8 {
        return Err(Error::Truncated {
            offset,
            needed: 8,
            available: bound_end - offset,
        });
    }

    let id = read_four(bytes, offset);
    let raw_size = decode_u32(read_four(bytes, offset + 4), endian);
    let payload_offset = offset + 8;

    let declared_payload_len = if size_inclusive {
        if raw_size < 8 {
            return Err(Error::InvalidField {
                what: "IFF/RIFF chunk length",
                value: u64::from(raw_size),
            });
        }
        (raw_size - 8) as usize
    } else {
        raw_size as usize
    };

    let raw_payload_end =
        payload_offset
            .checked_add(declared_payload_len)
            .ok_or(Error::InvalidField {
                what: "IFF/RIFF chunk length",
                value: declared_payload_len as u64,
            })?;

    let (payload_len, payload_end) = if raw_payload_end > bound_end {
        if allow_truncated_final_chunk {
            (bound_end - payload_offset, bound_end)
        } else {
            return Err(Error::Truncated {
                offset: payload_offset,
                needed: declared_payload_len,
                available: bound_end - payload_offset,
            });
        }
    } else {
        (declared_payload_len, raw_payload_end)
    };

    let has_pad = (payload_len & 1) == 1 && payload_end < bound_end;
    let next_pos = if has_pad {
        payload_end + 1
    } else {
        payload_end
    };

    if !is_group(id) {
        return Ok((
            IffTreeNode {
                id,
                group_type: None,
                header_offset: offset,
                payload_offset,
                payload_len,
                children: Vec::new(),
            },
            next_pos,
        ));
    }

    if payload_len < 4 {
        return Err(Error::InvalidField {
            what: "IFF/RIFF group body_len",
            value: payload_len as u64,
        });
    }

    let group_type = read_four(bytes, payload_offset);
    let mut children = Vec::new();
    let mut pos = payload_offset + 4;

    while pos < payload_end {
        if payload_end - pos < 8 {
            if allow_truncated_final_chunk {
                break;
            }
            return Err(Error::Truncated {
                offset: pos,
                needed: 8,
                available: payload_end - pos,
            });
        }
        let (child, child_next) = parse_tree_node(
            bytes,
            pos,
            payload_end,
            endian,
            is_group,
            child_inclusive,
            child_inclusive,
            allow_truncated_final_chunk,
            depth + 1,
            max_depth,
            max_nodes,
            node_count,
        )?;
        children.push(child);
        pos = child_next;
    }

    Ok((
        IffTreeNode {
            id,
            group_type: Some(group_type),
            header_offset: offset,
            payload_offset,
            payload_len,
            children,
        },
        next_pos,
    ))
}

#[allow(clippy::too_many_arguments)]
fn parse_tree_explicit(
    bytes: &[u8],
    endian: Endian,
    expected_root_magic: [u8; 4],
    is_root_valid: fn([u8; 4]) -> bool,
    is_group: fn([u8; 4]) -> bool,
    outer_inclusive: bool,
    child_inclusive: bool,
    options: IffTreeOptions,
) -> Result<IffTreeNode> {
    if bytes.len() < 12 {
        return Err(Error::Truncated {
            offset: 0,
            needed: 12,
            available: bytes.len(),
        });
    }
    let found_magic = read_four(bytes, 0);
    if !is_root_valid(found_magic) {
        return Err(Error::BadMagic {
            offset: 0,
            expected: u32::from_be_bytes(expected_root_magic),
            found: u32::from_be_bytes(found_magic),
        });
    }
    let mut node_count = 0usize;
    let (root, _) = parse_tree_node(
        bytes,
        0,
        bytes.len(),
        endian,
        is_group,
        outer_inclusive,
        child_inclusive,
        options.allow_truncated_final_chunk,
        0,
        options.max_depth,
        options.max_nodes,
        &mut node_count,
    )?;
    Ok(root)
}

fn parse_tree_with_endian(
    bytes: &[u8],
    endian: Endian,
    expected_root_magic: [u8; 4],
    is_root_valid: fn([u8; 4]) -> bool,
    is_group: fn([u8; 4]) -> bool,
    options: IffTreeOptions,
) -> Result<IffTreeNode> {
    match options.size_mode {
        RiffSizeMode::Exclusive => parse_tree_explicit(
            bytes,
            endian,
            expected_root_magic,
            is_root_valid,
            is_group,
            false,
            false,
            options,
        ),
        RiffSizeMode::Inclusive => parse_tree_explicit(
            bytes,
            endian,
            expected_root_magic,
            is_root_valid,
            is_group,
            true,
            true,
            options,
        ),
        RiffSizeMode::Auto => {
            match parse_tree_explicit(
                bytes,
                endian,
                expected_root_magic,
                is_root_valid,
                is_group,
                false,
                false,
                options,
            ) {
                Ok(tree) => Ok(tree),
                Err(exclusive_err) => {
                    if let Ok(tree) = parse_tree_explicit(
                        bytes,
                        endian,
                        expected_root_magic,
                        is_root_valid,
                        is_group,
                        true,
                        false,
                        options,
                    ) {
                        return Ok(tree);
                    }
                    if let Ok(tree) = parse_tree_explicit(
                        bytes,
                        endian,
                        expected_root_magic,
                        is_root_valid,
                        is_group,
                        true,
                        true,
                        options,
                    ) {
                        return Ok(tree);
                    }
                    Err(exclusive_err)
                }
            }
        }
    }
}

/// Recursively parse a big-endian IFF-85 container tree (`FORM`, `LIST`, `CAT `,
/// and `PROP` group containers) with bounded depth and node counts.
///
/// # Examples
///
/// ```
/// use formatkit_layout::{
///     pack_iff_form, pack_iff_list, parse_iff_tree, IffTreeOptions,
/// };
///
/// let inner = pack_iff_form(*b"ITEM", &[(*b"DATA", b"hello")]).unwrap();
/// let root = pack_iff_list(*b"PACK", &[(*b"FORM", &inner[8..])]).unwrap();
/// let tree = parse_iff_tree(&root, IffTreeOptions::new()).unwrap();
/// assert_eq!(tree.id, *b"LIST");
/// assert_eq!(tree.group_type, Some(*b"PACK"));
/// assert_eq!(tree.children.len(), 1);
/// assert_eq!(tree.children[0].group_type, Some(*b"ITEM"));
/// assert_eq!(tree.children[0].children[0].id, *b"DATA");
/// ```
pub fn parse_iff_tree(bytes: &[u8], options: IffTreeOptions) -> Result<IffTreeNode> {
    parse_tree_with_endian(
        bytes,
        Endian::Big,
        IFF_FORM_MAGIC,
        is_iff_group_id,
        is_iff_group_id,
        options,
    )
}

/// Recursively parse a little-endian RIFF container tree (`RIFF`, `LIST`,
/// `FORM`, `CAT `, and `PROP` group containers) with bounded depth and node
/// counts.
pub fn parse_riff_tree(bytes: &[u8], options: IffTreeOptions) -> Result<IffTreeNode> {
    #[inline]
    const fn is_riff_root(id: [u8; 4]) -> bool {
        matches!(&id, b"RIFF" | b"LIST" | b"CAT " | b"PROP")
    }
    parse_tree_with_endian(
        bytes,
        Endian::Little,
        RIFF_MAGIC,
        is_riff_root,
        is_riff_group_id,
        options,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_form(form_type: [u8; 4], chunks: &[([u8; 4], &[u8], bool)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&form_type);
        for &(id, payload, pad_odd) in chunks {
            body.extend_from_slice(&id);
            body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            body.extend_from_slice(payload);
            if (payload.len() & 1) == 1 && pad_odd {
                body.push(0);
            }
        }
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&IFF_FORM_MAGIC);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn parses_even_and_odd_padded_chunks_and_ignores_trailing_carrier_bytes() {
        let mut bytes = build_form(
            *b"TEST",
            &[
                (*b"HDR ", b"abcd", true),
                (*b"ODD ", b"123", true),
                (*b"TAIL", b"xy", true),
            ],
        );
        bytes.extend_from_slice(b"carrier");

        let form = parse_iff_form(&bytes).unwrap();
        assert_eq!(form.form_type, *b"TEST");
        assert_eq!(form.chunks.len(), 3);
        assert_eq!(
            form.chunks[0],
            IffChunk {
                id: *b"HDR ",
                payload_offset: 20,
                payload_len: 4,
            }
        );
        assert_eq!(
            form.chunks[1],
            IffChunk {
                id: *b"ODD ",
                payload_offset: 32,
                payload_len: 3,
            }
        );
        assert_eq!(form.chunks[1].pad_byte_in(&bytes), Some(0));
        // 32 + 3 + 1 pad = 36 header -> 44 payload
        assert_eq!(
            form.chunks[2],
            IffChunk {
                id: *b"TAIL",
                payload_offset: 44,
                payload_len: 2,
            }
        );
    }

    #[test]
    fn accepts_unpadded_final_odd_chunk_at_form_boundary() {
        let bytes = build_form(*b"DEMO", &[(*b"LAST", b"abc", false)]);
        let form = parse_iff_form(&bytes).unwrap();
        assert_eq!(form.chunks.len(), 1);
        assert_eq!(form.chunks[0].payload_len, 3);
    }

    #[test]
    fn rejects_bad_magic_short_body_and_out_of_bounds_chunks() {
        assert!(matches!(
            parse_iff_form(b"FORM\0\0\0"),
            Err(Error::Truncated { needed: 12, .. })
        ));
        assert!(matches!(
            parse_iff_form(b"RIFF\0\0\0\x04WAVE"),
            Err(Error::BadMagic { offset: 0, .. })
        ));
        assert!(matches!(
            parse_iff_form(b"FORM\0\0\0\x03TEST"),
            Err(Error::InvalidField {
                what: "IFF FORM body_len",
                value: 3,
            })
        ));
        assert!(matches!(
            parse_iff_form(b"FORM\0\0\0\x20TEST"),
            Err(Error::Truncated {
                offset: 8,
                needed: 32,
                available: 4,
            })
        ));

        // Chunk declares 10 bytes when only 2 remain in FORM.
        let bad_chunk = b"FORM\0\0\0\x0eTESTDATA\0\0\0\x0a!!";
        assert!(matches!(
            parse_iff_form(bad_chunk),
            Err(Error::Truncated { needed: 10, .. })
        ));

        // Truncated child chunk header (< 8 bytes remaining).
        let short_child = b"FORM\0\0\0\x08TESTABCD";
        assert!(matches!(
            parse_iff_form(short_child),
            Err(Error::Truncated {
                offset: 12,
                needed: 8,
                available: 4,
            })
        ));
    }

    #[test]
    fn parses_little_endian_riff_chunks_and_rejects_form_magic() {
        let mut body = Vec::new();
        body.extend_from_slice(b"WAVE");
        body.extend_from_slice(b"ODD ");
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(b"xyz");
        body.push(0);
        body.extend_from_slice(b"data");
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 4]);

        let mut riff = Vec::new();
        riff.extend_from_slice(&RIFF_MAGIC);
        riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
        riff.extend_from_slice(&body);
        riff.extend_from_slice(b"extra");

        let form = parse_riff_form(&riff).unwrap();
        assert_eq!(form.form_type, *b"WAVE");
        assert_eq!(form.body_len as usize, body.len());
        assert_eq!(form.chunks.len(), 2);
        assert_eq!(
            form.chunks[0],
            IffChunk {
                id: *b"ODD ",
                payload_offset: 20,
                payload_len: 3,
            }
        );
        assert_eq!(form.chunks[0].pad_byte_in(&riff), Some(0));
        assert_eq!(
            form.chunks[1],
            IffChunk {
                id: *b"data",
                payload_offset: 32,
                payload_len: 4,
            }
        );
        assert_eq!(form.chunks[1].pad_byte_in(&riff), None);
        assert!(matches!(
            parse_riff_form(b"FORM\x04\x00\x00\x00TEST"),
            Err(Error::BadMagic { offset: 0, .. })
        ));
    }

    #[test]
    fn riff_size_mode_inclusive_auto_and_truncated_final_chunk() {
        // 1. Header-inclusive outer RIFF + exclusive child chunks (detected by Auto)
        let mut outer_incl = Vec::new();
        outer_incl.extend_from_slice(&RIFF_MAGIC);
        // Total length = 12 (RIFF+size+type) + 8 (CODE+len) + 4 (payload) = 24
        outer_incl.extend_from_slice(&24u32.to_le_bytes());
        outer_incl.extend_from_slice(b"SCR ");
        outer_incl.extend_from_slice(b"CODE");
        outer_incl.extend_from_slice(&4u32.to_le_bytes());
        outer_incl.extend_from_slice(&[0x10, 0x20, 0x30, 0x40]);

        assert!(matches!(
            parse_riff_form(&outer_incl),
            Err(Error::Truncated {
                offset: 8,
                needed: 24,
                available: 16,
            })
        ));
        let auto_form = parse_riff_form_with_options(
            &outer_incl,
            RiffParseOptions::new().with_size_mode(RiffSizeMode::Auto),
        )
        .unwrap();
        assert_eq!(auto_form.form_type, *b"SCR ");
        assert_eq!(auto_form.body_len, 16);
        assert_eq!(auto_form.chunks.len(), 1);
        assert_eq!(auto_form.chunks[0].id, *b"CODE");
        assert_eq!(auto_form.chunks[0].payload_offset, 20);
        assert_eq!(auto_form.chunks[0].payload_len, 4);

        // 2. Fully header-inclusive RIFF (both outer and child chunk sizes include 8-byte header)
        let mut full_incl = Vec::new();
        full_incl.extend_from_slice(&RIFF_MAGIC);
        full_incl.extend_from_slice(&24u32.to_le_bytes());
        full_incl.extend_from_slice(b"INCL");
        full_incl.extend_from_slice(b"DATA");
        full_incl.extend_from_slice(&12u32.to_le_bytes()); // 8-byte header + 4-byte payload
        full_incl.extend_from_slice(b"WXYZ");

        let incl_form = parse_riff_form_with_options(
            &full_incl,
            RiffParseOptions::new().with_size_mode(RiffSizeMode::Inclusive),
        )
        .unwrap();
        assert_eq!(incl_form.form_type, *b"INCL");
        assert_eq!(incl_form.chunks.len(), 1);
        assert_eq!(incl_form.chunks[0].id, *b"DATA");
        assert_eq!(incl_form.chunks[0].payload_len, 4);

        let auto_incl = parse_riff_form_with_options(
            &full_incl,
            RiffParseOptions::new().with_size_mode(RiffSizeMode::Auto),
        )
        .unwrap();
        assert_eq!(auto_incl, incl_form);

        // Inclusive rejects outer size < 12 or child size < 8
        assert!(matches!(
            parse_riff_form_with_options(
                b"RIFF\x08\x00\x00\x00TEST",
                RiffParseOptions::new().with_size_mode(RiffSizeMode::Inclusive),
            ),
            Err(Error::InvalidField { value: 8, .. })
        ));
        assert!(matches!(
            parse_riff_form_with_options(
                b"RIFF\x14\x00\x00\x00TESTBAD \x04\x00\x00\x00",
                RiffParseOptions::new().with_size_mode(RiffSizeMode::Inclusive),
            ),
            Err(Error::InvalidField { value: 4, .. })
        ));

        // 3. allow_truncated_final_chunk clamps truncated payload within bounded slice
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&RIFF_MAGIC);
        trunc.extend_from_slice(&200u32.to_le_bytes());
        trunc.extend_from_slice(b"WAVE");
        trunc.extend_from_slice(b"fmt ");
        trunc.extend_from_slice(&4u32.to_le_bytes());
        trunc.extend_from_slice(&[1, 2, 3, 4]);
        trunc.extend_from_slice(b"data");
        trunc.extend_from_slice(&100u32.to_le_bytes());
        trunc.extend_from_slice(b"part");

        assert!(parse_riff_form(&trunc).is_err());
        let clamped = parse_riff_form_with_options(
            &trunc,
            RiffParseOptions::new().with_allow_truncated_final_chunk(true),
        )
        .unwrap();
        assert_eq!(clamped.chunks.len(), 2);
        assert_eq!(clamped.chunks[0].payload_len, 4);
        assert_eq!(clamped.chunks[1].id, *b"data");
        assert_eq!(clamped.chunks[1].payload_len, 4);
    }

    #[test]
    fn pack_iff_and_riff_round_trip_with_odd_padding_and_size_modes() {
        let chunks: &[([u8; 4], &[u8])] =
            &[(*b"HDR ", b"abcd"), (*b"ODD ", b"123"), (*b"TAIL", b"xy")];

        let iff = pack_iff_form(*b"TEST", chunks).unwrap();
        let parsed_iff = parse_iff_form(&iff).unwrap();
        assert_eq!(parsed_iff.form_type, *b"TEST");
        assert_eq!(parsed_iff.chunks.len(), 3);
        assert_eq!(
            &iff[parsed_iff.chunks[1].payload_offset
                ..parsed_iff.chunks[1].payload_offset + parsed_iff.chunks[1].payload_len],
            b"123"
        );
        // Odd pad byte is 0x00.
        assert_eq!(iff[parsed_iff.chunks[1].payload_offset + 3], 0x00);

        let riff = pack_riff_form(*b"WAVE", chunks).unwrap();
        let parsed_riff = parse_riff_form(&riff).unwrap();
        assert_eq!(parsed_riff.form_type, *b"WAVE");
        assert_eq!(parsed_riff.chunks.len(), 3);

        let riff_incl =
            pack_riff_form_with_size_mode(*b"INCL", chunks, RiffSizeMode::Inclusive).unwrap();
        let parsed_incl = parse_riff_form_with_options(
            &riff_incl,
            RiffParseOptions::new().with_size_mode(RiffSizeMode::Inclusive),
        )
        .unwrap();
        assert_eq!(parsed_incl.form_type, *b"INCL");
        assert_eq!(parsed_incl.chunks.len(), 3);

        let iff_list = pack_iff_list(*b"INFO", &[(*b"INAM", b"abc")]).unwrap();
        assert_eq!(&iff_list[..4], b"LIST");
        assert_eq!(&iff_list[8..12], b"INFO");
        assert_eq!(iff_list.len(), 12 + 8 + 3 + 1);

        let riff_list = pack_riff_list(*b"INFO", &[(*b"INAM", b"abc")]).unwrap();
        assert_eq!(&riff_list[..4], b"LIST");
        assert_eq!(&riff_list[8..12], b"INFO");
        assert_eq!(u32::from_le_bytes(riff_list[4..8].try_into().unwrap()), 16);
    }

    #[test]
    fn preserves_nonzero_odd_pad_bytes_and_handles_parity_changes() {
        // Build a big-endian IFF FORM with an odd chunk padded with 0xA5 and an even chunk.
        let mut raw_iff = Vec::new();
        raw_iff.extend_from_slice(&IFF_FORM_MAGIC);
        raw_iff.extend_from_slice(&28u32.to_be_bytes()); // 4 (type) + 8+3+1 + 8+4 = 28
        raw_iff.extend_from_slice(b"TEST");
        raw_iff.extend_from_slice(b"ODD ");
        raw_iff.extend_from_slice(&3u32.to_be_bytes());
        raw_iff.extend_from_slice(b"abc");
        raw_iff.push(0xA5);
        raw_iff.extend_from_slice(b"EVEN");
        raw_iff.extend_from_slice(&4u32.to_be_bytes());
        raw_iff.extend_from_slice(b"wxyz");

        let parsed = parse_iff_form(&raw_iff).unwrap();
        assert_eq!(parsed.chunks[0].pad_byte_in(&raw_iff), Some(0xA5));
        assert_eq!(parsed.chunks[1].pad_byte_in(&raw_iff), None);

        // Repacking with preserve_pad_bytes = true reproduces the exact bytes.
        let preserve_opts = IffPackOptions::new().with_preserve_pad_bytes(true);
        let chunks = [
            IffPackChunk::new(parsed.chunks[0].id, b"abc")
                .with_pad_byte(parsed.chunks[0].pad_byte_in(&raw_iff)),
            IffPackChunk::new(parsed.chunks[1].id, b"wxyz")
                .with_pad_byte(parsed.chunks[1].pad_byte_in(&raw_iff)),
        ];
        let repacked = pack_iff_form_with_options(*b"TEST", &chunks, preserve_opts).unwrap();
        assert_eq!(repacked, raw_iff);

        // Default IffPackOptions emits canonical 0x00 pad even if chunk carries Some(0xA5).
        let canonical =
            pack_iff_form_with_options(*b"TEST", &chunks, IffPackOptions::default()).unwrap();
        let canonical_parsed = parse_iff_form(&canonical).unwrap();
        assert_eq!(
            canonical_parsed.chunks[0].pad_byte_in(&canonical),
            Some(0x00)
        );

        // Parity-changing edits:
        // - Odd chunk edited to even length drops the pad byte.
        // - Even chunk edited to odd length gets default 0x00 pad (no original pad).
        let edited = [
            IffPackChunk::new(*b"ODD ", b"abcd")
                .with_pad_byte(parsed.chunks[0].pad_byte_in(&raw_iff)),
            IffPackChunk::new(*b"EVEN", b"wxy")
                .with_pad_byte(parsed.chunks[1].pad_byte_in(&raw_iff)),
        ];
        let edited_riff = pack_riff_form_with_options(*b"WAVE", &edited, preserve_opts).unwrap();
        let edited_parsed = parse_riff_form(&edited_riff).unwrap();
        assert_eq!(edited_parsed.chunks[0].pad_byte_in(&edited_riff), None);
        assert_eq!(
            edited_parsed.chunks[1].pad_byte_in(&edited_riff),
            Some(0x00)
        );
    }

    #[test]
    fn parse_iff_tree_walks_nested_groups_and_preserves_coordinates() {
        let prop_body = pack_container(
            *b"PROP",
            *b"META",
            &[(*b"KEY ", b"abc")],
            Endian::Big,
            false,
        )
        .unwrap();
        let form_body = pack_iff_form(*b"ITEM", &[(*b"DATA", b"1234")]).unwrap();
        let list_body = pack_iff_list(
            *b"GRUP",
            &[(*b"PROP", &prop_body[8..]), (*b"FORM", &form_body[8..])],
        )
        .unwrap();
        let cat = pack_container(
            *b"CAT ",
            *b"ROOT",
            &[(*b"LIST", &list_body[8..])],
            Endian::Big,
            false,
        )
        .unwrap();

        let tree = parse_iff_tree(&cat, IffTreeOptions::new()).unwrap();
        assert_eq!(tree.id, IFF_CAT_MAGIC);
        assert_eq!(tree.group_type, Some(*b"ROOT"));
        assert_eq!(tree.header_offset, 0);
        assert_eq!(tree.payload_offset, 8);
        assert!(tree.is_group());
        assert_eq!(tree.children.len(), 1);

        let list = &tree.children[0];
        assert_eq!(list.id, IFF_LIST_MAGIC);
        assert_eq!(list.group_type, Some(*b"GRUP"));
        assert_eq!(list.children.len(), 2);

        let prop = &list.children[0];
        assert_eq!(prop.id, IFF_PROP_MAGIC);
        assert_eq!(prop.group_type, Some(*b"META"));
        assert_eq!(prop.children.len(), 1);
        let key_leaf = &prop.children[0];
        assert_eq!(key_leaf.id, *b"KEY ");
        assert!(!key_leaf.is_group());
        assert_eq!(
            &cat[key_leaf.payload_offset..key_leaf.payload_offset + key_leaf.payload_len],
            b"abc"
        );
        assert_eq!(key_leaf.pad_byte_in(&cat), Some(0x00));

        let form = &list.children[1];
        assert_eq!(form.id, IFF_FORM_MAGIC);
        assert_eq!(form.group_type, Some(*b"ITEM"));
        let data_leaf = &form.children[0];
        assert_eq!(
            &cat[data_leaf.payload_offset..data_leaf.payload_offset + data_leaf.payload_len],
            b"1234"
        );
        assert_eq!(
            data_leaf.span(),
            SourceRange::new(data_leaf.payload_offset as u64, 4)
        );
    }

    #[test]
    fn parse_riff_tree_walks_nested_lists_and_enforces_depth_and_node_caps() {
        let list = pack_riff_list(*b"INFO", &[(*b"INAM", b"demo"), (*b"ICMT", b"ok")]).unwrap();
        let riff =
            pack_riff_form(*b"WAVE", &[(*b"LIST", &list[8..]), (*b"data", b"abcd")]).unwrap();

        let tree = parse_riff_tree(&riff, IffTreeOptions::new()).unwrap();
        assert_eq!(tree.id, RIFF_MAGIC);
        assert_eq!(tree.group_type, Some(*b"WAVE"));
        assert_eq!(tree.children.len(), 2);
        assert_eq!(tree.children[0].id, IFF_LIST_MAGIC);
        assert_eq!(tree.children[0].group_type, Some(*b"INFO"));
        assert_eq!(tree.children[0].children.len(), 2);
        assert_eq!(tree.children[1].id, *b"data");

        // Depth cap: root (0) -> LIST (1) -> INAM (2) fails when max_depth = 1.
        assert!(matches!(
            parse_riff_tree(&riff, IffTreeOptions::new().with_max_depth(1)),
            Err(Error::ResourceLimit {
                resource: "IFF/RIFF tree depth",
                requested: 2,
                limit: 1,
            })
        ));

        // Node cap: total nodes is 5 (RIFF, LIST, INAM, ICMT, data); cap at 4 fails.
        assert!(matches!(
            parse_riff_tree(&riff, IffTreeOptions::new().with_max_nodes(4)),
            Err(Error::ResourceLimit {
                resource: "IFF/RIFF tree nodes",
                requested: 5,
                limit: 4,
            })
        ));

        // Cross-endian magic rejection.
        assert!(matches!(
            parse_iff_tree(&riff, IffTreeOptions::new()),
            Err(Error::BadMagic { offset: 0, .. })
        ));
    }
}
