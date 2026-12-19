//! Bounded overlapping copies for codecs with explicit linear history.

use crate::prelude::*;

/// Copy a bounded byte match from explicit history and overlapping output.
/// The caller chooses the count and owns stream framing and final-token policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchError {
    /// A nonzero distance did not resolve to retained history.
    Distance,
    /// The complete match would exceed the supplied output limit.
    OutputLimit,
}

impl core::fmt::Display for MatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Distance => write!(f, "sliding-window match distance out of range"),
            Self::OutputLimit => write!(f, "sliding-window match exceeds output limit"),
        }
    }
}

impl core::error::Error for MatchError {}

/// Append `count` bytes copied from `distance` bytes back in `history || out`,
/// supporting overlapping copies (such as `distance == 1` RLE-like runs) while
/// enforcing `out.len() + count <= limit`.
pub fn append_match(
    out: &mut Vec<u8>,
    history: &[u8],
    distance: usize,
    count: usize,
    limit: usize,
) -> Result<(), MatchError> {
    if out.len().checked_add(count).is_none_or(|end| end > limit) {
        return Err(MatchError::OutputLimit);
    }
    if distance == 0 || distance.saturating_sub(out.len()) > history.len() {
        return Err(MatchError::Distance);
    }
    if count == 0 {
        return Ok(());
    }

    out.reserve(count);
    let mut remaining = count;

    if distance > out.len() {
        let deficit = distance - out.len();
        let from_hist = deficit.min(remaining);
        let hist_start = history.len() - deficit;
        out.extend_from_slice(&history[hist_start..hist_start + from_hist]);
        remaining -= from_hist;
        if remaining == 0 {
            return Ok(());
        }
    }

    if distance == 1 {
        let byte = out[out.len() - 1];
        out.resize(out.len() + remaining, byte);
    } else if distance >= remaining {
        let start = out.len() - distance;
        out.extend_from_within(start..start + remaining);
    } else {
        let start = out.len() - distance;
        let mut copied = distance;
        out.extend_from_within(start..start + distance);
        while copied < remaining {
            let chunk = copied.min(remaining - copied);
            out.extend_from_within(start..start + chunk);
            copied += chunk;
        }
    }
    Ok(())
}

/// Tie-breaking policy when multiple sliding-window candidates achieve the
/// same longest match length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchTieBreak {
    /// Prefer the smallest back-reference distance (most recent match, default).
    #[default]
    Nearest,
    /// Prefer the largest back-reference distance within the active window
    /// (oldest match).
    Farthest,
}

/// Find the longest sliding-window match ending before `pos` for `data[pos..]`.
///
/// Scans distances from `min_dist` up to `max_dist.min(pos)` and returns
/// `Some((distance, length))` for the longest match with
/// `min_len <= length <= max_len` (breaking ties in favor of the nearest
/// distance). Supports self-overlapping (RLE-style) matches where
/// `match_pos + k >= pos`.
///
/// Returns `None` if `pos >= data.len()`, `min_dist == 0`,
/// `min_dist > max_dist`, `min_len == 0`, `min_len > max_len`, or no candidate
/// reaches `min_len`.
pub fn find_longest_match(
    data: &[u8],
    pos: usize,
    min_dist: usize,
    max_dist: usize,
    min_len: usize,
    max_len: usize,
) -> Option<(usize, usize)> {
    find_longest_match_with_tie_break(
        data,
        pos,
        min_dist,
        max_dist,
        min_len,
        max_len,
        MatchTieBreak::Nearest,
    )
}

/// Find the longest sliding-window match ending before `pos` for `data[pos..]`
/// using an explicit [`MatchTieBreak`] policy.
///
/// # Examples
///
/// ```
/// use formatkit_codec::{MatchTieBreak, find_longest_match_with_tie_break};
///
/// let data = b"ABCD_ABCD_ABCD";
/// assert_eq!(
///     find_longest_match_with_tie_break(data, 10, 1, 16, 3, 4, MatchTieBreak::Nearest),
///     Some((5, 4)),
/// );
/// assert_eq!(
///     find_longest_match_with_tie_break(data, 10, 1, 16, 3, 4, MatchTieBreak::Farthest),
///     Some((10, 4)),
/// );
/// ```
pub fn find_longest_match_with_tie_break(
    data: &[u8],
    pos: usize,
    min_dist: usize,
    max_dist: usize,
    min_len: usize,
    max_len: usize,
    tie_break: MatchTieBreak,
) -> Option<(usize, usize)> {
    if pos >= data.len()
        || min_dist == 0
        || min_dist > max_dist
        || min_len == 0
        || min_len > max_len
    {
        return None;
    }
    let avail = data.len() - pos;
    let limit = max_len.min(avail);
    if limit < min_len {
        return None;
    }
    let upper_dist = max_dist.min(pos);
    if upper_dist < min_dist {
        return None;
    }

    let mut best_dist = 0usize;
    let mut best_len = 0usize;

    let mut eval = |dist: usize| -> bool {
        let start = pos - dist;
        let mut len = 0usize;
        while len < limit && data[start + len] == data[pos + len] {
            len += 1;
        }
        if len >= min_len && len > best_len {
            best_dist = dist;
            best_len = len;
            if best_len == limit {
                return true;
            }
        }
        false
    };

    match tie_break {
        MatchTieBreak::Nearest => {
            for dist in min_dist..=upper_dist {
                if eval(dist) {
                    break;
                }
            }
        }
        MatchTieBreak::Farthest => {
            for dist in (min_dist..=upper_dist).rev() {
                if eval(dist) {
                    break;
                }
            }
        }
    }

    if best_len >= min_len {
        Some((best_dist, best_len))
    } else {
        None
    }
}

const HASH_NONE: u32 = u32::MAX;
const MAX_HASH_WINDOW: usize = 1 << 20;

#[inline]
const fn hash_bits_for_window(window_size: usize) -> u32 {
    if window_size <= 256 {
        8
    } else if window_size <= 1024 {
        10
    } else if window_size <= 4096 {
        12
    } else {
        14
    }
}

#[inline]
fn hash2(b0: u8, b1: u8, hash_bits: u32, hash_mask: usize) -> usize {
    let v = (u32::from(b0) << 8) | u32::from(b1);
    ((v.wrapping_mul(0x9E37_79B1)) >> (32 - hash_bits)) as usize & hash_mask
}

#[inline]
fn hash3(b0: u8, b1: u8, b2: u8, hash_bits: u32, hash_mask: usize) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    ((v.wrapping_mul(0x1E35_A7BD)) >> (32 - hash_bits)) as usize & hash_mask
}

#[inline]
fn hash4(b0: u8, b1: u8, b2: u8, b3: u8, hash_bits: u32, hash_mask: usize) -> usize {
    let v = u32::from_le_bytes([b0, b1, b2, b3]);
    ((v.wrapping_mul(0x2654_4357)) >> (32 - hash_bits)) as usize & hash_mask
}

/// Hash key indexing strategy for [`HashMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashIndexMode {
    /// Index 3-byte sequences at every byte offset (default; optimal for `min_len >= 3`).
    #[default]
    Byte3,
    /// Index 2-byte sequences at every byte offset (supports `min_len == 2` without linear fallback).
    Byte2,
    /// Index 4-byte (two 16-bit word) sequences at even byte offsets (for 16-bit word-aligned LZSS).
    Word16Pair,
}

impl HashIndexMode {
    #[inline]
    const fn key_len(self) -> usize {
        match self {
            Self::Byte3 => 3,
            Self::Byte2 => 2,
            Self::Word16Pair => 4,
        }
    }

    #[inline]
    fn hash_at(self, data: &[u8], pos: usize, hash_bits: u32, hash_mask: usize) -> usize {
        match self {
            Self::Byte3 => hash3(
                data[pos],
                data[pos + 1],
                data[pos + 2],
                hash_bits,
                hash_mask,
            ),
            Self::Byte2 => hash2(data[pos], data[pos + 1], hash_bits, hash_mask),
            Self::Word16Pair => hash4(
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
                hash_bits,
                hash_mask,
            ),
        }
    }
}

/// Hash-chain sliding-window match finder for LZ77/LZSS encoders.
///
/// Indexes byte sequences in a caller-supplied input slice using a window-sized
/// hash table and circular `prev` chain, accelerating longest-match queries
/// while preserving exact tie-breaking semantics identical to
/// [`find_longest_match_with_tie_break`] when `max_chain` is `None`.
#[derive(Debug, Clone)]
pub struct HashMatcher {
    head: Vec<u32>,
    prev: Vec<u32>,
    hash_bits: u32,
    hash_mask: usize,
    window_mask: usize,
    max_dist: usize,
    inserted_up_to: usize,
    mode: HashIndexMode,
    tie_break: MatchTieBreak,
    max_chain: Option<usize>,
}

impl HashMatcher {
    /// Create a match finder using [`HashIndexMode::Byte3`] and
    /// [`MatchTieBreak::Nearest`] supporting back-reference distances up to
    /// `max_dist`.
    ///
    /// For `min_len == 2`, prefer [`Self::for_min_len`] or
    /// [`Self::with_mode`]`(max_dist, HashIndexMode::Byte2)` so queries use the
    /// hash table instead of falling back to linear search.
    #[must_use]
    pub fn new(max_dist: usize) -> Self {
        Self::with_mode(max_dist, HashIndexMode::Byte3)
    }

    /// Create a match finder automatically selecting [`HashIndexMode::Byte2`]
    /// when `min_len == 2` and [`HashIndexMode::Byte3`] otherwise.
    #[must_use]
    pub fn for_min_len(max_dist: usize, min_len: usize) -> Self {
        let mode = if min_len == 2 {
            HashIndexMode::Byte2
        } else {
            HashIndexMode::Byte3
        };
        Self::with_mode(max_dist, mode)
    }

    /// Create a match finder with an explicit [`HashIndexMode`] and
    /// [`MatchTieBreak::Nearest`] supporting back-reference distances up to
    /// `max_dist`.
    ///
    /// Table sizes scale proportionally with `max_dist` (down to 1 KiB of hash
    /// heads for small windows) so small inputs do not pay a fixed 576 KiB
    /// initialization cost.
    #[must_use]
    pub fn with_mode(max_dist: usize, mode: HashIndexMode) -> Self {
        let clamped = max_dist.max(1);
        let window_size = if clamped <= MAX_HASH_WINDOW {
            clamped.checked_next_power_of_two()
        } else {
            None
        };
        match window_size {
            Some(size) => {
                let hash_bits = hash_bits_for_window(size);
                let hash_size = 1usize << hash_bits;
                Self {
                    head: vec![HASH_NONE; hash_size],
                    prev: vec![HASH_NONE; size],
                    hash_bits,
                    hash_mask: hash_size - 1,
                    window_mask: size - 1,
                    max_dist,
                    inserted_up_to: 0,
                    mode,
                    tie_break: MatchTieBreak::Nearest,
                    max_chain: None,
                }
            }
            None => Self {
                head: Vec::new(),
                prev: Vec::new(),
                hash_bits: 0,
                hash_mask: 0,
                window_mask: 0,
                max_dist,
                inserted_up_to: 0,
                mode,
                tie_break: MatchTieBreak::Nearest,
                max_chain: None,
            },
        }
    }

    /// Configure the [`MatchTieBreak`] policy (builder style).
    #[must_use]
    pub const fn with_tie_break(mut self, tie_break: MatchTieBreak) -> Self {
        self.tie_break = tie_break;
        self
    }

    /// Configure an optional candidate-chain step limit (builder style).
    ///
    /// `None` (default) walks the entire hash chain within the distance window
    /// for exact compatibility with [`find_longest_match_with_tie_break`].
    /// `Some(n)` bounds each query to at most `n` hash-chain candidates,
    /// avoiding worst-case chain walks on repetitive data (especially under
    /// [`MatchTieBreak::Farthest`]).
    #[must_use]
    pub const fn with_max_chain(mut self, max_chain: Option<usize>) -> Self {
        self.max_chain = max_chain;
        self
    }

    /// Return the configured [`MatchTieBreak`] policy.
    #[must_use]
    pub const fn tie_break(&self) -> MatchTieBreak {
        self.tie_break
    }

    /// Return the configured candidate-chain step limit (`None` = exhaustive).
    #[must_use]
    pub const fn max_chain(&self) -> Option<usize> {
        self.max_chain
    }

    /// Update the candidate-chain step limit in place.
    pub fn set_max_chain(&mut self, max_chain: Option<usize>) {
        self.max_chain = max_chain;
    }

    /// Return the maximum back-reference distance supported by this matcher.
    #[must_use]
    pub const fn max_dist(&self) -> usize {
        self.max_dist
    }

    /// Return `true` when queries with `min_len` will use the hash index rather
    /// than falling back to exhaustive distance scanning.
    #[must_use]
    pub fn uses_hash_for(&self, min_len: usize) -> bool {
        !self.prev.is_empty() && min_len >= self.mode.key_len()
    }

    /// Update the [`MatchTieBreak`] policy in place.
    pub fn set_tie_break(&mut self, tie_break: MatchTieBreak) {
        self.tie_break = tie_break;
    }

    /// Return the configured [`HashIndexMode`].
    #[must_use]
    pub const fn mode(&self) -> HashIndexMode {
        self.mode
    }

    /// Reset all hash chains so the matcher can be reused on a new input buffer.
    pub fn reset(&mut self) {
        self.head.fill(HASH_NONE);
        self.prev.fill(HASH_NONE);
        self.inserted_up_to = 0;
    }

    /// Index a single position `pos` into the hash chain.
    #[inline]
    pub fn insert(&mut self, data: &[u8], pos: usize) {
        if self.prev.is_empty() || pos >= HASH_NONE as usize {
            return;
        }
        if self.mode == HashIndexMode::Word16Pair && (pos & 1) != 0 {
            return;
        }
        let key_len = self.mode.key_len();
        if pos + key_len <= data.len() {
            let h = self.mode.hash_at(data, pos, self.hash_bits, self.hash_mask);
            let slot = pos & self.window_mask;
            self.prev[slot] = self.head[h];
            self.head[h] = pos as u32;
        }
    }

    /// Index all positions in `self.inserted_up_to..pos` so queries at `pos`
    /// see every preceding key sequence in the window.
    #[inline]
    pub fn advance_to(&mut self, data: &[u8], pos: usize) {
        if self.prev.is_empty() {
            return;
        }
        let key_len = self.mode.key_len();
        let target = pos.min(data.len().saturating_sub(key_len - 1));
        while self.inserted_up_to < target {
            let p = self.inserted_up_to;
            self.insert(data, p);
            self.inserted_up_to += 1;
        }
        if self.inserted_up_to < pos {
            self.inserted_up_to = pos;
        }
    }

    /// Find the longest match ending before `pos` for `data[pos..]`, returning
    /// `Some((distance, length))` with exact nearest-distance tie-breaking.
    ///
    /// Automatically advances the internal hash index up to `pos`.
    pub fn find_longest_match(
        &mut self,
        data: &[u8],
        pos: usize,
        min_dist: usize,
        min_len: usize,
        max_len: usize,
    ) -> Option<(usize, usize)> {
        self.find_longest_match_filtered(data, pos, min_dist, min_len, max_len, |_, _| true)
    }

    /// Find the longest match ending before `pos` for `data[pos..]` that
    /// satisfies `accept(distance, length)`, returning `Some((distance, length))`
    /// with exact nearest-distance tie-breaking.
    pub fn find_longest_match_filtered(
        &mut self,
        data: &[u8],
        pos: usize,
        min_dist: usize,
        min_len: usize,
        max_len: usize,
        mut accept: impl FnMut(usize, usize) -> bool,
    ) -> Option<(usize, usize)> {
        if pos >= data.len()
            || min_dist == 0
            || min_dist > self.max_dist
            || min_len == 0
            || min_len > max_len
        {
            return None;
        }
        let avail = data.len() - pos;
        let limit = max_len.min(avail);
        if limit < min_len {
            return None;
        }
        let upper_dist = self.max_dist.min(pos);
        if upper_dist < min_dist {
            return None;
        }

        let key_len = self.mode.key_len();
        let use_hash = !self.prev.is_empty()
            && min_len >= key_len
            && data.len() < HASH_NONE as usize
            && (self.mode != HashIndexMode::Word16Pair || (pos & 1) == 0);

        if !use_hash {
            let mut best_dist = 0usize;
            let mut best_len = 0usize;
            let mut eval = |dist: usize| -> bool {
                let cand = pos - dist;
                let mut len = 0usize;
                while len < limit && data[cand + len] == data[pos + len] {
                    len += 1;
                }
                if len >= min_len && len > best_len && accept(dist, len) {
                    best_dist = dist;
                    best_len = len;
                    if best_len == limit {
                        return true;
                    }
                }
                false
            };
            match self.tie_break {
                MatchTieBreak::Nearest => {
                    for dist in min_dist..=upper_dist {
                        if eval(dist) {
                            break;
                        }
                    }
                }
                MatchTieBreak::Farthest => {
                    for dist in (min_dist..=upper_dist).rev() {
                        if eval(dist) {
                            break;
                        }
                    }
                }
            }
            return (best_len >= min_len).then_some((best_dist, best_len));
        }

        self.advance_to(data, pos);

        let min_cand = pos - upper_dist;
        let h = self.mode.hash_at(data, pos, self.hash_bits, self.hash_mask);
        let key_slice = &data[pos..pos + key_len];

        let mut best_dist = 0usize;
        let mut best_len = 0usize;
        let mut cur = self.head[h];
        let mut chain_rem = self.max_chain.unwrap_or(usize::MAX);

        while cur != HASH_NONE && chain_rem > 0 {
            chain_rem -= 1;
            let cand = cur as usize;
            if cand < min_cand {
                break;
            }
            let dist = pos - cand;
            let quick_ok = match self.tie_break {
                MatchTieBreak::Nearest => {
                    best_len < min_len || data[cand + best_len] == data[pos + best_len]
                }
                MatchTieBreak::Farthest => {
                    best_len < min_len || data[cand + best_len - 1] == data[pos + best_len - 1]
                }
            };
            if dist >= min_dist && quick_ok && &data[cand..cand + key_len] == key_slice {
                let mut len = key_len;
                while len + 8 <= limit
                    && data[cand + len..cand + len + 8] == data[pos + len..pos + len + 8]
                {
                    len += 8;
                }
                while len < limit && data[cand + len] == data[pos + len] {
                    len += 1;
                }
                let is_better = match self.tie_break {
                    MatchTieBreak::Nearest => len > best_len,
                    MatchTieBreak::Farthest => len >= best_len,
                };
                if len >= min_len && is_better && accept(dist, len) {
                    best_dist = dist;
                    best_len = len;
                    if self.tie_break == MatchTieBreak::Nearest && best_len == limit {
                        break;
                    }
                }
            }
            let next = self.prev[cand & self.window_mask];
            if next >= cur {
                break;
            }
            cur = next;
        }

        if best_len >= min_len {
            Some((best_dist, best_len))
        } else {
            None
        }
    }

    /// Find a match at `pos` using one-byte lazy lookahead controlled by `config`.
    ///
    /// Queries the best match at `pos` (respecting this matcher's
    /// [`MatchTieBreak`]). When `pos + 1 < data.len()` and the match at `pos`
    /// is shorter than `max_len`, also checks the best match at `pos + 1`: if
    /// `next_len >= cur_len + config.min_gain`, returns `None` so the caller
    /// can emit a literal at `pos` and take the longer match at `pos + 1`.
    pub fn find_lazy_match(
        &mut self,
        data: &[u8],
        pos: usize,
        min_dist: usize,
        min_len: usize,
        max_len: usize,
        config: LazyMatchConfig,
    ) -> Option<(usize, usize)> {
        let cur = self.find_longest_match(data, pos, min_dist, min_len, max_len)?;
        if cur.1 >= max_len || pos + 1 >= data.len() {
            return Some(cur);
        }
        if let Some((_, next_len)) =
            self.find_longest_match(data, pos + 1, min_dist, min_len, max_len)
        {
            if next_len >= cur.1.saturating_add(config.min_gain) {
                return None;
            }
        }
        Some(cur)
    }
}

/// Configuration for one-byte lazy LZ lookahead in [`HashMatcher::find_lazy_match`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LazyMatchConfig {
    /// Minimum additional length the match at `pos + 1` must achieve over the
    /// match at `pos` before deferring (`next.len >= cur.len + min_gain`).
    /// Defaults to `2`.
    pub min_gain: usize,
}

impl Default for LazyMatchConfig {
    fn default() -> Self {
        Self::new(2)
    }
}

impl LazyMatchConfig {
    /// Construct a [`LazyMatchConfig`] with an explicit `min_gain`.
    #[must_use]
    pub const fn new(min_gain: usize) -> Self {
        Self { min_gain }
    }

    /// Set [`Self::min_gain`].
    #[must_use]
    pub const fn with_min_gain(mut self, min_gain: usize) -> Self {
        self.min_gain = min_gain;
        self
    }
}

/// Fixed-capacity circular history buffer for ring-buffer LZSS codecs.
///
/// The caller owns the initial fill byte, initial write cursor, and stream
/// framing. Copies wrap modulo `N` and write each copied byte back through the
/// write cursor, naturally supporting overlapping self-copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingBuffer<const N: usize> {
    buf: [u8; N],
    cursor: usize,
}

impl<const N: usize> RingBuffer<N> {
    /// Create a ring buffer prefilled with `fill` and positioned at `init_cursor % N`.
    ///
    /// Panics if `N == 0`.
    #[must_use]
    pub const fn new(fill: u8, init_cursor: usize) -> Self {
        assert!(N > 0, "ring buffer capacity must be nonzero");
        Self {
            buf: [fill; N],
            cursor: init_cursor % N,
        }
    }

    /// Write one byte at the current cursor and advance the cursor modulo `N`.
    #[inline]
    pub fn push(&mut self, byte: u8) {
        self.buf[self.cursor] = byte;
        self.cursor = (self.cursor + 1) % N;
    }

    /// Copy `len` bytes starting at `pos % N`, writing each byte both into this
    /// ring buffer (advancing the cursor) and into `out`, while enforcing
    /// `out.len() + len <= max_output`.
    ///
    /// If `out.len() + len > max_output`, returns `Err(MatchError::OutputLimit)`
    /// without mutating either `self` or `out`.
    pub fn copy_match(
        &mut self,
        pos: usize,
        len: usize,
        out: &mut Vec<u8>,
        max_output: usize,
    ) -> Result<(), MatchError> {
        if out
            .len()
            .checked_add(len)
            .is_none_or(|end| end > max_output)
        {
            return Err(MatchError::OutputLimit);
        }
        let mut read_pos = pos % N;
        for _ in 0..len {
            let byte = self.buf[read_pos];
            read_pos = (read_pos + 1) % N;
            self.push(byte);
            out.push(byte);
        }
        Ok(())
    }

    /// Return the current write cursor index (`0..N`).
    #[inline]
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Borrow the underlying fixed-size ring array.
    #[inline]
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Find the longest match in this ring buffer for `needle`, returning
    /// `Some((ring_pos, length))` with `min_len <= length <= max_len`.
    ///
    /// Designed for small rings (`N <= 256`) where an `O(N * max_len)` scan is
    /// fast and allocation-free. Ties are broken in favor of the smallest ring
    /// index (`0..N`). Matches naturally observe the ring's initial fill bytes
    /// and support self-overlapping copies (when a match reads through the
    /// advancing write cursor).
    ///
    /// Returns `None` if `min_len == 0`, `min_len > max_len`, or `needle.len() < min_len`.
    #[must_use]
    pub fn find_longest_match(
        &self,
        needle: &[u8],
        min_len: usize,
        max_len: usize,
    ) -> Option<(usize, usize)> {
        if min_len == 0 || min_len > max_len {
            return None;
        }
        let limit = max_len.min(needle.len());
        if limit < min_len {
            return None;
        }

        let mut best_pos = 0usize;
        let mut best_len = 0usize;

        for pos in 0..N {
            let gap = if pos == self.cursor {
                N
            } else {
                (self.cursor + N - pos) % N
            };
            let mut len = 0usize;
            while len < limit {
                let candidate = if len < gap {
                    self.buf[(pos + len) % N]
                } else {
                    needle[len - gap]
                };
                if candidate != needle[len] {
                    break;
                }
                len += 1;
            }
            if len >= min_len && len > best_len {
                best_pos = pos;
                best_len = len;
                if best_len == limit {
                    break;
                }
            }
        }

        (best_len >= min_len).then_some((best_pos, best_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_and_explicit_history_transition() {
        let mut out = b"D".to_vec();
        append_match(&mut out, b"ABC", 3, 7, 8).unwrap();
        assert_eq!(out, b"DBCDBCDB");

        let mut out = b"z".to_vec();
        append_match(&mut out, b"", 1, 4, 5).unwrap();
        assert_eq!(out, b"zzzzz");
    }

    #[test]
    fn errors_leave_output_unchanged() {
        let mut out = b"x".to_vec();
        assert_eq!(
            append_match(&mut out, b"", 0, 1, 5),
            Err(MatchError::Distance)
        );
        assert_eq!(
            append_match(&mut out, b"a", 3, 1, 5),
            Err(MatchError::Distance)
        );
        assert_eq!(
            append_match(&mut out, b"", 1, 5, 5),
            Err(MatchError::OutputLimit)
        );
        assert_eq!(
            append_match(&mut out, b"", 1, usize::MAX, usize::MAX),
            Err(MatchError::OutputLimit)
        );
        assert_eq!(out, b"x");
    }

    #[test]
    fn find_longest_match_handles_overlap_ties_and_bounds() {
        // Self-overlapping RLE-style match at distance 1.
        assert_eq!(
            find_longest_match(b"aaaaaaa", 1, 1, 16, 2, 10),
            Some((1, 6))
        );
        // Self-overlapping periodic pattern at distance 2.
        assert_eq!(
            find_longest_match(b"abababab", 2, 1, 16, 2, 10),
            Some((2, 6))
        );
        // Tie-breaking prefers nearest (smallest) distance.
        // At pos=8 ("abc"), matches exist at pos=4 (dist=4) and pos=0 (dist=8).
        assert_eq!(
            find_longest_match(b"abcXabcYabc", 8, 1, 16, 3, 10),
            Some((4, 3))
        );
        // Longer farther match beats shorter nearer match.
        assert_eq!(
            find_longest_match(b"abcdXabYabcd", 8, 1, 16, 2, 10),
            Some((8, 4))
        );
        // Respects max_len cap and min_dist floor.
        assert_eq!(find_longest_match(b"aaaaaaa", 1, 1, 16, 2, 4), Some((1, 4)));
        assert_eq!(
            find_longest_match(b"aaaaaaa", 2, 2, 16, 2, 10),
            Some((2, 5))
        );
        // Invalid or empty bounds return None.
        assert_eq!(find_longest_match(b"aaaa", 4, 1, 4, 1, 4), None);
        assert_eq!(find_longest_match(b"aaaa", 2, 0, 4, 1, 4), None);
        assert_eq!(find_longest_match(b"aaaa", 2, 5, 4, 1, 4), None);
        assert_eq!(find_longest_match(b"aaaa", 2, 1, 4, 0, 4), None);
        assert_eq!(find_longest_match(b"aaaa", 2, 1, 4, 5, 4), None);
        assert_eq!(find_longest_match(b"abcdef", 3, 1, 3, 2, 4), None);
    }

    #[test]
    fn ring_buffer_wrap_around_and_initial_fill() {
        let mut ring = RingBuffer::<8>::new(0x20, 6);
        assert_eq!(ring.cursor(), 6);
        assert_eq!(ring.as_slice(), &[0x20; 8]);

        let mut out = Vec::new();
        // Push 4 bytes across the wrap-around boundary (indices 6, 7, 0, 1).
        for &b in b"ABCD" {
            ring.push(b);
            out.push(b);
        }
        assert_eq!(ring.cursor(), 2);
        assert_eq!(ring.as_slice(), b"CD    AB");

        // Copy 6 bytes starting at index 4 ("  ABCD") reading initial fill and wrapping across end of ring.
        ring.copy_match(4, 6, &mut out, 16).unwrap();
        assert_eq!(out, b"ABCD  ABCD");
        assert_eq!(ring.cursor(), 0);
    }

    #[test]
    fn ring_buffer_overlapping_self_copy_and_output_limit() {
        let mut ring = RingBuffer::<16>::new(0x00, 0);
        let mut out = Vec::new();

        // Seed 2 bytes "XY" at positions 0 and 1 (cursor = 2).
        ring.push(b'X');
        ring.push(b'Y');
        out.extend_from_slice(b"XY");

        // Overlapping periodic self-copy from pos=0 for 6 bytes -> "XYXYXY".
        ring.copy_match(0, 6, &mut out, 8).unwrap();
        assert_eq!(out, b"XYXYXYXY");
        assert_eq!(ring.cursor(), 8);

        // Output limit exceeded leaves both ring and output unchanged.
        let snapshot_ring = ring.clone();
        let snapshot_out = out.clone();
        assert_eq!(
            ring.copy_match(0, 1, &mut out, 8),
            Err(MatchError::OutputLimit)
        );
        assert_eq!(
            ring.copy_match(0, usize::MAX, &mut out, usize::MAX),
            Err(MatchError::OutputLimit)
        );
        assert_eq!(ring, snapshot_ring);
        assert_eq!(out, snapshot_out);
    }

    #[test]
    #[should_panic(expected = "ring buffer capacity must be nonzero")]
    fn ring_buffer_zero_capacity_panics() {
        let _ = RingBuffer::<0>::new(0, 0);
    }

    #[test]
    fn hash_matcher_matches_brute_force_exactly() {
        let mut data = b"abcXabcYabcZ_PATTERN_1234_".repeat(8);
        data.extend(core::iter::repeat_n(0xAA, 40));
        data.extend_from_slice(b"abababababababab");
        let mut state = 0x1234_5678u32;
        for _ in 0..512 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push(((state >> 24) as u8) % 6);
        }

        for min_dist in [1, 2, 3, 16] {
            let mut matcher = HashMatcher::new(256);
            for pos in 0..data.len() {
                let expected = find_longest_match(&data, pos, min_dist, 256, 3, 18);
                let got = matcher.find_longest_match(&data, pos, min_dist, 3, 18);
                assert_eq!(got, expected, "mismatch at pos={pos}, min_dist={min_dist}");
            }
            matcher.reset();
            assert_eq!(
                matcher.find_longest_match(&data, 10, min_dist, 3, 18),
                find_longest_match(&data, 10, min_dist, 256, 3, 18)
            );
        }
    }

    #[test]
    fn append_match_fast_paths_match_byte_by_byte() {
        // Non-overlapping copy (distance >= count)
        let mut out = b"ABCDEFGH".to_vec();
        append_match(&mut out, b"", 6, 4, 16).unwrap();
        assert_eq!(out, b"ABCDEFGHCDEF");

        // Overlapping periodic copy (1 < distance < count)
        let mut out = b"XY".to_vec();
        append_match(&mut out, b"", 2, 7, 16).unwrap();
        assert_eq!(out, b"XYXYXYXYX");

        // Zero-length match is a no-op
        let mut out = b"A".to_vec();
        append_match(&mut out, b"", 1, 0, 1).unwrap();
        assert_eq!(out, b"A");
    }

    #[test]
    fn hash_matcher_handles_huge_max_dist_without_overflow_or_panic() {
        let mut matcher = HashMatcher::new(usize::MAX);
        let data = b"abcdefabcdef";
        assert_eq!(matcher.find_longest_match(data, 6, 1, 3, 18), Some((6, 6)));
    }

    #[test]
    fn hash_matcher_modes_and_filtered_match() {
        // Byte2 finds 2-byte matches via hash chain and matches linear scan.
        let data = b"abXXabYYabXX";
        let mut m2 = HashMatcher::with_mode(64, HashIndexMode::Byte2);
        assert_eq!(m2.mode(), HashIndexMode::Byte2);
        assert_eq!(m2.find_longest_match(data, 4, 1, 2, 8), Some((4, 2)));
        assert_eq!(m2.find_longest_match(data, 8, 1, 2, 8), Some((8, 4)));

        // Filtered match rejects distance == 8 and accepts distance == 4.
        let filtered = m2.find_longest_match_filtered(data, 8, 1, 2, 8, |dist, _len| dist <= 4);
        assert_eq!(filtered, Some((4, 2)));

        // Word16Pair indexes even offsets only.
        let words = [0x11u8, 0x22, 0x33, 0x44, 0x99, 0x88, 0x11, 0x22, 0x33, 0x44];
        let mut mw = HashMatcher::with_mode(64, HashIndexMode::Word16Pair);
        assert_eq!(mw.find_longest_match(&words, 6, 2, 4, 16), Some((6, 4)));
    }

    #[test]
    fn ring_buffer_find_longest_match_initial_fill_overlap_and_tie_break() {
        // Initial fill match with smallest-index tie-break (pos 0).
        let ring = RingBuffer::<16>::new(0x20, 0);
        assert_eq!(ring.find_longest_match(b"    abc", 2, 10), Some((0, 4)));
        assert_eq!(ring.find_longest_match(b"  ", 3, 10), None);
        assert_eq!(ring.find_longest_match(b"    ", 0, 4), None);

        // Self-overlapping periodic copy: seed "AB" at 14..16 (cursor wraps to 0).
        let mut ring = RingBuffer::<16>::new(0x00, 14);
        ring.push(b'A');
        ring.push(b'B');
        assert_eq!(ring.cursor(), 0);
        // Searching for "ABABAB" starting at pos=14 wraps through cursor=0 and self-overlaps!
        assert_eq!(ring.find_longest_match(b"ABABAB", 2, 6), Some((14, 6)));

        // Verify copy_match produces the exact matched bytes.
        let mut out = Vec::new();
        ring.copy_match(14, 6, &mut out, 6).unwrap();
        assert_eq!(out, b"ABABAB");

        // Tie-break prefers smallest ring index.
        let mut ring2 = RingBuffer::<16>::new(0x00, 0);
        for &b in b"XY__XY" {
            ring2.push(b);
        }
        assert_eq!(ring2.find_longest_match(b"XY", 2, 4), Some((0, 2)));
    }

    #[test]
    fn tie_break_nearest_vs_farthest_exact_distances_overlap_and_window_expiry() {
        let data = b"ABCD_ABCD_ABCD";
        // Two equal-length (4-byte) matches at dist=5 and dist=10.
        assert_eq!(
            find_longest_match_with_tie_break(data, 10, 1, 16, 3, 4, MatchTieBreak::Nearest),
            Some((5, 4))
        );
        assert_eq!(
            find_longest_match_with_tie_break(data, 10, 1, 16, 3, 4, MatchTieBreak::Farthest),
            Some((10, 4))
        );

        let mut near = HashMatcher::new(16);
        assert_eq!(near.tie_break(), MatchTieBreak::Nearest);
        assert_eq!(near.find_longest_match(data, 10, 1, 3, 4), Some((5, 4)));

        let mut far = HashMatcher::new(16).with_tie_break(MatchTieBreak::Farthest);
        assert_eq!(far.tie_break(), MatchTieBreak::Farthest);
        assert_eq!(far.find_longest_match(data, 10, 1, 3, 4), Some((10, 4)));

        // Window expiration: max_dist = 8 excludes dist=10, so Farthest selects dist=5.
        assert_eq!(
            find_longest_match_with_tie_break(data, 10, 1, 8, 3, 4, MatchTieBreak::Farthest),
            Some((5, 4))
        );
        let mut far_short = HashMatcher::new(8).with_tie_break(MatchTieBreak::Farthest);
        assert_eq!(
            far_short.find_longest_match(data, 10, 1, 3, 4),
            Some((5, 4))
        );

        // Overlapping RLE-style matches: "AAAAAAA" at pos=4, max_len=3.
        let rle = b"AAAAAAA";
        assert_eq!(
            find_longest_match_with_tie_break(rle, 4, 1, 4, 3, 3, MatchTieBreak::Nearest),
            Some((1, 3))
        );
        assert_eq!(
            find_longest_match_with_tie_break(rle, 4, 1, 4, 3, 3, MatchTieBreak::Farthest),
            Some((4, 3))
        );
        let mut far_rle = HashMatcher::new(4).with_tie_break(MatchTieBreak::Farthest);
        assert_eq!(far_rle.find_longest_match(rle, 4, 1, 3, 3), Some((4, 3)));
    }

    #[test]
    fn lazy_match_defers_when_next_byte_achieves_min_gain_and_respects_tie_break() {
        // History has "ABC" at 0 and "BCDEFG" at 4.
        // At pos=11 ("ABCDEFG"):
        //   pos=11 matches "ABC" (len 3)
        //   pos=12 matches "BCDEFG" (len 6, gain = 3 >= default min_gain 2)
        let data = b"ABC_BCDEFG_ABCDEFG";
        let mut matcher = HashMatcher::new(32);
        assert_eq!(
            matcher.find_lazy_match(data, 11, 1, 3, 16, LazyMatchConfig::default()),
            None
        );
        // After emitting literal 'A' at 11, pos=12 takes the 6-byte match.
        assert_eq!(
            matcher.find_lazy_match(data, 12, 1, 3, 16, LazyMatchConfig::default()),
            Some((8, 6))
        );

        // Raising min_gain to 4 prevents deferring (gain is only 3).
        let mut strict = HashMatcher::new(32);
        assert_eq!(
            strict.find_lazy_match(data, 11, 1, 3, 16, LazyMatchConfig::new(4)),
            Some((11, 3))
        );

        // Respects Farthest tie-break when taking a match.
        let tie_data = b"ABCD_ABCD_ABCD";
        let mut far = HashMatcher::new(32).with_tie_break(MatchTieBreak::Farthest);
        assert_eq!(
            far.find_lazy_match(tie_data, 10, 1, 3, 4, LazyMatchConfig::default()),
            Some((10, 4))
        );
    }

    #[test]
    fn hash_matcher_scales_tables_auto_selects_mode_and_bounds_chain() {
        // Small window uses compact 256-entry hash table (1 KiB instead of 64 KiB).
        let small = HashMatcher::new(128);
        assert_eq!(small.head.len(), 256);
        assert_eq!(small.prev.len(), 128);

        // for_min_len(2) selects Byte2 so hash index is used for 2-byte matches.
        let m2 = HashMatcher::for_min_len(1024, 2);
        assert_eq!(m2.mode(), HashIndexMode::Byte2);
        assert!(m2.uses_hash_for(2));
        assert!(!HashMatcher::new(1024).uses_hash_for(2));

        // Bounded max_chain limits candidate traversal on repetitive data.
        let rep = b"ABCD_ABCD_ABCD_ABCD";
        let mut bounded = HashMatcher::new(64)
            .with_tie_break(MatchTieBreak::Farthest)
            .with_max_chain(Some(1));
        assert_eq!(bounded.max_chain(), Some(1));
        // Only inspects the nearest 1 candidate in the chain (distance 5 instead of 15).
        assert_eq!(bounded.find_longest_match(rep, 15, 1, 3, 4), Some((5, 4)));
    }
}
