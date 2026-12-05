//! Orthogonal, stack-backed LZ output sinks, bounded decode drivers, and
//! byte-plane interleave/deinterleave helpers.
//!
//! Many custom LZ77/LZSS/RLE-hybrid codecs share the same output-sinking
//! semantics (linear sliding window with optional external history, or a
//! fixed-size stack-backed ring buffer with zero heap allocation for the ring)
//! while differing in their bit/byte token grammar.
//!
//! Implement a format-specific token parser closure returning [`LzAction`] and
//! drive it with [`decode_lz`] or [`decode_lz_with_work`] against either
//! [`LinearSink`] or [`RingSink`].

use crate::prelude::*;

use formatkit_core::{Error, Result, WorkBudget, WorkResource};

use crate::flag_lzss::OvershootPolicy;
use crate::sliding_window::{append_match, MatchError, RingBuffer};
use crate::DecodeOutcome;

const MAX_PREALLOC_BYTES: usize = 64 * 1024;

/// Configuration for bounded LZ output sinks ([`LinearSink`] and [`RingSink`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LzSinkConfig {
    /// Maximum total output bytes permitted.
    pub max_output: usize,
    /// Optional expected exact output length (used as a pre-allocation hint,
    /// clamped to `<= 64 KiB`).
    pub expected_output: Option<usize>,
    /// Policy when a copy or fill action would cross `max_output`.
    pub overshoot: OvershootPolicy,
}

impl LzSinkConfig {
    /// Construct a new [`LzSinkConfig`] with [`OvershootPolicy::Reject`] and
    /// no pre-allocation hint beyond `max_output.min(64 KiB)`.
    #[must_use]
    pub const fn new(max_output: usize) -> Self {
        Self {
            max_output,
            expected_output: None,
            overshoot: OvershootPolicy::Reject,
        }
    }

    /// Set [`LzSinkConfig::expected_output`].
    #[must_use]
    pub const fn with_expected_output(mut self, expected_output: usize) -> Self {
        self.expected_output = Some(expected_output);
        self
    }

    /// Set [`LzSinkConfig::overshoot`].
    #[must_use]
    pub const fn with_overshoot(mut self, overshoot: OvershootPolicy) -> Self {
        self.overshoot = overshoot;
        self
    }

    #[inline]
    const fn initial_capacity(self) -> usize {
        let hint = match self.expected_output {
            Some(expected) if expected < self.max_output => expected,
            _ => self.max_output,
        };
        if hint < MAX_PREALLOC_BYTES {
            hint
        } else {
            MAX_PREALLOC_BYTES
        }
    }
}

/// One decoded LZ token action emitted by a format-specific token parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzAction<'a> {
    /// Emit one literal byte.
    Literal(u8),
    /// Emit a slice of literal bytes.
    LiteralSlice(&'a [u8]),
    /// Copy `length` bytes from `distance` bytes back (1-based) in history + output.
    Copy {
        /// Positive 1-based backward distance.
        distance: usize,
        /// Number of bytes to copy.
        length: usize,
    },
    /// Copy `length` bytes starting at absolute ring index `pos` (modulo ring capacity).
    RingCopy {
        /// Starting ring buffer index.
        pos: usize,
        /// Number of bytes to copy.
        length: usize,
    },
    /// Repeat a single byte `length` times.
    Fill {
        /// Byte value to repeat.
        byte: u8,
        /// Number of copies to emit.
        length: usize,
    },
    /// Repeat a multi-byte `unit` `count` times (`unit.len() * count` total bytes).
    FillUnit {
        /// Byte slice representing one unit.
        unit: &'a [u8],
        /// Number of times to repeat `unit`.
        count: usize,
    },
    /// Emit `literals` followed by a linear back-reference copy.
    LiteralThenCopy {
        /// Literal bytes to emit first.
        literals: &'a [u8],
        /// Positive 1-based backward distance after literals are emitted.
        distance: usize,
        /// Number of bytes to copy.
        length: usize,
    },
    /// Clean end-of-stream marker.
    EndOfStream,
}

impl LzAction<'_> {
    /// Total uncompressed bytes this action requests to emit, or `None` on overflow.
    #[must_use]
    pub const fn requested_bytes(&self) -> Option<usize> {
        match *self {
            Self::Literal(_) => Some(1),
            Self::LiteralSlice(s) => Some(s.len()),
            Self::Copy { length, .. }
            | Self::RingCopy { length, .. }
            | Self::Fill { length, .. } => Some(length),
            Self::FillUnit { unit, count } => unit.len().checked_mul(count),
            Self::LiteralThenCopy {
                literals, length, ..
            } => literals.len().checked_add(length),
            Self::EndOfStream => Some(0),
        }
    }
}

/// Bounded output sink for LZ-family decompression loops.
pub trait LzSink {
    /// Number of output bytes written so far.
    fn len(&self) -> usize;

    /// Whether no output bytes have been written yet.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum total output bytes allowed by this sink.
    fn max_output(&self) -> usize;

    /// Overshoot policy configured for this sink.
    fn overshoot(&self) -> OvershootPolicy;

    /// Remaining output capacity before `max_output` is reached.
    #[inline]
    fn remaining(&self) -> usize {
        self.max_output().saturating_sub(self.len())
    }

    /// Emit one literal byte.
    fn push_literal(&mut self, byte: u8) -> Result<()>;

    /// Emit a slice of literal bytes.
    fn push_literals(&mut self, bytes: &[u8]) -> Result<()>;

    /// Copy `length` bytes from `distance` bytes back (1-based).
    fn copy_linear(&mut self, distance: usize, length: usize) -> Result<()>;

    /// Copy `length` bytes starting at absolute ring index `pos`.
    fn copy_ring(&mut self, pos: usize, length: usize) -> Result<()>;

    /// Repeat `byte` `length` times.
    fn fill(&mut self, byte: u8, length: usize) -> Result<()>;

    /// Repeat `unit` `count` times.
    fn fill_unit(&mut self, unit: &[u8], count: usize) -> Result<()>;

    /// Atomically emit `literals` followed by a linear back-reference copy.
    ///
    /// Implementations validate copy bounds/limits before committing `literals`
    /// so a failing copy does not leave partial literals in the sink.
    fn push_literals_then_copy(
        &mut self,
        literals: &[u8],
        distance: usize,
        length: usize,
    ) -> Result<()> {
        self.push_literals(literals)?;
        self.copy_linear(distance, length)
    }

    /// Apply one [`LzAction`]. Returns `Ok(true)` when [`LzAction::EndOfStream`] is seen.
    fn apply(&mut self, action: LzAction<'_>) -> Result<bool> {
        match action {
            LzAction::Literal(b) => {
                self.push_literal(b)?;
                Ok(false)
            }
            LzAction::LiteralSlice(slice) => {
                self.push_literals(slice)?;
                Ok(false)
            }
            LzAction::Copy { distance, length } => {
                self.copy_linear(distance, length)?;
                Ok(false)
            }
            LzAction::RingCopy { pos, length } => {
                self.copy_ring(pos, length)?;
                Ok(false)
            }
            LzAction::Fill { byte, length } => {
                self.fill(byte, length)?;
                Ok(false)
            }
            LzAction::FillUnit { unit, count } => {
                self.fill_unit(unit, count)?;
                Ok(false)
            }
            LzAction::LiteralThenCopy {
                literals,
                distance,
                length,
            } => {
                self.push_literals_then_copy(literals, distance, length)?;
                Ok(false)
            }
            LzAction::EndOfStream => Ok(true),
        }
    }

    /// Consume the sink and return the accumulated output bytes.
    fn into_vec(self) -> Vec<u8>;
}

#[inline]
fn resolve_count(
    current: usize,
    requested: usize,
    max_output: usize,
    overshoot: OvershootPolicy,
) -> Result<usize> {
    let remaining = max_output.saturating_sub(current);
    if requested <= remaining {
        return Ok(requested);
    }
    match overshoot {
        OvershootPolicy::ClampToDecodedSize => Ok(remaining),
        OvershootPolicy::Reject => Err(Error::ResourceLimit {
            resource: "LZ decoded output bytes",
            requested: current.saturating_add(requested) as u64,
            limit: max_output as u64,
        }),
    }
}

/// Linear sliding-window [`LzSink`] with optional external history prefix.
#[derive(Debug, Clone)]
pub struct LinearSink<'a> {
    out: Vec<u8>,
    history: &'a [u8],
    config: LzSinkConfig,
}

impl<'a> LinearSink<'a> {
    /// Create a linear sink with no external history.
    #[must_use]
    pub fn new(config: LzSinkConfig) -> Self {
        Self::with_history(config, &[])
    }

    /// Create a linear sink with an explicit preceding `history` slice.
    #[must_use]
    pub fn with_history(config: LzSinkConfig, history: &'a [u8]) -> Self {
        Self {
            out: Vec::with_capacity(config.initial_capacity()),
            history,
            config,
        }
    }

    /// Borrow the bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.out
    }
}

impl LzSink for LinearSink<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.out.len()
    }

    #[inline]
    fn max_output(&self) -> usize {
        self.config.max_output
    }

    #[inline]
    fn overshoot(&self) -> OvershootPolicy {
        self.config.overshoot
    }

    #[inline]
    fn push_literal(&mut self, byte: u8) -> Result<()> {
        if self.out.len() >= self.config.max_output {
            return match self.config.overshoot {
                OvershootPolicy::ClampToDecodedSize => Ok(()),
                OvershootPolicy::Reject => Err(Error::ResourceLimit {
                    resource: "LZ decoded output bytes",
                    requested: (self.out.len() + 1) as u64,
                    limit: self.config.max_output as u64,
                }),
            };
        }
        self.out.push(byte);
        Ok(())
    }

    fn push_literals(&mut self, bytes: &[u8]) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            bytes.len(),
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.out.extend_from_slice(&bytes[..count]);
        Ok(())
    }

    fn push_literals_then_copy(
        &mut self,
        literals: &[u8],
        distance: usize,
        length: usize,
    ) -> Result<()> {
        let lit_count = resolve_count(
            self.out.len(),
            literals.len(),
            self.config.max_output,
            self.config.overshoot,
        )?;
        let after_lit = self.out.len() + lit_count;
        let copy_count = resolve_count(
            after_lit,
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        if distance == 0 || distance.saturating_sub(after_lit) > self.history.len() {
            return Err(Error::Malformed(format!(
                "LZ match distance {distance} exceeds available history ({} bytes)",
                self.history.len().saturating_add(after_lit)
            )));
        }
        self.out.extend_from_slice(&literals[..lit_count]);
        append_match(
            &mut self.out,
            self.history,
            distance,
            copy_count,
            self.config.max_output,
        )
        .map_err(|err| match err {
            MatchError::Distance => Error::Malformed(format!(
                "LZ match distance {distance} exceeds available history ({} bytes)",
                self.history.len().saturating_add(self.out.len())
            )),
            MatchError::OutputLimit => Error::ResourceLimit {
                resource: "LZ decoded output bytes",
                requested: self.out.len().saturating_add(copy_count) as u64,
                limit: self.config.max_output as u64,
            },
        })
    }

    fn copy_linear(&mut self, distance: usize, length: usize) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        append_match(
            &mut self.out,
            self.history,
            distance,
            count,
            self.config.max_output,
        )
        .map_err(|err| match err {
            MatchError::Distance => Error::Malformed(format!(
                "LZ match distance {distance} exceeds available history ({} bytes)",
                self.history.len().saturating_add(self.out.len())
            )),
            MatchError::OutputLimit => Error::ResourceLimit {
                resource: "LZ decoded output bytes",
                requested: self.out.len().saturating_add(count) as u64,
                limit: self.config.max_output as u64,
            },
        })
    }

    fn copy_ring(&mut self, _pos: usize, _length: usize) -> Result<()> {
        Err(Error::Unsupported(
            "LinearSink does not support ring-indexed copies".into(),
        ))
    }

    fn fill(&mut self, byte: u8, length: usize) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        let next_len = self.out.len() + count;
        self.out.resize(next_len, byte);
        Ok(())
    }

    fn fill_unit(&mut self, unit: &[u8], count: usize) -> Result<()> {
        if unit.is_empty() || count == 0 {
            return Ok(());
        }
        let total = unit.len().checked_mul(count).ok_or(Error::ResourceLimit {
            resource: "LZ decoded output bytes",
            requested: u64::MAX,
            limit: self.config.max_output as u64,
        })?;
        let allowed = resolve_count(
            self.out.len(),
            total,
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.out.reserve(allowed);
        let full_units = allowed / unit.len();
        let rem = allowed % unit.len();
        for _ in 0..full_units {
            self.out.extend_from_slice(unit);
        }
        if rem > 0 {
            self.out.extend_from_slice(&unit[..rem]);
        }
        Ok(())
    }

    fn into_vec(self) -> Vec<u8> {
        self.out
    }
}

/// Stack-backed circular ring-buffer [`LzSink`] wrapping [`RingBuffer<N>`].
///
/// The `N`-byte ring lives inline on the stack (zero heap allocation for the
/// ring itself), making small rings (for example `N = 16`, `N = 256`, or
/// `N = 4096`) cheap and allocation-free.
#[derive(Debug, Clone)]
pub struct RingSink<const N: usize> {
    ring: RingBuffer<N>,
    out: Vec<u8>,
    config: LzSinkConfig,
}

impl<const N: usize> RingSink<N> {
    /// Create a ring sink pre-filled with `fill` and positioned at `init_cursor % N`.
    ///
    /// Panics if `N == 0`.
    #[must_use]
    pub fn new(config: LzSinkConfig, fill: u8, init_cursor: usize) -> Self {
        Self {
            ring: RingBuffer::new(fill, init_cursor),
            out: Vec::with_capacity(config.initial_capacity()),
            config,
        }
    }

    /// Seed the ring buffer with `history` bytes (advancing the ring cursor)
    /// without emitting them to the decoded output vector.
    pub fn seed_ring(&mut self, history: &[u8]) {
        for &b in history {
            self.ring.push(b);
        }
    }

    /// Borrow the underlying [`RingBuffer<N>`].
    #[must_use]
    pub const fn ring(&self) -> &RingBuffer<N> {
        &self.ring
    }

    /// Borrow the output bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.out
    }
}

impl<const N: usize> LzSink for RingSink<N> {
    #[inline]
    fn len(&self) -> usize {
        self.out.len()
    }

    #[inline]
    fn max_output(&self) -> usize {
        self.config.max_output
    }

    #[inline]
    fn overshoot(&self) -> OvershootPolicy {
        self.config.overshoot
    }

    #[inline]
    fn push_literal(&mut self, byte: u8) -> Result<()> {
        if self.out.len() >= self.config.max_output {
            return match self.config.overshoot {
                OvershootPolicy::ClampToDecodedSize => Ok(()),
                OvershootPolicy::Reject => Err(Error::ResourceLimit {
                    resource: "LZ decoded output bytes",
                    requested: (self.out.len() + 1) as u64,
                    limit: self.config.max_output as u64,
                }),
            };
        }
        self.ring.push(byte);
        self.out.push(byte);
        Ok(())
    }

    fn push_literals(&mut self, bytes: &[u8]) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            bytes.len(),
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.out.reserve(count);
        for &b in &bytes[..count] {
            self.ring.push(b);
            self.out.push(b);
        }
        Ok(())
    }

    fn push_literals_then_copy(
        &mut self,
        literals: &[u8],
        distance: usize,
        length: usize,
    ) -> Result<()> {
        let lit_count = resolve_count(
            self.out.len(),
            literals.len(),
            self.config.max_output,
            self.config.overshoot,
        )?;
        let after_lit = self.out.len() + lit_count;
        let copy_count = resolve_count(
            after_lit,
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        if distance == 0 || distance > N {
            return Err(Error::Malformed(format!(
                "LZ ring distance {distance} outside 1..={N}"
            )));
        }
        self.out.reserve(lit_count + copy_count);
        for &b in &literals[..lit_count] {
            self.ring.push(b);
            self.out.push(b);
        }
        let pos = (self.ring.cursor() + N - distance) % N;
        self.ring
            .copy_match(pos, copy_count, &mut self.out, self.config.max_output)
            .map_err(|_| Error::ResourceLimit {
                resource: "LZ decoded output bytes",
                requested: self.out.len().saturating_add(copy_count) as u64,
                limit: self.config.max_output as u64,
            })
    }

    fn copy_linear(&mut self, distance: usize, length: usize) -> Result<()> {
        if distance == 0 || distance > N {
            return Err(Error::Malformed(format!(
                "LZ ring distance {distance} outside 1..={N}"
            )));
        }
        let pos = (self.ring.cursor() + N - distance) % N;
        self.copy_ring(pos, length)
    }

    fn copy_ring(&mut self, pos: usize, length: usize) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.ring
            .copy_match(pos, count, &mut self.out, self.config.max_output)
            .map_err(|_| Error::ResourceLimit {
                resource: "LZ decoded output bytes",
                requested: self.out.len().saturating_add(count) as u64,
                limit: self.config.max_output as u64,
            })
    }

    fn fill(&mut self, byte: u8, length: usize) -> Result<()> {
        let count = resolve_count(
            self.out.len(),
            length,
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.out.reserve(count);
        for _ in 0..count {
            self.ring.push(byte);
            self.out.push(byte);
        }
        Ok(())
    }

    fn fill_unit(&mut self, unit: &[u8], count: usize) -> Result<()> {
        if unit.is_empty() || count == 0 {
            return Ok(());
        }
        let total = unit.len().checked_mul(count).ok_or(Error::ResourceLimit {
            resource: "LZ decoded output bytes",
            requested: u64::MAX,
            limit: self.config.max_output as u64,
        })?;
        let allowed = resolve_count(
            self.out.len(),
            total,
            self.config.max_output,
            self.config.overshoot,
        )?;
        self.out.reserve(allowed);
        let full_units = allowed / unit.len();
        let rem = allowed % unit.len();
        for _ in 0..full_units {
            for &b in unit {
                self.ring.push(b);
                self.out.push(b);
            }
        }
        for &b in &unit[..rem] {
            self.ring.push(b);
            self.out.push(b);
        }
        Ok(())
    }

    fn into_vec(self) -> Vec<u8> {
        self.out
    }
}

/// Drive a bounded LZ decompression loop over `src` using `sink` and a
/// format-specific `next_action` parser.
///
/// `next_action` receives `(src, &mut cursor, sink.len())` and returns the next
/// [`LzAction`]. Decoding stops cleanly when `next_action` returns
/// [`LzAction::EndOfStream`].
pub fn decode_lz<'a, S, F>(src: &'a [u8], mut sink: S, mut next_action: F) -> Result<DecodeOutcome>
where
    S: LzSink,
    F: FnMut(&'a [u8], &mut usize, usize) -> Result<LzAction<'a>>,
{
    let mut cursor = 0usize;
    loop {
        let action = next_action(src, &mut cursor, sink.len())?;
        if cursor > src.len() {
            return Err(Error::Malformed(
                "LZ action parser advanced cursor past input end".into(),
            ));
        }
        if sink.apply(action)? {
            break;
        }
    }
    Ok(DecodeOutcome {
        bytes: sink.into_vec(),
        consumed: cursor,
    })
}

/// Drive a bounded LZ decompression loop with cooperative cancellation and
/// [`WorkResource::MaterializedBytes`] accounting on `budget`.
///
/// Charges `WorkResource::MaterializedBytes` before applying each action so
/// oversized tokens fail the budget check prior to allocation.
pub fn decode_lz_with_work<'a, S, F>(
    src: &'a [u8],
    mut sink: S,
    budget: &mut WorkBudget,
    mut next_action: F,
) -> Result<DecodeOutcome>
where
    S: LzSink,
    F: FnMut(&'a [u8], &mut usize, usize) -> Result<LzAction<'a>>,
{
    let mut cursor = 0usize;
    loop {
        budget.check_cancelled()?;
        let action = next_action(src, &mut cursor, sink.len())?;
        if cursor > src.len() {
            return Err(Error::Malformed(
                "LZ action parser advanced cursor past input end".into(),
            ));
        }
        if matches!(action, LzAction::EndOfStream) {
            break;
        }
        let requested = action.requested_bytes().ok_or(Error::ResourceLimit {
            resource: "LZ decoded output bytes",
            requested: u64::MAX,
            limit: sink.max_output() as u64,
        })?;
        let planned = match sink.overshoot() {
            OvershootPolicy::ClampToDecodedSize => requested.min(sink.remaining()),
            OvershootPolicy::Reject => {
                if requested > sink.remaining() {
                    return Err(Error::ResourceLimit {
                        resource: "LZ decoded output bytes",
                        requested: sink.len().saturating_add(requested) as u64,
                        limit: sink.max_output() as u64,
                    });
                }
                requested
            }
        };
        if planned > 0 {
            budget.charge(WorkResource::MaterializedBytes, planned as u64)?;
        }
        sink.apply(action)?;
    }
    Ok(DecodeOutcome {
        bytes: sink.into_vec(),
        consumed: cursor,
    })
}

/// Interleave equal-length byte planes into a single byte vector.
///
/// For `planes = [p0, p1, ...]`, emits `[p0[0], p1[0], ..., p0[1], p1[1], ...]`.
/// Returns [`Error::InvalidField`] if the planes do not all have the same length.
pub fn interleave_planes(planes: &[&[u8]]) -> Result<Vec<u8>> {
    let Some(&first) = planes.first() else {
        return Ok(Vec::new());
    };
    let plane_len = first.len();
    for plane in &planes[1..] {
        if plane.len() != plane_len {
            return Err(Error::InvalidField {
                what: "interleave_planes plane length",
                value: plane.len() as u64,
            });
        }
    }
    let total = plane_len
        .checked_mul(planes.len())
        .ok_or_else(|| Error::Malformed("interleave_planes output length overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    for i in 0..plane_len {
        for plane in planes {
            out.push(plane[i]);
        }
    }
    Ok(out)
}

/// Interleave byte planes of possibly different lengths, padding shorter planes
/// with `fill` up to the longest plane's length.
pub fn interleave_planes_padded(planes: &[&[u8]], fill: u8) -> Result<Vec<u8>> {
    if planes.is_empty() {
        return Ok(Vec::new());
    }
    let max_len = planes.iter().map(|p| p.len()).max().unwrap_or(0);
    let total = max_len.checked_mul(planes.len()).ok_or_else(|| {
        Error::Malformed("interleave_planes_padded output length overflow".into())
    })?;
    let mut out = Vec::with_capacity(total);
    for i in 0..max_len {
        for plane in planes {
            out.push(plane.get(i).copied().unwrap_or(fill));
        }
    }
    Ok(out)
}

/// Deinterleave `src` into `plane_count` equal-length byte planes.
///
/// Inverse of [`interleave_planes`]. Returns [`Error::InvalidField`] if
/// `plane_count == 0` or `src.len()` is not a multiple of `plane_count`.
pub fn deinterleave_planes(src: &[u8], plane_count: usize) -> Result<Vec<Vec<u8>>> {
    const MAX_EMPTY_PLANES: usize = 1024;
    if plane_count == 0 {
        return Err(Error::InvalidField {
            what: "deinterleave_planes plane_count",
            value: 0,
        });
    }
    if src.is_empty() && plane_count > MAX_EMPTY_PLANES {
        return Err(Error::ResourceLimit {
            resource: "deinterleave_planes empty plane_count",
            requested: plane_count as u64,
            limit: MAX_EMPTY_PLANES as u64,
        });
    }
    if !src.len().is_multiple_of(plane_count) {
        return Err(Error::InvalidField {
            what: "deinterleave_planes input length",
            value: src.len() as u64,
        });
    }
    let plane_len = src.len() / plane_count;
    let mut planes = vec![Vec::with_capacity(plane_len); plane_count];
    for chunk in src.chunks_exact(plane_count) {
        for (p, &b) in chunk.iter().enumerate() {
            planes[p].push(b);
        }
    }
    Ok(planes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use formatkit_core::{CancellationToken, WorkLimits};

    #[test]
    fn linear_sink_handles_all_actions_and_history() {
        let cfg = LzSinkConfig::new(32).with_expected_output(16);
        let mut sink = LinearSink::with_history(cfg, b"HIST");
        sink.apply(LzAction::Literal(b'!')).unwrap();
        sink.apply(LzAction::Copy {
            distance: 5,
            length: 4,
        })
        .unwrap();
        sink.apply(LzAction::Fill {
            byte: b'.',
            length: 3,
        })
        .unwrap();
        sink.apply(LzAction::FillUnit {
            unit: b"XY",
            count: 2,
        })
        .unwrap();
        sink.apply(LzAction::LiteralThenCopy {
            literals: b"ab",
            distance: 2,
            length: 4,
        })
        .unwrap();
        assert_eq!(sink.into_vec(), b"!HIST...XYXYababab");
    }

    #[test]
    fn ring_sink_stack_backed_seed_and_copies() {
        let cfg = LzSinkConfig::new(16);
        let mut sink = RingSink::<16>::new(cfg, 0x20, 0);
        sink.seed_ring(b"SEED");
        assert_eq!(sink.len(), 0);
        assert_eq!(sink.ring().cursor(), 4);

        // RingCopy from index 0 reads seeded bytes.
        sink.apply(LzAction::RingCopy { pos: 0, length: 4 })
            .unwrap();
        // Linear copy of distance 4 repeats "SEED".
        sink.apply(LzAction::Copy {
            distance: 4,
            length: 4,
        })
        .unwrap();
        assert_eq!(sink.into_vec(), b"SEEDSEED");
    }

    #[test]
    fn decode_lz_and_work_budget_accounting() {
        let stream = [b'A', b'B', 0xFF];
        let sink = LinearSink::new(LzSinkConfig::new(8));
        let outcome = decode_lz(&stream, sink, |src, cursor, _| {
            let b = src[*cursor];
            *cursor += 1;
            if b == 0xFF {
                Ok(LzAction::EndOfStream)
            } else {
                Ok(LzAction::Literal(b))
            }
        })
        .unwrap();
        assert_eq!(outcome.bytes, b"AB");
        assert_eq!(outcome.consumed, 3);

        // WorkBudget limit enforcement.
        let mut budget =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::MaterializedBytes, 1));
        let sink = LinearSink::new(LzSinkConfig::new(8));
        let err = decode_lz_with_work(&stream, sink, &mut budget, |src, cursor, _| {
            let b = src[*cursor];
            *cursor += 1;
            if b == 0xFF {
                Ok(LzAction::EndOfStream)
            } else {
                Ok(LzAction::Literal(b))
            }
        })
        .unwrap_err();
        assert!(matches!(err, Error::ResourceLimit { .. }));

        // Cooperative cancellation.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut budget = WorkBudget::new(WorkLimits::unlimited()).with_cancellation(cancel);
        let sink = LinearSink::new(LzSinkConfig::new(8));
        let err = decode_lz_with_work(&stream, sink, &mut budget, |_, _, _| {
            Ok(LzAction::EndOfStream)
        })
        .unwrap_err();
        assert!(matches!(err, Error::Cancelled));
    }

    #[test]
    fn planes_interleave_and_deinterleave_round_trip() {
        let p0 = b"ACE";
        let p1 = b"BDF";
        let interleaved = interleave_planes(&[p0, p1]).unwrap();
        assert_eq!(interleaved, b"ABCDEF");
        let back = deinterleave_planes(&interleaved, 2).unwrap();
        assert_eq!(back, vec![p0.to_vec(), p1.to_vec()]);

        assert_eq!(
            interleave_planes_padded(&[b"AC", b"BDF"], 0xFF).unwrap(),
            vec![b'A', b'B', b'C', b'D', 0xFF, b'F']
        );
        assert!(interleave_planes(&[b"AB", b"C"]).is_err());
        assert!(deinterleave_planes(b"ABC", 0).is_err());
        assert!(deinterleave_planes(b"ABC", 2).is_err());
        assert!(matches!(
            deinterleave_planes(&[], usize::MAX),
            Err(Error::ResourceLimit { .. })
        ));
    }

    #[test]
    fn lz_cursor_bounds_transactional_literal_copy_and_work_order() {
        // Parser advancing cursor past src.len() is rejected.
        let sink = LinearSink::new(LzSinkConfig::new(8));
        let err = decode_lz(b"A", sink, |_, cursor, _| {
            *cursor = 2;
            Ok(LzAction::EndOfStream)
        })
        .unwrap_err();
        assert!(matches!(err, Error::Malformed(_)));

        // LiteralThenCopy is transactional: failing copy does not commit literals.
        let mut sink = LinearSink::new(LzSinkConfig::new(16));
        let err = sink
            .apply(LzAction::LiteralThenCopy {
                literals: b"ab",
                distance: 10,
                length: 2,
            })
            .unwrap_err();
        assert!(matches!(err, Error::Malformed(_)));
        assert_eq!(sink.len(), 0);

        // OvershootPolicy::Reject rejects sink limit BEFORE charging WorkBudget.
        let mut budget =
            WorkBudget::new(WorkLimits::unlimited().with(WorkResource::MaterializedBytes, 100));
        let sink = LinearSink::new(LzSinkConfig::new(2).with_overshoot(OvershootPolicy::Reject));
        let err = decode_lz_with_work(b"ABCD", sink, &mut budget, |src, cursor, _| {
            *cursor = src.len();
            Ok(LzAction::LiteralSlice(src))
        })
        .unwrap_err();
        assert!(matches!(
            err,
            Error::ResourceLimit {
                resource: "LZ decoded output bytes",
                ..
            }
        ));
        assert_eq!(budget.spent(WorkResource::MaterializedBytes), 0);
    }
}
