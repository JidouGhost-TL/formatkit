//! Channel-block deinterleaving and symmetric interleaving for multi-channel
//! byte streams.
//!
//! Many multi-channel audio streams store channels in alternating fixed-size
//! byte blocks (`ch0[0..B], ch1[0..B], ..., chN[0..B], ch0[B..2B], ...`).
//! This module provides:
//!
//! - [`iter_channel_blocks`]: a zero-allocation iterator yielding
//!   `(channel_index, block_slice)` pairs in stream order.
//! - [`deinterleave_channel_blocks`]: an allocating helper that collects each
//!   channel into its own contiguous `Vec<u8>`.
//! - [`interleave_channel_blocks`]: a symmetric re-interleaver that combines
//!   equal-length per-channel buffers back into an interleaved byte stream,
//!   padding a short final block with a caller-supplied byte.
//!
//! # Examples
//!
//! ```
//! use formatkit_audio::{
//!     deinterleave_channel_blocks, interleave_channel_blocks, iter_channel_blocks,
//!     ChannelBlockLayout, TrailingBlockPolicy,
//! };
//!
//! let interleaved = [0x01, 0x02, 0x11, 0x12, 0x03, 0x04, 0x13, 0x14];
//! let layout = ChannelBlockLayout::new(2, 2, TrailingBlockPolicy::Reject).unwrap();
//!
//! let blocks: Vec<_> = iter_channel_blocks(&interleaved, layout).unwrap().collect();
//! assert_eq!(
//!     blocks,
//!     [
//!         (0, &[0x01, 0x02][..]),
//!         (1, &[0x11, 0x12][..]),
//!         (0, &[0x03, 0x04][..]),
//!         (1, &[0x13, 0x14][..]),
//!     ]
//! );
//!
//! let channels = deinterleave_channel_blocks(&interleaved, layout).unwrap();
//! assert_eq!(channels, [vec![0x01, 0x02, 0x03, 0x04], vec![0x11, 0x12, 0x13, 0x14]]);
//!
//! let refs: Vec<&[u8]> = channels.iter().map(Vec::as_slice).collect();
//! let rebuilt = interleave_channel_blocks(&refs, 2, 0x00).unwrap();
//! assert_eq!(rebuilt, interleaved);
//! ```

use core::iter::FusedIterator;

use crate::prelude::*;

use formatkit_core::{Error, Result};

/// How to handle trailing bytes when the input length is not an exact multiple
/// of `channels * block_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrailingBlockPolicy {
    /// Reject any trailing bytes beyond complete `channels * block_size` frames
    /// with [`Error::Trailing`].
    Reject,
    /// Accept a shorter final frame whose length is divisible by `channels`,
    /// splitting it evenly into `remainder / channels` bytes per channel.
    /// Rejects trailing lengths that are not divisible by `channels` with
    /// [`Error::Trailing`].
    SplitEvenly,
    /// Ignore trailing incomplete bytes beyond complete `channels * block_size`
    /// frames.
    Truncate,
}

/// Geometry and trailing-byte policy for channel-block interleaved streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelBlockLayout {
    /// Number of interleaved channels (must be `>= 1`).
    pub channels: usize,
    /// Size in bytes of each per-channel block in a full frame (must be `>= 1`).
    pub block_size: usize,
    /// Policy for trailing bytes after the last complete frame.
    pub trailing: TrailingBlockPolicy,
}

impl ChannelBlockLayout {
    /// Construct and validate a [`ChannelBlockLayout`].
    ///
    /// Rejects `channels == 0`, `block_size == 0`, or `channels * block_size`
    /// overflowing `usize`.
    pub fn new(channels: usize, block_size: usize, trailing: TrailingBlockPolicy) -> Result<Self> {
        let layout = Self {
            channels,
            block_size,
            trailing,
        };
        layout.frame_size()?;
        Ok(layout)
    }

    /// Validate this layout and return the full frame size
    /// (`channels * block_size`).
    pub fn frame_size(&self) -> Result<usize> {
        if self.channels == 0 {
            return Err(Error::InvalidField {
                what: "channel count",
                value: 0,
            });
        }
        if self.block_size == 0 {
            return Err(Error::InvalidField {
                what: "interleave block size",
                value: 0,
            });
        }
        self.channels
            .checked_mul(self.block_size)
            .ok_or_else(|| Error::Malformed("channel interleave frame size overflow".into()))
    }
}

/// Zero-allocation iterator over `(channel_index, block_slice)` pairs in a
/// channel-block interleaved stream.
///
/// Created by [`iter_channel_blocks`].
#[derive(Debug, Clone)]
pub struct ChannelBlockIter<'a> {
    full_data: &'a [u8],
    tail_data: &'a [u8],
    channels: usize,
    block_size: usize,
    tail_block_size: usize,
    offset: usize,
    channel: usize,
    in_tail: bool,
    remaining: usize,
}

impl<'a> Iterator for ChannelBlockIter<'a> {
    type Item = (usize, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        let (block, step) = if !self.in_tail {
            let end = self.offset + self.block_size;
            (&self.full_data[self.offset..end], self.block_size)
        } else {
            let end = self.offset + self.tail_block_size;
            (&self.tail_data[self.offset..end], self.tail_block_size)
        };

        let ch = self.channel;
        self.offset += step;
        self.channel += 1;
        if self.channel == self.channels {
            self.channel = 0;
        }
        if !self.in_tail && self.offset == self.full_data.len() {
            self.in_tail = true;
            self.offset = 0;
        }
        self.remaining -= 1;

        Some((ch, block))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for ChannelBlockIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl FusedIterator for ChannelBlockIter<'_> {}

/// Validate `layout` and `data`, returning a zero-allocation iterator yielding
/// `(channel_index, block)` in stream order.
///
/// When [`TrailingBlockPolicy::SplitEvenly`] is selected and `data.len()` has a
/// non-zero remainder divisible by `layout.channels`, the final `layout.channels`
/// yielded blocks each have length `remainder / layout.channels`.
pub fn iter_channel_blocks(
    data: &[u8],
    layout: ChannelBlockLayout,
) -> Result<ChannelBlockIter<'_>> {
    let frame_size = layout.frame_size()?;
    let full_frames = data.len() / frame_size;
    let full_len = full_frames * frame_size;
    let rem = data.len() - full_len;

    let (tail_data, tail_block_size) = if rem == 0 {
        (&[][..], 0)
    } else {
        match layout.trailing {
            TrailingBlockPolicy::Reject => return Err(Error::Trailing(rem)),
            TrailingBlockPolicy::Truncate => (&[][..], 0),
            TrailingBlockPolicy::SplitEvenly => {
                if !rem.is_multiple_of(layout.channels) {
                    return Err(Error::Trailing(rem));
                }
                (&data[full_len..], rem / layout.channels)
            }
        }
    };

    let full_blocks = full_frames * layout.channels;
    let tail_blocks = if tail_block_size > 0 {
        layout.channels
    } else {
        0
    };
    let remaining = full_blocks + tail_blocks;
    let full_data = &data[..full_len];

    Ok(ChannelBlockIter {
        full_data,
        tail_data,
        channels: layout.channels,
        block_size: layout.block_size,
        tail_block_size,
        offset: 0,
        channel: 0,
        in_tail: full_data.is_empty() && !tail_data.is_empty(),
        remaining,
    })
}

/// Deinterleave a channel-block interleaved byte stream into one contiguous
/// `Vec<u8>` per channel.
///
/// Validates `layout` and trailing bytes according to `layout.trailing`, and
/// checks output allocations before copying.
pub fn deinterleave_channel_blocks(
    data: &[u8],
    layout: ChannelBlockLayout,
) -> Result<Vec<Vec<u8>>> {
    let iter = iter_channel_blocks(data, layout)?;
    let full_frames = iter.full_data.len() / (layout.channels * layout.block_size);
    let per_channel_len = full_frames * layout.block_size + iter.tail_block_size;

    let mut out = Vec::new();
    out.try_reserve_exact(layout.channels)
        .map_err(|_| Error::ResourceLimit {
            resource: "deinterleaved channel count",
            requested: layout.channels as u64,
            limit: 0,
        })?;
    for _ in 0..layout.channels {
        let mut buf = Vec::new();
        buf.try_reserve_exact(per_channel_len)
            .map_err(|_| Error::ResourceLimit {
                resource: "deinterleaved channel bytes",
                requested: per_channel_len as u64,
                limit: 0,
            })?;
        out.push(buf);
    }

    for (ch, block) in iter {
        out[ch].extend_from_slice(block);
    }

    Ok(out)
}

/// Interleave equal-length per-channel buffers into a single channel-block
/// interleaved byte stream.
///
/// Validates that `channels` is non-empty, `block_size >= 1`, and all channels
/// have identical byte lengths. If the per-channel length is not a multiple of
/// `block_size`, each channel's final short block is padded to `block_size`
/// bytes using `pad_byte`.
pub fn interleave_channel_blocks(
    channels: &[&[u8]],
    block_size: usize,
    pad_byte: u8,
) -> Result<Vec<u8>> {
    let layout = ChannelBlockLayout::new(channels.len(), block_size, TrailingBlockPolicy::Reject)?;
    let frame_size = layout.frame_size()?;

    let ch_len = channels[0].len();
    for ch in &channels[1..] {
        if ch.len() != ch_len {
            return Err(Error::InvalidField {
                what: "channel length",
                value: ch.len() as u64,
            });
        }
    }

    let blocks_per_channel = ch_len.div_ceil(block_size);
    let total_len = blocks_per_channel
        .checked_mul(frame_size)
        .ok_or_else(|| Error::Malformed("interleaved output size overflow".into()))?;

    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| Error::ResourceLimit {
            resource: "interleaved audio bytes",
            requested: total_len as u64,
            limit: 0,
        })?;

    for block_idx in 0..blocks_per_channel {
        let start = block_idx * block_size;
        let end = (start + block_size).min(ch_len);
        let pad_len = block_size - (end - start);
        for ch in channels {
            out.extend_from_slice(&ch[start..end]);
            if pad_len > 0 {
                out.resize(out.len() + pad_len, pad_byte);
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_channels(count: usize, len: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|ch| {
                (0..len)
                    .map(|i| ((ch as u8).wrapping_mul(37)).wrapping_add(i as u8))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn round_trips_mono_stereo_quad_and_six_channel_exact_frames() {
        for &(ch_count, block_size, frames) in &[
            (1usize, 4usize, 3usize),
            (2, 16, 4),
            (4, 8, 5),
            (6, 3, 7),
            (2, 1, 10),
        ] {
            let orig = synthetic_channels(ch_count, block_size * frames);
            let refs: Vec<&[u8]> = orig.iter().map(Vec::as_slice).collect();
            let interleaved = interleave_channel_blocks(&refs, block_size, 0xAA).unwrap();
            assert_eq!(interleaved.len(), ch_count * block_size * frames);

            let layout =
                ChannelBlockLayout::new(ch_count, block_size, TrailingBlockPolicy::Reject).unwrap();
            let deinterleaved = deinterleave_channel_blocks(&interleaved, layout).unwrap();
            assert_eq!(deinterleaved, orig);

            // Verify zero-alloc iterator parity with allocating deinterleaver.
            let iter = iter_channel_blocks(&interleaved, layout).unwrap();
            assert_eq!(iter.len(), ch_count * frames);
            let mut rebuilt = vec![Vec::new(); ch_count];
            for (ch, block) in iter {
                assert_eq!(block.len(), block_size);
                rebuilt[ch].extend_from_slice(block);
            }
            assert_eq!(rebuilt, deinterleaved);
        }
    }

    #[test]
    fn empty_input_and_empty_channels_round_trip() {
        for policy in [
            TrailingBlockPolicy::Reject,
            TrailingBlockPolicy::SplitEvenly,
            TrailingBlockPolicy::Truncate,
        ] {
            let layout = ChannelBlockLayout::new(4, 16, policy).unwrap();
            let mut iter = iter_channel_blocks(&[], layout).unwrap();
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.next(), None);
            assert_eq!(iter.next(), None);

            let out = deinterleave_channel_blocks(&[], layout).unwrap();
            assert_eq!(out, vec![Vec::<u8>::new(); 4]);
        }

        let interleaved = interleave_channel_blocks(&[&[], &[], &[]], 8, 0xFF).unwrap();
        assert!(interleaved.is_empty());
    }

    #[test]
    fn trailing_policy_reject_split_evenly_and_truncate() {
        // 2 channels, block_size 4 -> full frame = 8 bytes.
        // 1 full frame (8 bytes) + 6 trailing bytes = 14 bytes.
        // Full frame: ch0=[0,1,2,3], ch1=[10,11,12,13]
        // Split tail (3 bytes/ch): ch0=[4,5,6], ch1=[14,15,16]
        let data = [0u8, 1, 2, 3, 10, 11, 12, 13, 4, 5, 6, 14, 15, 16];

        // Reject: fails with Trailing(6).
        let reject_layout = ChannelBlockLayout::new(2, 4, TrailingBlockPolicy::Reject).unwrap();
        assert_eq!(
            iter_channel_blocks(&data, reject_layout).unwrap_err(),
            Error::Trailing(6)
        );
        assert_eq!(
            deinterleave_channel_blocks(&data, reject_layout).unwrap_err(),
            Error::Trailing(6)
        );

        // SplitEvenly: yields full frame blocks then evenly-split 3-byte tail blocks.
        let split_layout = ChannelBlockLayout::new(2, 4, TrailingBlockPolicy::SplitEvenly).unwrap();
        let iter = iter_channel_blocks(&data, split_layout).unwrap();
        assert_eq!(iter.len(), 4);
        let blocks: Vec<_> = iter.collect();
        assert_eq!(
            blocks,
            vec![
                (0, &[0u8, 1, 2, 3][..]),
                (1, &[10, 11, 12, 13][..]),
                (0, &[4, 5, 6][..]),
                (1, &[14, 15, 16][..]),
            ]
        );
        let split_out = deinterleave_channel_blocks(&data, split_layout).unwrap();
        assert_eq!(
            split_out,
            vec![vec![0, 1, 2, 3, 4, 5, 6], vec![10, 11, 12, 13, 14, 15, 16]]
        );

        // SplitEvenly with indivisible remainder (5 bytes across 2 channels): rejects.
        assert_eq!(
            iter_channel_blocks(&data[..13], split_layout).unwrap_err(),
            Error::Trailing(5)
        );

        // SplitEvenly when total input is smaller than one full frame (0 full frames + tail).
        let short_data = [0xA1u8, 0xA2, 0xB1, 0xB2, 0xC1, 0xC2];
        let short_layout = ChannelBlockLayout::new(3, 8, TrailingBlockPolicy::SplitEvenly).unwrap();
        let short_iter = iter_channel_blocks(&short_data, short_layout).unwrap();
        assert_eq!(short_iter.len(), 3);
        let short_blocks: Vec<_> = short_iter.collect();
        assert_eq!(
            short_blocks,
            vec![
                (0, &[0xA1u8, 0xA2][..]),
                (1, &[0xB1, 0xB2][..]),
                (2, &[0xC1, 0xC2][..]),
            ]
        );
        assert_eq!(
            deinterleave_channel_blocks(&short_data, short_layout).unwrap(),
            vec![vec![0xA1, 0xA2], vec![0xB1, 0xB2], vec![0xC1, 0xC2]]
        );

        // Truncate: drops trailing 6 bytes and yields only full frame.
        let trunc_layout = ChannelBlockLayout::new(2, 4, TrailingBlockPolicy::Truncate).unwrap();
        let trunc_iter = iter_channel_blocks(&data, trunc_layout).unwrap();
        assert_eq!(trunc_iter.len(), 2);
        assert_eq!(
            trunc_iter.collect::<Vec<_>>(),
            vec![(0, &[0u8, 1, 2, 3][..]), (1, &[10, 11, 12, 13][..])]
        );
        assert_eq!(
            deinterleave_channel_blocks(&data, trunc_layout).unwrap(),
            vec![vec![0, 1, 2, 3], vec![10, 11, 12, 13]]
        );
    }

    #[test]
    fn interleave_pads_short_final_block_and_rejects_mismatched_lengths() {
        let ch0 = [1u8, 2, 3, 4, 5];
        let ch1 = [11u8, 12, 13, 14, 15];
        let interleaved = interleave_channel_blocks(&[&ch0, &ch1], 4, 0xEE).unwrap();
        assert_eq!(
            interleaved,
            vec![
                1, 2, 3, 4, 11, 12, 13, 14, // frame 0
                5, 0xEE, 0xEE, 0xEE, 15, 0xEE, 0xEE, 0xEE, // frame 1 (padded)
            ]
        );

        let layout = ChannelBlockLayout::new(2, 4, TrailingBlockPolicy::Reject).unwrap();
        let deinterleaved = deinterleave_channel_blocks(&interleaved, layout).unwrap();
        assert_eq!(deinterleaved[0], vec![1, 2, 3, 4, 5, 0xEE, 0xEE, 0xEE]);
        assert_eq!(deinterleaved[1], vec![11, 12, 13, 14, 15, 0xEE, 0xEE, 0xEE]);

        // Mismatched channel lengths rejected.
        assert!(matches!(
            interleave_channel_blocks(&[&[1, 2, 3], &[4, 5]], 2, 0),
            Err(Error::InvalidField {
                what: "channel length",
                value: 2,
            })
        ));
    }

    #[test]
    fn rejects_invalid_layout_parameters_and_overflow() {
        assert!(matches!(
            ChannelBlockLayout::new(0, 16, TrailingBlockPolicy::Reject),
            Err(Error::InvalidField {
                what: "channel count",
                value: 0,
            })
        ));
        assert!(matches!(
            ChannelBlockLayout::new(2, 0, TrailingBlockPolicy::Reject),
            Err(Error::InvalidField {
                what: "interleave block size",
                value: 0,
            })
        ));
        assert!(matches!(
            ChannelBlockLayout::new(usize::MAX, 2, TrailingBlockPolicy::Reject),
            Err(Error::Malformed(_))
        ));

        // Struct literal bypassing `new()` is still validated by entry points.
        let bad_layout = ChannelBlockLayout {
            channels: 0,
            block_size: 4,
            trailing: TrailingBlockPolicy::Truncate,
        };
        assert!(matches!(
            iter_channel_blocks(&[0u8; 8], bad_layout),
            Err(Error::InvalidField {
                what: "channel count",
                value: 0,
            })
        ));
        assert!(matches!(
            deinterleave_channel_blocks(&[0u8; 8], bad_layout),
            Err(Error::InvalidField {
                what: "channel count",
                value: 0,
            })
        ));

        assert!(matches!(
            interleave_channel_blocks(&[], 4, 0),
            Err(Error::InvalidField {
                what: "channel count",
                value: 0,
            })
        ));
        assert!(matches!(
            interleave_channel_blocks(&[&[1, 2]], 0, 0),
            Err(Error::InvalidField {
                what: "interleave block size",
                value: 0,
            })
        ));
    }
}
