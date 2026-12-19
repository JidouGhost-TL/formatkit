//! Pixel-accurate greedy word wrapping for proportional bitmap fonts.
//!
//! [`wrap_text_to_width`] wraps lines against a caller-supplied pixel budget
//! using [`GlyphAdvance`] glyph metrics while preserving explicit `\n` breaks
//! and keeping atomic inline control tags (`[...]`, `<...>`, `{...}`) intact
//! with zero display width.

use crate::prelude::*;

/// Horizontal pixel advance metrics for a bitmap or proportional font.
pub trait GlyphAdvance {
    /// Return the horizontal pixel advance for `ch`, or `None` to use
    /// [`Self::fallback_advance`].
    fn advance(&self, ch: char) -> Option<i32>;

    /// Return the fallback horizontal pixel advance when [`Self::advance`]
    /// returns `None`.
    fn fallback_advance(&self) -> i32;
}

impl<G: GlyphAdvance + ?Sized> GlyphAdvance for &G {
    fn advance(&self, ch: char) -> Option<i32> {
        (*self).advance(ch)
    }

    fn fallback_advance(&self) -> i32 {
        (*self).fallback_advance()
    }
}

/// Configuration for [`wrap_text_to_width`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WrapOptions {
    /// Maximum pixel width permitted for a wrapped line.
    pub max_width: i32,
    /// Extra horizontal pixel spacing added between consecutive visible glyphs
    /// on the same line (default `0`).
    pub tracking: i32,
    /// When `true` (default), inline control tags delimited by `[...]`,
    /// `<...>`, or `{...}` are treated as atomic zero-width tokens and are
    /// never split across lines.
    pub preserve_inline_tags: bool,
}

impl Default for WrapOptions {
    fn default() -> Self {
        Self::new(i32::MAX)
    }
}

impl WrapOptions {
    /// Construct [`WrapOptions`] with the given `max_width`, zero tracking,
    /// and `preserve_inline_tags: true`.
    #[must_use]
    pub const fn new(max_width: i32) -> Self {
        Self {
            max_width,
            tracking: 0,
            preserve_inline_tags: true,
        }
    }

    /// Set [`Self::tracking`].
    #[must_use]
    pub const fn with_tracking(mut self, tracking: i32) -> Self {
        self.tracking = tracking;
        self
    }

    /// Set [`Self::preserve_inline_tags`].
    #[must_use]
    pub const fn with_preserve_inline_tags(mut self, preserve: bool) -> Self {
        self.preserve_inline_tags = preserve;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WordToken<'a> {
    text: &'a str,
    width: i32,
    visible_chars: usize,
}

#[inline]
fn closing_delimiter(open: char) -> Option<char> {
    match open {
        '[' => Some(']'),
        '<' => Some('>'),
        '{' => Some('}'),
        _ => None,
    }
}

#[inline]
fn char_advance<G: GlyphAdvance>(glyphs: &G, ch: char) -> i32 {
    glyphs
        .advance(ch)
        .unwrap_or_else(|| glyphs.fallback_advance())
}

fn tokenize_words<'a, G: GlyphAdvance>(
    line: &'a str,
    glyphs: &G,
    options: &WrapOptions,
) -> Vec<WordToken<'a>> {
    let mut words = Vec::new();
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Skip ASCII space separators between words.
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let start = pos;
        let mut width = 0i32;
        let mut visible_chars = 0usize;

        while pos < bytes.len() {
            let rest = &line[pos..];
            let Some(ch) = rest.chars().next() else {
                break;
            };
            if ch == ' ' {
                break;
            }
            if options.preserve_inline_tags {
                if let Some(close) = closing_delimiter(ch) {
                    let after_open = pos + ch.len_utf8();
                    if let Some(rel_close) = line[after_open..].find(close) {
                        // Atomic zero-width inline tag.
                        pos = after_open + rel_close + close.len_utf8();
                        continue;
                    }
                }
            }
            let adv = char_advance(glyphs, ch);
            if visible_chars > 0 {
                width = width.saturating_add(options.tracking);
            }
            width = width.saturating_add(adv);
            visible_chars += 1;
            pos += ch.len_utf8();
        }

        words.push(WordToken {
            text: &line[start..pos],
            width,
            visible_chars,
        });
    }

    words
}

/// Greedily wrap `text` into lines whose measured pixel width fits within
/// `options.max_width`.
///
/// Explicit `\n` characters always force a line break (preserving empty lines).
/// When `options.preserve_inline_tags` is `true`, inline control tags
/// (`[...]`, `<...>`, `{...}`) contribute zero pixel width and remain atomic
/// even if they contain spaces. A single word wider than `options.max_width`
/// is emitted intact on its own line rather than split mid-word.
///
/// # Examples
///
/// ```
/// use formatkit_layout::{wrap_text_to_width, GlyphAdvance, WrapOptions};
///
/// struct DemoFont;
/// impl GlyphAdvance for DemoFont {
///     fn advance(&self, ch: char) -> Option<i32> {
///         Some(match ch {
///             'i' | ' ' => 3,
///             _ => 6,
///         })
///     }
///     fn fallback_advance(&self) -> i32 {
///         6
///     }
/// }
///
/// let lines = wrap_text_to_width(
///     "[color=1]hi[/color] world\nnext",
///     &DemoFont,
///     &WrapOptions::new(36),
/// );
/// assert_eq!(lines, vec!["[color=1]hi[/color]", "world", "next"]);
/// ```
#[must_use]
pub fn wrap_text_to_width<G: GlyphAdvance>(
    text: &str,
    glyphs: &G,
    options: &WrapOptions,
) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }

    let space_adv = char_advance(glyphs, ' ');
    let mut out = Vec::new();

    for raw_line in text.split('\n') {
        let words = tokenize_words(raw_line, glyphs, options);
        if words.is_empty() {
            out.push(String::new());
            continue;
        }

        let mut current = String::new();
        let mut current_width = 0i32;
        let mut current_visible = 0usize;

        for word in words {
            if current.is_empty() {
                current.push_str(word.text);
                current_width = word.width;
                current_visible = word.visible_chars;
                continue;
            }

            // Compute width if we append `" "` + `word` to `current`.
            let mut candidate_width = current_width;
            let mut candidate_visible = current_visible;

            if candidate_visible > 0 {
                candidate_width = candidate_width.saturating_add(options.tracking);
            }
            candidate_width = candidate_width.saturating_add(space_adv);
            candidate_visible += 1;

            if word.visible_chars > 0 {
                candidate_width = candidate_width
                    .saturating_add(options.tracking)
                    .saturating_add(word.width);
                candidate_visible += word.visible_chars;
            }

            if candidate_width <= options.max_width {
                current.push(' ');
                current.push_str(word.text);
                current_width = candidate_width;
                current_visible = candidate_visible;
            } else {
                out.push(core::mem::take(&mut current));
                current.push_str(word.text);
                current_width = word.width;
                current_visible = word.visible_chars;
            }
        }

        out.push(current);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFont;

    impl GlyphAdvance for TestFont {
        fn advance(&self, ch: char) -> Option<i32> {
            match ch {
                ' ' => Some(4),
                'i' | 'l' => Some(3),
                'W' => Some(10),
                'a'..='z' | 'A'..='Z' => Some(6),
                _ => None,
            }
        }

        fn fallback_advance(&self) -> i32 {
            8
        }
    }

    #[test]
    fn wraps_proportionally_with_tracking_and_fallback_advance() {
        // "ab" = 6 + 1 + 6 = 13
        // "ab cd" = 13 + 1 + 4 + 1 + 13 = 32
        let opts = WrapOptions::new(32).with_tracking(1);
        assert_eq!(wrap_text_to_width("ab cd", &TestFont, &opts), vec!["ab cd"]);

        let tight = WrapOptions::new(31).with_tracking(1);
        assert_eq!(
            wrap_text_to_width("ab cd", &TestFont, &tight),
            vec!["ab", "cd"]
        );

        // Unknown char '?' uses fallback_advance (8).
        let fb = WrapOptions::new(10);
        assert_eq!(wrap_text_to_width("? ?", &TestFont, &fb), vec!["?", "?"]);
    }

    #[test]
    fn preserves_inline_tags_as_zero_width_and_atomic() {
        // "[wait 10]" has spaces inside but stays atomic and zero-width.
        // Visible text: "hi" (9) + " " (4) + "ok" (12) = 25.
        let opts = WrapOptions::new(25);
        let wrapped = wrap_text_to_width(
            "[color=red]hi[/color] <icon> {wait 10} ok",
            &TestFont,
            &opts,
        );
        // Each space between tag tokens still occupies space_adv (4), so let's
        // test attached tags and standalone tags with exact budgets.
        assert_eq!(
            wrapped,
            vec!["[color=red]hi[/color] <icon> {wait 10}", "ok"]
        );

        let attached = wrap_text_to_width(
            "[tag]hi[/tag] <tag>ok</tag>",
            &TestFont,
            &WrapOptions::new(25),
        );
        assert_eq!(attached, vec!["[tag]hi[/tag] <tag>ok</tag>"]);

        // With preserve_inline_tags = false, "[a]" has visible width 8+6+8 = 22.
        let raw = wrap_text_to_width(
            "[a] b",
            &TestFont,
            &WrapOptions::new(20).with_preserve_inline_tags(false),
        );
        assert_eq!(raw, vec!["[a]", "b"]);
    }

    #[test]
    fn preserves_explicit_newlines_empty_lines_and_oversized_words() {
        assert!(wrap_text_to_width("", &TestFont, &WrapOptions::new(20)).is_empty());
        assert_eq!(
            wrap_text_to_width("a\n\nb", &TestFont, &WrapOptions::new(20)),
            vec!["a", "", "b"]
        );
        assert_eq!(
            wrap_text_to_width("WWWW a", &TestFont, &WrapOptions::new(12)),
            vec!["WWWW", "a"]
        );
    }
}
