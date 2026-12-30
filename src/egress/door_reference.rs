//! The scan as main had it before ledger #5347, verbatim but for this header, the
//! imports and `pub(super)`: the oracle the faster scan is compared against
//! (`scan_tests::fast_scan_finds_what_the_old_one_found`). Test-only.
#![allow(dead_code, clippy::all)]

use std::fmt;

use crate::auth;

pub(super) struct Needles(Vec<Needle>, [bool; 256]);

/// One text the door looks for. A run of base64 characters that depend on the value
/// alone is matched without the characters at either end that share bits with the text
/// around it; `lead` and `tail` say whether such a character exists, and a span found
/// takes it in, so a redaction leaves none of the value's bits.
struct Needle {
    text: String,
    lead: bool,
    tail: bool,
}

impl Default for Needles {
    fn default() -> Self {
        Needles(Vec::new(), [false; 256])
    }
}

impl fmt::Debug for Needles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Needles(<{} redacted>)", self.0.len())
    }
}

/// An answer the door cannot redact exactly: two occurrences overlap, or one is still
/// found after the replacement.
pub(super) struct Inexact;

/// Both base64 alphabets, for the characters a base64 needle's span takes in.
const BASE64_CHARS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";

impl Needles {
    /// The raw value, and for the value and a Basic value's credentials (`user:password`)
    /// in the standard and URL-safe alphabets:
    ///
    /// - the exact encoding, with and without padding, so a standalone one is replaced
    ///   whole;
    /// - the characters that depend on the text alone, with the text starting 0, 1 or 2
    ///   bytes into a base64 group: for `n` bytes at offset `k`, from `ceil(8k / 6)` to
    ///   `floor(8 (k + n) / 6)` of the encoding of `k` bytes and the text. These are
    ///   found whatever comes before or after the text in what was encoded.
    pub(super) fn of(value: &str, basic: Option<&auth::Authorization>) -> Self {
        let plain = |text: String| Needle {
            text,
            lead: false,
            tail: false,
        };
        let mut all: Vec<Needle> = vec![plain(value.to_string())];
        let mut texts = vec![value.as_bytes().to_vec()];
        if let Some(credentials) =
            basic.and_then(|auth| crate::base64::decode(auth.credentials()).ok())
        {
            texts.push(credentials);
        }
        let url_safe = |form: &str| form.replace('+', "-").replace('/', "_");
        for text in &texts {
            let padded = crate::base64::encode(text);
            for form in [url_safe(&padded), padded] {
                all.push(plain(form.trim_end_matches('=').to_string()));
                all.push(plain(form));
            }
            let n = text.len();
            for k in 0..3 {
                let mut shifted = vec![0u8; k];
                shifted.extend_from_slice(text);
                let encoded = crate::base64::encode(&shifted);
                let (from, to) = ((8 * k).div_ceil(6), 8 * (k + n) / 6);
                if from >= to {
                    continue;
                }
                let run = &encoded[from..to];
                for form in [url_safe(run), run.to_string()] {
                    all.push(Needle {
                        text: form,
                        lead: (8 * k) % 6 != 0,
                        tail: (8 * (k + n)) % 6 != 0,
                    });
                }
            }
        }
        all.retain(|n| !n.text.is_empty());
        all.sort_by(|a, b| {
            b.text
                .len()
                .cmp(&a.text.len())
                .then_with(|| a.text.cmp(&b.text))
                .then_with(|| (b.lead, b.tail).cmp(&(a.lead, a.tail)))
        });
        all.dedup_by(|b, a| a.text == b.text);
        // Every spelling starts with the first character's first byte, a percent sign, a
        // backslash, an ampersand, or a plus sign for a space.
        let mut starts = [false; 256];
        for &byte in b"%\\&+" {
            starts[usize::from(byte)] = true;
        }
        for needle in &all {
            starts[usize::from(needle.text.as_bytes()[0])] = true;
        }
        Needles(all, starts)
    }

    /// The span of the longest needle spelled at `start`, if one is, taking in the
    /// partial base64 characters at either end.
    fn at(&self, haystack: &[u8], start: usize) -> Option<(usize, usize)> {
        if !self.1[usize::from(haystack[start])] {
            return None;
        }
        self.0
            .iter()
            .filter_map(|needle| {
                let end = spelled_at(haystack, start, &needle.text)?;
                let from = if needle.lead {
                    base64_char_before(haystack, start).unwrap_or(start)
                } else {
                    start
                };
                let to = if needle.tail {
                    base64_char_after(haystack, end).unwrap_or(end)
                } else {
                    end
                };
                Some((from, to))
            })
            .max_by_key(|&(from, to)| (to - from, std::cmp::Reverse(from)))
    }

    pub(super) fn found_in(&self, haystack: &[u8]) -> bool {
        (0..haystack.len()).any(|start| self.at(haystack, start).is_some())
    }

    /// Every occurrence, as `(start, end)`, the longest at each start, in order of start
    /// and the longer first.
    pub(super) fn spans(&self, haystack: &[u8]) -> Vec<(usize, usize)> {
        let mut spans: Vec<(usize, usize)> = (0..haystack.len())
            .filter_map(|start| self.at(haystack, start))
            .collect();
        spans.sort_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
        spans.dedup();
        spans
    }

    /// Replace every occurrence with `marker`, answering the new bytes and how many
    /// were replaced, or [`Inexact`] when an occurrence cannot be replaced whole.
    pub(super) fn redact(
        &self,
        bytes: &[u8],
        marker: &[u8],
    ) -> std::result::Result<(Vec<u8>, usize), Inexact> {
        let mut chosen: Vec<(usize, usize)> = Vec::new();
        for (start, end) in self.spans(bytes) {
            match chosen.last() {
                Some(&(_, last)) if start < last && end > last => return Err(Inexact),
                Some(&(_, last)) if start < last => {}
                _ => chosen.push((start, end)),
            }
        }
        let out = splice(bytes, &chosen, marker);
        if self.found_in(&out) {
            return Err(Inexact);
        }
        Ok((out, chosen.len()))
    }

    /// Error text with every occurrence replaced (overlapping occurrences are replaced
    /// as one) and its backticks dropped. Dropping a backtick can join a value it split,
    /// so the text is scrubbed once more after; if anything is still found, the text is
    /// the marker alone.
    pub(super) fn scrub_text(&self, text: &str, marker: &str) -> String {
        let once = |text: &str| {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (start, end) in self.spans(text.as_bytes()) {
                match merged.last_mut() {
                    Some(last) if start < last.1 => last.1 = last.1.max(end),
                    _ => merged.push((start, end)),
                }
            }
            String::from_utf8_lossy(&splice(text.as_bytes(), &merged, marker.as_bytes()))
                .into_owned()
        };
        let out = once(&once(text).replace('`', ""));
        if self.found_in(out.as_bytes()) {
            return marker.to_string();
        }
        out
    }
}

/// Where the spelling of a base64 character (either alphabet) that ends at `end`
/// starts, the longest such spelling.
fn base64_char_before(haystack: &[u8], end: usize) -> Option<usize> {
    (end.saturating_sub(12)..end).find(|&from| {
        BASE64_CHARS
            .chars()
            .any(|c| char_ends(haystack, from, c).contains(&end))
    })
}

/// Where the spelling of a base64 character (either alphabet) at `start` ends, the
/// longest such spelling.
fn base64_char_after(haystack: &[u8], start: usize) -> Option<usize> {
    BASE64_CHARS
        .chars()
        .flat_map(|c| char_ends(haystack, start, c))
        .max()
}

fn splice(bytes: &[u8], spans: &[(usize, usize)], marker: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    for &(start, end) in spans {
        out.extend_from_slice(&bytes[at..start]);
        out.extend_from_slice(marker);
        at = end;
    }
    out.extend_from_slice(&bytes[at..]);
    out
}

/// Where `needle` ends if `haystack` spells it from `start`, each character in any of
/// the spellings [`char_ends`] knows, mixed freely. The longest such spelling wins.
fn spelled_at(haystack: &[u8], start: usize, needle: &str) -> Option<usize> {
    let mut positions = vec![start];
    for c in needle.chars() {
        let mut next: Vec<usize> = Vec::new();
        for &at in &positions {
            for end in char_ends(haystack, at, c) {
                if !next.contains(&end) {
                    next.push(end);
                }
            }
        }
        if next.is_empty() {
            return None;
        }
        positions = next;
    }
    positions.into_iter().max()
}

fn hex_value(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// Where the character `c` ends if `haystack` spells it at `at`:
///
/// - its UTF-8 bytes, each as itself or a percent escape in either case, and `+` for a
///   space (form encoding);
/// - a JSON escape: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, or `\uXXXX` in
///   either case, a surrogate pair beyond the BMP;
/// - an HTML character reference: decimal or hex in either case, or one of the named
///   ones that escape markup and URL characters (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
///   `&apos;`, `&sol;`, `&equals;`, `&plus;`, `&percnt;`, `&colon;`, `&num;`,
///   `&quest;`, `&lowbar;`, `&period;`).
fn char_ends(haystack: &[u8], at: usize, c: char) -> Vec<usize> {
    let mut ends = Vec::new();
    let Some(&first) = haystack.get(at) else {
        return ends;
    };
    // The bytes, each literal or percent-escaped.
    let mut utf8 = [0u8; 4];
    let mut positions = vec![at];
    for &byte in c.encode_utf8(&mut utf8).as_bytes() {
        let mut next = Vec::new();
        for &p in &positions {
            if haystack.get(p) == Some(&byte) {
                next.push(p + 1);
            }
            if haystack.get(p) == Some(&b'%')
                && haystack
                    .get(p + 1..p + 3)
                    .and_then(hex_value)
                    .is_some_and(|v| v == u32::from(byte))
            {
                next.push(p + 3);
            }
        }
        positions = next;
    }
    ends.extend(positions);
    if c == ' ' && first == b'+' {
        ends.push(at + 1);
    }
    if first == b'\\' {
        let short = match c {
            '"' => Some(b'"'),
            '\\' => Some(b'\\'),
            '/' => Some(b'/'),
            '\u{8}' => Some(b'b'),
            '\u{c}' => Some(b'f'),
            '\n' => Some(b'n'),
            '\r' => Some(b'r'),
            '\t' => Some(b't'),
            _ => None,
        };
        if short.is_some() && haystack.get(at + 1).copied() == short {
            ends.push(at + 2);
        }
        let mut units = [0u16; 2];
        let mut p = at;
        let mut matched = true;
        for unit in c.encode_utf16(&mut units).iter() {
            let escaped = haystack.get(p..p + 2) == Some(b"\\u".as_slice())
                && haystack
                    .get(p + 2..p + 6)
                    .and_then(hex_value)
                    .is_some_and(|v| v == u32::from(*unit));
            if !escaped {
                matched = false;
                break;
            }
            p += 6;
        }
        if matched {
            ends.push(p);
        }
    }
    if first == b'&' {
        if let Some(semi) = haystack
            .get(at + 1..haystack.len().min(at + 12))
            .and_then(|rest| rest.iter().position(|&b| b == b';'))
        {
            let entity = &haystack[at + 1..at + 1 + semi];
            let code = match entity {
                [b'#', b'x' | b'X', digits @ ..] => hex_value(digits),
                [b'#', digits @ ..]
                    if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) =>
                {
                    std::str::from_utf8(digits)
                        .ok()
                        .and_then(|d| d.parse().ok())
                }
                b"amp" => Some(u32::from('&')),
                b"lt" => Some(u32::from('<')),
                b"gt" => Some(u32::from('>')),
                b"quot" => Some(u32::from('"')),
                b"apos" => Some(u32::from('\'')),
                b"sol" => Some(u32::from('/')),
                b"equals" => Some(u32::from('=')),
                b"plus" => Some(u32::from('+')),
                b"percnt" => Some(u32::from('%')),
                b"colon" => Some(u32::from(':')),
                b"num" => Some(u32::from('#')),
                b"quest" => Some(u32::from('?')),
                b"lowbar" => Some(u32::from('_')),
                b"period" => Some(u32::from('.')),
                _ => None,
            };
            if code == Some(u32::from(c)) {
                ends.push(at + semi + 2);
            }
        }
    }
    ends
}
