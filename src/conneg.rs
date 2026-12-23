//! Media type negotiation for `Accept` (RFC 9110 sections 12.4 and 12.5.1).
//! Join repeated field lines with a comma before calling. Fields over 16 KiB
//! or 128 list members (including empty members) count as absent.

/// Select an offered media type, preserving its spelling and parameters.
/// A missing or unreadable field allows every offer. No acceptable offer
/// yields `None` (406). Malformed ranges are ignored.
///
/// The most specific matching range sets each offer's quality, including zero.
/// Rank acceptable offers by quality, then specificity, then server offer order.
/// Parameter values are compared literally except for case-insensitive charset.
///
/// ```
/// use ikigai_http::conneg::select;
/// let offers = ["text/plain", "text/turtle"];
/// assert_eq!(select(Some("text/*, text/plain;q=0"), &offers), Some("text/turtle"));
/// assert_eq!(select(Some("image/*"), &offers), None);
/// ```
pub fn select<'a>(accept: Option<&str>, offered: &[&'a str]) -> Option<&'a str> {
    let field =
        accept.filter(|s| s.len() <= 16 * 1024 && split_unquoted(s, ',').take(129).count() <= 128);
    let mut ranges: Vec<_> = split_unquoted(field.unwrap_or("*/*"), ',')
        .filter_map(Media::parse)
        .collect();
    if ranges.is_empty() {
        ranges.push(Media::parse("*/*").unwrap());
    }

    // max_by_key keeps the last equal item, so visit preferred offers last.
    offered
        .iter()
        .rev()
        .filter_map(|&offer| {
            let media = Media::parse(offer)?;
            let (specificity, quality) = ranges
                .iter()
                .filter(|range| range.matches(&media))
                .map(|range| (range.specificity(), range.quality))
                .max()?;
            (quality > 0).then_some((offer, (quality, specificity)))
        })
        .max_by_key(|&(_, rank)| rank)
        .map(|(offer, _)| offer)
}

struct Media<'a> {
    kind: &'a str,
    subtype: &'a str,
    params: Vec<(&'a str, String)>,
    quality: u16,
}

impl<'a> Media<'a> {
    fn parse(input: &'a str) -> Option<Self> {
        let mut parts = split_unquoted(input, ';');
        let first = parts.next()?;
        let (kind, subtype) = if first == "*" {
            ("*", "*")
        } else {
            first.split_once('/')?
        };
        if !token(kind) || !token(subtype) || (kind == "*" && subtype != "*") {
            return None;
        }
        let mut params = Vec::new();
        let mut weight = None;
        for part in parts.filter(|part| !part.is_empty()) {
            let (name, value) = part.split_once('=')?;
            if name.eq_ignore_ascii_case("q") && weight.is_none() {
                weight = Some(quality(value)?);
            } else if token(name) && !name.eq_ignore_ascii_case("q") {
                params.push((name, parameter(value)?));
            } else {
                return None;
            }
        }
        Some(Self {
            kind,
            subtype,
            params,
            quality: weight.unwrap_or(1000),
        })
    }

    fn specificity(&self) -> (bool, bool, usize) {
        (self.kind != "*", self.subtype != "*", self.params.len())
    }

    fn matches(&self, offer: &Self) -> bool {
        (self.kind == "*" || self.kind.eq_ignore_ascii_case(offer.kind))
            && (self.subtype == "*" || self.subtype.eq_ignore_ascii_case(offer.subtype))
            && self.params.iter().all(|(name, value)| {
                let actual = offer
                    .params
                    .iter()
                    .find(|(key, _)| name.eq_ignore_ascii_case(key));
                match actual {
                    Some((_, actual)) => {
                        value == actual
                            || (name.eq_ignore_ascii_case("charset")
                                && value.eq_ignore_ascii_case(actual))
                    }
                    None => name.eq_ignore_ascii_case("charset"),
                }
            })
    }
}

// Accept common malformed fractions, truncating after three digits.
fn quality(value: &str) -> Option<u16> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match whole {
        "1" if fraction.bytes().take(3).all(|b| b == b'0') => Some(1000),
        "0" | "" if whole == "0" || (value.starts_with('.') && !fraction.is_empty()) => Some(
            fraction
                .bytes()
                .zip([100, 10, 1])
                .map(|(b, place)| u16::from(b - b'0') * place)
                .sum(),
        ),
        _ => None,
    }
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(crate::is_tchar)
}

// Both list separators and parameter separators can occur inside quoted strings.
fn split_unquoted(input: &str, delimiter: char) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    input
        .split(move |c| {
            if escaped {
                escaped = false;
            } else if quoted && c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = !quoted;
            }
            !quoted && c == delimiter
        })
        .map(|part| part.trim_matches([' ', '\t']))
}

fn parameter(value: &str) -> Option<String> {
    if token(value) {
        return Some(value.to_owned());
    }
    let mut chars = value.strip_prefix('"')?.strip_suffix('"')?.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        let c = match c {
            '"' => return None,
            '\\' => chars.next()?,
            _ => c,
        };
        if c.is_ascii_control() && c != '\t' {
            return None;
        }
        result.push(c);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_weights_do_not_get_default_quality() {
        for q in ["", "1.001", "2", "NaN", "0.1;q=1"] {
            let accept = format!("text/plain;q={q}, image/png;q=0.001");
            assert_eq!(
                select(Some(&accept), &["text/plain", "image/png"]),
                Some("image/png")
            );
        }
    }

    #[test]
    fn common_fraction_spellings_are_accepted() {
        assert_eq!(quality(".9"), Some(900));
        assert_eq!(quality("0.9999"), Some(999));
        assert_eq!(quality("1.0009"), Some(1000));
        assert_eq!(quality("1.001"), None);
    }

    #[test]
    fn quoted_pairs_preserve_delimiters() {
        let offer = r#"text/example;value="a\",b;c""#;
        assert_eq!(select(Some(offer), &[offer]), Some(offer));
    }
}
