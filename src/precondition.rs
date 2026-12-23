//! Entity-tag preconditions for the selected representation (RFC 9110 section 13).
//! Date conditions require a reliable modification time and are outside this
//! tag-only check. A writer must check the same state it changes atomically.
//! Join repeated field lines with a comma before calling. Each field is limited
//! to 16 KiB and 128 list members, including empty members. Over the limit,
//! If-Match fails, If-None-Match fails on writes and is ignored on GET or HEAD.

/// The selected representation can exist without an ETag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Current<'a> {
    Missing,
    Untagged,
    /// The full field value, including quotes and any weak prefix.
    Tagged(&'a str),
}

/// The condition that prevented the request from proceeding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Header {
    IfMatch,
    IfNoneMatch,
}

/// The result of evaluating the tag preconditions.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Proceed,
    NotModified,
    Failed(Header),
}

impl Outcome {
    /// Return the response status for a stopped request, or `None` to proceed.
    pub fn status(self) -> Option<u16> {
        match self {
            Self::Proceed => None,
            Self::NotModified => Some(304),
            Self::Failed(_) => Some(412),
        }
    }
}

/// Evaluate only after normal request checks would otherwise succeed (section
/// 13.2.1). For example, a missing GET is answered 404 before this check.
/// If-Match is evaluated before If-None-Match (section 13.2.2).
///
/// ```
/// use ikigai_http::precondition::{evaluate, Current, Header, Outcome};
/// let current = Current::Tagged("\"v1\"");
/// assert_eq!(evaluate("GET", current, None, Some("W/\"v1\"")), Outcome::NotModified);
/// assert_eq!(evaluate("PUT", current, Some("W/\"v1\""), None), Outcome::Failed(Header::IfMatch));
/// ```
pub fn evaluate(
    method: &str,
    current: Current<'_>,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> Outcome {
    if matches!(method, "CONNECT" | "OPTIONS" | "TRACE") {
        return Outcome::Proceed;
    }
    if if_match.is_some_and(|list| !matches_list(list, current, strong_eq).0) {
        return Outcome::Failed(Header::IfMatch);
    }
    if let Some(list) = if_none_match {
        let (matched, invalid) = matches_list(list, current, weak_eq);
        let read = matches!(method, "GET" | "HEAD");
        if !read && invalid {
            return Outcome::Failed(Header::IfNoneMatch);
        }
        if matched {
            return if read {
                Outcome::NotModified
            } else {
                Outcome::Failed(Header::IfNoneMatch)
            };
        }
    }
    Outcome::Proceed
}

/// Strong comparison requires two identical, non-weak entity tags (section 8.8.3.2).
pub fn strong_eq(left: &str, right: &str) -> bool {
    left == right && is_opaque_tag(left)
}

/// Weak comparison ignores the case-sensitive `W/` prefix (section 8.8.3.2).
pub fn weak_eq(left: &str, right: &str) -> bool {
    strong_eq(
        left.strip_prefix("W/").unwrap_or(left),
        right.strip_prefix("W/").unwrap_or(right),
    )
}

pub(crate) fn is_opaque_tag(value: &str) -> bool {
    value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .is_some_and(|s| {
            s.bytes()
                .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
        })
}

fn matches_list(list: &str, current: Current<'_>, compare: fn(&str, &str) -> bool) -> (bool, bool) {
    if list.len() > 16 * 1024 {
        return (false, true);
    }
    if list.trim_matches([' ', '\t']) == "*" {
        return (current != Current::Missing, false);
    }
    // Opaque tags can contain commas, but never an escaped double quote.
    let mut quoted = false;
    let mut matched = false;
    let mut invalid = false;
    let mut count = 0;
    for item in list.split(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ',' && !quoted
    }) {
        count += 1;
        if count > 128 {
            return (false, true);
        }
        let item = item.trim_matches([' ', '\t']);
        if item.is_empty() {
            continue;
        }
        let opaque = item.strip_prefix("W/").unwrap_or(item);
        if !is_opaque_tag(opaque) {
            invalid = true;
        } else if let Current::Tagged(tag) = current {
            matched |= compare(item, tag);
        }
    }
    (matched, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_tests_existence_even_without_a_validator() {
        assert_eq!(
            evaluate("PUT", Current::Untagged, Some("*"), None),
            Outcome::Proceed
        );
        assert_eq!(
            evaluate("PUT", Current::Untagged, None, Some("*")),
            Outcome::Failed(Header::IfNoneMatch)
        );
        assert_eq!(
            evaluate("PUT", Current::Untagged, Some("\"\""), None),
            Outcome::Failed(Header::IfMatch)
        );
    }

    #[test]
    fn invalid_tags_never_compare_equal() {
        for invalid in ["", "abc", "w/\"v\"", "\"a b\"", "W/W/\"v\""] {
            assert!(!weak_eq(invalid, invalid));
            assert!(!strong_eq(invalid, invalid));
        }
    }
}
