//! Entity-tag preconditions for the selected representation (RFC 9110 section 13).
//! Date conditions require a reliable modification time and are outside this
//! tag-only check. A writer must check the same state it changes atomically.

/// The selected representation can exist without an ETag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Current<'a> {
    Missing,
    Untagged,
    /// The full field value, including quotes and any weak prefix.
    Tagged(&'a str),
}

/// Evaluate `If-Match` before `If-None-Match` after normal request checks
/// (RFC 9110 section 13.2.2). Returns 200 to proceed with the method, leaving
/// its actual success status to the caller. Stop on 304 (Not Modified) or
/// 412 (Precondition Failed).
///
/// ```
/// use ikigai_http::precondition::{evaluate, Current};
/// let current = Current::Tagged("\"v1\"");
/// assert_eq!(evaluate("GET", current, None, Some("W/\"v1\"")), 304);
/// assert_eq!(evaluate("PUT", current, Some("W/\"v1\""), None), 412);
/// ```
pub fn evaluate(
    method: &str,
    current: Current<'_>,
    if_match: Option<&str>,
    if_none_match: Option<&str>,
) -> u16 {
    // These methods do not select or modify a representation (section 13.2.1).
    if matches!(method, "CONNECT" | "OPTIONS" | "TRACE") {
        return 200;
    }
    if if_match.is_some_and(|list| !matches_list(list, current, strong_eq)) {
        return 412;
    }
    if if_none_match.is_some_and(|list| matches_list(list, current, weak_eq)) {
        return if matches!(method, "GET" | "HEAD") {
            304
        } else {
            412
        };
    }
    200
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

fn matches_list(list: &str, current: Current<'_>, compare: fn(&str, &str) -> bool) -> bool {
    if list.trim_matches([' ', '\t']) == "*" {
        return current != Current::Missing;
    }
    let Current::Tagged(tag) = current else {
        return false;
    };
    // Unlike quoted strings, opaque tags can contain commas and literal
    // backslashes, but never an escaped double quote (section 8.8.3).
    let mut quoted = false;
    list.split(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ',' && !quoted
    })
    .any(|item| compare(item.trim_matches([' ', '\t']), tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_tests_existence_even_without_a_validator() {
        assert_eq!(evaluate("PUT", Current::Untagged, Some("*"), None), 200);
        assert_eq!(evaluate("PUT", Current::Untagged, None, Some("*")), 412);
        assert_eq!(evaluate("PUT", Current::Untagged, Some("\"\""), None), 412);
    }

    #[test]
    fn invalid_tags_never_compare_equal() {
        for invalid in ["", "abc", "w/\"v\"", "\"a b\"", "W/W/\"v\""] {
            assert!(!weak_eq(invalid, invalid));
            assert!(!strong_eq(invalid, invalid));
        }
    }
}
