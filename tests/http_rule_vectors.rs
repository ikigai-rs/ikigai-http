//! Every expected result comes from a hand-written, shared RFC 9110 case.

use ikigai_http::{conneg, precondition};
use serde_json::{json, Value};

fn cases(input: &str, section: &str) -> Vec<Value> {
    assert!(input.is_ascii() && !input.contains('\r') && input.ends_with('\n'));
    let mut file: Value = serde_json::from_str(input).unwrap();
    assert_eq!(file["version"], 1);
    let cases = file["cases"].as_array_mut().unwrap();
    assert!(!cases.is_empty());
    for case in cases.iter() {
        assert!(!case["name"].as_str().unwrap().is_empty());
        assert!(
            case["source"].as_str().unwrap().starts_with(section),
            "{case}"
        );
    }
    std::mem::take(cases)
}

fn optional<'a>(case: &'a Value, key: &str) -> Option<&'a str> {
    match case.get(key).unwrap() {
        Value::Null => None,
        value => Some(value.as_str().unwrap()),
    }
}

#[test]
fn accept_selects_an_offer_or_returns_406() {
    for case in cases(
        include_str!("vectors/conneg_vectors.json"),
        "RFC 9110 section 12.",
    ) {
        let offered: Vec<_> = case["offered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        let actual =
            conneg::select(optional(&case, "accept"), &offered).map_or(json!(406), Value::from);
        assert_eq!(actual, case["expect"], "{}", case["name"]);
    }
}

#[test]
fn entity_tag_preconditions_in_request_order() {
    for case in cases(
        include_str!("vectors/precondition_vectors.json"),
        "RFC 9110 section 13.",
    ) {
        let status = precondition::evaluate(
            case["method"].as_str().unwrap(),
            if case["exists"].as_bool().unwrap() {
                optional(&case, "current").map_or(
                    precondition::Current::Untagged,
                    precondition::Current::Tagged,
                )
            } else {
                assert!(case["current"].is_null());
                precondition::Current::Missing
            },
            optional(&case, "if_match"),
            optional(&case, "if_none_match"),
        );
        assert_eq!(
            json!(status.status().unwrap_or(200)),
            case["expect"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn field_limits_apply_at_boundaries() {
    use precondition::{Current, Header, Outcome};
    let offer = ["text/plain"];
    let max_bytes = format!("text/plain;q=0{}", " ".repeat(16 * 1024 - 14));
    assert_eq!(max_bytes.len(), 16 * 1024);
    assert_eq!(conneg::select(Some(&max_bytes), &offer), None);
    assert_eq!(
        conneg::select(Some(&(max_bytes.clone() + " ")), &offer),
        Some("text/plain")
    );
    let members = format!("text/plain;q=0{}", ",".repeat(127));
    assert_eq!(conneg::select(Some(&members), &offer), None);
    assert_eq!(
        conneg::select(Some(&(members + ",")), &offer),
        Some("text/plain")
    );

    let current = Current::Tagged("\"v1\"");
    let bytes = format!("\"v1\"{}", " ".repeat(16 * 1024 - 4));
    let members = format!("\"v1\"{}", ",".repeat(127));
    for (valid, extra) in [(bytes, " "), (members, ",")] {
        assert_eq!(
            precondition::evaluate("PUT", current, Some(&valid), None),
            Outcome::Proceed
        );
        let oversized = valid + extra;
        // The member limit needs another comma; the byte limit needs another byte.
        assert_eq!(
            precondition::evaluate("PUT", current, Some(&oversized), None),
            Outcome::Failed(Header::IfMatch)
        );
        assert_eq!(
            precondition::evaluate("PUT", current, None, Some(&oversized)),
            Outcome::Failed(Header::IfNoneMatch)
        );
        assert_eq!(
            precondition::evaluate("GET", current, None, Some(&oversized)),
            Outcome::Proceed
        );
        assert_eq!(
            precondition::evaluate("HEAD", current, None, Some(&oversized)),
            Outcome::Proceed
        );
    }
}
