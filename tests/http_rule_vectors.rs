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
            optional(&case, "current").map_or(
                precondition::Current::Missing,
                precondition::Current::Tagged,
            ),
            optional(&case, "if_match"),
            optional(&case, "if_none_match"),
        );
        assert_eq!(json!(status), case["expect"], "{}", case["name"]);
    }
}
