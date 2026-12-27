//! The module recipe over the egress rule space (ledger #5305): `ikigai-conformance`
//! walks the seven endpoints [`ikigai_http::egress::rule_space`] binds, every action
//! each declares, and holds every declared capability to being enforced (`ENFORCED`:
//! under a capability holding no grants each action is a typed `Denied`; `AUTHORITY`:
//! no write mutates without one).
//!
//! The store is seeded before the walk: one rule (`github-api-read`, written by Alice
//! under the one-operator switch so the seed needs no second request) and one pending
//! proposal by Alice. The writes are fired as the people who may make them:
//!
//! - the rule's `sink` as Alice, proposing a widening replace of version 1. A proposal
//!   changes no rule, and proposing the same text again is the same proposal, so the
//!   walk can fire it as often as it likes;
//! - the approval's `sink` as Bob, on Alice's pending proposal;
//! - the rule's `delete` under root, last of the rule's verbs.
//!
//! The rule and the three rule listings are declared `cacheable`: each answer depends
//! on its own thread, which a write cuts (`tests/egress_rules.rs` shows the cut). The
//! two proposal reads are declared `live`: a proposal is pending state, never cached.

use std::sync::Arc;

use ikigai_conformance::{Check, Fixture, Report, Suite};
use ikigai_core::Verb as V;
use ikigai_core::{Capability, EndpointSpace, Kernel, Verb};
use ikigai_http::egress::{
    rule_space, Approval, MemoryRuleStore, Proposal, Review, Rule, RuleStore,
};

const ALICE: &str = "urn:example:alice";

const RULE: &str = r#"{
    "id": "github-api-read",
    "secret": "urn:secret:github-token",
    "placement": { "authorization": "bearer" },
    "host": "api.github.com",
    "methods": ["GET", "HEAD"],
    "path": "/repos/ikigai-rs"
}"#;

const WIDER: &str = r#"{
    "id": "github-api-read",
    "secret": "urn:secret:github-token",
    "placement": { "authorization": "bearer" },
    "host": "api.github.com",
    "methods": ["GET", "HEAD", "POST"],
    "path": "/repos/ikigai-rs"
}"#;

const PENDING: &str = r#"{
    "id": "maps",
    "secret": "urn:secret:maps-key",
    "placement": { "query": "key" },
    "host": "maps.example.com",
    "methods": ["GET"],
    "path": "/v1"
}"#;

fn person(principal: &str) -> Capability {
    Capability::scoped([
        "urn:cap:egress:rule:read",
        "urn:cap:egress:rule:write",
        "urn:cap:egress:rule:approve",
        "urn:cap:kernel:cut",
    ])
    .with_principal(principal)
    .unwrap()
}

const SPACE_LABEL: &str = "ikigai_http::egress::rule_space(store, review)";

/// A seeded store's space, the pending proposal's digest, and a kernel over the space.
fn seeded() -> (Arc<EndpointSpace>, Kernel, String) {
    let store = Arc::new(MemoryRuleStore::new());
    store
        .put(
            Rule::from_json(RULE.as_bytes()).unwrap(),
            None,
            ALICE,
            Approval::SingleOperator,
        )
        .unwrap()
        .unwrap();
    let proposal = Proposal::new(Rule::from_json(PENDING.as_bytes()).unwrap(), None, ALICE);
    let digest = proposal.digest().to_string();
    store.propose(proposal).unwrap();
    let space = Arc::new(rule_space(store, Review::SecondPerson));
    (space.clone(), Kernel::new(space), digest)
}

/// The space is host-named: it closes over the store the host hands it, so two calls
/// are two spaces and a name of its own would claim they are one.
fn suite(space: &Arc<EndpointSpace>, digest: &str) -> Suite {
    let id = |verb| Fixture::new("egress-rule", verb).binding("id", "github-api-read");
    Suite::new()
        .required_on_mutating()
        .body_space(space.clone())
        .host_named_space(SPACE_LABEL, space.clone())
        .fixture(id(Verb::Source))
        .fixture(
            id(Verb::Sink)
                .arg("content", WIDER)
                .arg("version", "1")
                .capability(person(ALICE)),
        )
        .fixture(id(Verb::Delete))
        .fixture(Fixture::new("egress-rule-secret", Verb::Source).binding("name", "github-token"))
        .fixture(Fixture::new("egress-rule-host", Verb::Source).binding("host", "api.github.com"))
        .fixture(Fixture::new("egress-proposal", Verb::Source).binding("digest", digest))
        .fixture(
            // No caller: the approval takes no `content`, so the walk fires it only
            // under no grants (ENFORCED, AUTHORITY). Bob's approval is in
            // `tests/egress_rules.rs`.
            Fixture::new("egress-approval", Verb::Sink).binding("digest", digest),
        )
        .cacheable("egress-rule")
        .cacheable("egress-rule-list")
        .cacheable("egress-rule-secret")
        .cacheable("egress-rule-host")
        .live("egress-proposal")
        .live("egress-proposal-list")
}

#[test]
fn the_egress_rule_space_conforms() {
    let (space, kernel, digest) = seeded();
    let report: Report = suite(&space, &digest).run_blocking(&kernel);
    eprintln!("{report}");
    report.assert_clean();
    assert_eq!(report.endpoints, 7, "{report}");
    assert!(
        report.checks.skipped().next().is_none(),
        "every check ran: {report}"
    );
    assert!(report.declared.opted_out.is_empty(), "{report}");
    assert!(report.declared.opted_out_checks.is_empty(), "{report}");
    // Declared = enforced: both halves of the probe ran and found nothing.
    assert_eq!(report.of(Check::Enforced).count(), 0, "{report}");
    assert_eq!(report.of(Check::Authority).count(), 0, "{report}");
    // What the walk could not see, and nothing else: the two live proposal reads cannot
    // establish BODIES agreement, and two writes take no `content` for OUTPUTS to fire.
    let mut unprobed: Vec<(&str, V, Check)> = report
        .unprobed
        .iter()
        .map(|u| (u.endpoint.as_str(), u.verb, u.check))
        .collect();
    unprobed.sort_by_key(|(id, _, _)| *id);
    assert_eq!(
        unprobed,
        [
            ("egress-approval", V::Sink, Check::Outputs),
            ("egress-proposal", V::Source, Check::Bodies),
            ("egress-proposal-list", V::Source, Check::Bodies),
            ("egress-rule", V::Delete, Check::Outputs),
        ],
        "{report}"
    );
}
