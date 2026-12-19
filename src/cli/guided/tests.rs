use super::{entries, profile::deadline, *};
use crate::{
    policy::{GroupKind, GroupSpec, Override, PolicyName, RuleAction},
    subscriptions::Scope,
};

fn key(n: u128) -> Scope {
    Scope {
        pair: Uuid::from_u128(1),
        endpoint: Uuid::from_u128(n),
    }
}

fn record() -> Value {
    json!({
        "id":Uuid::from_u128(5),"device":Uuid::from_u128(4),
        "phase":"active","scope":[key(2)],"policy":"cn-whitelist-v1",
        "expires_at":i64::MAX,"overrides":[{"kind":"domain","value":"local.example","action":"reject"}],
        "groups":[{"name":"Stable","kind":"select","endpoints":[key(2)]}],
        "bindings":[],"new_authentication_revocation_confirmed":false,
    })
}

#[test]
fn namesakes_are_not_identity_keys() {
    let directory:Directory=serde_json::from_value(json!({
        "users": {
            (Uuid::from_u128(1).to_string()):{"id":Uuid::from_u128(1),"name":"Demo"},
            (Uuid::from_u128(2).to_string()):{"id":Uuid::from_u128(2),"name":"Demo"}
        },
        "devices":{
            (Uuid::from_u128(3).to_string()):{"id":Uuid::from_u128(3),"user":Uuid::from_u128(1),"name":"平板"},
            (Uuid::from_u128(4).to_string()):{"id":Uuid::from_u128(4),"user":Uuid::from_u128(2),"name":"平板"}
        }
    })).unwrap();
    let mut r: Record = serde_json::from_value(record()).unwrap();
    let first = directory.describe(&r);
    assert!(matches_name(&first, "demo") && matches_name(&first, "平板"));
    assert!(first.contains(&Uuid::from_u128(2).to_string()));
    r.device = Uuid::from_u128(3);
    assert_ne!(first, directory.describe(&r));
    assert_eq!(
        Identity {
            id: Some(r.device),
            name: "平板".into()
        }
        .parts(),
        (Some(r.device), None)
    );
    assert_eq!(
        Identity {
            id: None,
            name: "平板".into()
        }
        .parts(),
        (None, Some("平板".into()))
    );
}

#[test]
fn only_live_subscriptions_block_new_creation() {
    let mut r: Record = serde_json::from_value(record()).unwrap();
    assert!(r.live());
    r.phase = Phase::Suspended;
    assert!(r.live());
    r.profile.expires_at = now();
    assert!(!r.live());
    r.profile.expires_at = i64::MAX;
    r.phase = Phase::Revoked;
    assert!(!r.live());
    r.phase = Phase::Deleted;
    assert!(!r.live());
    assert!(!expiry(i64::MAX).contains(&i64::MAX.to_string()));
}

#[test]
fn deadlines_cannot_wrap_or_convert_blank_to_never() {
    for input in ["", "0", "-1", "-2.5", "9223372036854775807"] {
        assert_eq!(deadline(input, true, 100), None);
        assert_eq!(deadline(input, false, 100), None);
    }
    assert_eq!(deadline(" 1 ", true, 100), Some(86500));
    assert_eq!(deadline("100", false, 100), None);
    assert_eq!(deadline("101", false, 100), Some(101));
}

#[test]
fn changing_policy_keeps_existing_scope_and_other_fields() {
    let original: Draft = serde_json::from_value(record()).unwrap();
    assert!(original.validate(Some(&original), false).is_err());
    let mut value = record();
    value["policy"] = json!("default-direct");
    let changed: Draft = serde_json::from_value(value).unwrap();
    changed.validate(Some(&original), false).unwrap();
    let edit = changed.patch(Some(&original));
    assert_eq!(edit.policy, Some(PolicyName::DefaultDirect));
    assert!(
        edit.groups.is_none()
            && edit.scope.is_none()
            && edit.expires_at.is_none()
            && edit.overrides.is_none()
    );
    let create = changed.patch(None);
    assert_eq!(create.scope, Some(vec![key(2)]));
    assert_eq!(create.expires_at, Some(i64::MAX));
}

#[test]
fn removing_scope_requires_repairing_groups_and_clearing_is_explicit() {
    let old: Draft = serde_json::from_value(record()).unwrap();
    let mut value = record();
    value["scope"] = json!([]);
    let bad: Draft = serde_json::from_value(value.clone()).unwrap();
    assert!(bad.validate(Some(&old), true).is_err());
    value["groups"] = json!([]);
    value["overrides"] = json!([]);
    let cleared: Draft = serde_json::from_value(value).unwrap();
    cleared.validate(Some(&old), false).unwrap();
    assert!(cleared.validate(None, false).is_err());
    let patch = cleared.patch(Some(&old));
    assert!(patch.scope.unwrap().is_empty());
    assert!(patch.groups.unwrap().is_empty());
    assert!(patch.overrides.unwrap().is_empty());
}

#[test]
fn five_rule_kinds_keep_priority_and_reject_repeated_or_conflicting_keys() {
    let mut rules: Vec<Override> = [
        "DOMAIN,example.org,FORCE_PROXY",
        "DOMAIN-SUFFIX,Example.net.,FORCE_DIRECT",
        "DOMAIN-KEYWORD,Test,REJECT",
        "IP-CIDR,192.0.2.1/24,FORCE_DIRECT",
        "IP-CIDR6,2001:db8::1/32,REJECT",
    ]
    .into_iter()
    .map(|r| r.parse().unwrap())
    .collect();
    entries::check_rules(&mut rules).unwrap();
    let labels = rules.iter().map(entries::rule_label).collect::<Vec<_>>();
    assert_eq!(
        labels,
        [
            "DOMAIN-KEYWORD,test,REJECT",
            "IP-CIDR6,2001:db8::/32,REJECT",
            "DOMAIN-SUFFIX,example.net,FORCE_DIRECT",
            "IP-CIDR,192.0.2.0/24,FORCE_DIRECT",
            "DOMAIN,example.org,FORCE_PROXY",
        ]
    );
    rules.push("DOMAIN,EXAMPLE.org.,FORCE_PROXY".parse().unwrap());
    assert!(entries::check_rules(&mut rules).is_err());
    rules.last_mut().unwrap().action = RuleAction::Reject;
    assert!(entries::check_rules(&mut rules).is_err());
}

#[test]
fn automatic_groups_require_configured_probe() {
    for kind in [GroupKind::Select, GroupKind::UrlTest, GroupKind::Fallback] {
        let groups = [GroupSpec {
            name: "Demo".into(),
            kind,
            endpoints: vec![key(2)],
        }];
        assert_eq!(
            entries::check_probe(&groups, false).is_ok(),
            kind == GroupKind::Select
        );
        assert!(entries::check_probe(&groups, true).is_ok());
    }
}

#[test]
fn catalog_disallows_duplicate_ready_endpoints_and_ignores_unavailable_rows() {
    let item = json!({"pair_id":key(2).pair,"endpoint":{
        "endpoint_id":key(2).endpoint,"display_name":"Demo","advertise_host":"proxy.example",
        "advertise_port":443,"enabled":true,"health":"ready",
        "parameters":{"kind":"hysteria2","server_name":"proxy.example"}
    }});
    assert!(Catalog::load(json!({"catalog":[item,item]})).is_err());
    let mut offline = item.clone();
    offline["endpoint"]["health"] = json!("unavailable");
    assert!(Catalog::load(json!({"catalog":[item,offline]})).is_ok());
}
