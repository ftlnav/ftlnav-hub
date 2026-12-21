//! Offline previews from a single verified active manifest. No resolver or client is run.
use std::{
    net::{IpAddr, Ipv6Addr},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use ftlnav_spec::RuleSet;
use ipnet::IpNet;
use serde::Serialize;
use serde_json::{Value, json};

use super::{RuleVersion, bit, block, count, current, decode_mrs, vector, verified_bytes};
use crate::policy::{self, Override, PolicyName, RuleKind};

#[derive(Clone, Copy, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Entry<'a> {
    Exact { value: &'a str },
    Suffix { value: &'a str },
    Subdomains { value: &'a str },
    Range { from: IpAddr, to: IpAddr },
}

// The validated trie stores reversed names in breadth-first order. Each zero
// denotes an edge, each one ends a node. A left-to-right depth-first walk
// consumes the nodes of each level in that same order, so one bit cursor per
// depth suffices. No parent table or materialized list of names is needed.
fn domains(data: &mut &[u8], mut visit: impl FnMut(Entry<'_>)) -> Result<()> {
    let leaves = vector(data, 8)?;
    let bitmap = vector(data, 8)?;
    let labels = vector(data, 1)?;
    let mut name = [0_u8; 255]; // 253 DNS bytes plus the "+." marker
    let mut cursors = Vec::new();
    let mut next_level = 0;
    let mut edge = 0;
    for node in 0..=labels.len() {
        if node == next_level {
            ensure!(cursors.len() <= name.len(), "unsupported MRS domain depth");
            cursors.push(node + edge);
            next_level = edge + 1;
        }
        let first = edge;
        while !bit(bitmap, node + edge) {
            ensure!(
                first == edge || labels[edge - 1] < labels[edge],
                "unsupported MRS domain branch order"
            );
            edge += 1;
        }
        ensure!(edge > first || bit(leaves, node), "empty MRS domain branch");
    }

    // A terminal "+.base" supplies the descendant part of a suffix rule.
    // Wait for both terminals before emitting a single logical entry.
    let mut stack = vec![(0_usize, false)];
    while let Some(&(node, descendants)) = stack.last() {
        let depth = stack.len() - 1;
        let pos = cursors[depth];
        cursors[depth] += 1;
        if !bit(bitmap, pos) {
            let edge = pos - node;
            name[name.len() - depth - 1] = labels[edge];
            stack.push((edge + 1, false));
            continue;
        }
        stack.pop();
        let exact = bit(leaves, node);
        if !exact && !descendants {
            continue;
        }
        let value = std::str::from_utf8(&name[name.len() - depth..])
            .context("unsupported MRS domain encoding")?;
        if value.starts_with("+.") && exact && !descendants && depth > 2 {
            stack[depth - 2].1 = true;
            continue;
        }
        ensure!(
            !value.ends_with('.')
                && policy::valid_domain(value)
                && !value.bytes().any(|b| b.is_ascii_uppercase()),
            "unsupported MRS domain pattern"
        );
        visit(if !descendants {
            Entry::Exact { value }
        } else if exact {
            Entry::Suffix { value }
        } else {
            Entry::Subdomains { value }
        });
    }
    Ok(())
}

fn scan(
    root: &Path,
    version: &RuleVersion,
    set: RuleSet,
    mut visit: impl FnMut(Entry<'_>),
) -> Result<usize> {
    let raw = decode_mrs(set, &verified_bytes(root, version, set)?)?;
    let mut data = raw.as_slice();
    block(&mut data, 5)?; // magic and behavior, already verified
    let rule_count = count(&mut data)?;
    ensure!(count(&mut data)? == 0, "unsupported MRS extension");
    block(&mut data, 1)?; // payload version
    if set.behavior() == "domain" {
        domains(&mut data, visit)?;
    } else {
        let mut previous = None;
        for pair in vector(&mut data, 32)?.as_chunks::<32>().0 {
            let from = Ipv6Addr::from(<[u8; 16]>::try_from(&pair[..16])?).to_canonical();
            let to = Ipv6Addr::from(<[u8; 16]>::try_from(&pair[16..])?).to_canonical();
            ensure!(
                previous.is_none_or(|last| last < from),
                "unsupported MRS range order"
            );
            previous = Some(to);
            visit(Entry::Range { from, to });
        }
    }
    Ok(rule_count)
}

pub async fn browse(root: &Path, set: RuleSet, offset: usize, limit: usize) -> Result<Value> {
    search(root, set, None, offset, limit).await
}

pub async fn search(
    root: &Path,
    set: RuleSet,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    ensure!(
        (1..=100).contains(&limit),
        "page limit must be between 1 and 100"
    );
    let needle = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(|q| {
            ensure!(q.len() <= 128, "rule search query exceeds 128 bytes");
            Ok::<_, anyhow::Error>(q.to_ascii_lowercase())
        })
        .transpose()?;
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || {
        let version = current(&root)?.context("no validated rule version is active")?;
        let mut entries = Vec::new();
        let mut total = 0;
        let rule_count = scan(&root, &version, set, |entry| {
            let matched = needle.as_deref().is_none_or(|q| match entry {
                Entry::Exact { value } | Entry::Suffix { value } | Entry::Subdomains { value } => {
                    value.to_ascii_lowercase().contains(q)
                }
                Entry::Range { from, to } => {
                    from.to_string().contains(q) || to.to_string().contains(q)
                }
            });
            if matched {
                if total >= offset && entries.len() < limit {
                    entries.push(json!(entry));
                }
                total += 1;
            }
        })?;
        // Input rule count can differ from the number of encoded IP ranges.
        let next = offset.saturating_add(entries.len());
        Ok(json!({
            "version": version.id, "source": version.source, "set": set,
            "rule_count": rule_count, "total": total, "offset": offset, "limit": limit,
            "next_offset": (next < total).then_some(next), "entries": entries,
        }))
    })
    .await?
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Coverage {
    Full,
    Partial,
}

enum Target {
    Domain(String),
    Ip(IpAddr),
    Cidr(IpNet),
}

impl Target {
    fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= 254 && text.trim() == text,
            "invalid query target"
        );
        if text.contains('/') {
            let net: IpNet = text.parse().context("invalid query CIDR")?;
            return Ok(Self::Cidr(net.trunc()));
        }
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(Self::Ip(ip.to_canonical()));
        }
        ensure!(
            policy::valid_domain(text) && !text.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "invalid query domain or IP address"
        );
        Ok(Self::Domain(
            text.trim_end_matches('.').to_ascii_lowercase(),
        ))
    }

    fn range(&self, from: IpAddr, to: IpAddr) -> Option<Coverage> {
        let (first, last) = match self {
            Self::Domain(_) => return None,
            Self::Ip(ip) => (*ip, *ip),
            Self::Cidr(net) => (net.network(), net.broadcast()),
        };
        if from > last || to < first {
            None
        } else if from <= first && to >= last {
            Some(Coverage::Full)
        } else {
            Some(Coverage::Partial)
        }
    }

    fn covers(&self, entry: Entry<'_>) -> Option<Coverage> {
        let matched = match (self, entry) {
            (_, Entry::Range { from, to }) => return self.range(from, to),
            (Self::Domain(name), Entry::Exact { value }) => name == value,
            (Self::Domain(name), Entry::Suffix { value }) => name == value || child(name, value),
            (Self::Domain(name), Entry::Subdomains { value }) => child(name, value),
            _ => false,
        };
        matched.then_some(Coverage::Full)
    }

    fn custom(&self, rule: &Override) -> Result<Option<Coverage>> {
        let value = rule.value.as_str();
        Ok(match rule.kind {
            RuleKind::Domain => self.covers(Entry::Exact { value }),
            RuleKind::DomainSuffix => self.covers(Entry::Suffix { value }),
            RuleKind::DomainKeyword => {
                matches!(self, Self::Domain(name) if name.contains(value)).then_some(Coverage::Full)
            }
            RuleKind::IpCidr | RuleKind::IpCidr6 => {
                let net: IpNet = value.parse()?;
                self.range(net.network(), net.broadcast())
            }
        })
    }
}

fn child(name: &str, base: &str) -> bool {
    name.strip_suffix(base)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub async fn explain(
    root: &Path,
    target: &str,
    policy: PolicyName,
    overrides: &[Override],
) -> Result<Value> {
    explain_with_simulation(root, target, policy, overrides, None).await
}

pub async fn explain_with_simulation(
    root: &Path,
    target: &str,
    policy: PolicyName,
    overrides: &[Override],
    group_selection: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<Value> {
    let root = root.to_owned();
    let query = Target::parse(target)?;
    let overrides = policy::normalize_overrides(overrides)?;
    let sim = if let Some(sel) = group_selection {
        let parse_act = |key: &str, default_act: &'static str| -> Result<&'static str> {
            match sel.get(key).map(|v| v.trim().to_ascii_uppercase()) {
                None => Ok(default_act),
                Some(ref v) if v == "PROXY" => Ok("PROXY"),
                Some(ref v) if v == "DIRECT" => Ok("DIRECT"),
                Some(ref v) if v == "REJECT" => Ok("REJECT"),
                Some(_) => anyhow::bail!(
                    "invalid simulated group action for {key} (expected PROXY or DIRECT)"
                ),
            }
        };
        let default_final = policy.match_target();
        let default_gfw = if policy == PolicyName::DefaultDirect {
            "DIRECT"
        } else {
            "PROXY"
        };
        let default_cn = if policy == PolicyName::DefaultProxy {
            "PROXY"
        } else {
            "DIRECT"
        };
        Some((
            parse_act("final", default_final)?,
            parse_act("gfw", default_gfw)?,
            parse_act("cn", default_cn)?,
        ))
    } else {
        None
    };
    tokio::task::spawn_blocking(move || {
        let version = current(&root)?.context("no validated rule version is active")?;
        let (kind, target) = match &query {
            Target::Domain(name) => ("domain", name.clone()),
            Target::Ip(ip) => ("ip", ip.to_string()),
            Target::Cidr(net) => ("cidr", net.to_string()),
        };
        let providers = if sim.is_some() {
            vec![
                RuleSet::PrivateDomain,
                RuleSet::PrivateIp,
                RuleSet::GfwDomain,
                RuleSet::CnDomain,
                RuleSet::CnIp,
            ]
        } else {
            policy.providers()
        };
        let mut matches = Vec::new();
        for set in RuleSet::ALL {
            if (set.behavior() == "domain") != (kind == "domain") {
                continue;
            }
            let mut first = None;
            scan(&root, &version, set, |entry| {
                if first.is_none() && let Some(coverage) = query.covers(entry) {
                    first = Some((coverage, json!(entry)));
                }
            })?;
            if let Some((coverage, entry)) = first {
                matches.push((set, coverage, entry));
            }
        }

        // Single authoritative evaluation producing both legacy summary fields AND
        // ordered step-by-step trace (trace_version = 1) with active path edges.
        let mut winner: Option<(String, &'static str, Coverage, String)> = None;
        let mut steps: Vec<Value> = Vec::new();
        let mut order: usize = 0;

        // Stage 1: Custom overrides (canonical order: DOMAIN > DOMAIN-SUFFIX > DOMAIN-KEYWORD > IP-CIDR > IP-CIDR6)
        if overrides.is_empty() {
            order += 1;
            steps.push(json!({
                "step_id": "overrides-empty",
                "order": order,
                "stage": "overrides",
                "kind": "override_group",
                "label": "Custom overrides (0)",
                "enabled": true,
                "status": "skipped",
                "matched_entry": Value::Null,
                "coverage": Value::Null,
                "target_action": Value::Null,
                "reason_code": "no_overrides",
            }));
        } else {
            for (idx, rule) in overrides.iter().enumerate() {
                order += 1;
                let step_id = format!("override-{}", idx + 1);
                let rendered = rule.render();
                let target_act = rule.action.target();
                if winner.is_some() {
                    steps.push(json!({
                        "step_id": step_id,
                        "order": order,
                        "stage": "overrides",
                        "kind": "override",
                        "label": rendered,
                        "enabled": true,
                        "status": "not_evaluated",
                        "matched_entry": Value::Null,
                        "coverage": Value::Null,
                        "target_action": target_act,
                        "reason_code": "short_circuited_by_prior_match",
                    }));
                } else if let Some(cov) = query.custom(rule)? {
                    let status = if cov == Coverage::Full { "matched" } else { "partial" };
                    let reason = if cov == Coverage::Full {
                        "override_matched"
                    } else {
                        "partial_cidr_coverage"
                    };
                    winner = Some((rendered.clone(), target_act, cov, step_id.clone()));
                    steps.push(json!({
                        "step_id": step_id,
                        "order": order,
                        "stage": "overrides",
                        "kind": "override",
                        "label": rendered,
                        "enabled": true,
                        "status": status,
                        "matched_entry": { "kind": "override", "value": rule.value, "rule": rendered },
                        "coverage": cov,
                        "target_action": target_act,
                        "reason_code": reason,
                    }));
                } else {
                    steps.push(json!({
                        "step_id": step_id,
                        "order": order,
                        "stage": "overrides",
                        "kind": "override",
                        "label": rendered,
                        "enabled": true,
                        "status": "not_matched",
                        "matched_entry": Value::Null,
                        "coverage": Value::Null,
                        "target_action": target_act,
                        "reason_code": "no_match",
                    }));
                }
            }
        }

        // Stage 2: Policy rule-set providers in exact evaluation order
        for &set in &providers {
            order += 1;
            let step_id = format!("provider-{}", set.as_str());
            let action = if let Some((_, gfw_act, cn_act)) = sim {
                match set {
                    RuleSet::PrivateDomain | RuleSet::PrivateIp => "DIRECT",
                    RuleSet::GfwDomain => gfw_act,
                    RuleSet::CnDomain | RuleSet::CnIp => cn_act,
                }
            } else {
                policy::provider_target(set)
            };
            let kind_matches = (set.behavior() == "domain") == (kind == "domain");
            if winner.is_some() {
                steps.push(json!({
                    "step_id": step_id,
                    "order": order,
                    "stage": "providers",
                    "kind": "rule_set",
                    "label": set.as_str(),
                    "enabled": true,
                    "status": "not_evaluated",
                    "matched_entry": Value::Null,
                    "coverage": Value::Null,
                    "target_action": action,
                    "reason_code": "short_circuited_by_prior_match",
                }));
            } else if !kind_matches {
                steps.push(json!({
                    "step_id": step_id,
                    "order": order,
                    "stage": "providers",
                    "kind": "rule_set",
                    "label": set.as_str(),
                    "enabled": true,
                    "status": "skipped",
                    "matched_entry": Value::Null,
                    "coverage": Value::Null,
                    "target_action": action,
                    "reason_code": "target_kind_mismatch",
                }));
            } else if let Some((_, cov, entry)) = matches.iter().find(|m| m.0 == set) {
                let status = if *cov == Coverage::Full { "matched" } else { "partial" };
                let reason = if *cov == Coverage::Full {
                    "ruleset_matched"
                } else {
                    "partial_cidr_coverage"
                };
                winner = Some((
                    format!("RULE-SET,{},{action}", set.as_str()),
                    action,
                    *cov,
                    step_id.clone(),
                ));
                steps.push(json!({
                    "step_id": step_id,
                    "order": order,
                    "stage": "providers",
                    "kind": "rule_set",
                    "label": set.as_str(),
                    "enabled": true,
                    "status": status,
                    "matched_entry": entry,
                    "coverage": cov,
                    "target_action": action,
                    "reason_code": reason,
                }));
            } else {
                steps.push(json!({
                    "step_id": step_id,
                    "order": order,
                    "stage": "providers",
                    "kind": "rule_set",
                    "label": set.as_str(),
                    "enabled": true,
                    "status": "not_matched",
                    "matched_entry": Value::Null,
                    "coverage": Value::Null,
                    "target_action": action,
                    "reason_code": "no_match",
                }));
            }
        }

        // Disabled providers (not active in current policy — never highlighted or winning)
        for set in RuleSet::ALL {
            if providers.contains(&set) {
                continue;
            }
            order += 1;
            let action = policy::provider_target(set);
            steps.push(json!({
                "step_id": format!("disabled-{}", set.as_str()),
                "order": order,
                "stage": "providers",
                "kind": "rule_set",
                "label": set.as_str(),
                "enabled": false,
                "status": "disabled",
                "matched_entry": Value::Null,
                "coverage": Value::Null,
                "target_action": action,
                "reason_code": "disabled_in_policy",
            }));
        }

        // Stage 3: Policy default fallback (MATCH)
        let match_action = sim.map_or_else(|| policy.match_target(), |(final_act, _, _)| final_act);
        let fallback_won = winner.is_none();
        order += 1;
        steps.push(json!({
            "step_id": "match-fallback",
            "order": order,
            "stage": "fallback",
            "kind": "match",
            "label": format!("MATCH,{match_action}"),
            "enabled": true,
            "status": if fallback_won { "matched" } else { "not_evaluated" },
            "matched_entry": if fallback_won { json!({"kind": "match", "value": match_action}) } else { Value::Null },
            "coverage": if fallback_won { json!(Coverage::Full) } else { Value::Null },
            "target_action": match_action,
            "reason_code": if fallback_won { "default_fallback" } else { "short_circuited_by_prior_match" },
        }));

        let (rule, action, coverage, winner_step_id) = winner.unwrap_or_else(|| {
            (
                format!("MATCH,{match_action}"),
                match_action,
                Coverage::Full,
                "match-fallback".to_owned(),
            )
        });

        // Build explicit directed edges along enabled evaluation chain.
        let enabled_step_ids: Vec<&str> = steps
            .iter()
            .filter(|s| s["enabled"].as_bool() == Some(true))
            .filter_map(|s| s["step_id"].as_str())
            .collect();
        let mut edges: Vec<Value> = Vec::new();
        let mut passed_winner = false;
        for pair in enabled_step_ids.windows(2) {
            let from = pair[0];
            let to = pair[1];
            if from == winner_step_id {
                passed_winner = true;
            }
            let active = !passed_winner;
            edges.push(json!({
                "edge_id": format!("edge-{from}-to-{to}"),
                "from_step": from,
                "to_step": to,
                "branch": if active { "next" } else { "skip" },
                "active": active,
            }));
        }
        edges.push(json!({
            "edge_id": format!("edge-{winner_step_id}-to-terminal"),
            "from_step": winner_step_id,
            "to_step": "__terminal__",
            "branch": if fallback_won { "fallback" } else { "match" },
            "active": true,
        }));

        let mut hits = Vec::new();
        for (set, cov, entry) in matches {
            hits.push(json!({"set": set, "coverage": cov, "entry": entry, "enabled": providers.contains(&set)}));
        }

        let decision = (coverage == Coverage::Full).then_some(action);
        let completeness = if coverage == Coverage::Full {
            "complete"
        } else {
            "partial"
        };
        let terminal_reason = if coverage == Coverage::Partial {
            "partial_cidr_coverage"
        } else if fallback_won {
            "default_fallback"
        } else if winner_step_id.starts_with("override-") {
            "override_matched"
        } else {
            "ruleset_matched"
        };

        // The first intersecting rule need not describe a whole subnet. Never
        // predict a single route by probing just its network address.
        Ok(json!({
            "version": version.id,
            "source": version.source,
            "target": target,
            "kind": kind,
            "policy": policy,
            "simulated_group_selection": sim.map(|(f, g, c)| json!({"final": f, "gfw": g, "cn": c})),
            "matches": hits,
            "rule": rule,
            "coverage": coverage,
            "decision": decision,
            "runtime_verified": false,
            "dns_resolved": false,
            "trace": {
                "trace_version": 1,
                "policy_id": policy.to_string(),
                "ruleset_version": version.id,
                "ruleset_source": version.source,
                "target_kind": kind,
                "completeness": completeness,
                "winner_step_id": winner_step_id,
                "terminal": {
                    "outcome": decision,
                    "rule": rule,
                    "coverage": coverage,
                    "completeness": completeness,
                    "reason_code": terminal_reason,
                },
                "steps": steps,
                "edges": edges,
            }
        }))
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two root edges a,b with an additional "." then "+" under a.
    fn branch(leaves: u64, marker: u8) -> Result<Vec<Value>> {
        let mut payload = Vec::new();
        for n in [1, leaves, 1, 0b110110100, 4] {
            payload.extend_from_slice(&n.to_be_bytes());
        }
        payload.extend_from_slice(&[b'a', b'b', b'.', marker]);
        let mut entries = Vec::new();
        domains(&mut payload.as_slice(), |entry| entries.push(json!(entry)))?;
        Ok(entries)
    }

    #[test]
    fn reversed_trie_and_label_boundaries() -> Result<()> {
        assert_eq!(
            branch(0b10110, b'+')?,
            [
                json!({"kind":"suffix", "value":"a"}),
                json!({"kind":"exact", "value":"b"}),
            ]
        );
        assert_eq!(branch(0b10100, b'+')?[0]["kind"], "subdomains");
        assert!(branch(0b10110, b'*').is_err());
        let suffix = Entry::Suffix { value: "a" };
        for name in ["a", "x.a", "X.Y.A."] {
            assert_eq!(Target::parse(name)?.covers(suffix), Some(Coverage::Full));
        }
        assert_eq!(Target::parse("nota")?.covers(suffix), None);
        assert_eq!(
            Target::parse("a")?.covers(Entry::Subdomains { value: "a" }),
            None
        );
        for bad in [
            "",
            "foo..bar",
            "a:80",
            "https://example.org",
            "999.1.1.1",
            "10.0.0.0/33",
            "::1/129",
            "a\n",
        ] {
            assert!(Target::parse(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn ranges_are_inclusive_and_family_specific() -> Result<()> {
        let rule = Override::parse("IP-CIDR6,2001:db8::/126,REJECT")?;
        for addr in ["2001:db8::", "2001:db8::3", "2001:db8::2/127"] {
            assert_eq!(Target::parse(addr)?.custom(&rule)?, Some(Coverage::Full));
        }
        assert_eq!(
            Target::parse("2001:db8::/125")?.custom(&rule)?,
            Some(Coverage::Partial)
        );
        for miss in ["2001:db8::4", "0.0.0.0/0", "example.org"] {
            assert_eq!(Target::parse(miss)?.custom(&rule)?, None);
        }
        Ok(())
    }

    #[tokio::test]
    async fn verified_pages_and_policy_order() -> Result<()> {
        use crate::rules::tests::{Temp, candidate, legacy_import};
        let Temp(root) = &Temp::new()?;
        let policy = PolicyName::GfwBlacklistV1;
        let set = RuleSet::CnDomain;
        assert!(browse(root, set, 0, 1).await.is_err());
        let version = legacy_import(root, candidate(42)?).await?;
        let page = browse(root, set, 0, 1).await?;
        assert_eq!(page["version"], version.id);
        assert_eq!(page["source"], "operator-verified");
        assert_eq!(
            page["entries"][0],
            json!({"kind":"exact","value":"test.example"})
        );
        assert_eq!(page["total"], 1);
        assert!(page["next_offset"].is_null());
        assert_eq!(
            browse(root, set, usize::MAX, 1).await?["entries"],
            json!([])
        );
        for limit in [0, 101] {
            assert!(browse(root, set, 0, limit).await.is_err());
        }

        let target = "Test.Example.";
        let result = explain(root, target, policy, &[]).await?;
        assert_eq!(result["rule"], "RULE-SET,private-domain,DIRECT");
        assert_eq!(result["matches"][1]["enabled"], false);
        assert_eq!(result["matches"][2]["enabled"], true);
        assert_eq!(result["trace"]["trace_version"], 1);
        assert_eq!(result["trace"]["completeness"], "complete");
        assert_eq!(result["trace"]["winner_step_id"], "provider-private-domain");
        assert_eq!(result["trace"]["terminal"]["outcome"], "DIRECT");
        let trace_steps = result["trace"]["steps"].as_array().unwrap();
        // Disabled cn-domain MUST be marked disabled (never highlighted or winning)
        let cn_step = trace_steps
            .iter()
            .find(|s| s["label"] == "cn-domain")
            .unwrap();
        assert_eq!(cn_step["status"], "disabled");
        assert_eq!(cn_step["enabled"], false);
        // Short-circuited gfw-domain after private-domain win MUST be not_evaluated
        let gfw_step = trace_steps
            .iter()
            .find(|s| s["step_id"] == "provider-gfw-domain")
            .unwrap();
        assert_eq!(gfw_step["status"], "not_evaluated");

        let fallback = explain(root, "a.test.example", policy, &[]).await?;
        assert_eq!(fallback["rule"], "MATCH,DIRECT");
        assert_eq!(fallback["trace"]["winner_step_id"], "match-fallback");
        assert_eq!(
            fallback["trace"]["terminal"]["reason_code"],
            "default_fallback"
        );

        let custom = [
            Override::parse("DOMAIN-SUFFIX,example,FORCE_PROXY")?,
            Override::parse("DOMAIN-KEYWORD,test,FORCE_DIRECT")?,
            Override::parse("DOMAIN,test.example,REJECT")?,
        ];
        for (n, decision) in [(1, "PROXY"), (2, "DIRECT"), (3, "REJECT")] {
            let result = explain(root, target, policy, &custom[..n]).await?;
            assert_eq!(result["decision"], decision);
            assert_eq!(result["rule"], custom[n - 1].render());
            assert_eq!(result["trace"]["terminal"]["outcome"], decision);
            assert_eq!(
                result["trace"]["terminal"]["reason_code"],
                "override_matched"
            );
        }
        let result = explain(root, "192.0.2.0/24", policy, &[]).await?;
        assert_eq!(result["coverage"], "partial");
        assert!(result["decision"].is_null());
        assert_eq!(result["trace"]["completeness"], "partial");
        assert!(result["trace"]["terminal"]["outcome"].is_null());
        assert_eq!(
            result["trace"]["terminal"]["reason_code"],
            "partial_cidr_coverage"
        );
        assert_eq!(
            explain(root, "192.0.2.42", policy, &[]).await?["rule"],
            "RULE-SET,private-ip,DIRECT"
        );
        // Verify all 4 policies emit complete traces
        for pol in [
            PolicyName::DefaultProxy,
            PolicyName::DefaultDirect,
            PolicyName::CnWhitelistV1,
            PolicyName::GfwBlacklistV1,
        ] {
            let r = explain(root, "unmatched.invalid", pol, &[]).await?;
            assert_eq!(r["trace"]["policy_id"], pol.to_string());
            assert_eq!(r["trace"]["terminal"]["outcome"], pol.match_target());
        }
        let damaged = root.join("rules").join(version.id).join("cn-domain.mrs");
        std::fs::write(damaged, b"invalid")?;
        assert!(browse(root, set, 0, 1).await.is_err());
        assert!(explain(root, target, policy, &[]).await.is_err());
        Ok(())
    }
}
