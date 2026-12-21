use super::{Hub, entries, expiry, select, tr};
use crate::{
    federation::now,
    policy::{GroupSpec, Override, PolicyName, validate_groups},
    subscriptions::{ProfileEdit, Scope},
};
use anyhow::{Result, ensure};
use ftlnav_ops::terminal as ui;
use ftlnav_spec::{Endpoint, EndpointHealth};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use terminal_ui_cliclack::Choice;
use uuid::Uuid;

#[derive(Default)]
pub(super) struct Catalog(BTreeMap<Scope, String>);

impl Catalog {
    pub(super) fn load(value: Value) -> Result<Self> {
        #[derive(Deserialize)]
        struct GrantRow {
            pair_id: Uuid,
            endpoint: Endpoint,
        }
        #[derive(Deserialize)]
        struct Listing {
            catalog: Vec<GrantRow>,
        }
        let mut available = BTreeMap::new();
        for GrantRow { pair_id, endpoint } in serde_json::from_value::<Listing>(value)?.catalog {
            if !endpoint.enabled || endpoint.health != EndpointHealth::Ready {
                continue;
            }
            let key = Scope {
                pair: pair_id,
                endpoint: endpoint.endpoint_id,
            };
            let protocol = match endpoint.parameters.protocol() {
                ftlnav_spec::Protocol::Hysteria2 => "Hysteria2",
                ftlnav_spec::Protocol::VlessReality => "VLESS Reality",
            };
            ensure!(
                !key.pair.is_nil()
                    && !key.endpoint.is_nil()
                    && available
                        .insert(key, format!("{} · {protocol}", endpoint.display_name))
                        .is_none(),
                "{}",
                tr(
                    "Invalid or repeated authorized endpoint",
                    "授权端点无效或重复"
                )
            );
        }
        Ok(Self(available))
    }

    fn label(&self, scope: &Scope) -> String {
        let name = self
            .0
            .get(scope)
            .map(String::as_str)
            .unwrap_or(tr("Unavailable", "不可用"));
        format!("{name} · {}/{}", scope.pair, scope.endpoint)
    }

    pub(super) fn subset(&self, scope: &[Scope], defaults: &[Scope]) -> Result<Option<Vec<Scope>>> {
        ensure!(
            !scope.is_empty(),
            "{}",
            tr("No endpoints in scope", "范围内没有端点")
        );
        let choices = scope
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let label = format!("{} · {}", i + 1, self.label(key));
                ui::info(&label);
                Choice::new(*key, label, "")
            })
            .collect::<Vec<_>>();
        let defaults: Vec<_> = defaults
            .iter()
            .copied()
            .filter(|s| scope.contains(s))
            .collect();
        let mut selected = picked!(ui::submitted(ui::session(ui::locale())?.multiselect(
            tr("Space toggles · Enter accepts", "空格切换选择 · 回车提交"),
            &choices,
            &defaults,
            true
        )));
        selected.sort_unstable();
        ensure!(
            !selected.is_empty() && !selected.windows(2).any(|pair| pair[0] == pair[1]),
            "{}",
            tr("Select distinct endpoints", "请选择不同的端点")
        );
        Ok(Some(selected))
    }

    fn scope(&self, current: &[Scope], editing: bool) -> Result<Option<Option<Vec<Scope>>>> {
        let mut menu = Vec::new();
        let mut candidates = self.0.keys().copied().collect::<Vec<_>>();
        if !candidates.is_empty() {
            menu.push((
                "all",
                "All currently ready endpoints · fixed",
                "全部当前就绪端点 · 固定范围",
            ));
        } else {
            ui::info(tr(
                "No authorized endpoints are ready. Check grants and endpoint health.",
                "没有就绪的授权端点。请检查授权和端点健康状态。",
            ));
        }
        if editing {
            candidates.extend(current.iter().copied().filter(|s| !self.0.contains_key(s)));
        }
        if !candidates.is_empty() {
            menu.push(("pick", "Select individual endpoints", "逐项选择端点"));
        }
        if editing && !current.is_empty() {
            menu.push(("clear", "Remove every endpoint", "清空全部端点"));
        }
        menu.push(("back", "Back", "返回"));
        let value = match picked!(ui::choose(
            tr(
                "Fixed scope · future grants excluded",
                "固定范围 · 不含未来授权"
            ),
            &menu
        )) {
            "all" => self.0.keys().copied().collect(),
            "pick" => picked!(self.subset(&candidates, current)),
            "clear"
                if picked!(ui::confirm(tr(
                    "Remove access to every endpoint? The profile will be unavailable.",
                    "移除全部端点权限？订阅配置将不可用。"
                ))) =>
            {
                Vec::new()
            }
            _ => return Ok(Some(None)),
        };
        Ok(Some(Some(value)))
    }
}

#[derive(Clone, Deserialize)]
pub(super) struct Draft {
    policy: PolicyName,
    scope: Vec<Scope>,
    pub(super) expires_at: i64,
    overrides: Vec<Override>,
    groups: Vec<GroupSpec>,
}

fn same_groups(a: &[GroupSpec], b: &[GroupSpec]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.name == y.name && x.kind == y.kind && x.endpoints == y.endpoints)
}

impl Draft {
    pub(super) fn new(policy: PolicyName) -> Self {
        Self {
            policy,
            scope: vec![],
            expires_at: i64::MAX,
            overrides: vec![],
            groups: vec![],
        }
    }

    pub(super) fn patch(&self, old: Option<&Self>) -> ProfileEdit {
        ProfileEdit {
            scope: old
                .is_none_or(|d| d.scope != self.scope)
                .then(|| self.scope.clone()),
            policy: old
                .is_none_or(|d| d.policy != self.policy)
                .then_some(self.policy),
            routing_mode: None,
            group_naming_preset: None,
            expires_at: old
                .is_none_or(|d| d.expires_at != self.expires_at)
                .then_some(self.expires_at),
            overrides: old
                .is_none_or(|d| d.overrides != self.overrides)
                .then(|| self.overrides.clone()),
            groups: old
                .is_none_or(|d| !same_groups(&d.groups, &self.groups))
                .then(|| self.groups.clone()),
        }
    }

    pub(super) fn setup(&mut self, catalog: &Catalog) -> Result<Option<bool>> {
        ui::info(&format!(
            "{} · {}",
            tr("Hub default policy", "Hub 默认策略"),
            self.policy
        ));
        loop {
            let Some(scope) = picked!(catalog.scope(&self.scope, false)) else {
                return Ok(Some(false));
            };
            self.scope = scope;
            while let Some(policy) = picked!(policy_menu(self.policy)) {
                self.policy = policy;
                if let Some(deadline) = picked!(expiry_menu(self.expires_at)) {
                    self.expires_at = deadline;
                    return Ok(Some(true));
                }
            }
        }
    }

    pub(super) fn review(&mut self, hub: &Hub, old: Option<&Self>) -> Result<Option<bool>> {
        loop {
            self.preview(&hub.catalog, old);
            let next = if old.is_some() {
                ("next", "Review changes", "核对改动")
            } else {
                ("next", "Choose delivery", "选择交付方式")
            };
            let choice = picked!(ui::choose(
                tr("Subscription draft", "订阅草稿"),
                &[
                    next,
                    ("scope", "Endpoint scope", "端点范围"),
                    ("policy", "Routing policy", "路由策略"),
                    ("expiry", "Expiration", "有效期"),
                    ("groups", "Proxy groups", "节点组"),
                    ("rules", "Custom rules", "自定义规则"),
                    ("back", "Back · discard draft", "返回 · 放弃草稿"),
                ]
            ));
            match choice {
                "back" => return Ok(Some(false)),
                "scope" => {
                    if let Some(scope) = picked!(hub.catalog.scope(&self.scope, old.is_some())) {
                        self.scope = scope
                    }
                }
                "policy" => {
                    if let Some(policy) = picked!(policy_menu(self.policy)) {
                        self.policy = policy
                    }
                }
                "expiry" => {
                    if let Some(expires) = picked!(expiry_menu(self.expires_at)) {
                        self.expires_at = expires
                    }
                }
                "rules" => picked!(entries::rules(&mut self.overrides)),
                "groups" => picked!(entries::groups(
                    &mut self.groups,
                    &self.scope,
                    &hub.catalog,
                    hub.probe
                )),
                "next" => {
                    if let Err(error) = self.validate(old, hub.probe) {
                        ui::info(&error.to_string());
                        continue;
                    }
                    return Ok(Some(true));
                }
                _ => unreachable!(),
            }
        }
    }

    pub(super) fn validate(&self, old: Option<&Self>, probe: bool) -> Result<()> {
        let patch = self.patch(old);
        ensure!(
            patch.policy.is_some()
                || patch.scope.is_some()
                || patch.expires_at.is_some()
                || patch.overrides.is_some()
                || patch.groups.is_some(),
            "{}",
            tr(
                "No changes. Edit a field or go back.",
                "没有改动。请编辑字段或返回。"
            )
        );
        ensure!(
            self.expires_at > now(),
            "{}",
            tr(
                "Expiration must be in the future",
                "到期时间必须晚于当前时间"
            )
        );
        ensure!(
            (old.is_some() || !self.scope.is_empty()) && self.scope.len() <= 512,
            "{}",
            tr(
                "Select 1–512 authorized endpoints",
                "请选择 1–512 个授权端点"
            )
        );
        ensure!(
            validate_groups(&self.groups, &self.scope).is_ok(),
            "{}",
            tr(
                "Update or remove groups that reference removed endpoints.",
                "请更新或移除仍引用已移出端点的节点组。"
            )
        );
        if let Some(groups) = patch.groups {
            entries::check_probe(&groups, probe)?
        }
        Ok(())
    }

    pub(super) fn preview(&self, catalog: &Catalog, old: Option<&Self>) {
        let mut lines = vec![
            format!(
                "{} · {} · {}",
                tr("Policy", "策略"),
                self.policy,
                expiry(self.expires_at)
            ),
            format!(
                "{} · {}",
                tr("Fixed endpoints", "固定端点"),
                self.scope.len()
            ),
        ];
        if let Some(old) = old {
            for s in old.scope.iter().filter(|s| !self.scope.contains(s)) {
                lines.push(format!("− {}", catalog.label(s)));
            }
        }
        for s in &self.scope {
            let mark = if old.is_some_and(|d| !d.scope.contains(s)) {
                "+"
            } else {
                "·"
            };
            lines.push(format!("{mark} {}", catalog.label(s)));
        }
        lines.push(format!(
            "{} · {}",
            tr("Groups", "节点组"),
            self.groups.len()
        ));
        for group in &self.groups {
            lines.push(entries::group_label(group));
            if group.endpoints.is_empty() {
                lines.push(tr("  Entire subscription scope", "  整个订阅范围").into());
            }
            for s in &group.endpoints {
                lines.push(format!("  {}", catalog.label(s)));
            }
        }
        lines.push(format!(
            "{} · {}",
            tr("Custom rules", "自定义规则"),
            self.overrides.len()
        ));
        lines.extend(self.overrides.iter().map(entries::rule_label));
        let mut order = vec!["REJECT", "FORCE_DIRECT", "FORCE_PROXY"];
        order.extend(self.policy.providers().into_iter().map(|s| s.as_str()));
        order.push(match self.policy {
            PolicyName::DefaultProxy | PolicyName::CnWhitelistV1 => "MATCH PROXY",
            PolicyName::DefaultDirect | PolicyName::GfwBlacklistV1 => "MATCH DIRECT",
        });
        lines.push(order.join(" → "));
        ui::info(&lines.join("\n"));
    }
}

fn policy_menu(current: PolicyName) -> Result<Option<Option<PolicyName>>> {
    use PolicyName::*;
    let mut choices = [
        (DefaultProxy, "Proxy by default", "默认代理"),
        (DefaultDirect, "Direct by default", "默认直连"),
        (CnWhitelistV1, "Mainland China direct", "中国大陆白名单"),
        (GfwBlacklistV1, "GFW blacklist", "GFW 黑名单"),
    ]
    .map(|(policy, en, zh)| Choice::new(Some(policy), tr(en, zh), policy.to_string()))
    .to_vec();
    choices.push(Choice::new(None, tr("Back", "返回"), ""));
    select(tr("Routing policy", "路由策略"), &choices, &Some(current))
}

pub(super) fn deadline(value: &str, days: bool, instant: i64) -> Option<i64> {
    let n = value.trim().parse::<i64>().ok()?;
    let stamp = if days {
        instant.checked_add(n.checked_mul(86400)?)?
    } else {
        n
    };
    (stamp > instant && time::OffsetDateTime::from_unix_timestamp(stamp).is_ok()).then_some(stamp)
}

fn expiry_menu(current: i64) -> Result<Option<Option<i64>>> {
    let mut menu = Vec::new();
    if current != i64::MAX {
        ui::info(&expiry(current));
        menu.push(("keep", "Keep expiration", "保留期限"));
    }
    menu.extend([
        ("never", "Never expires", "无期限"),
        ("days", "Days from now", "从现在起的天数"),
        ("time", "Unix timestamp in seconds", "Unix 时间戳（秒）"),
        ("back", "Back", "返回"),
    ]);
    let choice = picked!(ui::choose(tr("Expiration", "有效期"), &menu));
    Ok(Some(match choice {
        "back" => None,
        "keep" => Some(current),
        "never" => Some(i64::MAX),
        _ => {
            let days = choice == "days";
            let instant = now();
            let label = if days {
                tr("Whole days", "整天数")
            } else {
                tr("Unix timestamp in seconds", "Unix 时间戳（秒）")
            };
            let input = picked!(ui::submitted(ui::session(ui::locale())?.input_checked(
                label,
                None,
                true,
                "",
                move |s| deadline(s, days, instant).map(|_| ()).ok_or_else(|| {
                    tr("Enter a valid future expiration", "请输入有效的未来期限").to_owned()
                })
            )));
            deadline(&input, days, instant)
        }
    }))
}
