//! Draft-only edits. Removing a row or clearing a list is always explicit.
use super::{profile::Catalog, select, tr};
use crate::{
    policy::{
        GroupKind, GroupSpec, Override, RuleAction, RuleKind, normalize_overrides, validate_groups,
    },
    subscriptions::Scope,
};
use anyhow::{Result, ensure};
use ftlnav_ops::terminal as ui;
use terminal_ui_cliclack::Choice;

fn edit_rows<T: Clone>(
    title: &str,
    rows: &mut Vec<T>,
    label: fn(&T) -> String,
    prompt: impl Fn(Option<&T>) -> Result<Option<Option<T>>>,
    validate: impl Fn(&mut Vec<T>) -> Result<()>,
) -> Result<Option<()>> {
    loop {
        let mut menu = vec![("add", "Add", "添加")];
        if !rows.is_empty() {
            menu.extend([
                ("change", "Change", "修改"),
                ("remove", "Remove", "移除"),
                ("clear", "Clear all", "全部清空"),
            ]);
            let lines = rows.iter().map(label).collect::<Vec<_>>();
            ui::info(&lines.join("\n"));
        }
        menu.push(("back", "Back to draft", "返回草稿"));
        let choice = picked!(ui::choose(title, &menu));
        match choice {
            "back" => return Ok(Some(())),
            "clear" => {
                if picked!(ui::confirm(tr(
                    "Clear every entry in this list?",
                    "清空此列表的全部条目？"
                ))) {
                    rows.clear()
                }
                continue;
            }
            _ => {}
        }
        let index = if choice == "add" {
            None
        } else {
            let mut choices = rows
                .iter()
                .enumerate()
                .map(|(i, row)| Choice::new(Some(i), format!("{} · {}", i + 1, label(row)), ""))
                .collect::<Vec<_>>();
            choices.push(Choice::new(None, tr("Back", "返回"), ""));
            let Some(i) = picked!(select(title, &choices, &Some(0))) else {
                continue;
            };
            if choice == "remove" {
                rows.remove(i);
                continue;
            }
            Some(i)
        };
        let Some(entry) = picked!(prompt(index.map(|i| &rows[i]))) else {
            continue;
        };
        let mut proposed = rows.clone();
        if let Some(i) = index {
            proposed[i] = entry
        } else {
            proposed.push(entry)
        }
        match validate(&mut proposed) {
            Ok(()) => *rows = proposed,
            Err(error) => ui::info(&error.to_string()),
        }
    }
}

const KINDS: [(RuleKind, &str); 5] = [
    (RuleKind::Domain, "DOMAIN"),
    (RuleKind::DomainSuffix, "DOMAIN-SUFFIX"),
    (RuleKind::DomainKeyword, "DOMAIN-KEYWORD"),
    (RuleKind::IpCidr, "IP-CIDR"),
    (RuleKind::IpCidr6, "IP-CIDR6"),
];
const ACTIONS: [(RuleAction, &str); 3] = [
    (RuleAction::Reject, "REJECT"),
    (RuleAction::ForceDirect, "FORCE_DIRECT"),
    (RuleAction::ForceProxy, "FORCE_PROXY"),
];

pub(super) fn rule_label(rule: &Override) -> String {
    let kind = KINDS
        .iter()
        .find(|p| p.0 == rule.kind)
        .expect("known rule kind")
        .1;
    let action = ACTIONS
        .iter()
        .find(|p| p.0 == rule.action)
        .expect("known rule action")
        .1;
    format!("{kind},{},{action}", rule.value)
}

fn rule(old: Option<&Override>) -> Result<Option<Option<Override>>> {
    let mut kinds = KINDS
        .map(|(id, label)| Choice::new(Some(id), label, ""))
        .to_vec();
    kinds.push(Choice::new(None, tr("Back", "返回"), ""));
    let Some(kind) = picked!(select(
        tr("Rule type", "规则类型"),
        &kinds,
        &Some(old.map_or(RuleKind::Domain, |r| r.kind))
    )) else {
        return Ok(Some(None));
    };
    let mut actions = ACTIONS
        .map(|(id, label)| Choice::new(Some(id), label, ""))
        .to_vec();
    actions.push(Choice::new(None, tr("Back", "返回"), ""));
    let Some(action) = picked!(select(
        tr("Action", "动作"),
        &actions,
        &Some(old.map_or(RuleAction::Reject, |r| r.action))
    )) else {
        return Ok(Some(None));
    };
    let value = picked!(ui::submitted(ui::session(ui::locale())?.input_checked(
        tr("Domain, keyword or CIDR", "域名、关键字或 CIDR"),
        old.filter(|r| r.kind == kind).map(|r| r.value.as_str()),
        true,
        "",
        move |s| {
            normalize_overrides(&[Override {
                kind,
                action,
                value: s.to_owned(),
            }])
            .map(|_| ())
            .map_err(|_| {
                tr(
                    "Invalid value for the selected rule type",
                    "内容与所选规则类型不符",
                )
                .into()
            })
        },
    )));
    Ok(Some(Some(Override {
        kind,
        value,
        action,
    })))
}

pub(super) fn check_rules(rows: &mut Vec<Override>) -> Result<()> {
    let normalized = normalize_overrides(rows).map_err(|_| {
        anyhow::anyhow!(
            "{}",
            tr(
                "Conflicting or invalid rule, or more than 1024 rules",
                "规则冲突、无效或超过 1024 条"
            )
        )
    })?;
    ensure!(
        normalized.len() == rows.len(),
        "{}",
        tr("Duplicate rule", "规则重复")
    );
    *rows = normalized;
    Ok(())
}

pub(super) fn rules(rows: &mut Vec<Override>) -> Result<Option<()>> {
    edit_rows(
        tr("Custom rules", "自定义规则"),
        rows,
        rule_label,
        rule,
        check_rules,
    )
}

pub(super) fn group_label(group: &GroupSpec) -> String {
    let kind = match group.kind {
        GroupKind::Select => "select",
        GroupKind::UrlTest => "url-test",
        GroupKind::Fallback => "fallback",
    };
    format!("{} · {kind}", group.name)
}

pub(super) fn check_probe(groups: &[GroupSpec], probe: bool) -> Result<()> {
    ensure!(
        probe || groups.iter().all(|g| g.kind == GroupKind::Select),
        "{}",
        tr(
            "Automatic groups require a controlled HTTPS probe",
            "自动组需要受控 HTTPS 探测地址"
        )
    );
    Ok(())
}

fn group(
    old: Option<&GroupSpec>,
    scope: &[Scope],
    catalog: &Catalog,
    probe: bool,
) -> Result<Option<Option<GroupSpec>>> {
    if scope.is_empty() {
        ui::info(tr(
            "Select subscription endpoints first",
            "请先选择订阅端点",
        ));
        return Ok(Some(None));
    }
    let mut kinds = vec![Choice::new(
        Some(GroupKind::Select),
        "select",
        tr("Manual", "手动"),
    )];
    if probe {
        kinds.extend([
            Choice::new(
                Some(GroupKind::UrlTest),
                "url-test",
                tr("Latency", "延迟优选"),
            ),
            Choice::new(
                Some(GroupKind::Fallback),
                "fallback",
                tr("Within this Hub", "仅本 Hub"),
            ),
        ]);
        ui::info(tr(
            "Automatic groups use the configured HTTPS probe. Only use a probe you control.",
            "自动组使用已配置的 HTTPS 探测地址。请仅使用获准的受控探测地址。",
        ));
    } else {
        ui::info(tr(
            "Only select is available without a controlled HTTPS probe.",
            "未配置受控 HTTPS 探测地址，仅可使用 select。",
        ));
    }
    kinds.push(Choice::new(None, tr("Back", "返回"), ""));
    let default = old.filter(|_| probe).map_or(GroupKind::Select, |g| g.kind);
    let Some(kind) = picked!(select(
        tr("Group type", "节点组类型"),
        &kinds,
        &Some(default)
    )) else {
        return Ok(Some(None));
    };
    let name = picked!(ui::submitted(ui::session(ui::locale())?.input_checked(
        tr("Group name", "节点组名称"),
        old.map(|g| g.name.as_str()),
        true,
        tr(
            "Letters, numbers, spaces, - or _",
            "英文字母、数字、空格、- 或 _"
        ),
        move |s| {
            validate_groups(
                &[GroupSpec {
                    name: s.to_owned(),
                    kind,
                    endpoints: vec![],
                }],
                &[],
            )
            .map_err(|_| {
                tr(
                    "Use a non-reserved name of 1–32 ASCII letters, digits, spaces, - or _",
                    "请用 1–32 个英文字母、数字、空格、- 或 _，避开保留名",
                )
                .into()
            })
        }
    )));
    let mut menu = Vec::new();
    if old.is_some() {
        menu.push(("keep", "Keep current membership", "保留现有成员"))
    }
    menu.extend([
        ("all", "Entire subscription scope", "整个订阅范围"),
        ("pick", "Limit to selected endpoints", "仅限选定端点"),
        ("back", "Back", "返回"),
    ]);
    let current = old.map_or(&[][..], |g| g.endpoints.as_slice());
    let endpoints = match picked!(ui::choose(tr("Group members", "组成员"), &menu)) {
        "keep" => current.to_vec(),
        "all" => Vec::new(),
        "pick" => picked!(catalog.subset(scope, current)),
        _ => return Ok(Some(None)),
    };
    Ok(Some(Some(GroupSpec {
        name,
        kind,
        endpoints,
    })))
}

pub(super) fn groups(
    rows: &mut Vec<GroupSpec>,
    scope: &[Scope],
    catalog: &Catalog,
    probe: bool,
) -> Result<Option<()>> {
    edit_rows(
        tr("Proxy groups", "节点组"),
        rows,
        group_label,
        |old| group(old, scope, catalog, probe),
        |proposed| {
            check_probe(proposed, probe)?;
            validate_groups(proposed, scope).map_err(|_| {
                anyhow::anyhow!(
                    "{}",
                    tr(
                        "Check group names, scope and the 16-group limit",
                        "请核对组名、端点范围和最多 16 组的限制"
                    )
                )
            })
        },
    )
}
