//! Interactive orchestration only. The Hub remains the sole authority for mutations.
use super::delivery;
use crate::{
    app::Command,
    federation::now,
    service,
    subscriptions::{Device, Phase, User},
    terminal::subscription_dates,
};
use anyhow::{Context, Result};
use ftlnav_ops::terminal as ui;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use terminal_ui_cliclack::Choice;
use uuid::Uuid;

// A cancelled prompt aborts the entire draft. Back is a distinct, explicit choice.
macro_rules! picked {
    ($result:expr) => {{
        let Some(value) = $result? else {
            return Ok(None);
        };
        value
    }};
}

mod entries;
mod profile;
#[cfg(test)]
mod tests;

use profile::{Catalog, Draft};

fn tr(en: &'static str, zh: &'static str) -> &'static str {
    ui::translate(ui::locale(), en, zh)
}

fn select<T: Clone + Eq>(title: &str, choices: &[Choice<T>], default: &T) -> Result<Option<T>> {
    ui::submitted(ui::session(ui::locale())?.select(title, choices, default))
}

fn expiry(value: i64) -> String {
    let mut row = json!({"expires_at":value});
    subscription_dates(&mut row, now(), ui::locale());
    row["expires_at"].as_str().unwrap_or_default().to_owned()
}

#[derive(Deserialize)]
struct Directory {
    users: BTreeMap<Uuid, User>,
    devices: BTreeMap<Uuid, Device>,
}

#[derive(Deserialize)]
struct Record {
    id: Uuid,
    device: Uuid,
    phase: Phase,
    #[serde(flatten)]
    profile: Draft,
    new_authentication_revocation_confirmed: bool,
    #[serde(default = "default_external_holder")]
    delivery_status: String,
}

fn default_external_holder() -> String {
    "external_holder".into()
}

impl Record {
    fn live(&self) -> bool {
        matches!(self.phase, Phase::Active | Phase::Suspended) && self.profile.expires_at > now()
    }

    fn phase_label(&self) -> &'static str {
        match self.phase {
            Phase::Active => tr("active", "启用"),
            Phase::Suspended => tr("paused", "已暂停"),
            Phase::Revoked => tr("revoked", "已撤销"),
            Phase::Deleted => tr("deleted", "已删除"),
        }
    }
}

struct Hub {
    label: String,
    directory: Directory,
    records: Vec<Record>,
    catalog: Catalog,
    probe: bool,
}

impl Hub {
    async fn load(root: &Path) -> Result<Self> {
        let status = service::call(root, Command::Status).await?;
        let label = format!(
            "Hub · {} · {}",
            status["name"].as_str().context("missing Hub name")?,
            status["hub_id"].as_str().context("missing Hub ID")?
        );
        ui::info(&label);
        Ok(Self {
            label,
            directory: serde_json::from_value(service::call(root, Command::UserList).await?)?,
            records: serde_json::from_value(service::call(root, Command::SubList).await?)?,
            catalog: Catalog::load(service::call(root, Command::PairList).await?)?,
            probe: status["probe_configured"].as_bool().unwrap_or(false),
        })
    }
}

struct Identity {
    id: Option<Uuid>,
    name: String,
}

impl Identity {
    fn label(&self) -> String {
        format!(
            "{} · {}",
            self.name,
            self.id
                .map_or_else(|| tr("new", "新建").into(), |id| id.to_string())
        )
    }

    fn parts(self) -> (Option<Uuid>, Option<String>) {
        (self.id, self.id.is_none().then_some(self.name))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pick {
    Existing(Uuid),
    Add,
    Search,
    Back,
}

fn matches_name(label: &str, query: &str) -> bool {
    label.to_lowercase().contains(&query.to_lowercase())
}

fn find(title: &str, rows: &[(Uuid, String)], add: Option<&str>) -> Result<Option<Pick>> {
    let mut query = String::new();
    loop {
        let mut choices = Vec::new();
        for (id, label) in rows {
            if matches_name(label, &query) || matches_name(&id.to_string(), &query) {
                let index = choices.len() + 1;
                // Keep the mapping legible even where a narrow selector clips its rows.
                ui::info(&format!("{index} · {label} · {id}"));
                choices.push(Choice::new(
                    Pick::Existing(*id),
                    format!("{index} · {label}"),
                    id.to_string(),
                ));
            }
        }
        if choices.is_empty() && !query.is_empty() {
            ui::info(tr(
                "No matches. Search again or go back.",
                "未找到匹配项，可重新搜索或返回。",
            ));
        }
        if !rows.is_empty() {
            choices.push(Choice::new(
                Pick::Search,
                tr("Search by name or ID", "按名称或 ID 搜索"),
                "",
            ));
        }
        if let Some(add) = add {
            choices.push(Choice::new(Pick::Add, add, ""));
        }
        choices.push(Choice::new(Pick::Back, tr("Back", "返回"), ""));
        match picked!(select(title, &choices, &choices[0].id)) {
            Pick::Search => {
                query = picked!(ui::input(
                    tr("Search · blank shows all", "搜索 · 留空显示全部"),
                    "",
                    false
                ))
            }
            Pick::Back if !query.is_empty() => query.clear(),
            action => return Ok(Some(action)),
        }
    }
}

enum Selected {
    Use(Identity),
    Back,
}

fn identity(directory: &Directory, owner: Option<&Identity>) -> Result<Option<Selected>> {
    let (title, add, prompt, rows) = match owner {
        None => (
            tr("User", "用户"),
            tr("Add a user", "创建用户"),
            tr("User name", "用户名称"),
            directory
                .users
                .values()
                .filter(|u| !u.disabled && !u.deleting)
                .map(|u| (u.id, u.name.clone()))
                .collect::<Vec<_>>(),
        ),
        Some(user) => {
            ui::info(&format!("{} · {}", tr("User", "用户"), user.label()));
            (
                tr("Device", "设备"),
                tr("Add a device", "创建设备"),
                tr("Device name", "设备名称"),
                directory
                    .devices
                    .values()
                    .filter(|d| Some(d.user) == user.id && !d.disabled && !d.revoked)
                    .map(|d| (d.id, d.name.clone()))
                    .collect(),
            )
        }
    };
    loop {
        match picked!(find(title, &rows, Some(add))) {
            Pick::Existing(id) => {
                let name = rows
                    .iter()
                    .find(|(key, _)| *key == id)
                    .context("unknown identity")?
                    .1
                    .clone();
                return Ok(Some(Selected::Use(Identity { id: Some(id), name })));
            }
            Pick::Add => {
                let name = picked!(ui::submitted(ui::session(ui::locale())?.input_checked(
                    prompt,
                    None,
                    true,
                    tr("1–128 characters", "1–128 个字符"),
                    |value| crate::subscriptions::name(value).map(|_| ()).map_err(|_| {
                        tr(
                            "Use 1–128 characters without control codes.",
                            "请输入 1–128 个字符，不含控制字符。",
                        )
                        .into()
                    }),
                )))
                .trim()
                .to_owned();
                if rows.iter().any(|(_, existing)| *existing == name) {
                    ui::info(tr(
                        "Name already in use. Select its ID or use a different name.",
                        "名称已存在。请按 ID 选择已有对象，或使用其他名称。",
                    ));
                    continue;
                }
                return Ok(Some(Selected::Use(Identity { id: None, name })));
            }
            Pick::Back => return Ok(Some(Selected::Back)),
            Pick::Search => unreachable!(),
        }
    }
}

/// Fast bilingual device-connection entrypoint (`ftlnav-hub connect`).
/// Selecting a device with an existing active subscription immediately offers
/// delivery (QR/URL/PNG/YAML or holder import); only missing devices proceed to onboarding.
pub(super) async fn connect(root: &Path) -> Result<Option<Value>> {
    let hub = Hub::load(root).await?;
    let default = service::call(root, Command::PolicyDefault).await?;
    let policy = serde_json::from_value(default["default_policy"].clone())?;
    loop {
        let Selected::Use(user) = picked!(identity(&hub.directory, None)) else {
            return Ok(None);
        };
        while let Selected::Use(device) = picked!(identity(&hub.directory, Some(&user))) {
            if let Some(record) = hub
                .records
                .iter()
                .find(|r| Some(r.device) == device.id && r.live())
            {
                ui::info(&format!(
                    "{}\n{} · {} ({})",
                    hub.label,
                    hub.directory.describe(record),
                    tr("Delivery", "托管状态"),
                    record.delivery_status
                ));
                if record.phase == Phase::Active {
                    match delivery::existing(root, record.id, &record.delivery_status).await? {
                        Some(val) => return Ok(Some(val)),
                        None => match picked!(actions(root, &hub, record).await) {
                            Outcome::Back => continue,
                            Outcome::Done(value) => return Ok(Some(value)),
                        },
                    }
                } else {
                    match picked!(actions(root, &hub, record).await) {
                        Outcome::Back => continue,
                        Outcome::Done(value) => return Ok(Some(value)),
                    }
                }
            }
            let mut draft = Draft::new(policy);
            if !picked!(draft.setup(&hub.catalog)) {
                continue;
            }
            let subject = format!(
                "{}\n{} · {}\n{} · {}",
                hub.label,
                tr("User", "用户"),
                user.label(),
                tr("Device", "设备"),
                device.label()
            );
            loop {
                if !picked!(draft.review(&hub, None)) {
                    break;
                }
                let plan = picked!(delivery::plan());
                ui::info(&subject);
                draft.preview(&hub.catalog, None);
                ui::info(&plan.description());
                if !picked!(ui::confirm(tr(
                    "Create this subscription and save delivery files?",
                    "创建此订阅并保存交付文件？"
                ))) {
                    continue;
                }
                let (user, user_name) = user.parts();
                let (device, device_name) = device.parts();
                let command = Command::Onboard {
                    user,
                    user_name,
                    device,
                    device_name,
                    profile: draft.patch(None),
                };
                return delivery::issue(root, command, plan).await.map(Some);
            }
        }
    }
}

/// Resolves a subscription selector (UUID, unique device/user name, or interactive
/// disambiguated picker) without ever silently guessing when names collide.
pub(super) async fn resolve_subscription(
    root: &Path,
    selector: Option<&str>,
    prompt: bool,
) -> Result<Option<Uuid>> {
    let hub = Hub::load(root).await?;
    if hub.records.is_empty() {
        anyhow::bail!("no subscriptions exist on this Hub");
    }
    if let Some(raw) = selector {
        if let Ok(uuid) = Uuid::parse_str(raw.trim()) {
            if hub.records.iter().any(|r| r.id == uuid) {
                return Ok(Some(uuid));
            }
            anyhow::bail!("unknown subscription {uuid}");
        }
        let needle = raw.trim().to_ascii_lowercase();
        let matches: Vec<(Uuid, String)> = hub
            .records
            .iter()
            .filter_map(|r| {
                let desc = hub.directory.describe(r);
                let dev = hub.directory.devices.get(&r.device);
                let usr = dev.and_then(|d| hub.directory.users.get(&d.user));
                let hit = dev.is_some_and(|d| d.name.to_ascii_lowercase() == needle)
                    || usr.is_some_and(|u| u.name.to_ascii_lowercase() == needle)
                    || desc.to_ascii_lowercase().contains(&needle);
                hit.then(|| (r.id, format!("{desc} · {}", r.delivery_status)))
            })
            .collect();
        if matches.is_empty() {
            anyhow::bail!("no subscription matched selector '{raw}'");
        }
        if matches.len() == 1 {
            if prompt {
                ui::info(&format!("{} · {}", hub.label, matches[0].1));
            }
            return Ok(Some(matches[0].0));
        }
        if !prompt {
            let listing = matches
                .iter()
                .map(|(id, desc)| format!("{id} ({desc})"))
                .collect::<Vec<_>>()
                .join("; ");
            anyhow::bail!("ambiguous subscription selector '{raw}'; specify exact UUID: {listing}");
        }
        ui::info(tr(
            "Multiple subscriptions matched; confirm the exact user, device, and UUID:",
            "匹配到多个订阅，请核对所属用户、设备与 UUID 后选择：",
        ));
        return Ok(
            match find(tr("Confirm subscription", "确认订阅对象"), &matches, None)? {
                Some(Pick::Existing(id)) => Some(id),
                _ => None,
            },
        );
    }
    if !prompt {
        anyhow::bail!("specify a subscription UUID or unique name in non-interactive mode");
    }
    let rows: Vec<(Uuid, String)> = hub
        .records
        .iter()
        .map(|r| {
            (
                r.id,
                format!("{} · {}", hub.directory.describe(r), r.delivery_status),
            )
        })
        .collect();
    Ok(match find(tr("Subscriptions", "订阅"), &rows, None)? {
        Some(Pick::Existing(id)) => Some(id),
        _ => None,
    })
}

pub(super) async fn onboard(root: &Path) -> Result<Option<Value>> {
    let hub = Hub::load(root).await?;
    let default = service::call(root, Command::PolicyDefault).await?;
    let policy = serde_json::from_value(default["default_policy"].clone())?;
    loop {
        let Selected::Use(user) = picked!(identity(&hub.directory, None)) else {
            return Ok(None);
        };
        while let Selected::Use(device) = picked!(identity(&hub.directory, Some(&user))) {
            if let Some(record) = hub
                .records
                .iter()
                .find(|r| Some(r.device) == device.id && r.live())
            {
                ui::info(tr(
                    "This device already has a subscription. Manage it or go back.",
                    "此设备已有订阅，请管理已有订阅或返回。",
                ));
                match picked!(actions(root, &hub, record).await) {
                    Outcome::Back => continue,
                    Outcome::Done(value) => return Ok(Some(value)),
                }
            }
            let mut draft = Draft::new(policy);
            if !picked!(draft.setup(&hub.catalog)) {
                continue;
            }

            let subject = format!(
                "{}\n{} · {}\n{} · {}",
                hub.label,
                tr("User", "用户"),
                user.label(),
                tr("Device", "设备"),
                device.label()
            );
            loop {
                if !picked!(draft.review(&hub, None)) {
                    break;
                }
                let plan = picked!(delivery::plan());
                ui::info(&subject);
                draft.preview(&hub.catalog, None);
                ui::info(&plan.description());
                if !picked!(ui::confirm(tr(
                    "Create this subscription and save delivery files?",
                    "创建此订阅并保存交付文件？"
                ))) {
                    continue;
                }
                let (user, user_name) = user.parts();
                let (device, device_name) = device.parts();
                let command = Command::Onboard {
                    user,
                    user_name,
                    device,
                    device_name,
                    profile: draft.patch(None),
                };
                return delivery::issue(root, command, plan).await.map(Some);
            }
        }
    }
}

impl Directory {
    fn describe(&self, record: &Record) -> String {
        let Some(device) = self.devices.get(&record.device) else {
            return format!("{} · {}", record.device, record.phase_label());
        };
        let owner = self
            .users
            .get(&device.user)
            .map(|u| u.name.as_str())
            .unwrap_or("?");
        format!(
            "{owner} / {} · {} · {} · {}",
            device.name,
            record.phase_label(),
            device.user,
            device.id
        )
    }
}

pub(super) async fn pick_subscription(root: &Path) -> Result<Option<Uuid>> {
    let directory: Directory =
        serde_json::from_value(service::call(root, Command::UserList).await?)?;
    let records: Vec<Record> =
        serde_json::from_value(service::call(root, Command::SubList).await?)?;
    let rows = records
        .iter()
        .map(|r| (r.id, directory.describe(r)))
        .collect::<Vec<_>>();
    if rows.is_empty() {
        ui::info(tr("No subscriptions", "暂无订阅"));
        return Ok(None);
    }
    Ok(match find(tr("Subscriptions", "订阅"), &rows, None)? {
        Some(Pick::Existing(id)) => Some(id),
        _ => None,
    })
}
pub(super) async fn manage(root: &Path) -> Result<Option<Value>> {
    let hub = Hub::load(root).await?;
    let rows = hub
        .records
        .iter()
        .map(|record| (record.id, hub.directory.describe(record)))
        .collect::<Vec<_>>();
    loop {
        match picked!(find(
            tr("Subscriptions", "订阅"),
            &rows,
            Some(tr("Onboard a device", "接入新设备"))
        )) {
            Pick::Existing(id) => {
                let record = hub
                    .records
                    .iter()
                    .find(|r| r.id == id)
                    .context("unknown subscription")?;
                match picked!(actions(root, &hub, record).await) {
                    Outcome::Back => continue,
                    Outcome::Done(value) => return Ok(Some(value)),
                }
            }
            Pick::Add => return onboard(root).await,
            Pick::Back => return Ok(None),
            Pick::Search => unreachable!(),
        }
    }
}

enum Outcome {
    Back,
    Done(Value),
}

async fn status(root: &Path, id: Uuid) -> Result<Value> {
    let rows = service::call(root, Command::SubList).await?;
    let selected = id.to_string();
    let mut row = rows
        .as_array()
        .context("invalid subscription list")?
        .iter()
        .find(|r| r["id"].as_str() == Some(selected.as_str()))
        .context("unknown subscription")?
        .clone();
    subscription_dates(&mut row, now(), ui::locale());
    Ok(row)
}

async fn actions(root: &Path, hub: &Hub, record: &Record) -> Result<Option<Outcome>> {
    let id = record.id;
    let subject = format!(
        "{}\n{}\n{} · {id}",
        hub.label,
        hub.directory.describe(record),
        tr("Subscription", "订阅")
    );
    loop {
        ui::info(&subject);
        record.profile.preview(&hub.catalog, None);
        let mut menu = vec![(
            "status",
            "Publication and existing connections",
            "发布与既有连接状态",
        )];
        if record.live() {
            menu.extend([
                ("edit", "Edit subscription", "编辑订阅"),
                (
                    "deliver",
                    if record.delivery_status == "managed" {
                        "Deliver URL / QR / YAML (managed custody)"
                    } else {
                        "Deliver or import from protected URL file"
                    },
                    if record.delivery_status == "managed" {
                        "交付链接 / 二维码 / YAML（受保护托管）"
                    } else {
                        "从私有链接文件导入或再次交付"
                    },
                ),
                if record.phase == Phase::Active {
                    ("pause", "Pause", "暂停")
                } else {
                    ("resume", "Resume", "恢复")
                },
                ("rotate", "Rotate download URL only", "仅轮换下载地址"),
                (
                    "credentials",
                    "Rotate proxy credentials only",
                    "仅轮换代理凭据",
                ),
            ]);
        }
        if matches!(record.phase, Phase::Active | Phase::Suspended) {
            menu.push(("revoke", "Revoke", "撤销"));
        } else if record.phase == Phase::Revoked {
            if record.new_authentication_revocation_confirmed {
                menu.push(("delete", "Delete revoked subscription", "删除已撤销的订阅"));
            } else {
                ui::info(tr(
                    "Revocation pending. Check publication before deleting.",
                    "撤销尚未确认。删除前请查看发布状态。",
                ));
            }
        }
        menu.push(("back", "Back", "返回"));
        let action = picked!(ui::choose(tr("Subscription", "订阅"), &menu));
        let (command, confirm) = match action {
            "back" => return Ok(Some(Outcome::Back)),
            "status" => return status(root, id).await.map(|v| Some(Outcome::Done(v))),
            "deliver" => {
                return delivery::existing(root, id, &record.delivery_status)
                    .await
                    .map(|v| v.map(Outcome::Done));
            }
            "rotate" => {
                let plan = picked!(delivery::plan());
                ui::info(&plan.description());
                if !picked!(ui::confirm(tr(
                    "Invalidate the old URL? Proxy credentials stay the same.",
                    "使旧地址失效？代理凭据保持不变。"
                ))) {
                    continue;
                }
                return delivery::issue(root, Command::SubRotateUrl { id }, plan)
                    .await
                    .map(|v| Some(Outcome::Done(v)));
            }
            "edit" => {
                let mut draft = record.profile.clone();
                if !picked!(draft.review(hub, Some(&record.profile))) {
                    continue;
                }
                ui::info(&subject);
                draft.preview(&hub.catalog, Some(&record.profile));
                (
                    Command::SubEdit {
                        id,
                        profile: draft.patch(Some(&record.profile)),
                    },
                    tr(
                        "Apply these changes and keep the URL?",
                        "应用这些更改并保留原订阅地址？",
                    ),
                )
            }
            "pause" => (
                Command::SubTransition {
                    id,
                    phase: Phase::Suspended,
                },
                tr("Pause this subscription?", "暂停此订阅？"),
            ),
            "resume" => (
                Command::SubTransition {
                    id,
                    phase: Phase::Active,
                },
                tr(
                    "Resume and rotate proxy credentials?",
                    "恢复并轮换代理凭据？",
                ),
            ),
            "credentials" => (
                Command::SubRotateCredentials { id },
                tr(
                    "Rotate proxy credentials and keep the URL?",
                    "轮换代理凭据并保留原地址？",
                ),
            ),
            "revoke" => (
                Command::SubTransition {
                    id,
                    phase: Phase::Revoked,
                },
                tr(
                    "Permanently revoke? Existing connections are tracked separately.",
                    "永久撤销此订阅？既有连接另行跟踪。",
                ),
            ),
            "delete" => (
                Command::SubTransition {
                    id,
                    phase: Phase::Deleted,
                },
                tr("Delete this revoked subscription?", "删除此已撤销的订阅？"),
            ),
            _ => unreachable!(),
        };
        if !picked!(ui::confirm(confirm)) {
            continue;
        }
        // Re-read after reconciliation. The mutation's immediate projection can precede
        // the creation or retirement of bindings and is not evidence of publication.
        service::call(root, command).await?;
        let result = status(root, id).await.with_context(|| {
            format!(
                "{} · {id}",
                tr(
                    "Saved. Status unavailable. Check the subscription before retrying",
                    "已保存，暂时无法读取状态。请先检查订阅，再决定是否重试"
                )
            )
        })?;
        return Ok(Some(Outcome::Done(result)));
    }
}
