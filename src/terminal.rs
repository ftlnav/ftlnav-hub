//! Interactive presentation. Product commands validate and apply submitted intent.
use anyhow::Result;

use crate::cli::InitFlags;
use terminal_ui_cliclack::Choice;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuAction {
    Init,
    Status,
    Connect,
    Onboard,
    Outpost,
    User,
    Sub,
    Policy,
    Rules,
    Doctor,
    Quit,
}

pub(crate) fn main_menu() -> Result<Option<MenuAction>> {
    let locale = locale();
    let mut prompt = session(locale)?;
    let actions = [
        (
            MenuAction::Connect,
            "Connect a device / Get subscription",
            "接入设备 / 获取订阅",
        ),
        (MenuAction::Status, "Status", "查看状态"),
        (MenuAction::Init, "Set up Hub", "初始化 Hub"),
        (MenuAction::Outpost, "Outpost pairings", "Outpost 配对"),
        (MenuAction::Onboard, "Onboard new device", "接入新设备"),
        (MenuAction::User, "Users and devices", "用户和设备"),
        (MenuAction::Sub, "Subscriptions", "订阅管理"),
        (MenuAction::Policy, "Routing policies", "路由策略"),
        (MenuAction::Rules, "Rule providers", "规则集"),
        (MenuAction::Doctor, "Diagnostics", "运行诊断"),
        (MenuAction::Quit, "Quit", "退出"),
    ];
    let choices = actions.map(|(id, en, zh)| Choice::new(id, translate(locale, en, zh), ""));
    Ok(
        submitted(prompt.select("FTL Nav Hub", &choices, &MenuAction::Connect))?
            .filter(|choice| *choice != MenuAction::Quit),
    )
}

pub(crate) use ftlnav_ops::terminal::choose;
use ftlnav_ops::terminal::{Field, locale, preview_field, read, session, submitted, translate};
pub(crate) use ftlnav_ops::terminal::{confirm, input, interactive, summary};

// Only the interactive presentation owns these strings. Keep the wire result and
// redirected output numeric, including the legacy unlimited sentinel.
pub(crate) fn subscription_dates(
    result: &mut serde_json::Value,
    now: i64,
    locale: ftlnav_ops::terminal::Locale,
) {
    use serde_json::Value;
    let rows = match result {
        Value::Array(rows) => rows.as_mut_slice(),
        one => std::slice::from_mut(one),
    };
    for row in rows {
        let Some(expiry) = row.get("expires_at").and_then(Value::as_i64) else {
            continue;
        };
        let zh = locale == ftlnav_ops::terminal::Locale::ZhCn;
        let text = if expiry == i64::MAX {
            translate(locale, "Never expires", "无期限").to_owned()
        } else {
            let date = match time::OffsetDateTime::from_unix_timestamp(expiry) {
                Ok(t) => format!(
                    "{} {:02}:{:02}:{:02} UTC",
                    t.date(),
                    t.hour(),
                    t.minute(),
                    t.second()
                ),
                Err(_) => format!("Unix {expiry}"),
            };
            // Deadline and lifecycle are independent. A past deadline cannot
            // tell us why the authority recorded a revocation.
            if now >= expiry {
                format!("{date} ({})", translate(locale, "Expired", "已过期"))
            } else {
                let seconds = expiry.abs_diff(now);
                let (days, hours, minutes, secs) = (
                    seconds / 86400,
                    seconds / 3600 % 24,
                    seconds / 60 % 60,
                    seconds % 60,
                );
                if zh {
                    format!("{date} (剩余 {days} 天 {hours:02}:{minutes:02}:{secs:02})")
                } else {
                    format!("{date} ({days}d {hours:02}:{minutes:02}:{secs:02} remaining)")
                }
            }
        };
        row["expires_at"] = Value::from(text);
    }
}

pub(crate) const SETUP: ftlnav_ops::setup::Prompts = ftlnav_ops::setup::Prompts {
    choose,
    input,
    secret: ftlnav_ops::terminal::secret,
    confirm,
};

pub(crate) fn wizard(input: &mut InitFlags, sources: &serde_json::Value) -> Result<bool> {
    let locale = locale();
    let mut session = session(locale)?;
    let mut field = |key, en, zh, default: Option<&str>, kind| {
        let label = preview_field(sources, key, translate(locale, en, zh));
        read(&mut session, &label, default, true, kind)
    };
    let Some(name) = field(
        "name",
        "Hub name",
        "Hub 名称",
        input.name.as_deref(),
        Field::Name,
    )?
    else {
        return Ok(false);
    };
    input.name = Some(name);
    let default = input.bind.map(|address| address.to_string());
    let Some(bind) = field(
        "bind",
        "Local listen address",
        "本地监听地址",
        Some(default.as_deref().unwrap_or("127.0.0.1:8443")),
        Field::Bind,
    )?
    else {
        return Ok(false);
    };
    input.bind = Some(bind.parse()?);
    let Some(origin) = field(
        "origin",
        "Public HTTPS origin",
        "对外 HTTPS 源地址",
        input.origin.as_deref(),
        Field::Origin,
    )?
    else {
        return Ok(false);
    };
    input.origin = Some(origin);
    {
        use crate::policy::PolicyName;
        let policies = [
            Choice::new(
                PolicyName::DefaultProxy,
                translate(locale, "Proxy by default", "默认代理"),
                "",
            ),
            Choice::new(
                PolicyName::DefaultDirect,
                translate(locale, "Direct by default", "默认直连"),
                "",
            ),
            Choice::new(
                PolicyName::CnWhitelistV1,
                translate(locale, "Mainland China direct", "中国大陆白名单"),
                "",
            ),
            Choice::new(
                PolicyName::GfwBlacklistV1,
                translate(locale, "GFW blacklist", "GFW 黑名单"),
                "",
            ),
        ];
        let Some(value) = submitted(session.select(
            &preview_field(
                sources,
                "default_policy",
                translate(locale, "Default routing policy", "默认路由策略"),
            ),
            &policies,
            &input.default_policy.unwrap_or(PolicyName::DefaultProxy),
        ))?
        else {
            return Ok(false);
        };
        input.default_policy = Some(value);
    }
    {
        use crate::config::DeliveryMode;
        let modes = [
            Choice::new(
                DeliveryMode::Managed,
                translate(
                    locale,
                    "Managed (auto per-instance AEAD key; repeatable authorized QR/URL reveal; does not defend against full host compromise)",
                    "受保护托管（自动每实例 AEAD 密钥；支持授权重复查看与二维码；不防整机/同账号失陷）",
                ),
                "",
            ),
            Choice::new(
                DeliveryMode::DigestOnly,
                translate(
                    locale,
                    "Digest-only (legacy SHA-256 digest only; original URL cannot be recovered if lost)",
                    "仅保存摘要（仅存 SHA-256 摘要，原地址遗失后无法找回、只能轮换）",
                ),
                "",
            ),
        ];
        let Some(mode) = submitted(session.select(
            &preview_field(
                sources,
                "delivery_mode",
                translate(locale, "Subscription URL custody mode", "订阅地址托管模式"),
            ),
            &modes,
            &input.delivery_mode.unwrap_or(DeliveryMode::Managed),
        ))?
        else {
            return Ok(false);
        };
        input.delivery_mode = Some(mode);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::subscription_dates;
    use ftlnav_ops::terminal::Locale;
    use serde_json::json;

    #[test]
    fn localized_expiry_does_not_rewrite_leases_or_revocation() {
        for (locale, never, elapsed, left) in [
            (Locale::EnUs, "Never expires", "Expired", "remaining"),
            (Locale::ZhCn, "无期限", "已过期", "剩余"),
        ] {
            let mut rows = json!([
                {"phase":"active","expires_at":i64::MAX,"bindings":[{"lease_until":123}]},
                {"phase":"suspended","expires_at":86401},
                {"phase":"active","expires_at":86400},
                {"phase":"revoked","expires_at":86399}
            ]);
            subscription_dates(&mut rows, 86400, locale);
            assert_eq!(rows[0]["expires_at"], never);
            assert_eq!(rows[0]["bindings"][0]["lease_until"], 123);
            assert_eq!(rows[1]["phase"], "suspended");
            let future = rows[1]["expires_at"].as_str().unwrap();
            assert!(future.contains("1970-01-02 00:00:01 UTC") && future.contains(left));
            assert_eq!(rows[2]["phase"], "active");
            assert_eq!(rows[3]["phase"], "revoked");
            for i in [2, 3] {
                assert!(rows[i]["expires_at"].as_str().unwrap().contains(elapsed));
            }
            let mut single = json!({"phase":"suspended","expires_at":i64::MAX});
            subscription_dates(&mut single, 0, locale);
            assert_eq!(single["expires_at"], never);
        }
    }
}
