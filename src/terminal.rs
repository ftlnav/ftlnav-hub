//! Interactive presentation. Product commands validate and apply submitted intent.
use anyhow::Result;

use crate::cli::InitFlags;
use terminal_ui_cliclack::Choice;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuAction {
    Init,
    Status,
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
        (MenuAction::Status, "Status", "查看状态"),
        (MenuAction::Init, "Set up Hub", "初始化 Hub"),
        (MenuAction::Outpost, "Outpost pairings", "Outpost 配对"),
        (MenuAction::User, "Users and devices", "用户和设备"),
        (MenuAction::Sub, "Subscriptions", "订阅"),
        (MenuAction::Policy, "Routing policies", "路由策略"),
        (MenuAction::Rules, "Rule providers", "规则集"),
        (MenuAction::Doctor, "Diagnostics", "运行诊断"),
        (MenuAction::Quit, "Quit", "退出"),
    ];
    let choices = actions.map(|(id, en, zh)| Choice::new(id, translate(locale, en, zh), ""));
    Ok(
        submitted(prompt.select("FTL Nav Hub", &choices, &MenuAction::Status))?
            .filter(|choice| *choice != MenuAction::Quit),
    )
}

pub(crate) use ftlnav_ops::terminal::choose;
use ftlnav_ops::terminal::{Field, locale, preview_field, read, session, submitted, translate};
pub(crate) use ftlnav_ops::terminal::{confirm, input, interactive, summary};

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
    Ok(true)
}
