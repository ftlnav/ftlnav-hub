//! Interactive presentation. Product commands validate and apply submitted intent.
use std::{
    env,
    io::{self, IsTerminal},
    net::SocketAddr,
    path::PathBuf,
};

use anyhow::Result;

use crate::config::InitArgs;
use terminal_ui_cliclack::{Choice, ColorLevel, Locale, PromptOutcome, PromptSession, PromptTheme};

pub(crate) fn interactive() -> bool {
    let term = env::var("TERM").ok();
    io::stdout().is_terminal()
        && terminal_ui_cliclack::interactive_capable(
            io::stdin().is_terminal(),
            io::stderr().is_terminal(),
            term.as_deref(),
        )
}

fn locale() -> Locale {
    for key in ["FTLNAV_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = env::var(key) {
            let language = value.split(['.', '@']).next().unwrap_or("");
            if let Some(locale) = Locale::parse(language) {
                return locale;
            }
        }
    }
    Locale::EnUs
}

fn session(locale: Locale) -> Result<PromptSession> {
    let color_level = if env::var_os("NO_COLOR").is_some() {
        ColorLevel::None
    } else {
        ColorLevel::Ansi16
    };
    Ok(PromptSession::new(PromptTheme {
        locale,
        color_level,
    })?)
}

fn translate(locale: Locale, english: &'static str, chinese: &'static str) -> &'static str {
    match locale {
        Locale::EnUs => english,
        Locale::ZhCn => chinese,
    }
}

fn submitted<T>(outcome: PromptOutcome<T>) -> Result<Option<T>> {
    match outcome {
        PromptOutcome::Submitted(value) => Ok(Some(value)),
        PromptOutcome::Cancelled => Ok(None),
        PromptOutcome::Error(error) => Err(error.into()),
    }
}

pub(crate) fn confirm(message: &str) -> Result<Option<bool>> {
    let mut session = session(locale())?;
    submitted(session.confirm(message, false))
}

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

pub(crate) fn wizard() -> Result<Option<InitArgs>> {
    let locale = locale();
    let mut session = session(locale)?;
    let mut read = |en, zh, default: &str, required| {
        submitted(session.input(translate(locale, en, zh), default, required))
    };

    let Some(name) = read("Hub name", "Hub 名称", "", true)? else {
        return Ok(None);
    };
    let bind = loop {
        let Some(value) = read(
            "Local listen address",
            "本地监听地址",
            "127.0.0.1:8443",
            true,
        )?
        else {
            return Ok(None);
        };
        if let Ok(bind) = value.parse::<SocketAddr>() {
            if bind.port() != 0 {
                break bind;
            }
        }
        eprintln!(
            "{}",
            translate(
                locale,
                "Enter an IP address and nonzero port.",
                "请输入 IP 地址和非零端口。"
            )
        );
    };
    let Some(origin) = read("Public HTTPS origin", "对外 HTTPS 源地址", "", true)? else {
        return Ok(None);
    };
    let Some(tls_cert) = read("TLS certificate file", "TLS 证书文件", "", true)? else {
        return Ok(None);
    };
    let Some(tls_key) = read("TLS key file", "TLS 私钥文件", "", true)? else {
        return Ok(None);
    };
    let Some(tls_ca) = read("TLS CA file (optional)", "TLS CA 文件（选填）", "", false)?
    else {
        return Ok(None);
    };
    Ok(Some(InitArgs {
        name,
        bind,
        origin,
        tls_cert: PathBuf::from(tls_cert),
        tls_key: PathBuf::from(tls_key),
        tls_ca: (!tls_ca.is_empty()).then(|| PathBuf::from(tls_ca)),
    }))
}
