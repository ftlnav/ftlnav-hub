//! Interactive presentation. Product commands validate and apply submitted intent.
use std::{
    env,
    io::{self, IsTerminal},
    net::SocketAddr,
    path::PathBuf,
};

use anyhow::Result;

use crate::cli::InitFlags;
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

pub(crate) fn choose(
    title: &str,
    tasks: &[(&'static str, &'static str, &'static str)],
) -> Result<Option<&'static str>> {
    let Some(first) = tasks.first() else {
        return Ok(None);
    };
    let locale = locale();
    let choices = tasks
        .iter()
        .map(|(id, en, zh)| Choice::new(*id, translate(locale, en, zh), ""))
        .collect::<Vec<_>>();
    submitted(session(locale)?.select(title, &choices, &first.0))
}

pub(crate) fn input(label: &str, initial: &str, required: bool) -> Result<Option<String>> {
    submitted(session(locale())?.input(label, initial, required))
}

pub(crate) fn summary(value: &serde_json::Value) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value {
                    Value::String(text) => println!("{key}  {text}"),
                    Value::Bool(_) | Value::Number(_) => println!("{key}  {value}"),
                    Value::Array(_) | Value::Object(_) => {
                        println!("{key}");
                        summary(value);
                    }
                    Value::Null => {}
                }
            }
        }
        Value::Array(rows) => {
            for entry in rows {
                summary(entry);
            }
        }
        Value::String(value) => println!("{value}"),
        _ => {}
    }
}

pub(crate) fn wizard(input: &mut InitFlags) -> Result<bool> {
    let locale = locale();
    let mut session = session(locale)?;
    let mut read = |en, zh, default: &str, required| {
        submitted(session.input(translate(locale, en, zh), default, required))
    };
    if input.name.is_none() {
        let Some(value) = read("Hub name", "Hub 名称", "", true)? else {
            return Ok(false);
        };
        input.name = Some(value);
    }
    if input.bind.is_none() {
        loop {
            let Some(value) = read(
                "Local listen address",
                "本地监听地址",
                "127.0.0.1:8443",
                true,
            )?
            else {
                return Ok(false);
            };
            if let Ok(bind) = value.parse::<SocketAddr>()
                && bind.port() != 0
            {
                input.bind = Some(bind);
                break;
            }
            eprintln!(
                "{}",
                translate(
                    locale,
                    "Enter an address and nonzero port.",
                    "请输入地址和非零端口。"
                )
            );
        }
    }
    if input.origin.is_none() {
        let Some(value) = read("Public HTTPS origin", "对外 HTTPS 源地址", "", true)? else {
            return Ok(false);
        };
        input.origin = Some(value);
    }
    if input.tls_cert.is_none() {
        let Some(value) = read(
            "Fullchain path (blank uses managed TLS)",
            "完整证书链路径（留空使用受管证书）",
            "",
            false,
        )?
        else {
            return Ok(false);
        };
        input.tls_cert = (!value.is_empty()).then(|| PathBuf::from(value));
    }
    if input.tls_cert.is_some() && input.tls_key.is_none() {
        let Some(value) = read("TLS private key path", "TLS 私钥路径", "", true)? else {
            return Ok(false);
        };
        input.tls_key = Some(PathBuf::from(value));
    }
    if input.tls_cert.is_some() && input.tls_ca.is_none() {
        let Some(value) = read(
            "Optional private CA bundle",
            "私有 CA 证书链（选填）",
            "",
            false,
        )?
        else {
            return Ok(false);
        };
        input.tls_ca = (!value.is_empty()).then(|| PathBuf::from(value));
    }
    if input.default_policy.is_none() {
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
            "Default routing policy",
            &policies,
            &PolicyName::DefaultProxy,
        ))?
        else {
            return Ok(false);
        };
        input.default_policy = Some(value);
    }
    Ok(true)
}
