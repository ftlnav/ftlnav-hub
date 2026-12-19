//! Local operator commands. These are not part of the read-only snapshot API.
use crate::{
    app::Command,
    policy::{Override, PolicyName},
    rules, service, terminal,
};
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use ftlnav_ops::{
    progress::Progress,
    terminal::{info, locale, translate},
};
use ftlnav_spec::RuleSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Subcommand, Serialize, Deserialize)]
#[serde(tag = "task", rename_all = "snake_case", deny_unknown_fields)]
pub enum Task {
    /// Inspect active rules and versions / 核对当前规则和版本
    Inspect,
    /// Page through verified MRS entries / 分页浏览已验证条目
    Browse {
        set: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Explain a domain, IP or prefix without DNS / 离线解释域名、IP 或网段
    Explain {
        target: String,
        #[arg(long, conflicts_with = "subscription")]
        policy: Option<PolicyName>,
        #[arg(long)]
        subscription: Option<Uuid>,
    },
    /// Stage five sets with a trusted manifest / 按可信清单暂存五集规则
    Stage {
        directory: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Recheck and activate the staged ID / 复核并启用候选 ID
    Activate { id: String },
    /// Recheck and restore the previous version / 复核并回退到前一版本
    Rollback {
        #[arg(long)]
        expected_id: Option<String>,
    },
}

impl Task {
    pub async fn execute(
        self,
        root: &Path,
        routing: Option<(PolicyName, Vec<Override>)>,
    ) -> Result<Value> {
        match self {
            Self::Inspect => rules::inspect(root).await,
            Self::Browse { set, offset, limit } => {
                rules::query::browse(
                    root,
                    RuleSet::parse(&set).context("unknown rule set")?,
                    offset,
                    limit,
                )
                .await
            }
            Self::Explain {
                target,
                policy,
                subscription,
            } => {
                ensure!(
                    policy.is_none() || subscription.is_none(),
                    "choose either a subscription or a policy"
                );
                let (default, overrides) = routing.context("missing routing context")?;
                rules::query::explain(root, &target, policy.unwrap_or(default), &overrides).await
            }
            Self::Stage {
                directory,
                manifest,
            } => rules::stage(root, &directory, &manifest).await,
            Self::Activate { id } => rules::activate(root, &id).await,
            Self::Rollback { expected_id } => rules::rollback(root, expected_id).await,
        }
    }
}

fn t(en: &'static str, zh: &'static str) -> &'static str {
    translate(locale(), en, zh)
}

pub(crate) async fn run(root: &Path, mut command: Command) -> Result<Value> {
    if let Command::RuleTask {
        task: Task::Stage {
            directory,
            manifest,
        },
    } = &mut command
    {
        *directory = std::path::absolute(&directory)?;
        *manifest = std::path::absolute(&manifest)?;
    }
    let (en, zh) = match &command {
        Command::RulesRefresh => (
            "Fetching and verifying pinned rule files",
            "正在获取并校验固定版本规则",
        ),
        Command::RulesImport { .. }
        | Command::RuleTask {
            task: Task::Stage { .. },
        } => ("Checking five rule files", "正在核验五份规则文件"),
        Command::RuleTask {
            task: Task::Activate { .. } | Task::Rollback { .. },
        } => (
            "Rechecking and switching rule versions",
            "正在复核并切换规则版本",
        ),
        _ => ("Reading active rules", "正在查询当前规则"),
    };
    let progress = Progress::stage(en, zh);
    let result = service::call(root, command).await;
    if result.is_ok() {
        progress.finish()
    } else {
        progress.fail()
    }
    result
}

fn task(value: Task) -> Command {
    Command::RuleTask { task: value }
}

pub(crate) async fn menu(root: &Path) -> Result<Option<Value>> {
    use terminal::{choose, confirm, input};
    let Some(choice) = choose(
        t("Rule data", "规则数据"),
        &[
            (
                "inspect",
                "Sources, versions and digests",
                "查看来源、版本和摘要",
            ),
            ("browse", "Browse installed entries", "浏览已安装规则"),
            ("explain", "Explain a routing decision", "解释路由结果"),
            ("refresh", "Refresh the built-in pin", "刷新内建固定版本"),
            ("stage", "Verify a candidate", "校验候选版本"),
            (
                "activate",
                "Activate a verified candidate",
                "启用已校验的候选",
            ),
            ("rollback", "Restore previous version", "回退到上一可用版本"),
            ("back", "Back", "返回"),
        ],
    )?
    else {
        return Ok(None);
    };
    let command = match choice {
        "inspect" => task(Task::Inspect),
        "browse" => {
            let Some(set) = choose(
                t("Rule set", "规则集"),
                &[
                    ("private-domain", "Private domains", "私有域名"),
                    ("private-ip", "Private IP ranges", "私有网段"),
                    ("cn-domain", "Mainland China domains", "中国大陆域名"),
                    ("cn-ip", "Mainland China IP ranges", "中国大陆网段"),
                    ("gfw-domain", "GFW domains", "GFW 域名"),
                ],
            )?
            else {
                return Ok(None);
            };
            let Some(offset) = input(
                t("First entry (zero-based)", "起始位置（从 0 开始）"),
                "0",
                true,
            )?
            else {
                return Ok(None);
            };
            let Some(limit) = input(t("Page size (1–100)", "每页条数（1–100）"), "10", true)?
            else {
                return Ok(None);
            };
            task(Task::Browse {
                set: set.to_owned(),
                offset: offset.parse().context("invalid offset")?,
                limit: limit.parse().context("invalid limit")?,
            })
        }
        "explain" => {
            info(t(
                "Local preview only. DNS and application traffic may change the result.",
                "仅本地预览，未解析 DNS。实际应用流量和解析结果可能改变路由。",
            ));
            let Some(target) = input(
                t("Domain, IP address or CIDR", "域名、IP 地址或 CIDR"),
                "",
                true,
            )?
            else {
                return Ok(None);
            };
            let Some(mode) = choose(
                t("Use policy", "选择策略"),
                &[
                    ("default", "Current Hub default", "当前 Hub 默认策略"),
                    (
                        "subscription",
                        "Subscription including overrides",
                        "现有订阅及其自定义规则",
                    ),
                    ("cn-whitelist-v1", "CN whitelist", "CN 白名单"),
                    ("gfw-blacklist-v1", "GFW blacklist", "GFW 黑名单"),
                    ("default-direct", "Direct by default", "默认直连"),
                    ("default-proxy", "Proxy by default", "默认代理"),
                ],
            )?
            else {
                return Ok(None);
            };
            let (policy, subscription) = match mode {
                "default" => (None, None),
                "subscription" => {
                    let Some(id) = crate::cli::pick_subscription(root).await? else {
                        return Ok(None);
                    };
                    (None, Some(id))
                }
                _ => (Some(mode.parse()?), None),
            };
            task(Task::Explain {
                target,
                policy,
                subscription,
            })
        }
        "stage" => {
            info(t(
                "Use only an independently verified private manifest.",
                "仅使用已独立核实的私有清单。",
            ));
            let Some(directory) = input(t("Candidate directory", "候选文件目录"), "", true)?
            else {
                return Ok(None);
            };
            let Some(manifest) = input(t("Trusted manifest file", "可信清单路径"), "", true)?
            else {
                return Ok(None);
            };
            task(Task::Stage {
                directory: directory.into(),
                manifest: manifest.into(),
            })
        }
        "activate" | "rollback" => {
            let value = run(root, task(Task::Inspect)).await?;
            let key = if choice == "activate" {
                "candidate"
            } else {
                "previous"
            };
            let id = value[key]["id"]
                .as_str()
                .context("no matching rule version available")?;
            info(&format!(
                "{} → {id}",
                value["active"]["id"].as_str().unwrap_or("—")
            ));
            if confirm(t("Recheck and switch versions?", "复核后切换规则版本？"))? != Some(true)
            {
                return Ok(None);
            }
            if choice == "activate" {
                task(Task::Activate { id: id.to_string() })
            } else {
                task(Task::Rollback {
                    expected_id: Some(id.to_owned()),
                })
            }
        }
        "refresh" => {
            if confirm(t(
                "Replace active rules with the built-in pin?",
                "确认用内建固定版本替换当前规则？",
            ))? != Some(true)
            {
                return Ok(None);
            }
            Command::RulesRefresh
        }
        _ => return Ok(None),
    };
    run(root, command).await.map(Some)
}
