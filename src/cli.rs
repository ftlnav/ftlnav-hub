use crate::{
    app::{Backup, Command},
    config::{Config, DeliveryMode, InitArgs},
    policy::{GroupSpec, Override, PolicyName},
    service, store,
    subscriptions::{Phase, ProfileEdit, Scope},
    terminal,
    vault::Vault,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use ftlnav_ops::{
    certificate::Certificates,
    command::{self, BackupAction, CertificateAction, ServiceAction, Update},
    instance::{Layout, Product},
    invitation::Invitation,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::Write,
    net::{SocketAddr, TcpListener},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

mod delivery;
mod guided;

pub(crate) async fn pick_subscription(root: &Path) -> Result<Option<Uuid>> {
    guided::pick_subscription(root).await
}

#[derive(Parser)]
#[command(
    name = "ftlnav-hub",
    version,
    about = "Manage an independent FTL Nav Hub"
)]
struct Options {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    instance: Option<String>,
    #[arg(long, global = true)]
    profile: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(
        long,
        global = true,
        help = "Select en-US or zh-CN for this invocation"
    )]
    lang: Option<String>,
    #[arg(long, global = true, help = "Disable terminal animation")]
    no_animation: bool,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    /// Configure one new Hub.
    Init(InitFlags),
    /// Show instance status.
    Status,
    /// Manage Outpost relationships.
    Outpost {
        #[command(subcommand)]
        action: Option<OutpostAction>,
    },
    /// Manage users and logical devices.
    User {
        #[command(subcommand)]
        action: Option<UserAction>,
    },
    /// Quick connect an existing or new device / 接入设备或获取订阅 (TTY)
    Connect {
        #[arg(
            long,
            value_enum,
            default_value_t = delivery::ClientTarget::Clash,
            help = "Target client family: clash (FlClash/Mihomo compatible, default) or pilot (SPEC_FROZEN_NOT_IMPLEMENTED)"
        )]
        client: delivery::ClientTarget,
    },
    /// Connect a device and save a private link (TTY) / 接入设备并保存私有链接
    Onboard,
    /// Manage per-device subscriptions.
    Sub {
        #[command(subcommand)]
        action: Option<SubAction>,
    },
    /// List routing policies or manage the Hub default.
    Policy {
        #[command(subcommand)]
        action: Option<PolicyAction>,
    },
    /// Inspect, refresh or import the rule data.
    Rules {
        #[command(subcommand)]
        action: Option<RulesAction>,
    },
    /// Check the local configuration and certificate.
    Doctor,
    /// Run the HTTPS service in the foreground.
    Serve,
    /// Discover installed named and legacy instances.
    Instances,
    /// Inspect profile values and sources without applying them.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// View or set the terminal language.
    Language { lang: Option<String> },
    /// View or set the terminal side rail mode (on, off, outer-only, inner-only).
    Rail { mode: Option<String> },
    /// Manage HTTPS certificates.
    Cert {
        #[command(subcommand)]
        action: CertificateAction,
    },
    /// Manage the instance's systemd user service.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Back up or restore instance settings with a new Hub identity.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Verify and install a candidate archive for this instance.
    Update(Update),
    /// Remove the instance's managed unit and retain its state.
    Uninstall {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Inspect profile values and sources without applying them.
    Inspect {
        #[command(flatten)]
        inputs: InitFlags,
    },
}

#[derive(Args, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitFlags {
    #[arg(long)]
    pub(crate) name: Option<String>,
    #[arg(long)]
    pub(crate) bind: Option<SocketAddr>,
    #[arg(long)]
    pub(crate) origin: Option<String>,
    #[arg(long)]
    pub(crate) tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_key: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_ca: Option<PathBuf>,
    #[arg(long)]
    lease_secs: Option<u64>,
    #[arg(long)]
    pub(crate) default_policy: Option<PolicyName>,
    #[arg(
        long,
        value_enum,
        help = "Subscription URL custody mode: digest-only (legacy default) or managed (auto per-instance AEAD vault)"
    )]
    pub(crate) delivery_mode: Option<DeliveryMode>,
    #[arg(
        long,
        help = "Optional controlled HTTPS endpoint for the client fallback group"
    )]
    fallback_probe: Option<String>,
    #[arg(long)]
    #[serde(skip)]
    pub(crate) refresh_rules: bool,
    #[arg(long)]
    #[serde(skip)]
    pub(crate) install_service: bool,
    #[arg(long)]
    #[serde(skip)]
    yes: bool,
}

#[derive(Subcommand)]
enum OutpostAction {
    List,
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    Approve {
        id: Uuid,
        #[arg(long)]
        code: String,
    },
    Revoke {
        id: Uuid,
        #[arg(long)]
        disable_token_now: bool,
    },
}

#[derive(Subcommand)]
enum InviteAction {
    Create {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, help = "Write a raw token for a first-flight Outpost")]
        legacy_token_file: bool,
    },
    Cancel {
        id: Uuid,
    },
}

#[derive(Subcommand)]
enum UserAction {
    List,
    Add {
        name: String,
    },
    Rename {
        id: Uuid,
        name: String,
    },
    Disable {
        id: Uuid,
    },
    Enable {
        id: Uuid,
    },
    Delete {
        id: Uuid,
    },
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    Add { user: Uuid, name: String },
    Rename { id: Uuid, name: String },
    Disable { id: Uuid },
    Enable { id: Uuid },
    Revoke { id: Uuid },
    Delete { id: Uuid },
}

#[derive(Args, Default)]
struct ProfileFlags {
    #[arg(long)]
    policy: Option<PolicyName>,
    #[arg(long = "override")]
    overrides: Vec<Override>,
    #[arg(long, conflicts_with = "overrides")]
    clear_overrides: bool,
    #[arg(long, value_delimiter = ',')]
    scope: Vec<Scope>,
    #[arg(long, conflicts_with = "scope")]
    clear_scope: bool,
    #[arg(long = "group")]
    groups: Vec<GroupSpec>,
    #[arg(long, conflicts_with = "groups")]
    clear_groups: bool,
    #[arg(long, help = "Expiration as UTC Unix seconds")]
    expires_at: Option<i64>,
}

impl From<ProfileFlags> for ProfileEdit {
    fn from(value: ProfileFlags) -> Self {
        Self {
            policy: value.policy,
            routing_mode: None,
            group_naming_preset: None,
            overrides: (value.clear_overrides || !value.overrides.is_empty())
                .then_some(value.overrides),
            scope: (value.clear_scope || !value.scope.is_empty()).then_some(value.scope),
            groups: (value.clear_groups || !value.groups.is_empty()).then_some(value.groups),
            expires_at: value.expires_at,
        }
    }
}

#[derive(Subcommand)]
enum DeliveryModeAction {
    /// Inspect Hub default delivery mode and vault status
    Get,
    /// Explicitly change instance default or per-subscription delivery mode
    Set {
        #[arg(long, value_enum)]
        mode: DeliveryMode,
        #[arg(long)]
        subscription: Option<Uuid>,
        #[arg(
            long,
            help = "When switching instance to digest-only, purge existing managed ciphertexts"
        )]
        purge_existing: bool,
    },
}

#[derive(Subcommand)]
enum SubAction {
    List,
    /// Open the original ID prompt (TTY) / 使用原有 ID 菜单
    Legacy,
    /// Display a scannable terminal QR or save a private QR PNG / 显示终端二维码或保存 PNG
    Qr {
        /// Subscription UUID or unique device/user name (interactive picker if omitted)
        selector: Option<String>,
        #[arg(
            long,
            help = "Optional existing protected URL file (for digest-only subscriptions)"
        )]
        url_file: Option<PathBuf>,
        #[arg(long, help = "Save a private 0600 QR PNG to a new path")]
        output: Option<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value_t = delivery::ClientTarget::Clash,
            help = "Target client family: clash (FlClash/Mihomo compatible, default) or pilot (SPEC_FROZEN_NOT_IMPLEMENTED)"
        )]
        client: delivery::ClientTarget,
    },
    /// Losslessly import an existing protected URL file into Hub managed custody / 无损导入已有订阅链接
    Import {
        id: Uuid,
        #[arg(long)]
        url_file: PathBuf,
    },
    /// View or explicitly change subscription URL custody mode / 查看或切换订阅托管模式
    DeliveryMode {
        #[command(subcommand)]
        action: Option<DeliveryModeAction>,
    },
    /// Inspect delivery vault status / 查看交付保险库状态
    VaultStatus,
    /// Offline controlled forward recovery when master key is lost/corrupt (archives old vault)
    VaultRekey {
        #[arg(long)]
        confirm_rebuild: bool,
    },
    /// Export a link, YAML snapshot or QR PNG / 导出链接、YAML 快照或二维码
    Export {
        id: Uuid,
        #[arg(
            long,
            help = "Protected URL file (optional when subscription uses managed custody)"
        )]
        url_file: Option<PathBuf>,
        #[arg(long, value_enum)]
        format: delivery::Format,
        #[arg(long)]
        output: PathBuf,
    },
    Create {
        device: Uuid,
        #[command(flatten)]
        profile: ProfileFlags,
        #[arg(long)]
        output: PathBuf,
    },
    Edit {
        id: Uuid,
        #[command(flatten)]
        profile: ProfileFlags,
    },
    Pause {
        id: Uuid,
    },
    Resume {
        id: Uuid,
    },
    Revoke {
        id: Uuid,
    },
    Delete {
        id: Uuid,
    },
    RotateUrl {
        id: Uuid,
        #[arg(long)]
        output: PathBuf,
    },
    RotateCredentials {
        id: Uuid,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    List,
    Default,
    SetDefault { policy: PolicyName },
}

#[derive(Subcommand)]
enum RulesAction {
    #[command(flatten)]
    Task(crate::rule_tasks::Task),
    Status,
    Refresh,
    Import {
        directory: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
}

pub async fn run() -> Result<()> {
    use ftlnav_ops::terminal as ui;
    let options: Options = ui::parse_cli();
    let structured = options.json;
    let interactive = !structured && terminal::interactive();
    let ask = interactive
        && !matches!(
            &options.action,
            Some(
                Action::Config { .. }
                    | Action::Language { .. }
                    | Action::Rail { .. }
                    | Action::Serve
            )
        )
        && !matches!(&options.action, Some(Action::Init(flags)) if flags.yes);
    let cancellable = interactive && !matches!(&options.action, Some(Action::Serve));
    ftlnav_ops::progress::configure(structured, interactive, options.no_animation);
    let result = async {
        if !ui::initialize(options.lang.as_deref(), ask)? {
            return Ok(None);
        }
        if interactive {
            ui::intro(ui::text("FTL Nav Hub"))?;
        }
        if cancellable {
            ui::interruptible(execute(options)).await
        } else {
            execute(options).await
        }
    }
    .await;
    if structured {
        match result {
            Ok(Some(value)) => println!("{}", serde_json::to_string(&value)?),
            Ok(None) => {}
            Err(error) => {
                println!("{}", json!({"ok":false,"error":error.to_string()}));
                std::process::exit(1);
            }
        }
    } else if interactive {
        ui::human_result(result)?;
    } else if let Some(value) = result? {
        println!("{}", serde_json::to_string_pretty(&value)?);
    }
    Ok(())
}

fn init_defaults() -> Value {
    json!({"bind":"127.0.0.1:8443","default_policy":"default-proxy"})
}

async fn execute(options: Options) -> Result<Option<Value>> {
    let profile = options.profile.as_deref();
    let prompt = !options.json && terminal::interactive();
    let action = match options.action {
        Some(action) => action,
        None if prompt => match terminal::main_menu()? {
            None | Some(terminal::MenuAction::Quit) => return Ok(None),
            Some(terminal::MenuAction::Init) => Action::Init(InitFlags::default()),
            Some(terminal::MenuAction::Status) => Action::Status,
            Some(terminal::MenuAction::Connect) => Action::Connect {
                client: delivery::ClientTarget::Clash,
            },
            Some(terminal::MenuAction::Onboard) => Action::Onboard,
            Some(terminal::MenuAction::Outpost) => Action::Outpost { action: None },
            Some(terminal::MenuAction::User) => Action::User { action: None },
            Some(terminal::MenuAction::Sub) => Action::Sub { action: None },
            Some(terminal::MenuAction::Policy) => Action::Policy { action: None },
            Some(terminal::MenuAction::Rules) => Action::Rules { action: None },
            Some(terminal::MenuAction::Doctor) => Action::Doctor,
        },
        None => Action::Status,
    };
    if let Action::Language { lang } = &action {
        return ftlnav_ops::terminal::change_language(lang.as_deref(), prompt);
    }
    if let Action::Rail { mode } = &action {
        return ftlnav_ops::terminal::change_rail(mode.as_deref(), prompt);
    }
    let instance = if matches!(&action, Action::Init(flags) if !flags.yes)
        && prompt
        && options.instance.is_none()
        && options.data_dir.is_none()
    {
        let Some(instance) = terminal::input("Instance name", "default", true)? else {
            return Ok(None);
        };
        Some(instance)
    } else {
        options.instance
    };
    let layout = Layout::resolve(Product::Hub, instance.as_deref(), options.data_dir)?;
    let root = &layout.state;
    let value = match action {
        Action::Config {
            action: ConfigAction::Inspect { inputs },
        } => layout
            .profiles(profile)?
            .inspect(&inputs, &init_defaults())?,
        Action::Language { .. } | Action::Rail { .. } => {
            unreachable!("handled before resolving the instance")
        }
        Action::Init(flags) => return initialize(&layout, profile, flags, prompt).await,
        Action::Status if !root.join("admin.sock").exists() => {
            if root.join("instance.json").exists() {
                let config: Config = store::load_private(root, "instance.json")?;
                json!({"service":"stopped","hub_id":config.hub_id,"name":config.name})
            } else {
                json!({"service":"uninitialized","next":"init"})
            }
        }
        Action::Status => service::call(root, Command::Status).await?,
        Action::Doctor => {
            let config: Config = store::load_private(root, "instance.json")?;
            config.verify_identity().await?;
            let vault = Vault::open(root, config.hub_id);
            json!({"configuration":"valid","hub_id":config.hub_id,"origin":config.origin,
                "delivery_mode": config.effective_delivery_mode(),
                "vault_status": vault.status().as_str(),
                "vault_error": vault.error(),
                "runtime":root.join("admin.sock").exists()})
        }
        Action::Policy { action } => match action.unwrap_or(PolicyAction::List) {
            PolicyAction::List => json!([
                "default-proxy",
                "default-direct",
                "cn-whitelist-v1",
                "gfw-blacklist-v1"
            ]),
            PolicyAction::Default => service::call(root, Command::PolicyDefault).await?,
            PolicyAction::SetDefault { policy } => {
                service::call(
                    root,
                    Command::SetPolicyDefault {
                        policy,
                        routing_mode: None,
                        group_naming_preset: None,
                    },
                )
                .await?
            }
        },
        Action::Serve => {
            service::run(root).await?;
            return Ok(None);
        }
        Action::Outpost { action } => {
            let action = match action {
                Some(action) => action,
                None if prompt => {
                    let Some(action) = guided_outpost()? else {
                        return Ok(None);
                    };
                    action
                }
                None => OutpostAction::List,
            };
            outpost(root, action).await?
        }
        Action::User { action } => {
            let action = match action {
                Some(action) => action,
                None if prompt => {
                    let Some(action) = guided_user()? else {
                        return Ok(None);
                    };
                    action
                }
                None => UserAction::List,
            };
            user(root, action).await?
        }
        Action::Connect { client } => {
            delivery::ensure_client_supported(client)?;
            ensure!(prompt, "connect requires an interactive terminal");
            return guided::connect(root).await;
        }
        Action::Onboard => {
            ensure!(prompt, "onboard requires an interactive terminal");
            return guided::onboard(root).await;
        }
        Action::Sub { action } => {
            let action = match action {
                None if prompt => return guided::manage(root).await,
                Some(SubAction::Qr {
                    selector,
                    url_file,
                    output,
                    client,
                }) => {
                    delivery::ensure_client_supported(client)?;
                    let Some(id) =
                        guided::resolve_subscription(root, selector.as_deref(), prompt).await?
                    else {
                        return Ok(None);
                    };
                    let res =
                        delivery::qr_command(root, id, url_file.as_deref(), output.as_deref())
                            .await?;
                    return Ok(Some(res));
                }
                Some(SubAction::VaultRekey { confirm_rebuild }) => {
                    ensure!(
                        confirm_rebuild,
                        "pass --confirm-rebuild to acknowledge archiving unreadable vault files and generating a new key"
                    );
                    ensure!(
                        !root.join("admin.sock").try_exists()?,
                        "stop the Hub service before running offline vault-rekey"
                    );
                    let _lock = store::service_lock(root)?;
                    let config: Config = store::load_private(root, "instance.json")?;
                    let res = Vault::rekey_offline(root, config.hub_id)?;
                    return Ok(Some(res));
                }
                Some(SubAction::Legacy) => {
                    ensure!(prompt, "legacy menu requires an interactive terminal");
                    let Some(action) = guided_sub()? else {
                        return Ok(None);
                    };
                    action
                }
                Some(action) => action,
                None => SubAction::List,
            };
            let mut result = subscription(root, action).await?;
            if prompt {
                terminal::subscription_dates(
                    &mut result,
                    crate::federation::now(),
                    ftlnav_ops::terminal::locale(),
                );
            }
            result
        }
        Action::Rules { action } => {
            let action = match action {
                Some(value) => value,
                None if prompt => return crate::rule_tasks::menu(root).await,
                None => RulesAction::Status,
            };
            let command = match action {
                RulesAction::Task(task) => Command::RuleTask { task },
                RulesAction::Status => Command::RulesStatus,
                RulesAction::Refresh => Command::RulesRefresh,
                RulesAction::Import {
                    directory,
                    manifest,
                } => Command::RulesImport {
                    directory: directory.canonicalize()?,
                    manifest: manifest.map(std::fs::canonicalize).transpose()?,
                },
            };
            crate::rule_tasks::run(root, command).await?
        }
        Action::Instances => json!({"instances":layout.list()?}),
        Action::Cert { action } => {
            if let CertificateAction::Setup { host } = &action
                && root.join("instance.json").try_exists()?
            {
                ensure!(
                    managed_tls_name(&layout)?.as_deref() == Some(host),
                    "use the configured hostname of the managed HTTPS listener"
                );
            }
            command::certificate(&layout, profile, action, prompt.then_some(&terminal::SETUP))
                .await?
        }
        Action::Service { action } => command::service(&layout, action).await?,
        Action::Backup { action } => match action {
            BackupAction::Create { output } => backup_hub(&layout, &output).await?,
            BackupAction::Restore { input } => restore_hub(&layout, &input).await?,
        },
        Action::Update(update) => update.execute(&layout).await?,
        Action::Uninstall { yes } => command::uninstall(&layout, yes).await?,
    };
    Ok(Some(value))
}

fn guided_outpost() -> Result<Option<OutpostAction>> {
    let choice = terminal::choose(
        "Outpost",
        &[
            ("list", "List relationships", "查看关系"),
            ("invite", "Create invitation file", "创建邀请文件"),
            ("approve", "Approve comparison code", "核对配对码并批准"),
            ("revoke", "Revoke a relationship", "撤销关系"),
        ],
    )?;
    Ok(match choice {
        Some("list") => Some(OutpostAction::List),
        Some("invite") => {
            terminal::input("Private invitation output path", "", true)?.map(|output| {
                OutpostAction::Invite {
                    action: InviteAction::Create {
                        output: output.into(),
                        legacy_token_file: false,
                    },
                }
            })
        }
        Some("approve") => {
            let Some(id) = input_id("Pending pair ID")? else {
                return Ok(None);
            };
            let Some(code) = terminal::input("Comparison code from the Outpost", "", true)? else {
                return Ok(None);
            };
            Some(OutpostAction::Approve { id, code })
        }
        Some("revoke") => {
            let Some(id) = input_id("Pair ID")? else {
                return Ok(None);
            };
            (terminal::confirm("Revoke only this Outpost relationship?")? == Some(true)).then_some(
                OutpostAction::Revoke {
                    id,
                    disable_token_now: false,
                },
            )
        }
        _ => None,
    })
}

fn guided_user() -> Result<Option<UserAction>> {
    let choice = terminal::choose(
        "Users and devices",
        &[
            ("list", "List users and devices", "查看用户和设备"),
            ("add", "Add a user", "创建用户"),
            ("device", "Add a device", "创建设备"),
            ("disable", "Disable a user", "停用用户"),
            ("enable", "Enable a user", "启用用户"),
            ("delete", "Delete a user", "删除用户"),
        ],
    )?;
    Ok(match choice {
        Some("list") => Some(UserAction::List),
        Some("add") => terminal::input("User name", "", true)?.map(|name| UserAction::Add { name }),
        Some("device") => {
            let Some(user) = input_id("User ID")? else {
                return Ok(None);
            };
            terminal::input("Device name", "", true)?.map(|name| UserAction::Device {
                action: DeviceAction::Add { user, name },
            })
        }
        Some("disable") | Some("enable") | Some("delete") => {
            let Some(id) = input_id("User ID")? else {
                return Ok(None);
            };
            match choice {
                Some("disable") => Some(UserAction::Disable { id }),
                Some("enable") => Some(UserAction::Enable { id }),
                _ => (terminal::confirm("Delete this user after revocation is confirmed?")?
                    == Some(true))
                .then_some(UserAction::Delete { id }),
            }
        }
        _ => None,
    })
}

fn guided_sub() -> Result<Option<SubAction>> {
    let choice = terminal::choose(
        "Subscriptions",
        &[
            ("list", "List subscriptions", "查看订阅"),
            ("create", "Create a subscription", "创建订阅"),
            ("pause", "Pause", "暂停"),
            ("resume", "Resume", "恢复"),
            ("rotate", "Rotate download URL", "轮换下载地址"),
            ("credentials", "Rotate proxy credentials", "轮换代理凭据"),
            ("revoke", "Revoke", "撤销"),
            ("delete", "Delete", "删除"),
        ],
    )?;
    let Some(choice) = choice else {
        return Ok(None);
    };
    if choice == "list" {
        return Ok(Some(SubAction::List));
    }
    if choice == "create" {
        let Some(device) = input_id("Device ID")? else {
            return Ok(None);
        };
        let Some(output) = terminal::input("Private subscription output path", "", true)? else {
            return Ok(None);
        };
        let Some(scope) = terminal::input(
            "Grant scopes PAIR/ENDPOINT (blank includes active grants)",
            "",
            false,
        )?
        else {
            return Ok(None);
        };
        let scope = scope
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::parse)
            .collect::<Result<Vec<Scope>>>()?;
        let profile = ProfileFlags {
            scope,
            ..ProfileFlags::default()
        };
        return Ok(Some(SubAction::Create {
            device,
            profile,
            output: output.into(),
        }));
    }
    let Some(id) = input_id("Subscription ID")? else {
        return Ok(None);
    };
    Ok(match choice {
        "pause" => Some(SubAction::Pause { id }),
        "resume" => Some(SubAction::Resume { id }),
        "rotate" => {
            terminal::input("New private subscription output path", "", true)?.map(|output| {
                SubAction::RotateUrl {
                    id,
                    output: output.into(),
                }
            })
        }
        "credentials" => (terminal::confirm("Rotate this device's proxy credentials?")?
            == Some(true))
        .then_some(SubAction::RotateCredentials { id }),
        "revoke" => (terminal::confirm("Revoke this subscription?")? == Some(true))
            .then_some(SubAction::Revoke { id }),
        "delete" => (terminal::confirm("Delete this revoked subscription?")? == Some(true))
            .then_some(SubAction::Delete { id }),
        _ => None,
    })
}

fn input_id(prompt: &str) -> Result<Option<Uuid>> {
    terminal::input(prompt, "", true)?
        .map(|id| Uuid::parse_str(&id).context("invalid identifier"))
        .transpose()
}

async fn outpost(root: &Path, action: OutpostAction) -> Result<Value> {
    let command = match action {
        OutpostAction::List => Command::PairList,
        OutpostAction::Invite {
            action:
                InviteAction::Create {
                    output,
                    legacy_token_file,
                },
        } => {
            return write_capability(
                root,
                Command::Invite,
                &output,
                "invitation",
                !legacy_token_file,
            )
            .await;
        }
        OutpostAction::Invite {
            action: InviteAction::Cancel { id },
        } => Command::InviteCancel { id },
        OutpostAction::Approve { id, code } => Command::Approve { id, code },
        OutpostAction::Revoke {
            id,
            disable_token_now,
        } => Command::RevokePair {
            id,
            immediate: disable_token_now,
        },
    };
    service::call(root, command).await
}

async fn user(root: &Path, action: UserAction) -> Result<Value> {
    let command = match action {
        UserAction::List => Command::UserList,
        UserAction::Add { name } => Command::UserAdd { name },
        UserAction::Rename { id, name } => Command::UserRename { id, name },
        UserAction::Disable { id } => Command::UserEnable { id, enabled: false },
        UserAction::Enable { id } => Command::UserEnable { id, enabled: true },
        UserAction::Delete { id } => Command::UserDelete { id },
        UserAction::Device {
            action: DeviceAction::Add { user, name },
        } => Command::DeviceAdd { user, name },
        UserAction::Device {
            action: DeviceAction::Rename { id, name },
        } => Command::DeviceRename { id, name },
        UserAction::Device {
            action: DeviceAction::Disable { id },
        } => Command::DeviceEnable { id, enabled: false },
        UserAction::Device {
            action: DeviceAction::Enable { id },
        } => Command::DeviceEnable { id, enabled: true },
        UserAction::Device {
            action: DeviceAction::Revoke { id },
        } => Command::DeviceRevoke { id, delete: false },
        UserAction::Device {
            action: DeviceAction::Delete { id },
        } => Command::DeviceRevoke { id, delete: true },
    };
    service::call(root, command).await
}

async fn subscription(root: &Path, action: SubAction) -> Result<Value> {
    let command = match action {
        SubAction::List => Command::SubList,
        SubAction::Legacy | SubAction::Qr { .. } | SubAction::VaultRekey { .. } => {
            unreachable!("handled before dispatch")
        }
        SubAction::Import { id, url_file } => {
            return delivery::import_holder(root, id, &url_file).await;
        }
        SubAction::DeliveryMode { action } => match action.unwrap_or(DeliveryModeAction::Get) {
            DeliveryModeAction::Get => Command::GetDeliveryStatus,
            DeliveryModeAction::Set {
                mode,
                subscription,
                purge_existing,
            } => Command::SetDeliveryMode {
                subscription_id: subscription,
                mode,
                purge_existing,
            },
        },
        SubAction::VaultStatus => {
            if root.join("admin.sock").try_exists()? {
                Command::GetDeliveryStatus
            } else {
                let config: Config = store::load_private(root, "instance.json")?;
                let vault = Vault::open(root, config.hub_id);
                return Ok(json!({
                    "service": "stopped",
                    "default_mode": config.effective_delivery_mode(),
                    "vault_status": vault.status().as_str(),
                    "vault_error": vault.error(),
                    "delivery_schema": config.delivery_schema,
                }));
            }
        }
        SubAction::Export {
            id,
            url_file,
            format,
            output,
        } => return delivery::export(root, id, url_file.as_deref(), format, &output).await,
        SubAction::Create {
            device,
            profile,
            output,
        } => {
            return write_capability(
                root,
                Command::SubCreate {
                    device,
                    profile: profile.into(),
                },
                &output,
                "url",
                false,
            )
            .await;
        }
        SubAction::Edit { id, profile } => Command::SubEdit {
            id,
            profile: profile.into(),
        },
        SubAction::Pause { id } => Command::SubTransition {
            id,
            phase: Phase::Suspended,
        },
        SubAction::Resume { id } => Command::SubTransition {
            id,
            phase: Phase::Active,
        },
        SubAction::Revoke { id } => Command::SubTransition {
            id,
            phase: Phase::Revoked,
        },
        SubAction::Delete { id } => Command::SubTransition {
            id,
            phase: Phase::Deleted,
        },
        SubAction::RotateUrl { id, output } => {
            return write_capability(root, Command::SubRotateUrl { id }, &output, "url", false)
                .await;
        }
        SubAction::RotateCredentials { id } => Command::SubRotateCredentials { id },
    };
    service::call(root, command).await
}

async fn initialize(
    layout: &Layout,
    profile: Option<&Path>,
    input: InitFlags,
    prompt: bool,
) -> Result<Option<Value>> {
    let root = &layout.state;
    if prompt && !input.yes && root.join("instance.json").try_exists()? {
        let domain = managed_tls_name(layout)?;
        return ftlnav_ops::setup::manage(layout, profile, domain.as_deref(), &terminal::SETUP)
            .await;
    }
    ensure!(
        !root.join("instance.json").try_exists()?,
        "this Hub is already initialized"
    );
    let yes = input.yes;
    let mut install_service = input.install_service;
    let mut refresh_rules = input.refresh_rules;
    ensure!(
        yes || prompt,
        "noninteractive initialization requires --yes"
    );
    let source = layout.profiles(profile)?;
    let preview = if prompt && !yes {
        Some(source.inspect(&input, &init_defaults())?)
    } else {
        None
    };
    let mut input = source.init(input)?;
    if let Some(preview) = preview.as_ref() {
        if !terminal::wizard(&mut input, preview)? {
            return Ok(None);
        }
        if !install_service {
            let Some(value) = terminal::confirm("Install and start a systemd user service?")?
            else {
                return Ok(None);
            };
            install_service = value;
        }
        if !refresh_rules {
            let Some(value) = terminal::confirm("Fetch the verified routing datasets now?")? else {
                return Ok(None);
            };
            refresh_rules = value;
        }
    }
    let origin = input.origin.clone().context("missing --origin")?;
    let url = crate::config::https_origin(&origin)?;
    let host = url
        .host_str()
        .context("origin must include a hostname")?
        .trim_matches(['[', ']']);
    let bind = input
        .bind
        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 8443)));
    ensure!(bind.port() != 0, "HTTPS listener port must be nonzero");
    let preflight =
        ftlnav_ops::progress::Progress::stage("Checking the HTTPS listener", "检查 HTTPS 监听地址");
    TcpListener::bind(bind).context("Hub HTTPS listener unavailable")?;
    preflight.finish();
    ensure!(
        input.tls_cert.is_some() == input.tls_key.is_some(),
        "supply both the TLS certificate chain and private key"
    );
    let managed = input.tls_cert.is_none() && input.tls_key.is_none();
    let guided = if managed {
        let current = Certificates::new(layout).managed_paths();
        if prompt && !yes && !current.certificate.is_file() {
            let Some(options) =
                ftlnav_ops::setup::ask(layout, profile, host, &terminal::SETUP).await?
            else {
                return Ok(None);
            };
            Some(options)
        } else {
            None
        }
    } else {
        None
    };
    if prompt && !yes {
        if let Some(preview) = preview {
            terminal::summary(&source.review(preview, &input)?);
        }
        terminal::summary(&json!({
            "instance": layout.name, "state": root, "bind": bind, "origin": origin,
            "certificate": guided.as_ref().map(|plan| plan.method()),
            "certificate_credential": guided.as_ref().and_then(|plan| plan.credential()),
            "install_service": install_service, "refresh_rules": refresh_rules,
        }));
        if terminal::confirm("Apply this configuration and initialize this Hub?")? != Some(true) {
            return Ok(None);
        }
    }
    store::create_directory(root)?;
    let lock = store::service_lock(root)?;
    ensure!(
        !root.join("instance.json").try_exists()?,
        "this Hub was initialized while setup was open"
    );
    if managed
        && let Some(paths) = command::prepare_certificate(layout, profile, host, guided).await?
    {
        input.tls_cert = Some(paths.certificate);
        input.tls_key = Some(paths.key);
        input.tls_ca = input.tls_ca.or(paths.trust_ca);
    }
    let mut config = Config::new(
        InitArgs {
            name: input.name.unwrap_or_else(|| layout.name.clone()),
            bind,
            origin,
            tls_cert: input
                .tls_cert
                .context("use --tls-cert and --tls-key, import a certificate, or configure ACME")?,
            tls_key: input.tls_key.context("the TLS private key is required")?,
            tls_ca: input.tls_ca,
        },
        input.lease_secs.unwrap_or(ftlnav_spec::DEFAULT_LEASE_SECS),
    )?;
    config.default_policy = input.default_policy.unwrap_or_default();
    if let Some(mode) = input.delivery_mode {
        config.set_delivery_mode(mode, mode == DeliveryMode::Managed);
    }
    config.set_fallback_probe(input.fallback_probe)?;
    config.verify_identity().await?;
    let preview = json!({"hub_id":config.hub_id,"name":config.name,"bind":config.bind,"origin":config.origin,
        "lease_secs":config.lease_secs,"default_policy":config.default_policy,
        "delivery_mode":config.effective_delivery_mode()});
    establish_locked(root, &config, None)?;
    let _ = ftlnav_ops::local_admin_v2::OperationCoordinator::open(root);
    drop(lock);
    let rules = if refresh_rules {
        match crate::rules::refresh(root).await {
            Ok(rules) => json!({"status":"ready","version":rules}),
            Err(_) => json!({"status":"failed","next":"rules refresh"}),
        }
    } else {
        json!({"status":"pending","next":"rules refresh"})
    };
    let service = command::finish_setup(layout, install_service).await;
    if yes && install_service {
        ensure!(
            service.pointer("/service/active").and_then(Value::as_bool) == Some(true),
            "configuration saved, but the user service failed: {}",
            service["service"]
        );
    }
    Ok(Some(
        json!({"initialized":true,"configuration":preview,"rules":rules,
               "managed_service":install_service.then(|| &service["service"]),
               "renewal":service["renewal"],
               "service_state":if service.pointer("/service/active").and_then(Value::as_bool) == Some(true) {
                   "running"
               } else {
                   "configured"
               },
               "next":"Create an Outpost invitation with ftlnav-hub outpost invite create"}),
    ))
}

fn managed_tls_name(layout: &Layout) -> Result<Option<String>> {
    let config: Config = store::load_private(&layout.state, "instance.json")?;
    let managed = Certificates::new(layout).managed_paths();
    if config.tls_cert == managed.certificate && config.tls_key == managed.key {
        let origin = reqwest::Url::parse(&config.origin)?;
        return Ok(origin
            .host_str()
            .map(|host| host.trim_matches(['[', ']']).to_owned()));
    }
    Ok(None)
}

fn establish(layout: &Layout, config: &Config, backup: Option<Backup>) -> Result<()> {
    let root = &layout.state;
    store::create_directory(root)?;
    let _lock = store::service_lock(root)?;
    establish_locked(root, config, backup)
}

fn establish_locked(root: &Path, config: &Config, backup: Option<Backup>) -> Result<()> {
    ensure!(
        !root.join("instance.json").try_exists()?,
        "this Hub is already initialized"
    );
    let mut app = crate::app::App::open(root, config.clone())?;
    app.initialize_vault_if_managed()?;
    if let Some(backup) = backup {
        app.restore_accounts(backup)?;
    }
    store::private_write(root, "instance.json", &serde_json::to_vec_pretty(config)?)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BackupFile {
    Backup(Backup),
    Settings(Config),
}

async fn backup_hub(layout: &Layout, output: &Path) -> Result<Value> {
    let root = &layout.state;
    let backup = if root.join("admin.sock").try_exists()? {
        serde_json::from_value(service::call(root, Command::Backup).await?)?
    } else {
        let _lock = store::service_lock(root)?;
        let config = store::load_private(root, "instance.json")?;
        crate::app::App::open(root, config)?.backup()
    };
    let bytes = serde_json::to_vec(&backup)?;
    ensure!(
        bytes.len() <= 256 * 1024,
        "Hub backup exceeds the protected file size limit"
    );
    let mut file = create_output(output)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(
        json!({"backup":output,"includes":"settings_and_account_metadata","requires_fresh_federation":true}),
    )
}

async fn restore_hub(layout: &Layout, input: &Path) -> Result<Value> {
    let backup = match command::restore::<BackupFile>(layout, input)? {
        BackupFile::Backup(backup) => backup,
        BackupFile::Settings(config) => Backup::settings_only(config),
    };
    ensure!(backup.format == 1, "unsupported Hub backup format");
    let mut config = backup.config.clone();
    config.hub_id = Uuid::new_v4();
    config.verify_identity().await?;
    TcpListener::bind(config.bind).context("Hub HTTPS listener unavailable")?;
    establish(layout, &config, Some(backup))?;
    Ok(json!({"restored":true,"hub_id":config.hub_id,"requires_fresh_federation":true}))
}

fn create_output(path: &Path) -> Result<std::fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .context("create a new private output file")
}

async fn write_capability(
    root: &Path,
    request: Command,
    path: &Path,
    field: &str,
    invitation_bundle: bool,
) -> Result<Value> {
    if field == "url" {
        return delivery::save_link(root, request, path).await;
    }
    let mut file = create_output(path)?;
    let result = async {
        let mut value = service::call(root, request).await?;
        let object = value
            .as_object_mut()
            .context("invalid capability response")?;
        let secret = object
            .remove(field)
            .context("missing capability in protected response")?;
        let secret = secret.as_str().context("invalid capability")?;
        if invitation_bundle {
            let bundle = Invitation {
                format: Invitation::FORMAT,
                origin: object
                    .get("origin")
                    .and_then(Value::as_str)
                    .context("missing invitation origin")?
                    .to_owned(),
                hub_id: object
                    .get("hub_id")
                    .and_then(Value::as_str)
                    .context("missing invitation Hub ID")?
                    .to_owned(),
                token: secret.to_owned(),
            };
            serde_json::to_writer(&mut file, &bundle)?;
        } else {
            file.write_all(secret.as_bytes())?;
        }
        file.write_all(b"\n")?;
        file.sync_all()?;
        object.insert("capability_file".into(), json!(path));
        Ok(value)
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}
