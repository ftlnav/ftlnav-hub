use crate::{
    app::Command,
    config::{Config, InitArgs},
    policy::{Override, PolicyName},
    service, store,
    subscriptions::{Phase, ProfileEdit, Scope},
    terminal,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::Write,
    net::{SocketAddr, TcpListener},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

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
    json: bool,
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
    /// Manage per-device subscriptions.
    Sub {
        #[command(subcommand)]
        action: Option<SubAction>,
    },
    /// List available routing policies.
    Policy,
    /// Inspect, refresh or import the rule data.
    Rules {
        #[command(subcommand)]
        action: Option<RulesAction>,
    },
    /// Check the local configuration and certificate.
    Doctor,
    /// Run the HTTPS service in the foreground.
    Serve,
    /// Show archive replacement guidance.
    Update,
    /// Show how to uninstall this instance.
    Uninstall,
}

#[derive(Args)]
struct InitFlags {
    #[arg(long)]
    name: Option<String>,
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,
    #[arg(long)]
    origin: Option<String>,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    tls_ca: Option<PathBuf>,
    #[arg(long, default_value_t = ftlnav_spec::DEFAULT_LEASE_SECS)]
    lease_secs: u64,
    #[arg(
        long,
        help = "Optional controlled HTTPS endpoint for the client fallback group"
    )]
    fallback_probe: Option<String>,
    #[arg(long)]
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
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    Add { user: Uuid, name: String },
    Rename { id: Uuid, name: String },
}

#[derive(Args)]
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
    #[arg(long, help = "Expiration as UTC Unix seconds")]
    expires_at: Option<i64>,
}

impl From<ProfileFlags> for ProfileEdit {
    fn from(value: ProfileFlags) -> Self {
        Self {
            policy: value.policy,
            overrides: (value.clear_overrides || !value.overrides.is_empty())
                .then_some(value.overrides),
            scope: (value.clear_scope || !value.scope.is_empty()).then_some(value.scope),
            expires_at: value.expires_at,
        }
    }
}

#[derive(Subcommand)]
enum SubAction {
    List,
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
enum RulesAction {
    Status,
    Refresh,
    Import {
        directory: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
}

pub async fn run() -> Result<()> {
    let options = Options::parse();
    let structured = options.json;
    let result = execute(options).await;
    if structured {
        match result {
            Ok(Some(value)) => println!("{}", serde_json::to_string(&value)?),
            Ok(None) => {}
            Err(error) => {
                println!("{}", json!({"ok":false,"error":error.to_string()}));
                std::process::exit(1);
            }
        }
    } else if let Some(value) = result? {
        println!("{}", serde_json::to_string_pretty(&value)?);
    }
    Ok(())
}

async fn execute(options: Options) -> Result<Option<Value>> {
    let root = options.data_dir.unwrap_or_else(default_directory);
    let prompt = !options.json && terminal::interactive();
    let action = match options.action {
        Some(action) => action,
        None if prompt => match terminal::main_menu()? {
            None | Some(terminal::MenuAction::Quit) => return Ok(None),
            Some(terminal::MenuAction::Init) => return initialize(&root, None, true).await,
            Some(terminal::MenuAction::Status) => Action::Status,
            Some(terminal::MenuAction::Outpost) => Action::Outpost { action: None },
            Some(terminal::MenuAction::User) => Action::User { action: None },
            Some(terminal::MenuAction::Sub) => Action::Sub { action: None },
            Some(terminal::MenuAction::Policy) => Action::Policy,
            Some(terminal::MenuAction::Rules) => Action::Rules { action: None },
            Some(terminal::MenuAction::Doctor) => Action::Doctor,
        },
        None => Action::Status,
    };
    let value = match action {
        Action::Init(flags) => return initialize(&root, Some(flags), prompt).await,
        Action::Status if !root.join("admin.sock").exists() => {
            if root.join("instance.json").exists() {
                let config: Config = store::load_private(&root, "instance.json")?;
                json!({"service":"stopped","hub_id":config.hub_id,"name":config.name})
            } else {
                json!({"service":"uninitialized","next":"init"})
            }
        }
        Action::Status => service::call(&root, Command::Status).await?,
        Action::Doctor => {
            let config: Config = store::load_private(&root, "instance.json")?;
            config.verify_identity().await?;
            json!({"configuration":"valid","hub_id":config.hub_id,"origin":config.origin,
                "runtime":root.join("admin.sock").exists()})
        }
        Action::Policy => json!([
            "default-proxy",
            "default-direct",
            "cn-whitelist-v1",
            "gfw-blacklist-v1"
        ]),
        Action::Serve => {
            service::run(&root).await?;
            return Ok(None);
        }
        Action::Outpost { action } => outpost(&root, action.unwrap_or(OutpostAction::List)).await?,
        Action::User { action } => user(&root, action.unwrap_or(UserAction::List)).await?,
        Action::Sub { action } => subscription(&root, action.unwrap_or(SubAction::List)).await?,
        Action::Rules { action } => {
            let command = match action.unwrap_or(RulesAction::Status) {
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
            service::call(&root, command).await?
        }
        Action::Update => {
            json!({"available":false,"guidance":"Use the archive replacement instructions."})
        }
        Action::Uninstall => {
            json!({"available":false,"guidance":"Stop only this instance, then follow the uninstall instructions."})
        }
    };
    Ok(Some(value))
}

async fn outpost(root: &Path, action: OutpostAction) -> Result<Value> {
    let command = match action {
        OutpostAction::List => Command::PairList,
        OutpostAction::Invite {
            action: InviteAction::Create { output },
        } => return write_capability(root, Command::Invite, &output, "invitation").await,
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
        UserAction::Device {
            action: DeviceAction::Add { user, name },
        } => Command::DeviceAdd { user, name },
        UserAction::Device {
            action: DeviceAction::Rename { id, name },
        } => Command::DeviceRename { id, name },
    };
    service::call(root, command).await
}

async fn subscription(root: &Path, action: SubAction) -> Result<Value> {
    let command = match action {
        SubAction::List => Command::SubList,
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
            return write_capability(root, Command::SubRotateUrl { id }, &output, "url").await;
        }
        SubAction::RotateCredentials { id } => Command::SubRotateCredentials { id },
    };
    service::call(root, command).await
}

async fn initialize(root: &Path, flags: Option<InitFlags>, prompt: bool) -> Result<Option<Value>> {
    ensure!(
        !root.join("instance.json").exists(),
        "this Hub is already initialized"
    );
    let yes = flags.as_ref().is_some_and(|flags| flags.yes);
    let lease = flags
        .as_ref()
        .map_or(ftlnav_spec::DEFAULT_LEASE_SECS, |flags| flags.lease_secs);
    let fallback_probe = flags
        .as_ref()
        .and_then(|flags| flags.fallback_probe.clone());
    let draft = match flags {
        Some(flags) if flags.name.is_some() || flags.yes || !prompt => InitArgs {
            name: flags.name.context("missing --name")?,
            bind: flags.bind,
            origin: flags.origin.context("missing --origin")?,
            tls_cert: flags.tls_cert.context("missing --tls-cert")?,
            tls_key: flags.tls_key.context("missing --tls-key")?,
            tls_ca: flags.tls_ca,
        },
        _ => {
            let Some(draft) = terminal::wizard()? else {
                return Ok(None);
            };
            draft
        }
    };
    let mut config = Config::new(draft, lease)?;
    config.set_fallback_probe(fallback_probe)?;
    TcpListener::bind(config.bind).context("Hub HTTPS listener unavailable")?;
    config.verify_identity().await?;
    let preview = json!({"hub_id": config.hub_id, "name": config.name, "bind":config.bind,
        "origin":config.origin, "lease_secs":config.lease_secs});
    if !yes {
        ensure!(prompt, "noninteractive initialization requires --yes");
        println!("{}", serde_json::to_string_pretty(&preview)?);
        if terminal::confirm("Write this Hub configuration?")? != Some(true) {
            return Ok(None);
        }
    }
    store::create_directory(root)?;
    let _lock = store::service_lock(root)?;
    ensure!(
        !root.join("instance.json").exists(),
        "this Hub is already initialized"
    );
    store::private_write(root, "instance.json", &serde_json::to_vec_pretty(&config)?)?;
    Ok(Some(
        json!({"initialized":true,"configuration":preview,"next":"serve"}),
    ))
}

async fn write_capability(
    root: &Path,
    request: Command,
    path: &Path,
    field: &str,
) -> Result<Value> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .context("create a new private output file")?;
    let result = async {
        let mut value = service::call(root, request).await?;
        let object = value
            .as_object_mut()
            .context("invalid capability response")?;
        let secret = object
            .remove(field)
            .context("missing capability in protected response")?;
        let secret = secret.as_str().context("invalid capability")?;
        file.write_all(secret.as_bytes())?;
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

fn default_directory() -> PathBuf {
    if let Some(directory) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(directory).join("ftlnav-hub");
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("state")
        .join("ftlnav-hub")
}
