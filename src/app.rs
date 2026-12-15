use crate::{
    config::Config,
    federation::{self, Federation, WireError},
    policy::{self, Profile},
    rules,
    store::Database,
    subscriptions::{self, Accounts, Phase, ProfileEdit, Subscription},
};
use anyhow::{Context, Result, ensure};
use ftlnav_spec::*;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Default, Deserialize, Serialize)]
struct Data {
    federation: Federation,
    accounts: Accounts,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    PairList,
    Invite,
    InviteCancel {
        id: Uuid,
    },
    Approve {
        id: Uuid,
        code: String,
    },
    RevokePair {
        id: Uuid,
        immediate: bool,
    },
    UserList,
    UserAdd {
        name: String,
    },
    UserRename {
        id: Uuid,
        name: String,
    },
    DeviceAdd {
        user: Uuid,
        name: String,
    },
    DeviceRename {
        id: Uuid,
        name: String,
    },
    SubList,
    SubCreate {
        device: Uuid,
        profile: ProfileEdit,
    },
    SubEdit {
        id: Uuid,
        profile: ProfileEdit,
    },
    SubTransition {
        id: Uuid,
        phase: Phase,
    },
    SubRotateUrl {
        id: Uuid,
    },
    SubRotateCredentials {
        id: Uuid,
    },
    RulesStatus,
    RulesRefresh,
    RulesImport {
        directory: PathBuf,
        manifest: Option<PathBuf>,
    },
}

pub struct App {
    config: Config,
    database: Database,
    data: Data,
}

impl App {
    pub fn open(root: &Path, config: Config) -> Result<Self> {
        let (database, data, fresh) = Database::open(root)?;
        ensure!(
            fresh,
            "Hub database watermark mismatch; restore current state before serving"
        );
        Ok(Self {
            config,
            database,
            data,
        })
    }

    fn mutate<T>(&mut self, change: impl FnOnce(&Config, &mut Data) -> Result<T>) -> Result<T> {
        let mut proposed = self.data.clone();
        let result = change(&self.config, &mut proposed)?;
        proposed
            .accounts
            .reconcile(&mut proposed.federation, self.config.lease_secs)?;
        self.database.write(&proposed)?;
        self.data = proposed;
        Ok(result)
    }

    pub fn begin(&mut self, body: PairBegin) -> Result<PairStatus> {
        self.mutate(|config, data| Ok(data.federation.begin(config.hub_id, body)?))
    }

    pub fn confirm(&mut self, id: Uuid, bearer: &str, body: PairConfirm) -> Result<PairStatus> {
        self.mutate(|config, data| Ok(data.federation.confirm(config.hub_id, id, bearer, body)?))
    }

    pub fn pair_status(&mut self, id: Uuid, bearer: &str) -> Result<PairStatus> {
        self.mutate(|config, data| Ok(data.federation.status(config.hub_id, id, bearer)?))
    }

    pub fn sync(&mut self, id: Uuid, bearer: &str, body: SyncRequest) -> Result<SyncResponse> {
        self.mutate(|config, data| Ok(data.federation.sync(config.hub_id, id, bearer, body)?))
    }

    pub fn profile(&self, secret: &str) -> Result<String> {
        let now = federation::now();
        let sub = self.data.accounts.find(secret, now).ok_or_else(not_found)?;
        let nodes = sub.nodes(&self.data.federation, now);
        if nodes.is_empty() || rules::current(self.database.root())?.is_none() {
            return Err(WireError {
                status: 503,
                code: ErrorCode::Unavailable,
            }
            .into());
        }
        let origin = Url::parse(&self.config.origin)?;
        let probe = self
            .config
            .fallback_probe
            .as_deref()
            .map(Url::parse)
            .transpose()?;
        let token = Secret(secret.into());
        policy::render(Profile {
            hub_id: self.config.hub_id,
            subscription_id: sub.id,
            origin: &origin,
            token: &token,
            policy: sub.policy,
            overrides: &sub.overrides,
            nodes: &nodes,
            fallback_probe: probe.as_ref(),
        })
    }

    pub fn rule_authorized(&self, secret: &str, name: &str) -> Result<RuleSet> {
        let now = federation::now();
        let rule = RuleSet::parse(name).ok_or_else(not_found)?;
        let sub = self.data.accounts.find(secret, now).ok_or_else(not_found)?;
        if !sub.policy.providers().contains(&rule)
            || sub.nodes(&self.data.federation, now).is_empty()
        {
            return Err(not_found().into());
        }
        Ok(rule)
    }

    pub fn admin(&mut self, operation: Command) -> Result<Value> {
        match operation {
            Command::Status => Ok(json!({"service":"running", "hub_id": self.config.hub_id, "name": self.config.name,
                "origin": self.config.origin, "users": self.data.accounts.users.len(),
                "devices": self.data.accounts.devices.len(), "subscriptions": self.data.accounts.subscriptions.len()})),
            Command::PairList => {
                let catalog = self.data.federation.catalog().into_iter().map(|(pair_id, grant, endpoint)| {
                    json!({"pair_id": pair_id, "grant_id": grant.grant_id, "endpoint": endpoint})
                }).collect::<Vec<_>>();
                Ok(json!({"pairs": self.data.federation.list(), "catalog": catalog}))
            }
            Command::Invite => self.mutate(|config, data| Ok(serde_json::to_value(data.federation.issue(config.hub_id, &config.origin)?)?)),
            Command::InviteCancel { id } => self.mutate(|_, data| { data.federation.cancel(id)?; Ok(json!({"cancelled": id})) }),
            Command::Approve { id, code } => self.mutate(|_, data| Ok(serde_json::to_value(data.federation.approve(id, &code)?)?)),
            Command::RevokePair { id, immediate } => self.mutate(|_, data| Ok(serde_json::to_value(data.federation.revoke(id, immediate)?)?)),
            Command::UserList => Ok(json!({"users": self.data.accounts.users, "devices": self.data.accounts.devices})),
            Command::UserAdd { name } => self.mutate(|_, data| Ok(serde_json::to_value(data.accounts.add_user(&name)?)?)),
            Command::UserRename { id, name } => self.mutate(|_, data| {
                let user = data.accounts.users.get_mut(&id).context("unknown user")?;
                user.name = subscriptions::name(&name)?;
                Ok(serde_json::to_value(user)?)
            }),
            Command::DeviceAdd { user, name } => self.mutate(|_, data| Ok(serde_json::to_value(data.accounts.add_device(user, &name)?)?)),
            Command::DeviceRename { id, name } => self.mutate(|_, data| {
                let device = data.accounts.devices.get_mut(&id).context("unknown logical device")?;
                device.name = subscriptions::name(&name)?;
                Ok(serde_json::to_value(device)?)
            }),
            Command::SubList => Ok(json!(self.data.accounts.subscriptions.values().map(|sub| {
                public_subscription(sub, &self.data.federation)
            }).collect::<Vec<_>>())),
            Command::SubCreate { device, profile } => self.mutate(|config, data| {
                let (id, token) = data.accounts.create(&data.federation, device, profile)?;
                Ok(json!({"subscription_id": id, "url": format!("{}/s/{}", config.origin, token.0)}))
            }),
            Command::SubEdit { id, profile } => self.mutate(|_, data| {
                let sub = data.accounts.subscriptions.get_mut(&id).context("unknown subscription")?;
                sub.edit(&data.federation, profile)?;
                Ok(public_subscription(sub, &data.federation))
            }),
            Command::SubTransition { id, phase } => self.mutate(|_, data| {
                let sub = data.accounts.subscriptions.get_mut(&id).context("unknown subscription")?;
                ensure!(phase != Phase::Deleted || sub.revocation_confirmed(&data.federation),
                    "proxy revocation is not confirmed");
                sub.transition(phase)?;
                Ok(public_subscription(sub, &data.federation))
            }),
            Command::SubRotateUrl { id } => self.mutate(|config, data| {
                let token = data.accounts.subscriptions.get_mut(&id).context("unknown subscription")?.rotate_url()?;
                Ok(json!({"subscription_id": id, "url": format!("{}/s/{}", config.origin, token.0)}))
            }),
            Command::SubRotateCredentials { id } => self.mutate(|_, data| {
                let sub = data.accounts.subscriptions.get_mut(&id).context("unknown subscription")?;
                sub.rotate_credentials()?;
                Ok(public_subscription(sub, &data.federation))
            }),
            Command::RulesStatus => Ok(json!(rules::current(self.database.root())?)),
            Command::RulesRefresh | Command::RulesImport { .. } => unreachable!("rules run outside the Hub transaction"),
        }
    }
}

fn public_subscription(sub: &Subscription, federation: &Federation) -> Value {
    let now = federation::now();
    let bindings: Vec<_> = sub.bindings.iter().map(|binding| {
        let observed = federation.applied_status(binding.scope.pair, binding.id, binding.generation);
        let active = !binding.retired && sub.phase == Phase::Active && sub.expires_at > now &&
            binding.lease_until > now && federation.desired(binding.scope.pair, binding.id)
                .is_some_and(|desired| desired.generation == binding.generation && desired.state == DesiredState::Active) &&
            federation.publication(binding.scope.pair, binding.id, now).is_some();
        json!({"scope": binding.scope, "authorization_id": binding.id,
            "generation": binding.generation, "lease_until": binding.lease_until, "retired": binding.retired,
            "publishable": active, "observation": observed})
    }).collect();
    json!({"id": sub.id, "device": sub.device, "phase": sub.phase, "policy": sub.policy,
        "overrides": sub.overrides, "scope": sub.scope, "expires_at": sub.expires_at, "bindings": bindings})
}

fn not_found() -> WireError {
    WireError {
        status: 404,
        code: ErrorCode::NotFound,
    }
}
