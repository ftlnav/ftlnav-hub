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
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(crate) mod admin_v2;
mod snapshot;

#[derive(Clone, Default, Deserialize, Serialize)]
struct Data {
    federation: Federation,
    accounts: Accounts,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Backup {
    pub format: u16,
    pub config: Config,
    users: Vec<subscriptions::User>,
    devices: Vec<subscriptions::Device>,
}

impl Backup {
    pub fn settings_only(config: Config) -> Self {
        Self {
            format: 1,
            config,
            users: Vec::new(),
            devices: Vec::new(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Backup,
    PolicyDefault,
    SetPolicyDefault {
        policy: policy::PolicyName,
    },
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
    UserEnable {
        id: Uuid,
        enabled: bool,
    },
    UserDelete {
        id: Uuid,
    },
    DeviceAdd {
        user: Uuid,
        name: String,
    },
    DeviceRename {
        id: Uuid,
        name: String,
    },
    DeviceEnable {
        id: Uuid,
        enabled: bool,
    },
    DeviceRevoke {
        id: Uuid,
        delete: bool,
    },
    SubList,
    Onboard {
        user: Option<Uuid>,
        user_name: Option<String>,
        device: Option<Uuid>,
        device_name: Option<String>,
        profile: ProfileEdit,
    },
    ExportSubscription {
        id: Uuid,
        url: String,
        yaml: bool,
    },
    RuleTask {
        task: crate::rule_tasks::Task,
    },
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

#[derive(Clone, Debug, Serialize)]
pub struct AuthzAttribution {
    pub authorization_id: String,
    pub user_id: String,
    pub user_name: String,
    pub device_id: String,
    pub device_name: String,
    pub subscription_id: String,
    pub pair_id: String,
    pub endpoint_id: String,
    pub generation: u64,
    pub retired: bool,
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

    pub fn backup(&self) -> Backup {
        Backup {
            format: 1,
            config: self.config.clone(),
            users: self.data.accounts.users.values().cloned().collect(),
            devices: self.data.accounts.devices.values().cloned().collect(),
        }
    }

    pub fn restore_accounts(&mut self, backup: Backup) -> Result<()> {
        ensure!(backup.format == 1, "unsupported Hub backup format");
        self.mutate(|_, data| {
            ensure!(
                data.accounts.users.is_empty()
                    && data.accounts.devices.is_empty()
                    && data.accounts.subscriptions.is_empty()
                    && data.federation.list().is_empty(),
                "backup restoration requires pristine Hub storage"
            );
            let mut mapping = BTreeMap::new();
            for user in backup.users.iter().filter(|user| !user.deleting) {
                let restored = data.accounts.add_user(&user.name)?;
                ensure!(
                    mapping.insert(user.id, restored.id).is_none(),
                    "backup contains duplicate user IDs"
                );
            }
            for device in backup.devices.into_iter().filter(|device| !device.revoked) {
                if let Some(id) = mapping.get(&device.user) {
                    let restored = data.accounts.add_device(*id, &device.name)?;
                    if device.disabled {
                        data.accounts.set_device_enabled(restored.id, false)?;
                    }
                }
            }
            for user in backup
                .users
                .into_iter()
                .filter(|user| user.disabled && !user.deleting)
            {
                data.accounts.set_user_enabled(mapping[&user.id], false)?;
            }
            Ok(())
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

    pub fn authorize_telemetry(
        &self,
        id: Uuid,
        bearer: &str,
        outpost_instance_id: &str,
        grant_id: &str,
    ) -> Result<crate::federation::TelemetryAuthScope, WireError> {
        self.data.federation.authorize_telemetry(
            self.config.hub_id,
            id,
            bearer,
            outpost_instance_id,
            grant_id,
        )
    }

    pub fn telemetry_attribution_index(
        &self,
    ) -> std::collections::BTreeMap<String, AuthzAttribution> {
        let mut index = std::collections::BTreeMap::new();
        for sub in self.data.accounts.subscriptions.values() {
            let Some(device) = self.data.accounts.devices.get(&sub.device) else {
                continue;
            };
            let Some(user) = self.data.accounts.users.get(&device.user) else {
                continue;
            };
            for binding in &sub.bindings {
                index.insert(
                    binding.id.to_string(),
                    AuthzAttribution {
                        authorization_id: binding.id.to_string(),
                        user_id: user.id.to_string(),
                        user_name: user.name.clone(),
                        device_id: device.id.to_string(),
                        device_name: device.name.clone(),
                        subscription_id: sub.id.to_string(),
                        pair_id: binding.scope.pair.to_string(),
                        endpoint_id: binding.scope.endpoint.to_string(),
                        generation: binding.generation,
                        retired: binding.retired,
                    },
                );
            }
        }
        index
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
            groups: &sub.groups,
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

    pub fn routing(&self, id: Option<Uuid>) -> Result<(policy::PolicyName, Vec<policy::Override>)> {
        let Some(id) = id else {
            return Ok((self.config.default_policy, Vec::new()));
        };
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&id)
            .context("unknown subscription")?;
        Ok((sub.policy, sub.overrides.clone()))
    }

    pub fn admin(&mut self, operation: Command) -> Result<Value> {
        match operation {
            Command::Status => Ok(json!({"service":"running", "hub_id": self.config.hub_id, "name": self.config.name,
                "origin": self.config.origin, "probe_configured":self.config.fallback_probe.is_some(), "users": self.data.accounts.users.len(),
                "devices": self.data.accounts.devices.len(), "subscriptions": self.data.accounts.subscriptions.len()})),
            Command::Backup => Ok(serde_json::to_value(self.backup())?),
            Command::PolicyDefault => Ok(json!({"default_policy":self.config.default_policy})),
            Command::SetPolicyDefault { policy } => {
                let mut config = self.config.clone();
                config.default_policy = policy;
                crate::store::private_write(self.database.root(), "instance.json", &serde_json::to_vec_pretty(&config)?)?;
                self.config = config;
                Ok(json!({"default_policy":policy}))
            },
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
            Command::UserEnable { id, enabled } => self.mutate(|_, data| Ok(serde_json::to_value(data.accounts.set_user_enabled(id, enabled)?)?)),
            Command::UserDelete { id } => self.mutate(|_, data| {
                let confirmed = data.accounts.delete_user(id, &data.federation)?;
                Ok(json!({"id":id,"deleted":confirmed,"new_authentication_revocation_confirmed":confirmed}))
            }),
            Command::DeviceAdd { user, name } => self.mutate(|_, data| Ok(serde_json::to_value(data.accounts.add_device(user, &name)?)?)),
            Command::DeviceRename { id, name } => self.mutate(|_, data| {
                let device = data.accounts.devices.get_mut(&id).context("unknown logical device")?;
                device.name = subscriptions::name(&name)?;
                Ok(serde_json::to_value(device)?)
            }),
            Command::DeviceEnable { id, enabled } => self.mutate(|_, data| Ok(serde_json::to_value(data.accounts.set_device_enabled(id, enabled)?)?)),
            Command::DeviceRevoke { id, delete } => self.mutate(|_, data| {
                let confirmed = data.accounts.revoke_device(id, &data.federation, delete)?;
                Ok(json!({"id":id,"deleted":delete && confirmed,"new_authentication_revocation_confirmed":confirmed}))
            }),
            Command::SubList => Ok(json!(self.data.accounts.subscriptions.values().map(|sub| {
                public_subscription(sub, &self.data.federation)
            }).collect::<Vec<_>>())),
            Command::RuleTask { .. } => unreachable!("rule tasks run outside the Hub transaction"),
            Command::ExportSubscription { id, url, yaml } => {
                let secret = url.strip_prefix(&self.config.origin)
                    .and_then(|part| part.strip_prefix("/s/"))
                    .context("protected link belongs to another origin")?;
                let sub = self.data.accounts.find(secret, federation::now())
                    .filter(|s| s.id == id).context("link does not match an active subscription")?;
                let count = sub.nodes(&self.data.federation, federation::now()).len();
                let ready = count > 0 && count == sub.scope.len()
                    && rules::current(self.database.root())?.is_some();
                let mut receipt = json!({"subscription_id":id,"published":count,
                    "expected":sub.scope.len(),"ready":ready});
                if yaml && ready {
                    receipt["snapshot"] = Value::String(self.profile(secret)?);
                }
                Ok(receipt)
            }
            Command::Onboard { user, user_name, device, device_name, mut profile } => self.mutate(|config, data| {
                use subscriptions::Scope;
                let selected = profile.scope.as_ref().context("select at least one endpoint")?;
                let available = data.federation.catalog().into_iter()
                    .filter(|(_,_,ep)| ep.enabled && ep.health == EndpointHealth::Ready)
                    .map(|(pair,_,ep)| Scope {pair,endpoint:ep.endpoint_id})
                    .collect::<std::collections::BTreeSet<_>>();
                ensure!(!selected.is_empty() && selected.iter().all(|s| available.contains(s))
                    && selected.iter().collect::<std::collections::BTreeSet<_>>().len()==selected.len(),
                    "select distinct, currently ready, authorized endpoints");
                let accounts=&mut data.accounts;
                // Resolve existing identities by ID only. Two concurrent submissions
                // cannot silently attach to a newly created namesake.
                let user_id=match (user,user_name) {
                    (Some(id),None) => id,
                    (None,Some(name)) => {
                        let name=subscriptions::name(&name)?;
                        ensure!(!accounts.users.values().any(|x|x.name==name),"user already exists; select it by name");
                        accounts.add_user(&name)?.id
                    }
                    _ => anyhow::bail!("choose one user"),
                };
                let device_id=match (device,device_name) {
                    (Some(id),None) => {
                        ensure!(accounts.devices.get(&id).is_some_and(|d|d.user==user_id),"device belongs to another user");
                        id
                    }
                    (None,Some(name)) => {
                        let name=subscriptions::name(&name)?;
                        ensure!(!accounts.devices.values().any(|x|x.user==user_id && x.name==name),
                            "device already exists; select it by name");
                        accounts.add_device(user_id,&name)?.id
                    }
                    _ => anyhow::bail!("choose one device"),
                };
                profile.policy=Some(profile.policy.unwrap_or(config.default_policy));
                require_group_probe(config,&profile)?;
                let (id,token)=accounts.create(&data.federation,device_id,profile)?;
                Ok(json!({"user_id":user_id,"device_id":device_id,"subscription_id":id,
                    "url":format!("{}/s/{}",config.origin,token.0)}))
            }),
            Command::SubCreate { device, mut profile } => self.mutate(|config, data| {
                profile.policy = Some(profile.policy.unwrap_or(config.default_policy));
                require_group_probe(config, &profile)?;
                let (id, token) = data.accounts.create(&data.federation, device, profile)?;
                Ok(json!({"subscription_id": id, "url": format!("{}/s/{}", config.origin, token.0)}))
            }),
            Command::SubEdit { id, profile } => self.mutate(|config, data| {
                require_group_probe(config, &profile)?;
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
        "new_authentication_revocation_confirmed":sub.revocation_confirmed(federation),
        "overrides": sub.overrides, "scope": sub.scope, "groups":sub.groups, "expires_at": sub.expires_at, "bindings": bindings})
}

fn require_group_probe(config: &Config, profile: &ProfileEdit) -> Result<()> {
    ensure!(
        config.fallback_probe.is_some()
            || profile.groups.as_ref().is_none_or(|groups| groups
                .iter()
                .all(|group| group.kind == policy::GroupKind::Select)),
        "configure a controlled HTTPS fallback probe before adding automatic groups"
    );
    Ok(())
}

fn not_found() -> WireError {
    WireError {
        status: 404,
        code: ErrorCode::NotFound,
    }
}
