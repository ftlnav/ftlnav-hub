use crate::{
    config::{Config, DeliveryMode},
    federation::{self, Federation, WireError},
    policy::{self, Profile},
    rules,
    store::Database,
    subscriptions::{self, Accounts, Phase, ProfileEdit, Subscription},
    vault::{Vault, VaultStatus},
};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_spec::*;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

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
        #[serde(default)]
        routing_mode: Option<policy::RoutingMode>,
        #[serde(default)]
        group_naming_preset: Option<policy::GroupNamingPreset>,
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
    RevealSubscription {
        id: Uuid,
        #[serde(default)]
        expected_url_generation: Option<u64>,
        #[serde(default)]
        yaml: bool,
    },
    ImportSubscriptionDelivery {
        id: Uuid,
        url: String,
    },
    GetDeliveryStatus,
    SetDeliveryMode {
        #[serde(default)]
        subscription_id: Option<Uuid>,
        mode: DeliveryMode,
        #[serde(default)]
        purge_existing: bool,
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
    vault: Vault,
    pub(crate) pilot_pairing: crate::native_pairing::PilotPairingStore,
}

impl App {
    pub fn open(root: &Path, config: Config) -> Result<Self> {
        let (database, data, fresh) = Database::open::<Data>(root)?;
        ensure!(
            fresh,
            "Hub database watermark mismatch; restore current state before serving"
        );
        let mut vault = Vault::open(root, config.hub_id);
        let pilot_pairing = crate::native_pairing::PilotPairingStore::open(root)?;
        if vault.is_ready() {
            let now = federation::now();
            let _ = vault.sweep_stale(|sub_id, url_gen, digest| {
                data.accounts.subscriptions.get(&sub_id).is_some_and(|sub| {
                    sub.is_live()
                        && sub.expires_at > now
                        && sub.delivery_mode == DeliveryMode::Managed
                        && sub.url_generation == url_gen
                        && sub.digest_bytes() == digest
                })
            });
        }
        Ok(Self {
            config,
            database,
            data,
            vault,
            pilot_pairing,
        })
    }

    pub fn initialize_vault_if_managed(&mut self) -> Result<()> {
        if self.config.effective_delivery_mode() == DeliveryMode::Managed {
            self.vault.ensure_initialized()?;
            self.config.set_delivery_mode(DeliveryMode::Managed, true);
        }
        Ok(())
    }

    pub(crate) fn strict_parse_subscription_url(&self, raw_url: &str) -> Result<Zeroizing<String>> {
        ensure!(
            !raw_url.is_empty()
                && raw_url.len() <= 2048
                && !raw_url.chars().any(|c| c.is_control() || c.is_whitespace()),
            "invalid subscription URL format"
        );
        ensure!(
            !raw_url.contains('?') && !raw_url.contains('#'),
            "subscription URL must not contain query or fragment"
        );
        let prefix = format!("{}/s/", self.config.origin);
        let token = raw_url
            .strip_prefix(&prefix)
            .context("subscription URL belongs to another origin")?;
        ensure!(
            token.len() == 64
                && token
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "subscription URL token format is invalid"
        );
        Ok(Zeroizing::new(token.to_owned()))
    }

    pub(crate) fn subscription_delivery_meta(&self, sub: &Subscription, now: i64) -> DeliveryMeta {
        let enabled = self.data.accounts.device_enabled(sub.device);
        let vault_status = self.vault.status();
        let has_sealed = self
            .vault
            .has_valid_entry(sub.id, sub.url_generation, sub.digest_bytes());

        let delivery_status = if matches!(sub.phase, Phase::Revoked | Phase::Deleted) {
            "revoked"
        } else if sub.expires_at <= now {
            "expired"
        } else if sub.delivery_mode == DeliveryMode::Managed
            && vault_status == VaultStatus::Unavailable
        {
            "unavailable"
        } else if sub.delivery_mode == DeliveryMode::Managed && !has_sealed {
            "missing"
        } else if sub.delivery_mode == DeliveryMode::DigestOnly {
            "external_holder"
        } else {
            "managed"
        };

        let can_reveal = delivery_status == "managed"
            && sub.phase == Phase::Active
            && sub.expires_at > now
            && enabled
            && vault_status == VaultStatus::Ready;

        let can_import = sub.phase == Phase::Active
            && sub.expires_at > now
            && enabled
            && vault_status != VaultStatus::Unavailable
            && matches!(delivery_status, "external_holder" | "missing");

        let delivery_blocked_reason = if can_reveal {
            None
        } else if delivery_status == "revoked" {
            Some("revoked")
        } else if delivery_status == "expired" {
            Some("expired")
        } else if delivery_status == "unavailable" {
            Some("vault_unavailable")
        } else if delivery_status == "missing" {
            Some("missing_original_url")
        } else if delivery_status == "external_holder" {
            Some("external_holder")
        } else if sub.phase == Phase::Suspended {
            Some("subscription_suspended")
        } else if !enabled {
            Some("device_or_user_disabled")
        } else {
            Some("vault_unavailable")
        };

        let published_count = sub.nodes(&self.data.federation, now).len();
        let expected_count = sub.scope.len();
        let rules_ready = rules::current(self.database.root())
            .ok()
            .flatten()
            .is_some();
        let publication_status = if !sub.is_active(now) || !enabled {
            "inactive"
        } else if published_count > 0 && published_count == expected_count && rules_ready {
            "ready"
        } else {
            "pending"
        };

        DeliveryMeta {
            delivery_status,
            delivery_blocked_reason,
            can_reveal,
            can_import,
            publication_status,
            published_count,
            expected_count,
            rules_ready,
        }
    }

    pub(crate) fn reveal_managed(
        &mut self,
        id: Uuid,
        expected_url_generation: Option<u64>,
        include_yaml: bool,
    ) -> Result<RevealedDelivery> {
        let now = federation::now();
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&id)
            .context("unknown subscription")?
            .clone();
        if let Some(expected_gen) = expected_url_generation {
            ensure!(
                sub.url_generation == expected_gen,
                "revision_conflict: subscription URL generation changed"
            );
        }
        ensure!(
            !matches!(sub.phase, Phase::Revoked | Phase::Deleted),
            "forbidden: subscription is revoked"
        );
        ensure!(sub.expires_at > now, "forbidden: subscription has expired");
        ensure!(
            sub.phase == Phase::Active,
            "subscription is suspended; resume before delivery"
        );
        ensure!(
            self.data.accounts.device_enabled(sub.device),
            "logical device or user access is inactive"
        );
        ensure!(
            sub.delivery_mode == DeliveryMode::Managed,
            "subscription uses digest-only custody; supply original URL file or import first"
        );
        let token = self
            .vault
            .unseal(sub.id, sub.url_generation, sub.digest_bytes())?;
        let url = Zeroizing::new(format!("{}/s/{}", self.config.origin, *token));
        let meta = self.subscription_delivery_meta(&sub, now);
        let ready = meta.publication_status == "ready";
        let yaml = if include_yaml && ready {
            Some(Zeroizing::new(self.profile(&token)?))
        } else {
            None
        };
        Ok(RevealedDelivery {
            subscription_id: sub.id,
            url_generation: sub.url_generation,
            digest_hex: hex::encode(sub.digest_bytes()),
            url,
            yaml,
            publication_status: meta.publication_status,
            published: meta.published_count,
            expected: meta.expected_count,
            ready,
        })
    }

    pub(crate) fn verify_holder_export(
        &self,
        id: Uuid,
        raw_url: &str,
        expected_url_generation: Option<u64>,
        include_yaml: bool,
    ) -> Result<RevealedDelivery> {
        let now = federation::now();
        let token = self.strict_parse_subscription_url(raw_url)?;
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&id)
            .context("unknown subscription")?;
        if let Some(expected_gen) = expected_url_generation {
            ensure!(
                sub.url_generation == expected_gen,
                "revision_conflict: subscription URL generation changed"
            );
        }
        ensure!(
            !matches!(sub.phase, Phase::Revoked | Phase::Deleted),
            "forbidden: subscription is revoked"
        );
        ensure!(sub.expires_at > now, "forbidden: subscription has expired");
        ensure!(
            sub.phase == Phase::Active && self.data.accounts.device_enabled(sub.device),
            "link does not match an active subscription"
        );
        ensure!(
            sub.matches_token(&token),
            "link does not match this subscription"
        );
        let meta = self.subscription_delivery_meta(sub, now);
        let ready = meta.publication_status == "ready";
        let yaml = if include_yaml && ready {
            Some(Zeroizing::new(self.profile(&token)?))
        } else {
            None
        };
        Ok(RevealedDelivery {
            subscription_id: sub.id,
            url_generation: sub.url_generation,
            digest_hex: hex::encode(sub.digest_bytes()),
            url: Zeroizing::new(format!("{}/s/{}", self.config.origin, *token)),
            yaml,
            publication_status: meta.publication_status,
            published: meta.published_count,
            expected: meta.expected_count,
            ready,
        })
    }

    fn persist_config(&mut self, next: Config) -> Result<()> {
        crate::store::private_write(
            self.database.root(),
            "instance.json",
            &serde_json::to_vec_pretty(&next)?,
        )?;
        self.config = next;
        Ok(())
    }

    fn best_effort_purge_inactive_vault(&mut self) {
        if !self.vault.is_ready() {
            return;
        }
        let now = federation::now();
        let _ = self.vault.sweep_stale(|sub_id, url_gen, digest| {
            self.data
                .accounts
                .subscriptions
                .get(&sub_id)
                .is_some_and(|sub| {
                    sub.is_live()
                        && sub.expires_at > now
                        && sub.delivery_mode == DeliveryMode::Managed
                        && sub.url_generation == url_gen
                        && sub.digest_bytes() == digest
                })
        });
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
        self.best_effort_purge_inactive_vault();
        Ok(result)
    }

    fn mutate_with_vault_stage<T>(
        &mut self,
        change: impl FnOnce(
            &Config,
            &mut Data,
        ) -> Result<(
            T,
            Option<(Uuid, u64, [u8; 32], Zeroizing<String>, Option<u64>)>,
        )>,
    ) -> Result<T> {
        let mut proposed = self.data.clone();
        let (result, stage) = change(&self.config, &mut proposed)?;
        proposed
            .accounts
            .reconcile(&mut proposed.federation, self.config.lease_secs)?;
        if let Some((sub_id, new_gen, digest, ref token, _)) = stage {
            self.vault.seal_stage(sub_id, new_gen, digest, token)?;
            if self.config.delivery_schema.is_none() {
                let mut next_cfg = self.config.clone();
                next_cfg.mark_delivery_schema_active();
                if let Err(err) = self.persist_config(next_cfg) {
                    let _ = self.vault.prune_entry(sub_id, new_gen);
                    return Err(err);
                }
            }
            #[cfg(feature = "test-crash-barrier")]
            if let Ok(barrier) = std::env::var("FTLNAV_TEST_CRASH_AFTER_VAULT_STAGE")
                && !barrier.is_empty()
            {
                let _ = std::fs::write(&barrier, format!("{sub_id}:{new_gen}"));
                std::process::exit(91);
            }
        }
        if let Err(err) = self.database.write(&proposed) {
            if let Some((sub_id, new_gen, _, _, _)) = stage {
                let _ = self.vault.prune_entry(sub_id, new_gen);
            }
            return Err(err);
        }
        self.data = proposed;
        #[cfg(feature = "test-crash-barrier")]
        if let Ok(barrier) = std::env::var("FTLNAV_TEST_CRASH_AFTER_DB_COMMIT")
            && !barrier.is_empty()
        {
            let _ = std::fs::write(&barrier, b"committed");
            std::process::exit(92);
        }
        if let Some((sub_id, _, _, _, Some(old_gen))) = stage {
            let _ = self.vault.prune_entry(sub_id, old_gen);
        }
        self.best_effort_purge_inactive_vault();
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

    #[allow(clippy::type_complexity)]
    pub fn telemetry_topology_context(
        &self,
    ) -> (
        std::collections::BTreeMap<String, AuthzAttribution>,
        Vec<serde_json::Value>,
        std::collections::BTreeMap<String, (String, String, String, Option<(String, u16)>)>,
    ) {
        let attribution = self.telemetry_attribution_index();
        let known_devices: Vec<serde_json::Value> = self
            .data
            .accounts
            .devices
            .values()
            .filter(|d| !d.revoked)
            .map(|d| {
                let user_name = self
                    .data
                    .accounts
                    .users
                    .get(&d.user)
                    .map(|u| u.name.as_str())
                    .unwrap_or("");
                serde_json::json!({
                    "device_id": d.id.to_string(),
                    "device_name": d.name,
                    "user_id": d.user.to_string(),
                    "user_name": user_name,
                    "enabled": self.data.accounts.device_enabled(d.id),
                })
            })
            .collect();

        // Map pair_id -> first endpoint display name & advertise host/port from federation catalog
        let mut pair_ep_info: std::collections::BTreeMap<Uuid, (String, String, u16)> =
            std::collections::BTreeMap::new();
        for (pair_id, _grant, ep) in self.data.federation.catalog() {
            pair_ep_info.entry(pair_id).or_insert_with(|| {
                let clean_name = ep
                    .display_name
                    .trim_end_matches(" Hysteria2")
                    .trim_end_matches(" VLESS+REALITY")
                    .trim_end_matches(" VLESS")
                    .trim()
                    .to_owned();
                (clean_name, ep.advertise_host, ep.advertise_port)
            });
        }

        let mut outpost_meta = std::collections::BTreeMap::new();
        for p in self.data.federation.list() {
            let outpost_uuid = p.status.outpost_id;
            let out_str = outpost_uuid.to_string();
            let pair_str = p.status.pair_id.to_string();
            let status_str = serde_json::to_value(p.status.status)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "unknown".into());
            let (friendly_name, adv) = match pair_ep_info.get(&p.status.pair_id) {
                Some((n, host, port)) if !n.is_empty() => (n.clone(), Some((host.clone(), *port))),
                Some((_, host, port)) => (
                    format!("Outpost {}", &out_str[..8.min(out_str.len())]),
                    Some((host.clone(), *port)),
                ),
                None => (
                    format!("Outpost {}", &out_str[..8.min(out_str.len())]),
                    None,
                ),
            };
            outpost_meta.insert(out_str, (pair_str, friendly_name, status_str, adv));
        }

        (attribution, known_devices, outpost_meta)
    }

    pub fn profile_with_meta(
        &self,
        secret: &str,
    ) -> Result<(String, policy::RoutingMode, policy::GroupNamingPreset)> {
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
        let preset = sub
            .group_naming_preset
            .unwrap_or(self.config.default_group_naming_preset);
        let yaml = policy::render(Profile {
            hub_id: self.config.hub_id,
            subscription_id: sub.id,
            origin: &origin,
            token: &token,
            policy: sub.policy,
            routing_mode: sub.routing_mode,
            group_naming_preset: preset,
            overrides: &sub.overrides,
            groups: &sub.groups,
            nodes: &nodes,
            fallback_probe: probe.as_ref(),
        })?;
        Ok((yaml, sub.routing_mode, preset))
    }

    pub fn profile(&self, secret: &str) -> Result<String> {
        Ok(self.profile_with_meta(secret)?.0)
    }

    pub fn rule_authorized(&self, secret: &str, name: &str) -> Result<RuleSet> {
        let now = federation::now();
        let rule = RuleSet::parse(name).ok_or_else(not_found)?;
        let sub = self
            .data
            .accounts
            .find(secret, now)
            .or_else(|| {
                let sub_id = self
                    .pilot_pairing
                    .find_subscription_by_rule_token(secret, now)?;
                let candidate = self.data.accounts.subscriptions.get(&sub_id)?;
                if candidate.is_active(now) && self.data.accounts.device_enabled(candidate.device) {
                    Some(candidate)
                } else {
                    None
                }
            })
            .ok_or_else(not_found)?;
        if !sub.allowed_providers().contains(&rule)
            || sub.nodes(&self.data.federation, now).is_empty()
        {
            return Err(not_found().into());
        }
        Ok(rule)
    }

    pub(crate) fn subscription_pilot_scope(
        &self,
        sub_id: Uuid,
    ) -> Result<(
        Uuid,
        Uuid,
        String,
        Vec<ftlnav_spec::native_pairing::ScopeEntry>,
    )> {
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&sub_id)
            .context("unknown subscription")?;
        ensure!(
            sub.phase == Phase::Active && self.data.accounts.device_enabled(sub.device),
            "subscription or logical device must be active and enabled for Pilot pairing"
        );
        let device = self
            .data
            .accounts
            .devices
            .get(&sub.device)
            .context("unknown logical device")?;
        let user = self
            .data
            .accounts
            .users
            .get(&device.user)
            .context("unknown user")?;
        let mut entries = Vec::new();
        for b in &sub.bindings {
            if !b.retired {
                entries.push(ftlnav_spec::native_pairing::ScopeEntry {
                    pair_id: b.scope.pair,
                    grant_id: b.grant_id(),
                    endpoint_id: b.scope.endpoint,
                });
            }
        }
        if entries.is_empty() {
            for s in &sub.scope {
                if let Some((_, grant, _)) = self
                    .data
                    .federation
                    .catalog()
                    .into_iter()
                    .find(|(pair_id, _, ep)| *pair_id == s.pair && ep.endpoint_id == s.endpoint)
                {
                    entries.push(ftlnav_spec::native_pairing::ScopeEntry {
                        pair_id: s.pair,
                        grant_id: grant.grant_id,
                        endpoint_id: s.endpoint,
                    });
                }
            }
        }
        ensure!(
            !entries.is_empty(),
            "subscription must authorize at least one endpoint for Pilot pairing"
        );
        let label = format!("{} / {}", user.name, device.name);
        Ok((user.id, device.id, label, entries))
    }

    pub(crate) fn subscription_active_deadline(&self, sub_id: Uuid, now: i64) -> Option<i64> {
        let sub = self.data.accounts.subscriptions.get(&sub_id)?;
        if !sub.is_active(now) || !self.data.accounts.device_enabled(sub.device) {
            return None;
        }
        Some(sub.expires_at)
    }

    pub(crate) fn render_subscription_for_pilot(
        &self,
        sub_id: Uuid,
        rule_token: &str,
        now: i64,
    ) -> Result<crate::native_pairing::RenderedPilotConfig> {
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&sub_id)
            .context("unknown subscription")?;
        ensure!(
            sub.is_active(now) && self.data.accounts.device_enabled(sub.device),
            "subscription is not active"
        );
        let nodes = sub.nodes(&self.data.federation, now);
        ensure!(
            !nodes.is_empty() && rules::current(self.database.root())?.is_some(),
            "endpoints or rule catalog not ready"
        );
        let origin = Url::parse(&self.config.origin)?;
        let probe = self
            .config
            .fallback_probe
            .as_deref()
            .map(Url::parse)
            .transpose()?;
        let token = Secret(rule_token.to_owned());
        let preset = sub
            .group_naming_preset
            .unwrap_or(self.config.default_group_naming_preset);
        let yaml = policy::render(Profile {
            hub_id: self.config.hub_id,
            subscription_id: sub.id,
            origin: &origin,
            token: &token,
            policy: sub.policy,
            routing_mode: sub.routing_mode,
            group_naming_preset: preset,
            overrides: &sub.overrides,
            groups: &sub.groups,
            nodes: &nodes,
            fallback_probe: probe.as_ref(),
        })?;
        Ok(crate::native_pairing::RenderedPilotConfig {
            yaml,
            routing_mode: sub.routing_mode.as_str().to_string(),
            group_naming_preset: preset.as_str().to_string(),
            subscription_expires_at: sub.expires_at,
        })
    }

    pub(crate) fn hub_identity(&self) -> (Uuid, &str) {
        (self.config.hub_id, &self.config.origin)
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
                "origin": self.config.origin, "probe_configured":self.config.fallback_probe.is_some(),
                "delivery_mode": self.config.effective_delivery_mode(),
                "vault_status": self.vault.status().as_str(),
                "vault_error": self.vault.error(),
                "users": self.data.accounts.users.len(),
                "devices": self.data.accounts.devices.len(), "subscriptions": self.data.accounts.subscriptions.len()})),
            Command::Backup => Ok(serde_json::to_value(self.backup())?),
            Command::PolicyDefault => Ok(json!({
                "default_policy": self.config.default_policy,
                "default_routing_mode": self.config.default_routing_mode,
                "default_group_naming_preset": self.config.default_group_naming_preset,
            })),
            Command::SetPolicyDefault {
                policy,
                routing_mode,
                group_naming_preset,
            } => {
                let mut config = self.config.clone();
                config.default_policy = policy;
                if let Some(rm) = routing_mode {
                    config.default_routing_mode = rm;
                }
                if let Some(preset) = group_naming_preset {
                    config.default_group_naming_preset = preset;
                }
                crate::store::private_write(self.database.root(), "instance.json", &serde_json::to_vec_pretty(&config)?)?;
                self.config = config;
                Ok(json!({
                    "default_policy": self.config.default_policy,
                    "default_routing_mode": self.config.default_routing_mode,
                    "default_group_naming_preset": self.config.default_group_naming_preset,
                }))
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
                let mut row = public_subscription(sub, &self.data.federation);
                let meta = self.subscription_delivery_meta(sub, federation::now());
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("url_generation".into(), json!(sub.url_generation));
                    obj.insert("delivery_mode".into(), json!(sub.delivery_mode));
                    obj.insert("delivery_status".into(), json!(meta.delivery_status));
                    obj.insert("can_reveal".into(), json!(meta.can_reveal));
                    obj.insert("can_import".into(), json!(meta.can_import));
                    obj.insert("publication_status".into(), json!(meta.publication_status));
                    obj.insert("published".into(), json!(meta.published_count));
                    obj.insert("expected".into(), json!(meta.expected_count));
                }
                row
            }).collect::<Vec<_>>())),
            Command::RuleTask { .. } => unreachable!("rule tasks run outside the Hub transaction"),
            Command::ExportSubscription { id, url, yaml } => {
                let revealed = self.verify_holder_export(id, &url, None, yaml)?;
                let mut receipt = json!({
                    "subscription_id": revealed.subscription_id,
                    "url_generation": revealed.url_generation,
                    "published": revealed.published,
                    "expected": revealed.expected,
                    "ready": revealed.ready,
                    "publication_status": revealed.publication_status,
                });
                if let Some(snapshot) = revealed.yaml {
                    receipt["snapshot"] = Value::String(snapshot.to_string());
                }
                Ok(receipt)
            }
            Command::RevealSubscription {
                id,
                expected_url_generation,
                yaml,
            } => {
                let revealed = self.reveal_managed(id, expected_url_generation, yaml)?;
                let mut receipt = json!({
                    "subscription_id": revealed.subscription_id,
                    "url_generation": revealed.url_generation,
                    "url": &*revealed.url,
                    "published": revealed.published,
                    "expected": revealed.expected,
                    "ready": revealed.ready,
                    "publication_status": revealed.publication_status,
                });
                if let Some(snapshot) = revealed.yaml {
                    receipt["snapshot"] = Value::String(snapshot.to_string());
                }
                Ok(receipt)
            }
            Command::ImportSubscriptionDelivery { id, url } => {
                let token = self.strict_parse_subscription_url(&url)?;
                let now = federation::now();
                let (url_generation, digest) = {
                    let sub = self
                        .data
                        .accounts
                        .subscriptions
                        .get(&id)
                        .context("unknown subscription")?;
                    ensure!(
                        !matches!(sub.phase, Phase::Revoked | Phase::Deleted),
                        "cannot import a revoked or deleted subscription"
                    );
                    ensure!(sub.expires_at > now, "cannot import an expired subscription");
                    ensure!(
                        sub.phase == Phase::Active && self.data.accounts.device_enabled(sub.device),
                        "subscription, logical device, or user access must be active before importing"
                    );
                    ensure!(
                        sub.matches_token(&token),
                        "provided subscription URL does not match this subscription"
                    );
                    (sub.url_generation, sub.digest_bytes())
                };
                self.mutate_with_vault_stage(|_, data| {
                    let sub = data
                        .accounts
                        .subscriptions
                        .get_mut(&id)
                        .context("unknown subscription")?;
                    let prev_mode = sub.delivery_mode;
                    sub.delivery_mode = DeliveryMode::Managed;
                    Ok((
                        json!({
                            "subscription_id": id,
                            "url_generation": url_generation,
                            "delivery_mode_from": prev_mode,
                            "delivery_mode": DeliveryMode::Managed,
                            "delivery_status": "managed",
                            "rotates_url": false,
                        }),
                        Some((id, url_generation, digest, token, None)),
                    ))
                })
            }
            Command::GetDeliveryStatus => {
                let now = federation::now();
                let mut counts = BTreeMap::new();
                for sub in self.data.accounts.subscriptions.values() {
                    let meta = self.subscription_delivery_meta(sub, now);
                    *counts.entry(meta.delivery_status).or_insert(0usize) += 1;
                }
                Ok(json!({
                    "default_mode": self.config.effective_delivery_mode(),
                    "vault_status": self.vault.status().as_str(),
                    "vault_error": self.vault.error(),
                    "delivery_schema": self.config.delivery_schema,
                    "subscription_counts": counts,
                }))
            }
            Command::SetDeliveryMode {
                subscription_id,
                mode,
                purge_existing,
            } => {
                if let Some(id) = subscription_id {
                    ensure!(
                        !purge_existing,
                        "purge_existing is only valid for instance-level digest_only mode changes"
                    );
                    let prev_mode = self
                        .data
                        .accounts
                        .subscriptions
                        .get(&id)
                        .context("unknown subscription")?
                        .delivery_mode;
                    if mode == DeliveryMode::Managed {
                        if self.vault.status() == VaultStatus::Unavailable {
                            bail!(
                                "delivery vault is unavailable ({}); repair or rekey before enabling managed custody",
                                self.vault.error().unwrap_or("vault_unavailable")
                            );
                        }
                        self.vault.ensure_initialized()?;
                        if self.config.delivery_schema.is_none() {
                            let mut next_cfg = self.config.clone();
                            next_cfg.mark_delivery_schema_active();
                            self.persist_config(next_cfg)?;
                        }
                    }
                    self.mutate(|_, data| {
                        let sub = data
                            .accounts
                            .subscriptions
                            .get_mut(&id)
                            .context("unknown subscription")?;
                        ensure!(
                            sub.is_live() && sub.expires_at > federation::now(),
                            "subscription is terminal or expired"
                        );
                        sub.delivery_mode = mode;
                        Ok(())
                    })?;
                    if mode == DeliveryMode::DigestOnly {
                        let _ = self.vault.purge_subscription(id);
                    }
                    let sub = &self.data.accounts.subscriptions[&id];
                    let meta = self.subscription_delivery_meta(sub, federation::now());
                    Ok(json!({
                        "scope": "subscription",
                        "subscription_id": id,
                        "delivery_mode_from": prev_mode,
                        "delivery_mode": mode,
                        "delivery_status": meta.delivery_status,
                        "rotates_url": false,
                    }))
                } else {
                    ensure!(
                        !purge_existing || mode == DeliveryMode::DigestOnly,
                        "purge_existing is only valid when switching instance default to digest_only"
                    );
                    let prev_mode = self.config.effective_delivery_mode();
                    if mode == DeliveryMode::Managed {
                        self.vault.ensure_initialized()?;
                    }
                    let mut purged_count = 0usize;
                    if mode == DeliveryMode::DigestOnly && purge_existing {
                        let ids: Vec<Uuid> = self
                            .data
                            .accounts
                            .subscriptions
                            .values()
                            .filter(|s| s.delivery_mode == DeliveryMode::Managed)
                            .map(|s| s.id)
                            .collect();
                        purged_count = ids.len();
                        if !ids.is_empty() {
                            self.mutate(|_, data| {
                                for id in &ids {
                                    if let Some(sub) = data.accounts.subscriptions.get_mut(id) {
                                        sub.delivery_mode = DeliveryMode::DigestOnly;
                                    }
                                }
                                Ok(())
                            })?;
                            for id in ids {
                                let _ = self.vault.purge_subscription(id);
                            }
                        }
                    }
                    let any_managed = self
                        .data
                        .accounts
                        .subscriptions
                        .values()
                        .any(|s| s.delivery_mode == DeliveryMode::Managed);
                    let vault_active =
                        self.vault.status() != VaultStatus::NotInitialized || any_managed;
                    let mut next_cfg = self.config.clone();
                    next_cfg.set_delivery_mode(mode, vault_active);
                    self.persist_config(next_cfg)?;
                    Ok(json!({
                        "scope": "instance",
                        "delivery_mode_from": prev_mode,
                        "delivery_mode": self.config.effective_delivery_mode(),
                        "vault_status": self.vault.status().as_str(),
                        "purged_subscriptions": purged_count,
                        "rotates_url": false,
                    }))
                }
            }
            Command::Onboard { user, user_name, device, device_name, mut profile } => self.mutate_with_vault_stage(|config, data| {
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
                if profile.routing_mode.is_none() {
                    profile.routing_mode = Some(config.default_routing_mode);
                }
                require_group_probe(config,&profile)?;
                let mode = config.effective_delivery_mode();
                let (id,token)=accounts.create_with_mode(&data.federation,device_id,profile,mode)?;
                let sub = &accounts.subscriptions[&id];
                let stage = (mode == DeliveryMode::Managed).then(|| {
                    (id, sub.url_generation, sub.digest_bytes(), Zeroizing::new(token.0.clone()), None)
                });
                Ok((json!({"user_id":user_id,"device_id":device_id,"subscription_id":id,
                    "url_generation": sub.url_generation, "delivery_mode": mode,
                    "url":format!("{}/s/{}",config.origin,token.0)}), stage))
            }),
            Command::SubCreate { device, mut profile } => self.mutate_with_vault_stage(|config, data| {
                profile.policy = Some(profile.policy.unwrap_or(config.default_policy));
                if profile.routing_mode.is_none() {
                    profile.routing_mode = Some(config.default_routing_mode);
                }
                require_group_probe(config, &profile)?;
                let mode = config.effective_delivery_mode();
                let (id, token) = data.accounts.create_with_mode(&data.federation, device, profile, mode)?;
                let sub = &data.accounts.subscriptions[&id];
                let stage = (mode == DeliveryMode::Managed).then(|| {
                    (id, sub.url_generation, sub.digest_bytes(), Zeroizing::new(token.0.clone()), None)
                });
                Ok((json!({"subscription_id": id, "url_generation": sub.url_generation, "delivery_mode": mode,
                    "url": format!("{}/s/{}", config.origin, token.0)}), stage))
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
            Command::SubRotateUrl { id } => self.mutate_with_vault_stage(|config, data| {
                let sub = data.accounts.subscriptions.get_mut(&id).context("unknown subscription")?;
                let old_gen = sub.url_generation;
                let mode = sub.delivery_mode;
                let token = sub.rotate_url()?;
                let new_gen = sub.url_generation;
                let digest = sub.digest_bytes();
                let stage = (mode == DeliveryMode::Managed).then(|| {
                    (id, new_gen, digest, Zeroizing::new(token.0.clone()), Some(old_gen))
                });
                Ok((json!({"subscription_id": id, "url_generation": new_gen, "delivery_mode": mode,
                    "url": format!("{}/s/{}", config.origin, token.0)}), stage))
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
        "routing_mode": sub.routing_mode, "group_naming_preset": sub.group_naming_preset,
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

pub(crate) struct DeliveryMeta {
    pub delivery_status: &'static str,
    pub delivery_blocked_reason: Option<&'static str>,
    pub can_reveal: bool,
    pub can_import: bool,
    pub publication_status: &'static str,
    pub published_count: usize,
    pub expected_count: usize,
    pub rules_ready: bool,
}

pub(crate) struct RevealedDelivery {
    pub subscription_id: Uuid,
    pub url_generation: u64,
    pub digest_hex: String,
    pub url: Zeroizing<String>,
    pub yaml: Option<Zeroizing<String>>,
    pub publication_status: &'static str,
    pub published: usize,
    pub expected: usize,
    pub ready: bool,
}

fn not_found() -> WireError {
    WireError {
        status: 404,
        code: ErrorCode::NotFound,
    }
}
