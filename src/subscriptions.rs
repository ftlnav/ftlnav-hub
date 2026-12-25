//! Hub-owned users, logical devices, and proxy authorization intents.
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use anyhow::{Context, Result, bail, ensure};
use ftlnav_spec::{
    AppliedState, DEFAULT_LEASE_SECS, DesiredAuthorization, DesiredState, Grant, PairState, Secret,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    config::DeliveryMode,
    federation::{Federation, new_token, now, token_digest},
    policy::{
        GroupNamingPreset, GroupSpec, Node, Override, PolicyName, RoutingMode, normalize_overrides,
        validate_groups,
    },
};

#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub deleting: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub user: Uuid,
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub pair: Uuid,
    pub endpoint: Uuid,
}

impl FromStr for Scope {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (pair, endpoint) = value
            .split_once('/')
            .context("scope must be PAIR_UUID/ENDPOINT_UUID")?;
        let scope = Self {
            pair: pair.parse().context("invalid scope pair UUID")?,
            endpoint: endpoint.parse().context("invalid scope endpoint UUID")?,
        };
        ensure!(
            !scope.pair.is_nil() && !scope.endpoint.is_nil(),
            "scope IDs must be nonzero"
        );
        Ok(scope)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEdit {
    pub policy: Option<PolicyName>,
    #[serde(default)]
    pub routing_mode: Option<RoutingMode>,
    #[serde(default)]
    pub group_naming_preset: Option<GroupNamingPreset>,
    pub overrides: Option<Vec<Override>>,
    pub scope: Option<Vec<Scope>>,
    pub groups: Option<Vec<GroupSpec>>,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Active,
    Suspended,
    Revoked,
    Deleted,
}

impl Phase {
    fn live(self) -> bool {
        matches!(self, Self::Active | Self::Suspended)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Binding {
    pub scope: Scope,
    pub id: Uuid,
    pub generation: u64,
    pub lease_until: i64,
    pub retired: bool,
    grant: Uuid,
}

impl Binding {
    pub fn grant_id(&self) -> Uuid {
        self.grant
    }
}

fn default_url_generation() -> u64 {
    1
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: Uuid,
    pub device: Uuid,
    pub policy: PolicyName,
    #[serde(default = "RoutingMode::legacy_default")]
    pub routing_mode: RoutingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_naming_preset: Option<GroupNamingPreset>,
    pub overrides: Vec<Override>,
    #[serde(default)]
    pub groups: Vec<GroupSpec>,
    pub scope: Vec<Scope>,
    pub expires_at: i64,
    pub phase: Phase,
    pub bindings: Vec<Binding>,
    #[serde(default = "default_url_generation")]
    pub url_generation: u64,
    #[serde(default)]
    pub delivery_mode: DeliveryMode,
    digest: [u8; 32],
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Accounts {
    pub users: BTreeMap<Uuid, User>,
    pub devices: BTreeMap<Uuid, Device>,
    pub subscriptions: BTreeMap<Uuid, Subscription>,
}

pub fn name(value: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.is_empty() && value.chars().count() <= 128 && !value.chars().any(char::is_control),
        "name must contain 1 to 128 characters and no control characters"
    );
    Ok(value.to_owned())
}

impl Accounts {
    pub fn revision_fingerprint(&self) -> serde_json::Value {
        let subscriptions: Vec<_> = self
            .subscriptions
            .iter()
            .map(|(id, sub)| {
                let bindings: Vec<_> = sub
                    .bindings
                    .iter()
                    .map(|b| (&b.scope, b.id, b.generation, b.retired, b.grant))
                    .collect();
                serde_json::json!({
                    "id": id,
                    "device": sub.device,
                    "policy": sub.policy,
                    "routing_mode": sub.routing_mode,
                    "group_naming_preset": sub.group_naming_preset,
                    "overrides": sub.overrides,
                    "groups": sub.groups,
                    "scope": sub.scope,
                    "expires_at": sub.expires_at,
                    "phase": sub.phase,
                    "url_generation": sub.url_generation,
                    "delivery_mode": sub.delivery_mode,
                    "digest": hex::encode(sub.digest),
                    "bindings": bindings,
                })
            })
            .collect();
        serde_json::json!({
            "users": self.users,
            "devices": self.devices,
            "subscriptions": subscriptions,
        })
    }

    pub fn add_user(&mut self, value: &str) -> Result<User> {
        let user = User {
            id: Uuid::new_v4(),
            name: name(value)?,
            disabled: false,
            deleting: false,
        };
        self.users.insert(user.id, user.clone());
        Ok(user)
    }

    pub fn add_device(&mut self, user: Uuid, value: &str) -> Result<Device> {
        let owner = self.users.get(&user).context("unknown user")?;
        ensure!(
            !owner.disabled && !owner.deleting,
            "user access is inactive"
        );
        let device = Device {
            id: Uuid::new_v4(),
            user,
            name: name(value)?,
            disabled: false,
            revoked: false,
        };
        self.devices.insert(device.id, device.clone());
        Ok(device)
    }

    #[cfg(test)]
    pub fn create(
        &mut self,
        federation: &Federation,
        device: Uuid,
        edit: ProfileEdit,
    ) -> Result<(Uuid, Secret)> {
        self.create_with_mode(federation, device, edit, DeliveryMode::DigestOnly)
    }

    pub fn create_with_mode(
        &mut self,
        federation: &Federation,
        device: Uuid,
        edit: ProfileEdit,
        delivery_mode: DeliveryMode,
    ) -> Result<(Uuid, Secret)> {
        ensure!(
            self.device_enabled(device),
            "logical device or user access is inactive"
        );
        ensure!(
            !self
                .subscriptions
                .values()
                .any(|sub| sub.device == device && sub.phase.live() && sub.expires_at > now()),
            "logical device already has a live subscription"
        );
        let id = Uuid::new_v4();
        let token = new_token()?;
        let digest = token_digest(&token.0).context("token generation failed")?;
        let mut sub = Subscription {
            id,
            device,
            policy: PolicyName::default(),
            routing_mode: RoutingMode::ClientManaged,
            group_naming_preset: None,
            overrides: Vec::new(),
            groups: Vec::new(),
            scope: Vec::new(),
            expires_at: i64::MAX,
            phase: Phase::Active,
            bindings: Vec::new(),
            url_generation: 1,
            delivery_mode,
            digest,
        };
        if edit.scope.is_none() {
            sub.scope = active_catalog(federation).into_keys().collect();
        }
        sub.edit(federation, edit)?;
        self.subscriptions.insert(id, sub);
        Ok((id, token))
    }

    pub fn find(&self, secret: &str, instant: i64) -> Option<&Subscription> {
        let wanted = token_digest(secret)?;
        let mut matched = None;
        // Scan the whole table so a successful match does not reveal its position.
        for sub in self.subscriptions.values() {
            let digest_match = bool::from(sub.digest.ct_eq(&wanted));
            if digest_match && sub.is_active(instant) && self.device_enabled(sub.device) {
                matched = Some(sub);
            }
        }
        matched
    }

    pub fn device_enabled(&self, id: Uuid) -> bool {
        self.devices.get(&id).is_some_and(|device| {
            !device.disabled
                && !device.revoked
                && self
                    .users
                    .get(&device.user)
                    .is_some_and(|owner| !owner.disabled && !owner.deleting)
        })
    }

    pub fn set_user_enabled(&mut self, id: Uuid, enabled: bool) -> Result<User> {
        let user = self.users.get_mut(&id).context("unknown user")?;
        ensure!(!enabled || !user.deleting, "user deletion is in progress");
        user.disabled = !enabled;
        Ok(user.clone())
    }

    pub fn set_device_enabled(&mut self, id: Uuid, enabled: bool) -> Result<Device> {
        let device = self
            .devices
            .get_mut(&id)
            .context("unknown logical device")?;
        ensure!(
            !enabled || !device.revoked,
            "device has been permanently revoked"
        );
        device.disabled = !enabled;
        Ok(device.clone())
    }

    pub fn revoke_device(
        &mut self,
        id: Uuid,
        federation: &Federation,
        delete: bool,
    ) -> Result<bool> {
        let device = self
            .devices
            .get_mut(&id)
            .context("unknown logical device")?;
        device.disabled = true;
        device.revoked = true;
        let confirmed = self.revoke_memberships(&BTreeSet::from([id]), federation);
        if delete && confirmed {
            self.devices.remove(&id);
        }
        Ok(confirmed)
    }

    pub fn delete_user(&mut self, id: Uuid, federation: &Federation) -> Result<bool> {
        let user = self.users.get_mut(&id).context("unknown user")?;
        user.disabled = true;
        user.deleting = true;
        let devices = self
            .devices
            .values()
            .filter(|device| device.user == id)
            .map(|device| device.id)
            .collect::<BTreeSet<_>>();
        let confirmed = self.revoke_memberships(&devices, federation);
        if confirmed {
            self.devices.retain(|device, _| !devices.contains(device));
            self.users.remove(&id);
        }
        Ok(confirmed)
    }

    fn revoke_memberships(&mut self, devices: &BTreeSet<Uuid>, federation: &Federation) -> bool {
        let mut confirmed = true;
        for sub in self
            .subscriptions
            .values_mut()
            .filter(|sub| devices.contains(&sub.device))
        {
            if sub.phase.live() {
                sub.phase = Phase::Revoked;
            }
            confirmed &= sub.revocation_confirmed(federation);
        }
        confirmed
    }

    pub fn reconcile(&mut self, federation: &mut Federation, lease_secs: u64) -> Result<()> {
        ensure!(
            (1..=DEFAULT_LEASE_SECS).contains(&lease_secs),
            "invalid authorization lease duration"
        );
        let instant = now();
        let enabled = self
            .devices
            .keys()
            .copied()
            .filter(|id| self.device_enabled(*id))
            .collect::<BTreeSet<_>>();
        let catalog = active_catalog(federation);
        let pairs: BTreeMap<_, _> = federation
            .list()
            .into_iter()
            .filter_map(|view| {
                let grant = view.grant?;
                Some((view.status.pair_id, (view.status.status, grant)))
            })
            .collect();
        let mut quotas = ActiveQuota::default();
        let mut reserved = BTreeSet::new();
        let mut changes: BTreeMap<Uuid, Vec<DesiredAuthorization>> = BTreeMap::new();

        // Reserve carry-over capacity before allocating new slots or resuming suspended grants.
        for sub in self
            .subscriptions
            .values()
            .filter(|sub| sub.is_active(instant) && enabled.contains(&sub.device))
        {
            for binding in sub.bindings.iter().filter(|binding| !binding.retired) {
                let Some(grant) = catalog.get(&binding.scope) else {
                    continue;
                };
                let prior = federation.desired(binding.scope.pair, binding.id);
                if sub.scope.contains(&binding.scope)
                    && binding.grant == grant.grant_id
                    && prior.is_some_and(|entry| entry.state == DesiredState::Active)
                    && quotas.reserve(binding.scope.pair, grant.max_authorizations)
                {
                    reserved.insert(binding.id);
                }
            }
        }

        for sub in self.subscriptions.values_mut() {
            if sub.phase.live() && sub.expires_at <= instant {
                sub.phase = Phase::Revoked;
            }

            let active = sub.is_active(instant) && enabled.contains(&sub.device);
            for binding in &mut sub.bindings {
                let pair_id = binding.scope.pair;
                let Some((pair_state, grant)) = pairs.get(&pair_id) else {
                    continue;
                };
                let prior = federation.desired(pair_id, binding.id);
                if matches!(
                    pair_state,
                    PairState::Revoked | PairState::Cancelled | PairState::Expired
                ) || binding.grant != grant.grant_id
                    || prior.is_some_and(|entry| entry.state == DesiredState::Revoked)
                    || !grant.allowed_endpoint_ids.contains(&binding.scope.endpoint)
                    || !sub.phase.live()
                    || !sub.scope.contains(&binding.scope)
                {
                    binding.retired = true;
                }
                if *pair_state != PairState::Active {
                    continue;
                }
                // Omitting an ID asks Federation to retain it as a revocation tombstone.
                let snapshot = changes.entry(pair_id).or_default();
                if binding.retired {
                    if let Some(previous) = prior {
                        binding.generation = previous.generation;
                    }
                    continue;
                }
                // Temporary endpoint absence stops publication without retiring this binding.
                let bound = if active {
                    catalog.get(&binding.scope).filter(|available| {
                        reserved.remove(&binding.id)
                            || quotas.reserve(pair_id, available.max_authorizations)
                    })
                } else {
                    None
                };
                let state = if bound.is_some() {
                    DesiredState::Active
                } else {
                    DesiredState::Suspended
                };

                if let Some(grant) = bound {
                    if let Some(previous) = prior
                        && previous.state == DesiredState::Suspended
                        && binding.generation <= previous.generation
                    {
                        binding.generation = next_generation(previous.generation)?;
                    }
                    binding.renew(instant, lease_secs, sub.expires_at, grant.expires_at);
                } else if prior.is_none() {
                    // A pending scope with no previous authorization has nothing to suspend.
                    continue;
                }
                snapshot.push(binding.desired(state));
            }

            if active {
                for scope in &sub.scope {
                    let Some(grant) = catalog.get(scope) else {
                        continue;
                    };
                    if sub
                        .bindings
                        .iter()
                        .any(|binding| binding.scope == *scope && !binding.retired)
                        || !quotas.reserve(scope.pair, grant.max_authorizations)
                    {
                        continue;
                    }
                    let mut binding = Binding {
                        scope: *scope,
                        id: Uuid::new_v4(),
                        generation: 1,
                        lease_until: 0,
                        retired: false,
                        grant: grant.grant_id,
                    };
                    binding.renew(instant, lease_secs, sub.expires_at, grant.expires_at);
                    changes
                        .entry(scope.pair)
                        .or_default()
                        .push(binding.desired(DesiredState::Active));
                    sub.bindings.push(binding);
                }
            }
        }

        for (pair, mut proposed) in changes {
            proposed.sort_unstable_by_key(|entry| entry.authz_id);
            let existing: Vec<_> = federation
                .authorizations(pair)
                .into_iter()
                .filter(|entry| entry.state != DesiredState::Revoked)
                .collect();
            if proposed != existing {
                federation.put_desired(pair, proposed)?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct ActiveQuota(BTreeMap<Uuid, u32>);

impl ActiveQuota {
    fn reserve(&mut self, pair: Uuid, max: u32) -> bool {
        let live = self.0.entry(pair).or_default();
        if *live >= max {
            return false;
        }
        *live += 1;
        true
    }
}

fn active_catalog(federation: &Federation) -> BTreeMap<Scope, Grant> {
    federation
        .catalog()
        .into_iter()
        .map(|(pair, grant, endpoint)| {
            (
                Scope {
                    pair,
                    endpoint: endpoint.endpoint_id,
                },
                grant,
            )
        })
        .collect()
}

fn next_generation(generation: u64) -> Result<u64> {
    generation
        .checked_add(1)
        .context("credential generation exhausted")
}

impl Binding {
    fn renew(&mut self, instant: i64, lease_secs: u64, subscription: i64, grant: i64) {
        let limit = subscription.min(grant);
        let renew_after = instant.saturating_add((lease_secs / 2) as i64);
        if self.lease_until <= renew_after
            || self.lease_until > limit
            || self.lease_until > instant.saturating_add(lease_secs as i64)
        {
            self.lease_until = instant.saturating_add(lease_secs as i64).min(limit);
        }
    }

    fn desired(&self, state: DesiredState) -> DesiredAuthorization {
        DesiredAuthorization {
            authz_id: self.id,
            grant_id: self.grant,
            endpoint_id: self.scope.endpoint,
            state,
            generation: self.generation,
            expires_at: self.lease_until,
        }
    }
}

impl Subscription {
    pub fn allowed_providers(&self) -> Vec<ftlnav_spec::RuleSet> {
        if self.routing_mode == RoutingMode::ClientManaged {
            vec![
                ftlnav_spec::RuleSet::PrivateDomain,
                ftlnav_spec::RuleSet::PrivateIp,
                ftlnav_spec::RuleSet::GfwDomain,
                ftlnav_spec::RuleSet::CnDomain,
                ftlnav_spec::RuleSet::CnIp,
            ]
        } else {
            self.policy.providers()
        }
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        self.digest
    }

    pub fn matches_token(&self, token: &str) -> bool {
        token_digest(token).is_some_and(|wanted| bool::from(self.digest.ct_eq(&wanted)))
    }

    pub fn is_active(&self, instant: i64) -> bool {
        self.phase == Phase::Active && self.expires_at > instant
    }

    pub fn is_live(&self) -> bool {
        self.phase.live()
    }

    fn require_live(&self) -> Result<()> {
        ensure!(
            self.phase.live() && self.expires_at > now(),
            "subscription is terminal or expired"
        );
        Ok(())
    }

    pub fn edit(&mut self, federation: &Federation, edit: ProfileEdit) -> Result<()> {
        self.require_live()?;
        let overrides = edit
            .overrides
            .as_deref()
            .map(normalize_overrides)
            .transpose()?;
        if let Some(expires_at) = edit.expires_at {
            ensure!(
                expires_at > now(),
                "subscription expiration must be in the future"
            );
        }
        let scope = if let Some(scope) = edit.scope {
            let active = active_catalog(federation);
            let candidates: BTreeSet<_> = scope.into_iter().collect();
            ensure!(
                candidates
                    .iter()
                    .all(|item| self.scope.contains(item) || active.contains_key(item)),
                "subscription scope exceeds active grants"
            );
            Some(candidates.into_iter().collect())
        } else {
            None
        };

        validate_groups(
            edit.groups.as_deref().unwrap_or(&self.groups),
            scope.as_deref().unwrap_or(&self.scope),
        )?;
        if let Some(groups) = edit.groups {
            self.groups = groups;
        }
        if let Some(policy) = edit.policy {
            self.policy = policy;
        }
        if let Some(routing_mode) = edit.routing_mode {
            self.routing_mode = routing_mode;
        }
        if let Some(preset) = edit.group_naming_preset {
            self.group_naming_preset = Some(preset);
        }
        if let Some(overrides) = overrides {
            self.overrides = overrides;
        }
        if let Some(scope) = scope {
            self.scope = scope;
        }
        if let Some(expires_at) = edit.expires_at {
            self.expires_at = expires_at;
        }
        Ok(())
    }

    pub fn rotate_url(&mut self) -> Result<Secret> {
        self.require_live()?;
        let next_gen = self
            .url_generation
            .checked_add(1)
            .context("URL generation exhausted")?;
        let token = new_token()?;
        self.digest = token_digest(&token.0).context("token generation failed")?;
        self.url_generation = next_gen;
        Ok(token)
    }

    pub fn rotate_credentials(&mut self) -> Result<()> {
        self.require_live()?;
        let live = self.bindings.iter().filter(|binding| !binding.retired);
        for binding in live.clone() {
            next_generation(binding.generation)?;
        }
        for binding in self.bindings.iter_mut().filter(|binding| !binding.retired) {
            binding.generation += 1;
        }
        Ok(())
    }

    pub fn transition(&mut self, phase: Phase) -> Result<()> {
        if phase == self.phase {
            return Ok(());
        }
        match (self.phase, phase) {
            (Phase::Active, Phase::Suspended) => self.require_live()?,
            (Phase::Suspended, Phase::Active) => self.rotate_credentials()?,
            (Phase::Active | Phase::Suspended, Phase::Revoked) => (),
            (Phase::Revoked, Phase::Deleted) => (),
            _ => bail!("invalid subscription phase transition"),
        }
        self.phase = phase;
        Ok(())
    }

    /// Confirms rejection of new authentication. Existing connections have their own status.
    pub fn revocation_confirmed(&self, federation: &Federation) -> bool {
        if !matches!(self.phase, Phase::Revoked | Phase::Deleted) {
            return false;
        }
        let pairs: BTreeMap<_, _> = federation
            .list()
            .into_iter()
            .map(|pair| (pair.status.pair_id, pair))
            .collect();
        self.bindings.iter().all(|binding| {
            let Some(pair) = pairs.get(&binding.scope.pair) else {
                return false;
            };
            if pair.status.status == PairState::Revoked && pair.revocation_confirmed {
                return true;
            }
            // Old evidence from an expired lease cannot confirm the new tombstone.
            pair.acknowledged_revision == pair.desired_revision
                && federation
                    .desired(binding.scope.pair, binding.id)
                    .filter(|entry| entry.state == DesiredState::Revoked)
                    .and_then(|entry| {
                        federation.applied_status(binding.scope.pair, binding.id, entry.generation)
                    })
                    .is_some_and(|(state, _)| {
                        matches!(state, AppliedState::Revoked | AppliedState::Expired)
                    })
        })
    }

    pub fn nodes(&self, federation: &Federation, instant: i64) -> Vec<Node> {
        if !self.is_active(instant) {
            return Vec::new();
        }
        self.bindings
            .iter()
            .filter(|binding| {
                !binding.retired
                    && binding.lease_until > instant
                    && self.scope.contains(&binding.scope)
            })
            .filter_map(|binding| {
                let pair_id = binding.scope.pair;
                let desired = federation.desired(pair_id, binding.id)?;
                if desired.generation != binding.generation || desired.state != DesiredState::Active
                {
                    return None;
                }
                let (endpoint, credential) =
                    federation.publication(pair_id, binding.id, instant)?;
                Some(Node {
                    pair_id,
                    endpoint,
                    credential,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn paused_accounts_and_revoked_devices_cannot_use_download_tokens() -> Result<()> {
        let mut accounts = Accounts::default();
        let federation = Federation::default();
        let user = accounts.add_user("Example")?;
        let device = accounts.add_device(user.id, "Laptop")?;
        let (_, token) = accounts.create(&federation, device.id, ProfileEdit::default())?;
        assert!(accounts.find(&token.0, now()).is_some());

        accounts.set_user_enabled(user.id, false)?;
        assert!(accounts.find(&token.0, now()).is_none());
        accounts.set_user_enabled(user.id, true)?;
        assert!(accounts.find(&token.0, now()).is_some());

        assert!(accounts.revoke_device(device.id, &federation, false)?);
        assert!(accounts.find(&token.0, now()).is_none());
        assert!(accounts.set_device_enabled(device.id, true).is_err());
        Ok(())
    }

    use super::*;
    use ftlnav_spec::{
        ClientParameters, Endpoint, EndpointHealth, PairBegin, PairConfirm, Protocol, SyncRequest,
        VERSION,
    };

    fn grant_endpoint(federation: &mut Federation, quota: u32) -> Scope {
        let hub = Uuid::new_v4();
        let outpost = Uuid::new_v4();
        let endpoint = Endpoint {
            endpoint_id: Uuid::new_v4(),
            display_name: "synthetic endpoint".to_owned(),
            advertise_host: "proxy.example.test".to_owned(),
            advertise_port: 18443,
            enabled: true,
            health: EndpointHealth::Ready,
            parameters: ClientParameters::Hysteria2 {
                server_name: "proxy.example.test".to_owned(),
            },
        };
        let endpoint_id = endpoint.endpoint_id;
        let machine = new_token().unwrap();
        let invite = federation.issue(hub, "https://hub.example.test").unwrap();
        let pending = federation
            .begin(
                hub,
                PairBegin {
                    version: VERSION,
                    hub_id: hub,
                    outpost_id: outpost,
                    attempt_id: Uuid::new_v4(),
                    invitation: invite.invitation,
                    token_digest: hex::encode(token_digest(&machine.0).unwrap()),
                    protocols: vec![Protocol::Hysteria2],
                },
            )
            .unwrap();
        let pair_id = pending.pair_id;
        federation
            .approve(pair_id, &pending.comparison_code)
            .unwrap();
        let grant = Grant {
            grant_id: Uuid::new_v4(),
            pair_id,
            revision: 1,
            allowed_endpoint_ids: vec![endpoint_id],
            max_authorizations: quota,
            expires_at: now() + 3600,
            enabled: true,
        };
        federation
            .confirm(
                hub,
                pair_id,
                &machine.0,
                PairConfirm {
                    version: VERSION,
                    hub_id: hub,
                    outpost_id: outpost,
                    grant: grant.clone(),
                    endpoints: vec![endpoint.clone()],
                },
            )
            .unwrap();
        federation
            .sync(
                hub,
                pair_id,
                &machine.0,
                SyncRequest {
                    version: VERSION,
                    hub_id: hub,
                    outpost_id: outpost,
                    pair_id,
                    activate: true,
                    terminated: false,
                    acknowledged_revision: 0,
                    grant,
                    endpoint_revision: 1,
                    endpoints: vec![endpoint],
                    applied: Vec::new(),
                },
            )
            .unwrap();
        Scope {
            pair: pair_id,
            endpoint: endpoint_id,
        }
    }

    #[test]
    fn reconciliation_preserves_slot_and_requires_actual_publication_evidence() {
        let mut federation = Federation::default();
        let scope = grant_endpoint(&mut federation, 1);
        let mut accounts = Accounts::default();
        let user = accounts.add_user("synthetic user").unwrap();
        let device = accounts
            .add_device(user.id, "first logical device")
            .unwrap();
        let (id, url) = accounts
            .create(&federation, device.id, ProfileEdit::default())
            .unwrap();
        accounts.reconcile(&mut federation, 60).unwrap();
        let binding = &accounts.subscriptions[&id].bindings[0];
        let original = binding.id;
        assert_eq!(accounts.subscriptions[&id].expires_at, i64::MAX);
        let mut lease = binding.clone();
        lease.lease_until = 0;
        lease.renew(100, 60, i64::MAX, 1000);
        assert_eq!(lease.lease_until, 160);
        lease.renew(101, 60, 140, 1000);
        assert_eq!(lease.lease_until, 140);
        lease.renew(102, 60, i64::MAX, 120);
        assert_eq!(lease.lease_until, 120);
        assert_eq!(binding.scope, scope);
        assert!(
            accounts
                .find(&url.0, now())
                .unwrap()
                .nodes(&federation, now())
                .is_empty()
        );

        let device = accounts
            .add_device(user.id, "second logical device")
            .unwrap();
        let (other, _) = accounts
            .create(&federation, device.id, ProfileEdit::default())
            .unwrap();
        accounts.reconcile(&mut federation, 60).unwrap();
        assert!(accounts.subscriptions[&other].bindings.is_empty());
        assert_eq!(accounts.subscriptions[&id].bindings[0].id, original);

        let sub = accounts.subscriptions.get_mut(&id).unwrap();
        let replaced = sub.rotate_url().unwrap();
        assert_eq!(sub.bindings[0].generation, 1);
        sub.rotate_credentials().unwrap();
        assert_eq!(sub.bindings[0].generation, 2);
        assert!(accounts.find(&url.0, now()).is_none());
        assert!(accounts.find(&replaced.0, now()).is_some());
        accounts.reconcile(&mut federation, 60).unwrap();
        assert_eq!(
            federation.desired(scope.pair, original).unwrap().generation,
            2
        );

        let sub = accounts.subscriptions.get_mut(&id).unwrap();
        sub.transition(Phase::Revoked).unwrap();
        accounts.reconcile(&mut federation, 60).unwrap();
        assert_eq!(
            federation.desired(scope.pair, original).unwrap().state,
            DesiredState::Revoked
        );
        assert!(!accounts.subscriptions[&id].revocation_confirmed(&federation));
        assert!(accounts.find(&replaced.0, now()).is_none());
        assert_ne!(accounts.subscriptions[&other].bindings[0].id, original);
    }

    #[test]
    fn rejected_scope_and_pending_subscription_survive_persistence() {
        let federation = Federation::default();
        let mut accounts = Accounts::default();
        let user = accounts.add_user("synthetic user").unwrap();
        let device = accounts.add_device(user.id, "logical device").unwrap();
        let unknown = Scope {
            pair: Uuid::new_v4(),
            endpoint: Uuid::new_v4(),
        };
        let bad = ProfileEdit {
            scope: Some(vec![unknown]),
            ..ProfileEdit::default()
        };
        assert!(accounts.create(&federation, device.id, bad).is_err());
        let (id, secret) = accounts
            .create(&federation, device.id, ProfileEdit::default())
            .unwrap();
        let recorded = serde_json::to_string(&accounts).unwrap();
        assert!(!recorded.contains(&secret.0));
        let recovered: Accounts = serde_json::from_str(&recorded).unwrap();
        let sub = recovered.find(&secret.0, now()).unwrap();
        assert_eq!(sub.id, id);
        assert_eq!(sub.expires_at, i64::MAX);
        assert!(sub.is_active(i64::MAX - 1));
        assert!(!sub.is_active(i64::MAX));
        assert!(sub.nodes(&federation, now()).is_empty());
    }
}
