//! Local Admin API v2 adapter for Hub. Reuses authoritative Hub domain
//! services (`App`, `Accounts`, `Federation`, `policy`, `rules`) without
//! duplicating validation or persistence logic.
use super::{App, Command, public_subscription, require_group_probe};
use crate::{
    config::DeliveryMode,
    federation,
    policy::{self, GroupNamingPreset, GroupSpec, Override, PolicyName, RoutingMode},
    rules,
    subscriptions::{self, Phase, ProfileEdit, Scope},
    vault::VaultStatus,
};
use ftlnav_ops::{
    local_admin as v1,
    local_admin_v2::{
        self as v2, Action, CapabilitiesResult, ClientRoutingCapabilities, DeliveryBinding,
        DeliveryCapabilities, ErrorBody, ErrorCode, IdParams, ListParams, Method,
        PilotPairingCapabilities, PlanImpact, Product, RoutingTraceCapabilities,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    time::UNIX_EPOCH,
};
use uuid::Uuid;

pub(crate) type DeliveryItem = (String, Value, String);
pub(crate) type SyncExecResult =
    Result<(Value, Option<DeliveryItem>, Option<DeliveryBinding>), ErrorBody>;

impl App {
    pub(crate) fn instance_id_string(&self) -> String {
        self.config.hub_id.to_string()
    }

    pub(crate) fn tls_cert_path(&self) -> PathBuf {
        self.config.tls_cert.clone()
    }

    pub(crate) fn origin_host(&self) -> Option<String> {
        reqwest::Url::parse(&self.config.origin)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_owned()))
    }

    /// Deterministic revision digest over authoritative Hub config, domain
    /// state snapshot (excluding volatile background heartbeat and lease
    /// renewal timestamps), and active rules manifest pointer. Any CLI/TUI,
    /// v2 write, or meaningful federation change immediately advances this revision.
    pub(crate) fn state_revision(&self) -> String {
        let cfg = serde_json::to_vec(&self.config).unwrap_or_default();
        let fed =
            serde_json::to_vec(&self.data.federation.revision_fingerprint()).unwrap_or_default();
        let acc =
            serde_json::to_vec(&self.data.accounts.revision_fingerprint()).unwrap_or_default();
        let pilot =
            serde_json::to_vec(&self.pilot_pairing.revision_fingerprint()).unwrap_or_default();
        let rules_ptr =
            fs::read(self.database.root().join("rules/current.json")).unwrap_or_default();
        v2::revision_hash(&[b"hub-v2", &cfg, &fed, &acc, &pilot, &rules_ptr])
    }

    pub(crate) fn v2_capabilities(&self) -> CapabilitiesResult {
        CapabilitiesResult {
            api_versions: vec![1, 2],
            schema_version: v2::SCHEMA_VERSION,
            product: Product::Hub,
            instance_id: self.instance_id_string(),
            name: self.config.name.clone(),
            product_version: env!("CARGO_PKG_VERSION").into(),
            read_methods: vec![
                Method::Capabilities,
                Method::Status,
                Method::Snapshot,
                Method::Health,
                Method::DiagnosticsSummary,
                Method::UsersList,
                Method::UsersGet,
                Method::DevicesList,
                Method::DevicesGet,
                Method::SubscriptionsList,
                Method::SubscriptionsGet,
                Method::RoutingPolicy,
                Method::RoutingList,
                Method::RulesCatalog,
                Method::RulesSearch,
                Method::RulesExplain,
                Method::FederationPairs,
                Method::FederationGrants,
                Method::EndpointsList,
                Method::EndpointsGet,
                Method::CertificatesStatus,
                Method::LifecycleStatus,
                Method::OperationsGet,
                Method::OperationsList,
                Method::TelemetryCapabilities,
                Method::TelemetrySnapshot,
                Method::TelemetrySeries,
                Method::TelemetryEvents,
                Method::PilotPairingList,
                Method::ServiceProbesGet,
            ],
            write_actions: Action::hub_supported().to_vec(),
            controlled_cli_only: vec![
                "init".into(),
                "cert.setup".into(),
                "cert.import".into(),
                "backup.restore".into(),
                "update".into(),
                "sub.vault-rekey".into(),
            ],
            permissions: vec!["read".into(), "write".into()],
            delivery: Some(DeliveryCapabilities {
                api_version: 1,
                default_mode: self.config.effective_delivery_mode().as_str().into(),
                supported_modes: vec!["digest_only".into(), "managed".into()],
                vault_status: self.vault.status().as_str().into(),
                vault_error: self.vault.error().map(ToOwned::to_owned),
                supports_reveal: true,
                supports_import: true,
                supports_mode_change: true,
                supports_managed_export: true,
                supported_clients: Some(vec!["clash".into(), "pilot".into()]),
                pilot_pairing: Some(PilotPairingCapabilities {
                    status: "ready".into(),
                    spec_version: 1,
                    uri_scheme: "<origin>/pair#<base64url(JCS(invitation))>".into(),
                    max_bytes: 2048,
                    ttl_secs: 600,
                    hub_id: Some(self.config.hub_id.to_string()),
                    hub_origin: Some(self.config.origin.clone()),
                    hub_verify_key: Some(self.pilot_pairing.hub_verify_key().to_string()),
                    hub_key_fingerprint: Some(self.pilot_pairing.hub_key_fingerprint().to_string()),
                }),
            }),
            routing_trace: Some(RoutingTraceCapabilities {
                api_version: 1,
                supports_overrides: true,
                supports_step_trace: true,
            }),
            live_flows: None,
            geo_location: None,
            client_routing: Some(ClientRoutingCapabilities {
                api_version: 1,
                supported_routing_modes: vec!["client_managed".into(), "hub_locked".into()],
                default_routing_mode: self.config.default_routing_mode.as_str().into(),
                supported_group_naming_presets: vec![
                    "minimal_en".into(),
                    "professional".into(),
                    "bilingual_emoji".into(),
                    "star_wars".into(),
                ],
                default_group_naming_preset: self
                    .config
                    .default_group_naming_preset
                    .as_str()
                    .into(),
                logical_slots: vec![
                    "proxy".into(),
                    "final".into(),
                    "gfw".into(),
                    "cn".into(),
                    "fallback".into(),
                ],
                supports_simulated_group_selection: true,
            }),
        }
    }

    pub(crate) fn validate_delivery_binding(
        &self,
        binding: &DeliveryBinding,
    ) -> Result<(), ErrorBody> {
        if binding.instance_id != self.instance_id_string() {
            return Err(ErrorBody::new(
                ErrorCode::WrongInstance,
                "delivery binding belongs to another Hub instance",
            ));
        }
        let sub_id = parse_uuid(&binding.subscription_id)?;
        let sub = self
            .data
            .accounts
            .subscriptions
            .get(&sub_id)
            .ok_or_else(|| ErrorBody::new(ErrorCode::Forbidden, "subscription no longer exists"))?;
        let now = federation::now();
        if matches!(sub.phase, Phase::Revoked | Phase::Deleted) || sub.expires_at <= now {
            return Err(ErrorBody::new(
                ErrorCode::Forbidden,
                "subscription was revoked or expired before delivery consumption",
            ));
        }
        if sub.phase != Phase::Active || !self.data.accounts.device_enabled(sub.device) {
            return Err(ErrorBody::new(
                ErrorCode::Forbidden,
                "subscription or device was paused or disabled before delivery consumption",
            ));
        }
        if sub.url_generation != binding.url_generation
            || hex::encode(sub.digest_bytes()) != binding.digest_hex
        {
            return Err(ErrorBody::new(
                ErrorCode::RevisionConflict,
                "subscription URL rotated before delivery consumption",
            ));
        }
        Ok(())
    }

    pub(crate) fn v2_read_sync(&self, method: Method, params: &Value) -> Result<Value, ErrorBody> {
        let now = federation::now();
        match method {
            Method::Capabilities => serde_json::to_value(self.v2_capabilities()).map_err(|_| {
                ErrorBody::new(ErrorCode::Unavailable, "failed to encode capabilities")
            }),
            Method::Status | Method::Health => {
                let rules_state = rules_summary(self.database.root());
                let health = if rules_state["status"] == "ready"
                    && self.vault.status() != VaultStatus::Unavailable
                {
                    "ready"
                } else {
                    "degraded"
                };
                Ok(json!({
                    "service": "running",
                    "product": "hub",
                    "instance_id": self.config.hub_id,
                    "name": self.config.name,
                    "product_version": env!("CARGO_PKG_VERSION"),
                    "origin": self.config.origin,
                    "health": health,
                    "default_policy": self.config.default_policy,
                    "probe_configured": self.config.fallback_probe.is_some(),
                    "delivery_mode": self.config.effective_delivery_mode(),
                    "vault_status": self.vault.status().as_str(),
                    "vault_error": self.vault.error(),
                    "counts": {
                        "users": self.data.accounts.users.len(),
                        "devices": self.data.accounts.devices.len(),
                        "subscriptions": self.data.accounts.subscriptions.len(),
                        "pairs": self.data.federation.list().len(),
                        "endpoints": self.data.federation.catalog().len(),
                    },
                    "rules": rules_state,
                    "resources": v1::Resources::observe(),
                }))
            }
            Method::DiagnosticsSummary => {
                let rules_state = rules_summary(self.database.root());
                let pairs = self.data.federation.list();
                let unconfirmed = pairs
                    .iter()
                    .filter(|p| {
                        p.status.status == ftlnav_spec::PairState::Revoked
                            && !p.revocation_confirmed
                    })
                    .count();
                let active_grants = pairs
                    .iter()
                    .filter(|p| {
                        p.grant
                            .as_ref()
                            .is_some_and(|g| g.enabled && g.expires_at > now)
                    })
                    .count();
                Ok(json!({
                    "product": "hub",
                    "instance_id": self.config.hub_id,
                    "configuration": "valid",
                    "origin": self.config.origin,
                    "probe_configured": self.config.fallback_probe.is_some(),
                    "delivery_mode": self.config.effective_delivery_mode(),
                    "vault_status": self.vault.status().as_str(),
                    "vault_error": self.vault.error(),
                    "delivery_audit": crate::vault::audit_summary(self.database.root()),
                    "rules_status": rules_state["status"],
                    "active_grants": active_grants,
                    "pending_revocations": unconfirmed,
                    "resources": v1::Resources::observe(),
                }))
            }
            Method::UsersList => {
                let query: ListParams = parse_params(params)?;
                let needle = query.search.as_deref().map(str::to_ascii_lowercase);
                let items: Vec<Value> = self
                    .data
                    .accounts
                    .users
                    .values()
                    .filter(|u| {
                        needle
                            .as_deref()
                            .is_none_or(|q| u.name.to_ascii_lowercase().contains(q))
                    })
                    .map(|u| {
                        let device_count = self
                            .data
                            .accounts
                            .devices
                            .values()
                            .filter(|d| d.user == u.id)
                            .count();
                        json!({
                            "id": u.id,
                            "name": u.name,
                            "disabled": u.disabled,
                            "deleting": u.deleting,
                            "device_count": device_count,
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::UsersGet => {
                let p: IdParams = parse_params(params)?;
                let id = parse_uuid(&p.id)?;
                let user = self
                    .data
                    .accounts
                    .users
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown user"))?;
                let devices: Vec<Value> = self
                    .data
                    .accounts
                    .devices
                    .values()
                    .filter(|d| d.user == id)
                    .map(|d| {
                        json!({
                            "id": d.id,
                            "user_id": d.user,
                            "name": d.name,
                            "disabled": d.disabled,
                            "revoked": d.revoked,
                        })
                    })
                    .collect();
                Ok(json!({
                    "id": user.id,
                    "name": user.name,
                    "disabled": user.disabled,
                    "deleting": user.deleting,
                    "devices": devices,
                }))
            }
            Method::DevicesList => {
                let query: ListParams = parse_params(params)?;
                let needle = query.search.as_deref().map(str::to_ascii_lowercase);
                let items: Vec<Value> = self
                    .data
                    .accounts
                    .devices
                    .values()
                    .filter(|d| {
                        needle.as_deref().is_none_or(|q| {
                            d.name.to_ascii_lowercase().contains(q)
                                || self
                                    .data
                                    .accounts
                                    .users
                                    .get(&d.user)
                                    .is_some_and(|u| u.name.to_ascii_lowercase().contains(q))
                        })
                    })
                    .map(|d| {
                        let user_name = self
                            .data
                            .accounts
                            .users
                            .get(&d.user)
                            .map(|u| u.name.as_str())
                            .unwrap_or("");
                        json!({
                            "id": d.id,
                            "user_id": d.user,
                            "user_name": user_name,
                            "name": d.name,
                            "disabled": d.disabled,
                            "revoked": d.revoked,
                            "enabled": self.data.accounts.device_enabled(d.id),
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::DevicesGet => {
                let p: IdParams = parse_params(params)?;
                let id = parse_uuid(&p.id)?;
                let d =
                    self.data.accounts.devices.get(&id).ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, "unknown logical device")
                    })?;
                let user_name = self
                    .data
                    .accounts
                    .users
                    .get(&d.user)
                    .map(|u| u.name.as_str())
                    .unwrap_or("");
                let subscriptions: Vec<Value> = self
                    .data
                    .accounts
                    .subscriptions
                    .values()
                    .filter(|s| s.device == id)
                    .map(|s| self.v2_subscription_view(s, now))
                    .collect();
                Ok(json!({
                    "id": d.id,
                    "user_id": d.user,
                    "user_name": user_name,
                    "name": d.name,
                    "disabled": d.disabled,
                    "revoked": d.revoked,
                    "enabled": self.data.accounts.device_enabled(d.id),
                    "subscriptions": subscriptions,
                }))
            }
            Method::SubscriptionsList => {
                let query: ListParams = parse_params(params)?;
                let needle = query.search.as_deref().map(str::to_ascii_lowercase);
                let items: Vec<Value> = self
                    .data
                    .accounts
                    .subscriptions
                    .values()
                    .map(|s| self.v2_subscription_view(s, now))
                    .filter(|item| {
                        needle.as_deref().is_none_or(|q| {
                            item["device_name"]
                                .as_str()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(q)
                                || item["user_name"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .contains(q)
                                || item["id"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .contains(q)
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::SubscriptionsGet => {
                let p: IdParams = parse_params(params)?;
                let id = parse_uuid(&p.id)?;
                let sub =
                    self.data.accounts.subscriptions.get(&id).ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, "unknown subscription")
                    })?;
                Ok(self.v2_subscription_view(sub, now))
            }
            Method::RoutingPolicy | Method::RoutingList => Ok(json!({
                "default_policy": self.config.default_policy,
                "default_routing_mode": self.config.default_routing_mode,
                "default_group_naming_preset": self.config.default_group_naming_preset,
                "group_naming_presets": GroupNamingPreset::all_presets_json(),
                "fallback_probe_configured": self.config.fallback_probe.is_some(),
                "policies": [
                    {
                        "id": "default-proxy",
                        "match_target": "PROXY",
                        "providers": ["private-domain", "private-ip"],
                    },
                    {
                        "id": "default-direct",
                        "match_target": "DIRECT",
                        "providers": ["private-domain", "private-ip"],
                    },
                    {
                        "id": "cn-whitelist-v1",
                        "match_target": "PROXY",
                        "providers": ["private-domain", "private-ip", "cn-domain", "cn-ip"],
                    },
                    {
                        "id": "gfw-blacklist-v1",
                        "match_target": "DIRECT",
                        "providers": ["private-domain", "private-ip", "gfw-domain"],
                    },
                ],
                "override_kinds": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"],
                "override_actions": ["reject", "force_direct", "force_proxy"],
                "canonical_priority_order": [
                    "Custom overrides (DOMAIN > DOMAIN-SUFFIX > DOMAIN-KEYWORD > IP-CIDR/IP-CIDR6, action reject > force_direct > force_proxy)",
                    "Policy rule-set providers (private-domain, private-ip, policy set)",
                    "Policy default MATCH target"
                ],
                "default_change_retroactive": false,
            })),
            Method::FederationPairs => {
                let query: ListParams = parse_params(params)?;
                let items: Vec<Value> = self
                    .data
                    .federation
                    .list()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "pair_id": p.status.pair_id,
                            "hub_id": p.status.hub_id,
                            "outpost_id": p.status.outpost_id,
                            "role": "hub",
                            "status": p.status.status,
                            "comparison_code": p.status.comparison_code,
                            "desired_revision": p.desired_revision,
                            "acknowledged_revision": p.acknowledged_revision,
                            "last_seen": p.last_seen.and_then(v1::utc),
                            "revocation_confirmed": p.revocation_confirmed,
                            "grant": p.grant.as_ref().map(|g| json!({
                                "grant_id": g.grant_id,
                                "revision": g.revision,
                                "enabled": g.enabled,
                                "expires_at": v1::utc(g.expires_at),
                                "expired": g.expires_at <= now,
                                "max_authorizations": g.max_authorizations,
                                "allowed_endpoint_ids": g.allowed_endpoint_ids,
                            })),
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({
                    "items": page,
                    "total": total,
                    "next_cursor": next_cursor,
                    "invitations": self.data.federation.invitations_summary(),
                }))
            }
            Method::FederationGrants => {
                let query: ListParams = parse_params(params)?;
                let items: Vec<Value> = self
                    .data
                    .federation
                    .list()
                    .into_iter()
                    .filter_map(|p| {
                        let g = p.grant?;
                        Some(json!({
                            "grant_id": g.grant_id,
                            "pair_id": p.status.pair_id,
                            "outpost_id": p.status.outpost_id,
                            "revision": g.revision,
                            "enabled": g.enabled,
                            "expires_at": v1::utc(g.expires_at),
                            "expired": g.expires_at <= now,
                            "max_authorizations": g.max_authorizations,
                            "allowed_endpoint_ids": g.allowed_endpoint_ids,
                            "authority": "remote_outpost_readonly",
                        }))
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::EndpointsList => {
                let query: ListParams = parse_params(params)?;
                let items: Vec<Value> = self
                    .data
                    .federation
                    .catalog()
                    .into_iter()
                    .map(|(pair_id, grant, ep)| {
                        json!({
                            "id": ep.endpoint_id,
                            "pair_id": pair_id,
                            "grant_id": grant.grant_id,
                            "label": ep.display_name,
                            "protocol": v1::wire_name(ep.parameters.protocol()),
                            "host": ep.advertise_host,
                            "port": ep.advertise_port,
                            "enabled": ep.enabled,
                            "health": v1::wire_name(ep.health),
                            "authority": "observed_remote_catalog",
                        })
                    })
                    .collect();
                let (page, next_cursor, total) = query.page(items)?;
                Ok(json!({"items": page, "total": total, "next_cursor": next_cursor}))
            }
            Method::EndpointsGet => {
                let p: IdParams = parse_params(params)?;
                let id = parse_uuid(&p.id)?;
                let (pair_id, grant, ep) = self
                    .data
                    .federation
                    .catalog()
                    .into_iter()
                    .find(|(_, _, e)| e.endpoint_id == id)
                    .ok_or_else(|| {
                        ErrorBody::new(ErrorCode::NotFound, "unknown authorized endpoint")
                    })?;
                Ok(json!({
                    "id": ep.endpoint_id,
                    "pair_id": pair_id,
                    "grant_id": grant.grant_id,
                    "label": ep.display_name,
                    "protocol": v1::wire_name(ep.parameters.protocol()),
                    "host": ep.advertise_host,
                    "port": ep.advertise_port,
                    "enabled": ep.enabled,
                    "health": v1::wire_name(ep.health),
                    "authority": "observed_remote_catalog",
                }))
            }
            Method::CoresCatalog | Method::BeaconStatus => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "this method is only supported on Outpost instances",
            )),
            Method::PilotPairingList => {
                Ok(self
                    .pilot_pairing
                    .list_summary(self.config.hub_id, &self.config.origin, now))
            }
            Method::ServiceProbesGet => Ok(self.pilot_pairing.service_probes_snapshot()),
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "method is handled asynchronously or unsupported",
            )),
        }
    }

    fn v2_subscription_view(&self, sub: &subscriptions::Subscription, now: i64) -> Value {
        let raw = public_subscription(sub, &self.data.federation);
        let meta = self.subscription_delivery_meta(sub, now);
        let device = self.data.accounts.devices.get(&sub.device);
        let user = device.and_then(|d| self.data.accounts.users.get(&d.user));
        let expires_at = match sub.expires_at {
            i64::MAX => Value::Null,
            ts => v1::utc(ts).map(Value::String).unwrap_or(Value::Null),
        };
        let overrides: Vec<String> = sub.overrides.iter().map(|o| o.render()).collect();
        json!({
            "id": sub.id,
            "device_id": sub.device,
            "device_name": device.map(|d| d.name.as_str()).unwrap_or(""),
            "user_id": device.map(|d| d.user),
            "user_name": user.map(|u| u.name.as_str()).unwrap_or(""),
            "phase": sub.phase,
            "policy": sub.policy,
            "routing_mode": sub.routing_mode,
            "group_naming_preset": sub.group_naming_preset,
            "effective_group_naming_preset": sub.group_naming_preset.unwrap_or(self.config.default_group_naming_preset),
            "expires_at": expires_at,
            "indefinite": sub.expires_at == i64::MAX,
            "expired": sub.expires_at <= now,
            "enabled": self.data.accounts.device_enabled(sub.device),
            "url_generation": sub.url_generation,
            "delivery_mode": sub.delivery_mode,
            "delivery_status": meta.delivery_status,
            "delivery_blocked_reason": meta.delivery_blocked_reason,
            "can_reveal": meta.can_reveal,
            "can_import": meta.can_import,
            "publication_status": meta.publication_status,
            "published_count": meta.published_count,
            "expected_count": meta.expected_count,
            "rules_ready": meta.rules_ready,
            "url_digest_irreversible": true,
            "new_authentication_revocation_confirmed": raw["new_authentication_revocation_confirmed"],
            "overrides": overrides,
            "scope": sub.scope,
            "groups": sub.groups,
            "bindings": raw["bindings"],
            "binding_count": sub.bindings.iter().filter(|b| !b.retired).count(),
        })
    }

    /// Side-effect-free validation and impact computation for every Hub v2 action.
    pub(crate) fn v2_plan(
        &self,
        action: Action,
        resource_id: Option<&str>,
        payload: &Value,
    ) -> Result<PlanImpact, ErrorBody> {
        if !Action::hub_supported().contains(&action) {
            return Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is not supported on Hub",
            ));
        }
        match action {
            Action::UserCreate => {
                let p: NamePayload = parse_params(payload)?;
                let name = subscriptions::name(&p.name).map_err(validation_err)?;
                if self.data.accounts.users.values().any(|u| u.name == name) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "user with this name already exists",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Create user '{name}'"),
                    affected_objects: vec![format!("user:{name}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"name": name}),
                    warnings: vec![],
                })
            }
            Action::UserRename => {
                let id = require_resource_uuid(resource_id)?;
                let user = self
                    .data
                    .accounts
                    .users
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown user"))?;
                let p: NamePayload = parse_params(payload)?;
                let next = subscriptions::name(&p.name).map_err(validation_err)?;
                Ok(PlanImpact {
                    summary: format!("Rename user '{}' to '{next}'", user.name),
                    affected_objects: vec![format!("user:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"from": user.name, "to": next}),
                    warnings: vec![],
                })
            }
            Action::UserSetEnabled => {
                let id = require_resource_uuid(resource_id)?;
                let user = self
                    .data
                    .accounts
                    .users
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown user"))?;
                let p: EnabledPayload = parse_params(payload)?;
                Ok(PlanImpact {
                    summary: format!(
                        "{} user '{}'",
                        if p.enabled { "Enable" } else { "Disable" },
                        user.name
                    ),
                    affected_objects: vec![format!("user:{id}")],
                    affects_connections: !p.enabled,
                    requires_restart: false,
                    diff: json!({"disabled_from": user.disabled, "disabled_to": !p.enabled}),
                    warnings: if !p.enabled {
                        vec!["Disabling a user denies new subscriptions and proxy credentials for all of their devices.".into()]
                    } else {
                        vec![]
                    },
                })
            }
            Action::UserDelete => {
                let id = require_resource_uuid(resource_id)?;
                let user = self
                    .data
                    .accounts
                    .users
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown user"))?;
                Ok(PlanImpact {
                    summary: format!("Delete user '{}' and revoke its devices", user.name),
                    affected_objects: vec![format!("user:{id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"deleting": true}),
                    warnings: vec![
                        "Revocation denies new proxy connections; existing active streams may continue until closed.".into(),
                        "If an Outpost is offline, deletion remains pending until revocation is confirmed.".into(),
                    ],
                })
            }
            Action::DeviceCreate => {
                let p: DeviceCreatePayload = parse_params(payload)?;
                let user_id = parse_uuid(&p.user_id)?;
                let user = self
                    .data
                    .accounts
                    .users
                    .get(&user_id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown user"))?;
                let name = subscriptions::name(&p.name).map_err(validation_err)?;
                Ok(PlanImpact {
                    summary: format!("Create device '{name}' under user '{}'", user.name),
                    affected_objects: vec![format!("user:{user_id}"), format!("device:{name}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"user_id": user_id, "name": name}),
                    warnings: vec![],
                })
            }
            Action::DeviceRename => {
                let id = require_resource_uuid(resource_id)?;
                let dev = self
                    .data
                    .accounts
                    .devices
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown logical device"))?;
                let p: NamePayload = parse_params(payload)?;
                let next = subscriptions::name(&p.name).map_err(validation_err)?;
                Ok(PlanImpact {
                    summary: format!("Rename device '{}' to '{next}'", dev.name),
                    affected_objects: vec![format!("device:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"from": dev.name, "to": next}),
                    warnings: vec![],
                })
            }
            Action::DeviceSetEnabled => {
                let id = require_resource_uuid(resource_id)?;
                let dev = self
                    .data
                    .accounts
                    .devices
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown logical device"))?;
                let p: EnabledPayload = parse_params(payload)?;
                Ok(PlanImpact {
                    summary: format!(
                        "{} device '{}'",
                        if p.enabled { "Enable" } else { "Disable" },
                        dev.name
                    ),
                    affected_objects: vec![format!("device:{id}")],
                    affects_connections: !p.enabled,
                    requires_restart: false,
                    diff: json!({"disabled_from": dev.disabled, "disabled_to": !p.enabled}),
                    warnings: vec![],
                })
            }
            Action::DeviceRevoke => {
                let id = require_resource_uuid(resource_id)?;
                let dev = self
                    .data
                    .accounts
                    .devices
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown logical device"))?;
                let p: DeviceRevokePayload = parse_params(payload)?;
                Ok(PlanImpact {
                    summary: format!(
                        "{} device '{}'",
                        if p.delete { "Revoke and delete" } else { "Revoke" },
                        dev.name
                    ),
                    affected_objects: vec![format!("device:{id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"revoked": true, "delete": p.delete}),
                    warnings: vec![
                        "New proxy authentication will be denied; existing active streams may persist until disconnected.".into(),
                    ],
                })
            }
            Action::SubscriptionOnboard => {
                let p: OnboardPayload = parse_params(payload)?;
                let profile = p.to_profile_edit()?;
                require_group_probe(&self.config, &profile).map_err(validation_err)?;
                let scope = profile
                    .scope
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ErrorBody::new(ErrorCode::ValidationFailed, "select at least one endpoint")
                    })?;
                validate_onboard_endpoints(self, scope)?;
                if let Some(uid) = &p.user_id {
                    let parsed = parse_uuid(uid)?;
                    if !self.data.accounts.users.contains_key(&parsed) {
                        return Err(ErrorBody::new(ErrorCode::NotFound, "unknown user"));
                    }
                } else if let Some(uname) = &p.user_name {
                    let clean = subscriptions::name(uname).map_err(validation_err)?;
                    if self.data.accounts.users.values().any(|u| u.name == clean) {
                        return Err(ErrorBody::new(
                            ErrorCode::ValidationFailed,
                            "user already exists; select by ID",
                        ));
                    }
                } else {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "provide user_id or user_name",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Onboard device with {} authorized endpoint(s)", scope.len()),
                    affected_objects: vec!["subscription:new".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "policy": profile.policy.unwrap_or(self.config.default_policy),
                        "endpoint_count": scope.len(),
                        "indefinite": profile.expires_at.is_none_or(|v| v == i64::MAX),
                    }),
                    warnings: vec![
                        "A one-time subscription URL will be issued through the protected delivery channel after commit.".into(),
                    ],
                })
            }
            Action::SubscriptionCreate => {
                let p: SubCreatePayload = parse_params(payload)?;
                let device_id = parse_uuid(&p.device_id)?;
                if !self.data.accounts.devices.contains_key(&device_id) {
                    return Err(ErrorBody::new(ErrorCode::NotFound, "unknown logical device"));
                }
                let profile = p.to_profile_edit()?;
                require_group_probe(&self.config, &profile).map_err(validation_err)?;
                Ok(PlanImpact {
                    summary: format!("Create subscription for device {device_id}"),
                    affected_objects: vec![format!("device:{device_id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "policy": profile.policy.unwrap_or(self.config.default_policy),
                        "scope_count": profile.scope.as_ref().map_or(0, Vec::len),
                    }),
                    warnings: vec![
                        "A one-time subscription URL will be available once after commit.".into(),
                    ],
                })
            }
            Action::SubscriptionEdit => {
                let id = require_resource_uuid(resource_id)?;
                let sub = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown subscription"))?;
                let p: ProfilePayload = parse_params(payload)?;
                let profile = p.to_profile_edit()?;
                require_group_probe(&self.config, &profile).map_err(validation_err)?;
                let mut warnings = Vec::new();
                if profile.scope.as_ref().is_some_and(Vec::is_empty) {
                    warnings.push("Clearing endpoint scope removes all proxy nodes from this subscription.".into());
                }
                Ok(PlanImpact {
                    summary: format!("Edit subscription {id}"),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: profile.scope.is_some(),
                    requires_restart: false,
                    diff: json!({
                        "policy_from": sub.policy,
                        "policy_to": profile.policy.unwrap_or(sub.policy),
                        "scope_changed": profile.scope.is_some(),
                        "overrides_changed": profile.overrides.is_some(),
                    }),
                    warnings,
                })
            }
            Action::SubscriptionTransition => {
                let id = require_resource_uuid(resource_id)?;
                let sub = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown subscription"))?;
                let p: TransitionPayload = parse_params(payload)?;
                if p.phase == Phase::Deleted && !sub.revocation_confirmed(&self.data.federation) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "proxy revocation is not yet confirmed by all Outposts",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Transition subscription {id} to {:?}", p.phase),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: matches!(p.phase, Phase::Suspended | Phase::Revoked | Phase::Deleted),
                    requires_restart: false,
                    diff: json!({"phase_from": sub.phase, "phase_to": p.phase}),
                    warnings: if matches!(p.phase, Phase::Revoked | Phase::Deleted) {
                        vec![
                            "Revocation blocks new proxy connections; existing active streams may continue until closed.".into(),
                            "Offline Outposts converge revocation once contact resumes.".into(),
                        ]
                    } else {
                        vec![]
                    },
                })
            }
            Action::SubscriptionRotateUrl => {
                let id = require_resource_uuid(resource_id)?;
                if !self.data.accounts.subscriptions.contains_key(&id) {
                    return Err(ErrorBody::new(ErrorCode::NotFound, "unknown subscription"));
                }
                Ok(PlanImpact {
                    summary: format!("Rotate subscription download URL for {id}"),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"rotate_url": true, "rotate_proxy_credentials": false}),
                    warnings: vec![
                        "The previous subscription URL will stop refreshing immediately. Proxy credentials remain unchanged.".into(),
                    ],
                })
            }
            Action::SubscriptionRotateCredentials => {
                let id = require_resource_uuid(resource_id)?;
                if !self.data.accounts.subscriptions.contains_key(&id) {
                    return Err(ErrorBody::new(ErrorCode::NotFound, "unknown subscription"));
                }
                Ok(PlanImpact {
                    summary: format!("Rotate proxy credentials for subscription {id}"),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"rotate_proxy_credentials": true, "rotate_url": false}),
                    warnings: vec![
                        "Old proxy credentials will be rejected for new connections; clients must refresh their subscription.".into(),
                    ],
                })
            }
            Action::SubscriptionExport => {
                let id = require_resource_uuid(resource_id)?;
                let sub = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown subscription"))?;
                let p: ExportPayload = parse_secret_params(payload)?;
                let token = self
                    .strict_parse_subscription_url(&p.url)
                    .map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "invalid subscription URL or mismatched origin"))?;
                if !sub.matches_token(&token) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "provided subscription URL does not match this subscription",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Verify holder URL and prepare static snapshot for {id}"),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"yaml": p.yaml, "rotates_secret": false}),
                    warnings: vec![
                        "Static YAML does not auto-refresh and contains proxy credentials; handle confidentially.".into(),
                    ],
                })
            }
            Action::SubscriptionDeliveryImport => {
                let id = require_resource_uuid(resource_id)?;
                let sub = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown subscription"))?;
                if self.vault.status() == VaultStatus::Unavailable {
                    return Err(ErrorBody::new(
                        ErrorCode::Unavailable,
                        "delivery vault is unavailable; repair or run offline vault-rekey before importing",
                    ));
                }
                let now = federation::now();
                if matches!(sub.phase, Phase::Revoked | Phase::Deleted) || sub.expires_at <= now {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "cannot import a revoked or expired subscription",
                    ));
                }
                if sub.phase != Phase::Active || !self.data.accounts.device_enabled(sub.device) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "subscription, logical device, and user must be active before importing",
                    ));
                }
                let p: DeliveryImportPayload = parse_secret_params(payload)?;
                let token = self
                    .strict_parse_subscription_url(&p.url)
                    .map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "invalid subscription URL or mismatched origin"))?;
                if !sub.matches_token(&token) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "provided subscription URL does not match this subscription",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Import existing subscription URL into Hub managed vault for {id}"),
                    affected_objects: vec![format!("subscription:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "delivery_mode_from": sub.delivery_mode,
                        "delivery_mode_to": DeliveryMode::Managed,
                        "url_generation": sub.url_generation,
                        "rotates_url": false,
                    }),
                    warnings: vec![
                        "Original URL, digest, proxy credentials, and grants remain unchanged; bearer token will be sealed with the per-instance AEAD key.".into(),
                    ],
                })
            }
            Action::SubscriptionDeliveryMode => {
                let p: DeliveryModePayload = parse_params(payload)?;
                match p.scope.as_str() {
                    "instance" => {
                        if p.purge_existing && p.mode != DeliveryMode::DigestOnly {
                            return Err(ErrorBody::new(
                                ErrorCode::ValidationFailed,
                                "purge_existing is only valid when switching instance default to digest_only",
                            ));
                        }
                        if p.mode == DeliveryMode::Managed && self.vault.status() == VaultStatus::Unavailable {
                            return Err(ErrorBody::new(
                                ErrorCode::Unavailable,
                                "delivery vault is unavailable; repair or run offline vault-rekey first",
                            ));
                        }
                        let mut warnings = vec![
                            "Changing the instance default applies to future subscriptions and never rotates existing URLs.".into(),
                        ];
                        if p.purge_existing {
                            warnings.push("Existing managed ciphertexts will be purged from the vault; existing URLs remain valid via digest.".into());
                        }
                        Ok(PlanImpact {
                            summary: format!("Set Hub default subscription delivery mode to {}", p.mode.as_str()),
                            affected_objects: vec!["hub:delivery_mode".into()],
                            affects_connections: false,
                            requires_restart: false,
                            diff: json!({
                                "scope": "instance",
                                "delivery_mode_from": self.config.effective_delivery_mode(),
                                "delivery_mode_to": p.mode,
                                "purge_existing": p.purge_existing,
                                "rotates_url": false,
                            }),
                            warnings,
                        })
                    }
                    "subscription" => {
                        if p.purge_existing {
                            return Err(ErrorBody::new(
                                ErrorCode::ValidationFailed,
                                "purge_existing is only valid for instance-level mode changes",
                            ));
                        }
                        let id = require_resource_uuid(resource_id)?;
                        let sub = self
                            .data
                            .accounts
                            .subscriptions
                            .get(&id)
                            .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown subscription"))?;
                        if !sub.is_live() || sub.expires_at <= federation::now() {
                            return Err(ErrorBody::new(
                                ErrorCode::ValidationFailed,
                                "subscription is terminal or expired",
                            ));
                        }
                        if p.mode == DeliveryMode::Managed && self.vault.status() == VaultStatus::Unavailable {
                            return Err(ErrorBody::new(
                                ErrorCode::Unavailable,
                                "delivery vault is unavailable; repair or run offline vault-rekey first",
                            ));
                        }
                        let warnings = if p.mode == DeliveryMode::DigestOnly {
                            vec!["Switching to digest_only removes the sealed URL from Hub vault; existing URL continues working via digest.".into()]
                        } else {
                            vec!["Switching to managed without an existing sealed URL marks delivery status as missing until imported or explicitly rotated; no URL is rotated automatically.".into()]
                        };
                        Ok(PlanImpact {
                            summary: format!("Set delivery mode of subscription {id} to {}", p.mode.as_str()),
                            affected_objects: vec![format!("subscription:{id}")],
                            affects_connections: false,
                            requires_restart: false,
                            diff: json!({
                                "scope": "subscription",
                                "delivery_mode_from": sub.delivery_mode,
                                "delivery_mode_to": p.mode,
                                "rotates_url": false,
                            }),
                            warnings,
                        })
                    }
                    _ => Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "scope must be 'instance' or 'subscription'",
                    )),
                }
            }
            Action::RoutingSetDefault => {
                let p: DefaultPolicyPayload = parse_params(payload)?;
                let next: PolicyName = p.policy.parse().map_err(validation_err)?;
                let next_mode = p
                    .routing_mode
                    .as_deref()
                    .map(|raw| raw.parse::<RoutingMode>().map_err(validation_err))
                    .transpose()?;
                let next_preset = p
                    .group_naming_preset
                    .as_deref()
                    .map(|raw| raw.parse::<GroupNamingPreset>().map_err(validation_err))
                    .transpose()?;
                Ok(PlanImpact {
                    summary: format!("Update Hub default routing settings ({next})"),
                    affected_objects: vec!["hub:default_policy".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "policy_from": self.config.default_policy,
                        "policy_to": next,
                        "routing_mode_from": self.config.default_routing_mode,
                        "routing_mode_to": next_mode.unwrap_or(self.config.default_routing_mode),
                        "group_naming_preset_from": self.config.default_group_naming_preset,
                        "group_naming_preset_to": next_preset.unwrap_or(self.config.default_group_naming_preset),
                    }),
                    warnings: vec![
                        "Default policy/mode apply to new subscriptions; Hub default group naming preset applies immediately on next subscription fetch for subscriptions without an explicit override (zero URL or credential rotation).".into(),
                    ],
                })
            }
            Action::RulesRefresh => Ok(PlanImpact {
                summary: "Refresh pinned MetaCubeX/meta-rules-dat five-set rule catalog".into(),
                affected_objects: vec!["hub:rules".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"source": rules::PINNED_SOURCE}),
                warnings: vec![
                    "Failed fetches or hash mismatches preserve the current last-good rule set.".into(),
                ],
            }),
            Action::RulesStage => {
                let p: RulesStagePayload = parse_params(payload)?;
                let dir = PathBuf::from(&p.directory);
                let manifest = PathBuf::from(&p.manifest);
                if !dir.is_absolute() || !manifest.is_absolute() {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "directory and manifest must be absolute paths",
                    ));
                }
                Ok(PlanImpact {
                    summary: "Stage and verify operator five-set rule candidate".into(),
                    affected_objects: vec!["hub:rules".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"operation": "stage"}),
                    warnings: vec!["Staging validates all five hashes without activating them.".into()],
                })
            }
            Action::RulesActivate => {
                let p: RulesActivatePayload = parse_params(payload)?;
                if p.id.trim().is_empty() {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "staged candidate ID is required",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Verify and activate staged rule candidate {}", p.id),
                    affected_objects: vec!["hub:rules".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"activate_id": p.id}),
                    warnings: vec![],
                })
            }
            Action::RulesRollback => {
                let p: RulesRollbackPayload = parse_params(payload)?;
                Ok(PlanImpact {
                    summary: "Verify and roll back to the previous validated rule version".into(),
                    affected_objects: vec!["hub:rules".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"expected_id": p.expected_id}),
                    warnings: vec![],
                })
            }
            Action::FederationInvite => Ok(PlanImpact {
                summary: "Issue a short-lived one-time federation invitation for an Outpost".into(),
                affected_objects: vec!["hub:federation".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"origin": self.config.origin}),
                warnings: vec![
                    "The invitation token is delivered once via protected delivery and expires automatically.".into(),
                ],
            }),
            Action::FederationInviteCancel => {
                let id = require_resource_uuid(resource_id)?;
                Ok(PlanImpact {
                    summary: format!("Cancel pending federation invitation {id}"),
                    affected_objects: vec![format!("invitation:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"cancelled": true}),
                    warnings: vec![],
                })
            }
            Action::FederationApprove => {
                let id = require_resource_uuid(resource_id)?;
                let p: ApprovePayload = parse_params(payload)?;
                if p.code.trim().is_empty() {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "comparison code is required",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!("Approve federation pair {id} after verifying comparison code"),
                    affected_objects: vec![format!("pair:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"pair_id": id, "approve": true}),
                    warnings: vec![
                        "Approval only confirms Hub-side pairing; the Outpost must independently grant endpoints.".into(),
                    ],
                })
            }
            Action::FederationRevokePair => {
                let id = require_resource_uuid(resource_id)?;
                let p: RevokePairPayload = parse_params(payload)?;
                Ok(PlanImpact {
                    summary: format!("Revoke Hub-side federation pair {id}"),
                    affected_objects: vec![format!("pair:{id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"pair_id": id, "immediate": p.immediate}),
                    warnings: vec![
                        "Revoking a pair removes all its endpoints from subscriptions; offline Outposts converge on next sync.".into(),
                    ],
                })
            }
            Action::CertificateRenew => Ok(PlanImpact {
                summary: "Run managed ACME certificate renewal for Hub HTTPS listener".into(),
                affected_objects: vec!["hub:certificate".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"action": "renew"}),
                warnings: vec![
                    "External PEM certificates cannot be renewed automatically and remain untouched.".into(),
                ],
            }),
            Action::CertificateSchedule => Ok(PlanImpact {
                summary: "Install/enable user systemd renewal timer for Hub certificate".into(),
                affected_objects: vec!["hub:certificate_timer".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"action": "schedule"}),
                warnings: vec![],
            }),
            Action::BackupCreate => Ok(PlanImpact {
                summary: "Create sanitized settings-only backup inside Hub private backup directory".into(),
                affected_objects: vec!["hub:backup".into()],
                affects_connections: false,
                requires_restart: false,
                diff: json!({"includes_private_keys": false}),
                warnings: vec![
                    "Backup excludes TLS private keys, tokens, and federation secrets. Restore remains a controlled CLI workflow.".into(),
                ],
            }),
            Action::PilotPairingIssue => {
                let p: PilotPairingIssuePayload = parse_params(payload)?;
                let sub_id = parse_uuid(&p.subscription_id)?;
                let (_, _, label, scope) = self
                    .subscription_pilot_scope(sub_id)
                    .map_err(validation_err)?;
                let ttl = p.ttl_secs.unwrap_or(600);
                if !(60..=600).contains(&ttl) {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "ttl_secs must be between 60 and 600",
                    ));
                }
                Ok(PlanImpact {
                    summary: format!(
                        "Issue one-time Pilot Native Pairing v1 invitation for '{label}' ({} endpoints)",
                        scope.len()
                    ),
                    affected_objects: vec![format!("subscription:{sub_id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "subscription_id": sub_id,
                        "scope_count": scope.len(),
                        "ttl_secs": ttl,
                    }),
                    warnings: vec![
                        "A one-time signed pairing link (<origin>/pair#...) will be delivered once after commit; explicit 6-digit visual code approval is still required before the Pilot device is authorized.".into(),
                    ],
                })
            }
            Action::PilotPairingApprove => {
                let id = require_resource_uuid(resource_id)?;
                let p: PilotApprovePayload = parse_params(payload)?;
                ftlnav_spec::native_pairing::validate_comparison_code(&p.comparison_code)
                    .map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "comparison_code must be 6 ASCII digits"))?;
                Ok(PlanImpact {
                    summary: format!("Approve pending Pilot pairing invitation {id}"),
                    affected_objects: vec![format!("pilot_invitation:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"invitation_id": id, "approve": true}),
                    warnings: vec![
                        "Verify the 6-digit comparison code and device fingerprint match what is displayed on your Pilot client before confirming.".into(),
                    ],
                })
            }
            Action::PilotPairingCancel => {
                let id = require_resource_uuid(resource_id)?;
                Ok(PlanImpact {
                    summary: format!("Cancel Pilot pairing invitation {id}"),
                    affected_objects: vec![format!("pilot_invitation:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"invitation_id": id, "cancel": true}),
                    warnings: vec![],
                })
            }
            Action::PilotDeviceReapprove => {
                let id = require_resource_uuid(resource_id)?;
                Ok(PlanImpact {
                    summary: format!("Grant a fresh 24-hour approval window for Pilot device {id}"),
                    affected_objects: vec![format!("pilot_device:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({"device_id": id, "reapprove_window_secs": 86400}),
                    warnings: vec![],
                })
            }
            Action::PilotDeviceRevoke => {
                let id = require_resource_uuid(resource_id)?;
                Ok(PlanImpact {
                    summary: format!("Permanently revoke paired Pilot device {id}"),
                    affected_objects: vec![format!("pilot_device:{id}")],
                    affects_connections: true,
                    requires_restart: false,
                    diff: json!({"device_id": id, "revoked": true}),
                    warnings: vec![
                        "Revocation immediately blocks all new Pilot sessions and config fetches for this device.".into(),
                    ],
                })
            }
            Action::PilotDeviceSetCapabilities => {
                let id = require_resource_uuid(resource_id)?;
                let p: PilotCapabilitiesPayload = parse_params(payload)?;
                let ttl = p.ttl_secs.unwrap_or(7 * 86_400);
                let op_ttl = p.operate_ttl_secs.unwrap_or(86_400);
                let summary = match p.fleet_operate {
                    Some(true) => format!(
                        "Grant audited Level 2 Fleet Operate (fleet.operate, {op_ttl}s TTL) + Level 1 Observe to Pilot device {id}"
                    ),
                    Some(false) => format!(
                        "Revoke Level 2 Fleet Operate from Pilot device {id} (observe={})",
                        p.fleet_observe
                    ),
                    None if p.fleet_observe => format!(
                        "Grant read-only Fleet Commander (fleet.observe) to Pilot device {id} ({ttl}s TTL)"
                    ),
                    None => format!("Revoke Fleet Commander capabilities from Pilot device {id}"),
                };
                let mut warnings = Vec::new();
                if p.fleet_observe {
                    warnings.push(
                        "Grants read-only Hub federation telemetry, Outpost health, endpoint catalog, and routing explain access to this specific device (excludes client DIRECT traffic and all secrets).".into(),
                    );
                }
                if p.fleet_operate == Some(true) {
                    warnings.push(
                        "HIGH RISK: Grants allowlisted audited write actions (device/subscription/routing updates via two-phase OperationsCommit) for up to 7 days. VPS bootstrap, break-glass recovery, and vault/cert keys remain strictly forbidden.".into(),
                    );
                }
                Ok(PlanImpact {
                    summary,
                    affected_objects: vec![format!("pilot_device:{id}")],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "device_id": id,
                        "fleet_observe": p.fleet_observe,
                        "ttl_secs": if p.fleet_observe { Some(ttl) } else { None },
                        "fleet_operate": p.fleet_operate,
                        "operate_ttl_secs": if p.fleet_operate == Some(true) { Some(op_ttl) } else { None },
                    }),
                    warnings,
                })
            }
            Action::ServiceProbesSet => {
                let p: ServiceProbesSetPayload = parse_params(payload)?;
                ftlnav_spec::native_pairing::validate_service_probes(&p.service_probes).map_err(
                    |_| {
                        ErrorBody::new(
                            ErrorCode::ValidationFailed,
                            "invalid service_probes entries (must be <= 64 unique entries with valid https:// URLs)",
                        )
                    },
                )?;
                let count = if p.service_probes.is_empty() {
                    ftlnav_spec::native_pairing::default_service_probes().len()
                } else {
                    p.service_probes.len()
                };
                Ok(PlanImpact {
                    summary: format!(
                        "Update Hub-synced Service Probe catalog ({count} services) for Console & paired Pilot devices"
                    ),
                    affected_objects: vec!["hub:service_probes".into()],
                    affects_connections: false,
                    requires_restart: false,
                    diff: json!({
                        "count": count,
                        "reset_to_default": p.service_probes.is_empty(),
                    }),
                    warnings: vec![],
                })
            }
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is not supported on Hub",
            )),
        }
    }

    /// Executes synchronous Hub mutations by calling `App::admin(Command::...)`.
    pub(crate) fn v2_execute_sync(
        &mut self,
        action: Action,
        resource_id: Option<&str>,
        payload: &Value,
    ) -> SyncExecResult {
        match action {
            Action::UserCreate => {
                let p: NamePayload = parse_params(payload)?;
                let res = self
                    .admin(Command::UserAdd { name: p.name })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::UserRename => {
                let id = require_resource_uuid(resource_id)?;
                let p: NamePayload = parse_params(payload)?;
                let res = self
                    .admin(Command::UserRename { id, name: p.name })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::UserSetEnabled => {
                let id = require_resource_uuid(resource_id)?;
                let p: EnabledPayload = parse_params(payload)?;
                let res = self
                    .admin(Command::UserEnable {
                        id,
                        enabled: p.enabled,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::UserDelete => {
                let id = require_resource_uuid(resource_id)?;
                let res = self.admin(Command::UserDelete { id }).map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::DeviceCreate => {
                let p: DeviceCreatePayload = parse_params(payload)?;
                let user = parse_uuid(&p.user_id)?;
                let res = self
                    .admin(Command::DeviceAdd { user, name: p.name })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::DeviceRename => {
                let id = require_resource_uuid(resource_id)?;
                let p: NamePayload = parse_params(payload)?;
                let res = self
                    .admin(Command::DeviceRename { id, name: p.name })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::DeviceSetEnabled => {
                let id = require_resource_uuid(resource_id)?;
                let p: EnabledPayload = parse_params(payload)?;
                let res = self
                    .admin(Command::DeviceEnable {
                        id,
                        enabled: p.enabled,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::DeviceRevoke => {
                let id = require_resource_uuid(resource_id)?;
                let p: DeviceRevokePayload = parse_params(payload)?;
                let res = self
                    .admin(Command::DeviceRevoke {
                        id,
                        delete: p.delete,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::SubscriptionOnboard => {
                let p: OnboardPayload = parse_params(payload)?;
                let user = p.user_id.as_deref().map(parse_uuid).transpose()?;
                let device = p.device_id.as_deref().map(parse_uuid).transpose()?;
                let profile = p.to_profile_edit()?;
                let raw = self
                    .admin(Command::Onboard {
                        user,
                        user_name: p.user_name,
                        device,
                        device_name: p.device_name,
                        profile,
                    })
                    .map_err(domain_err)?;
                let url = raw["url"].as_str().unwrap_or_default().to_owned();
                let sub_id_str = raw["subscription_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let sub_id = parse_uuid(&sub_id_str)?;
                let (url_gen, digest_hex, managed) = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&sub_id)
                    .map(|s| {
                        (
                            s.url_generation,
                            hex::encode(s.digest_bytes()),
                            s.delivery_mode == DeliveryMode::Managed,
                        )
                    })
                    .unwrap_or((1, String::new(), false));
                let summary = json!({
                    "user_id": raw["user_id"],
                    "device_id": raw["device_id"],
                    "subscription_id": raw["subscription_id"],
                    "url_generation": url_gen,
                    "delivery_mode": if managed { "managed" } else { "digest_only" },
                    "url_delivery_ready": true,
                });
                let notice = if managed {
                    "Protected subscription link. Stored encrypted in Hub managed vault; authorized repeat reveal is available."
                } else {
                    "One-time protected subscription link. Save now; stored digest is irreversible."
                };
                let delivery = (
                    "subscription_url".into(),
                    json!({
                        "subscription_id": raw["subscription_id"],
                        "url_generation": url_gen,
                        "url": url,
                    }),
                    notice.into(),
                );
                let binding = DeliveryBinding {
                    instance_id: self.instance_id_string(),
                    subscription_id: sub_id_str,
                    url_generation: url_gen,
                    digest_hex,
                };
                Ok((summary, Some(delivery), Some(binding)))
            }
            Action::SubscriptionCreate => {
                let p: SubCreatePayload = parse_params(payload)?;
                let device = parse_uuid(&p.device_id)?;
                let profile = p.to_profile_edit()?;
                let raw = self
                    .admin(Command::SubCreate { device, profile })
                    .map_err(domain_err)?;
                let url = raw["url"].as_str().unwrap_or_default().to_owned();
                let sub_id_str = raw["subscription_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let sub_id = parse_uuid(&sub_id_str)?;
                let (url_gen, digest_hex, managed) = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&sub_id)
                    .map(|s| {
                        (
                            s.url_generation,
                            hex::encode(s.digest_bytes()),
                            s.delivery_mode == DeliveryMode::Managed,
                        )
                    })
                    .unwrap_or((1, String::new(), false));
                let summary = json!({
                    "subscription_id": raw["subscription_id"],
                    "url_generation": url_gen,
                    "delivery_mode": if managed { "managed" } else { "digest_only" },
                    "url_delivery_ready": true,
                });
                let notice = if managed {
                    "Protected subscription link. Stored encrypted in Hub managed vault; authorized repeat reveal is available."
                } else {
                    "One-time protected subscription link. Save now; stored digest is irreversible."
                };
                let delivery = (
                    "subscription_url".into(),
                    json!({
                        "subscription_id": raw["subscription_id"],
                        "url_generation": url_gen,
                        "url": url,
                    }),
                    notice.into(),
                );
                let binding = DeliveryBinding {
                    instance_id: self.instance_id_string(),
                    subscription_id: sub_id_str,
                    url_generation: url_gen,
                    digest_hex,
                };
                Ok((summary, Some(delivery), Some(binding)))
            }
            Action::SubscriptionEdit => {
                let id = require_resource_uuid(resource_id)?;
                let p: ProfilePayload = parse_params(payload)?;
                let profile = p.to_profile_edit()?;
                let res = self
                    .admin(Command::SubEdit { id, profile })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::SubscriptionTransition => {
                let id = require_resource_uuid(resource_id)?;
                let p: TransitionPayload = parse_params(payload)?;
                let res = self
                    .admin(Command::SubTransition { id, phase: p.phase })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::SubscriptionRotateUrl => {
                let id = require_resource_uuid(resource_id)?;
                let raw = self
                    .admin(Command::SubRotateUrl { id })
                    .map_err(domain_err)?;
                let url = raw["url"].as_str().unwrap_or_default().to_owned();
                let (url_gen, digest_hex, managed) = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .map(|s| {
                        (
                            s.url_generation,
                            hex::encode(s.digest_bytes()),
                            s.delivery_mode == DeliveryMode::Managed,
                        )
                    })
                    .unwrap_or((1, String::new(), false));
                let summary = json!({
                    "subscription_id": raw["subscription_id"],
                    "url_generation": url_gen,
                    "delivery_mode": if managed { "managed" } else { "digest_only" },
                    "url_rotated": true,
                    "proxy_credentials_rotated": false,
                    "url_delivery_ready": true,
                });
                let notice = if managed {
                    "Rotated subscription URL (sealed in Hub managed vault). Previous link is invalid; proxy credentials unchanged."
                } else {
                    "Rotated one-time subscription URL. Previous link is invalid; proxy credentials unchanged."
                };
                let delivery = (
                    "subscription_url".into(),
                    json!({
                        "subscription_id": raw["subscription_id"],
                        "url_generation": url_gen,
                        "url": url,
                    }),
                    notice.into(),
                );
                let binding = DeliveryBinding {
                    instance_id: self.instance_id_string(),
                    subscription_id: id.to_string(),
                    url_generation: url_gen,
                    digest_hex,
                };
                Ok((summary, Some(delivery), Some(binding)))
            }
            Action::SubscriptionRotateCredentials => {
                let id = require_resource_uuid(resource_id)?;
                let res = self
                    .admin(Command::SubRotateCredentials { id })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::SubscriptionExport => {
                let id = require_resource_uuid(resource_id)?;
                let p: ExportPayload = parse_secret_params(payload)?;
                let raw = self
                    .admin(Command::ExportSubscription {
                        id,
                        url: p.url,
                        yaml: p.yaml,
                    })
                    .map_err(domain_err)?;
                let snapshot = raw
                    .get("snapshot")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let summary = json!({
                    "subscription_id": raw["subscription_id"],
                    "published": raw["published"],
                    "expected": raw["expected"],
                    "ready": raw["ready"],
                    "yaml_delivery_ready": snapshot.is_some(),
                });
                let (url_gen, digest_hex) = self
                    .data
                    .accounts
                    .subscriptions
                    .get(&id)
                    .map(|s| (s.url_generation, hex::encode(s.digest_bytes())))
                    .unwrap_or((1, String::new()));
                let binding = snapshot.as_ref().map(|_| DeliveryBinding {
                    instance_id: self.instance_id_string(),
                    subscription_id: id.to_string(),
                    url_generation: url_gen,
                    digest_hex,
                });
                let delivery = snapshot.map(|yaml| {
                    (
                        "subscription_yaml".into(),
                        json!({
                            "subscription_id": raw["subscription_id"],
                            "yaml": yaml,
                        }),
                        "One-time static YAML snapshot. Static files do not auto-refresh and include proxy credentials."
                            .into(),
                    )
                });
                Ok((summary, delivery, binding))
            }
            Action::SubscriptionDeliveryImport => {
                let id = require_resource_uuid(resource_id)?;
                let p: DeliveryImportPayload = parse_secret_params(payload)?;
                let res = self
                    .admin(Command::ImportSubscriptionDelivery { id, url: p.url })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::SubscriptionDeliveryMode => {
                let p: DeliveryModePayload = parse_params(payload)?;
                let sub_id = if p.scope == "subscription" {
                    Some(require_resource_uuid(resource_id)?)
                } else {
                    None
                };
                let res = self
                    .admin(Command::SetDeliveryMode {
                        subscription_id: sub_id,
                        mode: p.mode,
                        purge_existing: p.purge_existing,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::RoutingSetDefault => {
                let p: DefaultPolicyPayload = parse_params(payload)?;
                let policy: PolicyName = p.policy.parse().map_err(validation_err)?;
                let routing_mode = p
                    .routing_mode
                    .as_deref()
                    .map(|raw| raw.parse::<RoutingMode>().map_err(validation_err))
                    .transpose()?;
                let group_naming_preset = p
                    .group_naming_preset
                    .as_deref()
                    .map(|raw| raw.parse::<GroupNamingPreset>().map_err(validation_err))
                    .transpose()?;
                let res = self
                    .admin(Command::SetPolicyDefault {
                        policy,
                        routing_mode,
                        group_naming_preset,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::FederationInvite => {
                let raw = self.admin(Command::Invite).map_err(domain_err)?;
                let expires_utc = raw["expires_at"].as_i64().and_then(v1::utc);
                let summary = json!({
                    "invitation_id": raw["invitation_id"],
                    "hub_id": raw["hub_id"],
                    "origin": raw["origin"],
                    "expires_at": expires_utc,
                    "invitation_delivery_ready": true,
                });
                let delivery = (
                    "federation_invitation".into(),
                    json!({
                        "invitation_id": raw["invitation_id"],
                        "hub_id": raw["hub_id"],
                        "origin": raw["origin"],
                        "invitation": raw["invitation"],
                        "expires_at": expires_utc,
                    }),
                    "One-time federation invitation token. Transfer confidentially to the target Outpost."
                        .into(),
                );
                Ok((summary, Some(delivery), None))
            }
            Action::FederationInviteCancel => {
                let id = require_resource_uuid(resource_id)?;
                let res = self
                    .admin(Command::InviteCancel { id })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::FederationApprove => {
                let id = require_resource_uuid(resource_id)?;
                let p: ApprovePayload = parse_params(payload)?;
                let res = self
                    .admin(Command::Approve { id, code: p.code })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::FederationRevokePair => {
                let id = require_resource_uuid(resource_id)?;
                let p: RevokePairPayload = parse_params(payload)?;
                let res = self
                    .admin(Command::RevokePair {
                        id,
                        immediate: p.immediate,
                    })
                    .map_err(domain_err)?;
                Ok((res, None, None))
            }
            Action::BackupCreate => {
                let backup = self.backup();
                let bytes = serde_json::to_vec_pretty(&backup)
                    .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode backup failed"))?;
                let sha256 = hex::encode(Sha256::digest(&bytes));
                let dir = self.database.root().join("backups");
                if !dir.exists() {
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&dir)
                        .map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "create backup directory failed")
                        })?;
                }
                let filename = format!("hub-settings-{}.json", &sha256[..12]);
                let target = dir.join(&filename);
                if !target.exists() {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&target)
                        .map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "write backup file failed")
                        })?;
                    file.write_all(&bytes)
                        .and_then(|_| file.sync_all())
                        .map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "flush backup file failed")
                        })?;
                }
                Ok((
                    json!({
                        "filename": filename,
                        "bytes": bytes.len(),
                        "sha256": sha256,
                        "format": backup.format,
                        "includes_private_keys": false,
                        "restore_entry": "ftlnav-hub backup restore <FILE>",
                    }),
                    None,
                    None,
                ))
            }
            Action::PilotPairingIssue => {
                let p: PilotPairingIssuePayload = parse_params(payload)?;
                let sub_id = parse_uuid(&p.subscription_id)?;
                let (account_id, logical_device_id, default_label, scope) =
                    self.subscription_pilot_scope(sub_id).map_err(domain_err)?;
                let label = p
                    .device_label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or(default_label);
                let now = federation::now();
                let issued = self
                    .pilot_pairing
                    .issue_invitation(
                        self.config.hub_id,
                        &self.config.origin,
                        account_id,
                        logical_device_id,
                        sub_id,
                        label,
                        scope,
                        p.ttl_secs,
                        now,
                    )
                    .map_err(domain_err)?;
                let expires_utc = v1::utc(issued.record.expires_at);
                let summary = json!({
                    "invitation_id": issued.record.invitation_id,
                    "subscription_id": sub_id,
                    "scope_count": issued.record.scope.len(),
                    "expires_at": expires_utc,
                    "hub_key_fingerprint": issued.hub_key_fingerprint,
                    "invitation_delivery_ready": true,
                });
                let delivery = (
                    "pilot_pairing_invitation".into(),
                    json!({
                        "invitation_id": issued.record.invitation_id,
                        "subscription_id": sub_id,
                        "carrier": issued.carrier,
                        "hub_id": self.config.hub_id,
                        "hub_origin": self.config.origin,
                        "hub_verify_key": issued.hub_verify_key,
                        "hub_key_fingerprint": issued.hub_key_fingerprint,
                        "expires_at": expires_utc,
                    }),
                    "One-time Native Pairing v1 invitation carrier. Transfer confidentially to Pilot and verify the 6-digit comparison code before approving."
                        .into(),
                );
                Ok((summary, Some(delivery), None))
            }
            Action::PilotPairingApprove => {
                let id = require_resource_uuid(resource_id)?;
                let p: PilotApprovePayload = parse_params(payload)?;
                let record = self
                    .pilot_pairing
                    .approve_invitation(id, &p.comparison_code, federation::now())
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "invitation_id": record.invitation_id,
                        "status": record.status,
                        "approved_at": record.approved_at.and_then(v1::utc),
                    }),
                    None,
                    None,
                ))
            }
            Action::PilotPairingCancel => {
                let id = require_resource_uuid(resource_id)?;
                let record = self
                    .pilot_pairing
                    .cancel_invitation(id)
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "invitation_id": record.invitation_id,
                        "status": record.status,
                    }),
                    None,
                    None,
                ))
            }
            Action::PilotDeviceReapprove => {
                let id = require_resource_uuid(resource_id)?;
                let dev = self
                    .pilot_pairing
                    .reapprove_device(id, federation::now())
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "device_id": dev.device_id,
                        "approved_at": v1::utc(dev.approved_at),
                        "reapprove_at": v1::utc(dev.reapprove_at),
                    }),
                    None,
                    None,
                ))
            }
            Action::PilotDeviceRevoke => {
                let id = require_resource_uuid(resource_id)?;
                let dev = self
                    .pilot_pairing
                    .revoke_device(id, federation::now())
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "device_id": dev.device_id,
                        "revoked": dev.revoked,
                        "revoked_at": dev.revoked_at.and_then(v1::utc),
                    }),
                    None,
                    None,
                ))
            }
            Action::PilotDeviceSetCapabilities => {
                let id = require_resource_uuid(resource_id)?;
                let p: PilotCapabilitiesPayload = parse_params(payload)?;
                let now = federation::now();
                let dev = self
                    .pilot_pairing
                    .set_device_fleet_capabilities(
                        id,
                        p.fleet_observe,
                        p.ttl_secs,
                        p.fleet_operate,
                        p.operate_ttl_secs,
                        now,
                    )
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "device_id": dev.device_id,
                        "fleet_observe_enabled": dev.fleet_observe_enabled,
                        "fleet_observe_active": dev.is_fleet_observe_active(now),
                        "fleet_observe_expires_at": dev.fleet_observe_expires_at.and_then(v1::utc),
                        "fleet_operate_enabled": dev.fleet_operate_enabled,
                        "fleet_operate_active": dev.is_fleet_operate_active(now),
                        "fleet_operate_expires_at": dev.fleet_operate_expires_at.and_then(v1::utc),
                    }),
                    None,
                    None,
                ))
            }
            Action::ServiceProbesSet => {
                let p: ServiceProbesSetPayload = parse_params(payload)?;
                let (probes, revision) = self
                    .pilot_pairing
                    .set_service_probes(p.service_probes)
                    .map_err(domain_err)?;
                Ok((
                    json!({
                        "service_probes": probes,
                        "service_probes_revision": revision,
                    }),
                    None,
                    None,
                ))
            }
            _ => Err(ErrorBody::new(
                ErrorCode::NotSupported,
                "action is handled asynchronously or unsupported on Hub",
            )),
        }
    }
}

fn rules_summary(root: &std::path::Path) -> Value {
    match rules::current(root) {
        Ok(Some(version)) => {
            let updated_at = root
                .join("rules/current.json")
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .and_then(v1::utc);
            json!({
                "status": "ready",
                "id": version.id,
                "source": version.source,
                "updated_at": updated_at,
                "rule_count": version.files.len(),
                "files": version.files,
            })
        }
        Ok(None) => json!({
            "status": "empty",
            "id": Value::Null,
            "source": Value::Null,
            "updated_at": Value::Null,
            "rule_count": 0,
            "files": [],
        }),
        Err(_) => json!({
            "status": "unavailable",
            "id": Value::Null,
            "source": Value::Null,
            "updated_at": Value::Null,
            "rule_count": 0,
            "files": [],
        }),
    }
}

fn validate_onboard_endpoints(app: &App, selected: &[Scope]) -> Result<(), ErrorBody> {
    let available: std::collections::BTreeSet<Scope> = app
        .data
        .federation
        .catalog()
        .into_iter()
        .filter(|(_, _, ep)| ep.enabled && ep.health == ftlnav_spec::EndpointHealth::Ready)
        .map(|(pair, _, ep)| Scope {
            pair,
            endpoint: ep.endpoint_id,
        })
        .collect();
    let unique: std::collections::BTreeSet<Scope> = selected.iter().copied().collect();
    if unique.len() != selected.len() || !selected.iter().all(|s| available.contains(s)) {
        return Err(ErrorBody::new(
            ErrorCode::ValidationFailed,
            "select distinct, currently ready, authorized endpoints",
        ));
    }
    Ok(())
}

pub(crate) fn parse_params<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, ErrorBody> {
    serde_json::from_value(value.clone())
        .map_err(|e| ErrorBody::new(ErrorCode::ValidationFailed, e.to_string()))
}

/// Static non-echoing parser for secret-bearing payloads so invalid bearer URLs
/// are never reflected in `ErrorBody` messages or logs.
pub(crate) fn parse_secret_params<T: for<'de> Deserialize<'de>>(
    value: &Value,
) -> Result<T, ErrorBody> {
    serde_json::from_value(value.clone()).map_err(|_| {
        ErrorBody::new(
            ErrorCode::ValidationFailed,
            "invalid secret-bearing delivery payload",
        )
    })
}

pub(crate) fn parse_uuid(value: &str) -> Result<Uuid, ErrorBody> {
    Uuid::parse_str(value).map_err(|_| ErrorBody::new(ErrorCode::ValidationFailed, "invalid UUID"))
}

fn require_resource_uuid(resource_id: Option<&str>) -> Result<Uuid, ErrorBody> {
    let raw = resource_id
        .ok_or_else(|| ErrorBody::new(ErrorCode::ValidationFailed, "resource_id is required"))?;
    parse_uuid(raw)
}

fn validation_err(err: anyhow::Error) -> ErrorBody {
    ErrorBody::new(ErrorCode::ValidationFailed, err.to_string())
}

pub(crate) fn domain_err(err: anyhow::Error) -> ErrorBody {
    let text = err.to_string();
    let lower = text.to_ascii_lowercase();
    let code = if lower.contains("revision_conflict:") {
        ErrorCode::RevisionConflict
    } else if lower.contains("forbidden:") {
        ErrorCode::Forbidden
    } else if lower.contains("vault is unavailable")
        || lower.contains("vault is not ready")
        || lower.contains("vault_unavailable")
        || lower.contains("ciphertext not found")
        || lower.contains("aead authentication failed")
        || lower.contains("mode 0600")
        || lower.contains("mode 0700")
        || lower.contains("hard links")
    {
        ErrorCode::Unavailable
    } else if lower.contains("unknown ") {
        ErrorCode::NotFound
    } else if lower.contains("not_supported") || lower.contains("unsupported") {
        ErrorCode::NotSupported
    } else {
        ErrorCode::ValidationFailed
    };
    ErrorBody::new(code, text)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PilotPairingIssuePayload {
    subscription_id: String,
    #[serde(default)]
    device_label: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PilotApprovePayload {
    comparison_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PilotCapabilitiesPayload {
    fleet_observe: bool,
    #[serde(default)]
    ttl_secs: Option<i64>,
    #[serde(default)]
    fleet_operate: Option<bool>,
    #[serde(default)]
    operate_ttl_secs: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceProbesSetPayload {
    service_probes: Vec<ftlnav_spec::native_pairing::ServiceProbeEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamePayload {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnabledPayload {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceCreatePayload {
    user_id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRevokePayload {
    #[serde(default)]
    delete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilePayload {
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    routing_mode: Option<String>,
    #[serde(default)]
    group_naming_preset: Option<String>,
    #[serde(default)]
    overrides: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<Vec<Scope>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    /// Null/omitted for indefinite when creating, or RFC3339/unix seconds.
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    indefinite: Option<bool>,
}

impl ProfilePayload {
    fn to_profile_edit(&self) -> Result<ProfileEdit, ErrorBody> {
        let policy = self
            .policy
            .as_deref()
            .map(|p| p.parse::<PolicyName>().map_err(validation_err))
            .transpose()?;
        let routing_mode = self
            .routing_mode
            .as_deref()
            .map(|r| r.parse::<RoutingMode>().map_err(validation_err))
            .transpose()?;
        let group_naming_preset = self
            .group_naming_preset
            .as_deref()
            .map(|g| g.parse::<GroupNamingPreset>().map_err(validation_err))
            .transpose()?;
        let overrides = self
            .overrides
            .as_ref()
            .map(|items| {
                let parsed: Vec<Override> = items
                    .iter()
                    .map(|raw| Override::parse(raw).map_err(validation_err))
                    .collect::<Result<_, _>>()?;
                policy::normalize_overrides(&parsed).map_err(validation_err)
            })
            .transpose()?;
        let groups = self
            .groups
            .as_ref()
            .map(|items| {
                items
                    .iter()
                    .map(|raw| raw.parse::<GroupSpec>().map_err(validation_err))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let expires_at = if self.indefinite == Some(true) {
            Some(i64::MAX)
        } else {
            self.expires_at
        };
        Ok(ProfileEdit {
            policy,
            routing_mode,
            group_naming_preset,
            overrides,
            scope: self.scope.clone(),
            groups,
            expires_at,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnboardPayload {
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    routing_mode: Option<String>,
    #[serde(default)]
    group_naming_preset: Option<String>,
    #[serde(default)]
    overrides: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<Vec<Scope>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    indefinite: Option<bool>,
}

impl OnboardPayload {
    fn to_profile_edit(&self) -> Result<ProfileEdit, ErrorBody> {
        ProfilePayload {
            policy: self.policy.clone(),
            routing_mode: self.routing_mode.clone(),
            group_naming_preset: self.group_naming_preset.clone(),
            overrides: self.overrides.clone(),
            scope: self.scope.clone(),
            groups: self.groups.clone(),
            expires_at: self.expires_at,
            indefinite: self.indefinite,
        }
        .to_profile_edit()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubCreatePayload {
    device_id: String,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    routing_mode: Option<String>,
    #[serde(default)]
    group_naming_preset: Option<String>,
    #[serde(default)]
    overrides: Option<Vec<String>>,
    #[serde(default)]
    scope: Option<Vec<Scope>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    indefinite: Option<bool>,
}

impl SubCreatePayload {
    fn to_profile_edit(&self) -> Result<ProfileEdit, ErrorBody> {
        ProfilePayload {
            policy: self.policy.clone(),
            routing_mode: self.routing_mode.clone(),
            group_naming_preset: self.group_naming_preset.clone(),
            overrides: self.overrides.clone(),
            scope: self.scope.clone(),
            groups: self.groups.clone(),
            expires_at: self.expires_at,
            indefinite: self.indefinite,
        }
        .to_profile_edit()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionPayload {
    phase: Phase,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPayload {
    url: String,
    #[serde(default = "default_true")]
    yaml: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryImportPayload {
    url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryModePayload {
    scope: String,
    mode: DeliveryMode,
    #[serde(default)]
    purge_existing: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultPolicyPayload {
    policy: String,
    #[serde(default)]
    routing_mode: Option<String>,
    #[serde(default)]
    group_naming_preset: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RulesStagePayload {
    pub directory: String,
    pub manifest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RulesActivatePayload {
    pub id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RulesRollbackPayload {
    #[serde(default)]
    pub expected_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovePayload {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokePairPayload {
    #[serde(default)]
    immediate: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use ftlnav_ops::local_admin_v2::{
        CommitOutcome, CommitParams, CommitReady, DeliveryParams, OperationCoordinator,
        OperationState, PlanParams,
    };

    fn test_app() -> (std::path::PathBuf, App) {
        let dir = std::env::temp_dir().join(format!("ftlnav-hub-v2-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let config = Config {
            hub_id: Uuid::new_v4(),
            name: "test-hub".into(),
            bind: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://hub.example.test:8443".into(),
            tls_cert: dir.join("cert.pem"),
            tls_key: dir.join("key.pem"),
            tls_ca: None,
            lease_secs: 600,
            default_policy: PolicyName::CnWhitelistV1,
            default_routing_mode: RoutingMode::ClientManaged,
            default_group_naming_preset: GroupNamingPreset::MinimalEn,
            fallback_probe: None,
            delivery_mode: None,
            delivery_schema: None,
        };
        let app = App::open(&dir, config).unwrap();
        (dir, app)
    }

    #[test]
    fn v2_plan_commit_cli_parity_conflict_and_onetime_delivery() {
        let (dir, mut app) = test_app();
        let mut coord = OperationCoordinator::open(&dir);
        let now = v2::now_unix();

        // Outpost-only methods/actions rejected on Hub.
        assert_eq!(
            app.v2_read_sync(Method::CoresCatalog, &json!({}))
                .unwrap_err()
                .code,
            ErrorCode::NotSupported
        );
        assert_eq!(
            app.v2_plan(Action::EndpointEdit, None, &json!({}))
                .unwrap_err()
                .code,
            ErrorCode::NotSupported
        );

        // Plan & commit user creation.
        let rev0 = app.state_revision();
        let p = PlanParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            action: Action::UserCreate,
            resource_id: None,
            if_revision: Some(rev0.clone()),
            if_digest: None,
            idempotency_key: "k-user-1".into(),
            payload: json!({"name": "alice"}),
        };
        let impact = app.v2_plan(p.action, None, &p.payload).unwrap();
        let plan = coord.create_plan(&p, &rev0, None, impact, now).unwrap();

        // Simulate concurrent CLI mutation before commit -> revision_conflict!
        app.admin(Command::UserAdd {
            name: "cli-bob".into(),
        })
        .unwrap();
        let rev_cli = app.state_revision();
        assert_ne!(rev0, rev_cli);
        let commit = CommitParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            plan_id: plan.plan_id.clone(),
            idempotency_key: "k-user-1".into(),
            expected_revision: Some(rev0),
            expected_digest: None,
            confirm: true,
        };
        assert_eq!(
            coord
                .prepare_commit(&commit, &rev_cli, None, now)
                .unwrap_err()
                .code,
            ErrorCode::RevisionConflict
        );

        // Re-plan against current revision and commit cleanly.
        let p2 = PlanParams {
            if_revision: Some(rev_cli.clone()),
            idempotency_key: "k-user-2".into(),
            ..p
        };
        let impact2 = app.v2_plan(p2.action, None, &p2.payload).unwrap();
        let plan2 = coord
            .create_plan(&p2, &rev_cli, None, impact2, now)
            .unwrap();
        let commit2 = CommitParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            plan_id: plan2.plan_id,
            idempotency_key: "k-user-2".into(),
            expected_revision: Some(rev_cli),
            expected_digest: None,
            confirm: true,
        };
        let CommitReady::Execute(ticket) = coord
            .prepare_commit(&commit2, &app.state_revision(), None, now)
            .unwrap()
        else {
            panic!("expected execute");
        };
        let (summary, delivery, _) = app
            .v2_execute_sync(
                ticket.action,
                ticket.resource_id.as_deref(),
                &ticket.payload,
            )
            .unwrap();
        assert!(delivery.is_none());
        let rec = coord
            .record_outcome(
                &ticket,
                CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: app.state_revision(),
                    summary: Some(summary),
                    error: None,
                    delivery: None,
                },
                now,
            )
            .unwrap();
        assert_eq!(rec.state, OperationState::Succeeded);

        // CLI UserList and v2 UsersList see the exact same 2 users!
        let v2_users = app.v2_read_sync(Method::UsersList, &json!({})).unwrap();
        assert_eq!(v2_users["total"], 2);
        let cli_users = app.admin(Command::UserList).unwrap();
        assert_eq!(cli_users["users"].as_object().unwrap().len(), 2);

        // Federation invite uses one-time delivery and never leaks secret in summary or journal.
        let rev_inv = app.state_revision();
        let pinv = PlanParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            action: Action::FederationInvite,
            resource_id: None,
            if_revision: Some(rev_inv.clone()),
            if_digest: None,
            idempotency_key: "k-inv-1".into(),
            payload: json!({}),
        };
        let inv_impact = app.v2_plan(pinv.action, None, &pinv.payload).unwrap();
        let inv_plan = coord
            .create_plan(&pinv, &rev_inv, None, inv_impact, now)
            .unwrap();
        let inv_commit = CommitParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            plan_id: inv_plan.plan_id,
            idempotency_key: "k-inv-1".into(),
            expected_revision: Some(rev_inv),
            expected_digest: None,
            confirm: true,
        };
        let CommitReady::Execute(inv_ticket) = coord
            .prepare_commit(&inv_commit, &app.state_revision(), None, now)
            .unwrap()
        else {
            panic!("expected execute");
        };
        let (inv_summary, inv_delivery, _) = app
            .v2_execute_sync(inv_ticket.action, None, &inv_ticket.payload)
            .unwrap();
        assert!(inv_summary.get("invitation").is_none());
        let inv_rec = coord
            .record_outcome(
                &inv_ticket,
                CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: app.state_revision(),
                    summary: Some(inv_summary),
                    error: None,
                    delivery: inv_delivery,
                },
                now,
            )
            .unwrap();
        assert!(inv_rec.has_delivery);
        let delivered = coord
            .consume_delivery(
                &DeliveryParams {
                    actor_id: "op".into(),
                    session_id: "s1".into(),
                    operation_id: inv_rec.operation_id.clone(),
                },
                now,
            )
            .unwrap();
        assert_eq!(delivered.kind, "federation_invitation");
        assert!(delivered.content["invitation"].as_str().unwrap().len() == 64);
        let journal = std::fs::read_to_string(dir.join("v2-operations.json")).unwrap();
        assert!(!journal.contains(delivered.content["invitation"].as_str().unwrap()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_delivery_import_mode_switch_rotation_and_canary_hygiene() {
        let (dir, mut app) = test_app();
        let mut coord = OperationCoordinator::open(&dir);
        let now = v2::now_unix();

        // 1. Default upgraded/digest-only instance has no vault files and delivery capability advertised.
        let caps = app.v2_capabilities();
        let dlv_cap = caps.delivery.expect("delivery.v1 capability present");
        assert_eq!(dlv_cap.api_version, 1);
        assert_eq!(dlv_cap.default_mode, "digest_only");
        assert_eq!(dlv_cap.vault_status, "not_initialized");
        assert!(!dir.join("delivery-vault.json").exists());

        // 2. Create user, device, and digest-only subscription.
        let user = app
            .admin(Command::UserAdd {
                name: "Alice".into(),
            })
            .unwrap();
        let uid: Uuid = serde_json::from_value(user["id"].clone()).unwrap();
        let dev = app
            .admin(Command::DeviceAdd {
                user: uid,
                name: "Duo".into(),
            })
            .unwrap();
        let did: Uuid = serde_json::from_value(dev["id"].clone()).unwrap();
        let created = app
            .admin(Command::SubCreate {
                device: did,
                profile: ProfileEdit::default(),
            })
            .unwrap();
        let sub_id: Uuid = serde_json::from_value(created["subscription_id"].clone()).unwrap();
        let orig_url = created["url"].as_str().unwrap().to_owned();
        let orig_token = orig_url.rsplit('/').next().unwrap().to_owned();

        // Digest-only sub shows external_holder, cannot reveal, can import.
        let view0 = app
            .v2_read_sync(Method::SubscriptionsGet, &json!({"id": sub_id}))
            .unwrap();
        assert_eq!(view0["delivery_mode"], "digest_only");
        assert_eq!(view0["delivery_status"], "external_holder");
        assert_eq!(view0["can_reveal"], false);
        assert_eq!(view0["can_import"], true);
        assert_eq!(view0["url_generation"], 1);
        assert!(app.reveal_managed(sub_id, None, false).is_err());

        // 3. Negative imports: wrong origin, wrong token, bad format rejected without changing state.
        assert!(
            app.v2_plan(
                Action::SubscriptionDeliveryImport,
                Some(&sub_id.to_string()),
                &json!({"url": format!("https://evil.test/s/{orig_token}")})
            )
            .is_err()
        );
        let wrong_hex = "ab".repeat(32);
        assert!(
            app.v2_plan(
                Action::SubscriptionDeliveryImport,
                Some(&sub_id.to_string()),
                &json!({"url": format!("https://hub.example.test:8443/s/{wrong_hex}")})
            )
            .is_err()
        );

        // 4. Lossless holder import via plan/commit preserves URL, digest, and url_generation=1!
        let rev_pre = app.state_revision();
        let imp_plan_params = PlanParams {
            actor_id: "op".into(),
            session_id: "s1".into(),
            action: Action::SubscriptionDeliveryImport,
            resource_id: Some(sub_id.to_string()),
            if_revision: Some(rev_pre.clone()),
            if_digest: None,
            idempotency_key: "k-imp-1".into(),
            payload: json!({"url": orig_url}),
        };
        let imp_impact = app
            .v2_plan(
                imp_plan_params.action,
                imp_plan_params.resource_id.as_deref(),
                &imp_plan_params.payload,
            )
            .unwrap();
        assert!(
            !serde_json::to_string(&imp_impact)
                .unwrap()
                .contains(&orig_token)
        );
        let imp_plan = coord
            .create_plan(&imp_plan_params, &rev_pre, None, imp_impact, now)
            .unwrap();
        let CommitReady::Execute(imp_ticket) = coord
            .prepare_commit(
                &CommitParams {
                    actor_id: "op".into(),
                    session_id: "s1".into(),
                    plan_id: imp_plan.plan_id,
                    idempotency_key: "k-imp-1".into(),
                    expected_revision: Some(rev_pre),
                    expected_digest: None,
                    confirm: true,
                },
                &app.state_revision(),
                None,
                now,
            )
            .unwrap()
        else {
            panic!("expected execute");
        };
        let (imp_summary, _, _) = app
            .v2_execute_sync(
                imp_ticket.action,
                imp_ticket.resource_id.as_deref(),
                &imp_ticket.payload,
            )
            .unwrap();
        assert_eq!(imp_summary["delivery_status"], "managed");
        assert_eq!(imp_summary["rotates_url"], false);
        coord
            .record_outcome(
                &imp_ticket,
                CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: app.state_revision(),
                    summary: Some(imp_summary),
                    error: None,
                    delivery: None,
                },
                now,
            )
            .unwrap();

        // 5. Repeatable reveal returns EXACT same URL without changing revision!
        let rev_before_reveal = app.state_revision();
        let r1 = app.reveal_managed(sub_id, Some(1), false).unwrap();
        let r2 = app.reveal_managed(sub_id, Some(1), false).unwrap();
        assert_eq!(&*r1.url, &orig_url);
        assert_eq!(&*r2.url, &orig_url);
        assert_eq!(app.state_revision(), rev_before_reveal);

        // 6. DeliveryBinding live drift check rejects after URL rotation!
        let binding_gen1 = DeliveryBinding {
            instance_id: app.instance_id_string(),
            subscription_id: sub_id.to_string(),
            url_generation: 1,
            digest_hex: r1.digest_hex.clone(),
        };
        assert!(app.validate_delivery_binding(&binding_gen1).is_ok());

        let rotated = app.admin(Command::SubRotateUrl { id: sub_id }).unwrap();
        let new_url = rotated["url"].as_str().unwrap().to_owned();
        assert_ne!(new_url, orig_url);
        assert_eq!(rotated["url_generation"], 2);
        assert_eq!(
            app.validate_delivery_binding(&binding_gen1)
                .unwrap_err()
                .code,
            ErrorCode::RevisionConflict
        );
        let r3 = app.reveal_managed(sub_id, Some(2), false).unwrap();
        assert_eq!(&*r3.url, &new_url);

        // 7. Switching managed -> digest_only removes ciphertext; switching back marks 'missing' without auto-rotating!
        app.admin(Command::SetDeliveryMode {
            subscription_id: Some(sub_id),
            mode: DeliveryMode::DigestOnly,
            purge_existing: false,
        })
        .unwrap();
        let view_dig = app
            .v2_read_sync(Method::SubscriptionsGet, &json!({"id": sub_id}))
            .unwrap();
        assert_eq!(view_dig["delivery_status"], "external_holder");
        assert!(app.reveal_managed(sub_id, None, false).is_err());

        app.admin(Command::SetDeliveryMode {
            subscription_id: Some(sub_id),
            mode: DeliveryMode::Managed,
            purge_existing: false,
        })
        .unwrap();
        let view_miss = app
            .v2_read_sync(Method::SubscriptionsGet, &json!({"id": sub_id}))
            .unwrap();
        assert_eq!(view_miss["delivery_status"], "missing");
        assert_eq!(view_miss["url_generation"], 2);
        assert_eq!(view_miss["can_reveal"], false);
        assert_eq!(view_miss["can_import"], true);

        // 8. Secret canary absent from journal, status, diagnostics, and subscription views!
        let new_token = new_url.rsplit('/').next().unwrap();
        let journal = std::fs::read_to_string(dir.join("v2-operations.json")).unwrap();
        let diag = serde_json::to_string(
            &app.v2_read_sync(Method::DiagnosticsSummary, &json!({}))
                .unwrap(),
        )
        .unwrap();
        let sublist = serde_json::to_string(
            &app.v2_read_sync(Method::SubscriptionsList, &json!({}))
                .unwrap(),
        )
        .unwrap();
        for tok in [&orig_token, new_token] {
            assert!(!journal.contains(tok));
            assert!(!diag.contains(tok));
            assert!(!sublist.contains(tok));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_federation_heartbeat_sync_preserves_state_revision_for_pending_plans() {
        use ftlnav_spec::{
            AppliedAuthorization, AppliedState, ClientParameters, ConnectionDisposition, Endpoint,
            Grant, PairBegin, PairConfirm, Protocol, ProxyCredential, Secret, SyncRequest, VERSION,
        };

        let (dir, mut app) = test_app();
        app.config.lease_secs = 60;
        let mut coord = OperationCoordinator::open(&dir);

        // Establish an active Hub <-> Outpost pair with 1 Hysteria2 endpoint.
        let inv = app
            .data
            .federation
            .issue(app.config.hub_id, &app.config.origin)
            .unwrap();
        let outpost_id = Uuid::new_v4();
        let raw_token = federation::new_token().unwrap();
        let token_digest = hex::encode(Sha256::digest(hex::decode(&raw_token.0).unwrap()));
        let status = app
            .begin(PairBegin {
                version: VERSION,
                hub_id: app.config.hub_id,
                outpost_id,
                attempt_id: Uuid::new_v4(),
                invitation: inv.invitation,
                token_digest,
                protocols: vec![Protocol::Hysteria2],
            })
            .unwrap();
        let pair_id = status.pair_id;
        app.admin(Command::Approve {
            id: pair_id,
            code: status.comparison_code,
        })
        .unwrap();

        let ep_id = Uuid::new_v4();
        let grant = Grant {
            pair_id,
            grant_id: Uuid::new_v4(),
            revision: 1,
            enabled: true,
            allowed_endpoint_ids: vec![ep_id],
            max_authorizations: 16,
            expires_at: federation::now() + 86_400,
        };
        let ep = Endpoint {
            endpoint_id: ep_id,
            display_name: "Bay 94 Hy2".into(),
            advertise_host: "outpost.example.test".into(),
            advertise_port: 28443,
            enabled: true,
            health: ftlnav_spec::EndpointHealth::Ready,
            parameters: ClientParameters::Hysteria2 {
                server_name: "outpost.example.test".into(),
            },
        };
        app.confirm(
            pair_id,
            &raw_token.0,
            PairConfirm {
                version: VERSION,
                hub_id: app.config.hub_id,
                outpost_id,
                grant: grant.clone(),
                endpoints: vec![ep.clone()],
            },
        )
        .unwrap();
        let sync1 = app
            .sync(
                pair_id,
                &raw_token.0,
                SyncRequest {
                    version: VERSION,
                    hub_id: app.config.hub_id,
                    outpost_id,
                    pair_id,
                    activate: true,
                    terminated: false,
                    grant: grant.clone(),
                    endpoint_revision: 1,
                    endpoints: vec![ep.clone()],
                    acknowledged_revision: 0,
                    applied: vec![],
                },
            )
            .unwrap();

        // Onboard user/device/subscription and publish initial credential via sync.
        let onboarded = app
            .admin(Command::Onboard {
                user: None,
                user_name: Some("Jerry".into()),
                device: None,
                device_name: Some("ZenBook Duo".into()),
                profile: ProfileEdit {
                    scope: Some(vec![Scope {
                        pair: pair_id,
                        endpoint: ep_id,
                    }]),
                    ..ProfileEdit::default()
                },
            })
            .unwrap();
        let sub_id: Uuid = serde_json::from_value(onboarded["subscription_id"].clone()).unwrap();
        let sync2 = app
            .sync(
                pair_id,
                &raw_token.0,
                SyncRequest {
                    version: VERSION,
                    hub_id: app.config.hub_id,
                    outpost_id,
                    pair_id,
                    activate: false,
                    terminated: false,
                    grant: grant.clone(),
                    endpoint_revision: 1,
                    endpoints: vec![ep.clone()],
                    acknowledged_revision: sync1.desired_revision,
                    applied: vec![],
                },
            )
            .unwrap();
        assert_eq!(sync2.desired.len(), 1);
        let authz_id = sync2.desired[0].authz_id;
        let cred = ProxyCredential::Hysteria2 {
            password: Secret("11".repeat(32)),
        };
        let sync3 = app
            .sync(
                pair_id,
                &raw_token.0,
                SyncRequest {
                    version: VERSION,
                    hub_id: app.config.hub_id,
                    outpost_id,
                    pair_id,
                    activate: false,
                    terminated: false,
                    grant: grant.clone(),
                    endpoint_revision: 1,
                    endpoints: vec![ep.clone()],
                    acknowledged_revision: sync2.desired_revision,
                    applied: vec![AppliedAuthorization {
                        authz_id,
                        endpoint_id: ep_id,
                        generation: 1,
                        status: AppliedState::Applied,
                        existing_connections: ConnectionDisposition::NotApplicable,
                        credential: Some(cred.clone()),
                        error_code: None,
                        observed_at: federation::now(),
                    }],
                },
            )
            .unwrap();

        // Operator opens Confirmation Modal (creates a plan for SubscriptionRotateUrl).
        let now_u = v2::now_unix();
        let rev_planned = app.state_revision();
        let plan_params = PlanParams {
            actor_id: "owner".into(),
            session_id: "sess-1".into(),
            action: Action::SubscriptionRotateUrl,
            resource_id: Some(sub_id.to_string()),
            if_revision: Some(rev_planned.clone()),
            if_digest: None,
            idempotency_key: "idem-rot-heartbeat".into(),
            payload: json!({}),
        };
        let impact = app
            .v2_plan(
                plan_params.action,
                plan_params.resource_id.as_deref(),
                &plan_params.payload,
            )
            .unwrap();
        let plan = coord
            .create_plan(&plan_params, &rev_planned, None, impact, now_u)
            .unwrap();

        // Force volatile binding.lease_until renewal + Pair.last_seen + observed_at heartbeat!
        app.data
            .accounts
            .subscriptions
            .get_mut(&sub_id)
            .unwrap()
            .bindings[0]
            .lease_until = federation::now();
        let _ = app
            .sync(
                pair_id,
                &raw_token.0,
                SyncRequest {
                    version: VERSION,
                    hub_id: app.config.hub_id,
                    outpost_id,
                    pair_id,
                    activate: false,
                    terminated: false,
                    grant: grant.clone(),
                    endpoint_revision: 1,
                    endpoints: vec![ep],
                    acknowledged_revision: sync3.desired_revision,
                    applied: vec![AppliedAuthorization {
                        authz_id,
                        endpoint_id: ep_id,
                        generation: 1,
                        status: AppliedState::Applied,
                        existing_connections: ConnectionDisposition::NotApplicable,
                        credential: Some(cred),
                        error_code: None,
                        observed_at: federation::now() + 1,
                    }],
                },
            )
            .unwrap();

        // Authoritative state_revision MUST NOT drift on background heartbeat/lease renewal!
        assert_eq!(app.state_revision(), rev_planned);

        // Operator clicks Confirm -> commit succeeds cleanly with zero false revision_conflict!
        let commit_params = CommitParams {
            actor_id: "owner".into(),
            session_id: "sess-1".into(),
            plan_id: plan.plan_id,
            idempotency_key: "idem-rot-heartbeat".into(),
            expected_revision: Some(rev_planned.clone()),
            expected_digest: None,
            confirm: true,
        };
        let CommitReady::Execute(ticket) = coord
            .prepare_commit(&commit_params, &app.state_revision(), None, now_u + 10)
            .expect("heartbeat sync must not trigger revision_conflict")
        else {
            panic!("expected CommitReady::Execute");
        };
        let (_summary, _delivery, _) = app
            .v2_execute_sync(
                ticket.action,
                ticket.resource_id.as_deref(),
                &ticket.payload,
            )
            .unwrap();
        // Real domain mutation immediately advances state_revision!
        assert_ne!(app.state_revision(), rev_planned);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
