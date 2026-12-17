//! Projection of the authoritative in-memory state, without command dispatch.
use super::{App, federation, rules};
use ftlnav_ops::local_admin as api;
use std::{path::PathBuf, time::UNIX_EPOCH};

impl App {
    pub(crate) fn snapshot(
        &self,
        request: &api::Request,
    ) -> Result<(api::Snapshot, PathBuf), &'static str> {
        let id = self.config.hub_id.to_string();
        request.check("hub", &id)?;
        let now = federation::now();
        let mut next = None;
        let accounts = &self.data.accounts;
        let users = request.page(
            accounts.users.values().map(|u| api::User {
                id: u.id.to_string(),
                name: u.name.clone(),
                disabled: u.disabled,
                deleting: u.deleting,
            }),
            &mut next,
        );
        let devices = request.page(
            accounts.devices.values().map(|d| api::Device {
                id: d.id.to_string(),
                user_id: d.user.to_string(),
                name: d.name.clone(),
                disabled: d.disabled,
                revoked: d.revoked,
            }),
            &mut next,
        );
        let mut subscriptions = Vec::new();
        for sub in request.page(accounts.subscriptions.values(), &mut next) {
            let expires_at = match sub.expires_at {
                i64::MAX => None,
                deadline => Some(api::utc(deadline).ok_or("unavailable")?),
            };
            subscriptions.push(api::Subscription {
                id: sub.id.to_string(),
                device_id: sub.device.to_string(),
                phase: api::wire_name(sub.phase),
                expires_at,
                expired: sub.expires_at <= now,
                policy: api::wire_name(sub.policy),
                enabled: accounts.device_enabled(sub.device),
                binding_count: sub.bindings.iter().filter(|b| !b.retired).count(),
            });
        }
        let pairs = request.page(
            self.data.federation.list().into_iter().map(|p| api::Pair {
                id: p.status.pair_id.to_string(),
                peer_id: p.status.outpost_id.to_string(),
                status: api::wire_name(p.status.status),
                desired_revision: Some(p.desired_revision),
                acknowledged_revision: Some(p.acknowledged_revision),
                last_seen: p.last_seen.and_then(api::utc),
                revocation_confirmed: p.revocation_confirmed,
                grant: p.grant.map(|g| api::Grant {
                    id: g.grant_id.to_string(),
                    enabled: g.enabled,
                    expires_at: api::utc(g.expires_at),
                    max_authorizations: g.max_authorizations,
                    endpoint_count: g.allowed_endpoint_ids.len(),
                }),
            }),
            &mut next,
        );
        let endpoints = request.page(
            self.data
                .federation
                .catalog()
                .into_iter()
                .map(|(pair, _, e)| api::Endpoint {
                    id: e.endpoint_id.to_string(),
                    pair_id: Some(pair.to_string()),
                    label: e.display_name,
                    protocol: api::wire_name(e.parameters.protocol()),
                    host: e.advertise_host,
                    port: e.advertise_port,
                    health: api::wire_name(e.health),
                }),
            &mut next,
        );
        let root = self.database.root();
        let mut policy = api::Policy {
            default_policy: api::wire_name(self.config.default_policy),
            status: "unavailable".into(),
            source: None,
            updated_at: None,
            rule_count: 0,
        };
        match rules::current(root) {
            Ok(Some(version)) => {
                policy.status = "ready".into();
                policy.rule_count = version.files.len();
                policy.source = match version.source.as_str() {
                    rules::PINNED_SOURCE | rules::OPERATOR_SOURCE => Some(version.source),
                    _ => None,
                };
                policy.updated_at = root
                    .join("rules/current.json")
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
                    .and_then(api::utc);
            }
            Ok(None) => policy.status = "empty".into(),
            Err(_) => {}
        }
        let cert = self.config.tls_cert.clone();
        Ok((
            api::Snapshot {
                version: api::VERSION,
                product: "hub".into(),
                instance_id: id,
                name: self.config.name.clone(),
                product_version: env!("CARGO_PKG_VERSION").into(),
                observed_at: api::utc(now).ok_or("unavailable")?,
                health: if policy.status == "ready" {
                    "ready"
                } else {
                    "degraded"
                }
                .into(),
                capabilities: [
                    "resources",
                    "users",
                    "devices",
                    "subscriptions",
                    "policy",
                    "endpoints",
                    "certificates",
                    "pairs",
                ]
                .map(String::from)
                .to_vec(),
                next_offset: next,
                resources: api::Resources::observe(),
                users,
                devices,
                subscriptions,
                policy: Some(policy),
                endpoints,
                cores: vec![],
                beacon: None,
                certificates: vec![],
                pairs,
            },
            cert,
        ))
    }
}
