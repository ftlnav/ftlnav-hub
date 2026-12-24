use super::*;
use std::collections::BTreeSet;

const MAX_ENDPOINTS: usize = 64;
const MAX_AUTHORIZATIONS: usize = 1024;
const MAX_HISTORY: usize = MAX_AUTHORIZATIONS;
const SYNC_VALID_SECS: i64 = 60;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Evidence {
    pub result: AppliedAuthorization,
    pub expires_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Pair {
    id: Uuid,
    pub hub_id: Uuid,
    pub outpost_id: Uuid,
    pub attempt_id: Uuid,
    pub token_digest: [u8; 32],
    pub token_enabled: bool,
    pub protocols: Vec<Protocol>,
    pub state: PairState,
    pub comparison_code: String,
    pending_until: Timestamp,
    pub hub_approved: bool,
    pub grant: Option<Grant>,
    endpoints: BTreeMap<Uuid, Endpoint>,
    endpoint_protocols: BTreeMap<Uuid, Protocol>,
    endpoint_revision: Revision,
    desired_revision: Revision,
    acknowledged_revision: Revision,
    desired_snapshot: Vec<DesiredAuthorization>,
    pub authorizations: BTreeMap<Uuid, DesiredAuthorization>,
    pub applied: BTreeMap<Uuid, Evidence>,
    last_seen: Option<Timestamp>,
    revocation_confirmed: bool,
}

impl Pair {
    pub fn new(
        id: Uuid,
        request: PairBegin,
        token_digest: [u8; 32],
        pending_until: Timestamp,
    ) -> WireResult<Self> {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
        Ok(Self {
            id,
            hub_id: request.hub_id,
            outpost_id: request.outpost_id,
            attempt_id: request.attempt_id,
            token_digest,
            token_enabled: true,
            protocols: request.protocols,
            state: PairState::Pending,
            comparison_code: format!("{:06}", u32::from_be_bytes(bytes) % 1_000_000),
            pending_until,
            hub_approved: false,
            grant: None,
            endpoints: BTreeMap::new(),
            endpoint_protocols: BTreeMap::new(),
            endpoint_revision: 0,
            desired_revision: 1,
            acknowledged_revision: 0,
            desired_snapshot: Vec::new(),
            authorizations: BTreeMap::new(),
            applied: BTreeMap::new(),
            last_seen: None,
            revocation_confirmed: false,
        })
    }

    pub fn status(&self, instant: Timestamp) -> PairStatus {
        PairStatus {
            version: VERSION,
            hub_id: self.hub_id,
            outpost_id: self.outpost_id,
            pair_id: self.id,
            status: if matches!(self.state, PairState::Pending | PairState::Accepted)
                && instant >= self.pending_until
            {
                PairState::Expired
            } else {
                self.state
            },
            comparison_code: self.comparison_code.clone(),
            pending_until: self.pending_until,
            hub_approved: self.hub_approved,
            grant_confirmed: self.grant.is_some(),
        }
    }

    pub fn view(&self, instant: Timestamp) -> PairView {
        PairView {
            status: self.status(instant),
            grant: self.grant.clone(),
            desired_revision: self.desired_revision,
            acknowledged_revision: self.acknowledged_revision,
            last_seen: self.last_seen,
            revocation_confirmed: self.revocation_confirmed,
        }
    }

    pub fn check_pending_deadline(&self, instant: Timestamp) -> WireResult<()> {
        if self.status(instant).status == PairState::Expired {
            return Err(EXPIRED);
        }
        Ok(())
    }

    pub fn agree(&mut self) {
        if self.hub_approved && self.grant.is_some() && self.state == PairState::Pending {
            self.state = PairState::Accepted;
        }
    }

    pub fn confirm(&mut self, request: PairConfirm, instant: Timestamp) -> WireResult<PairStatus> {
        self.check_pending_deadline(instant)?;
        if !matches!(self.state, PairState::Pending | PairState::Accepted) {
            return Err(CONFLICT);
        }
        let endpoints = self.validate_scope(&request.grant, request.endpoints)?;
        if self.grant.as_ref() != Some(&request.grant) {
            // Confirm has no independent endpoint revision. Only the first sync can change a confirmed catalog.
            self.record_scope(request.grant, endpoints);
        }
        self.agree();
        Ok(self.status(instant))
    }

    pub fn revoke(&mut self, acknowledged: bool, immediate: bool) -> WireResult<()> {
        self.state = PairState::Revoked;
        for authorization in self.authorizations.values_mut() {
            authorization.state = DesiredState::Revoked;
        }
        self.applied
            .retain(|_, evidence| evidence.result.status != AppliedState::Applied);
        self.replace_snapshot(Vec::new())?;
        if acknowledged {
            self.revocation_confirmed = true;
        }
        if acknowledged || immediate {
            self.token_enabled = false;
        }
        Ok(())
    }

    pub fn sync(&mut self, request: SyncRequest, instant: Timestamp) -> WireResult<SyncResponse> {
        if request.activate && request.terminated {
            return Err(INVALID);
        }
        self.check_pending_deadline(instant)?;
        if request.terminated {
            if !matches!(
                self.state,
                PairState::Active | PairState::Suspended | PairState::Revoked
            ) {
                return Err(CONFLICT);
            }
            self.revoke(true, false)?;
            self.last_seen = Some(instant);
            return Ok(self.sync_response(instant));
        }
        if self.state == PairState::Revoked {
            if request.activate {
                return Err(CONFLICT);
            }
            self.last_seen = Some(instant);
            return Ok(self.sync_response(instant));
        }
        let activating = self.state == PairState::Accepted && request.activate;
        if !activating && !matches!(self.state, PairState::Active | PairState::Suspended) {
            return Err(CONFLICT);
        }
        if request.endpoint_revision == 0 || request.acknowledged_revision > self.desired_revision {
            return Err(STALE);
        }
        let endpoints = self.validate_scope(&request.grant, request.endpoints)?;
        if request.endpoint_revision < self.endpoint_revision
            || (request.endpoint_revision == self.endpoint_revision && self.endpoints != endpoints)
        {
            return Err(STALE);
        }
        if activating
            && (!request.grant.enabled
                || request.grant.expires_at <= instant
                || request.acknowledged_revision != 0
                || !request.applied.is_empty())
        {
            return Err(CONFLICT);
        }
        let evidence =
            self.validate_evidence(request.acknowledged_revision, request.applied, instant)?;
        self.record_scope(request.grant, endpoints);
        self.endpoint_revision = request.endpoint_revision;
        if activating {
            self.state = PairState::Active;
        }
        if let Some(evidence) = evidence {
            self.acknowledged_revision = request.acknowledged_revision;
            self.applied = evidence;
        }
        self.last_seen = Some(instant);
        self.retire_outside_scope(instant);
        self.refresh_snapshot()?;
        Ok(self.sync_response(instant))
    }

    fn sync_response(&self, instant: Timestamp) -> SyncResponse {
        SyncResponse {
            version: VERSION,
            hub_id: self.hub_id,
            outpost_id: self.outpost_id,
            pair_id: self.id,
            relationship: self.state,
            desired_revision: self.desired_revision,
            server_time: instant,
            valid_until: instant.saturating_add(SYNC_VALID_SECS),
            desired: self.desired_snapshot.clone(),
        }
    }

    fn validate_scope(
        &self,
        grant: &Grant,
        endpoints: Vec<Endpoint>,
    ) -> WireResult<BTreeMap<Uuid, Endpoint>> {
        if grant.pair_id != self.id {
            return Err(SCOPE);
        }
        if grant.grant_id.is_nil()
            || grant.revision == 0
            || grant.expires_at <= 0
            || grant.allowed_endpoint_ids.len() > MAX_ENDPOINTS
            || endpoints.len() > MAX_ENDPOINTS
            || grant.max_authorizations as usize > MAX_AUTHORIZATIONS
        {
            return Err(INVALID);
        }
        let allowed: BTreeSet<_> = grant.allowed_endpoint_ids.iter().copied().collect();
        if allowed.len() != grant.allowed_endpoint_ids.len() || allowed.contains(&Uuid::nil()) {
            return Err(INVALID);
        }
        if let Some(previous) = &self.grant {
            if grant.grant_id != previous.grant_id {
                return Err(SCOPE);
            }
            if grant.revision < previous.revision
                || (grant.revision == previous.revision && previous != grant)
            {
                return Err(STALE);
            }
        }
        let mut mapped = BTreeMap::new();
        for endpoint in endpoints {
            let protocol = endpoint.parameters.protocol();
            if !allowed.contains(&endpoint.endpoint_id)
                || !self.protocols.contains(&protocol)
                || self
                    .endpoint_protocols
                    .get(&endpoint.endpoint_id)
                    .is_some_and(|old| *old != protocol)
            {
                return Err(SCOPE);
            }
            if !valid_endpoint(&endpoint) || mapped.insert(endpoint.endpoint_id, endpoint).is_some()
            {
                return Err(INVALID);
            }
        }
        let new_endpoint_ids = mapped
            .keys()
            .filter(|id| !self.endpoint_protocols.contains_key(id))
            .count();
        if self
            .endpoint_protocols
            .len()
            .saturating_add(new_endpoint_ids)
            > MAX_HISTORY
        {
            return Err(LIMIT);
        }
        Ok(mapped)
    }

    fn record_scope(&mut self, grant: Grant, endpoints: BTreeMap<Uuid, Endpoint>) {
        self.endpoint_protocols.extend(
            endpoints
                .iter()
                .map(|(id, endpoint)| (*id, endpoint.parameters.protocol())),
        );
        self.grant = Some(grant);
        self.endpoints = endpoints;
    }

    pub fn visible_endpoints(
        &self,
        instant: Timestamp,
    ) -> impl Iterator<Item = (&Grant, &Endpoint)> {
        self.grant
            .iter()
            .filter(move |grant| {
                self.state == PairState::Active && grant.enabled && grant.expires_at > instant
            })
            .flat_map(move |grant| {
                self.endpoints
                    .values()
                    .filter(move |endpoint| {
                        endpoint.enabled
                            && grant.allowed_endpoint_ids.contains(&endpoint.endpoint_id)
                    })
                    .map(move |endpoint| (grant, endpoint))
            })
    }

    pub fn put_desired(
        &mut self,
        desired: Vec<DesiredAuthorization>,
        instant: Timestamp,
    ) -> WireResult<()> {
        if desired.len() > MAX_AUTHORIZATIONS {
            return Err(LIMIT);
        }
        if self.state != PairState::Active
            && desired
                .iter()
                .any(|entry| entry.state == DesiredState::Active)
        {
            return Err(CONFLICT);
        }
        let wanted: BTreeSet<_> = desired.iter().map(|value| value.authz_id).collect();
        if wanted.len() != desired.len() || wanted.contains(&Uuid::nil()) {
            return Err(INVALID);
        }
        let mut count_active = 0;
        let mut updated = self.authorizations.clone();
        for mut item in desired {
            let grant = self.grant.as_ref().ok_or(SCOPE)?;
            if item.grant_id != grant.grant_id || item.generation == 0 || item.expires_at <= 0 {
                return Err(SCOPE);
            }
            if let Some(previous) = updated.get(&item.authz_id) {
                if item.endpoint_id != previous.endpoint_id
                    || item.generation < previous.generation
                    || (previous.state == DesiredState::Revoked
                        && item.state != DesiredState::Revoked)
                    || (previous.state == DesiredState::Suspended
                        && item.state == DesiredState::Active
                        && item.generation == previous.generation)
                {
                    return Err(STALE);
                }
            } else if !grant.allowed_endpoint_ids.contains(&item.endpoint_id) {
                return Err(SCOPE);
            }
            if item.state == DesiredState::Active {
                count_active += 1;
                if count_active > grant.max_authorizations
                    || !grant.enabled
                    || grant.expires_at <= instant
                    || !grant.allowed_endpoint_ids.contains(&item.endpoint_id)
                    || self
                        .endpoints
                        .get(&item.endpoint_id)
                        .is_none_or(|endpoint| !endpoint.enabled)
                {
                    return Err(SCOPE);
                }
                item.expires_at = item
                    .expires_at
                    .min(grant.expires_at)
                    .min(instant.saturating_add(DEFAULT_LEASE_SECS as i64));
            }
            updated.insert(item.authz_id, item);
        }
        if updated.len() > MAX_HISTORY {
            return Err(LIMIT);
        }
        for (id, item) in &mut updated {
            if !wanted.contains(id) {
                item.state = DesiredState::Revoked;
            }
        }
        self.authorizations = updated;
        self.scrub_retired_evidence();
        self.refresh_snapshot()
    }

    fn retire_outside_scope(&mut self, instant: Timestamp) {
        let Some(grant) = &self.grant else { return };
        let mut count_active = 0;
        for item in self.authorizations.values_mut() {
            if item.state != DesiredState::Active {
                continue;
            }
            if self.state != PairState::Active
                || !grant.enabled
                || grant.expires_at <= instant
                || !grant.allowed_endpoint_ids.contains(&item.endpoint_id)
                || self
                    .endpoints
                    .get(&item.endpoint_id)
                    .is_none_or(|endpoint| !endpoint.enabled)
                || count_active >= grant.max_authorizations
            {
                item.state = DesiredState::Revoked;
            } else {
                count_active += 1;
                item.expires_at = item.expires_at.min(grant.expires_at);
            }
        }
        self.scrub_retired_evidence();
    }

    fn scrub_retired_evidence(&mut self) {
        self.applied.retain(|id, evidence| {
            evidence.result.status != AppliedState::Applied
                || self.authorizations.get(id).is_some_and(|item| {
                    item.state == DesiredState::Active
                        && evidence.result.generation == item.generation
                })
        });
    }

    fn refresh_snapshot(&mut self) -> WireResult<()> {
        let desired = self
            .grant
            .as_ref()
            .filter(|_| self.state == PairState::Active)
            .map(|grant| {
                self.authorizations
                    .values()
                    .filter(|item| grant.allowed_endpoint_ids.contains(&item.endpoint_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        self.replace_snapshot(desired)
    }

    fn replace_snapshot(&mut self, desired: Vec<DesiredAuthorization>) -> WireResult<()> {
        if desired != self.desired_snapshot {
            self.desired_revision = self.desired_revision.checked_add(1).ok_or(UNAVAILABLE)?;
            self.desired_snapshot = desired;
        }
        Ok(())
    }

    fn validate_evidence(
        &self,
        acknowledged_revision: Revision,
        applied: Vec<AppliedAuthorization>,
        instant: Timestamp,
    ) -> WireResult<Option<BTreeMap<Uuid, Evidence>>> {
        if applied.len() > MAX_HISTORY || (acknowledged_revision == 0 && !applied.is_empty()) {
            return Err(INVALID);
        }
        if acknowledged_revision < self.desired_revision
            || acknowledged_revision < self.acknowledged_revision
        {
            // A lagging node can retrieve the latest snapshot without changing evidence.
            if applied.iter().any(|result| {
                self.authorizations
                    .get(&result.authz_id)
                    .is_none_or(|desired| {
                        desired.endpoint_id != result.endpoint_id
                            || result.generation > desired.generation
                    })
            }) {
                return Err(SCOPE);
            }
            return Ok(None);
        }
        let mut evidence = BTreeMap::new();
        for result in applied {
            let authorization = self.authorizations.get(&result.authz_id).ok_or(SCOPE)?;
            if result.endpoint_id != authorization.endpoint_id
                || result.generation != authorization.generation
            {
                return Err(SCOPE);
            }
            if result.observed_at <= 0
                || result.observed_at > instant.saturating_add(SYNC_VALID_SECS)
            {
                return Err(INVALID);
            }
            if result.status == AppliedState::Applied {
                if authorization.state != DesiredState::Active
                    || result.observed_at >= authorization.expires_at
                    || result.error_code.is_some()
                {
                    return Err(SCOPE);
                }
                let endpoint = self.endpoints.get(&result.endpoint_id).ok_or(SCOPE)?;
                if !valid_credential(result.credential.as_ref(), endpoint.parameters.protocol()) {
                    return Err(SCOPE);
                }
            } else if result.credential.is_some() {
                return Err(SCOPE);
            }
            let mut incoming = Evidence {
                expires_at: authorization.expires_at,
                result,
            };
            if let Some(previous) = self.applied.get(&incoming.result.authz_id)
                && incoming.result.generation == previous.result.generation
                && (incoming.result.observed_at < previous.result.observed_at
                    || (incoming.result.observed_at == previous.result.observed_at
                        && incoming.result.status == AppliedState::Applied))
            {
                incoming = previous.clone();
            }
            if evidence
                .insert(incoming.result.authz_id, incoming)
                .is_some()
            {
                return Err(INVALID);
            }
        }
        Ok(Some(evidence))
    }

    pub fn publication(
        &self,
        authz_id: Uuid,
        instant: Timestamp,
    ) -> Option<(Endpoint, ProxyCredential)> {
        let desired = self.authorizations.get(&authz_id)?;
        let evidence = self.applied.get(&authz_id)?;
        let (_, endpoint) = self
            .visible_endpoints(instant)
            .find(|(_, endpoint)| endpoint.endpoint_id == desired.endpoint_id)?;
        if endpoint.health != EndpointHealth::Ready
            || desired.state != DesiredState::Active
            || desired.expires_at <= instant
            || evidence.expires_at <= instant
            || evidence.result.status != AppliedState::Applied
            || evidence.result.endpoint_id != desired.endpoint_id
            || evidence.result.generation != desired.generation
        {
            return None;
        }
        Some((endpoint.clone(), evidence.result.credential.clone()?))
    }

    pub(super) fn revision_fingerprint(&self) -> serde_json::Value {
        let authorizations: Vec<_> = self
            .authorizations
            .iter()
            .map(|(id, item)| {
                (
                    id,
                    item.grant_id,
                    item.endpoint_id,
                    item.state,
                    item.generation,
                )
            })
            .collect();
        let applied: Vec<_> = self
            .applied
            .iter()
            .map(|(id, ev)| {
                (
                    id,
                    ev.result.endpoint_id,
                    ev.result.generation,
                    ev.result.status,
                    &ev.result.credential,
                    &ev.result.error_code,
                    ev.result.existing_connections,
                )
            })
            .collect();
        serde_json::json!({
            "id": self.id,
            "hub_id": self.hub_id,
            "outpost_id": self.outpost_id,
            "attempt_id": self.attempt_id,
            "token_digest": hex::encode(self.token_digest),
            "token_enabled": self.token_enabled,
            "protocols": self.protocols,
            "state": self.state,
            "comparison_code": self.comparison_code,
            "pending_until": self.pending_until,
            "hub_approved": self.hub_approved,
            "grant": self.grant,
            "endpoints": self.endpoints,
            "endpoint_protocols": self.endpoint_protocols,
            "endpoint_revision": self.endpoint_revision,
            "revocation_confirmed": self.revocation_confirmed,
            "authorizations": authorizations,
            "applied": applied,
        })
    }
}

fn valid_host(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok()
        || (!name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|value| value.is_ascii_alphanumeric() || value == b'-')
            }))
}

fn valid_endpoint(endpoint: &Endpoint) -> bool {
    if endpoint.advertise_port == 0
        || !valid_host(&endpoint.advertise_host)
        || endpoint.display_name.is_empty()
        || endpoint.display_name.chars().count() > 128
        || endpoint.display_name.chars().any(char::is_control)
    {
        return false;
    }
    match &endpoint.parameters {
        ClientParameters::Hysteria2 { server_name } => valid_host(server_name),
        ClientParameters::VlessReality {
            server_name,
            public_key,
            short_id,
        } => {
            valid_host(server_name)
                && public_key.len() == 43
                && public_key
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_')
                && short_id.len() <= 16
                && short_id.len().is_multiple_of(2)
                && short_id
                    .bytes()
                    .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
        }
    }
}

fn valid_credential(credential: Option<&ProxyCredential>, protocol: Protocol) -> bool {
    match (credential, protocol) {
        (Some(ProxyCredential::Hysteria2 { password }), Protocol::Hysteria2) => {
            super::hex_32(&password.0).is_some()
        }
        (Some(ProxyCredential::VlessReality { uuid }), Protocol::VlessReality) => !uuid.is_nil(),
        _ => false,
    }
}
