//! Hub-owned state for the public federation v1 machine endpoints.
use ftlnav_spec::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

mod pair;
#[cfg(test)]
mod tests;

use pair::Pair;

const MAX_INVITATIONS: usize = 512;
const MAX_PAIRS: usize = 1024;
const INVITATION_HISTORY_SECS: i64 = 86_400;

type WireResult<T> = Result<T, WireError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireError {
    pub status: u16,
    pub code: ErrorCode,
}

impl WireError {
    pub fn problem(self) -> Problem {
        Problem {
            version: VERSION,
            code: self.code,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}", self.code)
    }
}

impl std::error::Error for WireError {}

const INVALID: WireError = WireError {
    status: 400,
    code: ErrorCode::InvalidRequest,
};
const UNAUTHORIZED: WireError = WireError {
    status: 401,
    code: ErrorCode::Unauthorized,
};
const SCOPE: WireError = WireError {
    status: 403,
    code: ErrorCode::ScopeDenied,
};
const NOT_FOUND: WireError = WireError {
    status: 404,
    code: ErrorCode::NotFound,
};
const CONFLICT: WireError = WireError {
    status: 409,
    code: ErrorCode::Conflict,
};
const STALE: WireError = WireError {
    status: 409,
    code: ErrorCode::StaleRevision,
};
const EXPIRED: WireError = WireError {
    status: 410,
    code: ErrorCode::Expired,
};
const LIMIT: WireError = WireError {
    status: 429,
    code: ErrorCode::RateLimited,
};
const UNAVAILABLE: WireError = WireError {
    status: 503,
    code: ErrorCode::Unavailable,
};

#[derive(Clone, Serialize)]
pub struct InvitationReceipt {
    pub invitation_id: Uuid,
    pub hub_id: Uuid,
    pub origin: String,
    pub invitation: Secret,
    pub expires_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
struct Invitation {
    digest: [u8; 32],
    hub_id: Uuid,
    expires_at: Timestamp,
    reserved_pair: Option<Uuid>,
    cancelled: bool,
}

#[derive(Clone, Debug)]
pub struct TelemetryAuthScope {
    pub outpost_id: Uuid,
    pub allowed_endpoints: std::collections::BTreeSet<String>,
    pub allowed_authz: std::collections::BTreeSet<String>,
}

#[derive(Clone, Serialize)]
pub struct PairView {
    #[serde(flatten)]
    pub status: PairStatus,
    pub grant: Option<Grant>,
    pub desired_revision: Revision,
    pub acknowledged_revision: Revision,
    pub last_seen: Option<Timestamp>,
    pub revocation_confirmed: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Federation {
    invitations: BTreeMap<Uuid, Invitation>,
    pairs: BTreeMap<Uuid, Pair>,
}

pub fn now() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as Timestamp)
}

pub fn new_token() -> anyhow::Result<Secret> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    Ok(Secret(hex::encode(bytes)))
}

pub fn token_digest(input: &str) -> Option<[u8; 32]> {
    Some(Sha256::digest(hex_32(input)?).into())
}

fn hex_32(input: &str) -> Option<[u8; 32]> {
    if input.len() != 64
        || !input
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
    {
        return None;
    }
    let mut decoded = [0; 32];
    hex::decode_to_slice(input, &mut decoded).ok()?;
    Some(decoded)
}

impl Federation {
    pub fn revision_fingerprint(&self) -> serde_json::Value {
        let invitations: Vec<_> = self
            .invitations
            .iter()
            .map(|(id, inv)| {
                (
                    id,
                    hex::encode(inv.digest),
                    inv.hub_id,
                    inv.expires_at,
                    inv.reserved_pair,
                    inv.cancelled,
                )
            })
            .collect();
        let pairs: Vec<_> = self
            .pairs
            .values()
            .map(Pair::revision_fingerprint)
            .collect();
        serde_json::json!({
            "invitations": invitations,
            "pairs": pairs,
        })
    }

    pub fn issue(&mut self, hub_id: Uuid, origin: &str) -> anyhow::Result<InvitationReceipt> {
        let instant = now();
        self.invitations.retain(|_, invitation| {
            invitation
                .expires_at
                .saturating_add(INVITATION_HISTORY_SECS)
                > instant
        });
        anyhow::ensure!(
            self.invitations.len() < MAX_INVITATIONS,
            "invitation limit reached"
        );
        let invitation_id = Uuid::new_v4();
        let token = new_token()?;
        let expires_at = instant.saturating_add(INVITATION_TTL_SECS as i64);
        self.invitations.insert(
            invitation_id,
            Invitation {
                digest: token_digest(&token.0).ok_or(INVALID)?,
                hub_id,
                expires_at,
                reserved_pair: None,
                cancelled: false,
            },
        );
        Ok(InvitationReceipt {
            invitation_id,
            hub_id,
            origin: origin.to_owned(),
            invitation: token,
            expires_at,
        })
    }

    pub fn cancel(&mut self, invitation_id: Uuid) -> WireResult<()> {
        let invitation = self.invitations.get_mut(&invitation_id).ok_or(NOT_FOUND)?;
        if let Some(pair) = invitation
            .reserved_pair
            .and_then(|id| self.pairs.get_mut(&id))
        {
            if !matches!(
                pair.state,
                PairState::Pending | PairState::Accepted | PairState::Cancelled
            ) {
                return Err(CONFLICT);
            }
            pair.state = PairState::Cancelled;
            pair.token_enabled = false;
        }
        invitation.cancelled = true;
        Ok(())
    }

    pub fn approve(&mut self, pair_id: Uuid, comparison_code: &str) -> WireResult<PairStatus> {
        let instant = now();
        let pair = self.pairs.get_mut(&pair_id).ok_or(NOT_FOUND)?;
        pair.check_pending_deadline(instant)?;
        if !matches!(pair.state, PairState::Pending | PairState::Accepted) {
            return Err(CONFLICT);
        }
        if comparison_code != pair.comparison_code {
            return Err(SCOPE);
        }
        pair.hub_approved = true;
        pair.agree();
        Ok(pair.status(instant))
    }

    pub fn revoke(&mut self, pair_id: Uuid, immediate: bool) -> WireResult<PairView> {
        let instant = now();
        let pair = self.pairs.get_mut(&pair_id).ok_or(NOT_FOUND)?;
        match pair.status(instant).status {
            PairState::Active | PairState::Suspended | PairState::Revoked => {
                pair.revoke(false, immediate)?
            }
            PairState::Pending | PairState::Accepted | PairState::Cancelled => {
                pair.state = PairState::Cancelled;
                pair.token_enabled = false;
            }
            PairState::Expired => return Err(EXPIRED),
        }
        Ok(pair.view(instant))
    }

    pub fn list(&self) -> Vec<PairView> {
        let instant = now();
        self.pairs.values().map(|pair| pair.view(instant)).collect()
    }

    pub fn begin(&mut self, hub_id: Uuid, request: PairBegin) -> WireResult<PairStatus> {
        if request.version != VERSION
            || request.outpost_id.is_nil()
            || request.attempt_id.is_nil()
            || request.protocols.is_empty()
            || request.protocols.len() > 2
            || (request.protocols.len() == 2 && request.protocols[0] == request.protocols[1])
        {
            return Err(INVALID);
        }
        let supplied_invitation = token_digest(&request.invitation.0).ok_or(UNAUTHORIZED)?;
        let digest = hex_32(&request.token_digest).ok_or(INVALID)?;
        let invitation = self
            .invitations
            .values_mut()
            .find(|invitation| bool::from(invitation.digest.ct_eq(&supplied_invitation)))
            .ok_or(UNAUTHORIZED)?;
        if invitation.hub_id != hub_id || request.hub_id != hub_id {
            return Err(SCOPE);
        }
        let instant = now();
        if invitation.expires_at <= instant {
            return Err(EXPIRED);
        }
        if invitation.cancelled {
            return Err(CONFLICT);
        }
        if let Some(id) = invitation.reserved_pair {
            let pair = self.pairs.get(&id).ok_or(CONFLICT)?;
            if !matches!(pair.state, PairState::Pending | PairState::Accepted)
                || pair.outpost_id != request.outpost_id
                || pair.attempt_id != request.attempt_id
                || !bool::from(pair.token_digest.ct_eq(&digest))
                || pair.protocols != request.protocols
            {
                return Err(CONFLICT);
            }
            return Ok(pair.status(instant));
        }
        if self.pairs.len() >= MAX_PAIRS {
            return Err(LIMIT);
        }
        if self
            .pairs
            .values()
            .any(|pair| bool::from(pair.token_digest.ct_eq(&digest)))
        {
            return Err(CONFLICT);
        }
        let id = Uuid::new_v4();
        let pair = Pair::new(id, request, digest, invitation.expires_at)?;
        let status = pair.status(instant);
        self.pairs.insert(id, pair);
        invitation.reserved_pair = Some(id);
        Ok(status)
    }

    pub fn confirm(
        &mut self,
        hub_id: Uuid,
        id: Uuid,
        bearer: &str,
        request: PairConfirm,
    ) -> WireResult<PairStatus> {
        let pair = self.authenticated(hub_id, id, bearer)?;
        if request.version != VERSION
            || request.hub_id != hub_id
            || request.outpost_id != pair.outpost_id
        {
            return Err(SCOPE);
        }
        pair.confirm(request, now())
    }

    pub fn status(&self, hub_id: Uuid, id: Uuid, bearer: &str) -> WireResult<PairStatus> {
        Ok(self.authenticated_pair(hub_id, id, bearer)?.status(now()))
    }

    pub fn sync(
        &mut self,
        hub_id: Uuid,
        id: Uuid,
        bearer: &str,
        request: SyncRequest,
    ) -> WireResult<SyncResponse> {
        let pair = self.authenticated(hub_id, id, bearer)?;
        if request.version != VERSION
            || request.hub_id != hub_id
            || request.pair_id != id
            || request.outpost_id != pair.outpost_id
        {
            return Err(SCOPE);
        }
        pair.sync(request, now())
    }

    pub fn authorize_telemetry(
        &self,
        hub_id: Uuid,
        id: Uuid,
        bearer: &str,
        outpost_instance_id: &str,
        grant_id: &str,
    ) -> WireResult<TelemetryAuthScope> {
        let pair = self.authenticated_pair(hub_id, id, bearer)?;
        let instant = now();
        if pair.status(instant).status != PairState::Active {
            return Err(SCOPE);
        }
        if pair.outpost_id.to_string() != outpost_instance_id {
            return Err(SCOPE);
        }
        let grant = pair.grant.as_ref().ok_or(SCOPE)?;
        if !grant.enabled || grant.expires_at <= instant || grant.grant_id.to_string() != grant_id {
            return Err(SCOPE);
        }
        let allowed_endpoints: std::collections::BTreeSet<String> = grant
            .allowed_endpoint_ids
            .iter()
            .map(ToString::to_string)
            .collect();
        let allowed_authz: std::collections::BTreeSet<String> = pair
            .authorizations
            .iter()
            .filter(|(_, authz)| grant.allowed_endpoint_ids.contains(&authz.endpoint_id))
            .map(|(authz_id, _)| authz_id.to_string())
            .collect();
        Ok(TelemetryAuthScope {
            outpost_id: pair.outpost_id,
            allowed_endpoints,
            allowed_authz,
        })
    }

    fn authenticated_pair(&self, hub_id: Uuid, id: Uuid, bearer: &str) -> WireResult<&Pair> {
        let actual = token_digest(bearer).ok_or(UNAUTHORIZED)?;
        let pair = self.pairs.get(&id).ok_or(UNAUTHORIZED)?;
        if pair.hub_id != hub_id
            || !pair.token_enabled
            || !bool::from(pair.token_digest.ct_eq(&actual))
        {
            return Err(UNAUTHORIZED);
        }
        Ok(pair)
    }

    fn authenticated(&mut self, hub_id: Uuid, id: Uuid, bearer: &str) -> WireResult<&mut Pair> {
        self.authenticated_pair(hub_id, id, bearer)?;
        self.pairs.get_mut(&id).ok_or(UNAUTHORIZED)
    }

    pub fn invitations_summary(&self) -> Vec<serde_json::Value> {
        let instant = now();
        self.invitations
            .iter()
            .filter(|(_, inv)| inv.expires_at.saturating_add(INVITATION_HISTORY_SECS) > instant)
            .map(|(id, inv)| {
                serde_json::json!({
                    "invitation_id": id,
                    "hub_id": inv.hub_id,
                    "expires_at": ftlnav_ops::local_admin::utc(inv.expires_at),
                    "expired": inv.expires_at <= instant,
                    "reserved_pair": inv.reserved_pair,
                    "cancelled": inv.cancelled,
                })
            })
            .collect()
    }

    pub fn catalog(&self) -> Vec<(Uuid, Grant, Endpoint)> {
        let instant = now();
        self.pairs
            .iter()
            .flat_map(|(id, pair)| {
                pair.visible_endpoints(instant)
                    .map(|(grant, endpoint)| (*id, grant.clone(), endpoint.clone()))
            })
            .collect()
    }

    pub fn put_desired(
        &mut self,
        pair_id: Uuid,
        desired: Vec<DesiredAuthorization>,
    ) -> WireResult<()> {
        self.pairs
            .get_mut(&pair_id)
            .ok_or(NOT_FOUND)?
            .put_desired(desired, now())
    }

    pub fn desired(&self, pair_id: Uuid, authz_id: Uuid) -> Option<&DesiredAuthorization> {
        self.pairs.get(&pair_id)?.authorizations.get(&authz_id)
    }

    pub fn authorizations(&self, pair_id: Uuid) -> Vec<DesiredAuthorization> {
        self.pairs
            .get(&pair_id)
            .map(|pair| pair.authorizations.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn publication(
        &self,
        pair_id: Uuid,
        authz_id: Uuid,
        instant: Timestamp,
    ) -> Option<(Endpoint, ProxyCredential)> {
        self.pairs.get(&pair_id)?.publication(authz_id, instant)
    }

    pub fn applied_status(
        &self,
        pair_id: Uuid,
        authz_id: Uuid,
        generation: Generation,
    ) -> Option<(AppliedState, ConnectionDisposition)> {
        let pair = self.pairs.get(&pair_id)?;
        if let Some(evidence) = pair.applied.get(&authz_id)
            && evidence.result.generation == generation
        {
            return Some((evidence.result.status, evidence.result.existing_connections));
        }
        let desired = pair.authorizations.get(&authz_id)?;
        (desired.generation == generation).then_some((
            AppliedState::Pending,
            if desired.state == DesiredState::Active {
                ConnectionDisposition::NotApplicable
            } else {
                ConnectionDisposition::Pending
            },
        ))
    }
}
