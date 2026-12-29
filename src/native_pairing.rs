//! Native Client Pairing v1 Hub runtime (009-A).
//!
//! Strictly implements `ftlnav-spec/api/native-pairing-v1.md`:
//! - Persistent Hub Ed25519 signing identity (0600 private key at rest)
//! - Single-use signed invitations storing only SHA-256 of secret at rest
//! - Explicit Owner visual 6-digit comparison-code approval before device issuance
//! - Persisted per-device nonce replay fence across restarts
//! - Non-sliding 24h Owner re-approval ceiling and <= 300s short sessions
//! - Monotonic config revision verification with SHA-256 content binding

use crate::store;
use anyhow::{Context, Result, bail, ensure};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ftlnav_ops::local_admin as v1;
use ftlnav_spec::native_pairing::{
    BeginFrame, Binding, ChallengeFrame, ConfigFetchResponse, DeviceRef, ErrorFrame,
    FLEET_OPERATE_ALLOWED_ACTIONS, FinishFrame, FleetObserveSnapshotRequest,
    FleetOperateCommitRequest, FleetOperatePlanRequest, FleetRoutingExplainRequest, HubRef,
    InvitationFrame, MAX_CHALLENGE_TTL_SECS, MAX_FLEET_OBSERVE_TTL_SECS,
    MAX_FLEET_OPERATE_TTL_SECS, MAX_INVITATION_TTL_SECS, MAX_PROOF_TTL_SECS,
    MAX_REAPPROVE_WINDOW_SECS, MAX_SESSION_TTL_SECS, NATIVE_PAIRING_VERSION,
    NativePairingErrorCode, PairedFrame, PilotPrefsSyncRequest, PilotSyncedPrefs, ReadConfigFrame,
    ReportFrame, ReportOutcome, RevisionFrame, ScopeEntry, ServiceProbeEntry,
    ServiceProbesSyncRequest, SessionFrame, SessionRequestFrame, canonicalize_scope,
    default_service_probes, derive_comparison_code, encode_invitation_carrier,
    generate_ed25519_pkcs8, key_fingerprint, keypair_from_pkcs8, random_hex32, scope_sha256,
    sha256_hex, sign_frame, validate_canonical_origin, validate_comparison_code,
    validate_device_ref, validate_hex32, validate_invitation_frame, validate_pilot_synced_prefs,
    validate_service_probes, validate_timestamp, validate_uuid_v4, verify_frame,
};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const KEY_FILE: &str = "pilot-pairing-key.json";
const STATE_FILE: &str = "pilot-pairing-state.json";

#[derive(Serialize, Deserialize)]
struct StoredKey {
    pkcs8_b64: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    Issued,
    PendingApproval,
    Approved,
    Consumed,
    Cancelled,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvitationRecord {
    pub invitation_id: Uuid,
    pub account_id: Uuid,
    pub logical_device_id: Uuid,
    pub subscription_id: Uuid,
    pub device_label: String,
    pub scope: Vec<ScopeEntry>,
    pub scope_sha256: String,
    pub secret_sha256: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub status: InvitationStatus,
    #[serde(default)]
    pub pending_request_id: Option<Uuid>,
    #[serde(default)]
    pub pending_device_key: Option<String>,
    #[serde(default)]
    pub pending_device_fingerprint: Option<String>,
    #[serde(default)]
    pub pending_nonce: Option<String>,
    #[serde(default)]
    pub pending_comparison_code: Option<String>,
    #[serde(default)]
    pub pending_challenge_expires_at: Option<i64>,
    #[serde(default)]
    pub approved_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairedPilotDevice {
    pub device_id: Uuid,
    pub account_id: Uuid,
    pub logical_device_id: Uuid,
    pub subscription_id: Uuid,
    pub device_label: String,
    pub device_key: String,
    pub device_key_fingerprint: String,
    pub rule_token: String,
    pub scope: Vec<ScopeEntry>,
    pub scope_sha256: String,
    pub paired_at: i64,
    pub approved_at: i64,
    pub reapprove_at: i64,
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    pub revision: u64,
    #[serde(default)]
    pub last_content_sha256: Option<String>,
    #[serde(default)]
    pub last_applied_revision: Option<u64>,
    #[serde(default)]
    pub last_report_outcome: Option<ReportOutcome>,
    #[serde(default)]
    pub last_report_at: Option<i64>,
    #[serde(default)]
    pub fleet_observe_enabled: bool,
    #[serde(default)]
    pub fleet_observe_expires_at: Option<i64>,
    #[serde(default)]
    pub fleet_operate_enabled: bool,
    #[serde(default)]
    pub fleet_operate_expires_at: Option<i64>,
}

impl PairedPilotDevice {
    pub fn is_fleet_observe_active(&self, now: i64) -> bool {
        !self.revoked
            && self.fleet_observe_enabled
            && self.fleet_observe_expires_at.map_or(true, |exp| now < exp)
    }

    pub fn is_fleet_operate_active(&self, now: i64) -> bool {
        !self.revoked
            && self.fleet_operate_enabled
            && self.fleet_operate_expires_at.map_or(true, |exp| now < exp)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActivePilotSession {
    pub session_id: Uuid,
    pub device_id: Uuid,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PilotPairingState {
    pub invitations: BTreeMap<Uuid, InvitationRecord>,
    pub devices: BTreeMap<Uuid, PairedPilotDevice>,
    pub sessions: BTreeMap<Uuid, ActivePilotSession>,
    pub seen_nonces: BTreeMap<String, i64>,
    pub service_probes: Vec<ServiceProbeEntry>,
    pub service_probes_revision: u64,
    #[serde(default)]
    pub pilot_prefs: PilotSyncedPrefs,
    #[serde(default)]
    pub pilot_prefs_revision: u64,
}

pub struct IssuedInvitation {
    pub record: InvitationRecord,
    pub carrier: String,
    pub hub_verify_key: String,
    pub hub_key_fingerprint: String,
}

pub struct RenderedPilotConfig {
    pub yaml: String,
    pub routing_mode: String,
    pub group_naming_preset: String,
    pub subscription_expires_at: i64,
}

pub struct PilotPairingStore {
    root: PathBuf,
    keypair: Ed25519KeyPair,
    pub_key_hex: String,
    pub_fingerprint: String,
    state: PilotPairingState,
}

pub type WireResult<T> = std::result::Result<T, (StatusCode, ErrorFrame)>;

fn wire_err(status: StatusCode, code: NativePairingErrorCode) -> (StatusCode, ErrorFrame) {
    (status, ErrorFrame::new(code))
}

impl PilotPairingStore {
    pub fn open(root: &Path) -> Result<Self> {
        let key_path = root.join(KEY_FILE);
        let (keypair, pub_key_hex) = if key_path.exists() {
            let stored: StoredKey = store::load_private(root, KEY_FILE)?;
            let pkcs8 = STANDARD
                .decode(stored.pkcs8_b64.as_bytes())
                .context("decode Hub pilot pairing key")?;
            keypair_from_pkcs8(&pkcs8)
                .map_err(|e| anyhow::anyhow!("invalid Hub pilot pairing key: {e}"))?
        } else {
            let (pkcs8, pub_hex) = generate_ed25519_pkcs8()
                .map_err(|e| anyhow::anyhow!("generate Hub pilot pairing key: {e}"))?;
            let stored = StoredKey {
                pkcs8_b64: STANDARD.encode(&pkcs8),
            };
            let bytes = serde_json::to_vec_pretty(&stored)?;
            store::private_write(root, KEY_FILE, &bytes)?;
            let (kp, _) = keypair_from_pkcs8(&pkcs8)
                .map_err(|e| anyhow::anyhow!("reload Hub pilot pairing key: {e}"))?;
            (kp, pub_hex)
        };
        let pub_fingerprint = key_fingerprint(&pub_key_hex);

        let state = if root.join(STATE_FILE).exists() {
            store::load_private::<PilotPairingState>(root, STATE_FILE)?
        } else {
            PilotPairingState::default()
        };

        Ok(Self {
            root: root.to_owned(),
            keypair,
            pub_key_hex,
            pub_fingerprint,
            state,
        })
    }

    pub fn hub_verify_key(&self) -> &str {
        &self.pub_key_hex
    }

    pub fn hub_key_fingerprint(&self) -> &str {
        &self.pub_fingerprint
    }

    pub fn rule_token_for_device(&self, device_id: Uuid) -> Option<&str> {
        self.state
            .devices
            .get(&device_id)
            .map(|d| d.rule_token.as_str())
    }

    pub fn revision_fingerprint(&self) -> Value {
        let invs: Vec<Value> = self
            .state
            .invitations
            .values()
            .map(|i| {
                json!({
                    "id": i.invitation_id,
                    "status": i.status,
                    "pending_request_id": i.pending_request_id,
                    "approved_at": i.approved_at,
                })
            })
            .collect();
        let devs: Vec<Value> = self
            .state
            .devices
            .values()
            .map(|d| {
                json!({
                    "id": d.device_id,
                    "revoked": d.revoked,
                    "reapprove_at": d.reapprove_at,
                    "revision": d.revision,
                    "last_applied_revision": d.last_applied_revision,
                })
            })
            .collect();
        json!({
            "hub_verify_key": self.pub_key_hex,
            "invitations": invs,
            "devices": devs,
            "service_probes_revision": self.state.service_probes_revision,
            "service_probes_count": self.effective_service_probes().len(),
        })
    }

    pub fn effective_service_probes(&self) -> Vec<ServiceProbeEntry> {
        if self.state.service_probes.is_empty() {
            default_service_probes()
        } else {
            self.state.service_probes.clone()
        }
    }

    pub fn service_probes_snapshot(&self) -> Value {
        json!({
            "service_probes": self.effective_service_probes(),
            "service_probes_revision": self.state.service_probes_revision,
            "is_default": self.state.service_probes.is_empty(),
        })
    }

    pub fn set_service_probes(
        &mut self,
        entries: Vec<ServiceProbeEntry>,
    ) -> Result<(Vec<ServiceProbeEntry>, u64)> {
        validate_service_probes(&entries)
            .map_err(|_| anyhow::anyhow!("invalid service probe catalog entries"))?;
        let normalized: Vec<ServiceProbeEntry> = entries
            .into_iter()
            .map(|e| ServiceProbeEntry {
                id: e.id.trim().to_string(),
                name: e.name.trim().to_string(),
                url: e.url.trim().to_string(),
                icon_key: e
                    .icon_key
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                pinned: e.pinned,
                enabled: e.enabled,
            })
            .collect();
        self.state.service_probes = normalized;
        self.state.service_probes_revision =
            self.state.service_probes_revision.saturating_add(1).max(1);
        self.persist()?;
        Ok((
            self.effective_service_probes(),
            self.state.service_probes_revision,
        ))
    }

    fn persist(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.state)?;
        store::private_write(&self.root, STATE_FILE, &bytes)
    }

    fn prune_expired_records(&mut self, now: i64) {
        self.state.seen_nonces.retain(|_, exp| *exp + 300 > now);
        self.state.sessions.retain(|_, s| s.expires_at > now);
    }

    pub fn find_subscription_by_rule_token(&self, token: &str, now: i64) -> Option<Uuid> {
        if token.len() != 64 {
            return None;
        }
        let target = token.as_bytes();
        self.state.devices.values().find_map(|dev| {
            if dev.revoked || dev.reapprove_at <= now {
                return None;
            }
            if bool::from(dev.rule_token.as_bytes().ct_eq(target)) {
                Some(dev.subscription_id)
            } else {
                None
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_invitation(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        account_id: Uuid,
        logical_device_id: Uuid,
        subscription_id: Uuid,
        device_label: String,
        raw_scope: Vec<ScopeEntry>,
        ttl_secs: Option<i64>,
        now: i64,
    ) -> Result<IssuedInvitation> {
        validate_canonical_origin(hub_origin).map_err(|_| {
            anyhow::anyhow!(
                "Hub origin '{hub_origin}' is not a canonical HTTPS DNS origin for native pairing"
            )
        })?;
        let scope = canonicalize_scope(&raw_scope)
            .map_err(|e| anyhow::anyhow!("invalid pairing scope: {e}"))?;
        let digest = scope_sha256(&scope)
            .map_err(|e| anyhow::anyhow!("compute pairing scope digest: {e}"))?;
        let ttl = ttl_secs.unwrap_or(MAX_INVITATION_TTL_SECS);
        ensure!(
            (60..=MAX_INVITATION_TTL_SECS).contains(&ttl),
            "invitation TTL must be between 60 and {MAX_INVITATION_TTL_SECS} seconds"
        );
        let invitation_id = Uuid::new_v4();
        let secret = random_hex32().map_err(|e| anyhow::anyhow!("generate secret: {e}"))?;
        let secret_sha256 = sha256_hex(secret.as_bytes());
        let mut frame = InvitationFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "invitation".to_string(),
            hub: HubRef {
                id: hub_id,
                origin: hub_origin.to_string(),
            },
            account_id,
            invitation_id,
            scope_sha256: digest.clone(),
            issued_at: now,
            expires_at: now + ttl,
            secret,
            signature: String::new(),
        };
        frame.signature = sign_frame(&frame, &self.keypair)
            .map_err(|e| anyhow::anyhow!("sign invitation: {e}"))?;
        let carrier = encode_invitation_carrier(&frame)
            .map_err(|e| anyhow::anyhow!("encode invitation carrier: {e}"))?;

        let record = InvitationRecord {
            invitation_id,
            account_id,
            logical_device_id,
            subscription_id,
            device_label,
            scope,
            scope_sha256: digest,
            secret_sha256,
            issued_at: now,
            expires_at: now + ttl,
            status: InvitationStatus::Issued,
            pending_request_id: None,
            pending_device_key: None,
            pending_device_fingerprint: None,
            pending_nonce: None,
            pending_comparison_code: None,
            pending_challenge_expires_at: None,
            approved_at: None,
        };
        self.state.invitations.insert(invitation_id, record.clone());
        self.persist()?;

        Ok(IssuedInvitation {
            record,
            carrier,
            hub_verify_key: self.pub_key_hex.clone(),
            hub_key_fingerprint: self.pub_fingerprint.clone(),
        })
    }

    pub fn approve_invitation(
        &mut self,
        invitation_id: Uuid,
        comparison_code: &str,
        now: i64,
    ) -> Result<InvitationRecord> {
        validate_comparison_code(comparison_code)
            .map_err(|_| anyhow::anyhow!("comparison_code must be exactly 6 ASCII digits"))?;
        let record = self
            .state
            .invitations
            .get_mut(&invitation_id)
            .context("unknown pilot pairing invitation")?;
        ensure!(
            record.status == InvitationStatus::PendingApproval,
            "invitation is not awaiting owner approval"
        );
        if now >= record.expires_at
            || record
                .pending_challenge_expires_at
                .is_some_and(|exp| now >= exp)
        {
            record.status = InvitationStatus::Expired;
            let _ = self.persist();
            bail!("invitation or challenge has expired");
        }
        let expected = record
            .pending_comparison_code
            .as_deref()
            .context("invitation has no pending comparison code")?;
        if !bool::from(expected.as_bytes().ct_eq(comparison_code.as_bytes())) {
            bail!("comparison code does not match the pending device challenge");
        }
        record.status = InvitationStatus::Approved;
        record.approved_at = Some(now);
        let cloned = record.clone();
        self.persist()?;
        Ok(cloned)
    }

    pub fn cancel_invitation(&mut self, invitation_id: Uuid) -> Result<InvitationRecord> {
        let record = self
            .state
            .invitations
            .get_mut(&invitation_id)
            .context("unknown pilot pairing invitation")?;
        ensure!(
            matches!(
                record.status,
                InvitationStatus::Issued
                    | InvitationStatus::PendingApproval
                    | InvitationStatus::Approved
            ),
            "invitation can no longer be cancelled"
        );
        record.status = InvitationStatus::Cancelled;
        let cloned = record.clone();
        self.persist()?;
        Ok(cloned)
    }

    pub fn reapprove_device(&mut self, device_id: Uuid, now: i64) -> Result<PairedPilotDevice> {
        let dev = self
            .state
            .devices
            .get_mut(&device_id)
            .context("unknown paired pilot device")?;
        ensure!(!dev.revoked, "revoked pilot device cannot be reapproved");
        dev.approved_at = now;
        dev.reapprove_at = now + MAX_REAPPROVE_WINDOW_SECS;
        let cloned = dev.clone();
        self.persist()?;
        Ok(cloned)
    }

    pub fn revoke_device(&mut self, device_id: Uuid, now: i64) -> Result<PairedPilotDevice> {
        let dev = self
            .state
            .devices
            .get_mut(&device_id)
            .context("unknown paired pilot device")?;
        dev.revoked = true;
        dev.revoked_at = Some(now);
        dev.fleet_observe_enabled = false;
        dev.fleet_observe_expires_at = None;
        dev.fleet_operate_enabled = false;
        dev.fleet_operate_expires_at = None;
        let cloned = dev.clone();
        self.state.sessions.retain(|_, s| s.device_id != device_id);
        self.persist()?;
        Ok(cloned)
    }

    pub fn set_device_fleet_capabilities(
        &mut self,
        device_id: Uuid,
        observe_enabled: bool,
        observe_ttl_secs: Option<i64>,
        operate_enabled: Option<bool>,
        operate_ttl_secs: Option<i64>,
        now: i64,
    ) -> Result<PairedPilotDevice> {
        let dev = self
            .state
            .devices
            .get_mut(&device_id)
            .context("unknown paired pilot device")?;
        ensure!(
            !dev.revoked,
            "revoked pilot device cannot be granted fleet capabilities"
        );
        dev.fleet_observe_enabled = observe_enabled;
        dev.fleet_observe_expires_at = if observe_enabled {
            let clamped = observe_ttl_secs
                .unwrap_or(7 * 86_400)
                .clamp(300, MAX_FLEET_OBSERVE_TTL_SECS);
            Some(now + clamped)
        } else {
            None
        };
        if let Some(op_en) = operate_enabled {
            dev.fleet_operate_enabled = op_en;
            dev.fleet_operate_expires_at = if op_en {
                let clamped = operate_ttl_secs
                    .unwrap_or(86_400)
                    .clamp(300, MAX_FLEET_OPERATE_TTL_SECS);
                // Granting Level 2 automatically ensures Level 1 observe is active.
                if !dev.fleet_observe_enabled {
                    dev.fleet_observe_enabled = true;
                    dev.fleet_observe_expires_at = Some(now + clamped);
                }
                Some(now + clamped)
            } else {
                None
            };
        } else if !observe_enabled {
            // Revoking Level 1 observe also revokes Level 2 operate.
            dev.fleet_operate_enabled = false;
            dev.fleet_operate_expires_at = None;
        }
        let cloned = dev.clone();
        self.persist()?;
        Ok(cloned)
    }

    pub fn set_device_fleet_observe(
        &mut self,
        device_id: Uuid,
        enabled: bool,
        ttl_secs: Option<i64>,
        now: i64,
    ) -> Result<PairedPilotDevice> {
        self.set_device_fleet_capabilities(device_id, enabled, ttl_secs, None, None, now)
    }

    pub fn list_summary(&self, hub_id: Uuid, hub_origin: &str, now: i64) -> Value {
        let invitations: Vec<Value> = self
            .state
            .invitations
            .values()
            .rev()
            .map(|inv| {
                let effective_status = if matches!(
                    inv.status,
                    InvitationStatus::Issued
                        | InvitationStatus::PendingApproval
                        | InvitationStatus::Approved
                ) && (now >= inv.expires_at
                    || inv
                        .pending_challenge_expires_at
                        .is_some_and(|exp| now >= exp))
                {
                    InvitationStatus::Expired
                } else {
                    inv.status
                };
                json!({
                    "invitation_id": inv.invitation_id,
                    "account_id": inv.account_id,
                    "logical_device_id": inv.logical_device_id,
                    "subscription_id": inv.subscription_id,
                    "device_label": inv.device_label,
                    "scope_count": inv.scope.len(),
                    "scope_sha256": inv.scope_sha256,
                    "issued_at": v1::utc(inv.issued_at),
                    "expires_at": v1::utc(inv.expires_at),
                    "status": effective_status,
                    "pending_request_id": inv.pending_request_id,
                    "pending_device_fingerprint": inv.pending_device_fingerprint,
                    "pending_comparison_code": inv.pending_comparison_code,
                    "pending_challenge_expires_at": inv.pending_challenge_expires_at.and_then(v1::utc),
                    "approved_at": inv.approved_at.and_then(v1::utc),
                })
            })
            .collect();

        let devices: Vec<Value> = self
            .state
            .devices
            .values()
            .rev()
            .map(|d| {
                let active_sessions = self
                    .state
                    .sessions
                    .values()
                    .filter(|s| s.device_id == d.device_id && s.expires_at > now)
                    .count();
                let needs_reapproval = !d.revoked && now >= d.reapprove_at;
                json!({
                    "device_id": d.device_id,
                    "account_id": d.account_id,
                    "logical_device_id": d.logical_device_id,
                    "subscription_id": d.subscription_id,
                    "device_label": d.device_label,
                    "device_key_fingerprint": d.device_key_fingerprint,
                    "scope_count": d.scope.len(),
                    "scope_sha256": d.scope_sha256,
                    "paired_at": v1::utc(d.paired_at),
                    "approved_at": v1::utc(d.approved_at),
                    "reapprove_at": v1::utc(d.reapprove_at),
                    "needs_reapproval": needs_reapproval,
                    "revoked": d.revoked,
                    "revoked_at": d.revoked_at.and_then(v1::utc),
                    "revision": d.revision,
                    "last_applied_revision": d.last_applied_revision,
                    "last_report_outcome": d.last_report_outcome,
                    "last_report_at": d.last_report_at.and_then(v1::utc),
                    "active_sessions": active_sessions,
                    "fleet_observe_enabled": d.fleet_observe_enabled,
                    "fleet_observe_active": d.is_fleet_observe_active(now),
                    "fleet_observe_expires_at": d.fleet_observe_expires_at.and_then(v1::utc),
                    "fleet_operate_enabled": d.fleet_operate_enabled,
                    "fleet_operate_active": d.is_fleet_operate_active(now),
                    "fleet_operate_expires_at": d.fleet_operate_expires_at.and_then(v1::utc),
                })
            })
            .collect();

        json!({
            "hub_id": hub_id,
            "hub_origin": hub_origin,
            "hub_verify_key": self.pub_key_hex,
            "hub_key_fingerprint": self.pub_fingerprint,
            "invitations": invitations,
            "devices": devices,
        })
    }

    pub fn handle_begin(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        frame: BeginFrame,
        now: i64,
    ) -> WireResult<ChallengeFrame> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "begin" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        validate_uuid_v4(frame.request_id)
            .and_then(|_| validate_hex32(&frame.device_key))
            .and_then(|_| validate_invitation_frame(&frame.invitation))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;

        if frame.invitation.hub.id != hub_id || frame.invitation.hub.origin != hub_origin {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        // Verify Hub signature on the invitation and device signature on the begin frame.
        verify_frame(
            &frame.invitation,
            &frame.invitation.signature,
            &self.pub_key_hex,
        )
        .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;
        verify_frame(&frame, &frame.signature, &frame.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;

        let record = self
            .state
            .invitations
            .get_mut(&frame.invitation.invitation_id)
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;

        if record.status == InvitationStatus::Cancelled {
            return Err(wire_err(
                StatusCode::CONFLICT,
                NativePairingErrorCode::Cancelled,
            ));
        }
        if record.status == InvitationStatus::Consumed {
            return Err(wire_err(
                StatusCode::CONFLICT,
                NativePairingErrorCode::Replay,
            ));
        }
        if now >= record.expires_at || now >= frame.invitation.expires_at {
            record.status = InvitationStatus::Expired;
            let _ = self.persist();
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        let presented_hash = sha256_hex(frame.invitation.secret.as_bytes());
        if !bool::from(
            presented_hash
                .as_bytes()
                .ct_eq(record.secret_sha256.as_bytes()),
        ) || record.account_id != frame.invitation.account_id
            || record.scope_sha256 != frame.invitation.scope_sha256
        {
            return Err(wire_err(
                StatusCode::UNAUTHORIZED,
                NativePairingErrorCode::InvalidProof,
            ));
        }

        if record.status != InvitationStatus::Issued {
            return Err(wire_err(
                StatusCode::CONFLICT,
                NativePairingErrorCode::Conflict,
            ));
        }

        let nonce = random_hex32().map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;
        let comparison_code = derive_comparison_code(&nonce, frame.request_id, &frame.device_key);
        let challenge_expires = record.expires_at.min(now + MAX_CHALLENGE_TTL_SECS);
        let binding = Binding {
            hub: HubRef {
                id: hub_id,
                origin: hub_origin.to_string(),
            },
            account_id: record.account_id,
            invitation_id: record.invitation_id,
            request_id: frame.request_id,
            device_key: frame.device_key.clone(),
            scope: record.scope.clone(),
        };
        let mut challenge = ChallengeFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "challenge".to_string(),
            binding,
            nonce: nonce.clone(),
            expires_at: challenge_expires,
            comparison_code: comparison_code.clone(),
            signature: String::new(),
        };
        challenge.signature = sign_frame(&challenge, &self.keypair)
            .map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;

        record.status = InvitationStatus::PendingApproval;
        record.pending_request_id = Some(frame.request_id);
        record.pending_device_key = Some(frame.device_key.clone());
        record.pending_device_fingerprint = Some(key_fingerprint(&frame.device_key));
        record.pending_nonce = Some(nonce);
        record.pending_comparison_code = Some(comparison_code);
        record.pending_challenge_expires_at = Some(challenge_expires);
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        Ok(challenge)
    }

    pub fn handle_finish(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        frame: FinishFrame,
        now: i64,
    ) -> WireResult<PairedFrame> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "finish" || frame.challenge.frame_type != "challenge" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        if frame.challenge.binding.hub.id != hub_id
            || frame.challenge.binding.hub.origin != hub_origin
        {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        // Verify inner challenge was signed by Hub and outer finish was signed by device.
        verify_frame(
            &frame.challenge,
            &frame.challenge.signature,
            &self.pub_key_hex,
        )
        .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;
        verify_frame(
            &frame,
            &frame.signature,
            &frame.challenge.binding.device_key,
        )
        .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;

        let inv_id = frame.challenge.binding.invitation_id;
        let record =
            self.state.invitations.get_mut(&inv_id).ok_or_else(|| {
                wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden)
            })?;

        if record.pending_request_id != Some(frame.challenge.binding.request_id)
            || record.pending_device_key.as_deref()
                != Some(frame.challenge.binding.device_key.as_str())
            || record.pending_nonce.as_deref() != Some(frame.challenge.nonce.as_str())
            || record.pending_comparison_code.as_deref()
                != Some(frame.challenge.comparison_code.as_str())
        {
            return Err(wire_err(
                StatusCode::UNAUTHORIZED,
                NativePairingErrorCode::InvalidProof,
            ));
        }

        match record.status {
            InvitationStatus::Cancelled => {
                return Err(wire_err(
                    StatusCode::CONFLICT,
                    NativePairingErrorCode::Cancelled,
                ));
            }
            InvitationStatus::Consumed => {
                return Err(wire_err(
                    StatusCode::CONFLICT,
                    NativePairingErrorCode::Replay,
                ));
            }
            InvitationStatus::Expired => {
                return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
            }
            InvitationStatus::Issued => {
                return Err(wire_err(
                    StatusCode::CONFLICT,
                    NativePairingErrorCode::InvalidRequest,
                ));
            }
            InvitationStatus::PendingApproval => {
                if now >= frame.challenge.expires_at || now >= record.expires_at {
                    record.status = InvitationStatus::Expired;
                    let _ = self.persist();
                    return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
                }
                return Err(wire_err(
                    StatusCode::CONFLICT,
                    NativePairingErrorCode::ApprovalRequired,
                ));
            }
            InvitationStatus::Approved => {
                if now >= frame.challenge.expires_at || now >= record.expires_at {
                    record.status = InvitationStatus::Expired;
                    let _ = self.persist();
                    return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
                }
            }
        }

        let approved_at = record.approved_at.unwrap_or(now);
        let device_id = Uuid::new_v4();
        let rule_token =
            random_hex32().map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;
        let paired_device = PairedPilotDevice {
            device_id,
            account_id: record.account_id,
            logical_device_id: record.logical_device_id,
            subscription_id: record.subscription_id,
            device_label: record.device_label.clone(),
            device_key: frame.challenge.binding.device_key.clone(),
            device_key_fingerprint: key_fingerprint(&frame.challenge.binding.device_key),
            rule_token,
            scope: record.scope.clone(),
            scope_sha256: record.scope_sha256.clone(),
            paired_at: now,
            approved_at,
            reapprove_at: approved_at + MAX_REAPPROVE_WINDOW_SECS,
            revoked: false,
            revoked_at: None,
            revision: 1,
            last_content_sha256: None,
            last_applied_revision: None,
            last_report_outcome: None,
            last_report_at: None,
            fleet_observe_enabled: false,
            fleet_observe_expires_at: None,
            fleet_operate_enabled: false,
            fleet_operate_expires_at: None,
        };
        record.status = InvitationStatus::Consumed;
        let device_ref = DeviceRef {
            hub: HubRef {
                id: hub_id,
                origin: hub_origin.to_string(),
            },
            account_id: paired_device.account_id,
            device_id,
        };
        let mut paired = PairedFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "paired".to_string(),
            device: device_ref,
            request_id: frame.challenge.binding.request_id,
            signature: String::new(),
        };
        paired.signature = sign_frame(&paired, &self.keypair)
            .map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;

        self.state.devices.insert(device_id, paired_device);
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        Ok(paired)
    }

    fn verify_proof_window(nonce: &str, expires_at: i64, now: i64) -> WireResult<()> {
        validate_hex32(nonce)
            .and_then(|_| validate_timestamp(expires_at))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if now >= expires_at {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        if expires_at - now > MAX_PROOF_TTL_SECS {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        Ok(())
    }

    fn record_nonce_or_reject(
        &mut self,
        device_id: Uuid,
        nonce: &str,
        expires_at: i64,
        now: i64,
    ) -> WireResult<()> {
        self.prune_expired_records(now);
        let key = format!("{device_id}:{nonce}");
        if self.state.seen_nonces.contains_key(&key) {
            return Err(wire_err(
                StatusCode::CONFLICT,
                NativePairingErrorCode::Replay,
            ));
        }
        self.state.seen_nonces.insert(key, expires_at);
        Ok(())
    }

    pub fn handle_session(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        frame: SessionRequestFrame,
        now: i64,
        subscription_deadline: impl FnOnce(Uuid) -> Option<i64>,
    ) -> WireResult<SessionFrame> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "session_request" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        validate_device_ref(&frame.device).map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if frame.device.hub.id != hub_id || frame.device.hub.origin != hub_origin {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        Self::verify_proof_window(&frame.nonce, frame.expires_at, now)?;

        let dev = self
            .state
            .devices
            .get(&frame.device.device_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;
        if dev.account_id != frame.device.account_id {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        verify_frame(&frame, &frame.signature, &dev.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;

        self.record_nonce_or_reject(dev.device_id, &frame.nonce, frame.expires_at, now)?;
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        if dev.revoked {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        }
        if now >= dev.reapprove_at {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::ApprovalRequired,
            ));
        }
        let Some(sub_deadline) = subscription_deadline(dev.subscription_id) else {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        };
        if now >= sub_deadline {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }

        let session_expires = (now + MAX_SESSION_TTL_SECS)
            .min(dev.reapprove_at)
            .min(sub_deadline);
        let session_id = Uuid::new_v4();
        let session = ActivePilotSession {
            session_id,
            device_id: dev.device_id,
            issued_at: now,
            expires_at: session_expires,
        };
        let mut resp = SessionFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "session".to_string(),
            device: frame.device,
            nonce: frame.nonce,
            session_id,
            scope: dev.scope,
            expires_at: session_expires,
            reapprove_at: dev.reapprove_at,
            signature: String::new(),
        };
        resp.signature = sign_frame(&resp, &self.keypair)
            .map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;

        self.state.sessions.insert(session_id, session);
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        Ok(resp)
    }

    pub fn handle_config(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        frame: ReadConfigFrame,
        now: i64,
        render_fn: impl FnOnce(Uuid, &str) -> Result<RenderedPilotConfig>,
    ) -> WireResult<ConfigFetchResponse> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "read_config" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        validate_device_ref(&frame.device)
            .and_then(|_| validate_uuid_v4(frame.session_id))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if frame.device.hub.id != hub_id || frame.device.hub.origin != hub_origin {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        Self::verify_proof_window(&frame.nonce, frame.expires_at, now)?;

        let dev = self
            .state
            .devices
            .get(&frame.device.device_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;
        if dev.account_id != frame.device.account_id {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        verify_frame(&frame, &frame.signature, &dev.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;

        self.record_nonce_or_reject(dev.device_id, &frame.nonce, frame.expires_at, now)?;
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        if dev.revoked {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        }
        if now >= dev.reapprove_at {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::ApprovalRequired,
            ));
        }
        let session = self
            .state
            .sessions
            .get(&frame.session_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::UNAUTHORIZED, NativePairingErrorCode::Expired))?;
        if session.device_id != dev.device_id || now >= session.expires_at {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }

        let rendered = render_fn(dev.subscription_id, &dev.rule_token).map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;
        let content_sha256 = sha256_hex(rendered.yaml.as_bytes());

        let (revision_num, valid_until) = {
            let entry = self.state.devices.get_mut(&dev.device_id).ok_or_else(|| {
                wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden)
            })?;
            if let Some(prev_hash) = &entry.last_content_sha256 {
                if prev_hash != &content_sha256 {
                    entry.revision += 1;
                    entry.last_content_sha256 = Some(content_sha256.clone());
                }
            } else {
                entry.last_content_sha256 = Some(content_sha256.clone());
            }
            if frame.known_revision > entry.revision {
                return Err(wire_err(
                    StatusCode::CONFLICT,
                    NativePairingErrorCode::StaleRevision,
                ));
            }
            (
                entry.revision,
                session.expires_at.min(rendered.subscription_expires_at),
            )
        };

        let fleet_observe_authorized = dev.is_fleet_observe_active(now);
        let fleet_observe_expires_at = dev.fleet_observe_expires_at;
        let fleet_operate_authorized = dev.is_fleet_operate_active(now);
        let fleet_operate_expires_at = dev.fleet_operate_expires_at;
        let mut rev_frame = RevisionFrame {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "revision".to_string(),
            device: frame.device,
            session_id: frame.session_id,
            nonce: frame.nonce,
            revision: revision_num,
            scope_sha256: dev.scope_sha256,
            content_sha256,
            valid_until,
            signature: String::new(),
        };
        rev_frame.signature = sign_frame(&rev_frame, &self.keypair)
            .map_err(|c| wire_err(StatusCode::SERVICE_UNAVAILABLE, c))?;
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        Ok(ConfigFetchResponse {
            revision: rev_frame,
            payload_b64: STANDARD.encode(rendered.yaml.as_bytes()),
            routing_mode: Some(rendered.routing_mode),
            group_naming_preset: Some(rendered.group_naming_preset),
            subscription_id: Some(dev.subscription_id),
            service_probes: self.effective_service_probes(),
            service_probes_revision: self.state.service_probes_revision,
            fleet_observe_authorized,
            fleet_observe_expires_at,
            fleet_operate_authorized,
            fleet_operate_expires_at,
        })
    }

    fn verify_authenticated_device_frame<T: Serialize>(
        &mut self,
        hub_id: Uuid,
        expected_type: &str,
        version: u8,
        frame_type: &str,
        frame_hub_id: Uuid,
        device_id: Uuid,
        session_id: Uuid,
        issued_at: i64,
        nonce: &str,
        signature: &str,
        frame: &T,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        if version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame_type != expected_type {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        if frame_hub_id != hub_id {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        validate_uuid_v4(device_id)
            .and_then(|_| validate_uuid_v4(session_id))
            .and_then(|_| validate_hex32(nonce))
            .and_then(|_| validate_timestamp(issued_at))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if (now - issued_at).abs() > MAX_PROOF_TTL_SECS {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        let dev = self
            .state
            .devices
            .get(&device_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;
        verify_frame(frame, signature, &dev.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;
        self.record_nonce_or_reject(dev.device_id, nonce, issued_at + MAX_PROOF_TTL_SECS, now)?;
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;
        if dev.revoked {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        }
        if now >= dev.reapprove_at {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::ApprovalRequired,
            ));
        }
        let session = self
            .state
            .sessions
            .get(&session_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::UNAUTHORIZED, NativePairingErrorCode::Expired))?;
        if session.device_id != dev.device_id || now >= session.expires_at {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        Ok(dev)
    }

    pub fn handle_pilot_prefs_sync(
        &mut self,
        hub_id: Uuid,
        frame: PilotPrefsSyncRequest,
        now: i64,
    ) -> WireResult<Value> {
        if frame.op != "get" && frame.op != "set" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        if frame.op == "set" {
            let Some(ref p) = frame.prefs else {
                return Err(wire_err(
                    StatusCode::BAD_REQUEST,
                    NativePairingErrorCode::InvalidRequest,
                ));
            };
            validate_pilot_synced_prefs(p).map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        }
        let _dev = self.verify_authenticated_device_frame(
            hub_id,
            "pilot_prefs_sync",
            frame.version,
            &frame.frame_type,
            frame.hub_id,
            frame.device_id,
            frame.session_id,
            frame.issued_at,
            &frame.nonce,
            &frame.signature,
            &frame,
            now,
        )?;
        if frame.op == "set"
            && let Some(p) = frame.prefs
        {
            self.state.pilot_prefs = p;
            self.state.pilot_prefs_revision = self.state.pilot_prefs_revision.saturating_add(1);
            self.persist().map_err(|_| {
                wire_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    NativePairingErrorCode::Unavailable,
                )
            })?;
        }
        Ok(json!({
            "version": NATIVE_PAIRING_VERSION,
            "type": "pilot_prefs_ack",
            "pilot_prefs": self.state.pilot_prefs,
            "pilot_prefs_revision": self.state.pilot_prefs_revision,
        }))
    }

    fn verify_fleet_observe_common<T: Serialize>(
        &mut self,
        hub_id: Uuid,
        expected_type: &str,
        version: u8,
        frame_type: &str,
        frame_hub_id: Uuid,
        device_id: Uuid,
        session_id: Uuid,
        issued_at: i64,
        nonce: &str,
        signature: &str,
        frame: &T,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        let dev = self.verify_authenticated_device_frame(
            hub_id,
            expected_type,
            version,
            frame_type,
            frame_hub_id,
            device_id,
            session_id,
            issued_at,
            nonce,
            signature,
            frame,
            now,
        )?;
        if !dev.is_fleet_observe_active(now) {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        Ok(dev)
    }

    pub fn authorize_fleet_operate_plan(
        &mut self,
        hub_id: Uuid,
        frame: &FleetOperatePlanRequest,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        let dev = self.verify_authenticated_device_frame(
            hub_id,
            "fleet_operate_plan",
            frame.version,
            &frame.frame_type,
            frame.hub_id,
            frame.device_id,
            frame.session_id,
            frame.issued_at,
            &frame.nonce,
            &frame.signature,
            frame,
            now,
        )?;
        if !dev.is_fleet_operate_active(now) {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        if !FLEET_OPERATE_ALLOWED_ACTIONS.contains(&frame.action.as_str()) {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        Ok(dev)
    }

    pub fn authorize_fleet_operate_commit(
        &mut self,
        hub_id: Uuid,
        frame: &FleetOperateCommitRequest,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        if frame.plan_id.trim().is_empty() || frame.plan_id.len() > 128 {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        let dev = self.verify_authenticated_device_frame(
            hub_id,
            "fleet_operate_commit",
            frame.version,
            &frame.frame_type,
            frame.hub_id,
            frame.device_id,
            frame.session_id,
            frame.issued_at,
            &frame.nonce,
            &frame.signature,
            frame,
            now,
        )?;
        if !dev.is_fleet_operate_active(now) {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        Ok(dev)
    }

    pub fn authorize_fleet_observe_snapshot(
        &mut self,
        hub_id: Uuid,
        frame: &FleetObserveSnapshotRequest,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        self.verify_fleet_observe_common(
            hub_id,
            "fleet_observe_snapshot",
            frame.version,
            &frame.frame_type,
            frame.hub_id,
            frame.device_id,
            frame.session_id,
            frame.issued_at,
            &frame.nonce,
            &frame.signature,
            frame,
            now,
        )
    }

    pub fn authorize_fleet_routing_explain(
        &mut self,
        hub_id: Uuid,
        frame: &FleetRoutingExplainRequest,
        now: i64,
    ) -> WireResult<PairedPilotDevice> {
        if frame.target.trim().is_empty() || frame.target.len() > 255 {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        self.verify_fleet_observe_common(
            hub_id,
            "fleet_routing_explain",
            frame.version,
            &frame.frame_type,
            frame.hub_id,
            frame.device_id,
            frame.session_id,
            frame.issued_at,
            &frame.nonce,
            &frame.signature,
            frame,
            now,
        )
    }

    pub fn handle_service_probes_sync(
        &mut self,
        hub_id: Uuid,
        frame: ServiceProbesSyncRequest,
        now: i64,
    ) -> WireResult<Value> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "service_probes_sync" {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        if frame.hub_id != hub_id {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        validate_uuid_v4(frame.device_id)
            .and_then(|_| validate_uuid_v4(frame.session_id))
            .and_then(|_| validate_hex32(&frame.nonce))
            .and_then(|_| validate_timestamp(frame.issued_at))
            .and_then(|_| validate_service_probes(&frame.service_probes))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if (now - frame.issued_at).abs() > MAX_PROOF_TTL_SECS {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        let dev = self
            .state
            .devices
            .get(&frame.device_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;
        verify_frame(&frame, &frame.signature, &dev.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;
        self.record_nonce_or_reject(
            dev.device_id,
            &frame.nonce,
            frame.issued_at + MAX_PROOF_TTL_SECS,
            now,
        )?;
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;
        if dev.revoked {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        }
        if now >= dev.reapprove_at {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::ApprovalRequired,
            ));
        }
        let session = self
            .state
            .sessions
            .get(&frame.session_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::UNAUTHORIZED, NativePairingErrorCode::Expired))?;
        if session.device_id != dev.device_id || now >= session.expires_at {
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }
        let (probes, rev) = self.set_service_probes(frame.service_probes).map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;
        Ok(json!({
            "version": NATIVE_PAIRING_VERSION,
            "type": "service_probes_ack",
            "service_probes": probes,
            "service_probes_revision": rev,
        }))
    }

    pub fn handle_report(
        &mut self,
        hub_id: Uuid,
        hub_origin: &str,
        frame: ReportFrame,
        now: i64,
    ) -> WireResult<Value> {
        if frame.version != NATIVE_PAIRING_VERSION {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::UnsupportedVersion,
            ));
        }
        if frame.frame_type != "report" || frame.revision == 0 {
            return Err(wire_err(
                StatusCode::BAD_REQUEST,
                NativePairingErrorCode::InvalidRequest,
            ));
        }
        validate_device_ref(&frame.device)
            .and_then(|_| validate_uuid_v4(frame.session_id))
            .map_err(|c| wire_err(StatusCode::BAD_REQUEST, c))?;
        if frame.device.hub.id != hub_id || frame.device.hub.origin != hub_origin {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::UntrustedHub,
            ));
        }
        Self::verify_proof_window(&frame.nonce, frame.expires_at, now)?;

        let dev = self
            .state
            .devices
            .get(&frame.device.device_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::FORBIDDEN, NativePairingErrorCode::Forbidden))?;
        if dev.account_id != frame.device.account_id {
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Forbidden,
            ));
        }
        verify_frame(&frame, &frame.signature, &dev.device_key)
            .map_err(|c| wire_err(StatusCode::UNAUTHORIZED, c))?;

        self.record_nonce_or_reject(dev.device_id, &frame.nonce, frame.expires_at, now)?;
        if dev.revoked {
            self.persist().ok();
            return Err(wire_err(
                StatusCode::FORBIDDEN,
                NativePairingErrorCode::Revoked,
            ));
        }
        let session = self
            .state
            .sessions
            .get(&frame.session_id)
            .cloned()
            .ok_or_else(|| wire_err(StatusCode::UNAUTHORIZED, NativePairingErrorCode::Expired))?;
        if session.device_id != dev.device_id || now >= session.expires_at {
            self.persist().ok();
            return Err(wire_err(StatusCode::GONE, NativePairingErrorCode::Expired));
        }

        if let Some(entry) = self.state.devices.get_mut(&dev.device_id) {
            entry.last_applied_revision = Some(frame.revision);
            entry.last_report_outcome = Some(frame.outcome);
            entry.last_report_at = Some(now);
        }
        self.persist().map_err(|_| {
            wire_err(
                StatusCode::SERVICE_UNAVAILABLE,
                NativePairingErrorCode::Unavailable,
            )
        })?;

        Ok(json!({
            "version": NATIVE_PAIRING_VERSION,
            "type": "report_ack",
            "device_id": dev.device_id,
            "revision": frame.revision,
            "outcome": frame.outcome,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ftlnav_spec::native_pairing::decode_invitation_carrier;
    use std::os::unix::fs::PermissionsExt;

    fn temp_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ftlnav-pilot-pair-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn full_native_pairing_v1_lifecycle_replay_revocation_and_reapprove() {
        let root = temp_root();
        let hub_id = Uuid::new_v4();
        let origin = "https://hub.example.invalid:8443";
        let account_id = Uuid::new_v4();
        let logical_device_id = Uuid::new_v4();
        let sub_id = Uuid::new_v4();
        let scope = vec![ScopeEntry {
            pair_id: Uuid::new_v4(),
            grant_id: Uuid::new_v4(),
            endpoint_id: Uuid::new_v4(),
        }];
        let now = 1_750_000_000;

        let mut store = PilotPairingStore::open(&root).unwrap();
        let hub_pub = store.hub_verify_key().to_string();

        // 1. Issue invitation
        let issued = store
            .issue_invitation(
                hub_id,
                origin,
                account_id,
                logical_device_id,
                sub_id,
                "Pilot Desktop".into(),
                scope.clone(),
                Some(300),
                now,
            )
            .unwrap();
        let inv = decode_invitation_carrier(&issued.carrier).unwrap();
        verify_frame(&inv, &inv.signature, &hub_pub).unwrap();

        // 2. Device generates keypair and sends BeginFrame
        let (dev_pkcs8, dev_pub) = generate_ed25519_pkcs8().unwrap();
        let (dev_kp, _) = keypair_from_pkcs8(&dev_pkcs8).unwrap();
        let mut begin = BeginFrame {
            version: 1,
            frame_type: "begin".into(),
            invitation: inv,
            request_id: Uuid::new_v4(),
            device_key: dev_pub.clone(),
            signature: String::new(),
        };
        begin.signature = sign_frame(&begin, &dev_kp).unwrap();
        let challenge = store.handle_begin(hub_id, origin, begin, now + 5).unwrap();
        verify_frame(&challenge, &challenge.signature, &hub_pub).unwrap();

        // 3. Finish BEFORE Owner approval MUST return approval_required
        let mut finish = FinishFrame {
            version: 1,
            frame_type: "finish".into(),
            challenge: challenge.clone(),
            signature: String::new(),
        };
        finish.signature = sign_frame(&finish, &dev_kp).unwrap();
        let err = store
            .handle_finish(hub_id, origin, finish.clone(), now + 10)
            .unwrap_err();
        assert_eq!(err.1.code, NativePairingErrorCode::ApprovalRequired);

        // 4. Owner verifies 6-digit code and approves
        assert!(
            store
                .approve_invitation(issued.record.invitation_id, "999999", now + 12)
                .is_err()
        );
        store
            .approve_invitation(
                issued.record.invitation_id,
                &challenge.comparison_code,
                now + 15,
            )
            .unwrap();

        // 5. Finish now succeeds and returns signed PairedFrame
        let paired = store
            .handle_finish(hub_id, origin, finish.clone(), now + 16)
            .unwrap();
        verify_frame(&paired, &paired.signature, &hub_pub).unwrap();
        // Replaying finish MUST return replay
        let replay_finish = store
            .handle_finish(hub_id, origin, finish, now + 17)
            .unwrap_err();
        assert_eq!(replay_finish.1.code, NativePairingErrorCode::Replay);

        // 6. Session request & nonce replay across store reload
        let mut sreq = SessionRequestFrame {
            version: 1,
            frame_type: "session_request".into(),
            device: paired.device.clone(),
            nonce: random_hex32().unwrap(),
            expires_at: now + 70,
            signature: String::new(),
        };
        sreq.signature = sign_frame(&sreq, &dev_kp).unwrap();
        let session = store
            .handle_session(hub_id, origin, sreq.clone(), now + 20, |_| Some(i64::MAX))
            .unwrap();
        verify_frame(&session, &session.signature, &hub_pub).unwrap();
        assert_eq!(session.expires_at, now + 20 + MAX_SESSION_TTL_SECS);
        assert_eq!(session.reapprove_at, now + 15 + MAX_REAPPROVE_WINDOW_SECS);

        // Reload store from disk to prove nonce replay fence is durable!
        let mut reloaded = PilotPairingStore::open(&root).unwrap();
        let replay_err = reloaded
            .handle_session(hub_id, origin, sreq, now + 22, |_| Some(i64::MAX))
            .unwrap_err();
        assert_eq!(replay_err.1.code, NativePairingErrorCode::Replay);

        // 7. ReadConfig returns verified Revision 1, then Revision 2 after config changes
        let mut rcfg1 = ReadConfigFrame {
            version: 1,
            frame_type: "read_config".into(),
            device: paired.device.clone(),
            session_id: session.session_id,
            nonce: random_hex32().unwrap(),
            expires_at: now + 75,
            known_revision: 0,
            signature: String::new(),
        };
        rcfg1.signature = sign_frame(&rcfg1, &dev_kp).unwrap();
        let cfg1 = reloaded
            .handle_config(hub_id, origin, rcfg1, now + 25, |_, _| {
                Ok(RenderedPilotConfig {
                    yaml: "proxies:\n  - name: NodeA\n".into(),
                    routing_mode: "client_managed".into(),
                    group_naming_preset: "minimal_en".into(),
                    subscription_expires_at: i64::MAX,
                })
            })
            .unwrap();
        verify_frame(&cfg1.revision, &cfg1.revision.signature, &hub_pub).unwrap();
        assert_eq!(cfg1.revision.revision, 1);
        let bytes1 = STANDARD.decode(&cfg1.payload_b64).unwrap();
        assert_eq!(sha256_hex(&bytes1), cfg1.revision.content_sha256);

        let mut rcfg2 = ReadConfigFrame {
            version: 1,
            frame_type: "read_config".into(),
            device: paired.device.clone(),
            session_id: session.session_id,
            nonce: random_hex32().unwrap(),
            expires_at: now + 80,
            known_revision: 1,
            signature: String::new(),
        };
        rcfg2.signature = sign_frame(&rcfg2, &dev_kp).unwrap();
        let cfg2 = reloaded
            .handle_config(hub_id, origin, rcfg2, now + 30, |_, _| {
                Ok(RenderedPilotConfig {
                    yaml: "proxies:\n  - name: NodeA\nproxy-groups:\n  - name: StarWars\n".into(),
                    routing_mode: "client_managed".into(),
                    group_naming_preset: "star_wars".into(),
                    subscription_expires_at: i64::MAX,
                })
            })
            .unwrap();
        assert_eq!(cfg2.revision.revision, 2);

        // 8. Report applied
        let mut rep = ReportFrame {
            version: 1,
            frame_type: "report".into(),
            device: paired.device.clone(),
            session_id: session.session_id,
            nonce: random_hex32().unwrap(),
            expires_at: now + 85,
            revision: 2,
            outcome: ReportOutcome::Applied,
            signature: String::new(),
        };
        rep.signature = sign_frame(&rep, &dev_kp).unwrap();
        reloaded
            .handle_report(hub_id, origin, rep, now + 32)
            .unwrap();

        // 8.5. Service probe catalog defaults to 13 FlClash-parity services & supports signed device sync
        assert_eq!(cfg2.service_probes.len(), 13);
        assert_eq!(cfg2.service_probes_revision, 0);
        let mut custom_probes = default_service_probes();
        custom_probes.push(ServiceProbeEntry {
            id: "openai-api".into(),
            name: "OpenAI API".into(),
            url: "https://api.openai.com/v1/models".into(),
            icon_key: Some("chatgpt".into()),
            pinned: true,
            enabled: true,
        });
        let mut sync_req = ServiceProbesSyncRequest {
            version: NATIVE_PAIRING_VERSION,
            frame_type: "service_probes_sync".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 33,
            nonce: random_hex32().unwrap(),
            service_probes: custom_probes,
            signature: String::new(),
        };
        sync_req.signature = sign_frame(&sync_req, &dev_kp).unwrap();
        let sync_ack = reloaded
            .handle_service_probes_sync(hub_id, sync_req.clone(), now + 34)
            .unwrap();
        assert_eq!(sync_ack["service_probes_revision"], 1);
        assert_eq!(sync_ack["service_probes"].as_array().unwrap().len(), 14);
        // Replay rejected
        let sync_replay = reloaded
            .handle_service_probes_sync(hub_id, sync_req, now + 35)
            .unwrap_err();
        assert_eq!(sync_replay.1.code, NativePairingErrorCode::Replay);
        // Persisted across reload
        let reloaded_probes = PilotPairingStore::open(&root).unwrap();
        assert_eq!(reloaded_probes.effective_service_probes().len(), 14);

        // 8b. Fleet Commander Level 1 (010-CMD fleet.observe) least-privilege gate, grant, replay & expiry
        let mut fleet_req_denied = FleetObserveSnapshotRequest {
            version: 1,
            frame_type: "fleet_observe_snapshot".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 36,
            nonce: random_hex32().unwrap(),
            window: "24h".into(),
            signature: String::new(),
        };
        fleet_req_denied.signature = sign_frame(&fleet_req_denied, &dev_kp).unwrap();
        let denied_err = reloaded
            .authorize_fleet_observe_snapshot(hub_id, &fleet_req_denied, now + 36)
            .unwrap_err();
        assert_eq!(denied_err.0, StatusCode::FORBIDDEN);
        assert_eq!(denied_err.1.code, NativePairingErrorCode::Forbidden);

        // Owner grants fleet.observe for 3600s -> allowed!
        reloaded
            .set_device_fleet_observe(paired.device.device_id, true, Some(3600), now + 37)
            .unwrap();
        let mut fleet_req_ok = FleetObserveSnapshotRequest {
            version: 1,
            frame_type: "fleet_observe_snapshot".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 38,
            nonce: random_hex32().unwrap(),
            window: "24h".into(),
            signature: String::new(),
        };
        fleet_req_ok.signature = sign_frame(&fleet_req_ok, &dev_kp).unwrap();
        let authed = reloaded
            .authorize_fleet_observe_snapshot(hub_id, &fleet_req_ok, now + 38)
            .unwrap();
        assert!(authed.is_fleet_observe_active(now + 38));
        // Replay rejected
        let fleet_replay = reloaded
            .authorize_fleet_observe_snapshot(hub_id, &fleet_req_ok, now + 39)
            .unwrap_err();
        assert_eq!(fleet_replay.1.code, NativePairingErrorCode::Replay);
        // Owner revokes fleet.observe -> immediately 403 Forbidden again!
        reloaded
            .set_device_fleet_observe(paired.device.device_id, false, None, now + 40)
            .unwrap();
        let mut fleet_req_revoked = FleetObserveSnapshotRequest {
            version: 1,
            frame_type: "fleet_observe_snapshot".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 41,
            nonce: random_hex32().unwrap(),
            window: "24h".into(),
            signature: String::new(),
        };
        fleet_req_revoked.signature = sign_frame(&fleet_req_revoked, &dev_kp).unwrap();
        let revoked_fleet_err = reloaded
            .authorize_fleet_observe_snapshot(hub_id, &fleet_req_revoked, now + 41)
            .unwrap_err();
        assert_eq!(revoked_fleet_err.0, StatusCode::FORBIDDEN);

        // 8c. Fleet Commander Level 2 (fleet.operate) allowlist, grant, replay & 009-I pilot-prefs sync
        let mut l2_denied = FleetOperatePlanRequest {
            version: 1,
            frame_type: "fleet_operate_plan".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 42,
            nonce: random_hex32().unwrap(),
            action: "subscription.edit".into(),
            resource_id: Some(sub_id.to_string()),
            payload: json!({"group_naming_preset": "star_wars"}),
            signature: String::new(),
        };
        l2_denied.signature = sign_frame(&l2_denied, &dev_kp).unwrap();
        assert_eq!(
            reloaded
                .authorize_fleet_operate_plan(hub_id, &l2_denied, now + 42)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );

        // Grant L2 operate for 3600s
        reloaded
            .set_device_fleet_capabilities(
                paired.device.device_id,
                true,
                Some(3600),
                Some(true),
                Some(3600),
                now + 43,
            )
            .unwrap();
        // Forbidden non-allowlisted action (certificate.renew) MUST still be 403!
        let mut l2_bad_action = FleetOperatePlanRequest {
            version: 1,
            frame_type: "fleet_operate_plan".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 44,
            nonce: random_hex32().unwrap(),
            action: "certificate.renew".into(),
            resource_id: None,
            payload: json!({}),
            signature: String::new(),
        };
        l2_bad_action.signature = sign_frame(&l2_bad_action, &dev_kp).unwrap();
        assert_eq!(
            reloaded
                .authorize_fleet_operate_plan(hub_id, &l2_bad_action, now + 44)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );

        // Allowlisted action succeeds and replay is rejected
        let mut l2_ok = FleetOperatePlanRequest {
            version: 1,
            frame_type: "fleet_operate_plan".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 45,
            nonce: random_hex32().unwrap(),
            action: "subscription.edit".into(),
            resource_id: Some(sub_id.to_string()),
            payload: json!({"group_naming_preset": "star_wars"}),
            signature: String::new(),
        };
        l2_ok.signature = sign_frame(&l2_ok, &dev_kp).unwrap();
        assert!(
            reloaded
                .authorize_fleet_operate_plan(hub_id, &l2_ok, now + 45)
                .is_ok()
        );
        assert_eq!(
            reloaded
                .authorize_fleet_operate_plan(hub_id, &l2_ok, now + 46)
                .unwrap_err()
                .1
                .code,
            NativePairingErrorCode::Replay
        );

        // 009-I Pilot prefs cloud sync roundtrip
        let mut prefs_req = PilotPrefsSyncRequest {
            version: 1,
            frame_type: "pilot_prefs_sync".into(),
            hub_id,
            device_id: paired.device.device_id,
            session_id: session.session_id,
            issued_at: now + 47,
            nonce: random_hex32().unwrap(),
            op: "set".into(),
            prefs: Some(PilotSyncedPrefs {
                dashboard_layout: Some(vec!["status".into(), "download".into(), "upload".into()]),
                hidden_cards: vec![],
                skin: Some("flight-hud".into()),
                theme_mode: Some("oled".into()),
                language: Some("zh-CN".into()),
                custom_rule_overrides: vec!["DOMAIN-SUFFIX,openai.com,PROXY".into()],
            }),
            signature: String::new(),
        };
        prefs_req.signature = sign_frame(&prefs_req, &dev_kp).unwrap();
        let pack = reloaded
            .handle_pilot_prefs_sync(hub_id, prefs_req, now + 47)
            .unwrap();
        assert_eq!(pack["pilot_prefs_revision"], 1);
        assert_eq!(pack["pilot_prefs"]["skin"], "flight-hud");

        // 9. 24h non-sliding reapprove ceiling
        let later = now + 15 + MAX_REAPPROVE_WINDOW_SECS + 10;
        let mut late_sreq = SessionRequestFrame {
            version: 1,
            frame_type: "session_request".into(),
            device: paired.device.clone(),
            nonce: random_hex32().unwrap(),
            expires_at: later + 30,
            signature: String::new(),
        };
        late_sreq.signature = sign_frame(&late_sreq, &dev_kp).unwrap();
        let reapprove_err = reloaded
            .handle_session(hub_id, origin, late_sreq, later, |_| Some(i64::MAX))
            .unwrap_err();
        assert_eq!(
            reapprove_err.1.code,
            NativePairingErrorCode::ApprovalRequired
        );

        // Owner reapproves -> session works again
        reloaded
            .reapprove_device(paired.device.device_id, later + 1)
            .unwrap();
        let mut reapproved_sreq = SessionRequestFrame {
            version: 1,
            frame_type: "session_request".into(),
            device: paired.device.clone(),
            nonce: random_hex32().unwrap(),
            expires_at: later + 35,
            signature: String::new(),
        };
        reapproved_sreq.signature = sign_frame(&reapproved_sreq, &dev_kp).unwrap();
        reloaded
            .handle_session(hub_id, origin, reapproved_sreq, later + 2, |_| {
                Some(i64::MAX)
            })
            .unwrap();

        // 10. Revocation immediately blocks new sessions
        reloaded
            .revoke_device(paired.device.device_id, later + 5)
            .unwrap();
        let mut rev_sreq = SessionRequestFrame {
            version: 1,
            frame_type: "session_request".into(),
            device: paired.device.clone(),
            nonce: random_hex32().unwrap(),
            expires_at: later + 40,
            signature: String::new(),
        };
        rev_sreq.signature = sign_frame(&rev_sreq, &dev_kp).unwrap();
        let rev_err = reloaded
            .handle_session(hub_id, origin, rev_sreq, later + 6, |_| Some(i64::MAX))
            .unwrap_err();
        assert_eq!(rev_err.1.code, NativePairingErrorCode::Revoked);

        let _ = std::fs::remove_dir_all(&root);
    }
}
