use super::*;

struct Lab {
    federation: Federation,
    hub: Uuid,
    outpost: Uuid,
    pair: Uuid,
    bearer: Secret,
    grant: Grant,
    endpoint: Endpoint,
}

impl Lab {
    fn setup() -> Self {
        let mut federation = Federation::default();
        let hub = Uuid::new_v4();
        let outpost = Uuid::new_v4();
        let bearer = new_token().unwrap();
        let invitation = federation.issue(hub, "https://hub.example.test").unwrap();
        let begin = PairBegin {
            version: VERSION,
            hub_id: hub,
            outpost_id: outpost,
            attempt_id: Uuid::new_v4(),
            invitation: invitation.invitation,
            token_digest: hex::encode(token_digest(&bearer.0).unwrap()),
            protocols: vec![Protocol::Hysteria2],
        };
        let pending = federation.begin(hub, begin.clone()).unwrap();
        assert_eq!(federation.begin(hub, begin.clone()).unwrap(), pending);
        let mut wrong_attempt = begin.clone();
        wrong_attempt.attempt_id = Uuid::new_v4();
        assert_eq!(federation.begin(hub, wrong_attempt), Err(CONFLICT));
        let pair = pending.pair_id;
        let endpoint_id = Uuid::new_v4();
        let grant = Grant {
            grant_id: Uuid::new_v4(),
            pair_id: pair,
            revision: 1,
            allowed_endpoint_ids: vec![endpoint_id],
            max_authorizations: 2,
            expires_at: now() + 300,
            enabled: true,
        };
        let endpoint = Endpoint {
            endpoint_id,
            display_name: "Fixture endpoint".into(),
            advertise_host: "outpost.example.test".into(),
            advertise_port: 8443,
            enabled: true,
            health: EndpointHealth::Ready,
            parameters: ClientParameters::Hysteria2 {
                server_name: "outpost.example.test".into(),
            },
        };
        let confirmation = PairConfirm {
            version: VERSION,
            hub_id: hub,
            outpost_id: outpost,
            grant: grant.clone(),
            endpoints: vec![endpoint.clone()],
        };
        assert_eq!(
            federation
                .confirm(hub, pair, &bearer.0, confirmation)
                .unwrap()
                .status,
            PairState::Pending
        );
        assert_eq!(
            federation
                .approve(pair, "not the displayed comparison code")
                .unwrap_err(),
            SCOPE
        );
        assert_eq!(
            federation
                .approve(pair, &pending.comparison_code)
                .unwrap()
                .status,
            PairState::Accepted
        );
        assert!(federation.catalog().is_empty());
        let mut result = Self {
            federation,
            hub,
            outpost,
            pair,
            bearer,
            grant,
            endpoint,
        };
        let mut request = result.request(0, Vec::new());
        request.activate = true;
        assert_eq!(
            result.send(request.clone()).unwrap().relationship,
            PairState::Active
        );
        assert_eq!(
            result.send(request).unwrap().relationship,
            PairState::Active
        );
        assert_eq!(result.federation.begin(hub, begin), Err(CONFLICT));
        result
    }

    fn request(&self, revision: Revision, applied: Vec<AppliedAuthorization>) -> SyncRequest {
        SyncRequest {
            version: VERSION,
            hub_id: self.hub,
            outpost_id: self.outpost,
            pair_id: self.pair,
            activate: false,
            terminated: false,
            acknowledged_revision: revision,
            grant: self.grant.clone(),
            endpoint_revision: 1,
            endpoints: vec![self.endpoint.clone()],
            applied,
        }
    }

    fn send(&mut self, request: SyncRequest) -> WireResult<SyncResponse> {
        self.federation
            .sync(self.hub, self.pair, &self.bearer.0, request)
    }

    fn desired(&self) -> DesiredAuthorization {
        DesiredAuthorization {
            authz_id: Uuid::new_v4(),
            grant_id: self.grant.grant_id,
            endpoint_id: self.endpoint.endpoint_id,
            state: DesiredState::Active,
            generation: 1,
            expires_at: now() + 60,
        }
    }

    fn apply_report(&self, desired: &DesiredAuthorization) -> AppliedAuthorization {
        AppliedAuthorization {
            authz_id: desired.authz_id,
            endpoint_id: desired.endpoint_id,
            generation: desired.generation,
            status: AppliedState::Applied,
            credential: Some(ProxyCredential::Hysteria2 {
                password: new_token().unwrap(),
            }),
            error_code: None,
            observed_at: now(),
            existing_connections: ConnectionDisposition::NotApplicable,
        }
    }
}

#[test]
fn publication_requires_current_scoped_applied_evidence_and_keeps_revision_on_restart() {
    let mut lab = Lab::setup();
    let desired = lab.desired();
    lab.federation
        .put_desired(lab.pair, vec![desired.clone()])
        .unwrap();
    let snapshot = lab.send(lab.request(0, Vec::new())).unwrap();
    assert!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .is_none()
    );
    let report = lab.apply_report(&desired);
    let mut fraudulent = report.clone();
    fraudulent.endpoint_id = Uuid::new_v4();
    assert_eq!(
        lab.send(lab.request(snapshot.desired_revision, vec![fraudulent])),
        Err(SCOPE)
    );
    assert_eq!(
        lab.send(lab.request(snapshot.desired_revision + 1, Vec::new())),
        Err(STALE)
    );
    lab.send(lab.request(snapshot.desired_revision, vec![report.clone()]))
        .unwrap();
    assert_eq!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .unwrap()
            .1,
        report.credential.unwrap()
    );
    let raw = serde_json::to_vec(&lab.federation).unwrap();
    assert!(!std::str::from_utf8(&raw).unwrap().contains(&lab.bearer.0));
    lab.federation = serde_json::from_slice(&raw).unwrap();
    let restored = lab.send(lab.request(0, Vec::new())).unwrap();
    assert_eq!(restored.desired_revision, snapshot.desired_revision);
    assert_eq!(restored.desired, snapshot.desired);
    assert!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .is_some()
    );
}

#[test]
fn narrowed_grant_cannot_publish_or_resurrect_a_retired_authorization() {
    let mut lab = Lab::setup();
    let desired = lab.desired();
    lab.federation
        .put_desired(lab.pair, vec![desired.clone()])
        .unwrap();
    let snapshot = lab.send(lab.request(0, Vec::new())).unwrap();
    let report = lab.apply_report(&desired);
    lab.send(lab.request(snapshot.desired_revision, vec![report.clone()]))
        .unwrap();
    let mut narrow = lab.request(snapshot.desired_revision, vec![report]);
    narrow.grant.allowed_endpoint_ids.clear();
    narrow.grant.revision += 1;
    narrow.endpoints.clear();
    narrow.endpoint_revision += 1;
    let narrowed = lab.send(narrow).unwrap();
    assert!(narrowed.desired_revision > snapshot.desired_revision);
    assert!(narrowed.desired.is_empty());
    assert_eq!(
        lab.federation
            .desired(lab.pair, desired.authz_id)
            .unwrap()
            .state,
        DesiredState::Revoked
    );
    assert!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .is_none()
    );
    assert_eq!(
        lab.federation.put_desired(lab.pair, vec![desired.clone()]),
        Err(STALE)
    );
    assert_eq!(
        lab.send(lab.request(snapshot.desired_revision, Vec::new())),
        Err(STALE)
    );
    let mut removal = lab.request(
        narrowed.desired_revision,
        vec![AppliedAuthorization {
            authz_id: desired.authz_id,
            endpoint_id: desired.endpoint_id,
            generation: desired.generation,
            status: AppliedState::Revoked,
            credential: None,
            error_code: None,
            observed_at: now(),
            existing_connections: ConnectionDisposition::Unsupported,
        }],
    );
    removal.grant.revision += 1;
    removal.grant.allowed_endpoint_ids.clear();
    removal.endpoint_revision += 1;
    removal.endpoints.clear();
    lab.send(removal).unwrap();
    assert_eq!(
        lab.federation
            .applied_status(lab.pair, desired.authz_id, desired.generation),
        Some((AppliedState::Revoked, ConnectionDisposition::Unsupported))
    );
}

#[test]
fn relationship_revocation_disables_bearer_only_after_terminal_ack() {
    let mut lab = Lab::setup();
    let another_hub = Uuid::new_v4();
    assert_eq!(
        lab.federation.status(another_hub, lab.pair, &lab.bearer.0),
        Err(UNAUTHORIZED)
    );
    let view = lab.federation.revoke(lab.pair, false).unwrap();
    assert!(!view.revocation_confirmed);
    assert!(lab.federation.catalog().is_empty());
    let waiting = lab.send(lab.request(0, Vec::new())).unwrap();
    assert_eq!(waiting.relationship, PairState::Revoked);
    assert!(waiting.desired.is_empty());
    let mut request = lab.request(0, Vec::new());
    request.terminated = true;
    assert_eq!(
        lab.send(request.clone()).unwrap().relationship,
        PairState::Revoked
    );
    assert_eq!(lab.send(request), Err(UNAUTHORIZED));
    assert!(lab.federation.list()[0].revocation_confirmed);
}

#[test]
fn a_lagging_ack_does_not_restore_an_old_credential_after_rotation() {
    let mut lab = Lab::setup();
    let mut desired = lab.desired();
    lab.federation
        .put_desired(lab.pair, vec![desired.clone()])
        .unwrap();
    let issued = lab.send(lab.request(0, Vec::new())).unwrap();
    let old_report = lab.apply_report(&desired);
    lab.send(lab.request(issued.desired_revision, vec![old_report.clone()]))
        .unwrap();
    desired.generation += 1;
    lab.federation
        .put_desired(lab.pair, vec![desired.clone()])
        .unwrap();
    let updated = lab
        .send(lab.request(issued.desired_revision, vec![old_report.clone()]))
        .unwrap();
    assert!(updated.desired_revision > issued.desired_revision);
    assert!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .is_none()
    );
    let new_report = lab.apply_report(&desired);
    lab.send(lab.request(updated.desired_revision, vec![new_report.clone()]))
        .unwrap();
    lab.send(lab.request(issued.desired_revision, vec![old_report]))
        .unwrap();
    assert_eq!(
        lab.federation
            .publication(lab.pair, desired.authz_id, now())
            .unwrap()
            .1,
        new_report.credential.unwrap()
    );
}

#[test]
fn cancelled_and_expired_invitations_cannot_reserve_a_pair() {
    let mut federation = Federation::default();
    let hub_id = Uuid::new_v4();
    let origin = "https://hub.example.test";
    for expired in [false, true] {
        let invitation = federation.issue(hub_id, origin).unwrap();
        let pair_token = new_token().unwrap();
        if expired {
            federation
                .invitations
                .get_mut(&invitation.invitation_id)
                .unwrap()
                .expires_at = now();
        } else {
            federation.cancel(invitation.invitation_id).unwrap();
        }
        let request = PairBegin {
            version: VERSION,
            hub_id,
            outpost_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            invitation: invitation.invitation,
            token_digest: hex::encode(token_digest(&pair_token.0).unwrap()),
            protocols: vec![Protocol::Hysteria2],
        };
        assert_eq!(
            federation.begin(hub_id, request),
            Err(if expired { EXPIRED } else { CONFLICT })
        );
    }
    assert!(federation.list().is_empty());
}
