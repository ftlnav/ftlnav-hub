use super::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};

// A single synthetic domain is the v1 trie for "test.example"; bits use the upstream
// LSB-first label bitmap in big-endian u64 slots. IP samples use an IPv4-mapped range.
fn sample(set: RuleSet, seed: u8) -> Result<Vec<u8>> {
    let ip = set.behavior() == "ipcidr";
    let mut bytes = b"MRS\x01".to_vec();
    bytes.push(u8::from(ip));
    bytes.extend_from_slice(&1_i64.to_be_bytes());
    bytes.extend_from_slice(&0_i64.to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&1_i64.to_be_bytes());
    if ip {
        let base = std::net::Ipv4Addr::new(192, 0, 2, seed)
            .to_ipv6_mapped()
            .octets();
        bytes.extend_from_slice(&base);
        bytes.extend_from_slice(&base);
    } else {
        let labels = b"elpmaxe.tset";
        let length = labels.len();
        bytes.extend_from_slice(&(1_u64 << length).to_be_bytes());
        bytes.extend_from_slice(&1_i64.to_be_bytes());
        let mut bitmap = 1_u64 << (length * 2);
        for nibble in 0..length {
            bitmap |= 1 << (2 * nibble + 1);
        }
        bytes.extend_from_slice(&bitmap.to_be_bytes());
        bytes.extend_from_slice(&(length as i64).to_be_bytes());
        bytes.extend_from_slice(labels);
    }
    Ok(zstd::stream::encode_all(bytes.as_slice(), 1)?)
}

pub(super) fn candidate(seed: u8) -> Result<Vec<Candidate>> {
    RuleSet::ALL
        .into_iter()
        .map(|set| {
            let bytes = sample(set, seed)?;
            Ok((set, sha256(&bytes), bytes))
        })
        .collect()
}

pub(super) struct Temp(pub(super) PathBuf);

impl Temp {
    pub(super) fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("ftlnav-rule-test-{}", Uuid::new_v4()));
        private_dir(&root)?;
        Ok(Self(root))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn validated_versions_publish_atomically_and_failures_keep_lkg() -> Result<()> {
    let Temp(root) = &Temp::new()?;
    let first = legacy_import(root, candidate(42)?).await?;
    assert_eq!(current(root)?, Some(first.clone()));
    assert_eq!(read(root, RuleSet::CnIp).await?, sample(RuleSet::CnIp, 42)?);
    let mut damaged = candidate(43)?;
    // Even a blessed hash cannot turn a different behavior into the declared set.
    damaged[4].2 = sample(RuleSet::CnIp, 43)?;
    damaged[4].1 = sha256(&damaged[4].2);
    assert!(legacy_import(root, damaged).await.is_err());
    assert_eq!(current(root)?, Some(first.clone()));
    let second = legacy_import(root, candidate(43)?).await?;
    assert_ne!(second.id, first.id);
    assert_eq!(current(root)?, Some(second));
    assert_eq!(read(root, RuleSet::CnIp).await?, sample(RuleSet::CnIp, 43)?);
    Ok(())
}

#[test]
fn malformed_mrs_is_rejected() -> Result<()> {
    let good = sample(RuleSet::PrivateIp, 44)?;
    assert!(validate_mrs(RuleSet::PrivateIp, &good[..good.len() - 4]).is_err());
    assert!(validate_mrs(RuleSet::PrivateDomain, &good).is_err());
    let mut bytes = zstd::stream::decode_all(good.as_slice())?;
    bytes[22..30].copy_from_slice(&i64::MAX.to_be_bytes());
    assert!(
        validate_mrs(
            RuleSet::PrivateIp,
            &zstd::stream::encode_all(bytes.as_slice(), 1)?
        )
        .is_err()
    );
    Ok(())
}

pub(super) async fn legacy_import(root: &Path, data: Vec<Candidate>) -> Result<RuleVersion> {
    let Temp(folder) = &Temp::new()?;
    let mut digests = BTreeMap::new();
    for (set, digest, bytes) in data {
        write_new(&folder.join(rule_filename(set)), &bytes)?;
        digests.insert(set.as_str(), digest);
    }
    let path = folder.join("digests.json");
    write_new(&path, &serde_json::to_vec(&digests)?)?;
    import_verified(root, folder, &path).await
}

fn prepare(folder: &Path, seed: u8) -> Result<PathBuf> {
    let mut files = Vec::new();
    for (set, sha256, bytes) in candidate(seed)? {
        write_new(&folder.join(rule_filename(set)), &bytes)?;
        files.push(RuleFile {
            set,
            sha256,
            bytes: bytes.len(),
        });
    }
    files.reverse();
    let path = folder.join("manifest.json");
    write_new(
        &path,
        &serde_json::to_vec(&json!({
            "source":OPERATOR_SOURCE, "version":"test-release.1", "files":files
        }))?,
    )?;
    Ok(path)
}

#[tokio::test]
async fn staged_change_can_roll_back_to_legacy_and_back_again() -> Result<()> {
    let Temp(root) = &Temp::new()?;
    let Temp(folder) = &Temp::new()?;
    assert!(inspect(root).await?["active"].is_null());
    assert!(!root.join("rules").exists());
    // Create the original pointer and version directory, with no new journal.
    let (old, verified) = verify(OPERATOR_SOURCE, candidate(41)?)?;
    private_dir(&root.join("rules"))?;
    save_version(root, &old, &verified)?;
    let pointer = root.join("rules/current.json");
    write_new(&pointer, &serde_json::to_vec_pretty(&old)?)?;
    let legacy = inspect(root).await?;
    assert_eq!(legacy["active"]["source"], OPERATOR_SOURCE);
    assert!(legacy["last_success_at"].is_null());
    assert!(rollback(root, None).await.is_err());

    let path = prepare(folder, 42)?;
    let staged = stage(root, folder, &path).await?;
    let id = staged["id"].as_str().unwrap();
    assert_eq!(current(root)?.unwrap(), old);
    assert_eq!(inspect(root).await?["candidate"]["id"], id);
    assert!(activate(root, &old.id).await.is_err());
    assert_eq!(inspect(root).await?["last_attempt"]["status"], "failed");
    // The staged snapshot must no longer depend on mutable operator inputs.
    fs::remove_file(path)?;
    assert_eq!(activate(root, id).await?["status"], "activated");
    let active = inspect(root).await?;
    assert_eq!(active["active"]["id"], id);
    assert_eq!(active["active"]["version"], "test-release.1");
    assert_eq!(active["previous"]["id"], old.id);
    assert!(active["candidate"].is_null());
    assert_eq!(active["last_attempt"]["status"], "succeeded");
    assert!(active["last_success_at"].is_i64());
    let rows = active["active"]["files"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|row| row["count"] == 1 && row["upstream_url"].is_null())
    );
    assert_eq!(rollback(root, None).await?["id"], old.id);
    assert_eq!(
        serde_json::from_slice::<RuleVersion>(&fs::read(pointer)?)?,
        old
    );
    assert_eq!(rollback(root, None).await?["id"], id);
    Ok(())
}

#[tokio::test]
async fn candidate_needs_a_private_independent_complete_manifest() -> Result<()> {
    let Temp(root) = &Temp::new()?;
    let Temp(folder) = &Temp::new()?;
    let path = prepare(folder, 42)?;
    let valid: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    let link = folder.join("link");
    symlink(&path, &link)?;
    assert!(stage(root, folder, &link).await.is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(stage(root, folder, &path).await.is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    for mutation in 0..7 {
        let mut damaged = valid.clone();
        match mutation {
            0 => damaged["source"] = json!(PINNED_SOURCE),
            1 => damaged["version"] = json!(""),
            2 => {
                damaged["files"].as_array_mut().unwrap().pop();
            }
            3 => damaged["files"][0] = valid["files"][1].clone(),
            4 => damaged["files"][0]["bytes"] = json!(MAX_COMPRESSED_BYTES + 1),
            5 => damaged["files"][0]["bytes"] = json!(4096),
            _ => damaged["files"][0]["sha256"] = json!("0".repeat(64)),
        }
        fs::write(&path, serde_json::to_vec(&damaged)?)?;
        assert!(stage(root, folder, &path).await.is_err());
    }
    assert!(inspect(root).await?["candidate"].is_null());
    assert!(current(root)?.is_none());
    assert!(import_pinned(root, folder).await.is_err());
    Ok(())
}

#[tokio::test]
async fn rollback_and_activation_recheck_protected_content() -> Result<()> {
    let Temp(root) = &Temp::new()?;
    let Temp(folder) = &Temp::new()?;
    let first = legacy_import(root, candidate(41)?).await?;
    let path = prepare(folder, 42)?;
    let staged = stage(root, folder, &path).await?;
    let id = staged["id"].as_str().unwrap();
    let file = |id: &str| {
        root.join("rules")
            .join(id)
            .join(rule_filename(RuleSet::CnIp))
    };
    fs::set_permissions(file(id), fs::Permissions::from_mode(0o640))?;
    assert!(activate(root, id).await.is_err());
    assert_eq!(current(root)?.unwrap(), first);
    fs::set_permissions(file(id), fs::Permissions::from_mode(0o600))?;
    activate(root, id).await?;
    let last_success = inspect(root).await?["last_success_at"].clone();
    fs::set_permissions(file(&first.id), fs::Permissions::from_mode(0o644))?;
    assert!(rollback(root, None).await.is_err());
    fs::set_permissions(file(&first.id), fs::Permissions::from_mode(0o600))?;
    fs::write(file(&first.id), sample(RuleSet::CnIp, 43)?)?;
    assert!(rollback(root, None).await.is_err());
    let state = inspect(root).await?;
    assert_eq!(state["last_success_at"], last_success);
    assert_eq!(state["active"]["id"], id);
    assert_eq!(state["last_attempt"]["operation"], "rollback");
    assert_eq!(state["last_attempt"]["status"], "failed");
    assert_eq!(read(root, RuleSet::CnIp).await?, sample(RuleSet::CnIp, 42)?);
    Ok(())
}
