//! Protected per-instance AEAD vault for optional managed subscription URL custody.
//!
//! Security model:
//! - Hub is the sole authority for subscription URLs.
//! - Key material (`vault-keys/delivery-master.key`, 0600 inside 0700) is separated
//!   from ciphertext storage (`delivery-vault.json`, 0600) and from `state.sqlite`.
//! - Uses `ring::aead::AES_256_GCM` with fresh 96-bit OS CSPRNG nonces and
//!   122-byte canonical AAD binding `(schema_version, key_version, key_id,
//!   hub_id, subscription_id, url_generation, digest)`.
//! - Runtime `fstat` permission/owner/`nlink == 1`/`O_NOFOLLOW` checks run on
//!   every seal and unseal; a missing or damaged key fails closed without ever
//!   auto-regenerating over existing vault state.
use crate::federation::token_digest;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const VAULT_SCHEMA_VERSION: u16 = 1;
const AAD_DOMAIN: &[u8] = b"ftlnav.hub.delivery-vault.v1"; // 28 bytes
const AAD_TOTAL_LEN: usize = 122; // 28 + 2 + 4 + 16 + 16 + 16 + 8 + 32
const KEYS_DIR: &str = "vault-keys";
const KEY_FILE: &str = "delivery-master.key";
const VAULT_FILE: &str = "delivery-vault.json";
const INIT_MARKER: &str = "vault.initialized";
const AUDIT_FILE: &str = "delivery-audit.jsonl";
const MAX_KEY_BYTES: u64 = 16 * 1024;
const MAX_VAULT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_AUDIT_ENTRIES: usize = 500;
const MAX_AUDIT_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    NotInitialized,
    Ready,
    Unavailable,
}

impl VaultStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotInitialized => "not_initialized",
            Self::Ready => "ready",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryAuditEntry {
    pub ts: String,
    pub actor_id: String,
    pub instance_id: String,
    pub subscription_id: String,
    pub url_generation: u64,
    pub action: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MasterKeyFile {
    schema_version: u16,
    hub_id: Uuid,
    key_id: Uuid,
    key_version: u32,
    algorithm: String,
    key_b64: String,
}

#[derive(Clone, Debug)]
struct KeyMeta {
    key_id: Uuid,
    key_version: u32,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VaultEntry {
    subscription_id: Uuid,
    url_generation: u64,
    digest_hex: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    schema_version: u16,
    hub_id: Uuid,
    key_id: Uuid,
    key_version: u32,
    entries: Vec<VaultEntry>,
}

pub struct Vault {
    root: PathBuf,
    hub_id: Uuid,
    status: VaultStatus,
    error: Option<String>,
    key_meta: Option<KeyMeta>,
    file: Option<VaultFile>,
}

fn fd_path(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}

fn current_uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

fn open_private_dir(path: &Path) -> Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .context("open private directory")?;
    let meta = dir.metadata()?;
    ensure!(meta.is_dir(), "expected a regular directory");
    ensure!(
        meta.uid() == current_uid(),
        "private directory must belong to this account"
    );
    ensure!(
        meta.permissions().mode() & 0o777 == 0o700,
        "private directory must have mode 0700"
    );
    Ok(dir)
}

fn open_private_subdir(parent: &File, name: &str) -> Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(fd_path(parent, name))
        .context("open private vault key directory")?;
    let meta = dir.metadata()?;
    ensure!(meta.is_dir(), "expected a regular vault key directory");
    ensure!(
        meta.uid() == current_uid(),
        "vault key directory must belong to this account"
    );
    ensure!(
        meta.permissions().mode() & 0o777 == 0o700,
        "vault key directory must have mode 0700"
    );
    Ok(dir)
}

fn read_strict_private_file(dir: &File, name: &str, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(fd_path(dir, name))
        .with_context(|| format!("open private file {name}"))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular private file");
    ensure!(
        meta.nlink() == 1,
        "private file must not have multiple hard links"
    );
    ensure!(
        meta.uid() == current_uid(),
        "private file must belong to this account"
    );
    ensure!(
        meta.permissions().mode() & 0o777 == 0o600,
        "private file must have mode 0600"
    );
    ensure!(
        meta.len() <= max_bytes,
        "private file exceeds maximum safe size"
    );
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .context("read private file")?;
    ensure!(
        (buf.len() as u64) <= max_bytes,
        "private file exceeds maximum safe size"
    );
    Ok(buf)
}

fn atomic_write_in_dir(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp_name = format!(".vault-tmp-{}", Uuid::new_v4());
    let tmp_path = fd_path(dir, &tmp_name);
    let target_path = fd_path(dir, name);
    let res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        ensure!(
            file.metadata()?.permissions().mode() & 0o777 == 0o600,
            "file creation mask prevents 0600 private file"
        );
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, &target_path)?;
        dir.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn create_new_non_clobber(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp_name = format!(".key-tmp-{}", Uuid::new_v4());
    let tmp_path = fd_path(dir, &tmp_name);
    let target_path = fd_path(dir, name);
    let res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        ensure!(
            file.metadata()?.permissions().mode() & 0o777 == 0o600,
            "file creation mask prevents 0600 key file"
        );
        file.write_all(bytes)?;
        file.sync_all()?;
        // hard_link fails atomically if target already exists (including dangling symlinks).
        fs::hard_link(&tmp_path, &target_path)
            .context("refusing to overwrite existing vault key or marker")?;
        fs::remove_file(&tmp_path)?;
        dir.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn build_aad(
    schema_version: u16,
    key_version: u32,
    key_id: Uuid,
    hub_id: Uuid,
    subscription_id: Uuid,
    url_generation: u64,
    digest: &[u8; 32],
) -> [u8; AAD_TOTAL_LEN] {
    let mut aad = [0u8; AAD_TOTAL_LEN];
    let mut offset = 0usize;
    aad[offset..offset + AAD_DOMAIN.len()].copy_from_slice(AAD_DOMAIN);
    offset += AAD_DOMAIN.len();
    aad[offset..offset + 2].copy_from_slice(&schema_version.to_be_bytes());
    offset += 2;
    aad[offset..offset + 4].copy_from_slice(&key_version.to_be_bytes());
    offset += 4;
    aad[offset..offset + 16].copy_from_slice(key_id.as_bytes());
    offset += 16;
    aad[offset..offset + 16].copy_from_slice(hub_id.as_bytes());
    offset += 16;
    aad[offset..offset + 16].copy_from_slice(subscription_id.as_bytes());
    offset += 16;
    aad[offset..offset + 8].copy_from_slice(&url_generation.to_be_bytes());
    offset += 8;
    aad[offset..offset + 32].copy_from_slice(digest);
    debug_assert_eq!(offset + 32, AAD_TOTAL_LEN);
    aad
}

fn load_master_key(root: &Path, expected_hub_id: Uuid) -> Result<(KeyMeta, Zeroizing<[u8; 32]>)> {
    let root_dir = open_private_dir(root)?;
    let keys_dir = open_private_subdir(&root_dir, KEYS_DIR)?;
    let raw = read_strict_private_file(&keys_dir, KEY_FILE, MAX_KEY_BYTES)?;
    let parsed: MasterKeyFile =
        serde_json::from_slice(&raw).context("vault master key JSON is corrupt")?;
    ensure!(
        parsed.schema_version == VAULT_SCHEMA_VERSION,
        "unsupported vault master key schema version"
    );
    ensure!(
        parsed.algorithm == "aes-256-gcm",
        "unsupported vault master key algorithm"
    );
    ensure!(
        parsed.hub_id == expected_hub_id,
        "vault master key belongs to another Hub instance"
    );
    let decoded = Zeroizing::new(
        B64.decode(parsed.key_b64.as_bytes())
            .context("vault master key encoding is invalid")?,
    );
    ensure!(decoded.len() == 32, "vault master key must be 256 bits");
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&decoded);
    Ok((
        KeyMeta {
            key_id: parsed.key_id,
            key_version: parsed.key_version,
        },
        key_bytes,
    ))
}

fn load_vault_file(root: &Path, expected_hub_id: Uuid, key_meta: &KeyMeta) -> Result<VaultFile> {
    let root_dir = open_private_dir(root)?;
    let raw = read_strict_private_file(&root_dir, VAULT_FILE, MAX_VAULT_BYTES)?;
    let parsed: VaultFile =
        serde_json::from_slice(&raw).context("delivery vault store JSON is corrupt")?;
    ensure!(
        parsed.schema_version == VAULT_SCHEMA_VERSION,
        "unsupported delivery vault schema version"
    );
    ensure!(
        parsed.hub_id == expected_hub_id,
        "delivery vault belongs to another Hub instance"
    );
    ensure!(
        parsed.key_id == key_meta.key_id && parsed.key_version == key_meta.key_version,
        "delivery vault key identity does not match master key"
    );
    Ok(parsed)
}

fn path_exists_any(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn sanitize_vault_error(err: &anyhow::Error) -> String {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("mode 0600") || lower.contains("mode 0700") || lower.contains("hard links") {
        "vault_permissions_invalid".into()
    } else if lower.contains("another hub instance") {
        "vault_hub_mismatch".into()
    } else if lower.contains("key identity does not match") {
        "vault_key_mismatch".into()
    } else if lower.contains("corrupt") || lower.contains("encoding") || lower.contains("256 bits")
    {
        "vault_corrupt".into()
    } else if lower.contains("no such file") || lower.contains("open private") {
        "vault_key_or_store_missing".into()
    } else {
        "vault_unavailable".into()
    }
}

impl Vault {
    /// Opens the vault for an instance without ever aborting Hub startup.
    /// - If no marker, key, or vault file exists: `VaultStatus::NotInitialized`.
    /// - If any vault artifact exists and fails strict checks: `VaultStatus::Unavailable`
    ///   (fail-closed, never auto-regenerating or overwriting existing files).
    pub fn open(root: &Path, hub_id: Uuid) -> Self {
        let marker_present = path_exists_any(&root.join(INIT_MARKER));
        let key_present = path_exists_any(&root.join(KEYS_DIR).join(KEY_FILE));
        let vault_present = path_exists_any(&root.join(VAULT_FILE));

        if !marker_present && !key_present && !vault_present {
            return Self {
                root: root.to_owned(),
                hub_id,
                status: VaultStatus::NotInitialized,
                error: None,
                key_meta: None,
                file: None,
            };
        }

        let loaded = (|| -> Result<(KeyMeta, VaultFile)> {
            let root_dir = open_private_dir(root)?;
            if marker_present {
                let _ = read_strict_private_file(&root_dir, INIT_MARKER, 1024)?;
            }
            let (meta, _key) = load_master_key(root, hub_id)?;
            let vfile = load_vault_file(root, hub_id, &meta)?;
            Ok((meta, vfile))
        })();

        match loaded {
            Ok((meta, vfile)) => Self {
                root: root.to_owned(),
                hub_id,
                status: VaultStatus::Ready,
                error: None,
                key_meta: Some(meta),
                file: Some(vfile),
            },
            Err(err) => Self {
                root: root.to_owned(),
                hub_id,
                status: VaultStatus::Unavailable,
                error: Some(sanitize_vault_error(&err)),
                key_meta: None,
                file: None,
            },
        }
    }

    pub fn status(&self) -> VaultStatus {
        self.status
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn is_ready(&self) -> bool {
        self.status == VaultStatus::Ready
    }

    /// Initializes a virgin vault with a fresh 256-bit OS CSPRNG master key.
    /// Fails closed if any vault artifact already exists in a broken state.
    pub fn ensure_initialized(&mut self) -> Result<()> {
        match self.status {
            VaultStatus::Ready => {
                // Runtime re-verification of key & directory permissions.
                if let Err(err) = self.verify_runtime_key() {
                    self.mark_unavailable(&err);
                    return Err(err);
                }
                Ok(())
            }
            VaultStatus::Unavailable => {
                bail!(
                    "delivery vault is unavailable ({}); inspect key/vault files or run offline vault-rekey",
                    self.error.as_deref().unwrap_or("vault_unavailable")
                );
            }
            VaultStatus::NotInitialized => {
                // Re-check disk to guarantee no partial artifacts appeared behind our back.
                if path_exists_any(&self.root.join(INIT_MARKER))
                    || path_exists_any(&self.root.join(KEYS_DIR).join(KEY_FILE))
                    || path_exists_any(&self.root.join(VAULT_FILE))
                {
                    let reopened = Self::open(&self.root, self.hub_id);
                    *self = reopened;
                    ensure!(
                        self.status == VaultStatus::Ready,
                        "delivery vault is unavailable ({})",
                        self.error.as_deref().unwrap_or("vault_unavailable")
                    );
                    return Ok(());
                }
                let root_dir = open_private_dir(&self.root)?;
                let keys_path = self.root.join(KEYS_DIR);
                if !path_exists_any(&keys_path) {
                    fs::DirBuilder::new().mode(0o700).create(&keys_path)?;
                    root_dir.sync_all()?;
                }
                let keys_dir = open_private_subdir(&root_dir, KEYS_DIR)?;

                let mut raw_key = Zeroizing::new([0u8; 32]);
                getrandom::fill(&mut *raw_key)
                    .map_err(|e| anyhow::anyhow!("CSPRNG key generation failed: {e}"))?;
                let key_id = Uuid::new_v4();
                let key_version = 1u32;
                let key_doc = MasterKeyFile {
                    schema_version: VAULT_SCHEMA_VERSION,
                    hub_id: self.hub_id,
                    key_id,
                    key_version,
                    algorithm: "aes-256-gcm".into(),
                    key_b64: B64.encode(*raw_key),
                };
                let key_bytes = Zeroizing::new(serde_json::to_vec_pretty(&key_doc)?);
                create_new_non_clobber(&keys_dir, KEY_FILE, &key_bytes)?;

                let empty_vault = VaultFile {
                    schema_version: VAULT_SCHEMA_VERSION,
                    hub_id: self.hub_id,
                    key_id,
                    key_version,
                    entries: Vec::new(),
                };
                let vault_bytes = serde_json::to_vec_pretty(&empty_vault)?;
                atomic_write_in_dir(&root_dir, VAULT_FILE, &vault_bytes)?;
                create_new_non_clobber(&root_dir, INIT_MARKER, b"schema_version=1\n")?;

                self.status = VaultStatus::Ready;
                self.error = None;
                self.key_meta = Some(KeyMeta {
                    key_id,
                    key_version,
                });
                self.file = Some(empty_vault);
                Ok(())
            }
        }
    }

    fn verify_runtime_key(&self) -> Result<(KeyMeta, Zeroizing<[u8; 32]>)> {
        let (meta, key_bytes) = load_master_key(&self.root, self.hub_id)?;
        if let Some(expected) = &self.key_meta {
            ensure!(
                meta.key_id == expected.key_id && meta.key_version == expected.key_version,
                "vault master key identity changed unexpectedly"
            );
        }
        Ok((meta, key_bytes))
    }

    fn mark_unavailable(&mut self, err: &anyhow::Error) {
        self.status = VaultStatus::Unavailable;
        self.error = Some(sanitize_vault_error(err));
        self.key_meta = None;
        self.file = None;
    }

    pub fn has_valid_entry(&self, sub_id: Uuid, url_generation: u64, digest: [u8; 32]) -> bool {
        if self.status != VaultStatus::Ready {
            return false;
        }
        let digest_hex = hex::encode(digest);
        self.file.as_ref().is_some_and(|vf| {
            vf.entries.iter().any(|e| {
                e.subscription_id == sub_id
                    && e.url_generation == url_generation
                    && bool::from(e.digest_hex.as_bytes().ct_eq(digest_hex.as_bytes()))
            })
        })
    }

    /// Seals `(sub_id, url_generation, digest)` into `delivery-vault.json` atomically
    /// BEFORE `state.sqlite` commits. Existing entries for older generations of `sub_id`
    /// remain intact until post-commit pruning so a failed DB commit never loses custody.
    pub fn seal_stage(
        &mut self,
        sub_id: Uuid,
        url_generation: u64,
        digest: [u8; 32],
        token: &str,
    ) -> Result<()> {
        let computed = token_digest(token).context("token must be 64 lowercase hex characters")?;
        ensure!(
            bool::from(computed.ct_eq(&digest)),
            "token digest does not match target subscription"
        );
        self.ensure_initialized()?;
        let (meta, key_bytes) = match self.verify_runtime_key() {
            Ok(v) => v,
            Err(err) => {
                self.mark_unavailable(&err);
                return Err(err);
            }
        };

        #[cfg(feature = "test-crash-barrier")]
        if std::env::var("FTLNAV_TEST_VAULT_FAIL_WRITE")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            bail!("injected vault write failure");
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| anyhow::anyhow!("CSPRNG nonce generation failed: {e}"))?;
        let aad_bytes = build_aad(
            VAULT_SCHEMA_VERSION,
            meta.key_version,
            meta.key_id,
            self.hub_id,
            sub_id,
            url_generation,
            &digest,
        );
        let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
        let sealing_key = LessSafeKey::new(unbound);
        let mut in_out = Zeroizing::new(token.as_bytes().to_vec());
        sealing_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut *in_out,
            )
            .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;

        let entry = VaultEntry {
            subscription_id: sub_id,
            url_generation,
            digest_hex: hex::encode(digest),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(&*in_out),
        };

        let mut next = self.file.clone().context("vault store not loaded")?;
        next.entries
            .retain(|e| !(e.subscription_id == sub_id && e.url_generation == url_generation));
        next.entries.push(entry);

        let root_dir = open_private_dir(&self.root)?;
        let bytes = serde_json::to_vec_pretty(&next)?;
        atomic_write_in_dir(&root_dir, VAULT_FILE, &bytes)?;
        self.file = Some(next);
        Ok(())
    }

    /// Runtime-verified AEAD decryption with full AAD and constant-time digest check.
    pub fn unseal(
        &mut self,
        sub_id: Uuid,
        url_generation: u64,
        digest: [u8; 32],
    ) -> Result<Zeroizing<String>> {
        ensure!(
            self.status == VaultStatus::Ready,
            "delivery vault is not ready ({})",
            self.error.as_deref().unwrap_or(self.status.as_str())
        );
        let (meta, key_bytes) = match self.verify_runtime_key() {
            Ok(v) => v,
            Err(err) => {
                self.mark_unavailable(&err);
                return Err(err);
            }
        };
        // Re-read vault file from disk with strict fstat checks to detect runtime tampering.
        let disk_vault = match load_vault_file(&self.root, self.hub_id, &meta) {
            Ok(vf) => vf,
            Err(err) => {
                self.mark_unavailable(&err);
                return Err(err);
            }
        };
        self.file = Some(disk_vault);

        let digest_hex = hex::encode(digest);
        let entry = self
            .file
            .as_ref()
            .and_then(|vf| {
                vf.entries
                    .iter()
                    .find(|e| e.subscription_id == sub_id && e.url_generation == url_generation)
            })
            .context("managed subscription ciphertext not found for current URL generation")?;

        ensure!(
            bool::from(entry.digest_hex.as_bytes().ct_eq(digest_hex.as_bytes())),
            "vault entry digest does not match authoritative subscription"
        );

        let nonce_vec = B64
            .decode(entry.nonce_b64.as_bytes())
            .context("invalid vault entry nonce encoding")?;
        ensure!(nonce_vec.len() == NONCE_LEN, "invalid vault nonce length");
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(&nonce_vec);

        let mut ciphertext = Zeroizing::new(
            B64.decode(entry.ciphertext_b64.as_bytes())
                .context("invalid vault ciphertext encoding")?,
        );
        let aad_bytes = build_aad(
            VAULT_SCHEMA_VERSION,
            meta.key_version,
            meta.key_id,
            self.hub_id,
            sub_id,
            url_generation,
            &digest,
        );
        let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
        let opening_key = LessSafeKey::new(unbound);
        let plaintext = opening_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::from(&aad_bytes),
                &mut ciphertext,
            )
            .map_err(|_| {
                anyhow::anyhow!("AEAD authentication failed (tampered or mismatched vault entry)")
            })?;
        let token = Zeroizing::new(
            std::str::from_utf8(plaintext)
                .context("decrypted token is not valid UTF-8")?
                .to_owned(),
        );
        let recomputed = token_digest(&token).context("decrypted token has invalid format")?;
        ensure!(
            bool::from(recomputed.ct_eq(&digest)),
            "decrypted token digest does not match authoritative subscription"
        );
        Ok(token)
    }

    pub fn prune_entry(&mut self, sub_id: Uuid, url_generation: u64) -> Result<()> {
        if self.status != VaultStatus::Ready {
            return Ok(());
        }
        let Some(mut next) = self.file.clone() else {
            return Ok(());
        };
        let before = next.entries.len();
        next.entries
            .retain(|e| !(e.subscription_id == sub_id && e.url_generation == url_generation));
        if next.entries.len() == before {
            return Ok(());
        }
        let root_dir = open_private_dir(&self.root)?;
        atomic_write_in_dir(&root_dir, VAULT_FILE, &serde_json::to_vec_pretty(&next)?)?;
        self.file = Some(next);
        Ok(())
    }

    pub fn purge_subscription(&mut self, sub_id: Uuid) -> Result<()> {
        if self.status != VaultStatus::Ready {
            return Ok(());
        }
        let Some(mut next) = self.file.clone() else {
            return Ok(());
        };
        let before = next.entries.len();
        next.entries.retain(|e| e.subscription_id != sub_id);
        if next.entries.len() == before {
            return Ok(());
        }
        let root_dir = open_private_dir(&self.root)?;
        atomic_write_in_dir(&root_dir, VAULT_FILE, &serde_json::to_vec_pretty(&next)?)?;
        self.file = Some(next);
        Ok(())
    }

    /// Removes any orphan, revoked, expired, non-managed, or superseded-generation
    /// ciphertext entries when the vault is healthy.
    pub fn sweep_stale<F>(&mut self, keep: F) -> Result<usize>
    where
        F: Fn(Uuid, u64, [u8; 32]) -> bool,
    {
        if self.status != VaultStatus::Ready {
            return Ok(0);
        }
        let Some(mut next) = self.file.clone() else {
            return Ok(0);
        };
        let before = next.entries.len();
        next.entries.retain(|e| {
            let Ok(bytes) = hex::decode(&e.digest_hex) else {
                return false;
            };
            let Ok(digest): Result<[u8; 32], _> = bytes.try_into() else {
                return false;
            };
            keep(e.subscription_id, e.url_generation, digest)
        });
        let removed = before.saturating_sub(next.entries.len());
        if removed > 0 {
            let root_dir = open_private_dir(&self.root)?;
            atomic_write_in_dir(&root_dir, VAULT_FILE, &serde_json::to_vec_pretty(&next)?)?;
            self.file = Some(next);
        }
        Ok(removed)
    }

    /// Controlled offline forward recovery when the master key or vault store was
    /// lost/corrupted. Caller MUST hold `store::service_lock(root)` (daemon stopped).
    /// Archives existing unreadable key/vault files with `.corrupt.<ts>` suffixes
    /// rather than deleting them silently, then creates a fresh master key and empty vault.
    pub fn rekey_offline(root: &Path, hub_id: Uuid) -> Result<Value> {
        let root_dir = open_private_dir(root)?;
        let ts = crate::federation::now();
        let mut archived = Vec::new();

        let vault_path = root.join(VAULT_FILE);
        if path_exists_any(&vault_path) {
            let backup_name = format!("{VAULT_FILE}.corrupt.{ts}");
            fs::rename(&vault_path, root.join(&backup_name))?;
            archived.push(backup_name);
        }

        let keys_path = root.join(KEYS_DIR);
        if path_exists_any(&keys_path) {
            let key_path = keys_path.join(KEY_FILE);
            if path_exists_any(&key_path) {
                let backup_name = format!("{KEY_FILE}.corrupt.{ts}");
                fs::rename(&key_path, root.join(&backup_name))?;
                archived.push(backup_name);
            }
            // Fix directory mode back to 0700 if it was damaged.
            if let Ok(meta) = fs::symlink_metadata(&keys_path)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
                let _ = fs::set_permissions(&keys_path, fs::Permissions::from_mode(0o700));
            }
        }

        let marker_path = root.join(INIT_MARKER);
        if path_exists_any(&marker_path) {
            let _ = fs::remove_file(&marker_path);
        }
        root_dir.sync_all()?;

        let mut fresh = Self::open(root, hub_id);
        fresh.ensure_initialized()?;
        Ok(json!({
            "rekeyed": true,
            "vault_status": fresh.status().as_str(),
            "archived_files": archived,
            "next_steps": [
                "Existing subscriptions still work via SHA-256 digest.",
                "Re-import valid holder URL files with 'ftlnav-hub sub import' or explicitly approve 'rotate-url' where the original URL is unavailable."
            ]
        }))
    }
}

/// Appends one sanitized, closed-schema, non-secret audit entry to `delivery-audit.jsonl`.
pub fn append_audit(root: &Path, entry: &DeliveryAuditEntry) -> Result<()> {
    let root_dir = open_private_dir(root)?;
    let mut lines: VecDeque<String> = VecDeque::new();
    let audit_path = root.join(AUDIT_FILE);
    if path_exists_any(&audit_path)
        && let Ok(raw) = read_strict_private_file(&root_dir, AUDIT_FILE, MAX_AUDIT_BYTES)
        && let Ok(text) = std::str::from_utf8(&raw)
    {
        for line in text.lines() {
            if !line.trim().is_empty() {
                lines.push_back(line.to_owned());
            }
        }
    }
    let encoded = serde_json::to_string(entry)?;
    lines.push_back(encoded);
    while lines.len() > MAX_AUDIT_ENTRIES {
        lines.pop_front();
    }
    let mut out = String::new();
    for line in &lines {
        out.push_str(line);
        out.push('\n');
    }
    while out.len() as u64 > MAX_AUDIT_BYTES && lines.len() > 1 {
        lines.pop_front();
        out.clear();
        for line in &lines {
            out.push_str(line);
            out.push('\n');
        }
    }
    atomic_write_in_dir(&root_dir, AUDIT_FILE, out.as_bytes())
}

pub fn audit_summary(root: &Path) -> Value {
    let Ok(root_dir) = open_private_dir(root) else {
        return json!({"count": 0, "recent": []});
    };
    let Ok(raw) = read_strict_private_file(&root_dir, AUDIT_FILE, MAX_AUDIT_BYTES) else {
        return json!({"count": 0, "recent": []});
    };
    let Ok(text) = std::str::from_utf8(&raw) else {
        return json!({"count": 0, "recent": []});
    };
    let entries: Vec<DeliveryAuditEntry> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<DeliveryAuditEntry>(l).ok())
        .collect();
    let count = entries.len();
    let recent: Vec<DeliveryAuditEntry> = entries.into_iter().rev().take(10).collect();
    json!({"count": count, "recent": recent})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::new_token;
    use std::os::unix::fs::symlink;

    fn temp_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ftlnav-vault-test-{}", Uuid::new_v4()));
        crate::store::create_directory(&dir).unwrap();
        dir
    }

    #[test]
    fn virgin_digest_only_creates_no_vault_files_and_managed_seals_with_unique_nonces() {
        let root = temp_root();
        let hub_id = Uuid::new_v4();
        let mut vault = Vault::open(&root, hub_id);
        assert_eq!(vault.status(), VaultStatus::NotInitialized);
        assert!(!root.join(KEYS_DIR).exists());
        assert!(!root.join(VAULT_FILE).exists());
        assert!(!root.join(INIT_MARKER).exists());

        let sub_id = Uuid::new_v4();
        let token = new_token().unwrap();
        let digest = token_digest(&token.0).unwrap();

        vault.seal_stage(sub_id, 1, digest, &token.0).unwrap();
        assert_eq!(vault.status(), VaultStatus::Ready);
        assert_eq!(
            fs::metadata(root.join(KEYS_DIR))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(root.join(KEYS_DIR).join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(root.join(VAULT_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Plaintext token must never appear in vault or key files.
        let vtext = fs::read_to_string(root.join(VAULT_FILE)).unwrap();
        let ktext = fs::read_to_string(root.join(KEYS_DIR).join(KEY_FILE)).unwrap();
        assert!(!vtext.contains(&token.0));
        assert!(!ktext.contains(&token.0));

        let nonce1 = vault.file.as_ref().unwrap().entries[0].nonce_b64.clone();
        let decrypted = vault.unseal(sub_id, 1, digest).unwrap();
        assert_eq!(&*decrypted, &token.0);

        // Re-sealing uses a fresh random 96-bit nonce.
        vault.seal_stage(sub_id, 1, digest, &token.0).unwrap();
        let nonce2 = vault.file.as_ref().unwrap().entries[0].nonce_b64.clone();
        assert_ne!(nonce1, nonce2);

        // Restart preserves exact unseal.
        let mut reopened = Vault::open(&root, hub_id);
        assert_eq!(reopened.status(), VaultStatus::Ready);
        assert_eq!(&*reopened.unseal(sub_id, 1, digest).unwrap(), &token.0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn aead_rejects_tamper_cross_hub_cross_sub_cross_gen_and_runtime_perm_change() {
        let root = temp_root();
        let hub_id = Uuid::new_v4();
        let other_hub = Uuid::new_v4();
        let sub_id = Uuid::new_v4();
        let other_sub = Uuid::new_v4();
        let token = new_token().unwrap();
        let digest = token_digest(&token.0).unwrap();

        let mut vault = Vault::open(&root, hub_id);
        vault.seal_stage(sub_id, 1, digest, &token.0).unwrap();

        // Cross-hub copy rejected on open.
        let wrong_hub_vault = Vault::open(&root, other_hub);
        assert_eq!(wrong_hub_vault.status(), VaultStatus::Unavailable);
        assert_eq!(wrong_hub_vault.error(), Some("vault_hub_mismatch"));

        // Cross-subscription & cross-generation rejected.
        assert!(vault.unseal(other_sub, 1, digest).is_err());
        assert!(vault.unseal(sub_id, 2, digest).is_err());

        // 1-bit ciphertext tamper rejected.
        let mut vf: VaultFile =
            serde_json::from_slice(&fs::read(root.join(VAULT_FILE)).unwrap()).unwrap();
        let mut ct = B64.decode(&vf.entries[0].ciphertext_b64).unwrap();
        ct[0] ^= 0x01;
        vf.entries[0].ciphertext_b64 = B64.encode(&ct);
        fs::write(
            root.join(VAULT_FILE),
            serde_json::to_vec_pretty(&vf).unwrap(),
        )
        .unwrap();
        fs::set_permissions(root.join(VAULT_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(vault.unseal(sub_id, 1, digest).is_err());

        // Restore valid entry, then flip 1 bit in nonce -> rejected.
        vault.seal_stage(sub_id, 1, digest, &token.0).unwrap();
        let mut vf2: VaultFile =
            serde_json::from_slice(&fs::read(root.join(VAULT_FILE)).unwrap()).unwrap();
        let mut nc = B64.decode(&vf2.entries[0].nonce_b64).unwrap();
        nc[0] ^= 0x80;
        vf2.entries[0].nonce_b64 = B64.encode(&nc);
        fs::write(
            root.join(VAULT_FILE),
            serde_json::to_vec_pretty(&vf2).unwrap(),
        )
        .unwrap();
        fs::set_permissions(root.join(VAULT_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(vault.unseal(sub_id, 1, digest).is_err());

        // Restore valid entry, then damage key permissions at runtime -> fail closed!
        vault.seal_stage(sub_id, 1, digest, &token.0).unwrap();
        let key_path = root.join(KEYS_DIR).join(KEY_FILE);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(vault.unseal(sub_id, 1, digest).is_err());
        assert_eq!(vault.status(), VaultStatus::Unavailable);
        assert_eq!(vault.error(), Some("vault_permissions_invalid"));

        // Restore permissions, then remove key -> fail closed without auto-regenerating!
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&key_path).unwrap();
        let mut missing = Vault::open(&root, hub_id);
        assert_eq!(missing.status(), VaultStatus::Unavailable);
        assert!(missing.ensure_initialized().is_err());
        assert!(!key_path.exists());

        // Symlink key rejected.
        let decoy = root.join("decoy");
        fs::write(&decoy, b"{}").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&decoy, &key_path).unwrap();
        let sym = Vault::open(&root, hub_id);
        assert_eq!(sym.status(), VaultStatus::Unavailable);
        fs::remove_file(&key_path).unwrap();

        // Controlled offline rekey archives corrupt vault and restores Ready cleanly.
        let receipt = Vault::rekey_offline(&root, hub_id).unwrap();
        assert_eq!(receipt["rekeyed"], true);
        assert_eq!(receipt["vault_status"], "ready");
        let after = Vault::open(&root, hub_id);
        assert_eq!(after.status(), VaultStatus::Ready);

        let _ = fs::remove_dir_all(&root);
    }
}
