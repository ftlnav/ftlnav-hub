use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::Ipv6Addr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use ftlnav_spec::RuleSet;
use reqwest::{Client, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const MAX_COMPRESSED_BYTES: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MANIFEST_BYTES: usize = 8192;
const SOURCE_URL: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat";
const SOURCE_COMMIT: &str = "7f884e9a477d37cc3b913c72d71ad0e29da674d7";
pub(crate) const PINNED_SOURCE: &str =
    "MetaCubeX/meta-rules-dat@7f884e9a477d37cc3b913c72d71ad0e29da674d7";
pub(crate) const OPERATOR_SOURCE: &str = "operator-verified";

struct Pin {
    set: RuleSet,
    path: &'static str,
    sha256: &'static str,
}

const PINS: [Pin; 5] = [
    Pin {
        set: RuleSet::PrivateDomain,
        path: "geo/geosite/private.mrs",
        sha256: "df452ab1bfb572f366f00001fa4525f16f137dc670aed2c60af0100dc397d3ec",
    },
    Pin {
        set: RuleSet::PrivateIp,
        path: "geo/geoip/private.mrs",
        sha256: "65027bee3076ec49024935c0eb9e4b85a447687db384d4b8d2763b6c2566ec1f",
    },
    Pin {
        set: RuleSet::CnDomain,
        path: "geo/geosite/cn.mrs",
        sha256: "0b8c7c4d9773471991dd65737fdb16f3bf1baf2512c8b764d4c235318f01b7c6",
    },
    Pin {
        set: RuleSet::CnIp,
        path: "geo/geoip/cn.mrs",
        sha256: "fd433638fa52f50a68faa91e2899899f51c02cf31bb300a4720e976e2873147d",
    },
    Pin {
        set: RuleSet::GfwDomain,
        path: "geo/geosite/gfw.mrs",
        sha256: "6f4a0157e67e093f6be74e6d34ebb45d16e2e2c8f79ee8ad8093b200608b9eaa",
    },
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleVersion {
    pub id: String,
    pub source: String,
    pub files: Vec<RuleFile>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub set: RuleSet,
    pub sha256: String,
    pub bytes: usize,
}

struct Verified {
    file: RuleFile,
    bytes: Vec<u8>,
}

/// Fetch the exact release through a dedicated client that never follows redirects.
pub async fn refresh(root: &Path) -> Result<RuleVersion> {
    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut files = Vec::with_capacity(PINS.len());
    for pin in PINS {
        let mut response = client
            .get(format!("{SOURCE_URL}/{SOURCE_COMMIT}/{}", pin.path))
            .send()
            .await
            .with_context(|| format!("retrieve {}", pin.set.as_str()))?;
        ensure!(
            response.status() == StatusCode::OK,
            "rule source returned {} for {}",
            response.status(),
            pin.set.as_str()
        );
        ensure!(
            response
                .content_length()
                .is_none_or(|len| len <= MAX_COMPRESSED_BYTES as u64),
            "rule set exceeds size limit"
        );
        let download = ftlnav_ops::progress::Progress::download(
            &format!("Downloading rules: {}", pin.set.as_str()),
            &format!("正在下载规则：{}", pin.set.as_str()),
            response.content_length(),
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_COMPRESSED_BYTES - bytes.len(),
                "rule set exceeds size limit"
            );
            bytes.extend_from_slice(&chunk);
            download.advance(chunk.len() as u64);
        }
        download.finish();
        files.push((pin.set, pin.sha256.to_owned(), bytes));
    }
    let root = root.to_path_buf();
    let verify = ftlnav_ops::progress::Progress::stage(
        "Verifying and publishing routing rules",
        "校验并启用路由规则",
    );
    let result =
        tokio::task::spawn_blocking(move || verify_and_publish(&root, PINNED_SOURCE, files))
            .await??;
    verify.finish();
    Ok(result)
}

pub async fn import_pinned(root: &Path, folder: &Path) -> Result<RuleVersion> {
    let root = root.to_path_buf();
    let folder = folder.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let files = load_folder(
            &folder,
            PINS.into_iter()
                .map(|pin| (pin.set, pin.sha256.to_string())),
        )?;
        verify_and_publish(&root, PINNED_SOURCE, files)
    })
    .await?
}

/// Import files using an independently obtained, trusted digest manifest selected by the operator.
/// The manifest is a JSON object keyed by all five names from the public specification.
pub async fn import_verified(root: &Path, folder: &Path, manifest: &Path) -> Result<RuleVersion> {
    let root = root.to_path_buf();
    let folder = folder.to_path_buf();
    let manifest = manifest.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let hashes: BTreeMap<String, String> =
            serde_json::from_slice(&load(&manifest, MANIFEST_BYTES)?)
                .context("decode operator rule digest manifest")?;
        ensure!(
            hashes.len() == RuleSet::ALL.len(),
            "rule digest manifest must contain exactly five sets"
        );
        let required = RuleSet::ALL
            .into_iter()
            .map(|set| {
                let digest = hashes
                    .get(set.as_str())
                    .with_context(|| format!("missing digest for {}", set.as_str()))?;
                ensure!(
                    valid_hash(digest),
                    "invalid SHA256 digest for {}",
                    set.as_str()
                );
                Ok((set, digest.clone()))
            })
            .collect::<Result<Vec<_>>>()?;
        let files = load_folder(&folder, required)?;
        verify_and_publish(&root, OPERATOR_SOURCE, files)
    })
    .await?
}

type Candidate = (RuleSet, String, Vec<u8>);

fn load_folder(
    folder: &Path,
    sets: impl IntoIterator<Item = (RuleSet, String)>,
) -> Result<Vec<Candidate>> {
    sets.into_iter()
        .map(|(set, digest)| {
            let bytes = load(&folder.join(rule_filename(set)), MAX_COMPRESSED_BYTES)
                .with_context(|| format!("import {}", set.as_str()))?;
            Ok((set, digest, bytes))
        })
        .collect()
}

pub fn current(root: &Path) -> Result<Option<RuleVersion>> {
    let pointer = root.join("rules").join("current.json");
    let data = match load(&pointer, MANIFEST_BYTES) {
        Ok(data) => data,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err.context("read active rule version")),
    };
    let version: RuleVersion =
        serde_json::from_slice(&data).context("decode active rule version")?;
    validate_version(&version)?;
    Ok(Some(version))
}

pub async fn read(root: &Path, set: RuleSet) -> Result<Vec<u8>> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let version = current(&root)?.context("no validated rule version is active")?;
        let entry = version
            .files
            .iter()
            .find(|file| file.set == set)
            .context("rule set is not available")?;
        let bytes = load(
            &root
                .join("rules")
                .join(&version.id)
                .join(rule_filename(set)),
            MAX_COMPRESSED_BYTES,
        )?;
        ensure!(
            bytes.len() == entry.bytes && sha256(&bytes) == entry.sha256,
            "stored rule file failed integrity verification"
        );
        Ok(bytes)
    })
    .await?
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn rule_filename(set: RuleSet) -> String {
    format!("{}.mrs", set.as_str())
}

fn load(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.is_file() && info.len() <= limit as u64,
        "not a bounded regular rule file"
    );
    let mut bytes = Vec::with_capacity(info.len() as usize);
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "rule file exceeds size limit");
    Ok(bytes)
}

fn version_id(files: &[RuleFile]) -> String {
    let mut digest = Sha256::new();
    for entry in files {
        digest.update(entry.set.as_str().as_bytes());
        digest.update([0]);
        digest.update(entry.sha256.as_bytes());
    }
    hex::encode(digest.finalize())
}

fn validate_version(version: &RuleVersion) -> Result<()> {
    ensure!(
        version.files.len() == RuleSet::ALL.len(),
        "invalid rule version manifest"
    );
    for (expected, entry) in RuleSet::ALL.into_iter().zip(&version.files) {
        ensure!(
            expected == entry.set
                && valid_hash(&entry.sha256)
                && (1..=MAX_COMPRESSED_BYTES).contains(&entry.bytes),
            "invalid rule version entry"
        );
    }
    ensure!(
        version.id == version_id(&version.files),
        "invalid rule version identity"
    );
    Ok(())
}

fn verify_and_publish(
    root: &Path,
    source: &'static str,
    candidates: Vec<Candidate>,
) -> Result<RuleVersion> {
    let mut verified = Vec::new();
    for (set, expected, bytes) in candidates {
        ensure!(
            sha256(&bytes) == expected,
            "SHA256 mismatch for {}",
            set.as_str()
        );
        validate_mrs(set, &bytes).with_context(|| format!("invalid MRS for {}", set.as_str()))?;
        verified.push(Verified {
            file: RuleFile {
                set,
                sha256: expected,
                bytes: bytes.len(),
            },
            bytes,
        });
    }
    let files: Vec<_> = verified.iter().map(|item| item.file.clone()).collect();
    let version = RuleVersion {
        id: version_id(&files),
        source: source.into(),
        files,
    };
    validate_version(&version)?;
    publish(root, &version, &verified)?;
    Ok(version)
}

fn private_dir(path: &Path) -> Result<()> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(path)?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn publish(root: &Path, version: &RuleVersion, verified: &[Verified]) -> Result<()> {
    let store = root.join("rules");
    match private_dir(&store) {
        Ok(()) => {}
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            ensure!(
                fs::symlink_metadata(&store)?.is_dir(),
                "invalid rule cache directory"
            );
        }
        Err(error) => return Err(error),
    }
    let lock_path = store.join("publish.lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(lock_path)?;
    fs2::FileExt::lock_exclusive(&lock)?;

    let final_dir = store.join(&version.id);
    match fs::symlink_metadata(&final_dir) {
        Ok(info) => {
            ensure!(info.is_dir(), "invalid staged rule version directory");
            for file in &version.files {
                let bytes = load(
                    &final_dir.join(rule_filename(file.set)),
                    MAX_COMPRESSED_BYTES,
                )?;
                ensure!(
                    bytes.len() == file.bytes && sha256(&bytes) == file.sha256,
                    "stored rule version differs from independently verified data"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            stage_version(&store, &final_dir, verified)?
        }
        Err(error) => return Err(error.into()),
    }

    let temporary = store.join(format!(".current-{}.json", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        write_new(&temporary, &serde_json::to_vec_pretty(version)?)?;
        fs::rename(&temporary, store.join("current.json"))?;
        sync_dir(&store)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn stage_version(store: &Path, final_dir: &Path, verified: &[Verified]) -> Result<()> {
    let sandbox: PathBuf = store.join(format!(".stage-{}", Uuid::new_v4()));
    private_dir(&sandbox)?;
    let result = (|| -> Result<()> {
        for item in verified {
            write_new(&sandbox.join(rule_filename(item.file.set)), &item.bytes)?;
        }
        sync_dir(&sandbox)?;
        fs::rename(&sandbox, final_dir)?;
        sync_dir(store)?;
        Ok(())
    })();
    if result.is_err() {
        for item in verified {
            let _ = fs::remove_file(sandbox.join(rule_filename(item.file.set)));
        }
        let _ = fs::remove_dir(&sandbox);
    }
    result
}

fn block<'a>(content: &mut &'a [u8], length: usize) -> Result<&'a [u8]> {
    let (head, tail) = content
        .split_at_checked(length)
        .context("truncated MRS structure")?;
    *content = tail;
    Ok(head)
}

fn count(content: &mut &[u8]) -> Result<usize> {
    let encoded: [u8; 8] = block(content, 8)?.try_into()?;
    usize::try_from(i64::from_be_bytes(encoded)).context("invalid MRS length")
}

fn vector<'a>(content: &mut &'a [u8], width: usize) -> Result<&'a [u8]> {
    let elements = count(content)?;
    ensure!(elements != 0, "empty MRS data section");
    block(
        content,
        elements
            .checked_mul(width)
            .context("invalid MRS array length")?,
    )
}

fn bit(bitmap: &[u8], index: usize) -> bool {
    // Upstream writes big-endian 64-bit words but numbers their bits from the LSB.
    let byte = bitmap[index / 64 * 8 + 7 - (index % 64) / 8];
    byte & (1 << (index % 8)) != 0
}

fn validate_domain_shape(leaves: &[u8], bitmap: &[u8], label_count: usize) -> Result<()> {
    let nodes = label_count + 1;
    let bits = label_count + nodes;
    ensure!(
        leaves.len() * 8 >= nodes && bitmap.len() * 8 >= bits,
        "truncated MRS domain trie"
    );
    let mut children = 0;
    let mut completed = 0;
    for position in 0..bits {
        if bit(bitmap, position) {
            completed += 1;
        } else {
            children += 1;
        }
        ensure!(
            children <= label_count && completed <= nodes,
            "invalid MRS domain trie counts"
        );
        ensure!(
            completed <= children + 1 && (position + 1 == bits || completed <= children),
            "disconnected MRS domain trie"
        );
    }
    ensure!(
        children == label_count && completed == nodes && (0..nodes).any(|index| bit(leaves, index)),
        "invalid MRS domain trie leaves"
    );
    Ok(())
}

/// Validate the upstream MRS v1 container and payload shape under strict byte/window bounds.
/// Actual rule interpretation belongs to the consuming Mihomo engine.
fn validate_mrs(set: RuleSet, compressed: &[u8]) -> Result<()> {
    ensure!(
        !compressed.is_empty() && compressed.len() <= MAX_COMPRESSED_BYTES,
        "invalid compressed MRS size"
    );
    let mut reader = zstd::stream::read::Decoder::new(compressed)?;
    reader.window_log_max(25)?;
    let mut raw = Vec::new();
    reader
        .take(MAX_DECOMPRESSED_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() <= MAX_DECOMPRESSED_BYTES,
        "decompressed MRS exceeds size limit"
    );
    let mut data = raw.as_slice();
    let ip = set.behavior() == "ipcidr";
    ensure!(
        block(&mut data, 4)? == b"MRS\x01" && block(&mut data, 1)? == [u8::from(ip)],
        "unexpected MRS version or behavior"
    );
    ensure!(
        (1..=4_000_000).contains(&count(&mut data)?),
        "unreasonable MRS rule count"
    );
    let reserved = count(&mut data)?;
    ensure!(reserved <= 4096, "unreasonable MRS extension size");
    block(&mut data, reserved)?;
    ensure!(
        block(&mut data, 1)? == [1],
        "unexpected MRS payload version"
    );
    if ip {
        let ranges = vector(&mut data, 32)?;
        for range in ranges.as_chunks::<32>().0 {
            let from = Ipv6Addr::from(<[u8; 16]>::try_from(&range[..16])?);
            let to = Ipv6Addr::from(<[u8; 16]>::try_from(&range[16..])?);
            ensure!(
                from.to_ipv4_mapped().is_some() == to.to_ipv4_mapped().is_some() && from <= to,
                "invalid MRS address range"
            );
        }
    } else {
        let leaves = vector(&mut data, 8)?;
        let bitmap = vector(&mut data, 8)?;
        let labels = vector(&mut data, 1)?;
        validate_domain_shape(leaves, bitmap, labels.len())?;
    }
    ensure!(data.is_empty(), "unexpected trailing MRS data");
    Ok(())
}

#[cfg(test)]
#[path = "rules/tests.rs"]
mod tests;
