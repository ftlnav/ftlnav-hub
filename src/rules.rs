use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::Ipv6Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use ftlnav_spec::RuleSet;
use reqwest::{Client, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod query;
mod update;
pub use update::{activate, import_pinned, import_verified, inspect, refresh, rollback, stage};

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

async fn fetch_pinned() -> Result<Vec<Candidate>> {
    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut files = Vec::with_capacity(PINS.len());
    for pin in PINS {
        let mut response = fetch(&client, &pin).await?;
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
    Ok(files)
}

// Retry a transient connect failure or unavailable origin once, never a redirect,
// manifest mismatch or malformed body. The outer update deadline still applies.
async fn fetch(client: &Client, pin: &Pin) -> Result<reqwest::Response> {
    for attempt in 0..=1 {
        let result = client
            .get(format!("{SOURCE_URL}/{SOURCE_COMMIT}/{}", pin.path))
            .send()
            .await;
        if attempt == 0
            && match &result {
                Err(error) => error.is_connect() || error.is_timeout(),
                Ok(response) => matches!(
                    response.status(),
                    StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT
                ),
            }
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        let response = result.with_context(|| format!("retrieve {}", pin.set.as_str()))?;
        ensure!(
            response.status() == StatusCode::OK,
            "rule source returned {} for {}",
            response.status(),
            pin.set.as_str()
        );
        return Ok(response);
    }
    anyhow::bail!("rule source retry limit reached")
}

fn load_operator(folder: &Path, manifest: &Path) -> Result<Vec<Candidate>> {
    // Struct decoding also rejects duplicate JSON keys.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct Digests {
        private_domain: String,
        private_ip: String,
        cn_domain: String,
        cn_ip: String,
        gfw_domain: String,
    }
    let hashes: Digests =
        serde_json::from_slice(&read_regular(manifest, MANIFEST_BYTES, Access::Trusted)?)
            .context("decode operator rule digest manifest")?;
    let required = [
        (RuleSet::PrivateDomain, hashes.private_domain),
        (RuleSet::PrivateIp, hashes.private_ip),
        (RuleSet::CnDomain, hashes.cn_domain),
        (RuleSet::CnIp, hashes.cn_ip),
        (RuleSet::GfwDomain, hashes.gfw_domain),
    ];
    ensure!(
        required.iter().all(|(_, digest)| valid_hash(digest)),
        "invalid SHA256 digest"
    );
    load_folder(folder, required)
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
    let store = root.join("rules");
    if !store.try_exists()? {
        return Ok(None);
    }
    crate::store::check_directory(&store)?;
    let pointer = store.join("current.json");
    let data = match read_regular(&pointer, MANIFEST_BYTES, Access::Private) {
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
        verified_bytes(&root, &version, set)
    })
    .await?
}

pub(crate) fn verified_bytes(root: &Path, version: &RuleVersion, set: RuleSet) -> Result<Vec<u8>> {
    validate_version(version)?;
    let entry = version
        .files
        .iter()
        .find(|file| file.set == set)
        .context("rule set is not available")?;
    let store = root.join("rules");
    crate::store::check_directory(&store)?;
    let dir = store.join(&version.id);
    crate::store::check_directory(&dir)?;
    let bytes = read_regular(&dir.join(rule_filename(set)), entry.bytes, Access::Private)?;
    ensure!(
        bytes.len() == entry.bytes && sha256(&bytes) == entry.sha256,
        "stored rule file failed integrity verification"
    );
    Ok(bytes)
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
    read_regular(path, limit, Access::Public)
}

#[derive(Clone, Copy)]
enum Access {
    Public,
    Trusted,
    Private,
}

fn read_regular(path: &Path, limit: usize, access: Access) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected a regular rule file"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() <= limit as u64,
        "not a bounded regular rule file"
    );
    if !matches!(access, Access::Public) {
        // SAFETY: geteuid has no arguments or memory preconditions.
        let uid = unsafe { libc::geteuid() };
        let protected = match access {
            Access::Private => info.uid() == uid && info.mode() & 0o077 == 0,
            _ => (info.uid() == uid || info.uid() == 0) && info.mode() & 0o022 == 0,
        };
        ensure!(
            protected && info.nlink() == 1,
            "unsafe rule file owner, permissions or link count"
        );
    }
    let mut bytes = Vec::with_capacity(info.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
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
    ensure!(
        version.source == OPERATOR_SOURCE
            || (version.source == PINNED_SOURCE
                && PINS
                    .iter()
                    .zip(&version.files)
                    .all(|(pin, file)| pin.set == file.set && pin.sha256 == file.sha256)),
        "invalid rule version source"
    );
    Ok(())
}

fn verify(
    source: &'static str,
    candidates: Vec<Candidate>,
) -> Result<(RuleVersion, Vec<Verified>)> {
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
    Ok((version, verified))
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

fn save_version(root: &Path, version: &RuleVersion, verified: &[Verified]) -> Result<()> {
    let store = root.join("rules");
    let final_dir = store.join(&version.id);
    match fs::symlink_metadata(&final_dir) {
        Ok(info) => {
            ensure!(info.is_dir(), "invalid staged rule version directory");
            for file in &version.files {
                verified_bytes(root, version, file.set)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            stage_version(&store, &final_dir, verified)?
        }
        Err(error) => return Err(error.into()),
    }

    Ok(())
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
    decode_mrs(set, compressed).map(drop)
}

fn decode_mrs(set: RuleSet, compressed: &[u8]) -> Result<Vec<u8>> {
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
    Ok(raw)
}

#[cfg(test)]
#[path = "rules/tests.rs"]
mod tests;
