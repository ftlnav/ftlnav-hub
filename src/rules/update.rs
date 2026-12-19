//! The active manifest remains the only commit point. Persist the old and
//! prepared records together before switching it, so a failed rename cannot
//! destroy the rollback target. Readers never select a version by directory.
use super::*;
use serde_json::{Value, json};
use std::path::Component;

const JOURNAL: &str = "update.json";
const MAX_JOURNAL: usize = 32 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    manifest: RuleVersion,
    version: String,
}

impl Release {
    fn from_manifest(manifest: RuleVersion) -> Self {
        let version = if manifest.source == PINNED_SOURCE {
            SOURCE_COMMIT.to_owned()
        } else {
            manifest.id.clone()
        };
        Self { manifest, version }
    }

    fn validate(&self) -> Result<()> {
        validate_version(&self.manifest)?;
        ensure!(
            valid_label(&self.version)
                && (self.manifest.source != PINNED_SOURCE || self.version == SOURCE_COMMIT),
            "invalid rule release label"
        );
        Ok(())
    }

    fn describe(&self) -> Value {
        json!({"id":self.manifest.id, "source":self.manifest.source,
            "version":self.version, "files":self.manifest.files})
    }
}

fn valid_label(label: &str) -> bool {
    (1..=80).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorManifest {
    source: String,
    version: String,
    files: Vec<RuleFile>,
}

fn check_path(path: &Path) -> Result<()> {
    let mut prefix = PathBuf::new();
    for part in path.components() {
        ensure!(
            part != Component::ParentDir,
            "use a rule input path without '..'"
        );
        prefix.push(part);
        ensure!(
            !fs::symlink_metadata(&prefix)?.is_symlink(),
            "linked rule inputs are not allowed"
        );
    }
    Ok(())
}

fn preflight(folder: &Path, path: &Path) -> Result<(Release, Vec<Verified>)> {
    check_path(folder)?;
    check_path(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::store::check_directory(parent).context("use a private manifest directory")?;
    let input: OperatorManifest =
        serde_json::from_slice(&read_regular(path, MANIFEST_BYTES, Access::Private)?)
            .context("decode operator candidate manifest")?;
    ensure!(
        input.source == OPERATOR_SOURCE && valid_label(&input.version),
        "expected an operator-verified source and a short version label"
    );
    ensure!(
        input.files.len() == RuleSet::ALL.len(),
        "candidate must contain exactly five sets"
    );
    let mut data = Vec::new();
    for set in RuleSet::ALL {
        let file = input
            .files
            .iter()
            .find(|file| file.set == set)
            .context("missing or duplicate candidate rule set")?;
        ensure!(
            valid_hash(&file.sha256) && (1..=MAX_COMPRESSED_BYTES).contains(&file.bytes),
            "invalid candidate digest or size"
        );
        let bytes = load(&folder.join(rule_filename(set)), file.bytes)?;
        ensure!(bytes.len() == file.bytes, "candidate size mismatch");
        data.push((set, file.sha256.clone(), bytes));
    }
    let (manifest, verified) = verify(OPERATOR_SOURCE, data)?;
    Ok((
        Release {
            manifest,
            version: input.version,
        },
        verified,
    ))
}

// Binding to the actual file distinguishes repeated publication of the same
// content and detects an older Hub replacing the pointer without a journal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    inode: u64,
    seconds: i64,
    nanos: i64,
}

fn pointer(path: &Path) -> Result<Pointer> {
    let info = fs::symlink_metadata(path)?;
    ensure!(info.is_file(), "invalid rule pointer");
    Ok(Pointer {
        inode: info.ino(),
        seconds: info.mtime(),
        nanos: info.mtime_nsec(),
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Applied {
    release: Release,
    pointer: Pointer,
    applied_at: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    operation: String,
    attempted_at: i64,
    status: String,
    error: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    active: Option<Applied>,
    prepared: Option<Applied>,
    previous: Option<Release>,
    candidate: Option<Release>,
    last_attempt: Option<Attempt>,
}

impl Journal {
    fn save(&self, root: &Path) -> Result<()> {
        let data = serde_json::to_vec(self)?;
        ensure!(data.len() <= MAX_JOURNAL, "rule history exceeds limit");
        crate::store::private_write(&root.join("rules"), JOURNAL, &data)
    }

    fn load(root: &Path) -> Result<Self> {
        let store = root.join("rules");
        if !store.try_exists()? {
            return Ok(Self::default());
        }
        crate::store::check_directory(&store)?;
        let mut state: Self = match read_regular(&store.join(JOURNAL), MAX_JOURNAL, Access::Private)
        {
            Ok(data) => serde_json::from_slice(&data).context("invalid rule update journal")?,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                Self::default()
            }
            Err(e) => return Err(e),
        };
        for release in [
            state.previous.as_ref(),
            state.candidate.as_ref(),
            state.active.as_ref().map(|a| &a.release),
            state.prepared.as_ref().map(|a| &a.release),
        ]
        .into_iter()
        .flatten()
        {
            release.validate()?;
        }
        let Some(manifest) = current(root)? else {
            ensure!(state.active.is_none(), "active rule pointer missing");
            state.prepared = None;
            return Ok(state);
        };
        let live = pointer(&store.join("current.json"))?;
        let matches = |a: &Applied| a.pointer == live && a.release.manifest == manifest;
        if let Some(next) = state.prepared.take().filter(matches) {
            if let Some(old) = state
                .active
                .take()
                .filter(|a| a.release.manifest.id != manifest.id)
            {
                state.previous = Some(old.release);
            }
            state.active = Some(next);
            if state
                .candidate
                .as_ref()
                .is_some_and(|c| c.manifest == manifest)
            {
                state.candidate = None;
            }
            if let Some(attempt) = &mut state.last_attempt {
                attempt.status = "succeeded".into();
            }
        } else if !state.active.as_ref().is_some_and(matches) {
            // Legacy pointer: its actual application time is unknown. Never
            // infer a rollback target from arbitrary cached versions.
            state = Self {
                active: Some(Applied {
                    release: Release::from_manifest(manifest),
                    pointer: live,
                    applied_at: None,
                }),
                ..Self::default()
            };
        }
        Ok(state)
    }

    fn begin(&mut self, root: &Path, operation: &str) -> Result<()> {
        self.last_attempt = Some(Attempt {
            operation: operation.into(),
            attempted_at: now(),
            status: "pending".into(),
            error: None,
        });
        self.save(root)
    }

    fn commit(&mut self, root: &Path, target: Release, staged: bool) -> Result<()> {
        if staged {
            self.candidate = Some(target);
            if let Some(attempt) = &mut self.last_attempt {
                attempt.status = "succeeded".into();
            }
            return self.save(root);
        }
        let store = root.join("rules");
        let temporary = store.join(format!(".current-{}.json", Uuid::new_v4()));
        let result = (|| {
            write_new(&temporary, &serde_json::to_vec_pretty(&target.manifest)?)?;
            self.prepared = Some(Applied {
                release: target,
                pointer: pointer(&temporary)?,
                applied_at: Some(now()),
            });
            self.save(root)?;
            fs::rename(&temporary, store.join("current.json"))?;
            sync_dir(&store).context("rule pointer switched; check durability before retrying")
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn lock_writer(root: &Path) -> Result<File> {
    crate::store::check_directory(root)?;
    let store = root.join("rules");
    crate::store::create_directory(&store)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(store.join("publish.lock"))?;
    let info = lock.metadata()?;
    ensure!(
        info.is_file() && info.nlink() == 1 && info.mode() & 0o077 == 0,
        "invalid rule update lock"
    );
    fs2::FileExt::try_lock_exclusive(&lock).context("another rule update is running")?;
    Ok(lock)
}

enum Input {
    Refresh,
    Pinned(PathBuf),
    Import(PathBuf, PathBuf),
    Stage(PathBuf, PathBuf),
    Activate(String),
    Rollback(Option<String>),
}

impl Input {
    fn operation(&self) -> &'static str {
        match self {
            Self::Refresh => "refresh",
            Self::Pinned(_) => "import-pinned",
            Self::Import(..) => "import",
            Self::Stage(..) => "stage",
            Self::Activate(_) => "activate",
            Self::Rollback(_) => "rollback",
        }
    }

    fn prepare(
        self,
        root: &Path,
        state: &Journal,
        download: Option<Vec<Candidate>>,
    ) -> Result<Release> {
        let (release, verified) = match self {
            Self::Stage(folder, path) => preflight(&folder, &path)?,
            Self::Activate(id) => {
                let target = state.candidate.as_ref().context("no staged rule version")?;
                ensure!(
                    target.manifest.source == OPERATOR_SOURCE,
                    "unexpected staged rule source"
                );
                ensure!(
                    valid_hash(&id) && target.manifest.id == id,
                    "staged rule ID mismatch"
                );
                verify_stored(root, target).context("staged rule verification failed")?;
                return Ok(target.clone());
            }
            Self::Rollback(expected) => {
                let target = state
                    .previous
                    .as_ref()
                    .context("no previous rule version")?;
                ensure!(
                    expected.is_none_or(|id| id == target.manifest.id),
                    "previous rule version changed; review again"
                );
                verify_stored(root, target).context("previous rule verification failed")?;
                return Ok(target.clone());
            }
            input => {
                let (source, data) = match input {
                    Self::Refresh => (PINNED_SOURCE, download.context("missing pinned rules")?),
                    Self::Pinned(folder) => (
                        PINNED_SOURCE,
                        load_folder(
                            &folder,
                            PINS.into_iter().map(|pin| (pin.set, pin.sha256.to_owned())),
                        )?,
                    ),
                    Self::Import(folder, manifest) => {
                        (OPERATOR_SOURCE, load_operator(&folder, &manifest)?)
                    }
                    _ => unreachable!(),
                };
                let (version, files) = verify(source, data)?;
                (Release::from_manifest(version), files)
            }
        };
        save_version(root, &release.manifest, &verified)?;
        Ok(release)
    }
}

fn verify_stored(root: &Path, release: &Release) -> Result<()> {
    for file in &release.manifest.files {
        validate_mrs(
            file.set,
            &verified_bytes(root, &release.manifest, file.set)?,
        )?;
    }
    Ok(())
}

async fn update(root: &Path, input: Input) -> Result<Release> {
    let lock = lock_writer(root)?;
    let mut state = Journal::load(root)?;
    let operation = input.operation();
    let staged = matches!(input, Input::Stage(..));
    state.begin(root, operation)?;
    let preparation = async {
        let download = if matches!(input, Input::Refresh) {
            Some(
                fetch_pinned()
                    .await
                    .context("pinned rule download failed")?,
            )
        } else {
            None
        };
        let path = root.to_owned();
        let snapshot = state.clone();
        let guard = lock.try_clone()?;
        let progress =
            ftlnav_ops::progress::Progress::stage("Verifying routing rules", "校验路由规则");
        let target = tokio::task::spawn_blocking(move || {
            // A cancelled waiter can leave a verified cache directory, but the
            // worker never updates the journal or switches the active pointer.
            let _guard = guard;
            if !staged && let Some(active) = &snapshot.active {
                verify_stored(&path, &active.release).context("active rule verification failed")?;
            }
            input.prepare(&path, &snapshot, download)
        })
        .await??;
        progress.finish();
        Ok::<_, anyhow::Error>(target)
    };
    let target = match preparation.await {
        Ok(target) => target,
        Err(error) => {
            if let Some(attempt) = &mut state.last_attempt {
                attempt.status = "failed".into();
                // Only literal diagnostics enter the journal, never paths, URLs
                // or untrusted input from a parser or network response.
                attempt.error = Some(
                    error
                        .downcast_ref::<&'static str>()
                        .copied()
                        .unwrap_or("rule input or integrity check failed")
                        .to_owned(),
                );
            }
            state.save(root)?;
            return Err(error);
        }
    };
    // No suspension between the cancellation boundary and the single commit.
    state.commit(root, target.clone(), staged)?;
    Ok(target)
}

pub async fn refresh(root: &Path) -> Result<RuleVersion> {
    Ok(update(root, Input::Refresh).await?.manifest)
}

pub async fn import_pinned(root: &Path, folder: &Path) -> Result<RuleVersion> {
    Ok(update(root, Input::Pinned(folder.into())).await?.manifest)
}

/// The original independently verified five-digest map remains supported.
pub async fn import_verified(root: &Path, folder: &Path, manifest: &Path) -> Result<RuleVersion> {
    Ok(update(root, Input::Import(folder.into(), manifest.into()))
        .await?
        .manifest)
}

async fn apply(root: &Path, input: Input, status: &str) -> Result<Value> {
    let mut description = update(root, input).await?.describe();
    description["status"] = json!(status);
    Ok(description)
}

pub async fn stage(root: &Path, folder: &Path, manifest: &Path) -> Result<Value> {
    apply(root, Input::Stage(folder.into(), manifest.into()), "staged").await
}

pub async fn activate(root: &Path, id: &str) -> Result<Value> {
    apply(root, Input::Activate(id.to_owned()), "activated").await
}

pub async fn rollback(root: &Path, expected: Option<String>) -> Result<Value> {
    apply(root, Input::Rollback(expected), "rolled_back").await
}

fn inventory(root: &Path, active: &Applied) -> Result<Value> {
    let release = &active.release;
    let mut description = release.describe();
    description["applied_at"] = json!(active.applied_at);
    description["upstream_published_at"] = Value::Null;
    for (index, file) in release.manifest.files.iter().enumerate() {
        let bytes = verified_bytes(root, &release.manifest, file.set)?;
        let raw = decode_mrs(file.set, &bytes)?;
        let row = &mut description["files"][index];
        // The MRS count is the source rule count before trie/range merging.
        row["count"] = json!(count(&mut &raw[5..])?);
        row["upstream_url"] = if release.manifest.source == PINNED_SOURCE {
            json!(format!("{SOURCE_URL}/{SOURCE_COMMIT}/{}", PINS[index].path))
        } else {
            Value::Null
        };
    }
    Ok(description)
}

pub async fn inspect(root: &Path) -> Result<Value> {
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut state = Journal::load(&root)?;
        if state
            .last_attempt
            .as_ref()
            .is_some_and(|a| a.status == "pending")
        {
            let lock = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(root.join("rules/publish.lock"))?;
            if fs2::FileExt::try_lock_shared(&lock).is_ok() {
                // A writer may have just finished while the journal was being read.
                state = Journal::load(&root)?;
                if let Some(attempt) = &mut state.last_attempt
                    && attempt.status == "pending"
                {
                    attempt.status = "interrupted".to_owned();
                }
            }
        }
        let active = state
            .active
            .as_ref()
            .map(|a| inventory(&root, a))
            .transpose()?;
        Ok(json!({
            "active":active,
            "previous":state.previous.as_ref().map(Release::describe),
            "candidate":state.candidate.as_ref().map(Release::describe),
            "last_success_at":state.active.and_then(|a| a.applied_at),
            "last_attempt":state.last_attempt
        }))
    })
    .await?
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_switch_keeps_active_and_verified_predecessor() -> Result<()> {
    use super::tests::{Temp, candidate, legacy_import};
    let Temp(root) = &Temp::new()?;
    let first = legacy_import(root, candidate(41)?).await?;
    let second = legacy_import(root, candidate(42)?).await?;
    let unchanged = legacy_import(root, candidate(42)?).await?;
    assert_eq!(second, unchanged);
    {
        let _writer = lock_writer(root)?;
        let mut state = Journal::load(root)?;
        state.begin(root, "import")?;
        let (next, files) = verify(OPERATOR_SOURCE, candidate(43)?)?;
        save_version(root, &next, &files)?;
        let temporary = root.join("rules/.uncommitted.json");
        write_new(&temporary, &serde_json::to_vec_pretty(&next)?)?;
        state.prepared = Some(Applied {
            release: Release::from_manifest(next),
            pointer: pointer(&temporary)?,
            applied_at: Some(now()),
        });
        state.save(root)?;
        assert_eq!(inspect(root).await?["last_attempt"]["status"], "pending");
        // Simulate process exit immediately before the pointer rename.
    }
    let snapshot = inspect(root).await?;
    assert_eq!(snapshot["last_attempt"]["status"], "interrupted");
    assert_eq!(snapshot["active"]["id"], second.id);
    assert_eq!(snapshot["previous"]["id"], first.id);
    assert_eq!(rollback(root, None).await?["id"], first.id);
    Ok(())
}
