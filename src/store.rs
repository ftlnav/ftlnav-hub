use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub fn check_directory(root: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(root).context("inspect private data directory")?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "expected a real data directory"
    );
    // SAFETY: geteuid has no arguments or memory preconditions.
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() },
        "data directory must belong to this account"
    );
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "data directory must have mode 0700"
    );
    Ok(())
}

pub fn create_directory(root: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if !root.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
    }
    check_directory(root)
}

pub fn private_write(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    check_directory(root)?;
    let temporary = root.join(format!(".write-{}", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, root.join(name))?;
        File::open(root)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn service_lock(root: &Path) -> Result<File> {
    check_directory(root)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("owner.lock"))?;
    lock.try_lock_exclusive()
        .context("another process owns this Hub")?;
    Ok(lock)
}

pub fn load_private<T: DeserializeOwned>(root: &Path, name: &str) -> Result<T> {
    check_directory(root)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(name))?;
    ensure!(
        file.metadata()?.permissions().mode() & 0o077 == 0,
        "private file is readable by another local user"
    );
    serde_json::from_reader(file).context("invalid private file data")
}

pub struct Database {
    root: PathBuf,
    connection: Connection,
    sequence: i64,
}

impl Database {
    pub fn open<T: Default + DeserializeOwned>(root: &Path) -> Result<(Self, T, bool)> {
        check_directory(root)?;
        let path = root.join("state.sqlite");
        let database = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        ensure!(
            database.metadata()?.permissions().mode() & 0o077 == 0,
            "database must be private"
        );
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS state (singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             sequence INTEGER NOT NULL, body TEXT NOT NULL);",
        )?;
        let current: Option<(i64, String)> = connection
            .query_row(
                "SELECT sequence, body FROM state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let marker_path = root.join("state-sequence");
        let marker: Option<i64> = if marker_path.exists() {
            Some(load_private(root, "state-sequence")?)
        } else {
            None
        };
        let fresh = current.as_ref().map(|(sequence, _)| *sequence) == marker;
        let sequence = current
            .as_ref()
            .map(|(sequence, _)| *sequence)
            .into_iter()
            .chain(marker)
            .max()
            .unwrap_or(0);
        let state = match current {
            Some((_, body)) => {
                serde_json::from_str(&body).context("database state could not be decoded")?
            }
            None => T::default(),
        };
        Ok((
            Self {
                root: root.to_owned(),
                connection,
                sequence,
            },
            state,
            fresh,
        ))
    }

    pub fn write(&mut self, state: &impl Serialize) -> Result<()> {
        let next = self
            .sequence
            .checked_add(1)
            .context("state revision exhausted")?;
        // Publish the watermark first so an interrupted commit is detected on restart.
        private_write(&self.root, "state-sequence", next.to_string().as_bytes())?;
        self.sequence = next;
        let body = serde_json::to_string(state)?;
        self.connection.execute(
            "INSERT INTO state VALUES (1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET sequence=?1,body=?2",
            (next, body),
        )?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}
