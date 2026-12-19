//! Compatibility delivery. Secrets may travel only over the local admin
//! connection, through private files or to a separately confirmed terminal.
use crate::{app::Command, service, terminal};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_ops::{progress::Progress, terminal as ui};
use qrcode::{Color, QrCode};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;
fn t(en: &'static str, zh: &'static str) -> &'static str {
    ui::translate(ui::locale(), en, zh)
}

#[derive(Clone, Copy, clap::ValueEnum, PartialEq, Eq)]
pub(super) enum Format {
    Url,
    Yaml,
    Qr,
}

// Walk by directory descriptor. Never follow a user-supplied symlink, even
// for an intermediate directory replaced after the prompt.
struct Destination {
    parent: File,
    name: PathBuf,
}
fn at(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}
impl Destination {
    fn checked(path: &Path) -> Result<Self> {
        ensure!(
            path.to_str().is_some_and(|s| !s.ends_with('/')
                && !s.ends_with("/.")
                && !s.chars().any(char::is_control)),
            "invalid private path"
        );
        let name = PathBuf::from(path.file_name().context("provide a file name")?);
        let mut parent = File::open(if path.is_absolute() { "/" } else { "." })?;
        for component in path.parent().context("missing parent")?.components() {
            match component {
                Component::CurDir | Component::RootDir => continue,
                Component::Normal(part) => {
                    parent = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                        .open(at(&parent).join(part))
                        .context("use an existing private directory without symlinks")?;
                }
                _ => bail!("use a path without parent traversal"),
            }
        }
        let meta = parent.metadata()?;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == 0o700,
            "use your own private directory (0700)"
        );
        Ok(Self { parent, name })
    }
    fn path(&self) -> PathBuf {
        at(&self.parent).join(&self.name)
    }
    fn read(&self) -> Result<String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path())
            .context("supply an existing protected URL file; a lost URL cannot be retrieved")?;
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == self.parent.metadata()?.uid()
                && m.mode() & 0o777 == 0o600
                && m.len() <= 4096,
            "expected your private regular URL file (0600)"
        );
        let mut data = String::new();
        file.take(4097)
            .read_to_string(&mut data)
            .context("invalid protected URL file")?;
        let url = data.strip_suffix('\n').unwrap_or(&data);
        ensure!(
            data.len() <= 4096
                && url.starts_with("https://")
                && !url.chars().any(char::is_whitespace),
            "invalid protected URL file"
        );
        Ok(url.to_owned())
    }
}

// Keep an exclusive staging inode until publication. hard_link is atomic and
// refuses existing names, including dangling symlinks. No existing file is removed.
struct Output {
    dest: Destination,
    temp: PathBuf,
    file: File,
}
impl Output {
    fn prepare(path: &Path) -> Result<Self> {
        let dest = Destination::checked(path)?;
        ensure!(
            fs::symlink_metadata(dest.path())
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "output must be a new file"
        );
        let temp = at(&dest.parent).join(format!(".delivery-{}", Uuid::new_v4()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        let output = Self { dest, temp, file };
        ensure!(
            output.file.metadata()?.mode() & 0o777 == 0o600,
            "file creation mask prevents private output"
        );
        Ok(output)
    }
    fn publish(mut self, data: &[u8]) -> Result<()> {
        self.file.write_all(data)?;
        self.file.sync_all()?;
        fs::hard_link(&self.temp, self.dest.path())
            .context("cannot publish to an existing or unavailable path")?;
        fs::remove_file(&self.temp)?;
        self.dest.parent.sync_all()?;
        Ok(())
    }
}
impl Drop for Output {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp);
    }
}

fn code(url: &str) -> Result<QrCode> {
    QrCode::new(url.as_bytes()).map_err(|_| anyhow::anyhow!("link exceeds QR capacity"))
}
fn png(url: &str) -> Result<Vec<u8>> {
    let qr = code(url)?;
    let side = (qr.width() + 8) * 8;
    let mut pixels = vec![255u8; side * side];
    for y in 0..qr.width() {
        for x in 0..qr.width() {
            if qr[(x, y)] == Color::Dark {
                for line in 0..8 {
                    let start = ((y + 4) * 8 + line) * side + (x + 4) * 8;
                    pixels[start..start + 8].fill(0);
                }
            }
        }
    }
    let mut bytes = Vec::new();
    let mut enc = png::Encoder::new(&mut bytes, side as u32, side as u32);
    enc.set_color(png::ColorType::Grayscale);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(&pixels)?;
    Ok(bytes)
}

fn warn() {
    ui::info(t(
        "A link or QR gives reusable bearer access. Keep it private. YAML includes credentials and rule URLs; the full snapshot does not refresh.",
        "链接和二维码均可重复使用，请勿外传。YAML 含凭据和规则链接，整份快照不会自动刷新。",
    ));
}
fn show(url: &str, qr: bool) -> Result<()> {
    ensure!(
        terminal::interactive(),
        "a private interactive terminal is required"
    );
    warn();
    if ui::confirm(t(
        "Display the secret on this terminal now? Check that recording is off.",
        "确认在当前终端显示秘密？请先停止录屏。",
    ))? != Some(true)
    {
        return Ok(());
    }
    if !qr {
        ui::info(url);
        return Ok(());
    }
    let image = code(url)?;
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size is writable and has the layout required by TIOCGWINSZ.
    let ok = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut size) };
    if ok != 0 || usize::from(size.ws_col) < image.width() + 12 {
        ui::info(t(
            "Terminal too narrow. Save a private QR PNG instead.",
            "终端过窄，请改用私有二维码 PNG 文件。",
        ));
        return Ok(());
    }
    let text = image
        .render::<qrcode::render::unicode::Dense1x2>()
        .quiet_zone(true)
        .build();
    let mut out = std::io::stderr().lock();
    let color = std::env::var_os("NO_COLOR").is_none();
    for row in text.lines() {
        if color {
            writeln!(out, "│  \x1b[30;107m{row}\x1b[0m")?
        } else {
            writeln!(out, "│  {row}")?
        }
    }
    Ok(())
}

pub(super) struct Plan {
    pub url_file: PathBuf,
    extra: Option<(Format, PathBuf)>,
}
impl Plan {
    pub fn description(&self) -> String {
        let mut line = format!("URL · {}", self.url_file.display());
        if let Some((kind, path)) = &self.extra {
            line.push_str(&format!(
                "\n{} · {}",
                if *kind == Format::Qr {
                    "QR PNG"
                } else {
                    "YAML"
                },
                path.display()
            ));
        }
        line
    }
}
pub(super) fn plan() -> Result<Option<Plan>> {
    warn();
    let Some(s) = ui::input(
        t(
            "New private link file (directory 0700)",
            "新建私有链接文件（目录权限 0700）",
        ),
        "",
        true,
    )?
    else {
        return Ok(None);
    };
    let url_file = PathBuf::from(s);
    let Some(choice) = ui::choose(
        t("Save delivery files", "保存交付文件"),
        &[
            ("url", "Link only", "仅链接"),
            ("yaml", "Link and YAML snapshot", "链接及 YAML 快照"),
            ("qr", "Link and QR PNG", "链接及二维码 PNG"),
        ],
    )?
    else {
        return Ok(None);
    };
    let extra = if choice == "url" {
        None
    } else {
        let Some(path) = ui::input(t("New private export file", "新建私有导出文件"), "", true)?
        else {
            return Ok(None);
        };
        Some((
            if choice == "qr" {
                Format::Qr
            } else {
                Format::Yaml
            },
            PathBuf::from(path),
        ))
    };
    Ok(Some(Plan { url_file, extra }))
}

pub(super) async fn save_link(root: &Path, command: Command, path: &Path) -> Result<Value> {
    let out = Output::prepare(path)?;
    fs2::FileExt::try_lock_exclusive(&out.dest.parent)
        .context("another link is being issued in this directory")?;
    ensure!(!out.dest.path().try_exists()?, "output must be a new file");
    let mut receipt = service::call(root, command).await.map_err(|err| {
        anyhow::anyhow!(
            "{} · {err}",
            t("Check status before retrying", "重试前请核对订阅状态")
        )
    })?;
    let object = receipt
        .as_object_mut()
        .context("invalid protected response")?;
    let secret = object.remove("url").context("missing issued link")?;
    let url = secret.as_str().context("invalid issued link")?;
    let id = object["subscription_id"]
        .as_str()
        .context("missing subscription ID")?;
    out.publish(format!("{url}\n").as_bytes()).with_context(||format!("subscription {id} committed; link publication failed. Check the destination before approving URL rotation"))?;
    object.insert("capability_file".into(), json!(path));
    Ok(receipt)
}

async fn validate(root: &Path, id: Uuid, url: &str, yaml: bool) -> Result<Value> {
    service::call(
        root,
        Command::ExportSubscription {
            id,
            url: url.to_string(),
            yaml,
        },
    )
    .await
}
fn encode(format: Format, url: &str, receipt: &mut Value) -> Result<Vec<u8>> {
    match format {
        Format::Url => Ok(format!("{url}\n").into_bytes()),
        Format::Qr => png(url),
        Format::Yaml => {
            let data = receipt
                .as_object_mut()
                .and_then(|x| x.remove("snapshot"))
                .context("publication pending; retry export after all bindings are ready")?;
            Ok(data
                .as_str()
                .context("invalid snapshot")?
                .as_bytes()
                .to_vec())
        }
    }
}

pub(super) async fn export(
    root: &Path,
    id: Uuid,
    source: &Path,
    format: Format,
    path: &Path,
) -> Result<Value> {
    let url = Destination::checked(source)?.read()?;
    let output = Output::prepare(path)?;
    let mut receipt = validate(root, id, &url, format == Format::Yaml).await?;
    let data = encode(format, &url, &mut receipt)?;
    output.publish(&data)?;
    receipt["output"] = json!(path);
    Ok(receipt)
}

pub(super) async fn issue(root: &Path, command: Command, plan: Plan) -> Result<Value> {
    let extra = if let Some((fmt, path)) = &plan.extra {
        let output = Output::prepare(path)?;
        let other = Destination::checked(&plan.url_file)?;
        ensure!(
            output.dest.name != other.name
                || output.dest.parent.metadata()?.ino() != other.parent.metadata()?.ino()
                || output.dest.parent.metadata()?.dev() != other.parent.metadata()?.dev(),
            "use different output paths"
        );
        Some((*fmt, path, output))
    } else {
        None
    };
    let mut receipt = save_link(root, command, &plan.url_file).await?;
    let id: Uuid = serde_json::from_value(receipt["subscription_id"].clone())?;
    let progress = Progress::stage("Checking endpoint publication", "正在核对端点发布状态");
    let result = async {
        let url = Destination::checked(&plan.url_file)?.read()?;
        let yaml = extra.as_ref().is_some_and(|x| x.0 == Format::Yaml);
        let mut state = validate(root, id, &url, yaml).await?;
        for _ in 0..6 {
            if state["ready"] == true {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            state = validate(root, id, &url, yaml).await?;
        }
        receipt["publication"] = json!(if state["ready"] == true {
            "ready"
        } else {
            "pending"
        });
        receipt["published"] = state["published"].clone();
        receipt["expected"] = state["expected"].clone();
        if let Some((kind, path, output)) = extra {
            if kind == Format::Yaml && state["ready"] != true {
                receipt["snapshot_pending"] = json!(true);
            } else {
                output.publish(&encode(kind, &url, &mut state)?)?;
                receipt["output"] = json!(path);
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if result.is_err() {
        progress.fail();
        receipt["publication"] = json!("check_required");
        receipt["delivery_incomplete"] = json!(true);
        ui::info(t(
            "Link saved. Check publication and retry export with that file. Do not create a second subscription.",
            "链接已保存。请核对发布状态并用原文件重试导出，不要重复创建。",
        ));
    } else {
        progress.finish();
        if receipt["publication"] == "pending" {
            ui::info(t(
                "Waiting for publication. Reuse the protected link file to export later.",
                "等待发布确认，稍后可用已保存的链接文件重新导出。",
            ));
        }
    }
    Ok(receipt)
}

pub(super) async fn existing(root: &Path, id: Uuid) -> Result<Option<Value>> {
    warn();
    ui::info(t(
        "The Hub retains only a digest. If the link is lost, review and approve URL rotation separately.",
        "Hub 仅保存摘要。原链接丢失时，请另行审核并确认轮换地址。",
    ));
    let Some(path) = ui::input(
        t("Existing private link file", "现有私有链接文件"),
        "",
        true,
    )?
    else {
        return Ok(None);
    };
    let source = Path::new(&path);
    let Some(choice) = ui::choose(
        t("Deliver existing access", "交付现有订阅"),
        &[
            (
                "url",
                "Save another protected link file",
                "另存私有链接文件",
            ),
            ("yaml", "Save YAML snapshot", "保存 YAML 快照"),
            ("qr", "Save QR PNG", "保存二维码 PNG"),
            ("show", "Reveal link on this terminal", "在本终端查看链接"),
            ("scan", "Show terminal QR", "在本终端显示二维码"),
        ],
    )?
    else {
        return Ok(None);
    };
    if matches!(choice, "show" | "scan") {
        let url = Destination::checked(source)?.read()?;
        let receipt = validate(root, id, &url, false).await?;
        show(&url, choice == "scan")?;
        return Ok(Some(receipt));
    }
    let Some(output) = ui::input(t("New private export file", "新建私有导出文件"), "", true)?
    else {
        return Ok(None);
    };
    let kind = match choice {
        "qr" => Format::Qr,
        "yaml" => Format::Yaml,
        _ => Format::Url,
    };
    export(root, id, source, kind, Path::new(&output))
        .await
        .map(Some)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn private_files_refuse_replacement_traversal_and_shared_access() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("private-{}", Uuid::new_v4()));
        crate::store::create_directory(&dir)?;
        let path = dir.join("example.url");
        let staged = Output::prepare(&path)?;
        assert!(!path.exists());
        let data = b"https://example.invalid/not-a-subscription\n";
        staged.publish(data)?;
        assert!(Output::prepare(&path).is_err());
        assert_eq!(Destination::checked(&path)?.read()?.len() + 1, data.len());
        let alias = dir.join("alias");
        symlink(&path, &alias)?;
        assert!(Destination::checked(&alias)?.read().is_err());
        assert!(Output::prepare(&alias).is_err());
        let link = dir.join("linked");
        symlink(&dir, &link)?;
        assert!(Destination::checked(&link.join("example.url")).is_err());
        let copied = dir.join("copied");
        fs::hard_link(&path, &copied)?;
        assert!(Destination::checked(&path)?.read().is_err());
        fs::remove_file(&copied)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(Destination::checked(&path)?.read().is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert!(Output::prepare(&dir.join("denied")).is_err());
        assert_eq!(fs::read(&path)?, data);
        for f in [link, alias, path] {
            fs::remove_file(f)?;
        }
        fs::remove_dir(dir)?;
        Ok(())
    }

    #[test]
    fn only_snapshot_bytes_leave_the_export_boundary() -> Result<()> {
        let mut r = json!({"ready":true,"snapshot":"synthetic content"});
        let data = encode(Format::Yaml, "", &mut r)?;
        assert_eq!(data, b"synthetic content");
        assert_eq!(r, json!({"ready":true}));
        assert!(encode(Format::Yaml, "", &mut r).is_err());
        assert!(png("https://example.invalid/placeholder")?.starts_with(b"\x89PNG\r\n\x1a\n"));
        Ok(())
    }
}
