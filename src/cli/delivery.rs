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

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum, PartialEq, Eq)]
pub(super) enum ClientTarget {
    /// Clash / FlClash / Mihomo compatible subscription (default)
    #[default]
    Clash,
    /// FTLNAV Pilot native pairing (protocol frozen in native-pairing-v1; not yet implemented)
    Pilot,
}

pub(super) fn ensure_client_supported(client: ClientTarget) -> Result<()> {
    match client {
        ClientTarget::Clash => Ok(()),
        ClientTarget::Pilot => bail!(
            "{}",
            t(
                "SPEC_FROZEN_NOT_IMPLEMENTED: FTLNAV Pilot native pairing (native-pairing-v1, <origin>/pair#<base64url(JCS(invitation))>, max 2048 bytes, 600s TTL) is frozen in spec and not yet implemented. Use --client clash for Clash/FlClash/Mihomo compatible subscriptions.",
                "SPEC_FROZEN_NOT_IMPLEMENTED：FTLNAV Pilot 原生配对协议（native-pairing-v1，<origin>/pair#<base64url(JCS(invitation))>，上限 2048 字节，600 秒有效期）已冻结但尚未实施，不会回退输出 Clash 链接或凭据。Clash/FlClash/Mihomo 客户端请使用 --client clash。",
            )
        ),
    }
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

pub(crate) const QR_QUIET_ZONE_MODULES: usize = 4;

/// Renders a Unicode Dense1x2 terminal QR code with an explicit 4-module light
/// quiet zone on all four sides (matching ISO/IEC 18004 and PNG output).
/// Returns `(lines, total_columns_in_modules, quiet_zone_modules)`.
pub(crate) fn render_terminal_qr(url: &str) -> Result<(Vec<String>, usize, usize)> {
    let image = code(url)?;
    let w = image.width();
    let q = QR_QUIET_ZONE_MODULES;
    let total = w + q * 2;
    let is_dark = |x: usize, y: usize| -> bool {
        if x < q || y < q || x >= q + w || y >= q + w {
            false
        } else {
            image[(x - q, y - q)] == Color::Dark
        }
    };
    let mut lines = Vec::with_capacity(total.div_ceil(2));
    let mut y = 0usize;
    while y < total {
        let mut row = String::with_capacity(total);
        for x in 0..total {
            let top = is_dark(x, y);
            let bot = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            row.push(ch);
        }
        lines.push(row);
        y += 2;
    }
    Ok((lines, total, q))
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
        "[Clash / FlClash / Mihomo compatible subscription] A link or QR gives reusable bearer access. Keep it private. Terminal scrollback or screen recording may retain displayed output. YAML is a static snapshot (credentials + rule URLs; does not auto-refresh). (FTLNAV Pilot native pairing is SPEC_FROZEN_NOT_IMPLEMENTED.)",
        "[Clash / FlClash / Mihomo 兼容订阅] 链接和二维码均可重复使用，请勿外传；终端滚屏或录屏可能留存显示内容。YAML 属于静态快照（含凭据与规则链接，不会自动刷新）。（FTLNAV Pilot 原生配对协议已冻结但尚未实现。）",
    ));
}
pub(super) fn show(url: &str, qr: bool) -> Result<()> {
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
    let (lines, total_cols, _quiet) = render_terminal_qr(url)?;
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size is writable and has the layout required by TIOCGWINSZ.
    let ok = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut size) };
    if ok != 0 || usize::from(size.ws_col) < total_cols + 6 {
        ui::info(t(
            "Terminal too narrow for a scannable QR with 4-module quiet zone. Save a private QR PNG instead.",
            "终端过窄，无法容纳含 4 模块静区的可扫二维码，请改用私有二维码 PNG 文件。",
        ));
        return Ok(());
    }
    let mut out = std::io::stderr().lock();
    let color = std::env::var_os("NO_COLOR").is_none();
    for row in lines {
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

pub(super) async fn import_holder(root: &Path, id: Uuid, source: &Path) -> Result<Value> {
    let url = Destination::checked(source)?.read()?;
    service::call(root, Command::ImportSubscriptionDelivery { id, url }).await
}

pub(super) async fn reveal_managed_url(
    root: &Path,
    id: Uuid,
    yaml: bool,
) -> Result<(String, Value)> {
    let mut receipt = service::call(
        root,
        Command::RevealSubscription {
            id,
            expected_url_generation: None,
            yaml,
        },
    )
    .await?;
    let url = receipt
        .as_object_mut()
        .and_then(|o| o.remove("url"))
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .context("missing managed subscription link")?;
    Ok((url, receipt))
}

pub(super) async fn export(
    root: &Path,
    id: Uuid,
    source: Option<&Path>,
    format: Format,
    path: &Path,
) -> Result<Value> {
    let output = Output::prepare(path)?;
    let (url, mut receipt) = match source {
        Some(src) => {
            let url = Destination::checked(src)?.read()?;
            let receipt = validate(root, id, &url, format == Format::Yaml).await?;
            (url, receipt)
        }
        None => reveal_managed_url(root, id, format == Format::Yaml).await?,
    };
    let data = encode(format, &url, &mut receipt)?;
    output.publish(&data)?;
    receipt["output"] = json!(path);
    receipt["format"] = json!(match format {
        Format::Url => "url",
        Format::Yaml => "yaml",
        Format::Qr => "qr",
    });
    if format == Format::Yaml {
        receipt["static_snapshot"] = json!(true);
    }
    Ok(receipt)
}

pub(super) async fn qr_command(
    root: &Path,
    id: Uuid,
    source: Option<&Path>,
    output_png: Option<&Path>,
) -> Result<Value> {
    if let Some(out_path) = output_png {
        return export(root, id, source, Format::Qr, out_path).await;
    }
    ensure!(
        terminal::interactive(),
        "a private interactive terminal is required for terminal QR; pass --output <private-png-path> in non-interactive mode"
    );
    let (url, receipt) = match source {
        Some(src) => {
            let url = Destination::checked(src)?.read()?;
            let receipt = validate(root, id, &url, false).await?;
            (url, receipt)
        }
        None => reveal_managed_url(root, id, false).await?,
    };
    show(&url, true)?;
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

pub(super) async fn existing(
    root: &Path,
    id: Uuid,
    delivery_status: &str,
) -> Result<Option<Value>> {
    warn();
    if delivery_status == "managed" {
        let Some(choice) = ui::choose(
            t("Deliver managed subscription", "交付受保护托管订阅"),
            &[
                ("scan", "Show terminal QR", "在本终端显示二维码"),
                ("show", "Reveal link on this terminal", "在本终端查看链接"),
                ("qr", "Save QR PNG", "保存二维码 PNG"),
                ("yaml", "Save static YAML snapshot", "保存静态 YAML 快照"),
                ("url", "Save protected link file", "另存私有链接文件"),
            ],
        )?
        else {
            return Ok(None);
        };
        if matches!(choice, "show" | "scan") {
            let (url, receipt) = reveal_managed_url(root, id, false).await?;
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
        return export(root, id, None, kind, Path::new(&output))
            .await
            .map(Some);
    }

    if delivery_status == "unavailable" {
        ui::info(t(
            "Hub delivery vault is unavailable. Check 'ftlnav-hub sub vault-status' or run offline 'sub vault-rekey --confirm-rebuild'. You can still deliver using an existing protected URL file.",
            "Hub 交付保险库暂不可用，请执行 'ftlnav-hub sub vault-status' 排查，或停服执行 'sub vault-rekey --confirm-rebuild'；您仍可使用既有私有链接文件交付。",
        ));
    } else {
        ui::info(t(
            "Original URL is not held in Hub managed custody. Import your existing protected URL file (no rotation), deliver from that file, or return to approve URL rotation separately.",
            "原链接未托管在 Hub 中。可无损导入已有私有链接文件（不轮换地址）、直接用该文件交付，或返回另行审批轮换地址。",
        ));
    }
    let Some(mode) = ui::choose(
        t("How would you like to proceed?", "请选择处理方式"),
        &[
            (
                "import",
                "Import existing protected URL file into Hub managed custody (no rotation)",
                "导入现有私有链接文件到 Hub 托管（不轮换地址）",
            ),
            (
                "file",
                "Deliver once from an existing protected URL file",
                "从现有私有链接文件单次交付",
            ),
            (
                "back",
                "Back (original URL lost? approve URL rotation explicitly)",
                "返回（原链接遗失请另行审批轮换地址）",
            ),
        ],
    )?
    else {
        return Ok(None);
    };
    if mode == "back" {
        return Ok(None);
    }
    let Some(path) = ui::input(
        t("Existing private link file", "现有私有链接文件"),
        "",
        true,
    )?
    else {
        return Ok(None);
    };
    let source = Path::new(&path);
    if mode == "import" {
        return import_holder(root, id, source).await.map(Some);
    }
    let Some(choice) = ui::choose(
        t("Deliver existing access", "交付现有订阅"),
        &[
            (
                "url",
                "Save another protected link file",
                "另存私有链接文件",
            ),
            ("yaml", "Save static YAML snapshot", "保存静态 YAML 快照"),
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
    export(root, id, Some(source), kind, Path::new(&output))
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
    fn terminal_qr_has_explicit_four_module_quiet_zone() -> Result<()> {
        let url = "https://hub.example.test/s/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let (lines, total_cols, quiet) = render_terminal_qr(url)?;
        assert_eq!(quiet, 4);
        assert!(lines.len() >= 10);
        // Top 2 dense rows cover module rows 0..4 (all light = spaces).
        assert!(lines[0].chars().all(|c| c == ' '));
        assert!(lines[1].chars().all(|c| c == ' '));
        // Left and right 4 columns of every row are light spaces.
        for row in &lines {
            let chars: Vec<char> = row.chars().collect();
            assert_eq!(chars.len(), total_cols);
            assert!(chars[..4].iter().all(|c| *c == ' '));
            assert!(chars[total_cols - 4..].iter().all(|c| *c == ' '));
        }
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
