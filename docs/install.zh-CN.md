# Linux 安装与原生初始化

下载 Linux x86_64 候选归档和对应 SHA-256。将示例归档名替换为下载的实际文件，先校验，再用普通用户解包和安装。

~~~sh
archive='ftlnav-hub-linux-x86_64-COMMIT.tar.gz'
sha256sum --check --strict "$archive.sha256"
mkdir -m 0700 extracted
tar -xzf "$archive" -C extracted
candidate="extracted/$(basename "$archive" .tar.gz)"
cat "$candidate/BUILD-INFO.txt"
install -D -m 0755 "$candidate/ftlnav-hub" "$HOME/.local/bin/ftlnav-hub"
"$HOME/.local/bin/ftlnav-hub" init
~~~

选择实例名、证书方式、本机监听地址和客户端使用的公网地址。默认端口使用回环监听，对外部署时应选择合适的绑定地址和端口准入范围。确认预览后才准备所选组件。重新运行 init 并选择已存在的实例，可以查看服务与证书状态和执行维护。

首次交互运行时选择简体中文或英文。两款产品共用 `$XDG_CONFIG_HOME/ftlnav/preferences.toml` 中的语言偏好，通常位于 `~/.config/ftlnav/preferences.toml`。用 `ftlnav-hub language zh-CN` 修改已保存偏好，用 `--lang en-US` 覆盖单次运行。`FTLNAV_LANG` 也可覆盖偏好。慢速 SSH 可传 `--no-animation`，重定向输出或使用 `--json` 时采用静态输出。

用 `ftlnav-hub --instance NAME config inspect` 只读查看配置和字段来源，添加 `--json` 获取机器可读结果。程序先读共享默认配置。指定 `--profile FILE` 时，它替换按实例名自动选择的配置文件。CLI 参数优先，向导允许在应用前编辑预填值。chezmoi 可选模块写入相同的配置文件，授权仍在向导中确认。

- Cloudflare DNS-01 需要仅限对应区域的 Zone Read 和 DNS Edit Token。向导隐藏输入，检查区域和 DNS 读取权限，实际写入权限在获准挑战时验证。使用 cert rotate-credential 更新受保护凭据。确认其他实例不再使用旧 Token 后再吊销。
  每个输入字符以星号显示，配置摘要使用固定掩码。DNS-01 期间取消时，向导会在后端的既有时限内等待挑战清理，随后退出，不激活证书。
- RFC2136 使用受保护的 DNSUPDATE_NAMESERVER、DNSUPDATE_TSIG_KEY 和 DNSUPDATE_TSIG_SECRET 文件。默认使用 HMAC-SHA256，支持 SHA384 和 SHA512。适配器只添加和清除本次挑战的 TXT 值。挑战名称应直接指向授权区域，避免使用 CNAME。
- HTTP-01 需要域名指向本机，且公网 TCP 80 已准入。受限网络可改用 DNS-01。也可以导入外部签发的完整 PEM 证书链和匹配私钥。
- 阅读向导显示的 CA 条款再同意。预演证书与当前服务分开保存。外部 PEM 仍由原签发方续期，续期后使用 cert import 更新。
- 确认启用命名 systemd 用户服务后，可为受管生产 ACME 证书启用对应的续期定时器。用 service status、cert status 和 doctor 查看。重启后的运行取决于主机的用户管理器和 linger 策略。

Hub 可以先运行 HTTPS，再生成受保护的 Outpost 邀请。双方核对配对码并批准后，创建用户、设备和有明确作用域的订阅。将受保护文件中的订阅 URL 导入带兼容 Mihomo 核心的 FLClash。

Profile 和 Dotfiles 是可选项。CLI 参数优先，默认配置和状态使用 XDG 路径并区分产品和实例。升级前保留经过校验的旧归档及配置备份。受管二进制可用 update --rollback 回退，回退前检查状态格式。无法确认状态新旧时，用新实例重新配对。命令和手动配置示例见[完整安装指南](install.md)。
