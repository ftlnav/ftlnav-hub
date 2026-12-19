# Linux 安装与原生初始化

## 已核验归档安装与回退

从干净源码提交打包需要 Rust 1.100.1 x86_64 GNU/Linux、C 编译器、GNU 链接器、GNU tar、gzip 和 Python 3.11 或更新版本。运行 `bash packaging/package.sh OUTPUT_DIRECTORY`。包内 BUILD-INFO 记录源码、依赖锁摘要、工具链和 CI run/attempt。

公开下载渠道尚未开放。先从受信渠道取得精确归档、完整 SHA-256 和字节数。归档内提供 `install.py`，公共源码的 `packaging/install.py` 也可使用。需要 Python 3、GNU/Linux x86_64 和普通用户账户。安装器检查结构、摘要、大小、BUILD-INFO、程序版本及许可。已有二进制须显式传入 `--replace`，上一版保留在 `~/.local/bin/.ftlnav-hub.previous`。安装器不初始化实例、不启动服务。

```sh
python3 packaging/install.py --version 0.1.0-rc.7 \
  --archive /path/to/ftlnav-hub-linux-x86_64-COMMIT.tar.gz \
  --sha256 完整64位摘要 --bytes 归档字节数
```

隔离测试可用 `--feed-file /path/to/feed.json` 提供本地清单及绝对归档路径。公开发行后才可使用实际 HTTPS feed。当前门户没有可用的公开归档。`update --rollback` 只退回二进制，保留最新授权及撤销记录。受保护的配置备份和 `backup restore` 会生成新实例身份，必须重新配对。旧数据库可能包含已撤销授权，不可覆盖现行状态。完整灾难恢复需独立验证。回退后分别用有效及已撤销凭据发起新连接核查。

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

### 实例目录与升级

状态默认写到 `~/.local/state/ftlnav-hub/<instance>`。未指定名称时使用 `default`。共享设置为 `~/.config/ftlnav/setup.toml`，命名配置为 `~/.config/ftlnav/profiles/<instance>.toml`，缓存位于 `~/.cache/ftlnav/`。可用绝对路径设置 `XDG_STATE_HOME`、`XDG_CONFIG_HOME` 和 `XDG_CACHE_HOME`。相对值会回落到默认目录。请让用户服务与终端使用相同环境。

先运行 `ftlnav-hub instances --json` 核对目录。旧默认实例可能直接位于状态根目录的 `ftlnav-hub/`，旧具名实例可能在 `~/.local/share/ftlnav-hub/<instance>`。若多处都有同名实例，程序拒绝自动选择。核实身份后，显式传入 `--instance NAME --data-dir /absolute/path`。不要合并、搬迁或重新初始化旧目录。RFC2136 清理中断时，请保留待清理记录，用原服务器和挑战名称重试，勿删除整个 TXT 记录集。

Profile 和 Dotfiles 是可选项。CLI 参数优先，默认配置和状态使用 XDG 路径并区分产品和实例。升级前保留经过校验的旧归档及配置备份。受管二进制可用 update --rollback 回退，回退前检查状态格式。无法确认状态新旧时，用新实例重新配对。命令和手动配置示例见[完整安装指南](install.md)。

## 本机管理 v1 与订阅期限

可选 Console 以同一系统用户身份连接 Hub 的本机 `admin.sock`，使用 `operation=local_snapshot`、`version=1`、`product=hub`、从 `status --json` 读出的 Hub ID，以及受限的分页参数读取用户、设备、订阅、策略、配对和 Grant 状态。公网 HTTPS 没有管理接口。Console 不接收订阅 URL、Token、私钥或任意管理员命令。已有 CLI 的 JSON 字段和类型保持兼容。

无期限订阅在人类交互列表显示“无期限”或 “Never expires”。旧 JSON 的 `expires_at` 保持整数 `9223372036854775807`，本机管理 v1 则给出 `expires_at: null`。有限期使用 UTC 时间，例如 `2030-01-02T03:04:05Z`，状态与 `expired` 标记分开。暂停、撤销和到期有不同语义。底层代理授权租期单独计算和续期，无期限订阅不等于无限代理租期。

## 设备接入与路由

在终端运行 `ftlnav-hub onboard`。查找或新建用户与设备，重名时核对 ID，再选择端点、策略、期限和交付方式。核对预览后确认。“全部”固定当前选择，后续 Grant 不会自动加入。回执的 `capability_file` 是保护文件，`published` 和 `expected` 分别是已发布数和预期数。等到 `publication=ready` 再交付。中断后先检查 `sub list`、私有目录（含隐藏暂存文件）和发布状态，避免重复创建。摘要无法恢复原链接。请复用有效文件，确实遗失时再明确批准为原订阅轮换 URL。残留文件同样保密。

用 `ftlnav-hub sub` 编辑选中订阅、覆盖规则和组，或暂停、恢复、撤销及最终删除。`sub legacy` 保留 UUID 菜单。轮换 URL 使旧刷新链接失效，轮换凭据改变代理访问权。核对同步结果，分别验证新连接和已有流。手动选择用 select，自动组 url-test 和 fallback 需范围内成员及可控 HTTPS 探测地址。

使用本人已有的 0700 目录，不经过符号链接，输出到新的 0600 文件。已有 sub create 和 rotate-url 脚本也需满足此要求，请在升级前检查输出路径。再次导出需提供原有保护链接文件和新路径。

```sh
ftlnav-hub sub export "$ID" --url-file "$DIR/link" --format yaml --output "$DIR/profile.yaml"
ftlnav-hub sub export "$ID" --url-file "$DIR/link" --format qr --output "$DIR/link.png"
```

在 FlClash 通过 URL 添加可刷新的配置，或从文件导入 YAML 快照。快照包含凭据，规则提供器仍可下载数据，整份配置无法自动刷新。PNG 和另行确认后显示的终端二维码都携带可复用的 HTTPS 链接，避免录屏和日志。各平台扫码能力不同，扫码不可用时直接导入 URL 或文件。这种兼容接入不提供原生配对身份。

```sh
ftlnav-hub rules inspect
ftlnav-hub rules browse cn-domain --offset 0 --limit 10
ftlnav-hub rules explain example.org --subscription "$ID"
ftlnav-hub rules stage "$DATA" --manifest "$DIR/manifest.json"
ftlnav-hub rules activate "$CANDIDATE_ID"
ftlnav-hub rules rollback --expected-id "$PREVIOUS_ID"
```

先查当前来源、版本、摘要和计数。解释器按当前已核验数据、覆盖规则顺序及所选策略的规则集和兜底动作判断，不预测运行时 DNS 与探测结果。refresh 保留内建固定版本。自行更新前，先从独立可信渠道核实清单，再用私有文件暂存。清单包含 source（`operator-verified`）、简短 version 和 files 数组，五项各含 set、bytes、sha256。单靠摘要匹配无法证明来源。核对候选 ID 后激活，当前清单是切换提交点。中断后重新检查清单，回退规则前核对前驱 ID。授权通过的规则条件请求可复用未变内容，订阅响应不得进入共享缓存。程序回退使用 `update --rollback` 和兼容的当前状态，禁止回灌旧授权数据库。
