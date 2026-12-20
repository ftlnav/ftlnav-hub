# FTL Nav Hub · 独立订阅与用户管理中心

[English](README.md)

Hub 使用 Rust 与 SQLite 管理用户、逻辑设备、按范围授权的订阅和 Mihomo 路由策略。它通过本地 CLI 管理实例，通过 HTTPS 提供订阅和联邦接口。Hub 独立于 Console 运行，客户端代理流量直连选定节点。

## 设计入口

- [产品设计概述](docs/design.md)
- [Linux x86_64 安装与运维](docs/install.zh-CN.md)
- [联邦 v1 公共契约](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## 快速开始

公开下载尚未开放。请从源码构建 Linux x86_64 归档，或从受信渠道获取归档及摘要。按[安装指南](docs/install.zh-CN.md)核验安装后，运行 `ftlnav-hub init`，填写 HTTPS 源地址、证书和默认路由策略。Hub 可以先独立启动，之后使用私有邀请文件配对 Outpost，再创建设备与订阅。

在终端运行 `ftlnav-hub sub list`，分别查看订阅截止时间、订阅阶段和底层授权租期。已有脚本仍可使用 `--json`。可选的 Console 通过当前账户的 Unix 套接字读取 [Local Admin v1 只读快照](https://github.com/ftlnav/ftlnav-spec/blob/main/api/local-admin-v1.md)。请勿对外开放该套接字。

可从 `ftlnav-hub connect`（快速交付已有设备订阅或接入新设备）、`ftlnav-hub sub qr`（终端或 PNG 二维码）或 `ftlnav-hub onboard` 开始。支持 `digest-only`（既有升级实例默认）与可选 `managed`（自动每实例 AES-256-GCM 保险库及 `sub import` 无损导入）两种托管模式。[设备接入与路由](docs/install.zh-CN.md#设备接入与路由)介绍交付、订阅编辑及规则回退。

## 许可证

[Apache-2.0](LICENSE)。
