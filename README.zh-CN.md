# FTL Nav Hub · 独立订阅与用户管理中心

[English](README.md)

Hub 使用 Rust 与 SQLite 管理用户、逻辑设备、按范围授权的订阅和 Mihomo 路由策略。它通过本地 CLI 管理实例，通过 HTTPS 提供订阅和联邦接口。Hub 独立于 Console 运行，客户端代理流量直连选定节点。

## 设计入口

- [产品设计概述](docs/design.md)
- [Linux x86_64 安装与运维](docs/install.md)
- [联邦 v1 公共契约](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## 许可证

[Apache-2.0](LICENSE)。
