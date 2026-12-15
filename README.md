# FTL Nav Hub

[简体中文](README.zh-CN.md)

Hub is the Rust and SQLite service for users, logical devices, scoped subscriptions and Mihomo routing policy. It manages its own instance through the local CLI and publishes its subscriptions and federation API over HTTPS. It runs independently of Console and does not carry client proxy traffic.

## Design

- [Product design overview](docs/design.md)
- [Linux x86_64 installation and operations](docs/install.md)
- [Shared federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## License

[Apache-2.0](LICENSE).
