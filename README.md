# FTL Nav Hub

[简体中文](README.zh-CN.md)

Hub is the Rust and SQLite service for users, logical devices, scoped subscriptions and Mihomo routing policy. It manages its own instance through the local CLI and publishes its subscriptions and federation API over HTTPS. It runs independently of Console and does not carry client proxy traffic.

## Quick start

Install the verified Linux x86_64 candidate and run `ftlnav-hub init`. Set an HTTPS origin, certificate and default routing policy. Hub can serve HTTPS before pairing any Outpost. Use a protected invitation file to pair an Outpost, then create a logical device and its subscription.

## Design

- [Product design overview](docs/design.md)
- [Linux x86_64 installation and operations](docs/install.md)
- [Shared federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## License

[Apache-2.0](LICENSE).
