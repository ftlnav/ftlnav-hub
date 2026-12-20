# FTL Nav Hub

[简体中文](README.zh-CN.md)

Hub is the Rust and SQLite service for users, logical devices, scoped subscriptions and Mihomo routing policy. It manages its own instance through the local CLI and publishes its subscriptions and federation API over HTTPS. It runs independently of Console and does not carry client proxy traffic.

## Quick start

Public downloads are not open. Build the Linux x86_64 archive from source or obtain an authenticated copy and its digest. Follow the [installation guide](docs/install.md), then run `ftlnav-hub init`. Set an HTTPS origin, certificate and default routing policy. Hub can serve HTTPS before pairing any Outpost. Use a protected invitation file to pair an Outpost, then create a logical device and its subscription.

Run `ftlnav-hub sub list` in a terminal to inspect deadlines separately from account status and authorization leases. Existing scripts can continue using `--json`. The optional Console reads a restricted [Local Admin v1 snapshot](https://github.com/ftlnav/ftlnav-spec/blob/main/api/local-admin-v1.md) through the owner’s Unix socket. Keep that socket private.

## Design

- [Product design overview](docs/design.md)
- [Linux x86_64 installation and operations](docs/install.md)
- [Shared federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

Start with `ftlnav-hub connect` (quick existing-device delivery or new-device onboarding), `ftlnav-hub sub qr` (terminal QR / PNG), or `ftlnav-hub onboard`. Both `digest-only` (default for upgraded instances) and optional `managed` (auto per-instance AES-256-GCM vault with lossless `sub import`) custody modes are supported. See [device onboarding and routing](docs/install.md#device-onboarding-and-routing) for delivery, subscription editing and rule rollback.

## License

[Apache-2.0](LICENSE).
