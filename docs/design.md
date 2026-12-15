# Hub design overview

The Rust service owns users, logical devices, subscriptions and routing policy. The local command interface uses an OS-protected socket. The HTTPS listener serves the RFC 6750 bearer-protected pair interface and subscription capabilities with separate scopes.

## Responsibilities

- Own the subscriptions, accounts, devices, and policies for a single Hub instance.
- Track grants issued by one or more independently managed Outposts and use the permitted resources in subscriptions.
- Keep authoritative Hub data in SQLite. Future management tools use the Hub service interface.

## Development entry point

Hub stores only digests of pairing, invitation and subscription tokens. It publishes credentials only after the owning Outpost has acknowledged the current authorization and applied its generation. URL rotation stops old downloads. Proxy credential rotation and revocation have separate data-plane results.

Use one private state directory per instance. The rule cache activates a verified version atomically and retains the last known good data on refresh failure. Rules are distributed only to a subscription that declares them. For pairing and installation details, see the [Linux guide](install.md) and [federation contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md).

[Public architecture draft](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/architecture.md).
