# Hub design overview

Go and SQLite. The planned Hub runs headlessly with CLI and TUI tools and a service interface. It manages subscriptions, accounts, devices, policies, and grants for proxy resources. Its operation is independent of Console.

## Responsibilities

- Own the subscriptions, accounts, devices, and policies for a single Hub instance.
- Track grants issued by one or more independently managed Outposts and use the permitted resources in subscriptions.
- Keep authoritative Hub data in SQLite. Future management tools use the Hub service interface.

## Development entry point

Start with the domain model and persistence boundaries in this repository. Use the public Spec architecture draft for federation vocabulary and contract discussions.

[Public architecture draft](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/architecture.md).
