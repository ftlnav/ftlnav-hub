# Install FTL Nav Hub on Linux

FTL Nav Hub targets GNU/Linux x86_64. It serves Hub HTTPS and maintains its own users, logical devices, policies and federation state. Use an unprivileged service account and a separate private state directory for each instance. Keep the operating system's CA certificates and OpenSSL CLI available for TLS verification. Hub can start before any Outpost is paired.

## Verified archive installer

The public download channel is not open. Obtain the exact archive, full SHA-256 and byte count from a trusted handoff. The package contains `install.py`. Python 3, GNU/Linux x86_64 and an unprivileged account are required. The installer verifies the archive structure, digest, size, BUILD-INFO, executable version and license. An existing binary requires `--replace`, which retains the previous executable in `~/.local/bin/.ftlnav-hub.previous`. It does not initialize an instance or start a service.

```sh
python3 packaging/install.py --version 0.1.0-rc.7 \
  --archive /path/to/ftlnav-hub-linux-x86_64-COMMIT.tar.gz \
  --sha256 FULL_64_HEX_DIGEST --bytes ARCHIVE_SIZE
```

The local test feed uses `--feed-file /path/to/feed.json` with an absolute `archive_path` and exact product, version, target, digest and size. An HTTPS feed is usable only after a reviewed feed is actually published. The public site currently serves no feed or archive. SHA-256 and a same-host feed alone do not establish publisher identity.

To build from a clean source commit, install Rust 1.100.1 for x86_64 GNU/Linux, a C compiler, GNU linker, GNU tar, gzip and Python 3.11 or newer. Run `bash packaging/package.sh OUTPUT_DIRECTORY`. BUILD-INFO records the exact source, lockfile digest, pinned Git dependencies, toolchain and CI run/attempt. The package contains third-party license texts and inventory.

## Backup and rollback boundaries

`update --rollback` restores the previous executable while preserving current instance state and recent authorization revocations. Check the version, identity, certificate and Grant state. Verify valid and revoked credentials with new connections. A protected configuration backup and `backup restore` create a new instance identity and require fresh pairing. An old database snapshot may restore revoked access and must not overwrite current authorization state. Full disaster recovery requires separate qualification.

## Local Admin v1 and subscription dates

The optional Console reads this Hub through its local `admin.sock` as the same operating-system user. The versioned request uses `operation: local_snapshot`, `version: 1`, `product: hub`, the Hub ID read from `status --json`, and bounded `offset` and `limit` fields. It returns instance health, users, devices, subscription status, policy, pair and Grant summaries, and observations. The socket is local and has no public HTTPS management route. The Console has no subscription URL, token, private key or general admin command channel. Existing CLI and machine JSON responses retain their fields and types.

For a subscription with no deadline, the interactive list displays “Never expires” or “无期限”. The legacy JSON `expires_at` remains the integer `9223372036854775807`. Local Admin v1 reports `expires_at: null`. A finite v1 deadline uses a UTC timestamp, for example `2030-01-02T03:04:05Z`, with a separate phase and `expired` flag. A suspended or revoked subscription remains distinguishable from a deadline that has passed. A proxy authorization lease has its own shorter deadline and must still be renewed. A subscription with no deadline does not grant an unlimited proxy lease.

## Guided setup

Secret inputs display a star for each entered character. The configuration review reports a fixed mask. If you cancel during DNS-01, the wizard waits for the backend to finish challenge cleanup within its configured deadline before closing. A cancelled operation does not activate the certificate.

On the first interactive run, choose English or Simplified Chinese. Both products share the language preference in `$XDG_CONFIG_HOME/ftlnav/preferences.toml` (normally `~/.config/ftlnav/preferences.toml`). Run `ftlnav-hub language zh-CN` to change it, or use `--lang en-US` for one invocation. `FTLNAV_LANG` also overrides the saved preference. For a slow SSH connection, add `--no-animation`; when output is redirected or `--json` is used, the CLI uses static output.

To review configuration without provisioning, run `ftlnav-hub --instance NAME config inspect` or add `--json` for machine-readable sources. Shared defaults are loaded first. When supplied, `--profile FILE` replaces the automatically selected instance profile. CLI values take precedence, and the interactive wizard allows edits before applying. A chezmoi-managed profile uses the same optional files and requires the same authorization prompts.

From an interactive terminal, run ftlnav-hub init after installing the verified archive. Choose a named instance, enter its local listener and public address, and review the plan before provisioning. Run init again with the same name for service and certificate operations.

For Cloudflare DNS-01, enter a token with Zone Read and DNS Edit scoped to the corresponding zone. The wizard hides the input, verifies read access, and stores the token with private permissions. DNS Edit is exercised during the authorized challenge. Native cert rotate-credential updates a saved token. Revoke the previous token after its other consumers have moved.

For RFC2136 use the DNSUPDATE_NAMESERVER, DNSUPDATE_TSIG_KEY and DNSUPDATE_TSIG_SECRET private file bindings. DNSUPDATE_TSIG_ALGORITHM defaults to hmac-sha256. DNSUPDATE_ZONES can name the authorized zones. The adapter inserts and removes only the challenge TXT value. Use a direct update name without a CNAME. HTTP-01 needs a domain pointed at this server and authorized public inbound TCP port 80. DNS-01 works when port 80 is unavailable. Import external PEM when another system manages certificates or when using a manual DNS challenge. Re-import after external renewal.

Read the displayed CA subscriber agreement before confirming ACME. Staging certificates are stored separately from active certificates. Approving a named systemd user service also schedules managed renewal checks when the service starts. Unattended boot depends on the host's user manager and linger settings.

### Resolve the instance before upgrading

Run `ftlnav-hub instances --json` first. An unnamed instance uses `default`. The legacy default may have its identity directly under `$XDG_STATE_HOME/ftlnav-hub/`. Older named instances may use `~/.local/share/ftlnav-hub/<instance>`. If multiple locations contain the same instance, automatic selection fails. Check the identity and specify `--instance NAME --data-dir /absolute/path`. No state moves or merges automatically. Never initialize over an old identity.

Use absolute `XDG_STATE_HOME`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` or leave them unset. Relative values fall back to `~/.local/state`, `~/.config` and `~/.cache` respectively. The shared cache is under `ftlnav/` in the cache root. Keep the user manager and shell environments consistent. Shell examples assume unset or absolute XDG values. After interrupted RFC2136 cleanup keep the pending record and retry with the original server and challenge name.

## Initialize and serve

`ftlnav-hub --instance home init` opens guided setup. `--instance` selects a named instance. `--data-dir` selects an existing directory explicitly. `instances --json` lists discovered instances. The default named state path is `~/.local/state/ftlnav-hub/home`.

TOML defaults under `~/.config/ftlnav/setup.toml` and overrides in `~/.config/ftlnav/profiles/home.toml` are optional. The CLI overrides profile values. XDG environment variables and `--profile` support other locations.

```toml
[hub.init]
name = "Home"
bind = "127.0.0.1:28444"
origin = "https://hub.example.test:28444"
default_policy = "cn-whitelist-v1"
```

A managed certificate can be imported or obtained with the same Lego-backed DNS-01 or HTTP-01 configuration as Outpost. Use a private DNS token file on the authorized zone, or an existing public HTTP-01 listener. Importing assigns renewal to the external issuer. Run `cert import` again after the issuer renews the certificate. An existing FTL Nav renewal timer skips the imported pair until you run `cert issue`.

```sh
ftlnav-hub --instance home cert import --host hub.example.test \
  --certificate /path/to/fullchain.pem --key /path/to/privkey.pem
ftlnav-hub --instance home init --yes --install-service --refresh-rules
ftlnav-hub --instance home service status --json
```

See [shared TLS configuration](https://github.com/ftlnav/ftlnav-spec/tree/main/ops#certificate-backend) for profiles and staging. `cert schedule` installs the selected Hub's user timer after successful ACME issuance and managed service installation. A user manager with linger may be needed for unattended boot on your host.

Use a certificate valid for the hostname in the advertised HTTPS origin. Provide the full certificate chain and matching private key. A private CA must be trusted by Outpost and clients that use Hub. Give Hub the explicit CA file with `--tls-ca` where needed for validation. Keep certificate issuance and renewal with the original certificate management service.

The example binds to loopback. Substitute your own reachable origin and listening address, or arrange forwarding through a trusted HTTPS reverse proxy. Ensure the reverse proxy protects subscription capabilities and machine credentials by omitting request paths with tokens and authorization headers from logs.

```sh
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-hub/home"
ftlnav-hub --instance home --data-dir "$state" init --name Home \
  --bind 127.0.0.1:8443 --origin https://hub.example.test:8443 \
  --tls-cert "$HOME/pki/hub-fullchain.pem" \
  --tls-key "$HOME/pki/hub-key.pem" \
  --yes
ftlnav-hub --instance home --data-dir "$state" serve
```

Run local management from a second terminal under the same operating-system user.

```sh
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-hub/home"
ftlnav-hub --instance home --data-dir "$state" status --json
```

## Pair an Outpost and create a subscription

Create a restricted invitation file and pass it to the Outpost operator through a trusted channel. The file includes the Hub origin, identity and one-time token. The Outpost operator runs `hub join --invite-file FILE` and selects the locally granted endpoints. Compare the pairing codes from both operators before approving the pending pair. A first-flight Outpost can use a raw token file created with `--legacy-token-file`.

```sh
umask 077
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-hub/home"
ftlnav-hub --instance home --data-dir "$state" outpost invite create --output "$state/outpost-invitation"
ftlnav-hub --instance home --data-dir "$state" outpost list
ftlnav-hub --instance home --data-dir "$state" outpost approve "$pair_id" --code "$comparison_code"
```

Use the IDs returned by the user and device commands. The requested scope must match an active pair and endpoints granted by that Outpost. Before using a rule-set policy, obtain and validate the applicable rule data. The archive does not contain third-party rule datasets.

```sh
ftlnav-hub --instance home --data-dir "$state" rules refresh
ftlnav-hub --instance home --data-dir "$state" user add Example
ftlnav-hub --instance home --data-dir "$state" user device add "$user_id" Laptop
ftlnav-hub --instance home --data-dir "$state" sub create "$device_id" \
  --scope "$pair_id/$endpoint_id" --policy cn-whitelist-v1 \
  --output "$state/laptop-subscription"
ftlnav-hub --instance home --data-dir "$state" sub list --json
```

For an offline import, use `rules import DIR` with the expected validated files and their manifest. Confirm the subscription has applied credentials before testing in an isolated FLClash or Mihomo profile. Import the URL from the restricted output file and use rule mode. Keep subscription URLs private and separately confirm data-plane denial after revocation, since clients may keep a previously downloaded configuration.

The first-flight REALITY profile enables the `support-x25519mlkem768` key share in Mihomo. The tested upstream pairing is [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) and [Xray v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9). A FLClash build needs a compatible embedded core. Verify the client build and the target's TLS before adopting it.

## Manage account access and client groups

`policy set-default cn-whitelist-v1` sets the routing default for new subscriptions. Edit a subscription's policy and overrides with `sub edit`. Options include the mainland China whitelist, GFW blacklist, default proxy and default direct.

```sh
ftlnav-hub --instance home sub edit "$sub_id" \
  --group 'Manual=select' --group 'Fast=url-test' --group 'Backup=fallback'
```

Automatic groups use the controlled HTTPS URL configured with `--fallback-probe`. To restrict a group, append `@PAIR_ID/ENDPOINT_ID` and use `+` between scopes. Select one of these groups under `PROXY` in the client. A group receives only nodes granted to its subscription.

`user disable` or `user device disable` stops profile downloads and requests proxy suspension. Permanent device revocation prevents re-enabling that device. Repeat a requested deletion when its previous response reports pending remote revocation. Existing streams are tracked separately from new authentication.

## Optional systemd user service

Stop the foreground instance before starting its systemd unit. Run this example from the public Hub source checkout, which contains the unit template under `packaging/`. The service runs without root. For `home`, it reads state from `~/.local/state/ftlnav-hub/home`.

```sh
install -D -m 0644 "packaging/ftlnav-hub@.service" \
  "$HOME/.config/systemd/user/ftlnav-hub@.service"
systemctl --user daemon-reload
systemctl --user enable --now ftlnav-hub@home.service
systemctl --user status ftlnav-hub@home.service
```

## Recover, update or remove one instance

Use `service install --enable --start`, `service stop` and `service restart` for managed instances. Always use the same instance name and state directory.

```sh
ftlnav-hub --instance home backup create --output "$HOME/hub-backup.json"
ftlnav-hub --instance recovered backup restore --input "$HOME/hub-backup.json"
ftlnav-hub --instance home update --archive "$candidate_archive" --sha256 "$trusted_sha"
ftlnav-hub --instance home update --rollback
ftlnav-hub --instance home uninstall --yes
```

Protect the backup as private data. It contains settings and local user/device metadata. Restore to fresh storage with available listeners and certificate paths. Users, devices and the Hub get new identities. Create fresh grants and subscriptions to restore access. This recovery path does not reintroduce old pair tokens, subscription URLs or proxy credentials.

## Manual rollback or uninstall

Stop the selected Hub instance and verify the previous archive before reinstalling its binary and service template. Preserve the current state directory and check storage compatibility before starting an older executable. If freshness cannot be confirmed, use a fresh instance and new pairs, then resynchronize and verify authorization before publication. Old copies of subscription or pairing data can contain credentials that were later revoked.

To decommission an instance, stop it and disable its service.

```sh
systemctl --user disable --now ftlnav-hub@home.service
```

If the shared Hub executable and template have no other instances, remove those files and run `systemctl --user daemon-reload`. Keep state and TLS materials until their retention or removal is separately decided.

## Device onboarding and routing

Run `ftlnav-hub onboard` in a terminal. Select or create a user and device, check the IDs for similar names, then choose endpoints, policy, expiry and delivery. Review the whole plan before confirming. “All” fixes today's list. Future grants do not extend it. Check `published` against `expected` and wait for `publication=ready` before handing off. If interrupted, inspect `sub list`, the private directory (including hidden staging files) and publication status before retrying. A missing link cannot be recovered from its digest. Reuse a valid file or explicitly approve URL rotation on the existing subscription. Treat orphan files as secrets.

Use `ftlnav-hub sub` to edit the selected subscription, overrides and groups or to pause, resume, revoke and finally delete. `sub legacy` opens the UUID menu. URL rotation invalidates refresh links. Credential rotation changes proxy access. Check synchronization and test fresh connections separately from existing streams. Use select for manual choice. Automatic url-test and fallback groups require a controlled HTTPS probe and scoped members.

Choose a new file in your own existing 0700 directory without symlinks. This directory requirement also applies to existing sub create and rotate-url scripts. Check their output paths before upgrading. Keep all outputs private (0600). For a second export, supply the original protected URL file and a new destination.

```sh
ftlnav-hub sub export "$ID" --url-file "$DIR/link" --format yaml --output "$DIR/profile.yaml"
ftlnav-hub sub export "$ID" --url-file "$DIR/link" --format qr --output "$DIR/link.png"
```

In FlClash, add a profile by URL for refresh or import the YAML file as a snapshot. It includes credentials and may fetch rule providers, but it cannot refresh the full subscription. The PNG and confirmed terminal QR encode the same reusable HTTPS link. Keep them off shared screens and logs. If the client lacks a working scanner, use URL or file import. Scanner availability varies by platform. This flow gives no native pairing identity.

```sh
ftlnav-hub rules inspect
ftlnav-hub rules browse cn-domain --offset 0 --limit 10
ftlnav-hub rules explain example.org --subscription "$ID"
ftlnav-hub rules stage "$DATA" --manifest "$DIR/manifest.json"
ftlnav-hub rules activate "$CANDIDATE_ID"
ftlnav-hub rules rollback --expected-id "$PREVIOUS_ID"
```

Inspect the active source, versions, hashes and counts first. Explanation uses current verified data, ordered overrides and the policy's sets and final action. It cannot predict runtime DNS or probe results. Refresh retains the built-in pin. For an operator update, independently authenticate the manifest before staging it as a private file. Use source `operator-verified`, a short version label and a files array of exactly five objects with set, bytes and sha256. A matching digest alone cannot authenticate the source. Inspect the staged ID before activation. The current manifest commits the switch. After interruption, inspect it again and recheck the previous ID before rule rollback. Authorized conditional rule requests can reuse unchanged bytes. Keep subscription responses out of shared caches. Executable rollback uses `update --rollback` with compatible current state. Never restore an older authorization database.
