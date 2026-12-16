# Install FTL Nav Hub on Linux

FTL Nav Hub targets GNU/Linux x86_64. It serves Hub HTTPS and maintains its own users, logical devices, policies and federation state. Use an unprivileged service account and a separate private state directory for each instance. Keep the operating system's CA certificates and OpenSSL CLI available for TLS verification. Hub can start before any Outpost is paired.

## Verify and install

Download the candidate archive and matching `.sha256` file from the same release or trusted build artifacts. Start in the download directory and substitute the actual filename.

```sh
archive='ftlnav-hub-linux-x86_64-REPLACE_WITH_COMMIT.tar.gz'
sha256sum --check --strict "$archive.sha256"
mkdir -m 0700 hub-extract
tar -xzf "$archive" -C hub-extract
candidate="hub-extract/${archive%.tar.gz}"
cat "$candidate/BUILD-INFO.txt"
"$candidate/ftlnav-hub" --version
install -D -m 0755 "$candidate/ftlnav-hub" "$HOME/.local/bin/ftlnav-hub"
```

Use `"$HOME/.local/bin/ftlnav-hub"` if `ftlnav-hub` is outside your `PATH`. Keep the previous archive and checksum if you are replacing an existing candidate.

To build a source archive, use a clean Git checkout, Rust 1.100.1 with the GNU/Linux x86_64 host toolchain, a C compiler and GNU linker, GNU tar, and gzip.

```sh
bash packaging/package.sh ../hub-artifacts
```

The archive name and BUILD-INFO record the checked-out source commit. Use the accompanying SHA-256 to verify the artifact's bytes. The archive normalizes file timestamps and ownership. Byte-for-byte rebuilds also depend on the host linker and native build inputs.

## Guided setup

Secret inputs display a star for each entered character. The configuration review reports a fixed mask. If you cancel during DNS-01, the wizard waits for the backend to finish challenge cleanup within its configured deadline before closing. A cancelled operation does not activate the certificate.

On the first interactive run, choose English or Simplified Chinese. Both products share the language preference in `$XDG_CONFIG_HOME/ftlnav/preferences.toml` (normally `~/.config/ftlnav/preferences.toml`). Run `ftlnav-hub language zh-CN` to change it, or use `--lang en-US` for one invocation. `FTLNAV_LANG` also overrides the saved preference. For a slow SSH connection, add `--no-animation`; when output is redirected or `--json` is used, the CLI uses static output.

To review configuration without provisioning, run `ftlnav-hub --instance NAME config inspect` or add `--json` for machine-readable sources. Shared defaults are loaded first. When supplied, `--profile FILE` replaces the automatically selected instance profile. CLI values take precedence, and the interactive wizard allows edits before applying. A chezmoi-managed profile uses the same optional files and requires the same authorization prompts.

From an interactive terminal, run ftlnav-hub init after installing the verified archive. Choose a named instance, enter its local listener and public address, and review the plan before provisioning. Run init again with the same name for service and certificate operations.

For Cloudflare DNS-01, enter a token with Zone Read and DNS Edit scoped to the corresponding zone. The wizard hides the input, verifies read access, and stores the token with private permissions. DNS Edit is exercised during the authorized challenge. Native cert rotate-credential updates a saved token. Revoke the previous token after its other consumers have moved.

For RFC2136 use the DNSUPDATE_NAMESERVER, DNSUPDATE_TSIG_KEY and DNSUPDATE_TSIG_SECRET private file bindings. DNSUPDATE_TSIG_ALGORITHM defaults to hmac-sha256. DNSUPDATE_ZONES can name the authorized zones. The adapter inserts and removes only the challenge TXT value. Use a direct update name without a CNAME. HTTP-01 needs a domain pointed at this server and authorized public inbound TCP port 80. DNS-01 works when port 80 is unavailable. Import external PEM when another system manages certificates or when using a manual DNS challenge. Re-import after external renewal.

Read the displayed CA subscriber agreement before confirming ACME. Staging certificates are stored separately from active certificates. Approving a named systemd user service also schedules managed renewal checks when the service starts. Unattended boot depends on the host's user manager and linger settings.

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
state="$HOME/.local/share/ftlnav-hub/home"
ftlnav-hub --data-dir "$state" init --name Home \
  --bind 127.0.0.1:8443 --origin https://hub.example.test:8443 \
  --tls-cert "$HOME/pki/hub-fullchain.pem" \
  --tls-key "$HOME/pki/hub-key.pem" \
  --yes
ftlnav-hub --data-dir "$state" serve
```

Run local management from a second terminal under the same operating-system user.

```sh
state="$HOME/.local/share/ftlnav-hub/home"
ftlnav-hub --data-dir "$state" status --json
```

## Pair an Outpost and create a subscription

Create a restricted invitation file and pass it to the Outpost operator through a trusted channel. The file includes the Hub origin, identity and one-time token. The Outpost operator runs `hub join --invite-file FILE` and selects the locally granted endpoints. Compare the pairing codes from both operators before approving the pending pair. A first-flight Outpost can use a raw token file created with `--legacy-token-file`.

```sh
umask 077
state="$HOME/.local/share/ftlnav-hub/home"
ftlnav-hub --data-dir "$state" outpost invite create --output "$state/outpost-invitation"
ftlnav-hub --data-dir "$state" outpost list
ftlnav-hub --data-dir "$state" outpost approve "$pair_id" --code "$comparison_code"
```

Use the IDs returned by the user and device commands. The requested scope must match an active pair and endpoints granted by that Outpost. Before using a rule-set policy, obtain and validate the applicable rule data. The archive does not contain third-party rule datasets.

```sh
ftlnav-hub --data-dir "$state" rules refresh
ftlnav-hub --data-dir "$state" user add Example
ftlnav-hub --data-dir "$state" user device add "$user_id" Laptop
ftlnav-hub --data-dir "$state" sub create "$device_id" \
  --scope "$pair_id/$endpoint_id" --policy cn-whitelist-v1 \
  --output "$state/laptop-subscription"
ftlnav-hub --data-dir "$state" sub list --json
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

Stop the foreground instance before starting its systemd unit. The service runs without root. For `home`, it reads state from `~/.local/share/ftlnav-hub/home`.

```sh
install -D -m 0644 "$candidate/ftlnav-hub@.service" \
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
