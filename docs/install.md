# Install FTL Nav Hub on Linux

FTL Nav Hub targets GNU/Linux x86_64. It serves Hub HTTPS and maintains its own users, logical devices, policies and federation state. Use an unprivileged service account and a separate private state directory for each instance. Hub can start before any Outpost is paired.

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

## Initialize and serve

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

Create an invitation in a restricted file. Share the invitation and Hub identity with the Outpost operator through a trusted channel. The Outpost operator initiates the pairing and selects locally granted endpoints. Check the comparison code with that operator before approving the pending pair.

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

## Optional systemd user service

Stop the foreground instance before starting its systemd unit. The service runs without root. For `home`, it reads state from `~/.local/share/ftlnav-hub/home`.

```sh
install -D -m 0644 "$candidate/ftlnav-hub@.service" \
  "$HOME/.config/systemd/user/ftlnav-hub@.service"
systemctl --user daemon-reload
systemctl --user enable --now ftlnav-hub@home.service
systemctl --user status ftlnav-hub@home.service
```

## Roll back or uninstall

Stop the selected Hub instance and verify the previous archive before reinstalling its binary and service template. Preserve the current state directory and check storage compatibility before starting an older executable. If freshness cannot be confirmed, use a fresh instance and new pairs, then resynchronize and verify authorization before publication. Old copies of subscription or pairing data can contain credentials that were later revoked.

To decommission an instance, stop it and disable its service.

```sh
systemctl --user disable --now ftlnav-hub@home.service
```

If the shared Hub executable and template have no other instances, remove those files and run `systemctl --user daemon-reload`. Keep state and TLS materials until their retention or removal is separately decided.
