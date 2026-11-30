# Deploying the hardened RustDesk fork (Debian/Ubuntu host)

This guide covers installing and operating the fork as an **unattended remote-access
host** on a Debian/Ubuntu machine. It reflects the fork's hardened, direct-IP-only
model — there is **no rendezvous server, no relay, no UDP, and no auto-update**. A
viewer dials the host's IP directly and authenticates with a **balanced CPace PAKE**
over a sealed two-key channel — the shared permanent password is the **sole**
authenticator. There is no host-key/fingerprint to pin: the mutual PAKE defeats an
active MITM by construction (a party that does not know the password cannot key), so
nothing per-box needs to be verified out-of-band.

The steps below were validated by installing the built `.deb` in a clean
`ubuntu:22.04` container (clean install, binary + systemd unit placement), and the
runtime behaviour by `scripts/smoke-server.sh` (one v4 TCP listener on 21118, zero
UDP, fail-closed startup).

Related: [`TRANSPORT-SECURITY.md`](./TRANSPORT-SECURITY.md) (the wire protocol),
[`SECURITY.md`](./SECURITY.md).

---

## 0. What you are deploying

- **One inbound port:** TCP **21118** (`DIRECT_PORT`). Zero UDP. No other listener.
- **Authentication:** a CPace PAKE keyed by the host's permanent password. There is
  no anonymous access and no "accept once" prompt — every session is authenticated.
- **Reachable, CPace-gated:** the host binds 21118 on all interfaces and admits any peer
  that completes the CPace handshake — like SSH, there is **no in-app source allow-list**.
  To restrict by source IP, do it at the **firewall** (§3), where the kernel sheds the
  packet before it ever reaches RustDesk.
- **Fail-closed:** with no password set the host **refuses to listen at all** and logs
  the reason. Misconfiguration cannot silently expose the box.

---

## 1. Install

```sh
sudo apt install ./rustdesk-x86_64.deb
```

`apt` resolves the GUI/runtime dependencies. The package's `postinst` (on a systemd
host) automatically:

- symlinks `/usr/bin/rustdesk -> /usr/share/rustdesk/rustdesk`,
- installs `/usr/lib/systemd/system/rustdesk.service` (`ExecStart=/usr/bin/rustdesk --service`),
- runs `systemctl daemon-reload`, `enable`, and `start`.

So the service is **already running after install** — but, being fail-closed, it will
not listen until you complete step 2.

> Reproducibility: the `.deb` is byte-reproducible (R-B2, `scripts/build-debian.sh`
> double-build). Verify your artifact against `dist/SHA256SUMS-HEAD.txt`.

---

## 2. Configure (mandatory — the host stays fail-closed until the password is set)

### 2a. Set the host password (the CPace credential)

```sh
sudo rustdesk --password '<a-strong-password>'
```

This is the shared secret a viewer must know. It is stored only as a salted
password-equivalent, never in cleartext. Without it the service logs
*"no permanent password is set — refusing to listen"* and does not bind.

### 2b. Apply

```sh
sudo systemctl restart rustdesk
```

After the restart the service re-evaluates its config, passes the fail-closed checks,
and begins listening on TCP 21118.

---

## 3. Firewall

Open **only** TCP 21118 (zero UDP). This is the layer where you scope by source IP, if
you want to — the same place you'd scope SSH:

- **Reach-from-anywhere — the sovereign direct-IP box:** open 21118 to the internet — CPace is
  the authentication gate, the same exposure as a public password-SSH on `:22`.
  ```sh
  sudo ufw allow 21118/tcp
  ```
- **Scope to a known network:** restrict the port to the viewer's CIDR, so non-allowlisted
  IPs are dropped in the kernel before they reach RustDesk (defense-in-depth, never a substitute for CPace).
  ```sh
  sudo ufw allow from <viewer-CIDR> to any port 21118 proto tcp
  ```

No UDP rule is needed.

---

## 4. Connect (viewer)

Enter `<host-ip>:21118` as the destination (a bare numeric ID is rejected — this is a
direct-IP build), supply the password from step 2a, and connect. The session runs over
the CPace-keyed, per-direction-keyed, AEAD-sealed channel.

---

## 4a. Key-based login (SSH-style, optional)

Instead of (or alongside) the password, a viewer can authenticate with an Ed25519 key, like SSH.

1. On the **viewer**, create its key and print the public line:
   ```sh
   rustdesk --keygen        # creates <config dir>/id_ed25519 (0600); prints "ssh-ed25519 AAAA… host"
   rustdesk --pubkey        # prints it again later
   ```
2. On the **host**, append that line to `authorized_keys` in the config dir of the user running
   `--server` (on Linux `~/.config/rustdesk/authorized_keys`). One key per line, OpenSSH
   `ssh-ed25519` format; `#` comments allowed. The host creates its own `host_ed25519` key on first use;
   `rustdesk --host-pubkey` prints it.
3. Connect as usual. The viewer tries its key first; if the host does not authorize it, it falls back
   to the password prompt.

The viewer pins the host's key in `known_hosts` on the first connect (trust on first use). If that host
later presents a different key, the connection is refused with a **HOST KEY MISMATCH** error; delete the
host's line from `known_hosts` only if you know the host was reinstalled.

With at least one authorized key the host listens even with no password set, making it **key-only**.
A rejected key counts toward the same per-source rate limit as a wrong password.

Protocol: the viewer sends its identity key and an ephemeral X25519 key, and the host replies with its
own. Each side signs the full transcript with its Ed25519 key. The session keys are derived from the
ephemeral exchange plus the transcript, so the connection has forward secrecy.

## 5. Harden the host itself

The fork's own surface is minimal (one authenticated TCP port, fail-closed). On a
real internet-facing/DMZ box the **larger residual exposure is the host OS**, not
RustDesk — in particular password-based SSH on port 22:

- Use key-only SSH (`PasswordAuthentication no`), and/or restrict `:22` to admin IPs.
- Run `fail2ban`.
- Keep the OS patched.

---

## 6. Verify the deployment

```sh
# exactly one v4 TCP listener on 21118, zero UDP:
sudo ss -ltnup | grep -E ':21118|:.*udp' || true

# service healthy:
systemctl status rustdesk --no-pager

# the box's own pre-ship assurance (run from the source tree, in Docker):
bash scripts/verify.sh         # KATs + handshake + two-key cipher + compile + R-A6 gates
bash scripts/smoke-server.sh   # runtime: one-TCP/zero-UDP, fail-closed, no-plaintext wire
```

A correctly-deployed host shows a single `0.0.0.0:21118` TCP LISTEN line and no UDP.

---

## Operational notes

- **Updates:** the fork has no auto-updater (by design). Deploy a new `.deb` with
  `apt install ./rustdesk-<ver>.deb`; the `postinst` reloads the service.
- **Stop/disable:** `sudo systemctl disable --now rustdesk`. The `prerm` stops/disables
  the unit on package removal.
- **Logs:** `journalctl -u rustdesk`. The fail-closed refusals (no password /
  managed-override) are logged at error level with their R-ID.
- **Do not clone/migrate the box to different hardware:** the permanent-password credential is
  encrypted at rest under the machine's UUID, so a disk clone / VM migration / hardware swap makes it
  unreadable and the host fail-closes (refuses to listen) until you re-run `sudo rustdesk --password ...`
  on the new hardware. This is intentional — the at-rest credential is bound to the box.
- **Android/Windows clients** connect to the same `<host-ip>:21118` with the same
  password (no fingerprint to pin).
