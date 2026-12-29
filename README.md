<p align="center">
  <img src="branding/repo-banner.png" alt="BIBA:// — a self-hosted tunnel, with the monochrome wordmark and app icon" width="924">
</p>

<p align="center">
  <strong>BibaVPN for desktop and Android</strong><br>
  Connect to your VPS over TLS and WebSocket, directly or via <code>biba://mash</code>.
</p>

<p align="center">
  <a href="#download">Download</a> &nbsp;·&nbsp;
  <a href="#self-host-on-a-vps">Self-host</a> &nbsp;·&nbsp;
  <a href="PROTOCOL.md">Protocol</a>
</p>

## Download

| Platform | Download |
| :--- | :--- |
| Android | [Debug APK](https://github.com/Eljaja/BibaVPN/releases/latest/download/BibaVPN-android-debug.apk) · Sideload |
| Windows x64 | [ZIP](https://github.com/Eljaja/BibaVPN/releases/latest/download/BibaVPN-windows-x64.zip) · Extract before launch |
| macOS | [DMG](https://github.com/Eljaja/BibaVPN/releases/latest/download/BibaVPN-macos-aarch64.dmg) · Apple Silicon |
| Linux x86_64 | [AppImage or .deb](https://github.com/Eljaja/BibaVPN/releases/latest) |

## Quick start

You need a `biba://` invitation and its password. Get them from your server administrator or [set up your own VPS](#self-host-on-a-vps).

1. Open **Settings** and paste the invitation into **Biba key**.
2. Enter the **Key password**, select **Apply key**, then **Save**.
3. Select **Connect**. On Android, approve the VPN permission when prompted.

On desktop, BibaVPN sets the system proxy. Apps that ignore it can use the local SOCKS5 or HTTP proxy directly. On Android, the VPN runs in the background and reconnects when you switch networks.

## Self-host on a VPS

Start with a Linux VPS, Git, OpenSSL and Docker with the Compose plugin. Allow inbound **TCP 8443** and run the commands below with Docker access.

> [!WARNING]
> Each run of `start.sh` replaces the server credentials. Keep `.biba-start.env` private. To restart an existing server, use `docker restart` with its container name.

```bash
git clone https://github.com/Eljaja/BibaVPN.git
cd BibaVPN
bash start.sh
```

The script pulls the [server image](https://hub.docker.com/r/eljaja/bibavpn-server), starts the container and prints an encrypted invitation and its password. Share them through separate channels, then follow the [connection steps](#quick-start).

<details>
<summary><strong>Custom domain, NAT or multiple public IPs</strong></summary>

By default, `start.sh` uses `ip` from iproute2 and Python 3 to find a single public address. If it cannot pick one, it stops before generating credentials.

For a domain, NAT or a different public port, replace the last command above with this one, using your reachable address.

```bash
BIBA_INVITE_PUBLIC=vpn.example.com:8443 bash start.sh
```

Use `[IPv6]:port` for IPv6. This setting changes the address in the invitation. If you use port forwarding, map the public port to TCP 8443 on the VPS.

</details>

<details>
<summary><strong>Optional Yggdrasil mesh</strong></summary>

To reach the same server through Yggdrasil, use the mesh option on the first run.

```bash
bash start.sh --mesh
```

Import the resulting invitation and enable **biba://mash** on the connection screen. This setting applies to the selected profile. If the mesh route fails, the client stays off the server’s public address. Public peers can see metadata for their direct connections.

**Choosing a peer.** On desktop and Android, select **swap-peer** while connected. The client tests peers one at a time by downloading up to 8 MiB per measurement from `speed.cloudflare.com` through the authenticated tunnel. A scan can take 110 seconds. Disconnect to cancel it.

The client retries a failed measurement of the current route once. If both attempts fail, it keeps that route. A peer must be at least 15% faster to replace it. The VPN exit stays the same. With TCP multiplexing, the client keeps the tested session and opens the remaining `ws_parallel` connections in the background. Existing connections have 15 seconds to finish on the old route. Wait for that interval to end before starting another scan.

On startup, the saved peer gets six seconds to connect, then the regular pool gets up to twelve seconds. Set `BIBA_YB_MESH_PEERS` on the client to supply a comma-separated list of TCP or TLS peer URLs.

For a headless Docker client, enable the same authenticated peer scan periodically with `--auto-peer-swap-interval-secs 1800`. The value is seconds and is clamped to at least 60 seconds. A scan keeps the current route when candidates fail or do not beat it by the existing 15% threshold. The tested session is promoted and old connections drain for up to fifteen seconds. The option is disabled by default.

**Server maintenance**

- Preserve the `yb-mesh-data` Docker volume. Replacing it changes the mesh address and invalidates existing mesh invitations.
- The sidecar shares the server’s network namespace and forwards to TCP 8443 by default. Change the destination with `BIBA_YB_MESH_FORWARD_PORT`. It needs no TUN device or inbound Yggdrasil port.
- `BIBA_YB_MESH=1` enables mesh setup. `--no-mesh` disables it. Override the images with `BIBA_SERVER_IMAGE` and `BIBA_MESH_IMAGE`.
- For separately issued invitations, set `BIBA_YB_MESH_ENDPOINT` to the sidecar’s `[IPv6]:port` when running `bibavpn-server --print-invite-uri` or `bibavpn-mint-invite`. For a self-signed server, pass the certificate PEM path to the latter via `INVITE_PIN_CERT_FILE`.
- The [remote installer](scripts/deploy-secure-bibavpn-docker-remote.sh) builds and transfers the sidecar when mesh is enabled. For the [on-server installer](scripts/install-bibavpn-docker-secure.sh), load the `bibavpn-yb-mesh` image first. Rerunning these installers replaces credentials and certificates.

</details>

<details>
<summary><strong>Upgrades and invitation compatibility</strong></summary>

Upgrade the server first, especially for REALITY, which requires mux connection confirmation. With older v3 servers, the standard client uses a dedicated tunnel for each TCP stream.

New invitations use Argon2id (format v2). Update the client before importing one. Current clients also accept v1 invitations.

</details>

## How it works

The Rust client accepts SOCKS5 and HTTP proxy requests. It multiplexes TCP streams over one to four WebSocket sessions protected by TLS. SOCKS5 UDP traffic uses a separate session. The server opens each destination connection from your VPS.

<details>
<summary><strong>Configuration and transport options</strong></summary>

Match the token, PSK, WebSocket path (default `/ws`) and protocol domain (default `default`) on both ends. The default protocol sends credentials inside the encrypted tunnel.

| Setting | Options |
| :--- | :--- |
| Parallel sessions | `--ws-parallel` from `1` to `4`. Missing sessions reconnect in the background while others serve traffic. |
| Connection recovery | `--ws-ping-secs` enables detection of silent mux sessions after three intervals (minimum 5 seconds). Set it to `0` to disable pings and silence detection. A TCP tunnel setup attempt can take up to 15 seconds. |
| TCP mux receive window | Omit for automatic growth from 2 to 4 MiB with compatible peers. Set `--mux-window-mib` to `1`, `2`, `3` or `4` for a fixed window on that endpoint. The client reserves 64 MiB per session. The server allows another 8 MiB for streams finishing writes. |
| Local and private addresses | The client connects to them directly, outside the tunnel. Set `--block-direct` to reject these connections, for example when containers or other devices share the proxy. |
| TLS | `--fingerprint`, `--tls-stack`, `--pin-cert` |
| Padding and timing | `--stealth-profile`, `--pad-mode`, `--max-pad`, `--ws-jitter-min-ms`, `--ws-jitter-max-ms` |
| Decoy traffic | `--decoy-max`, `--idle-decoy-secs` |
| Server response timing | `--ack-profile`, `--server-ack-delay-min-ms`, `--server-ack-delay-max-ms`, `--rtt-mask-jitter-ms` |
| Website on the TLS port | `--camouflage-dir` or `--camouflage-url` with `--camouflage-allow-private` for private origins |

Linux applies all split-tunnel exclusions through GNOME GSettings and the local proxy. With a systemd user session it also updates the environment via D-Bus. Each `NO_PROXY` and `no_proxy` value contains up to 16 KiB of complete entries. Disconnect restores saved settings and preserves manually changed proxy endpoints.

Mesh TCP sends keepalives every 30 seconds. A connection closes after 120 seconds without a peer response, even if the local endpoint keeps writing.

Run either binary with `--help` or see the [transport reference](AGENTS.md#transport-and-websocket-knobs).

</details>

<details>
<summary><strong>Build from source</strong></summary>

Install Rust through rustup. From the repository root on Linux or WSL, build the CLI binaries and run the core tests.

```bash
cargo build --release --locked -p bibavpn --bin bibavpn-server --bin bibavpn-client
cargo test --locked -p bibavpn -p biba
```

For BoringSSL, install CMake and NASM, build with the optional feature and run the client with `--tls-stack boring`.

```bash
cargo build --release --locked -p bibavpn --features boring-tls --bin bibavpn-client
```

[Desktop and mobile builds](apps/AGENTS.md) · [Repository layout](AGENTS.md#repository-layout) · [Setup and troubleshooting skill](skills/bibavpn-setup/SKILL.md)

</details>

## Security

BibaVPN is experimental and has **no independent security audit**. It cannot guarantee anonymity or bypass every traffic filter. The VPS operator can see destinations, traffic metadata and plaintext traffic. Use HTTPS for end-to-end encryption.

- Verify TLS or pin the server certificate. Reserve `--insecure` for local tests and avoid `--legacy-path-auth`.
- Keep keys, tokens and passwords out of Git and logs. Rotate any exposed credentials.
- [Report vulnerabilities privately](SECURITY.md). For [bug reports](https://github.com/Eljaja/BibaVPN/issues), include your version, platform and reproduction steps with sensitive details removed.

---

<p align="center">
  <a href="https://github.com/Eljaja/BibaVPN/discussions">Discussions</a> &nbsp;·&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a> &nbsp;·&nbsp;
  <a href="LICENSE">MIT license</a>
</p>
