# Changelog

## Unreleased

- The headless client can reject connections to `localhost` and private addresses instead of making them outside the tunnel. Enable it with `--block-direct`, which remains off by default.

## 1.7.8

- TCP mux allows 8 MiB of extra server capacity for draining writes. A pre-connect `BUSY` rejection lets the client try another session without duplicating a connection. Confirmations take priority over bulk data, credit updates coalesce, and peers can report denied window growth.
- TCP setup attempts time out after 15 seconds. With pings enabled, TCP and UDP mux clients discard silent sessions after three intervals (at least five seconds).
- Desktop recovery checks a second destination and waits for three failed rounds without successful mux opens. Android retains pending network changes across restart throttling and cancels stale workers on disconnect.
- Mesh nodes bind only explicit listeners. Route discovery retries pending packets in order and keeps the latest matching payload. Mesh TCP uses CUBIC, caps jumbo MSS at 32 KiB and retains 2 MiB per direction. UDP keeps the full mesh MTU.

## 1.7.7

- Добавлена кнопка обновления в настройках desktop-приложения. Она проверяет GitHub Releases, скачивает подписанный updater-артефакт и перезапускает BibaVPN после установки.
- Сборка релизов desktop-приложения теперь готовит артефакты Tauri updater для Linux, Windows и macOS.

- The headless client can periodically measure authenticated mesh routes and promote a faster peer with the existing safe swap and drain logic. Enable it with `--auto-peer-swap-interval-secs`, which remains off by default.

- Mesh delivery now uses one bounded queue so a cancelled read cannot steal a packet. Each node pair can buffer about 6 MiB within the existing 8 MiB total per queue. Yggstack reserves 2 MiB per TCP direction, or 32 MiB for eight listening sockets.
- TCP mux accounts for the peer's window before opening a stream. Automatic windows start at 2 MiB and can grow to 4 MiB. Partial WSS pool failures trigger background replenishment.
- Updated v3 peers preserve replies after request EOF on dedicated TCP connections, including mux overflow. Plain HTTP requests on one proxy connection reuse the same upstream while the destination and route match.
- Non-DNS SOCKS UDP associations keep a stable source port per destination and can receive multiple replies. Busy UDP socket pools no longer block unrelated datagrams. Legacy timeout markers stay inside the tunnel.
- Mesh TCP forwarders now deliver replies after the client half-closes its request. Stopping a listener releases its port and pending sockets. Idle mesh shutdown no longer waits for the packet reader timeout.
- Mesh startup resolves up to four peers at once and registers them in configuration order. Compose passes `BIBA_YB_MESH_FORWARD_PORT` to the mesh sidecar.
- The HTTP proxy routes each request on a persistent connection separately, including pipelined requests and bracketed IPv6 destinations. Fragmented health requests stay local. Desktop recovery probes have bounded response times.
- HTTP CONNECT and SOCKS5 now wait for the destination TCP connection. Updated mux servers confirm each requested connection. Upgrade REALITY servers before upgrading clients.
- Mesh TCP expires silent connections 120 seconds after the last peer response even when the local endpoint keeps writing.
- Linux disconnect preserves unrelated proxy settings. Session updates use D-Bus and limit each `NO_PROXY` value to 16 KiB while keeping all exclusions in GSettings and the local proxy.
- `start.sh` detects a single public VPS address or asks for `BIBA_INVITE_PUBLIC` before replacing credentials.
- Fixed Linux connection failures with large split-tunnel exclusion lists (`Argument list too long`). Proxy settings are written directly through GLib/GSettings, preserving the selected entries and restoring previous values without passing the list through process arguments.
- Added **swap-peer** beside **biba://mash** on desktop and Android. The client retries a failed baseline once and switches only for a download gain of at least 15%. It saves the selected peer, keeps its tested connection and restores parallel mux sessions in the background. Disconnect cancels scanning.
- Saved mesh peers are tried alone on startup, with bounded recovery through the standard mesh peer pool if unavailable. Old connections drain for up to fifteen seconds after switching; retired UDP associations close so clients can reconnect. Trial teardown now joins mesh background tasks and releases reference cycles.
- Removed explanatory copy from the connection screen.
- Added **Check all profiles** to Profiles, with Russian and English progress, per-profile results, and a stop action. Profiles are checked sequentially using their saved credentials and transport settings; a working result requires an HTTP 204 response from a connectivity endpoint through an authenticated tunnel. Each attempt allows up to 18 seconds for tunnel startup, 12 seconds for outbound responses, and 3 seconds for cleanup.
- Profile checks use a temporary authenticated loopback proxy, preserve the selected profile and current VPN, and ignore split bypass rules so a direct connection cannot produce a successful result. Results survive tab navigation and WebView reloads within the app process; editing a profile invalidates its previous result. Configuration edits are blocked until checks and connection cleanup finish.
- Added one-step removal of failed profiles, keeping the connected profile and at least one existing profile. Deleting a working or unchecked profile asks for confirmation by name; failed profiles can be removed directly.
- Isolated temporary tunnel setup from the active client's split routing, mesh status, and mux connection synchronization. Client shutdown now waits for tracked connection tasks to stop.
- Android now tracks physical `INTERNET` + `NOT_VPN` networks even when default-network callbacks expose the VPN itself. Repeated capability updates no longer reapply underlying networks or cancel a pending restart during network handover; losing a transport selects its replacement before restarting the stack.
- Android network handover and unlock recovery now restart the Rust transport while preserving the system VPN, tun2socks, and session SOCKS credentials. This prevents Chrome from retaining a false offline state after Wi-Fi/mobile transitions; explicit connection refresh still rebuilds the VPN.
- Simplified Russian and English interface text using no-ai-slop and Hallmark app-screen guidance. Removed redundant instructions, terminal decoration, decorative animation, and an unmeasured download statistic; technical connection options remain under Advanced.
- Unified interface typography and tokens, improved contrast and keyboard focus, and added native disabled button states. Android reserves system-bar, display-cutout, and keyboard space so headers, navigation, and Save stay visible.
- Unified desktop, Android, and iOS icon assets under the Tauri master `apps/bibavpn-desktop/src-tauri/icons/icon.png`. `npm run icons --prefix apps/bibavpn-desktop/ui` regenerates every platform with the Tauri CLI. Android integration now copies the entire icon resource set for both local builds and CI APKs.
