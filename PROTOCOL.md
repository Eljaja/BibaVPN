# BibaVPN — protocol and wire formats

BibaVPN is a local **SOCKS5** (and optional **HTTP CONNECT**) front that tunnels
traffic over **TLS + WebSocket** to a remote entry server, which in turn dials
the target `host:port` over **TCP** (with a dedicated mux for **UDP**).

This document specifies the on-wire layers. For install / run instructions see
**[README.md](README.md)**; for contributor notes see **[AGENTS.md](AGENTS.md)**.

---

## Contents

- [Stack at a glance](#stack-at-a-glance)
- [PSK wire protocol](#psk-wire-protocol)
- [TCP vs UDP paths](#tcp-vs-udp-paths)
- [Wire formats (packets and frames)](#wire-formats-packets-and-frames)
- [End-to-end picture (session flow)](#end-to-end-picture-session-flow)
- [Encrypted invite `biba://`](#encrypted-invite-biba)
- [Target specification (roadmap)](#target-specification-roadmap)
  - [Implementation status](#implementation-status)

---

## Stack at a glance

How one byte from your app is wrapped before it leaves the machine toward the VPS (TCP tunnel). Each layer is opaque to the one below; DPI on the link sees **TLS record traffic** and, inside it, **WebSocket frames**.

```mermaid
flowchart LR
  subgraph L7["Application payload"]
    P["TCP segment copy\n(from SOCKS CONNECT)"]
  end

  subgraph L6["Inner frame (padded)"]
    F["ver 1B | len u24 | pad_len | pad | payload"]
  end

  subgraph L5["PSK layer"]
    V2["decoy_len | random decoy | padded frame"]
    AEAD["ChaCha20-Poly1305 to ciphertext"]
    NONCE["12-byte nonce"]
    W2["on wire: nonce + ciphertext"]
  end

  subgraph L4["WebSocket"]
    WS["Binary frame\n(opcode 2)"]
  end

  subgraph L3["TLS"]
    TLS["Encrypted records\n(whole WS stream;\n rustls or BoringSSL build)"]
  end

  P --> F
  F --> V2
  V2 --> AEAD
  NONCE --> W2
  AEAD --> W2
  W2 --> WS
  WS --> TLS
```

The tunnel expects a **PSK** on both ends. **L5** uses ChaCha20-Poly1305 with
**PSK-based** key derivation and handshake (opaque HELLO/ACK, domain-separated
KDF). Padding length for **L6** can follow **adaptive**, **uniform random**, or
**HTTP-like size buckets** (`--pad-mode`). The **outer** TLS handshake uses
**rustls** by default, or **BoringSSL** when the client is built with Cargo
feature **`boring-tls`** and `--tls-stack boring` (see `tls_util`, `AGENTS.md`).

---

## PSK wire protocol

There is a **single supported wire format**; no alternate legacy preamble on the
wire. Session setup and control messages differ from older experiments by using
**variable-length** handshake bytes and **single-byte inner opcodes** (carried
inside padded frames, then encrypted — never as bare cleartext on the WebSocket).

### Handshake (after HTTP Upgrade)

After optional **noise** (`--junk-frames`, `--early-ws-frames`), the first
meaningful client → server **Binary** is the v3 **HELLO**:

```text
[V3_HELLO_TAG=0x03][client_random:32][pad_len:u8][random padding 0..pad_len]
```

- `pad_len` is at most **64**; total HELLO length is therefore **not** fixed
  (minimum 34 bytes: tag + random + `pad_len` byte with zero trailing pad).

The server replies with **ACK**:

```text
[server_random:32][mac:16][pad_len:u8][random padding 0..pad_len]
```

- `mac` is a 16-byte tag derived with BLAKE3 over PSK, the shared **domain
  string**, `client_random`, and `server_random` (see `crypto_layer.rs`).
- Trailing padding is also bounded (at most **64** bytes); total ACK length is
  not fixed.

The **domain string** must match on both sides: server `--proto-domain`
(default `default`), client `--proto-domain`, or **SNI** when the client omits
`--proto-domain` / invite `proto_domain`.

### Inner control opcodes (plaintext *inside* the padded frame, then inside AEAD)

After HELLO/ACK, the client sends **AUTH** and channel setup using these
**single-byte** opcodes (see `encode_v3_*` / `decode_v3_*` in `protocol.rs`):

| Opcode (hex) | Meaning |
| ------------ | ------- |
| `0x01` | AUTH — token length `u16` BE + UTF-8 token |
| `0x02` | TCP OPEN — host, port, flags (see `encode_v3_open_with_flags`) |
| `0x03` | UDP channel open (UDP_MUX) — body is exactly this one byte |
| `0x04` | TCP mux channel open (MUX) — body is exactly this one byte |
| `0x10` | OPEN_OK |
| `0x11` | OPEN_ERR — UTF-8 reason |

These replace legacy ASCII `BIBA\x01…` **control** magics for the live protocol.

### Dedicated TCP half-close

The v3 client requests status and directional EOF together in OPEN (flags `0x03`).
Only a server that received both flags may acknowledge with `[0x10, 0x02]`.
With that acknowledgement, each endpoint sends one sealed binary record on
local TCP EOF. Its entire plaintext after decoy removal is `[0x12]`, outside
the padded data format. The receiver shuts down only its TCP write half and
continues forwarding the opposite direction. After both FINs the server
initiates WebSocket Close. A legacy `[0x10]` acknowledgement retains full
close on EOF. This negotiation also applies to dedicated overflow tunnels.

### TCP mux connection confirmation

Mux records carry a big-endian `u32` stream ID, one flags byte, a big-endian
`u32` payload length and the payload. On stream zero, a `WIN` carrying
`BFC1 | kind:u8 | receive_window:u32be` negotiates per-stream flow control.
The client sends kind 1 and can follow it with kind 6 to accept explicit
growth denials. Growth-capable servers first send kind 4 (fixed
server window) or 5 (adaptive server window). Both imply TCP confirmation.
The server then sends kind 3 for confirmation-only clients and kind 2 for
credit-only clients. The first recognized reply determines the session mode.

After kind 3, 4 or 5, a proxy client sends `OPEN | CREDIT | CONFIRM` (`0x61`).
The server replies on that stream with an empty `CONFIRM` (`0x40`) after
TCP connect succeeds, ahead of any destination bytes. A failed connect
returns `RST`. The client waits up to 15 seconds for negotiation and
confirmation before failing the stream. It sends the HTTP CONNECT or SOCKS5
success reply before forwarding buffered bytes in either direction.

Without confirmation support, the regular v3 client can use a dedicated TCP OPEN with
`OPEN_FLAG_STATUS` before sending any mux OPEN for that request. REALITY
requires a server with mux confirmation. Older clients can still send plain
or credit-only OPEN records to a new server.

For admission the client reserves the larger of the two advertised windows
from a 64 MiB session budget before OPEN. The server allows 72 MiB so
closing streams can finish draining. If admission fails before any outbound
connect, the server may answer a confirmed OPEN with `RST` (`0x08`) carrying
exactly the four ASCII bytes `BUSY`. Only while awaiting confirmation can the
client use this signal to try another session. Older clients see a reset.
Regular v3 clients can fall back to a dedicated tunnel when the pool is full.
An ordinary reset or lost confirmation never permits replay.

The writer prioritizes `CONFIRM` ahead of queued bulk data and preserves
the order of each stream. Pending nonzero-stream `WIN` updates can be
combined into one big-endian `u32` credit delta.

After kind 4 or 5, a client that observes 2 MiB of progress within 500 ms
can reserve additional credit and send a stream `GROW` record (flag `0x80`,
one-byte mask). Bit `0x01` grants a client receive window of 4 MiB. Bit
`0x02` requests a server receive window of 4 MiB and requires kind 5.
Only the server's `GROW` response with mask `0x02` grants the latter.
If the client sent kind 6, an updated server can deny that request with
`GROW` mask `0x00`. The client releases any excess reservation while
honoring credit it has already granted. Older servers can omit the denial.
Each direction grows at most once from 2 MiB. Explicit windows stay fixed.

### UDP inner records (inside AEAD, after UDP_MUX is open)

| Opcode (hex) | Meaning |
| ------------ | ------- |
| `0x05` | UDP_REQ — `xid: u64` BE, SOCKS-like ATYP host/port, payload |
| `0x06` | UDP_REP — same layout; `xid` correlates reply to request |

**ATYP** encoding matches the SOCKS helpers in `protocol.rs` (`encode_atyp_host_port` / `decode_atyp_host_port`).

UDP port 53 uses one request ID per datagram. For other ports, updated
clients reserve the high 32 bits `0x42494241` of `xid` and use the low
32 bits as an association ID scoped to the UDP WebSocket. A server keeps
one socket per association and destination, so multiple replies can use
the same ID. A tagged empty request to `0.0.0.0:0` closes the association.
Idle expiry and session shutdown also reclaim sockets. Older servers echo
the opaque ID once per request. Clients discard the legacy empty timeout
reply from `0.0.0.0:0`.

### UDP mux WebSocket

The **second** TLS+WSS (UDP mux) repeats the same **HELLO → ACK → sealed AUTH →
sealed UDP_MUX (`0x03`)** sequence; datagrams use **`0x05` / `0x06`** as above.

---

## TCP vs UDP paths

```mermaid
flowchart TB
  subgraph client["bibavpn-client"]
    APP[Apps] --> SOCKS[SOCKS5 / HTTP CONNECT]
    SOCKS --> TUN_TCP[TCP: mux driver\n1–4 outer WSS (RR)]
    SOCKS --> TUN_UDP[UDP mux driver\n1 shared WSS]
  end

  subgraph path_tcp["TCP channel (default)"]
    TUN_TCP --> WSS1[TLS + WebSocket]
    WSS1 --> MUXO2[First logical: sealed MUX open\ninner opcode 0x04]
    MUXO2 --> STREAMS[Per-stream mux records\nOPEN target / DATA / CLOSE / WIN]
  end

  subgraph path_tcp_legacy["TCP legacy (--no-mux)"]
    TUN_TCP -.-> WSSL[1 WSS per SOCKS CONNECT]
    WSSL -.-> OPENL[Sealed v3 OPEN host:port]
    OPENL -.-> LOOPL[Padded / sealed payloads]
  end

  subgraph path_udp["UDP channel"]
    TUN_UDP --> WSS2[TLS + WebSocket]
    WSS2 --> MUXO[Sealed UDP_MUX open\ninner opcode 0x03]
    MUXO --> UDPR[UDP_REQ / UDP_REP\ninner 0x05 / 0x06]
  end

  subgraph server["bibavpn-server"]
    STREAMS --> REMOTE_TCP[(Target TCP)]
    LOOPL -.-> REMOTE_TCP
    UDPR --> REMOTE_UDP[(Target UDP)]
  end
```

---

## Wire formats (packets and frames)

### 1) Padded TCP tunnel frame (plaintext inside crypto)

This is what `frame::write_padded_frame` / `write_padded_frame_with_mode` emits. It is the **payload** of a WebSocket **Binary** message inside the ChaCha plaintext (after optional decoy).

**Layout (byte-aligned):**

```text
 offset | 0      | 1 2 3   | 4       | 5 .. 5+pad_len-1 | 5+pad_len .. end |
 +----------+--------+---------+------------------+------------------+
 | field    | ver=1  | len u24 | pad_len | random pad       | payload (len B)  |
 | width    | 1 B    | BE      | 1 B     | 0 .. max_pad     | TCP chunk / inner ctrl |
 +----------+--------+---------+------------------+------------------+
```

### 2) Outer wrapper (inside one WebSocket Binary)

After HELLO/ACK, each direction uses **ChaCha20-Poly1305** with a **12-byte nonce** (see `crypto_layer.rs`).

**On the wire:**

```text
 +-------------+------------------------------------------------------+
 | nonce 12 B  | ciphertext = AEAD( plaintext_inner )               |
 +-------------+------------------------------------------------------+
```

**Plaintext inner (before AEAD):**

```text
 +----+--------------+----------------------------------------------+
 | N  | N B decoy    | inner: padded frame, mux record, UDP_REQ/REP … |
 |    | (optional)   |                                              |
 +----+--------------+----------------------------------------------+
      N <= decoy_max
```

### 3) AUTH (token not in URL)

On v3, the token is **`0x01`** + fields **inside the first sealed client frame**
after ACK (not a bare `BIBA…` blob on the WebSocket).

### 4) TCP OPEN (`--no-mux` first logical payload)

Sealed inner **`0x02`** + host/port/flags (see `encode_v3_open_with_flags`).

### 5) TCP mux: capability and stream records

**Channel open (client → server):** sealed inner payload **`[0x04]`** (single byte).

**Mux record (inside one padded inner payload):**

```text
 stream_id u32 BE | flags u8 | payload_len u32 BE | payload
```

Flags include stream open, data, close, RST, and window update (flow control). See `tcp_mux.rs`.

### 6) UDP mux: channel open

**Channel open:** sealed inner **`[0x03]`** (single byte), after HELLO/ACK and AUTH.

### 7) UDP_REQ (client to server)

```text
 0x05  |  xid u64 BE  |  ATYP | address | port u16 BE  |  payload
```

### 8) UDP_REP (server to client)

```text
 0x06  |  xid u64 BE  |  ATYP | src_addr | port u16 BE  |  payload
```

---

## End-to-end picture (session flow)

Top to bottom: **from the app to bytes inside one tunnel frame**. The hop from the app to `bibavpn-client` is **not** BibaVPN-encrypted — plain SOCKS5/CONNECT.

**Default TCP (multiplexed):** **one to four** **TLS + WSS** sessions per client
process. New streams prefer available sessions with the lowest load and rotate
on ties. Multiple SOCKS connections become **mux streams** on those sockets.
The same **1..=4** count
applies in **REALITY** mode: each session runs REALITY (X25519 + mandatory client
**AUTH** MAC) then the mux phase (plaintext `MUX_OPEN` on the REALITY path — see
`local_client` / `reality` modules).

```mermaid
flowchart TB
  subgraph loc [Local plaintext]
    APP[Application] --> PX[SOCKS5 or HTTP CONNECT] --> CL[bibavpn-client]
  end

  subgraph wire [On the wire: outer client-server socket]
    CL --> TCP[TCP]
    TCP --> TLS[TLS encrypts all of WS]
    TLS --> WFR[WebSocket: HTTP Upgrade, then Binary]
  end

  subgraph setup [Order within one WSS session]
    WFR --> U[1 GET Upgrade to configured path e.g. /ws — no token in URL]
    U --> N[2 optional Binary noise / junk]
    N --> FB[3 First client Binary: HELLO]
    FB --> H3[4 ACK variable length]
    H3 --> AU3[5 sealed AUTH + MUX/OPEN…]
    AU3 --> MX2[6 mux/data phase]
    MX2 --> ST[7 Stream OPEN + DATA mux records to target]
    ST --> SV[bibavpn-server connects per stream]
    SV --> LOOP[8 Binary loop: padded / sealed payloads]
  end

  subgraph payload [One tunnel WebSocket Binary in data phase]
    LOOP --> R{mode}
    R -->|PSK| AE[12 B nonce + ChaCha20-Poly1305 ciphertext]
    AE --> AE1["after decrypt: dlen 1B | decoy 0..decoy_max | padded inner"]
  end

  SV --> DST[(Target host:port)]
```

**Legacy TCP (`--no-mux`):** each SOCKS CONNECT opens a **new** WSS; step 6 uses
sealed **OPEN** (`0x02`) instead of MUX + stream records.

DPI on the outside sees **TLS** and **WebSocket**; **inside** Binary is
**nonce + AEAD**. The transport may send **WebSocket Ping** and optional **idle
dummy** padded frames.

---

## Encrypted invite `biba://`

The server can print a **single-line encrypted config** after it binds: JSON (`InviteV1`) sealed with **ChaCha20-Poly1305** and a key derived from a **passphrase**. Clients and Android JNI can consume the same blob instead of spelling out `--server`, `--token`, and matching tunnel options by hand.

**Outer blob versions** (URL-safe base64 after `biba://`; inner JSON `InviteV1.v` is always **`1`** — independent of the outer byte):

| Outer `version` | KDF | Wire layout |
| ----------------- | ----- | ----------- |
| **`1`** (legacy decode) | BLAKE3 `derive_key("bibavpn.invite.uri.v1", passphrase)` | `version(1) \|\| nonce(12) \|\| ciphertext` |
| **`2`** (new mints) | Argon2id v0x13 (password = passphrase, per-blob 16-byte salt, recorded params → 32-byte key) | `version(2) \|\| salt(16) \|\| m_kib(u32 LE) \|\| t_cost(u32 LE) \|\| p_cost(u32 LE) \|\| nonce(12) \|\| ciphertext` |

New invites from `encode_invite_v1` always write outer **`version = 2`**. Clients that only support outer v1 cannot read these new invites: update clients before distributing v2 invites. Updated clients retain v1 decoding. Default Argon2id params: **`m_kib = 19456`** (19 MiB), **`t_cost = 2`**, **`p_cost = 1`**, 32-byte output — recorded in the blob so future encoders can change them without a new outer version. Decoders reject crafted v2 blobs with `m_kib > 65536`, `t_cost > 8`, `p_cost > 4`, or any of those fields zero. Wrong passphrase or corrupt ciphertext → `invite: bad passphrase or corrupted blob`; unknown outer version → `invite: unsupported blob version`.

Invite JSON (`InviteV1`) includes **`proto`** (default **`3`**), optional **`proto_domain`** (omit to let the client default the KDF label to **SNI** — must match server `--proto-domain` in effect), plus **`ws_path`**, **`pad_mode`**, **`dummy_interval_secs`**, optional **`tls_stack`** (`rustls` | `boring`), optional **`pin_cert_pem`**, optional REALITY fields (`reality_target`, `reality_public_key`, `reality_short_id`), and other tunnel fields. **`--print-invite-uri`** on the server embeds the same defaults as hand-written JSON. **`bibavpn-mint-invite`** uses environment variables (`INVITE_PROTO`, `INVITE_PROTO_DOMAIN`, …) with the same defaults. **Do not** paste real invites or passphrases into tickets or public logs.

**Server** (stdout = only the URI; passphrase must stay secret — share out-of-band):

```bash
./target/release/bibavpn-server \
  --listen 0.0.0.0:8443 --self-signed-san vpn.example.com \
  --token "$BIBA_VPN_TOKEN" --psk "$BIBA_VPN_PSK" --decoy-max 32 --max-pad 64 \
  --ws-path /ws \
  --print-invite-uri \
  --invite-passphrase "$BIBA_INVITE_PASSPHRASE" \
  --invite-public 'YOUR_VPS_PUBLIC_IP:8443' \
  --invite-sni 'vpn.example.com'
```

**Client** (mutually exclusive with `--server` / `--token`):

```bash
./target/release/bibavpn-client \
  --from-invite 'biba://...' \
  --invite-passphrase "$BIBA_INVITE_PASSPHRASE" \
  --socks5 127.0.0.1:1080
```

---

## Wire summary

- **PSK required** on client and server. **`--proto`** is **`3`** (only supported value).
- **Handshake:** variable-length HELLO (`0x03` …) and ACK (32 + 16 MAC + padding); see [Handshake](#handshake-after-http-upgrade).
- **Session keys:** `bibavpn.v3.c2s` / `bibavpn.v3.s2c` with PSK + domain + both randoms.
- **Control:** single-byte opcodes `0x01`…`0x04`, `0x10`/`0x11` **inside AEAD** after the handshake.
- **UDP datagrams:** inner **`0x05` / `0x06`** records with SOCKS-like addressing.

## REALITY (WSS path)

BibaVPN implements a **REALITY-style front** on the **WebSocket transport**, not inside the TLS
ClientHello the way [Xray REALITY](https://github.com/XTLS/REALITY) does. Use this when you want
the **outer TLS SNI** and HTTP `Host` to match an allowlisted front domain while TCP still lands
on your VPS.

**Session order (TCP mux + REALITY):**

1. Client → VPS: **TLS** (SNI = front domain from `reality_target`) + **WSS** upgrade on `--ws-path`.
2. **REALITY binary exchange** on the WebSocket (before v3 PSK on this path):
   - Client → server: `[version:1=0x03][client_ephemeral_x25519:32][short_id:8][unix_secs:u64 BE][nonce:16]` (65 bytes fixed)
   - Server → client: `[version:1=0x03][server_long_term_x25519:32][confirm_mac:32]` — the pubkey must
     match invite `reality_public_key`, and the MAC (keyed BLAKE3 over both pubkeys, keyed by the
     X25519 shared secret) proves the server holds the private key.
3. **Mandatory client AUTH** (`[version:1=0x03][0xa1][mac:32]`): keyed BLAKE3 over
   `client_ephemeral_pub || server_pub || unix_secs_be || nonce`, keyed by `shared_secret || token`.
   The **token never goes on the wire**; the MAC binds this handshake transcript including freshness,
   and the server rejects HELLO timestamps outside `±max_time_diff` (default **90 s**) and replays
   of the same nonce while it remains in the sliding window. The server compares in constant time and
   **drops the connection before any application frame** if the MAC does not match (counted by the
   auth rate limiter / ban list like a v3 AUTH failure).
4. Client sends plaintext **`MUX_OPEN`**; mux streams carry target TCP (no v3 HELLO/AUTH on this path).

Step 3 is **required in every REALITY session**, including the REALITY + v3 PSK (UDP mux) path where
a v3 `HELLO` follows instead of `MUX_OPEN`. REALITY itself authenticates only the *server*; without
this step anyone able to reach the port and complete the WSS upgrade would get full proxying (the
short-ID allowlist is permissive by default — see `--reality-short-ids`). **`REALITY_VERSION` is 3**;
v2 peers fail immediately on version mismatch (breaking change on the REALITY path only). Update client and server together.

The replay cache holds at most 65,536 authenticated nonces per server process. A full
cache rejects new sessions until entries expire; it never evicts a still-valid nonce.
Freshness is checked again at AUTH completion. This in-memory protection does not
survive server restarts or coordinate multiple server processes. Keep clocks synchronized.

**Server CLI**

```bash
bibavpn-server \
  --reality-target 'vk.com:443' \
  --reality-private-key "$REALITY_PRIV_B64" \
  --reality-short-ids '0123456789abcdef'   # optional; omit = any; 000…000 = wildcard
  --reality-server-names 'vk.com'          # optional; enforced TLS SNI / HTTP Host allowlist
  --reality-max-time-diff-secs 90          # default 90; allowed 1..=3600
```

Omitting `--reality-server-names` defaults to the host from `--reality-target` (e.g. `vk.com`)
and is **enforced** — sessions whose TLS SNI and/or HTTP `Host` are not in the list are dropped
in the REALITY handshake before mux. Passing the flag with an empty list after parsing (e.g.
`--reality-server-names ''` or only commas) accepts **any** name; the server logs a `WARN` on
`bibavpn_security` at startup.

Omitting `--reality-short-ids` (or listing `0000000000000000`) accepts **any** short ID; the server
logs a `WARN` on `bibavpn_security` at startup. Clients still have to pass the REALITY AUTH frame
with the right `--token`, so this is a fingerprinting/pinning weakness, not an open proxy.

Generate keys in Rust (`RealityServerConfig::generate_keys()`), or from any X25519 tool; publish
the **public** key and a **short ID** in the client invite. **SpiderX** (background GETs to the
target) starts automatically when REALITY is enabled — warms camouflage against the front host.

**Client / invite fields**

| Field | Meaning |
| ----- | ------- |
| `reality_target` | Front reference, e.g. `vk.com:443` — sets outer **SNI** unless `--sni` overrides |
| `reality_public_key` | Base64, 32-byte X25519 public key (pin against MITM) |
| `reality_short_id` | 16 hex digits (8 bytes); must match server allowlist when configured |
| `token` | Session token — also keys the mandatory REALITY **AUTH** MAC (step 3) |

**Build note:** outer TLS may use **`--tls-stack rustls`** (default) or **`boring`** (build with
`--features boring-tls`). **`--pin-cert`** works on both. REALITY does **not** replace VPS IP
allowlists — it aligns **SNI / handshake behaviour**, not routing to the front site's IP.

**Tests:** `cargo test -p bibavpn --test reality_handshake` (WSS + X25519 roundtrip, forged server
rejected, wrong/missing client AUTH rejected).

## Transport shaping knobs

These options shape TLS/WebSocket timing and framing; they apply on top of the tunnel.

- With `--ws-ping-secs` enabled, TCP mux endpoints and the UDP mux client retire a silent WebSocket after three ping intervals (at least five seconds). Any incoming frame, including a Pong, resets the timer. Zero disables this check.
- Each client TCP tunnel setup attempt has a 15-second deadline through TLS, WebSocket upgrade, authentication and mux opening. Dedicated TCP OPEN has a separate 15-second deadline for sending and receiving status.
- `--ws-ping-jitter-percent`, `--ws-binary-send-jitter-ms`
- `--ws-jitter-min-ms` / `--ws-jitter-max-ms` — per-frame send delay range (replaces
  uniform `--ws-binary-send-jitter-ms` when min/max are set); presets may fill
  these when both min and max are left at **0** (`stealth_v12` / `apply_preset_ws_jitter`)
- `--max-ws-binary` — cap outgoing WS binary; mux code reserves **9 bytes** for the mux record header when chunking TCP.
- `--udp-max-pad`, `--udp-max-ws-binary`, `--udp-mux-reply-timeout-secs`
- `--ws-host`, `--ws-origin`, `--ws-user-agent`, `--ws-accept-language`, `--ws-header`
- `--early-ws-frames`, `--junk-frames`
- `--pin-cert` (client) — incompatible with `--insecure`; leaf PEM pinning on **rustls** and
  **boring** (`boring-tls` build)
- `--tls-stack rustls|boring` (client) — build with `cargo build -p bibavpn --features boring-tls` for Boring
- `--tls-fragment` — record-size hint where the TLS stack supports it (see `tls_util`)
- `--ws-path` — WebSocket path; token via sealed **AUTH** (default `/ws`)
- `--legacy-path-auth` (server) — accept old `/b/{token}` without sealed AUTH (less safe)
- `--pad-mode adaptive|random|http-buckets`
- `--stealth-profile default|balanced|aggressive` — fills padding/jitter/decoy/idle
  defaults when explicit CLI values are unset (see `stealth_v12`)
- `--fingerprint` / TLS profile — resolved with `tls_profile` and invite in a
  fixed order (`client_policy`); final default client label is **Chrome 132+**
- `--ws-parallel` **1..=4** — target outer WSS session count, including REALITY. Surviving sessions remain available while missing sessions reconnect.
- `--mux-window-mib` fixes the local per-stream receive window at 1–4 MiB. Omit it for an initial 2 MiB with negotiated growth up to 4 MiB.
- `--dummy-interval-secs` — idle empty padded frames (`0` = off)
- `--decoy-gets`, `--decoy-gets-interval-secs`, `--decoy-gets-paths` — client-only decoy HTTPS fetches
- `--idle-decoy-secs` — when the mux is idle longer than this threshold, run short
  background HTTPS decoys (merged with `--stealth-profile` defaults)
- **Server:** `--server-ack-delay-min-ms` / `max`, `--rtt-mask-jitter-ms`, optional
  `--ack-profile balanced|aggressive` when the explicit millisecond args are all zero
- `--camouflage-dir`, `--camouflage-url` (`http://` upstream only), `--camouflage-allow-private` — server camouflage

Wire-format changes require **both** client and server updates. Pure client-side
or server-side **timing / TLS engine** options do not change the control opcodes
above, but all peers must use compatible `bibavpn` versions when new flags are required.

---

## Target specification (roadmap)

This section is the **normative product spec** for the next wire revision.
**Backward compatibility is not required** for that *future* wire: it may still
replace the current handshake, inner opcodes, padding, mux layout, and invite
fields. The **on-the-wire byte layout** will be documented here as subsystems
merge; **today’s releases** in this repository still use the opcodes in the
sections above and implement many of the target *behaviors* as client/server
layers on that wire (see **Implementation status** below).

**Design goal:** position BibaVPN among the stronger **single-VPS,
DPI-resistant** tunnels in 2026 (Rust core, TLS + WebSocket, Android app), with
focus on **DPI bypass** (not anonymity against the VPS operator).

### Implementation status

Rough mapping from the P0 / P1 bullets below to the **current tree** (not an
exhaustive changelog):

- **P0 TLS:** optional **BoringSSL** build (`boring-tls` + `--tls-stack boring`)
  for record-size control and production **`--pin-cert`** on the Boring path;
  **`rustls` remains the default** and does not provide full JA3 parity by itself.
- **P0 REALITY (WSS):** X25519 exchange after WSS; pinned pubkey in invite; **mandatory client AUTH
  MAC** (token, bound to the handshake) before any application frame; auto SNI from
  `reality_target`; integration test `reality_handshake.rs`. **Not** Xray TLS-hook REALITY.
- **P0 RTT:** **delayed ACK** and **RTT mask jitter** on the server; **1–4 WSS** +
  **round-robin** in `tcp_mux` (v3 and REALITY both use the same pool pattern).
- **P0 padding / jitter:** `PadMode::Adaptive`; WebSocket **min/max ms** jitter;
  **stealth presets** (`stealth_v12`) align defaults.
- **P0 decoys:** **idle** decoys after a configurable **idle** threshold
  (defaults merged from presets, often **10 s** for balanced/aggressive) plus
  existing **parallel** `decoy_gets` — a full “browser” catalog per spec is not
  guaranteed here.
- **P0 desync:** `DesyncConfig` and parsing exist; most raw-socket modes need OS
  support and remain **aspirational** until hooked up.
- **P1 HTTP/2 WebSocket, IP ID, UDP length games:** **not** implemented as
  described in the bullets below — still **roadmap** relative to this tree.

**Benchmarks (example):** on one WSL loopback run (64 MiB, `scripts/bench-wsl-2026-04-20.txt`)
direct HTTP reached ~**932** MB/s vs SOCKS+WSS ~**311** MB/s; use
`scripts/wsl-local-bench.sh` for before/after comparisons, not as an absolute
ceiling. Target **≤ ~10%** regression vs your baseline when changing the hot path
(see **Acceptance**).

### P0 — TLS fingerprint mimicry + randomized ClientHello

- Move or add a **BoringSSL-class** TLS path (e.g. `tokio-boring` / similar) or
  an approved alternative that exposes **full ClientHello construction** (GREASE,
  randomized extension order, custom extensions).
- CLI: `--fingerprint chrome-132 | firefox-136 | safari-18 | random` (default:
  Chrome 132+ class profile for 2026).
- Optional **record fragmentation:** `--tls-fragment` splits **ClientHello** and
  (where applicable) **TLS application data** across **2–4** TCP segments.

**Note:** Today’s `rustls`-only path can at best align cipher order and ALPN;
true JA3/JA4 parity requires byte-level control (see `tls_util.rs` comments).

### P0 — Cross-layer RTT fingerprint (mitigation)

- **Server:** configurable **delayed ACK buffer** (e.g. 40–500 ms) in the async
  runtime.
- **Client + server:** **2–4 parallel WebSocket** sessions with a **round-robin**
  balancer feeding the same logical mux.
- **Flags:** `--rtt-mask` (artificial jitter on ACK / timing paths).
- **Decoy targets** chosen for **high natural RTT variance** to dilute
  cross-layer timing classifiers (per NDSS-class threat models).

### P0 — Adaptive burst padding + traffic shaping

- New default: `--pad-mode adaptive` — mimic **HTTP/2 Chrome/Firefox burst
  patterns** (e.g. first **5–7** frames in a **900–1400** byte band, then
  smaller deferred packets).
- **All** WebSocket outbound frames: `--ws-jitter` in a **5–25 ms** band
  (uniform or distribution TBD in implementation).

### P0 — Browser-like decoy simulator

- `--decoy-mode browser`: built-in list of real sites + matching **User-Agent**,
  **Referer**, cookie-like headers.
- On **idle > N seconds** (default target **10 s**), run **short** background
  sessions (**2–4** requests with **100–300 ms** pauses).

### P0 — Client-side packet desync (userspace)

- `--desync-mode split2 | fakedsplit | disorder`
- Optional **fake ClientHello** injection with **low TTL** (1–5).
- TCP segmentation + **junk TCP options** (`--fooling md5sig | badseq | badsum`
  — exact set TBD).
- Implemented in **userspace** (`tokio` + **raw/raw-like** sockets where the OS
  allows). **Requires elevated privileges** on most platforms; see
  [SECURITY.md](SECURITY.md).

#### External desync (typical deployment)

The stock **bibavpn-client** build does **not** perform raw-socket split / disorder / fake-handshake inside the process: `--desync-mode` and related knobs are **advisory** (they record intent, emit guidance, and keep room for future hooks). For paths that need real desync, operators usually run an **external** helper in front of the TCP session (for example **zapret**-style `nfqws` / `tpws`), then connect the client through that path. Code: `bibavpn::transport_capabilities::effective_desync_mode`; logs: tracing target `bibavpn_stealth`.

### P1 (v1.2.0 or v1.2.1)

- WebSocket upgrade over **HTTP/2** (`--transport http2`) with **HTTP/1.1**
  fallback.
- Adaptive host/header spoofing (`--hostspell`, `--hostcase`, random
  subdomains).
- **IP ID** + **TTL** randomization (`--ip-id rnd | seqgroup`, `autottl`).
- UDP mux: length desync and fake **QUIC/DHT**-like patterns.

### Acceptance (product)

- CI: **docker-compose** lab with **zapret** (`nfqws` / `tpws`) and captured
  pcaps for regression.
- Manual: **TSPU** (RU) and **GoodbyeDPI**-class paths where legally and safely
  testable.
- **Benchmarks:** throughput must not regress more than **~10%** vs baseline on
  the project’s local bench scripts.
- **Tests:** unit + integration for each new subsystem; **Changelog** + **release
  notes** at ship time.

Invite / JSON / `proto` field will move to a new identifier when a future wire
lands (exact value and migration are implementation-defined in this branch).
