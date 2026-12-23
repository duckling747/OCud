# OCud

A BitTorrent daemon (`torrentd`) and a Raylib desktop HUD (`torrent-hud`) written in OCaml 5.

---

## Caution

Not tested properly yet. Probably unsafe to use.

---

## Quick Start & Packaging

### Build & Run from Source
```bash
dune build @install
dune exec torrentd &
sleep 1
dune exec torrent-hud
```

---

## Interactive HUD Controls & Hotkeys

| Input | Action |
| :--- | :--- |
| **`Up` / `Down`** | Select active torrent swarm in the sidebar |
| **`Space`** | Pause or resume the selected swarm |
| **`X`** | Stop and remove the selected swarm (and purge it from `session.resume`) |
| **`[P]` Button / `P`** | Set the inbound listening port (default **`60006`**, persisted across restarts) |
| **`E`** | Cycle encryption policy: `ENC: STRICT (MSE)` -> `ENC: PREFER` -> `ENC: PLAIN` |
| **`C`** | Open or close the interactive Command Console (`ESC` closes) |
| **`Y`** | Copy the engine event log to the system clipboard |
| **Mouse Wheel** | Scroll the Swarms list, Piece Matrix, Active Peer Swarm table, or Core Engine Log |

---

## Command Console Reference (`[C]`)

| Command | Description |
| :--- | :--- |
| `load <file.torrent>` | Load a single-file or multi-file `.torrent` with automatic bitfield and session fast-resume |
| `magnet <uri>` | Resolve metadata over BEP 9/10 (`ut_metadata`) and start downloading |
| `remove` / `rm` | Stop and remove the selected swarm and purge it from `session.resume` |
| `port <1024..65535>` | Set and persist the inbound listening port (default **`60006`**) |
| `seq on` / `seq off` | Toggle sequential piece downloading for streaming media/ISOs |
| `ban <ip_or_cidr>` | Immediately block an IPv4/IPv6 address or CIDR range (e.g., `ban 203.0.113.0/24`) |
| `blocklist <path>` | Load and persist a PeerGuardian `.p2p` or IPv4/IPv6 CIDR blocklist file into `security.resume` |
| `blocklist replace <path>` | Clear existing persisted blocklist rules and replace them with `<path>` |
| `blocklist clear` | Clear all active and persisted blocklist rules |
| `limit <down_kbps> <up_kbps>` | Set global token-bucket download and upload speed caps in KB/s (`0` = unlimited) |
| `proxy <host> <port> [user pass]` | Route outbound peer connections through a SOCKS5 proxy with remote DNS |
| `proxy off` | Disable SOCKS5 proxy and use direct connections |
| `create <src_file> <out.torrent> <tracker_url>` | Create a Bencoded `.torrent` file from a local file |
| `rss <feed_url> <pattern>` | Fetch an RSS feed and automatically queue matching `magnet:` releases |
