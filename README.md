# TrustNoWire

**Trust no wire -- including ours. Here's the proof.**

Real-time network monitoring and threat detection for Windows. TrustNoWire watches every connection, every byte, and every process on your machine -- then shows you exactly what's happening.

Built with Tauri 2 (Rust backend) and React, it runs as a lightweight desktop app with packet capture, DNS logging, threat scoring, and Authenticode verification of every connecting process. Geo enrichment and VirusTotal scanning are **opt-in** — by default no remote-IP or file-hash data leaves your machine.

This source code is public so you can verify exactly what it does on your machine. A network monitor you can't audit is a network monitor you shouldn't trust.

## Screenshots

### Iron Man Theme
| Expanded | Normal | Compact | Widget | Settings |
|----------|--------|---------|--------|----------|
| ![Expanded](screenshots/Trust_No_Wire_IRONMAN_THEME_EXPANDED_MODE.PNG) | ![Normal](screenshots/Trust_No_Wire_IRONMAN_THEME_NORMAL_MODE.PNG) | ![Compact](screenshots/Trust_No_Wire_IRONMAN_THEME_COMPACT_MODE.PNG) | ![Widget](screenshots/Trust_No_Wire_IRONMAN_THEME_WIDGET_MODE.PNG) | ![Settings](screenshots/Trust_No_Wire_IRONMAN_THEME_SETTINGS.PNG) |

### Stealth Theme
| Expanded | Normal | Compact | Widget | Settings |
|----------|--------|---------|--------|----------|
| ![Expanded](screenshots/Trust_No_Wire_STEALTH_THEME_EXPANDED_MODE.PNG) | ![Normal](screenshots/Trust_No_Wire_STEALTH_THEME_NORMAL_MODE.PNG) | ![Compact](screenshots/Trust_No_Wire_STEALTH_THEME_COMPACT_MODE.PNG) | ![Widget](screenshots/Trust_No_Wire_STEALTH_THEME_WIDGET_MODE.PNG) | ![Settings](screenshots/Trust_No_Wire_STEALTH_THEME_SETTINGS.PNG) |

### Cyberpunk Theme
| Expanded | Normal | Compact | Widget | Settings |
|----------|--------|---------|--------|----------|
| ![Expanded](screenshots/Trust_No_Wire_CYBERPUNK_THEME_EXPANDED_MODE.PNG) | ![Normal](screenshots/Trust_No_Wire_CYBERPUNK_THEME_NORMAL_MODE.PNG) | ![Compact](screenshots/Trust_No_Wire_CYBERPUNK_THEME_COMPACT_MODE.PNG) | ![Widget](screenshots/Trust_No_Wire_CYBERPUNK_THEME_WIDGET_MODE.PNG) | ![Settings](screenshots/Trust_No_Wire_CYBERPUNK_THEME_SETTINGS.PNG) |

### Light Theme
| Expanded | Normal | Compact | Widget | Settings |
|----------|--------|---------|--------|----------|
| ![Expanded](screenshots/Trust_No_Wire_LIGHT_THEME_EXPANDED_MODE.PNG) | ![Normal](screenshots/Trust_No_Wire_LIGHT_THEME_NORMAL_MODE.PNG) | ![Compact](screenshots/Trust_No_Wire_LIGHT_THEME_COMPACT_MODE.PNG) | ![Widget](screenshots/Trust_No_Wire_LIGHT_THEME_WIDGET_MODE.PNG) | ![Settings](screenshots/Trust_No_Wire_LIGHT_THEME_SETTINGS.PNG) |

### Matrix Theme
| Expanded | Normal | Compact | Widget | Settings |
|----------|--------|---------|--------|----------|
| ![Expanded](screenshots/Trust_No_Wire_MATRIX_THEME_EXPANDED_MODE.PNG) | ![Normal](screenshots/Trust_No_Wire_MATRIX_THEME_NORMAL_MODE.PNG) | ![Compact](screenshots/Trust_No_Wire_MATRIX_THEME_COMPACT_MODE.PNG) | ![Widget](screenshots/Trust_No_Wire_MATRIX_THEME_WIDGET_MODE.PNG) | ![Settings](screenshots/Trust_No_Wire_MATRIX_THEME_SETTINGS.PNG) |

## Features

- **Live Connection Table** -- Every active TCP connection (IPv4 **and** IPv6) plus observed UDP flows (attributed to their owning process via the OS UDP socket table), with process name, remote IP, port, country (when geo enabled), and Authenticode signature verification. QUIC (UDP/443) and DNS (UDP/53) flows get their own protocol labels.
- **Packet Capture** -- Real-time bandwidth monitoring via Npcap (IPv4 and IPv6, all IP protocols — ICMP and friends count too). 802.1Q VLAN-tagged frames are unwrapped; IPv6 extension headers are walked. Per-connection byte counters are decoupled from the display so refresh cycles don't drop in-flight increments. Live sparkline graph in the header. Promiscuous mode is **off by default** (opt-in via Settings).
- **DNS Logging** -- Captures DNS queries and responses (UDP/53) parsed off the wire, with response IPs, TTLs, and **per-query process attribution** (matched through the query's source port). Domain → IP cache is bounded (LRU, 10k entries); the visible log keeps the last 5,000 queries.
- **Threat Scoring** -- 0-100 risk score per connection, factoring process trust (Authenticode signer, known-binary allowlist, safe-pairing rules), traffic ratios, port standardness, and hosting-provider reputation keywords.
- **VirusTotal Integration (opt-in)** -- Paste an API key in Settings to enable. Auto-scans the **binary file** (SHA256) of any connection scoring ≥ 30 against VirusTotal's file-reputation database; right-click any connection for an on-demand scan. The API key persists across restarts in `%APPDATA%/com.trustnowire.app/secrets.json` and can be cleared from Settings.
- **Geo Enrichment (opt-in)** -- Disabled by default. Toggle it on in Settings → Capture Engine to look up country, organization, and ASN for each remote IP via [ipinfo.io](https://ipinfo.io) over HTTPS. A 30-day rolling rate limiter caps lookups at 49,000 (free-tier safe) and pauses for an hour if reached.
- **Windows Toast Notifications** -- Optional toast alert when a new high-severity threat (score ≥ 60) appears; trusted processes are suppressed and each process+destination only notifies once
- **CSV / JSON Export** -- One click in Settings writes the current connection table and DNS log to your Downloads folder
- **Widget Mode** -- Win7-gadget-style micro dashboard (200x290) showing live stats, bandwidth graph, and top threats at a glance
- **System Tray** -- Minimize to tray with tooltip, left-click restore, right-click menu. While hidden, the UI pauses rendering entirely (the backend keeps monitoring).
- **Single Instance** -- Launching a second copy focuses the existing window instead of fighting over the capture handle
- **5 Themes** -- Iron Man, Stealth, Cyberpunk, Light, Matrix
- **3 Display Modes** -- Compact, Normal, Expanded
- **Frameless Transparent Window** -- Custom title bar, draggable, always-on-top option
- **Admin Elevation** -- Release builds auto-request Administrator via UAC manifest for full network visibility

## System Requirements

- Windows 10 or 11 (64-bit)
- [Npcap](https://npcap.com/) installed (required for packet capture)
- Administrator privileges (for raw packet capture and full process visibility)

## Building from Source

### Prerequisites

- [Rust](https://rustup.rs/) 1.77.2 or later
- [Node.js](https://nodejs.org/) 18 or later
- [Npcap SDK](https://npcap.com/#download) -- extract to `%USERPROFILE%\npcap-sdk\` (build.rs auto-detects `Lib\x64\wpcap.lib`)
- Npcap runtime installed on the machine

### Build

```bash
cd trustnowire
npm install
npm run tauri build
```

The MSI installer, NSIS installer (.exe), and standalone executable will be in `src-tauri/target/release/bundle/`.

> **Note:** use `npm run tauri build` (the canonical pipeline) for any release rebuild. Plain `cargo build --release` from `src-tauri/` does not always re-trigger the frontend embed step, which can produce a binary that loads `localhost:5173` instead of the bundled UI.

**Code signing.** Official LXB Studio releases are signed via Azure Trusted Signing. The build is wired through `bundle.windows.signCommand` in `tauri.conf.json`, which delegates to whatever script the `LXB_SIGN_SCRIPT` environment variable points at (passing `-FilePath`, `-ProductName`, and `-ProductUrl`). If the variable is unset — the normal case for contributors — the hook no-ops and the build produces unsigned artifacts, which is fine for local testing. On the release machine, `LXB_SIGN_SCRIPT` points at a signing wrapper that uses `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` to sign the inner exe, the MSI, and the NSIS installer automatically.

### Development

```bash
npm install
npx tauri dev
```

Note: `tauri dev` runs without admin elevation. Some features (raw capture of SYSTEM processes) require running as Administrator.

## Optional Setup

Both of these are opt-in. The app is fully functional without either — connection tracking, DNS log, threat scoring, packet capture all keep working.

### VirusTotal API Key

1. Create a free account at [virustotal.com](https://www.virustotal.com/) and copy your API key from your profile.
2. Open TrustNoWire → Settings → VirusTotal Auto-Scan, paste the key, click **SAVE**.
3. The key is persisted to `%APPDATA%/com.trustnowire.app/secrets.json` and reloaded on launch. The Settings UI shows "Key saved" but never reveals the value back to the frontend; type a replacement to overwrite, or use **CLEAR** to remove.
4. Auto-scan is rate-limited to roughly 4 requests/minute (free-tier-safe) and only fires for connections scoring ≥ 30 on the threat meter. Manual scans (right-click → Scan with VirusTotal) bypass the auto-scan rate limit.

### Geo Enrichment

Disabled by default. To enable: Settings → Capture Engine → toggle "Enable geo lookup". When on, every uncached remote IP is sent to ipinfo.io over HTTPS. Disable any time to return to fully offline operation; previously cached country/org data stays available, but no new lookups fire.

### MaxMind GeoIP (Offline alternative — feature-gated)

If you'd rather not transmit IPs to ipinfo.io at all, MaxMind's offline databases work as a drop-in replacement (the `geoip` Cargo feature flag is reserved for this; full wiring is on the roadmap):

1. Download GeoLite2-City.mmdb and GeoLite2-ASN.mmdb from [MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
2. Place them in the app data directory
3. Build with `cargo build --features geoip` (frontend still uses the same toggle)

## Privacy

TrustNoWire is built on the premise that you should know exactly what your network monitor does with your data. Here's the full picture.

### Network capture (Npcap)

By default the capture engine opens the selected adapter in **non-promiscuous** mode: it sees only traffic to and from this machine. Promiscuous mode is an opt-in toggle in Settings → Capture Engine. When you enable it on a shared/Wi-Fi network, the capture also sees traffic destined for *other* devices on the same broadcast domain — DNS queries from a roommate's laptop can show up in the DNS log, and their bandwidth contributes to the IN/OUT totals. The toggle says exactly that before you flip it. On a switched/wired network the distinction rarely matters (switches don't forward traffic to ports it isn't destined for).

Captured DNS data lives **in memory only**: a bounded LRU map (≤ 10,000 IP→hostname entries) plus a recent-queries log (≤ 5,000 entries). Nothing is written to disk unless you explicitly use the Export button (which writes to your own Downloads folder), and nothing is transmitted off the machine.

### Geo enrichment (opt-in, HTTPS)

Disabled by default. When enabled in Settings, every uncached remote IP is sent to `ipinfo.io` over HTTPS to resolve country, organization, and ASN. ipinfo.io will see the list of remote IPs your machine connects to. A 30-day rolling counter caps lookups at 49,000 and pauses for an hour when reached.

### VirusTotal (opt-in, requires your API key)

Disabled until you paste a key into Settings. Once enabled, threat-flagged processes (score ≥ 30) are auto-scanned: TrustNoWire reads the binary, computes its SHA256, and queries `https://www.virustotal.com/api/v3/files/{hash}`. VirusTotal sees the hash and your API key — **never the binary itself**, never your IP-level connection data, never the destinations you contact. Your API key persists locally (`%APPDATA%/com.trustnowire.app/secrets.json`) and never round-trips back to the frontend.

### What we don't do

- **No telemetry.** No analytics calls. No crash-reporting beacon. No first-run "phone home".
- **No auto-update channel.** Updates are manual — re-download a signed installer.
- **No ads, no tracking pixels, no third-party SDKs.** The only network calls TrustNoWire makes on its own are the two opt-in lookups documented above. Everything else you see in the connection list is traffic *your other apps* generated, which is the whole point.

The two opt-in network calls are the only routes any data leaves your machine. Verify it yourself — both call sites are at [src-tauri/src/intel/geoip.rs](src-tauri/src/intel/geoip.rs) and [src-tauri/src/intel/virustotal.rs](src-tauri/src/intel/virustotal.rs).

## Architecture

```
src-tauri/src/
  analysis/     -- DNS parsing (with per-query process attribution), process
                   resolution (sysinfo + WMI fallback), threat scoring.
                   tls.rs is a stub (JA3 fingerprinting on the roadmap).
  capture/      -- Npcap packet capture (IPv4 + IPv6, VLAN unwrap, IPv6
                   extension headers). diff.rs queries the OS tables: TCP
                   (IPv4 + IPv6) plus the UDP socket table used for process
                   attribution and UDP row synthesis. etw.rs is a stub.
  intel/        -- GeoIP via ipinfo.io HTTPS, VirusTotal v3 client. asn.rs and
                   reputation.rs are stubs (offline ASN + IP reputation feeds
                   on the roadmap).
  models/       -- Connection, DnsEntry, ProcessInfo data structures
  commands.rs   -- Tauri IPC command handlers, export, refresh pipeline
  state.rs      -- Shared application state (atomic counters, LRU caches,
                   connection table, traffic counters decoupled from display)
  lib.rs        -- App setup, system tray, persistent-store init, event push,
                   reverse-DNS worker, toast notifications, refresh-thread
                   bootstrap

src/
  components/   -- React UI components (Header, ConnectionList, ThreatLog, etc.)
  hooks/        -- Event-subscription hooks (useConnections, useBandwidth,
                   useDns) — backend pushes updates; no polling loops
  utils/        -- Threat flag labels, byte formatting, country codes
  themes/       -- 5 color themes
```

See [CHANGELOG.md](CHANGELOG.md) for the per-release breakdown.

## License

TrustNoWire is source-available under the [Business Source License 1.1](LICENSE.md).

You can read, audit, and build the code for personal use. The license converts to MIT on 2030-02-09. See LICENSE.md for full terms.

## Author
Win 10/11 exe/msi installers @ [TrustNoWire](https://trustnowire.com/)
Built by [LXB Studio LLC](https://lxb-studio.com/)
