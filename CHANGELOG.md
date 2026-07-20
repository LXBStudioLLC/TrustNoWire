# Changelog

All notable changes to TrustNoWire are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project adheres to [Semantic Versioning](https://semver.org/).

## [1.1.0] — 2026-07-20

The "every connection" release: UDP and IPv6 land, DNS queries get real process attribution, and the UI goes event-driven. No breaking changes; existing installs upgrade in place.

### Added

- **UDP connection rows.** UDP flows observed on the wire now appear in the connection table, attributed to their owning process via `GetExtendedUdpTable` (IPv4 + IPv6). Rows show while the owning socket is open; QUIC (UDP/443) and DNS (UDP/53) get their own protocol labels.
- **IPv6 TCP connections.** The OS-table query now also reads the IPv6 TCP table — v6 connections were previously invisible in the list.
- **DNS process attribution.** Each DNS log entry now shows which process issued the query, matched per-packet through the query's ephemeral source port. The "process" column no longer reads "—".
- **Windows toast notifications.** The Settings toggle is now wired: a toast fires when a new high-severity threat (score ≥ 60) appears. Processes you've marked trusted are suppressed, and each process+destination pair only notifies once.
- **CSV / JSON export.** Settings → Export writes the current connection table and DNS log to your Downloads folder.
- **Promiscuous-capture toggle.** Packet capture now defaults to non-promiscuous — it sees only this machine's traffic. Shared-segment capture (other devices' traffic on open Wi-Fi) is an explicit opt-in with a disclosure, matching how geo lookup and VirusTotal already work.
- **Single-instance guard.** Launching a second copy now focuses the existing window instead of fighting over the capture handle.

### Changed

- **Event-driven UI.** The backend pushes connection, DNS, and bandwidth updates to the frontend; the three per-second polling loops are gone. While minimized to tray the UI skips rendering entirely and resyncs on restore.
- **Reverse DNS moved off the refresh thread.** Hostname lookups run on a dedicated worker; a slow DNS server can no longer stall connection refreshes (previously up to 30 s of frozen data).
- **Threat-flag pills for outbound ratio are now mutually exclusive.** Above 10× outbound/inbound, `ODD RATIO` (worth 15) replaces `HIGH OUTBOUND` (worth 10) instead of stacking with it — one pill, same net score, monotonic in the ratio.
- **Standard-port list expanded** with common UDP service ports (DHCP, NTP, NetBIOS, SSDP, LLMNR, IKE/IPsec, STUN) so everyday Windows chatter doesn't trip the odd-port flag.
- **DNS log capacity raised** from 500 to 5,000 entries (bounded ring buffer).
- **Threat score has a single authority.** The frontend's fallback scorer (which could disagree with the backend, most visibly in the detail panel) is removed; every component reads the Rust-computed score.

### Fixed

- **VLAN-tagged frames are no longer dropped.** 802.1Q (and QinQ) tags are unwrapped, so tagged corporate/managed networks get bandwidth and DNS visibility.
- **IPv6 packets with extension headers now parse.** The extension-header chain (Hop-by-Hop, Routing, Fragment, Destination Options, AH) is walked to the transport layer; previously any such packet was invisible.
- **Non-TCP/UDP traffic counts toward bandwidth.** ICMP, ICMPv6 (Router Advertisements etc.), and other IP protocols were silently excluded from the IN/OUT totals.
- **Malformed IPv4 packets with an illegal header length (IHL < 20) are rejected** instead of being misparsed.
- **Geo lookups skip non-routable destinations** (multicast, broadcast, link-local), so UDP flows to mDNS/SSDP no longer burn rate-limited ipinfo.io queries.
- **DNS log entry IDs can no longer collide** when two responses for the same domain arrive in the same millisecond (A + AAAA back-to-back caused React key warnings).
- **Adapter names are validated** against the OS adapter list before a capture starts.
- **First bandwidth sample no longer spikes.** The graph baseline initializes from the first reading instead of zero, so launching mid-session doesn't draw everything-captured-so-far as one burst.

### Internal / Plumbing

- Packet parsers (IHL validation, VLAN unwrap, IPv6 extension-header walk) are now covered by unit tests, alongside the existing threat-scoring tests (9 total).
- ESLint now ignores `src-tauri` build output; the source tree lints clean.

## [1.0.1] — 2026-04-27

A security-and-correctness pass driven by an end-to-end audit. No breaking changes; no removed features. Existing installs upgrade in place.

### Security

- **In-app browser sandbox hardened.** A strict Content Security Policy is now enforced on the embedded WebView, so a hypothetical UI exploit can no longer escalate to admin code execution. The previous build had no CSP at all.
- **External-link surface area locked down.** The shell-open capability is now scoped to a single allow-listed URL (`https://lxb-studio.com`, the footer link). Untrusted code in the WebView can no longer use it to launch arbitrary files.
- **Geo lookups moved to HTTPS and made opt-in.** Previous releases sent every remote IP your machine contacted to ip-api.com over plain HTTP, on every refresh. That entire data flow is gone.

### Privacy

- **Geo enrichment is now off by default.** Connection rows show IP and hostname only; country, organization, and ASN columns stay blank until you turn on the toggle in Settings. The toggle includes a verbatim disclosure of what gets transmitted.
- **VirusTotal scans require your own API key.** Same as before — no shared key, no implicit upload of file hashes. The key is now persisted locally so you don't have to re-paste it on each launch.
- **No telemetry.** No analytics calls, no crash beacons, no third-party SDKs. The only network calls TrustNoWire makes on its own are the two opt-in lookups documented in [README.md](README.md#privacy).
- **New Privacy section in the README** spells out what the promiscuous-mode capture sees on shared Wi-Fi, what gets transmitted when each opt-in is enabled, and what data each external service receives.

### Added

- **Geo-lookup toggle** in Settings → Capture Engine. Off by default. Switching it on enables HTTPS lookups via ipinfo.io with a 30-day rolling rate-limiter (caps at 49,000 lookups/month, automatic 1-hour pause if reached).
- **VirusTotal API key persistence** via `tauri-plugin-store`. The key is stored encrypted-in-place at `%APPDATA%/com.trustnowire.app/secrets.json`, reloaded on launch, and never returned to the frontend (Settings shows "Key saved" or "No key" without revealing the value).
- **Clear-key button** in Settings next to Save, so removing a stored key takes one click.
- **`VT MALICIOUS` threat flag.** When VirusTotal flags a binary, the threat score updates immediately and the "WHY THIS IS FLAGGED" panel surfaces the engine detection count.
- **Code signing.** Release builds are now signed via Azure Trusted Signing — every artifact (the inner app, the MSI, the NSIS installer) carries a verified LXB Studio LLC publisher signature. No more SmartScreen "publisher unknown" warnings on first install.

### Changed

- **Expanded-view layout** redesigned: weighted column widths, ellipsis on long hostnames and org names instead of multi-line wrap, removed the redundant Infrastructure column (it was duplicating the Org name), port number moved into the row header alongside PID. Compact and Normal modes are unchanged.

### Fixed

- **Per-connection bandwidth counters no longer under-report.** On busy connections the periodic refresh used to drop in-flight byte counts during the swap; counters are now decoupled from the display list and survive every refresh cycle.
- **Threat score no longer double-counts the high-outbound-ratio condition.** Connections with very high outbound-to-inbound ratios used to get penalised twice for the same observation. Score curves are now monotonic in the underlying signals.
- **Connection counters preserved across IPv6 traffic.** Per-packet attribution previously skipped IPv6 entirely; bandwidth from v6 destinations is now included.
- **Caches no longer leak memory.** DNS map, geo cache, VT cache, hash cache, and process cache are all bounded with sensible LRU caps; the process cache also evicts stale PIDs.
- **Settings — toggle props missing on the main window.** The geo-lookup toggle's React props were only being passed in widget mode; the toggle didn't respond to clicks in the normal main window. Fixed during runtime smoke-testing.

### Internal / Plumbing

- DNS process attribution wired through (currently a no-op pending UDP connection-table support, scheduled for v1.1 — DNS log entries will start showing the issuing process automatically once that lands; no further user action needed).

---

## [1.0.0] — 2026-02-09

Initial public release. Source-available under [BSL-1.1](LICENSE.md), converts to MIT on 2030-02-09.
