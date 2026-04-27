# Changelog

All notable changes to TrustNoWire are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project adheres to [Semantic Versioning](https://semver.org/).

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
