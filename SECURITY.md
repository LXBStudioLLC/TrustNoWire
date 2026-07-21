# Security Policy

TrustNoWire is a network monitor that runs as Administrator and parses hostile input (raw network traffic) by design. We take reports seriously and we'd rather hear about a problem twice than not at all.

## Supported versions

| Version | Supported |
|---------|-----------|
| Latest release (currently 1.1.x) | ✅ |
| Older releases | ❌ — please upgrade; installers at [trustnowire.com](https://trustnowire.com/) |

There is no auto-update channel (by design — see the [Privacy section of the README](README.md#privacy)), so updating means downloading the latest signed installer.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

- **Preferred:** [GitHub private vulnerability reporting](https://github.com/LXBStudioLLC/TrustNoWire/security/advisories/new) — creates a private thread with the maintainers.
- **Email:** LXBStudio@gmail.com (include "TrustNoWire security" in the subject).
- Machine-readable contact info also lives at [trustnowire.com/.well-known/security.txt](https://trustnowire.com/.well-known/security.txt).

We aim to acknowledge reports within **72 hours** and to ship a fix for confirmed vulnerabilities in the next release, with credit in the changelog if you'd like it.

## What's especially interesting to us

- Anything that turns network input (packets, DNS payloads, connection metadata) into code execution, UI injection, or a crash of the capture/refresh pipeline.
- Escapes from the WebView sandbox (the app enforces a strict CSP and a scoped shell capability — if you can get around either, we want to know).
- Ways to make the signed installer/MSI misbehave, or to make a tampered binary pass the published verification steps.
- Leaks of data the privacy model says never leaves the machine.

## Verifying official builds

Every release artifact is Authenticode-signed by **LXBSTUDIO LLC** (Azure Trusted Signing) and its SHA-256 is published in two independent places: the [GitHub release](https://github.com/LXBStudioLLC/TrustNoWire/releases) and [trustnowire.com](https://trustnowire.com/#verify). If those two sources ever disagree, treat it as a security incident and report it.
