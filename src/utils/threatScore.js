export const FLAG_LABELS = {
  "vt-malicious": { label: "VT MALICIOUS", color: "danger", icon: "\u{1F9A0}" },
  "unknown-process": { label: "UNKNOWN BINARY", color: "danger", icon: "⛔" },
  "high-outbound": { label: "HIGH OUTBOUND", color: "warning", icon: "\u{1F4E4}" },
  "non-standard-port": { label: "ODD PORT", color: "warning", icon: "\u{1F50C}" },
  "vps-host": { label: "VPS HOST", color: "warning", icon: "\u{1F5A5}️" },
  "young-domain": { label: "NEW DOMAIN", color: "danger", icon: "\u{1F195}" },
  "new-cert": { label: "FRESH CERT", color: "warning", icon: "\u{1F4DC}" },
  "telemetry": { label: "TELEMETRY", color: "warning", icon: "\u{1F4E1}" },
  "data-exfil-pattern": { label: "EXFIL PATTERN", color: "danger", icon: "\u{1F6A8}" },
  "suspicious-ratio": { label: "ODD RATIO", color: "warning", icon: "⚖️" },
};

// The Rust backend (analysis/threat.rs) is the single authority on threat
// scores — it sees signer/safe-pairing context the frontend doesn't. The
// old JS fallback here computed a different (often higher) score for the
// same connection; components now read conn.threatScore directly.
