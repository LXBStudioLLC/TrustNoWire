import { COUNTRIES } from "./countries";

export const FLAG_LABELS = {
  "vt-malicious": { label: "VT MALICIOUS", color: "danger", icon: "\u{1F9A0}" },
  "unknown-process": { label: "UNKNOWN BINARY", color: "danger", icon: "\u26D4" },
  "high-outbound": { label: "HIGH OUTBOUND", color: "warning", icon: "\u{1F4E4}" },
  "non-standard-port": { label: "ODD PORT", color: "warning", icon: "\u{1F50C}" },
  "vps-host": { label: "VPS HOST", color: "warning", icon: "\u{1F5A5}\uFE0F" },
  "young-domain": { label: "NEW DOMAIN", color: "danger", icon: "\u{1F195}" },
  "new-cert": { label: "FRESH CERT", color: "warning", icon: "\u{1F4DC}" },
  "telemetry": { label: "TELEMETRY", color: "warning", icon: "\u{1F4E1}" },
  "data-exfil-pattern": { label: "EXFIL PATTERN", color: "danger", icon: "\u{1F6A8}" },
  "suspicious-ratio": { label: "ODD RATIO", color: "warning", icon: "\u2696\uFE0F" },
};

export const getThreatScore = (conn) => {
  let s = 0;
  const ct = COUNTRIES[conn.country];
  if (ct?.trust === "low") s += 30;
  if (ct?.trust === "med") s += 10;
  if (conn.flags.includes("vt-malicious")) s += 30;
  if (conn.flags.includes("unknown-process")) s += 25;
  if (conn.flags.includes("young-domain")) s += 20;
  if (conn.flags.includes("high-outbound")) s += 10;
  if (conn.flags.includes("non-standard-port")) s += 10;
  if (conn.flags.includes("vps-host")) s += 10;
  if (conn.flags.includes("data-exfil-pattern")) s += 20;
  if (conn.flags.includes("new-cert")) s += 10;
  if (conn.bytesOut > conn.bytesIn * 10) s += 15;
  return Math.min(s, 100);
};
