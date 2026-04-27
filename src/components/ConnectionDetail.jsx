import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { COUNTRIES } from "../utils/countries";
import { formatBytes } from "../utils/formatBytes";
import { getThreatScore, FLAG_LABELS } from "../utils/threatScore";

export default function ConnectionDetail({ conn, theme, onClose, trusted, onTrustProcess }) {
  const threat = getThreatScore(conn);
  const [vtScanning, setVtScanning] = useState(false);
  const [vtLocal, setVtLocal] = useState(null);

  const handleScanVt = async () => {
    setVtScanning(true);
    try {
      const result = await invoke("scan_vt", { pid: conn.pid });
      setVtLocal(result);
    } catch (e) {
      setVtLocal({ status: typeof e === "string" ? e : "error", detections: 0, total: 0 });
    }
    setVtScanning(false);
  };

  // Use local scan result if available, otherwise fall back to conn data
  const vtStatus = vtLocal?.status || conn.vtStatus;
  const vtDetections = vtLocal?.detections ?? conn.vtDetections;
  const vtTotal = vtLocal?.total ?? conn.vtTotal;
  const c = COUNTRIES[conn.country];
  const ratio = conn.bytesOut > 0 ? (conn.bytesIn / conn.bytesOut).toFixed(1) : "\u221E";
  const ratioSus = conn.bytesOut > conn.bytesIn * 5;
  const tColor = threat >= 60 ? theme.danger : threat >= 30 ? theme.warning : theme.success;

  return (
    <div style={{
      position: "absolute", inset: 0, zIndex: 20, background: theme.surface,
      backdropFilter: "blur(10px)", animation: "fadeIn 0.2s ease", overflow: "auto",
    }}>
      <div style={{
        padding: "10px 14px", display: "flex", justifyContent: "space-between", alignItems: "flex-start",
        borderBottom: `1px solid ${theme.border}`,
        background: threat >= 60 ? `${theme.danger}08` : theme.primaryGhost,
      }}>
        <div>
          <div style={{
            fontSize: 13, fontWeight: 700,
            color: threat >= 30 ? theme.danger : theme.textBright,
            display: "flex", alignItems: "center", gap: 6,
          }}>
            <span style={{ fontSize: 16 }}>{conn.icon}</span>{conn.process}
            <span style={{ fontSize: 11, color: theme.textDim, fontWeight: 400 }}>PID {conn.pid}</span>
          </div>
          <div style={{ fontSize: 10, color: theme.textDim, marginTop: 2, fontFamily: "inherit" }}>
            {"\u2192"} {conn.ip}:{conn.port}
          </div>
        </div>
        <div style={{ display: "flex", gap: 4 }}>
          <button onClick={handleScanVt} disabled={vtScanning} style={{
            background: theme.primaryGhost,
            border: `1px solid ${theme.info}40`,
            color: theme.info, cursor: vtScanning ? "wait" : "pointer", padding: "4px 8px",
            fontSize: 9, fontFamily: "inherit", borderRadius: 2, fontWeight: 700,
            opacity: vtScanning ? 0.6 : 1,
          }}>{vtScanning ? "\u23F3 SCANNING" : "\u{1F6E1} SCAN VT"}</button>
          <button onClick={() => onTrustProcess?.(conn.process)} style={{
            background: trusted ? `${theme.success}15` : theme.primaryGhost,
            border: `1px solid ${trusted ? theme.success + "40" : theme.border}`,
            color: trusted ? theme.success : theme.textDim, cursor: "pointer", padding: "4px 8px",
            fontSize: 9, fontFamily: "inherit", borderRadius: 2, fontWeight: 700,
          }}>{trusted ? "\u2714 TRUSTED" : "\u2714 TRUST"}</button>
          <button onClick={onClose} style={{
            background: theme.primaryGhost, border: `1px solid ${theme.border}`,
            color: theme.primary, cursor: "pointer", padding: "4px 10px",
            fontSize: 10, fontFamily: "inherit", borderRadius: 2,
          }}>{"\u2715"}</button>
        </div>
      </div>

      <div style={{ padding: "10px 14px", display: "flex", flexDirection: "column", gap: 10 }}>
        {/* Threat Score */}
        <div style={{ padding: "10px 12px", borderRadius: 3, border: `1px solid ${tColor}30`, background: `${tColor}06` }}>
          <div style={{ fontSize: 9, letterSpacing: 2, color: theme.textDim, marginBottom: 6 }}>THREAT ASSESSMENT</div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div style={{ fontSize: 28, fontWeight: 700, color: tColor, lineHeight: 1, textShadow: `0 0 15px ${tColor}40` }}>
              {threat}
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ height: 5, background: `${theme.text}08`, borderRadius: 3, overflow: "hidden", marginBottom: 5 }}>
                <div style={{
                  height: "100%", width: `${threat}%`, borderRadius: 3,
                  background: `linear-gradient(90deg, ${theme.success}, ${theme.warning}, ${theme.danger})`,
                  transition: "width 0.5s",
                }} />
              </div>
              {conn.flags.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 3 }}>
                  {conn.flags.map(f => FLAG_LABELS[f] && (
                    <span key={f} style={{
                      fontSize: 9, padding: "2px 6px", borderRadius: 2, fontWeight: 700, letterSpacing: 0.5,
                      color: theme[FLAG_LABELS[f].color],
                      background: `${theme[FLAG_LABELS[f].color]}12`,
                      border: `1px solid ${theme[FLAG_LABELS[f].color]}25`,
                    }}>{FLAG_LABELS[f].icon} {FLAG_LABELS[f].label}</span>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Intel Grid */}
        <div>
          <div style={{ fontSize: 9, letterSpacing: 2, color: theme.textDim, marginBottom: 6 }}>DESTINATION INTEL</div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 4 }}>
            {[
              { label: "HOSTNAME", value: conn.hostname, mono: true },
              { label: "IP ADDRESS", value: `${conn.ip}:${conn.port}`, mono: true },
              { label: "COUNTRY", value: c ? `${c.flag} ${c.name}` : conn.country, alert: c?.trust === "low" },
              { label: "ORGANIZATION", value: conn.org },
              { label: "ASN", value: conn.asn, mono: true },
              { label: "INFRASTRUCTURE", value: conn.infra, alert: conn.infra === "VPS" },
              { label: "SIGNED BY", value: conn.signer, verified: conn.signer && conn.signer !== "\u2014" },
              { label: "DETECTED BY", value: conn.source.toUpperCase(), mono: true },
            ].map((f, i) => (
              <div key={i} style={{
                padding: "6px 8px", borderRadius: 2,
                background: f.alert ? `${theme.danger}06` : f.verified ? `${theme.success}06` : theme.primaryGhost,
                border: `1px solid ${f.alert ? `${theme.danger}20` : f.verified ? `${theme.success}20` : theme.borderDim}`,
              }}>
                <div style={{ fontSize: 9, letterSpacing: 1.5, color: f.verified ? theme.success : theme.textDim, marginBottom: 2 }}>
                  {f.verified ? "\u2713 " : ""}{f.label}
                </div>
                <div style={{
                  fontSize: 11, color: f.alert ? theme.danger : f.verified ? theme.success : theme.text,
                  fontFamily: "inherit",
                  fontWeight: f.alert || f.verified ? 700 : 400, wordBreak: "break-all",
                }}>{f.value}</div>
              </div>
            ))}
          </div>
        </div>

        {/* VirusTotal */}
        {vtStatus && vtStatus !== "\u2014" && (() => {
          const vtColor = vtStatus === "clean" ? theme.success
            : vtStatus === "malicious" ? theme.danger
            : vtStatus === "suspicious" ? theme.warning
            : vtStatus === "pending" ? theme.info
            : theme.textDim;
          return (
            <div style={{
              padding: "8px 10px", borderRadius: 3,
              border: `1px solid ${vtColor}30`,
              background: `${vtColor}06`,
            }}>
              <div style={{ fontSize: 9, letterSpacing: 2, color: theme.textDim, marginBottom: 5 }}>
                {"\u{1F6E1}"} VIRUSTOTAL SCAN
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div style={{
                  fontSize: 11, fontWeight: 700, color: vtColor,
                  padding: "3px 8px", borderRadius: 2,
                  background: `${vtColor}12`,
                  border: `1px solid ${vtColor}25`,
                  letterSpacing: 1, textTransform: "uppercase",
                }}>
                  {vtStatus === "clean" ? "\u2714 CLEAN"
                    : vtStatus === "malicious" ? `\u26A0 ${vtDetections}/${vtTotal} DETECTED`
                    : vtStatus === "suspicious" ? `\u26A0 ${vtDetections}/${vtTotal} SUSPICIOUS`
                    : vtStatus === "not-found" ? "NOT IN DATABASE"
                    : vtStatus === "pending" ? "\u23F3 SCANNING..."
                    : vtStatus === "error" ? "SCAN ERROR"
                    : vtStatus}
                </div>
                {vtTotal > 0 && (
                  <div style={{ fontSize: 10, color: theme.textDim }}>
                    {vtDetections === 0 ? `0/${vtTotal} engines flagged` : `${vtDetections} of ${vtTotal} engines flagged this file`}
                  </div>
                )}
              </div>
            </div>
          );
        })()}

        {/* Traffic */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 4 }}>
          {[
            { label: "\u2193 RECEIVED", value: formatBytes(conn.bytesIn), color: theme.primary },
            { label: "\u2191 SENT", value: formatBytes(conn.bytesOut), color: theme.accent },
            { label: "RATIO", value: `${ratio}:1`, color: ratioSus ? theme.danger : theme.text, alert: ratioSus },
          ].map((f, i) => (
            <div key={i} style={{
              padding: "7px 8px", borderRadius: 2, textAlign: "center",
              background: f.alert ? `${theme.danger}06` : theme.primaryGhost,
              border: `1px solid ${f.alert ? `${theme.danger}20` : theme.borderDim}`,
            }}>
              <div style={{ fontSize: 9, letterSpacing: 1.5, color: theme.textDim, marginBottom: 3 }}>{f.label}</div>
              <div style={{ fontSize: 15, fontWeight: 700, color: f.color }}>{f.value}</div>
              {f.alert && <div style={{ fontSize: 8, color: theme.danger, marginTop: 1 }}>{"\u26A0"} MORE OUT THAN IN</div>}
            </div>
          ))}
        </div>

        {/* Why Flagged */}
        {threat >= 30 && (
          <div style={{ padding: "8px 10px", borderRadius: 3, border: `1px solid ${theme.warning}20`, background: `${theme.warning}04` }}>
            <div style={{ fontSize: 9, letterSpacing: 2, color: theme.warning, marginBottom: 5 }}>{"\u26A1"} WHY THIS IS FLAGGED</div>
            <div style={{ fontSize: 11, color: theme.text, lineHeight: 1.6 }}>
              {conn.flags.includes("vt-malicious") && <div>&bull; <b style={{ color: theme.danger }}>VirusTotal</b> flagged this binary as malicious ({conn.vtDetections}/{conn.vtTotal} engines)</div>}
              {c?.trust === "low" && <div>&bull; Destination in <b style={{ color: theme.danger }}>{c.name}</b> — high-risk jurisdiction</div>}
              {conn.flags.includes("young-domain") && <div>&bull; Domain only <b style={{ color: theme.danger }}>{conn.domainAge}</b> old — throwaway infrastructure</div>}
              {conn.flags.includes("unknown-process") && <div>&bull; <b style={{ color: theme.danger }}>{conn.process}</b> not recognized and unsigned/unverified</div>}
              {conn.flags.includes("high-outbound") && <div>&bull; Sending <b style={{ color: theme.danger }}>{formatBytes(conn.bytesOut)}</b> — potential exfiltration</div>}
              {conn.flags.includes("vps-host") && <div>&bull; Hosted on <b style={{ color: theme.danger }}>{conn.org}</b> — cheap VPS</div>}
              {conn.flags.includes("non-standard-port") && <div>&bull; Port <b style={{ color: theme.danger }}>{conn.port}</b> — non-standard</div>}
              {conn.flags.includes("data-exfil-pattern") && <div>&bull; Matches <b style={{ color: theme.danger }}>data exfiltration</b> traffic pattern</div>}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
