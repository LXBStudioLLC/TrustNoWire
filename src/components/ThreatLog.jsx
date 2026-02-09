import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { formatBytes } from "../utils/formatBytes";
import { getThreatScore, FLAG_LABELS } from "../utils/threatScore";
import { COUNTRIES } from "../utils/countries";

export default function ThreatLog({ threats, theme, displayMode, onSelectConn, onTrustProcess }) {
  const [contextMenu, setContextMenu] = useState(null);

  // Close context menu on click anywhere
  useEffect(() => {
    if (!contextMenu) return;
    const close = () => setContextMenu(null);
    window.addEventListener("click", close);
    return () => window.removeEventListener("click", close);
  }, [contextMenu]);

  const handleContextMenu = (e, conn) => {
    e.preventDefault();
    setContextMenu({ x: e.clientX, y: e.clientY, conn });
  };
  if (threats.length === 0) {
    return (
      <div style={{
        padding: "30px 14px", textAlign: "center",
      }}>
        <div style={{ fontSize: 24, marginBottom: 8, opacity: 0.4 }}>{"\u2705"}</div>
        <div style={{ fontSize: 12, color: theme.success, fontWeight: 700, letterSpacing: 1 }}>ALL CLEAR</div>
        <div style={{ fontSize: 10, color: theme.textDim, marginTop: 4 }}>No threats detected</div>
      </div>
    );
  }

  return (
    <div>
      <div style={{
        padding: "5px 14px", display: "flex", justifyContent: "space-between", alignItems: "center",
        borderBottom: `1px solid ${theme.borderDim}`,
        position: "sticky", top: 0, zIndex: 3, background: theme.surface,
      }}>
        <span style={{ fontSize: 9, letterSpacing: 1, color: theme.danger, fontWeight: 700 }}>
          {"\u26A0"} {threats.length} THREAT{threats.length !== 1 ? "S" : ""} DETECTED
        </span>
      </div>
      {threats.map((conn) => {
        const threat = conn.threatScore ?? getThreatScore(conn);
        const c = COUNTRIES[conn.country];
        return (
          <div
            key={conn.id}
            onClick={() => onSelectConn(conn)}
            onContextMenu={(e) => handleContextMenu(e, conn)}
            style={{
              padding: "8px 14px", cursor: "pointer",
              borderBottom: `1px solid ${theme.borderDim}`,
              background: threat >= 60 ? `${theme.danger}08` : `${theme.warning}06`,
              transition: "background 0.15s",
            }}
            onMouseEnter={e => e.currentTarget.style.background = `${theme.danger}12`}
            onMouseLeave={e => e.currentTarget.style.background = threat >= 60 ? `${theme.danger}08` : `${theme.warning}06`}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <span style={{ fontSize: 14 }}>{conn.icon}</span>
                <span style={{
                  fontSize: 12, fontWeight: 700,
                  color: threat >= 60 ? theme.danger : theme.warning,
                }}>{conn.process}</span>
                <span style={{ fontSize: 10, color: theme.textDim }}>PID {conn.pid}</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <button
                  onClick={(e) => { e.stopPropagation(); onTrustProcess?.(conn.process); }}
                  title={`Trust ${conn.process}`}
                  style={{
                    background: theme.primaryGhost, border: `1px solid ${theme.border}`,
                    color: theme.success, cursor: "pointer", padding: "2px 6px",
                    fontSize: 9, fontFamily: "inherit", borderRadius: 2,
                    fontWeight: 700, letterSpacing: 0.5,
                  }}
                >{"\u2714"} TRUST</button>
                <span style={{
                  fontSize: 14, fontWeight: 700,
                  color: threat >= 60 ? theme.danger : theme.warning,
                  textShadow: `0 0 8px ${threat >= 60 ? theme.danger : theme.warning}40`,
                }}>{threat}</span>
              </div>
            </div>
            <div style={{ fontSize: 10, color: theme.textDim, fontFamily: "inherit", marginBottom: 4, marginLeft: 20 }}>
              {"\u2192"} {conn.hostname}:{conn.port}
              {c && <span> {c.flag} {conn.org}</span>}
            </div>
            {conn.flags.length > 0 && (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 3, marginLeft: 20 }}>
                {conn.flags.map(f => FLAG_LABELS[f] && (
                  <span key={f} style={{
                    fontSize: 9, padding: "2px 6px", borderRadius: 2, fontWeight: 700,
                    color: theme[FLAG_LABELS[f].color],
                    background: `${theme[FLAG_LABELS[f].color]}12`,
                    border: `1px solid ${theme[FLAG_LABELS[f].color]}25`,
                  }}>{FLAG_LABELS[f].icon} {FLAG_LABELS[f].label}</span>
                ))}
              </div>
            )}
            {displayMode !== "compact" && (
              <div style={{ display: "flex", gap: 12, marginTop: 4, marginLeft: 20 }}>
                {(conn.bytesIn > 0 || conn.bytesOut > 0) ? (<>
                  <span style={{ fontSize: 10, color: theme.primary }}>{"\u2193"}{formatBytes(conn.bytesIn)}</span>
                  <span style={{ fontSize: 10, color: theme.accent }}>{"\u2191"}{formatBytes(conn.bytesOut)}</span>
                </>) : (
                  <span style={{ fontSize: 10, color: theme.textDim }}>{"\u2014"}</span>
                )}
                <span style={{ fontSize: 10, color: theme.textDim }}>{conn.proto} :{conn.port}</span>
              </div>
            )}
          </div>
        );
      })}

      {/* Context menu */}
      {contextMenu && (
        <div style={{
          position: "fixed",
          left: contextMenu.x, top: contextMenu.y,
          zIndex: 100,
          background: theme.surface,
          border: `1px solid ${theme.border}`,
          borderRadius: 4,
          boxShadow: `0 4px 16px rgba(0,0,0,0.4)`,
          minWidth: 180,
          padding: "4px 0",
        }}>
          {[
            {
              label: `\u2714 Trust "${contextMenu.conn.process}"`,
              action: () => onTrustProcess?.(contextMenu.conn.process),
            },
            {
              label: contextMenu.vtScanning ? "\u23F3 Scanning..."
                : contextMenu.vtResult ? `\u{1F6E1} VT: ${contextMenu.vtResult}`
                : `\u{1F6E1} Scan with VirusTotal`,
              action: () => {
                if (contextMenu.vtScanning) return;
                setContextMenu(prev => ({ ...prev, vtScanning: true }));
                invoke("scan_vt", { pid: contextMenu.conn.pid }).then(r => {
                  const label = r.status === "clean" ? `\u2714 CLEAN (0/${r.total})`
                    : r.status === "malicious" ? `\u26A0 ${r.detections}/${r.total} DETECTED`
                    : r.status === "not-found" ? "Not in database"
                    : r.status;
                  setContextMenu(prev => prev ? { ...prev, vtScanning: false, vtResult: label } : null);
                }).catch(e => {
                  setContextMenu(prev => prev ? { ...prev, vtScanning: false, vtResult: typeof e === "string" ? e : "Error" } : null);
                });
              },
              keepOpen: true,
            },
            {
              label: `\u{1F4CB} Copy IP: ${contextMenu.conn.ip}`,
              action: () => navigator.clipboard.writeText(contextMenu.conn.ip),
            },
            {
              label: `\u{1F50D} View details`,
              action: () => onSelectConn(contextMenu.conn),
            },
          ].map((item, i) => (
            <div key={i} onClick={(e) => { e.stopPropagation(); item.action(); if (!item.keepOpen) setContextMenu(null); }} style={{
              padding: "6px 12px", cursor: "pointer", fontSize: 11,
              color: theme.text, transition: "background 0.1s",
            }}
            onMouseEnter={e => e.currentTarget.style.background = theme.primaryGhost}
            onMouseLeave={e => e.currentTarget.style.background = "transparent"}
            >{item.label}</div>
          ))}
        </div>
      )}
    </div>
  );
}
