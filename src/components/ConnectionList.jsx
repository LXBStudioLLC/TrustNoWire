import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getThreatScore } from "../utils/threatScore";
import ConnectionRow from "./ConnectionRow";

export default function ConnectionList({ connections, theme, displayMode, onSelectConn, trustedProcesses, onTrustProcess }) {
  const [contextMenu, setContextMenu] = useState(null);

  const getScore = (c) => c.threatScore ?? getThreatScore(c);

  // Default sort: threats first (descending), then alphabetical by process name
  const sorted = [...connections].sort((a, b) => {
    const diff = getScore(b) - getScore(a);
    return diff !== 0 ? diff : (a.process || "").localeCompare(b.process || "");
  });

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

  const isTrusted = (proc) => trustedProcesses?.has(proc?.toLowerCase());

  return (
    <div>
      {/* Live indicator */}
      <div style={{
        display: "flex", padding: "5px 14px", alignItems: "center", justifyContent: "flex-end",
        borderBottom: `1px solid ${theme.borderDim}`,
        position: "sticky", top: 0, zIndex: 3, background: theme.surface,
      }}>
        <span style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <span style={{ fontSize: 9, color: theme.textDim }}>{connections.length}</span>
          <span style={{
            width: 5, height: 5, borderRadius: "50%",
            background: theme.success,
            boxShadow: `0 0 4px ${theme.success}`,
            animation: "pulse 2s ease infinite",
          }} />
          <span style={{ fontSize: 8, letterSpacing: 1, color: theme.success, fontWeight: 700 }}>LIVE</span>
        </span>
      </div>

      {sorted.map((conn) => (
        <ConnectionRow
          key={conn.id}
          conn={conn}
          displayMode={displayMode}
          theme={theme}
          trusted={isTrusted(conn.process)}
          onClick={() => onSelectConn(conn)}
          onContextMenu={(e) => handleContextMenu(e, conn)}
        />
      ))}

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
              label: isTrusted(contextMenu.conn.process)
                ? `\u2716 Untrust "${contextMenu.conn.process}"`
                : `\u2714 Trust "${contextMenu.conn.process}"`,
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
            ...(contextMenu.conn.hostname && contextMenu.conn.hostname !== contextMenu.conn.ip ? [{
              label: `\u{1F4CB} Copy hostname`,
              action: () => navigator.clipboard.writeText(contextMenu.conn.hostname),
            }] : []),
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
