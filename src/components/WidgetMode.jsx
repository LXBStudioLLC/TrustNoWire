import { useRef, useEffect, useCallback, useMemo } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-shell";
import { formatBytes } from "../utils/formatBytes";
import logo from "../assets/logo-16.png";

const appWindow = getCurrentWindow();

const formatRate = (bytesPerSec) => {
  if (bytesPerSec < 1024) return bytesPerSec + " B/s";
  if (bytesPerSec < 1048576) return (bytesPerSec / 1024).toFixed(1) + " KB/s";
  return (bytesPerSec / 1048576).toFixed(1) + " MB/s";
};

export default function WidgetMode({
  theme, threatCount, threats,
  connections, totalIn, totalOut, procCount, countryCount,
  bandwidthHistory,
  onExpand, onSettingsClick,
}) {
  const hasThreats = threatCount > 0;
  const statusColor = hasThreats ? theme.danger : theme.success;
  const connCount = connections?.length || 0;
  const topThreats = (threats || []).slice(0, 3);
  const history = useMemo(() => bandwidthHistory || [], [bandwidthHistory]);

  // Current throughput from latest data point
  const last = history[history.length - 1];
  const currentIn = last ? last.in : 0;
  const currentOut = last ? last.out : 0;

  // Mini sparkline canvas
  const canvasRef = useRef(null);
  const drawSparkline = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    canvas.width = canvas.offsetWidth * 2;
    canvas.height = canvas.offsetHeight * 2;
    ctx.scale(2, 2);
    const dw = canvas.offsetWidth, dh = canvas.offsetHeight;
    ctx.clearRect(0, 0, dw, dh);

    if (history.length < 2) return;

    const maxVal = Math.max(...history.map(b => Math.max(b.in, b.out)), 100);
    const stepX = dw / (history.length - 1);

    const drawLine = (key, color, fill) => {
      ctx.beginPath();
      history.forEach((b, i) => {
        const x = i * stepX;
        const scaled = (b[key] / maxVal) * (dh - 2);
        const y = dh - Math.max(scaled, 0.5);
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color; ctx.lineWidth = 1; ctx.stroke();
      ctx.lineTo(dw, dh); ctx.lineTo(0, dh); ctx.closePath();
      ctx.fillStyle = fill; ctx.fill();
    };

    drawLine("in", theme.primary, `${theme.primary}25`);
    drawLine("out", theme.accent, `${theme.accent}18`);
  }, [history, theme]);

  useEffect(() => { drawSparkline(); }, [drawSparkline]);

  const btn = {
    background: "transparent", border: "none",
    color: theme.textDim, cursor: "pointer", padding: "0 3px",
    fontSize: 10, fontFamily: "inherit", flexShrink: 0,
    lineHeight: 1,
  };

  return (
    <div style={{
      width: "100%", height: "100vh",
      display: "flex", flexDirection: "column",
      fontSize: 9, userSelect: "none",
    }}>
      {/* Title bar — draggable */}
      <div
        onMouseDown={(e) => { if (e.target.tagName !== "BUTTON") appWindow.startDragging(); }}
        style={{
          display: "flex", alignItems: "center", padding: "4px 6px",
          borderBottom: `1px solid ${theme.borderDim}`,
          cursor: "grab", flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 4, flex: 1 }}>
          <img src={logo} alt="TNW" style={{
            width: 14, height: 14,
            filter: `drop-shadow(0 0 4px ${theme.glow})`,
          }} />
          <span style={{
            fontSize: 9, fontWeight: 700, letterSpacing: 2,
            color: theme.primary,
            textShadow: `0 0 6px ${theme.glow}`,
          }}>TNW</span>
        </div>
        <button onClick={onExpand} style={btn} title="Expand">{"\u2197"}</button>
        <button onClick={onSettingsClick} style={btn} title="Settings">{"\u2699"}</button>
        <button onClick={() => appWindow.hide()} style={btn} title="Minimize">{"\u2014"}</button>
        <button onClick={() => appWindow.close()} style={{ ...btn, color: theme.danger }} title="Close">{"\u2715"}</button>
      </div>

      {/* Status section */}
      <div style={{
        padding: "6px 8px",
        borderBottom: `1px solid ${theme.borderDim}`,
        background: hasThreats ? `${theme.danger}08` : `${theme.success}06`,
        transition: "background 0.3s",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 3 }}>
          <div style={{
            width: 7, height: 7, borderRadius: "50%",
            background: statusColor,
            boxShadow: `0 0 ${hasThreats ? 6 : 3}px ${statusColor}`,
            animation: hasThreats ? "pulse 1s ease infinite" : "pulse 3s ease infinite",
          }} />
          <span style={{
            fontSize: 8, fontWeight: 700, letterSpacing: 1.5,
            color: statusColor,
          }}>{hasThreats ? "THREATS DETECTED" : "ALL CLEAR"}</span>
        </div>
        <div style={{ display: "flex", gap: 4, fontSize: 8, color: theme.textDim }}>
          <span style={{ color: hasThreats ? theme.danger : theme.success, fontWeight: 700 }}>
            {threatCount} {threatCount === 1 ? "THREAT" : "THREATS"}
          </span>
          <span>{"\u2022"}</span>
          <span style={{ fontWeight: 700, color: theme.text }}>{connCount}</span>
          <span>CONN</span>
        </div>
      </div>

      {/* Bandwidth totals + live rate */}
      <div style={{
        padding: "4px 8px", gap: 4,
        borderBottom: `1px solid ${theme.borderDim}`,
      }}>
        <div style={{ display: "flex", gap: 4 }}>
          <div style={{ flex: 1, textAlign: "center" }}>
            <div style={{ fontSize: 7, letterSpacing: 1, color: theme.textDim }}>{"\u2193"} IN</div>
            <div style={{ fontSize: 10, fontWeight: 700, color: theme.primary, fontVariantNumeric: "tabular-nums" }}>
              {formatBytes(totalIn || 0)}
            </div>
          </div>
          <div style={{ width: 1, background: theme.borderDim }} />
          <div style={{ flex: 1, textAlign: "center" }}>
            <div style={{ fontSize: 7, letterSpacing: 1, color: theme.textDim }}>{"\u2191"} OUT</div>
            <div style={{ fontSize: 10, fontWeight: 700, color: theme.accent, fontVariantNumeric: "tabular-nums" }}>
              {formatBytes(totalOut || 0)}
            </div>
          </div>
        </div>
        {/* Live rate */}
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 2 }}>
          <span style={{ fontSize: 7, color: `${theme.primary}99`, fontVariantNumeric: "tabular-nums" }}>
            {"\u25BC"} {formatRate(currentIn)}
          </span>
          <span style={{ fontSize: 7, color: `${theme.accent}99`, fontVariantNumeric: "tabular-nums" }}>
            {"\u25B2"} {formatRate(currentOut)}
          </span>
        </div>
      </div>

      {/* Sparkline graph */}
      <div style={{
        padding: "3px 8px 4px",
        borderBottom: `1px solid ${theme.borderDim}`,
        flexShrink: 0,
      }}>
        <div style={{
          height: 28, borderRadius: 2,
          overflow: "hidden", background: "rgba(0,0,0,0.15)",
          border: `1px solid ${theme.borderDim}`,
        }}>
          <canvas ref={canvasRef} style={{ width: "100%", height: "100%" }} />
        </div>
      </div>

      {/* Stats */}
      <div style={{
        display: "flex", padding: "4px 8px",
        borderBottom: `1px solid ${theme.borderDim}`,
        fontSize: 8,
      }}>
        <div style={{ flex: 1, display: "flex", gap: 3, alignItems: "center" }}>
          <span style={{ color: theme.textDim }}>PROCS</span>
          <span style={{ fontWeight: 700, color: theme.info }}>{procCount || 0}</span>
        </div>
        <div style={{ flex: 1, display: "flex", gap: 3, alignItems: "center", justifyContent: "flex-end" }}>
          <span style={{ color: theme.textDim }}>CC</span>
          <span style={{ fontWeight: 700, color: theme.warning }}>{countryCount || 0}</span>
        </div>
      </div>

      {/* Threat list */}
      <div style={{ flex: 1, overflow: "hidden", minHeight: 0 }}>
        {topThreats.length > 0 ? (
          <div style={{ padding: "4px 0" }}>
            {topThreats.map((t, i) => {
              const score = t.threatScore || 0;
              const tColor = score >= 60 ? theme.danger : theme.warning;
              const dest = t.hostname && t.hostname !== t.ip ? t.hostname : t.ip;
              const shortDest = dest && dest.length > 18 ? dest.slice(0, 16) + "\u2026" : dest;
              return (
                <div key={i} style={{
                  padding: "3px 8px", fontSize: 8,
                  display: "flex", alignItems: "center", gap: 4,
                  borderBottom: i < topThreats.length - 1 ? `1px solid ${theme.borderDim}` : undefined,
                  background: score >= 60 ? `${theme.danger}06` : "transparent",
                }}>
                  <span style={{ color: tColor, fontWeight: 700, flexShrink: 0 }}>{"\u26A0"}</span>
                  <span style={{
                    color: tColor, fontWeight: 700, flexShrink: 0,
                    maxWidth: 60, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                  }}>{t.process}</span>
                  <span style={{ color: theme.textDim }}>{"\u2192"}</span>
                  <span style={{
                    color: theme.textDim, flex: 1,
                    overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                    fontFamily: "inherit",
                  }}>{shortDest}</span>
                  <span style={{
                    fontSize: 8, fontWeight: 700, color: tColor, flexShrink: 0,
                  }}>{score}</span>
                </div>
              );
            })}
            {threatCount > 3 && (
              <div style={{ padding: "2px 8px", fontSize: 7, color: theme.textDim, textAlign: "center" }}>
                +{threatCount - 3} more
              </div>
            )}
          </div>
        ) : (
          <div style={{
            display: "flex", alignItems: "center", justifyContent: "center",
            height: "100%", flexDirection: "column", gap: 2,
          }}>
            <span style={{ fontSize: 14, opacity: 0.3 }}>{"\u2705"}</span>
            <span style={{ fontSize: 8, color: theme.success, letterSpacing: 1 }}>NO THREATS</span>
          </div>
        )}
      </div>

      {/* Footer */}
      <div style={{
        padding: "3px 8px", display: "flex", alignItems: "center",
        borderTop: `1px solid ${theme.borderDim}`, flexShrink: 0,
      }}>
        <div style={{
          width: 4, height: 4, borderRadius: "50%",
          background: theme.success, boxShadow: `0 0 3px ${theme.success}`,
          animation: "pulse 2s ease infinite", marginRight: 4,
        }} />
        <span style={{ fontSize: 7, letterSpacing: 1, color: `${theme.success}88`, flex: 1 }}>
          TRUST NO WIRE
        </span>
        <span
          onClick={() => open("https://lxb-studio.com")}
          style={{ fontSize: 7, color: theme.primary, cursor: "pointer" }}
        >LXB</span>
      </div>
    </div>
  );
}
