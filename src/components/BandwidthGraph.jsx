import { useRef, useEffect, useCallback, useMemo } from "react";

const formatRate = (bytesPerSec) => {
  if (bytesPerSec < 1024) return bytesPerSec + " B/s";
  if (bytesPerSec < 1048576) return (bytesPerSec / 1024).toFixed(1) + " KB/s";
  return (bytesPerSec / 1048576).toFixed(2) + " MB/s";
};

export default function BandwidthGraph({ theme, displayMode, bandwidthHistory }) {
  const canvasRef = useRef(null);

  const drawGraph = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width = canvas.offsetWidth * 2;
    const h = canvas.height = canvas.offsetHeight * 2;
    ctx.scale(2, 2);
    const dw = canvas.offsetWidth, dh = canvas.offsetHeight;
    ctx.clearRect(0, 0, dw, dh);

    // Grid lines
    ctx.strokeStyle = `${theme.primary}12`;
    ctx.lineWidth = 0.5;
    for (let i = 0; i < 4; i++) {
      const y = (dh / 4) * i;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(dw, y); ctx.stroke();
    }

    const maxVal = Math.max(...bandwidthHistory.map(b => Math.max(b.in, b.out)), 100);
    const stepX = dw / (bandwidthHistory.length - 1);

    const hasTraffic = bandwidthHistory.some(b => b.in > 0 || b.out > 0);

    if (hasTraffic) {
      const drawLine = (key, color, fill) => {
        ctx.beginPath();
        bandwidthHistory.forEach((b, i) => {
          const x = i * stepX;
          const scaled = (b[key] / maxVal) * (dh - 8);
          const y = dh - Math.max(scaled, 1);
          i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        });
        ctx.strokeStyle = color; ctx.lineWidth = 1.5; ctx.stroke();
        ctx.lineTo(dw, dh); ctx.lineTo(0, dh); ctx.closePath();
        ctx.fillStyle = fill; ctx.fill();
      };

      drawLine("in", theme.primary, `${theme.primary}20`);
      drawLine("out", theme.accent, `${theme.accent}15`);
    } else {
      // Idle state — no traffic data available
      ctx.fillStyle = theme.textDim;
      ctx.font = "bold 10px 'JetBrains Mono', monospace";
      ctx.textAlign = "center";
      ctx.globalAlpha = 0.4;
      ctx.fillText("\u2022 AWAITING CAPTURE DATA \u2022", dw / 2, dh / 2 - 1);
      ctx.font = "8px 'JetBrains Mono', monospace";
      ctx.globalAlpha = 0.25;
      ctx.fillText("Start packet capture in Settings to see bandwidth", dw / 2, dh / 2 + 11);
      ctx.globalAlpha = 1;
    }
  }, [bandwidthHistory, theme]);

  useEffect(() => { drawGraph(); }, [drawGraph]);

  // Current throughput = latest data point (1 second window)
  const currentIn = useMemo(() => {
    const last = bandwidthHistory[bandwidthHistory.length - 1];
    return last ? last.in : 0;
  }, [bandwidthHistory]);
  const currentOut = useMemo(() => {
    const last = bandwidthHistory[bandwidthHistory.length - 1];
    return last ? last.out : 0;
  }, [bandwidthHistory]);

  if (displayMode === "compact") return null;

  return (
    <div style={{ padding: "5px 14px 6px", borderBottom: `1px solid ${theme.borderDim}` }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 2 }}>
        <span style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim }}>BANDWIDTH</span>
        <div style={{ display: "flex", gap: 10 }}>
          <span style={{ fontSize: 10, color: theme.primary, fontVariantNumeric: "tabular-nums" }}>
            {"\u2193"} {formatRate(currentIn)}
          </span>
          <span style={{ fontSize: 10, color: theme.accent, fontVariantNumeric: "tabular-nums" }}>
            {"\u2191"} {formatRate(currentOut)}
          </span>
        </div>
      </div>
      <div style={{
        height: displayMode === "expanded" ? 50 : 38,
        border: `1px solid ${theme.borderDim}`, borderRadius: 2,
        overflow: "hidden", background: "rgba(0,0,0,0.15)",
      }}>
        <canvas ref={canvasRef} style={{ width: "100%", height: "100%" }} />
      </div>
    </div>
  );
}
