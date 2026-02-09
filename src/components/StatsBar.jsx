import { formatBytes } from "../utils/formatBytes";

export default function StatsBar({ theme, displayMode, totalIn, totalOut, connCount, procCount, countryCount }) {
  const stats = [
    { label: "IN", value: formatBytes(totalIn), color: theme.primary },
    { label: "OUT", value: formatBytes(totalOut), color: theme.accent },
    { label: "CONN", value: connCount, color: theme.success },
    ...(displayMode !== "compact" ? [
      { label: "PROCS", value: procCount, color: theme.info },
      { label: "COUNTRIES", value: countryCount, color: theme.warning },
    ] : []),
  ];

  return (
    <div style={{
      display: "flex", padding: displayMode === "compact" ? "5px 12px" : "6px 14px", gap: 6,
      borderBottom: `1px solid ${theme.borderDim}`,
    }}>
      {stats.map((s, i) => (
        <div key={i} style={{ flex: 1, textAlign: "center" }}>
          <div style={{ fontSize: 9, letterSpacing: 1.5, color: theme.textDim, marginBottom: 1 }}>{s.label}</div>
          <div style={{
            fontSize: displayMode === "compact" ? 12 : 14,
            fontWeight: 700, color: s.color, fontVariantNumeric: "tabular-nums",
          }}>{s.value}</div>
        </div>
      ))}
    </div>
  );
}
