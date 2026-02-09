export default function ThreatMeter({ score, theme, compact }) {
  const color = score >= 60 ? theme.danger : score >= 30 ? theme.warning : score >= 10 ? "#bbbb44" : theme.success;
  const label = score >= 60 ? "CRIT" : score >= 30 ? "SUS" : score >= 10 ? "LOW" : "OK";

  if (compact) {
    return <span style={{ fontSize: 10, fontWeight: 700, color, letterSpacing: 1 }}>{score}</span>;
  }

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
      <div style={{ width: 40, height: 3, background: `${theme.text}10`, borderRadius: 2, overflow: "hidden" }}>
        <div style={{
          height: "100%", width: `${score}%`, borderRadius: 2,
          background: color, boxShadow: `0 0 4px ${color}60`, transition: "width 0.5s",
        }} />
      </div>
      <span style={{ fontSize: 9, fontWeight: 700, color, letterSpacing: 1, minWidth: 24 }}>{label}</span>
    </div>
  );
}
