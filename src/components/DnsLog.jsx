export default function DnsLog({ theme, displayMode, dnsLog = [] }) {
  return (
    <div>
      <div style={{
        display: "grid",
        gridTemplateColumns: displayMode === "compact" ? "1fr 36px 90px" : "1fr 44px 110px 100px",
        padding: "5px 14px", gap: 6,
        borderBottom: `1px solid ${theme.borderDim}`,
        position: "sticky", top: 0, zIndex: 3, background: theme.surface,
      }}>
        {(displayMode === "compact"
          ? ["DOMAIN", "TYPE", "IP"]
          : ["DOMAIN", "TYPE", "RESOLVED IP", "PROCESS"]
        ).map((h, i) => (
          <div key={i} style={{ fontSize: 9, letterSpacing: 1.5, color: theme.textDim, fontWeight: 700 }}>{h}</div>
        ))}
      </div>
      {dnsLog.length === 0 && (
        <div style={{
          padding: "24px 14px", textAlign: "center",
          color: theme.textDim, fontSize: 11,
        }}>
          No DNS queries captured yet. Start packet capture in Settings to see DNS traffic.
        </div>
      )}
      {dnsLog.map((entry, i) => (
        <div key={entry.id || i} style={{
          display: "grid",
          gridTemplateColumns: displayMode === "compact" ? "1fr 36px 90px" : "1fr 44px 110px 100px",
          padding: "5px 14px", gap: 6, alignItems: "center",
          borderBottom: `1px solid ${theme.borderDim}`,
          background: entry.suspicious ? `${theme.danger}05` : "transparent",
          animation: `fadeIn 0.2s ease ${i * 0.04}s both`,
        }}>
          <span style={{
            fontSize: 11, fontFamily: "inherit",
            color: entry.suspicious ? theme.danger : theme.text,
            fontWeight: entry.suspicious ? 700 : 400,
            whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
          }}>
            {entry.suspicious && "\u{1F6A8} "}{entry.domain}
          </span>
          <span style={{
            fontSize: 10, fontWeight: 700, letterSpacing: 1,
            color: entry.type === "AAAA" ? theme.info : theme.success,
          }}>{entry.type}</span>
          <span style={{ fontSize: 11, color: theme.textDim, fontFamily: "inherit" }}>{entry.ip}</span>
          {displayMode !== "compact" && (
            <span style={{
              fontSize: 11, color: theme.textDim,
              whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
            }}>{entry.process}</span>
          )}
        </div>
      ))}
    </div>
  );
}
