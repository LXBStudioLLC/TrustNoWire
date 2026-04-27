import { COUNTRIES } from "../utils/countries";
import { formatBytes } from "../utils/formatBytes";
import { getThreatScore, FLAG_LABELS } from "../utils/threatScore";
import ThreatMeter from "./ThreatMeter";

export default function ConnectionRow({ conn, displayMode, theme, trusted, onClick, onContextMenu }) {
  const threat = conn.threatScore ?? getThreatScore(conn);
  const c = COUNTRIES[conn.country];
  const isThreat = !trusted && threat >= 30;
  const hasTraffic = (conn.bytesIn || 0) > 0 || (conn.bytesOut || 0) > 0;

  if (displayMode === "compact") {
    return (
      <div
        onClick={onClick}
        onContextMenu={onContextMenu}
        style={{
          display: "grid", gridTemplateColumns: "22px 1fr 22px 30px",
          padding: "4px 12px", gap: 4, alignItems: "center", cursor: "pointer",
          borderBottom: `1px solid ${theme.borderDim}`,
          background: isThreat && threat >= 60 ? `${theme.danger}06` : "transparent",
          transition: "background 0.15s",
        }}
        onMouseEnter={e => e.currentTarget.style.background = theme.primaryGhost}
        onMouseLeave={e => e.currentTarget.style.background = isThreat && threat >= 60 ? `${theme.danger}06` : "transparent"}
      >
        <span style={{ fontSize: 13 }}>{conn.icon}</span>
        <span style={{
          fontSize: 11, color: isThreat ? theme.danger : trusted ? theme.success : theme.textBright,
          fontWeight: isThreat ? 700 : 400, whiteSpace: "nowrap",
          overflow: "hidden", textOverflow: "ellipsis",
        }}>
          {trusted && "\u2714 "}{conn.hostname}
        </span>
        <span style={{ fontSize: 12, textAlign: "center" }}>{c?.flag}</span>
        <ThreatMeter score={trusted ? 0 : threat} theme={theme} compact />
      </div>
    );
  }

  if (displayMode === "expanded") {
    return (
      <div
        onClick={onClick}
        onContextMenu={onContextMenu}
        style={{
          padding: "8px 14px", cursor: "pointer",
          borderBottom: `1px solid ${theme.borderDim}`,
          background: isThreat && threat >= 60 ? `${theme.danger}06` : "transparent",
          transition: "background 0.15s",
        }}
        onMouseEnter={e => e.currentTarget.style.background = theme.primaryGhost}
        onMouseLeave={e => e.currentTarget.style.background = isThreat && threat >= 60 ? `${theme.danger}06` : "transparent"}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 4, gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
            <span style={{ fontSize: 15, flexShrink: 0 }}>{conn.icon}</span>
            <div style={{ minWidth: 0, overflow: "hidden" }}>
              <span style={{ fontSize: 13, fontWeight: isThreat ? 700 : 400, color: isThreat ? theme.danger : trusted ? theme.success : theme.textBright }}>
                {trusted && "\u2714 "}{conn.process}
              </span>
              <span style={{ fontSize: 10, color: theme.textDim, marginLeft: 6 }}>
                PID {conn.pid} &bull; {conn.proto} :{conn.port}
              </span>
            </div>
          </div>
          <ThreatMeter score={trusted ? 0 : threat} theme={theme} />
        </div>
        <div style={{
          display: "grid",
          gridTemplateColumns: "minmax(0, 2fr) minmax(0, 1.5fr) minmax(0, 1fr)",
          gap: 8, marginLeft: 24,
        }}>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: 9, color: theme.textDim, letterSpacing: 1 }}>DESTINATION</div>
            <div title={conn.hostname} style={{ fontSize: 11, color: theme.text, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
              {conn.hostname}
            </div>
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: 9, color: theme.textDim, letterSpacing: 1 }}>ORG / COUNTRY</div>
            <div title={conn.org} style={{ fontSize: 11, color: c?.trust === "low" ? theme.danger : theme.text, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
              {c?.flag} {conn.org}
            </div>
          </div>
          <div style={{ minWidth: 0, textAlign: "right" }}>
            <div style={{ fontSize: 9, color: theme.textDim, letterSpacing: 1 }}>TRAFFIC</div>
            {hasTraffic ? (
              <div style={{ fontSize: 11, fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
                <span style={{ color: theme.primary }}>{"\u2193"}{formatBytes(conn.bytesIn)}</span>
                {" "}
                <span style={{ color: theme.accent }}>{"\u2191"}{formatBytes(conn.bytesOut)}</span>
              </div>
            ) : (
              <div style={{ fontSize: 10, color: theme.textDim }}>{"\u2014"}</div>
            )}
          </div>
        </div>
        {!trusted && conn.flags.length > 0 && (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 3, marginTop: 4, marginLeft: 24 }}>
            {conn.flags.map(f => FLAG_LABELS[f] && (
              <span key={f} style={{
                fontSize: 9, padding: "2px 6px", borderRadius: 2, fontWeight: 700,
                color: theme[FLAG_LABELS[f].color],
                background: `${theme[FLAG_LABELS[f].color]}10`,
                border: `1px solid ${theme[FLAG_LABELS[f].color]}20`,
              }}>{FLAG_LABELS[f].icon} {FLAG_LABELS[f].label}</span>
            ))}
          </div>
        )}
        {trusted && (
          <div style={{ marginTop: 4, marginLeft: 24, fontSize: 9, color: theme.success, fontWeight: 700, letterSpacing: 1 }}>
            TRUSTED PROCESS
          </div>
        )}
      </div>
    );
  }

  // Normal mode
  return (
    <div
      onClick={onClick}
      onContextMenu={onContextMenu}
      style={{
        display: "grid", gridTemplateColumns: "26px 1fr 26px 65px 65px 70px",
        padding: "6px 14px", gap: 5, alignItems: "center", cursor: "pointer",
        borderBottom: `1px solid ${theme.borderDim}`,
        background: isThreat && threat >= 60 ? `${theme.danger}05` : "transparent",
        transition: "background 0.15s",
      }}
      onMouseEnter={e => e.currentTarget.style.background = isThreat ? `${theme.danger}0a` : theme.primaryGhost}
      onMouseLeave={e => e.currentTarget.style.background = isThreat && threat >= 60 ? `${theme.danger}05` : "transparent"}
    >
      <span style={{ fontSize: 14 }}>{conn.icon}</span>
      <div style={{ minWidth: 0 }}>
        <div style={{
          fontSize: 12, fontWeight: isThreat ? 700 : 400,
          color: isThreat ? theme.danger : trusted ? theme.success : theme.textBright,
          whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
        }}>
          {trusted && "\u2714 "}{conn.process}
        </div>
        <div style={{
          fontSize: 10, color: theme.textDim,
          whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
        }}>
          {conn.hostname} &bull; {conn.org}
        </div>
      </div>
      <span style={{ fontSize: 13, textAlign: "center" }}>{c?.flag}</span>
      <div style={{ textAlign: "right" }}>
        {hasTraffic ? (<>
          <div style={{ fontSize: 10, color: theme.primary, fontVariantNumeric: "tabular-nums" }}>
            {"\u2193"}{formatBytes(conn.bytesIn)}
          </div>
          <div style={{ fontSize: 10, color: theme.accent, fontVariantNumeric: "tabular-nums" }}>
            {"\u2191"}{formatBytes(conn.bytesOut)}
          </div>
        </>) : (
          <div style={{ fontSize: 10, color: theme.textDim }}>{"\u2014"}</div>
        )}
      </div>
      <div style={{ fontSize: 10, color: theme.textDim, textAlign: "right" }}>
        {conn.proto} :{conn.port}
      </div>
      <ThreatMeter score={trusted ? 0 : threat} theme={theme} />
    </div>
  );
}
