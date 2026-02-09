import { getCurrentWindow } from "@tauri-apps/api/window";
import logo from "../assets/logo-64.png";

const appWindow = getCurrentWindow();

export default function Header({ theme, displayMode, threatCount, systemTime, onSettingsClick, onWidgetToggle }) {
  return (
    <div
      onMouseDown={(e) => {
        // Only drag from the header bar itself, not from buttons
        if (e.target.tagName !== "BUTTON") {
          appWindow.startDragging();
        }
      }}
      style={{
        padding: displayMode === "compact" ? "8px 12px" : "10px 14px",
        display: "flex", justifyContent: "space-between", alignItems: "center",
        borderBottom: `1px solid ${theme.border}`,
        background: `linear-gradient(180deg, ${theme.primaryGhost} 0%, transparent 100%)`,
        cursor: "grab", userSelect: "none",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <img src={logo} alt="TNW" style={{
          width: displayMode === "compact" ? 20 : 26,
          height: displayMode === "compact" ? 20 : 26,
          filter: `drop-shadow(0 0 6px ${theme.glow})`,
        }} />
        <div>
          <div style={{
            fontSize: displayMode === "compact" ? 11 : 13, fontWeight: 700,
            letterSpacing: 3, color: theme.primary,
            textShadow: `0 0 8px ${theme.glow}`,
          }}>
            TRUST<span style={{ opacity: 0.45 }}>NO</span>WIRE
          </div>
          {displayMode !== "compact" && (
            <div style={{ fontSize: 9, letterSpacing: 2, color: theme.textDim }}>
              EVERY CONNECTION &bull; EVERY BYTE &bull; VERIFIED
            </div>
          )}
        </div>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        {threatCount > 0 && (
          <span style={{
            fontSize: 10, padding: "2px 6px", borderRadius: 2,
            background: `${theme.danger}18`, color: theme.danger,
            border: `1px solid ${theme.danger}35`, fontWeight: 700, letterSpacing: 1,
            animation: "pulse 1.5s ease infinite",
          }}>{"\u26A0"} {threatCount}</span>
        )}
        <div style={{
          fontSize: displayMode === "compact" ? 10 : 11,
          color: theme.primary, fontVariantNumeric: "tabular-nums",
        }}>
          {systemTime.toLocaleTimeString()}
        </div>
        <button onClick={onSettingsClick} style={{
          background: theme.primaryGhost, border: `1px solid ${theme.border}`,
          color: theme.primary, cursor: "pointer", padding: "3px 6px",
          fontSize: 11, borderRadius: 2, fontFamily: "inherit",
        }}>{"\u2699"}</button>
        <button onClick={onWidgetToggle} title="Collapse to widget" style={{
          background: theme.primaryGhost, border: `1px solid ${theme.border}`,
          color: theme.accent, cursor: "pointer", padding: "3px 6px",
          fontSize: 11, borderRadius: 2, fontFamily: "inherit",
        }}>{"\u2199"}</button>
        <button
          onClick={() => appWindow.hide()}
          title="Minimize to tray"
          style={{
            background: theme.primaryGhost, border: `1px solid ${theme.border}`,
            color: theme.primary, cursor: "pointer", padding: "3px 6px",
            fontSize: 11, borderRadius: 2, fontFamily: "inherit",
          }}
        >{"\u2014"}</button>
        <button
          onClick={() => appWindow.close()}
          style={{
            background: theme.primaryGhost, border: `1px solid ${theme.border}`,
            color: theme.danger, cursor: "pointer", padding: "3px 6px",
            fontSize: 11, borderRadius: 2, fontFamily: "inherit",
          }}
        >{"\u2715"}</button>
      </div>
    </div>
  );
}
