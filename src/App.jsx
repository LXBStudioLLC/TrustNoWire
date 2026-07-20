import { useState, useEffect, useRef } from "react";
import { getCurrentWindow, LogicalSize, LogicalPosition } from "@tauri-apps/api/window";
import { availableMonitors } from "@tauri-apps/api/window";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-shell";
import { THEMES } from "./themes";
import { useSettings } from "./hooks/useSettings";
import { useBandwidth } from "./hooks/useBandwidth";
import { useConnections } from "./hooks/useConnections";
import { useDns } from "./hooks/useDns";

const appWindow = getCurrentWindow();
const MODE_SIZES = {
  compact:  { width: 460, height: 550 },
  normal:   { width: 580, height: 700 },
  expanded: { width: 720, height: 800 },
};
import Header from "./components/Header";
import StatsBar from "./components/StatsBar";
import BandwidthGraph from "./components/BandwidthGraph";
import ConnectionList from "./components/ConnectionList";
import ConnectionDetail from "./components/ConnectionDetail";
import DnsLog from "./components/DnsLog";
import ThreatLog from "./components/ThreatLog";
import SettingsDrawer from "./components/SettingsDrawer";
import WidgetMode from "./components/WidgetMode";
import ScanLine from "./components/ScanLine";
import CornerAccents from "./components/CornerAccents";

export default function App() {
  const { themeName, setThemeName, displayMode, setDisplayMode, opacity, setOpacity, alwaysOnTop, setAlwaysOnTop, notifications, setNotifications, geoEnabled, setGeoEnabled, promiscEnabled, setPromiscEnabled } = useSettings();
  const [activeTab, setActiveTab] = useState("connections");
  const [selectedConn, setSelectedConn] = useState(null);
  const [showSettings, setShowSettings] = useState(false);
  const [systemTime, setSystemTime] = useState(new Date());
  const [alertFlash, setAlertFlash] = useState(false);
  const [isWidget, setIsWidget] = useState(false);
  const toggleWidget = () => setIsWidget(prev => !prev);

  // Trusted processes — persisted in localStorage
  const [trustedProcesses, setTrustedProcesses] = useState(() => {
    try {
      const stored = JSON.parse(localStorage.getItem("tnw-trusted") || "[]");
      return new Set(stored.map(s => s.toLowerCase()));
    } catch { return new Set(); }
  });
  const handleTrustProcess = (procName) => {
    setTrustedProcesses(prev => {
      const next = new Set(prev);
      const key = procName.toLowerCase();
      if (next.has(key)) next.delete(key); else next.add(key);
      localStorage.setItem("tnw-trusted", JSON.stringify([...next]));
      return next;
    });
  };

  const connections = useConnections();
  const dnsLog = useDns();
  const { bandwidthHistory, totals: bwTotals } = useBandwidth();
  const theme = THEMES[themeName];
  const captureStarted = useRef(false);

  // Auto-start packet capture on launch
  useEffect(() => {
    if (captureStarted.current) return;
    captureStarted.current = true;

    const VIRTUAL_KEYWORDS = ["wan miniport", "loopback", "pseudo", "teredo", "isatap", "6to4"];
    const isVirtual = (desc) => VIRTUAL_KEYWORDS.some(kw => (desc || "").toLowerCase().includes(kw));

    (async () => {
      try {
        const status = await invoke("get_app_status");
        if (status.capturing) return; // already running

        const adapters = await invoke("get_adapters");
        if (adapters.length === 0) return;

        // Use saved adapter preference, or first real (non-virtual) adapter
        const saved = localStorage.getItem("tnw-adapter");
        let adapter = adapters.find(a => a.name === saved);
        if (!adapter) adapter = adapters.find(a => !isVirtual(a.description)) || adapters[0];

        await invoke("start_capture", {
          adapter: adapter.name,
          promisc: localStorage.getItem("tnw-promisc") === "true",
        });
        localStorage.setItem("tnw-adapter", adapter.name);
      } catch (e) {
        console.warn("Auto-start capture failed:", e);
      }
    })();
  }, []);

  const threats = connections.filter(c =>
    !trustedProcesses.has((c.process || "").toLowerCase()) && (c.threatScore ?? 0) >= 30
  );
  const threatCount = threats.length;

  // System clock
  useEffect(() => {
    const t = setInterval(() => setSystemTime(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  // Flash alert border when threats are detected. The flash is kicked off
  // a frame later so the effect body doesn't set state synchronously
  // (react-hooks/set-state-in-effect).
  useEffect(() => {
    if (threatCount === 0) return;
    const raf = requestAnimationFrame(() => setAlertFlash(true));
    const t = setTimeout(() => setAlertFlash(false), 1200);
    return () => { cancelAnimationFrame(raf); clearTimeout(t); };
  }, [threatCount]);

  // Resize window based on display mode, widget state, and settings visibility
  useEffect(() => {
    (async () => {
      const size = isWidget
        ? (showSettings ? { width: 460, height: 550 } : { width: 200, height: 290 })
        : MODE_SIZES[displayMode];

      await appWindow.setSize(new LogicalSize(size.width, size.height));

      // Keep window on-screen after resize
      try {
        const scaleFactor = await appWindow.scaleFactor();
        const pos = await appWindow.outerPosition();
        const monitors = await availableMonitors();
        if (monitors.length === 0) return;

        // Physical pixels of the new window size
        const wPx = size.width * scaleFactor;
        const hPx = size.height * scaleFactor;

        // Find the monitor the window center is on (or closest)
        let mon = monitors[0];
        const cx = pos.x + wPx / 2;
        const cy = pos.y + hPx / 2;
        for (const m of monitors) {
          const mx = m.position.x, my = m.position.y;
          const mw = m.size.width, mh = m.size.height;
          if (cx >= mx && cx < mx + mw && cy >= my && cy < my + mh) { mon = m; break; }
        }

        const mx = mon.position.x, my = mon.position.y;
        const mw = mon.size.width, mh = mon.size.height;

        let newX = pos.x, newY = pos.y;
        if (pos.x + wPx > mx + mw) newX = mx + mw - wPx;
        if (pos.y + hPx > my + mh) newY = my + mh - hPx;
        if (newX < mx) newX = mx;
        if (newY < my) newY = my;

        if (newX !== pos.x || newY !== pos.y) {
          await appWindow.setPosition(new LogicalPosition(newX / scaleFactor, newY / scaleFactor));
        }
      } catch (e) {
        console.warn("Reposition check failed:", e);
      }
    })();
  }, [displayMode, isWidget, showSettings]);

  // Apply always-on-top
  useEffect(() => {
    appWindow.setAlwaysOnTop(alwaysOnTop);
  }, [alwaysOnTop]);

  // Sync geo-lookup toggle to backend on mount and on change.
  // Backend defaults to disabled; this hook is the single source of truth
  // for re-enabling on app restart from localStorage.
  useEffect(() => {
    invoke("set_geo_enabled", { enabled: !!geoEnabled }).catch(e => {
      console.warn("set_geo_enabled failed:", e);
    });
  }, [geoEnabled]);

  // Sync notification toggle to backend (toasts fire from the refresh thread)
  useEffect(() => {
    invoke("set_notifications_enabled", { enabled: !!notifications }).catch(e => {
      console.warn("set_notifications_enabled failed:", e);
    });
  }, [notifications]);

  // Mirror the trusted-process list so backend toasts suppress the same
  // processes the Threats tab does
  useEffect(() => {
    invoke("set_trusted_processes", { processes: [...trustedProcesses] }).catch(e => {
      console.warn("set_trusted_processes failed:", e);
    });
  }, [trustedProcesses]);

  const totalIn = bwTotals.in;
  const totalOut = bwTotals.out;
  const procCount = new Set(connections.map(c => c.process)).size;
  const countryCount = new Set(connections.map(c => c.country)).size;

  // Widget mode — ultra-small sentinel
  if (isWidget) {
    return (
      <div style={{
        width: "100%", height: "100vh",
        background: theme.bg,
        fontFamily: "'JetBrains Mono', 'Consolas', monospace",
        color: theme.text,
        overflow: "hidden", position: "relative",
        border: `1px solid ${alertFlash && threatCount > 0 ? theme.danger + "60" : theme.border}`,
        borderRadius: 4,
        opacity: opacity,
        transition: "border-color 0.3s, opacity 0.2s",
      }}>
        {showSettings && (
          <SettingsDrawer
            theme={theme}
            themeName={themeName}
            setThemeName={setThemeName}
            displayMode={displayMode}
            setDisplayMode={setDisplayMode}
            opacity={opacity}
            setOpacity={setOpacity}
            alwaysOnTop={alwaysOnTop}
            setAlwaysOnTop={setAlwaysOnTop}
            notifications={notifications}
            setNotifications={setNotifications}
            geoEnabled={geoEnabled}
            setGeoEnabled={setGeoEnabled}
            promiscEnabled={promiscEnabled}
            setPromiscEnabled={setPromiscEnabled}
            onClose={() => setShowSettings(false)}
          />
        )}
        <WidgetMode
          theme={theme}
          threatCount={threatCount}
          threats={threats}
          alertFlash={alertFlash}
          connections={connections}
          totalIn={totalIn}
          totalOut={totalOut}
          procCount={procCount}
          countryCount={countryCount}
          bandwidthHistory={bandwidthHistory}
          onExpand={toggleWidget}
          onSettingsClick={() => setShowSettings(true)}
        />
      </div>
    );
  }

  return (
    <div style={{
      width: "100%", height: "100vh",
      background: theme.bg,
      fontFamily: "'JetBrains Mono', 'Consolas', monospace",
      color: theme.text,
      display: "flex", flexDirection: "column",
      overflow: "hidden", position: "relative",
      border: `1px solid ${alertFlash ? theme.danger + "60" : theme.border}`,
      animation: alertFlash ? "alertPulse 0.3s ease 3" : undefined,
      transition: "border-color 0.3s, opacity 0.2s",
      opacity: opacity,
    }}>
      <ScanLine theme={theme} />
      <CornerAccents theme={theme} />

      {showSettings && (
        <SettingsDrawer
          theme={theme}
          themeName={themeName}
          setThemeName={setThemeName}
          displayMode={displayMode}
          setDisplayMode={setDisplayMode}
          opacity={opacity}
          setOpacity={setOpacity}
          alwaysOnTop={alwaysOnTop}
          setAlwaysOnTop={setAlwaysOnTop}
          notifications={notifications}
          setNotifications={setNotifications}
          geoEnabled={geoEnabled}
          setGeoEnabled={setGeoEnabled}
          promiscEnabled={promiscEnabled}
          setPromiscEnabled={setPromiscEnabled}
          onClose={() => setShowSettings(false)}
        />
      )}
      {selectedConn && (
        <ConnectionDetail
          conn={selectedConn}
          theme={theme}
          onClose={() => setSelectedConn(null)}
          trusted={trustedProcesses.has((selectedConn.process || "").toLowerCase())}
          onTrustProcess={handleTrustProcess}
        />
      )}

      <Header
        theme={theme}
        displayMode={displayMode}
        threatCount={threatCount}
        systemTime={systemTime}
        onSettingsClick={() => setShowSettings(true)}
        onWidgetToggle={toggleWidget}
      />

      <StatsBar
        theme={theme}
        displayMode={displayMode}
        totalIn={totalIn}
        totalOut={totalOut}
        connCount={connections.length}
        procCount={procCount}
        countryCount={countryCount}
      />

      <BandwidthGraph
        theme={theme}
        displayMode={displayMode}
        bandwidthHistory={bandwidthHistory}
      />

      {/* Tabs */}
      <div style={{ display: "flex", borderBottom: `1px solid ${theme.borderDim}` }}>
        {[
          { id: "connections", label: "\u2B21 CONNECTIONS" },
          { id: "threats", label: `\u26A0 THREATS${threatCount > 0 ? ` (${threatCount})` : ""}` },
          { id: "dns", label: "\u25C8 DNS" },
        ].map(tab => (
          <button key={tab.id} onClick={() => { setActiveTab(tab.id); setSelectedConn(null); }} style={{
            flex: 1, padding: "6px 0", border: "none", cursor: "pointer", fontFamily: "inherit",
            background: activeTab === tab.id ? theme.primaryGhost : "transparent",
            borderBottom: activeTab === tab.id
              ? `2px solid ${tab.id === "threats" && threatCount > 0 ? theme.danger : theme.primary}`
              : "2px solid transparent",
            color: activeTab === tab.id
              ? (tab.id === "threats" && threatCount > 0 ? theme.danger : theme.primary)
              : (tab.id === "threats" && threatCount > 0 ? `${theme.danger}88` : theme.textDim),
            fontSize: 11, letterSpacing: 2, fontWeight: 700,
          }}>{tab.label}</button>
        ))}
      </div>

      {/* Content — fills all remaining vertical space */}
      <div style={{ flex: 1, position: "relative", overflow: "hidden", minHeight: 0 }}>
        <div style={{ height: "100%", overflowY: "auto" }}>
          {activeTab === "connections" && (
            <ConnectionList
              connections={connections}
              theme={theme}
              displayMode={displayMode}
              onSelectConn={setSelectedConn}
              trustedProcesses={trustedProcesses}
              onTrustProcess={handleTrustProcess}
            />
          )}
          {activeTab === "threats" && (
            <ThreatLog
              threats={threats}
              theme={theme}
              displayMode={displayMode}
              onSelectConn={setSelectedConn}
              onTrustProcess={handleTrustProcess}
            />
          )}
          {activeTab === "dns" && (
            <DnsLog theme={theme} displayMode={displayMode} dnsLog={dnsLog} />
          )}
        </div>
      </div>

      {/* Footer */}
      <div style={{
        padding: "4px 14px", display: "flex", justifyContent: "space-between", alignItems: "center",
        borderTop: `1px solid ${theme.borderDim}`,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
          <div style={{
            width: 5, height: 5, borderRadius: "50%",
            background: theme.success, boxShadow: `0 0 5px ${theme.success}`,
            animation: "pulse 2s ease infinite",
          }} />
          <span style={{ fontSize: 9, letterSpacing: 1.5, color: `${theme.success}88` }}>TRUST NO WIRE</span>
        </div>
        <span style={{ fontSize: 9, letterSpacing: 1, color: theme.textDim }}>
          TNW v1.1 &bull; {displayMode.toUpperCase()} &bull;{" "}
          <span
            onClick={() => open("https://lxb-studio.com")}
            style={{ color: theme.primary, cursor: "pointer", letterSpacing: 1 }}
          >LXB STUDIO LLC</span>
        </span>
      </div>
    </div>
  );
}
