import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { THEMES } from "../themes";
import logo from "../assets/logo-24.png";

const VIRTUAL_KEYWORDS = ["wan miniport", "loopback", "pseudo", "teredo", "isatap", "6to4"];
const isVirtual = (desc) => VIRTUAL_KEYWORDS.some(kw => (desc || "").toLowerCase().includes(kw));

export default function SettingsDrawer({ theme, themeName, setThemeName, displayMode, setDisplayMode, opacity, setOpacity, alwaysOnTop, setAlwaysOnTop, notifications, setNotifications, geoEnabled, setGeoEnabled, promiscEnabled, setPromiscEnabled, onClose }) {
  const [adapters, setAdapters] = useState([]);
  const [selectedAdapter, setSelectedAdapter] = useState(() =>
    localStorage.getItem("tnw-adapter") || ""
  );
  const [capturing, setCapturing] = useState(false);
  const [captureStatus, setCaptureStatus] = useState("");
  const [vtApiKey, setVtApiKey] = useState("");
  const [vtKeyStatus, setVtKeyStatus] = useState("");
  const [haveVtKey, setHaveVtKey] = useState(false);
  const [exportStatus, setExportStatus] = useState("");

  const selectAdapter = (name) => {
    setSelectedAdapter(name);
    localStorage.setItem("tnw-adapter", name);
  };

  // Load adapters on mount + check capture state
  useEffect(() => {
    invoke("get_adapters").then(list => {
      // Sort real adapters first, virtual last
      const sorted = [...list].sort((a, b) => {
        const aVirt = isVirtual(a.description);
        const bVirt = isVirtual(b.description);
        if (aVirt !== bVirt) return aVirt ? 1 : -1;
        return 0;
      });
      setAdapters(sorted);

      // Auto-select: use saved preference if still valid, otherwise first real adapter
      const saved = localStorage.getItem("tnw-adapter");
      if (saved && sorted.some(a => a.name === saved)) {
        setSelectedAdapter(saved);
      } else if (sorted.length > 0) {
        const firstReal = sorted.find(a => !isVirtual(a.description)) || sorted[0];
        selectAdapter(firstReal.name);
      }
    }).catch(e => console.error("Failed to get adapters:", e));

    invoke("get_app_status").then(status => {
      setCapturing(status.capturing);
    }).catch(() => {});

    // Check whether a VT key is persisted — never fetch the key itself
    invoke("get_vt_api_key").then(r => {
      setHaveVtKey(!!r?.keyPresent);
    }).catch(() => {});
  }, []);

  const handleStartCapture = async () => {
    if (!selectedAdapter) return;
    try {
      const msg = await invoke("start_capture", { adapter: selectedAdapter, promisc: !!promiscEnabled });
      setCapturing(true);
      setCaptureStatus(msg);
      setTimeout(() => setCaptureStatus(""), 3000);
    } catch (e) {
      setCaptureStatus(typeof e === "string" ? e : "Failed to start capture");
    }
  };

  const handleStopCapture = async () => {
    try {
      const msg = await invoke("stop_capture");
      setCapturing(false);
      setCaptureStatus(msg);
      setTimeout(() => setCaptureStatus(""), 3000);
    } catch (e) {
      setCaptureStatus(typeof e === "string" ? e : "Failed to stop capture");
    }
  };

  return (
    <div style={{
      position: "absolute", inset: 0, zIndex: 30, background: theme.surface,
      backdropFilter: "blur(15px)", animation: "fadeIn 0.15s ease", overflow: "auto",
    }}>
      <div style={{
        padding: "10px 14px", display: "flex", justifyContent: "space-between",
        borderBottom: `1px solid ${theme.border}`,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <img src={logo} alt="TNW" style={{
            width: 20, height: 20,
            filter: `drop-shadow(0 0 4px ${theme.glow})`,
          }} />
          <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: 3, color: theme.primary }}>
            TRUSTNOWIRE
          </span>
        </div>
        <button onClick={onClose} style={{
          background: theme.primaryGhost, border: `1px solid ${theme.border}`,
          color: theme.primary, cursor: "pointer", padding: "3px 10px",
          fontSize: 10, fontFamily: "inherit", borderRadius: 2,
        }}>{"\u2715"}</button>
      </div>
      <div style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: 16 }}>
        {/* Theme Selection */}
        <div>
          <div style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim, marginBottom: 8 }}>THEME</div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}>
            {Object.entries(THEMES).map(([key, t]) => (
              <button key={key} onClick={() => setThemeName(key)} style={{
                padding: "10px 8px", borderRadius: 3, cursor: "pointer", fontFamily: "inherit",
                border: `2px solid ${key === themeName ? t.primary : t.border}`,
                background: t.surface, color: t.primary, fontSize: 11, fontWeight: 700, letterSpacing: 1,
                boxShadow: key === themeName ? `0 0 12px ${t.glow}` : "none",
                transition: "all 0.2s",
              }}>
                <div style={{
                  width: "100%", height: 4, borderRadius: 2, marginBottom: 6,
                  background: `linear-gradient(90deg, ${t.primary}, ${t.accent})`,
                }} />
                {t.name}
              </button>
            ))}
          </div>
        </div>

        {/* Display Mode */}
        <div>
          <div style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim, marginBottom: 8 }}>DISPLAY MODE</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {[
              { id: "compact", label: "ULTRA COMPACT", desc: "Minimal \u2014 just process, destination, and threat score" },
              { id: "normal", label: "NORMAL", desc: "Process, hostname, org, country, traffic, threat meter" },
              { id: "expanded", label: "EXPANDED", desc: "Full detail \u2014 all fields visible, inline flags" },
            ].map(m => (
              <button key={m.id} onClick={() => setDisplayMode(m.id)} style={{
                padding: "8px 10px", borderRadius: 3, cursor: "pointer", fontFamily: "inherit",
                border: `1px solid ${m.id === displayMode ? theme.primary + "50" : theme.borderDim}`,
                background: m.id === displayMode ? theme.primaryGhost : "transparent",
                color: theme.text, textAlign: "left", display: "flex", flexDirection: "column", gap: 2,
                transition: "all 0.2s",
              }}>
                <span style={{
                  fontSize: 12, fontWeight: 700, letterSpacing: 1,
                  color: m.id === displayMode ? theme.primary : theme.textBright,
                }}>{m.label}</span>
                <span style={{ fontSize: 10, color: theme.textDim }}>{m.desc}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Window Settings */}
        <div>
          <div style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim, marginBottom: 8 }}>WINDOW</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {/* Opacity Slider */}
            <div style={{
              padding: "8px 10px", borderRadius: 3,
              border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
            }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <span style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Opacity</span>
                <span style={{ fontSize: 11, color: theme.primary, fontVariantNumeric: "tabular-nums" }}>
                  {Math.round(opacity * 100)}%
                </span>
              </div>
              <input
                type="range"
                min="0.3"
                max="1"
                step="0.05"
                value={opacity}
                onChange={(e) => setOpacity(parseFloat(e.target.value))}
                style={{
                  width: "100%", height: 4, appearance: "none", background: `${theme.primary}30`,
                  borderRadius: 2, outline: "none", cursor: "pointer",
                  accentColor: theme.primary,
                }}
              />
              <div style={{ display: "flex", justifyContent: "space-between", marginTop: 3 }}>
                <span style={{ fontSize: 9, color: theme.textDim }}>30%</span>
                <span style={{ fontSize: 9, color: theme.textDim }}>100%</span>
              </div>
            </div>

            {/* Always On Top Toggle */}
            <div
              onClick={() => setAlwaysOnTop(!alwaysOnTop)}
              style={{
                padding: "7px 10px", borderRadius: 3, display: "flex",
                justifyContent: "space-between", alignItems: "center", cursor: "pointer",
                border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
              }}
            >
              <div>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Always On Top</div>
                <div style={{ fontSize: 10, color: theme.textDim }}>Keep window above all other windows</div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative",
                background: alwaysOnTop ? `${theme.success}30` : `${theme.text}10`,
                border: `1px solid ${alwaysOnTop ? theme.success + "50" : theme.textDim}`,
                transition: "all 0.2s",
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2,
                  left: alwaysOnTop ? 18 : 3,
                  background: alwaysOnTop ? theme.success : theme.textDim,
                  transition: "all 0.2s",
                  boxShadow: alwaysOnTop ? `0 0 6px ${theme.success}` : "none",
                }} />
              </div>
            </div>

            {/* Windows Notifications Toggle */}
            <div
              onClick={() => setNotifications(!notifications)}
              style={{
                padding: "7px 10px", borderRadius: 3, display: "flex",
                justifyContent: "space-between", alignItems: "center", cursor: "pointer",
                border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
              }}
            >
              <div>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Windows Notifications</div>
                <div style={{ fontSize: 10, color: theme.textDim }}>Toast alert when a new high-severity threat (score ≥ 60) appears</div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative",
                background: notifications ? `${theme.success}30` : `${theme.text}10`,
                border: `1px solid ${notifications ? theme.success + "50" : theme.textDim}`,
                transition: "all 0.2s",
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2,
                  left: notifications ? 18 : 3,
                  background: notifications ? theme.success : theme.textDim,
                  transition: "all 0.2s",
                  boxShadow: notifications ? `0 0 6px ${theme.success}` : "none",
                }} />
              </div>
            </div>
          </div>
        </div>

        {/* Capture Engine */}
        <div>
          <div style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim, marginBottom: 8 }}>CAPTURE ENGINE</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {/* Connection Monitoring — always active */}
            <div style={{
              padding: "7px 10px", borderRadius: 3, display: "flex",
              justifyContent: "space-between", alignItems: "center",
              border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
            }}>
              <div>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Connection Monitoring</div>
                <div style={{ fontSize: 10, color: theme.textDim }}>OS connection table + process resolution (always active)</div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative",
                background: `${theme.success}30`,
                border: `1px solid ${theme.success}50`,
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2, left: 18,
                  background: theme.success, boxShadow: `0 0 6px ${theme.success}`,
                }} />
              </div>
            </div>

            {/* Adapter Selection */}
            <div style={{
              padding: "7px 10px", borderRadius: 3,
              border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
            }}>
              <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600, marginBottom: 6 }}>Network Adapter</div>
              <select
                value={selectedAdapter}
                onChange={(e) => selectAdapter(e.target.value)}
                disabled={capturing}
                style={{
                  width: "100%", padding: "5px 6px", borderRadius: 3,
                  background: theme.bg, color: theme.text,
                  border: `1px solid ${theme.borderDim}`,
                  fontFamily: "inherit", fontSize: 10,
                  cursor: capturing ? "not-allowed" : "pointer",
                  opacity: capturing ? 0.6 : 1,
                }}
              >
                {adapters.length === 0 && <option value="">Loading adapters...</option>}
                {adapters.map(a => (
                  <option key={a.name} value={a.name}>
                    {a.description || a.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Npcap Capture Start/Stop */}
            <div style={{
              padding: "7px 10px", borderRadius: 3, display: "flex",
              justifyContent: "space-between", alignItems: "center",
              border: `1px solid ${capturing ? theme.success + "50" : theme.borderDim}`,
              background: capturing ? `${theme.success}08` : theme.primaryGhost,
            }}>
              <div>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>
                  Npcap Packet Capture
                </div>
                <div style={{ fontSize: 10, color: theme.textDim }}>
                  {capturing ? "Capturing packets \u2014 DNS + traffic volume active" : "Raw packet interception \u2014 enables DNS log + traffic stats"}
                </div>
              </div>
              <button
                onClick={capturing ? handleStopCapture : handleStartCapture}
                style={{
                  padding: "4px 10px", borderRadius: 3, cursor: "pointer",
                  fontFamily: "inherit", fontSize: 10, fontWeight: 700, letterSpacing: 1,
                  border: `1px solid ${capturing ? theme.danger + "50" : theme.success + "50"}`,
                  background: capturing ? `${theme.danger}15` : `${theme.success}15`,
                  color: capturing ? theme.danger : theme.success,
                  transition: "all 0.2s",
                }}
              >
                {capturing ? "STOP" : "START"}
              </button>
            </div>

            {/* Status message */}
            {captureStatus && (
              <div style={{
                padding: "5px 10px", borderRadius: 3, fontSize: 10,
                color: theme.info, background: `${theme.info}10`,
                border: `1px solid ${theme.info}30`,
              }}>
                {captureStatus}
              </div>
            )}

            {/* Threat Scoring — always active */}
            <div style={{
              padding: "7px 10px", borderRadius: 3, display: "flex",
              justifyContent: "space-between", alignItems: "center",
              border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
            }}>
              <div>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Threat Scoring</div>
                <div style={{ fontSize: 10, color: theme.textDim }}>Process verification + anomaly detection (always active)</div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative",
                background: `${theme.success}30`,
                border: `1px solid ${theme.success}50`,
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2, left: 18,
                  background: theme.success, boxShadow: `0 0 6px ${theme.success}`,
                }} />
              </div>
            </div>

            {/* VirusTotal API Key — boolean-only status (key never returned to JS) */}
            <div style={{
              padding: "7px 10px", borderRadius: 3,
              border: `1px solid ${haveVtKey ? theme.success + "50" : theme.borderDim}`,
              background: haveVtKey ? `${theme.success}08` : theme.primaryGhost,
            }}>
              <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600, marginBottom: 2 }}>
                VirusTotal Auto-Scan
              </div>
              <div style={{ fontSize: 10, color: theme.textDim, marginBottom: 6 }}>
                Auto-scans threat-flagged processes against 70+ AV engines (free API key from virustotal.com).{" "}
                {haveVtKey
                  ? <span style={{ color: theme.success, fontWeight: 700 }}>Key saved.</span>
                  : <span style={{ color: theme.textDim }}>No key.</span>}
              </div>
              <div style={{ display: "flex", gap: 4 }}>
                <input
                  type="password"
                  placeholder={haveVtKey ? "********  (saved — type to replace)" : "Paste VT API key..."}
                  value={vtApiKey}
                  onChange={(e) => setVtApiKey(e.target.value)}
                  style={{
                    flex: 1, padding: "5px 6px", borderRadius: 3,
                    background: theme.bg, color: theme.text,
                    border: `1px solid ${theme.borderDim}`,
                    fontFamily: "inherit", fontSize: 10,
                    outline: "none",
                  }}
                />
                <button
                  disabled={!vtApiKey}
                  onClick={async () => {
                    try {
                      await invoke("set_vt_api_key", { key: vtApiKey });
                      setHaveVtKey(true);
                      setVtApiKey("");
                      setVtKeyStatus("Key saved");
                      setTimeout(() => setVtKeyStatus(""), 3000);
                    } catch (e) {
                      setVtKeyStatus(typeof e === "string" ? e : "Failed to save");
                      setTimeout(() => setVtKeyStatus(""), 3000);
                    }
                  }}
                  style={{
                    padding: "4px 10px", borderRadius: 3, cursor: vtApiKey ? "pointer" : "not-allowed",
                    fontFamily: "inherit", fontSize: 10, fontWeight: 700, letterSpacing: 1,
                    border: `1px solid ${theme.success}50`,
                    background: `${theme.success}15`,
                    color: theme.success,
                    opacity: vtApiKey ? 1 : 0.5,
                    transition: "all 0.2s",
                  }}
                >
                  SAVE
                </button>
                <button
                  disabled={!haveVtKey}
                  onClick={async () => {
                    try {
                      await invoke("set_vt_api_key", { key: "" });
                      setHaveVtKey(false);
                      setVtApiKey("");
                      setVtKeyStatus("Key cleared");
                      setTimeout(() => setVtKeyStatus(""), 3000);
                    } catch (e) {
                      setVtKeyStatus(typeof e === "string" ? e : "Failed to clear");
                      setTimeout(() => setVtKeyStatus(""), 3000);
                    }
                  }}
                  title="Remove the saved VirusTotal API key"
                  style={{
                    padding: "4px 10px", borderRadius: 3, cursor: haveVtKey ? "pointer" : "not-allowed",
                    fontFamily: "inherit", fontSize: 10, fontWeight: 700, letterSpacing: 1,
                    border: `1px solid ${theme.danger}50`,
                    background: `${theme.danger}15`,
                    color: theme.danger,
                    opacity: haveVtKey ? 1 : 0.5,
                    transition: "all 0.2s",
                  }}
                >
                  CLEAR
                </button>
              </div>
              {vtKeyStatus && (
                <div style={{ fontSize: 9, color: theme.success, marginTop: 4 }}>
                  {vtKeyStatus}
                </div>
              )}
            </div>

            {/* Geo Lookup — opt-in, third-party HTTPS to ipinfo.io */}
            <div
              onClick={() => setGeoEnabled(!geoEnabled)}
              style={{
                padding: "7px 10px", borderRadius: 3, cursor: "pointer",
                border: `1px solid ${geoEnabled ? theme.warning + "50" : theme.borderDim}`,
                background: geoEnabled ? `${theme.warning}08` : theme.primaryGhost,
                display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8,
              }}
            >
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Enable geo lookup</div>
                <div style={{ fontSize: 10, color: theme.textDim, lineHeight: 1.4, marginTop: 2 }}>
                  When enabled, IPs you contact are sent to ipinfo.io over HTTPS to retrieve country, organization, and ASN information. This means a third party will see the list of remote IPs your machine connects to. Disable for full privacy. Default: off.
                </div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative", flexShrink: 0,
                background: geoEnabled ? `${theme.warning}30` : `${theme.text}10`,
                border: `1px solid ${geoEnabled ? theme.warning + "50" : theme.textDim}`,
                transition: "all 0.2s",
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2,
                  left: geoEnabled ? 18 : 3,
                  background: geoEnabled ? theme.warning : theme.textDim,
                  transition: "all 0.2s",
                  boxShadow: geoEnabled ? `0 0 6px ${theme.warning}` : "none",
                }} />
              </div>
            </div>

            {/* Promiscuous mode — opt-in, affects what the capture sees on shared networks */}
            <div
              onClick={() => setPromiscEnabled(!promiscEnabled)}
              style={{
                padding: "7px 10px", borderRadius: 3, cursor: "pointer",
                border: `1px solid ${promiscEnabled ? theme.warning + "50" : theme.borderDim}`,
                background: promiscEnabled ? `${theme.warning}08` : theme.primaryGhost,
                display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8,
              }}
            >
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600 }}>Promiscuous capture</div>
                <div style={{ fontSize: 10, color: theme.textDim, lineHeight: 1.4, marginTop: 2 }}>
                  Off (default): capture sees only this machine's traffic. On: the adapter also captures traffic from other devices on the same network segment (shared Wi-Fi) — their DNS queries and bandwidth show up in your logs. Takes effect on the next capture start.
                </div>
              </div>
              <div style={{
                width: 32, height: 16, borderRadius: 8, position: "relative", flexShrink: 0,
                background: promiscEnabled ? `${theme.warning}30` : `${theme.text}10`,
                border: `1px solid ${promiscEnabled ? theme.warning + "50" : theme.textDim}`,
                transition: "all 0.2s",
              }}>
                <div style={{
                  width: 10, height: 10, borderRadius: "50%", position: "absolute", top: 2,
                  left: promiscEnabled ? 18 : 3,
                  background: promiscEnabled ? theme.warning : theme.textDim,
                  transition: "all 0.2s",
                  boxShadow: promiscEnabled ? `0 0 6px ${theme.warning}` : "none",
                }} />
              </div>
            </div>
          </div>
        </div>

        {/* Export */}
        <div>
          <div style={{ fontSize: 10, letterSpacing: 2, color: theme.textDim, marginBottom: 8 }}>EXPORT</div>
          <div style={{
            padding: "7px 10px", borderRadius: 3,
            border: `1px solid ${theme.borderDim}`, background: theme.primaryGhost,
          }}>
            <div style={{ fontSize: 12, color: theme.textBright, fontWeight: 600, marginBottom: 2 }}>
              Save a snapshot
            </div>
            <div style={{ fontSize: 10, color: theme.textDim, marginBottom: 6 }}>
              Writes the current connection table and DNS log to your Downloads folder.
            </div>
            <div style={{ display: "flex", gap: 4 }}>
              {["csv", "json"].map(fmt => (
                <button
                  key={fmt}
                  onClick={async () => {
                    try {
                      const msg = await invoke("export_data", { format: fmt });
                      setExportStatus(msg);
                    } catch (e) {
                      setExportStatus(typeof e === "string" ? e : "Export failed");
                    }
                    setTimeout(() => setExportStatus(""), 6000);
                  }}
                  style={{
                    padding: "4px 12px", borderRadius: 3, cursor: "pointer",
                    fontFamily: "inherit", fontSize: 10, fontWeight: 700, letterSpacing: 1,
                    border: `1px solid ${theme.primary}50`,
                    background: `${theme.primary}15`,
                    color: theme.primary,
                    transition: "all 0.2s",
                  }}
                >
                  {fmt.toUpperCase()}
                </button>
              ))}
            </div>
            {exportStatus && (
              <div style={{ fontSize: 9, color: theme.success, marginTop: 4 }}>
                {exportStatus}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
