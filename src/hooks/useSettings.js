import { useState, useEffect } from "react";

export function useSettings() {
  const [themeName, setThemeName] = useState(() =>
    localStorage.getItem("tnw-theme") || "ironman"
  );
  const [displayMode, setDisplayMode] = useState(() =>
    localStorage.getItem("tnw-display") || "normal"
  );
  const [opacity, setOpacity] = useState(() =>
    parseFloat(localStorage.getItem("tnw-opacity")) || 1.0
  );
  const [alwaysOnTop, setAlwaysOnTop] = useState(() =>
    localStorage.getItem("tnw-ontop") === "true"
  );
  const [notifications, setNotifications] = useState(() =>
    localStorage.getItem("tnw-notify") !== "false"
  );
  const [geoEnabled, setGeoEnabled] = useState(() =>
    localStorage.getItem("tnw-geo-enabled") === "true"
  );
  const [promiscEnabled, setPromiscEnabled] = useState(() =>
    localStorage.getItem("tnw-promisc") === "true"
  );

  useEffect(() => {
    localStorage.setItem("tnw-theme", themeName);
  }, [themeName]);

  useEffect(() => {
    localStorage.setItem("tnw-display", displayMode);
  }, [displayMode]);

  useEffect(() => {
    localStorage.setItem("tnw-opacity", String(opacity));
  }, [opacity]);

  useEffect(() => {
    localStorage.setItem("tnw-ontop", String(alwaysOnTop));
  }, [alwaysOnTop]);

  useEffect(() => {
    localStorage.setItem("tnw-notify", String(notifications));
  }, [notifications]);

  useEffect(() => {
    localStorage.setItem("tnw-geo-enabled", String(geoEnabled));
  }, [geoEnabled]);

  useEffect(() => {
    localStorage.setItem("tnw-promisc", String(promiscEnabled));
  }, [promiscEnabled]);

  return { themeName, setThemeName, displayMode, setDisplayMode, opacity, setOpacity, alwaysOnTop, setAlwaysOnTop, notifications, setNotifications, geoEnabled, setGeoEnabled, promiscEnabled, setPromiscEnabled };
}
