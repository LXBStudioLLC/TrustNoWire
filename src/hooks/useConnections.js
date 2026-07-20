import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// Event-driven: the backend pushes `connections-updated` after each refresh
// cycle (2 s). One initial fetch covers the gap before the first push.
// While the window is hidden (minimized to tray) pushes are ignored so the
// hidden WebView doesn't burn CPU re-rendering; on return we resync once.
export function useConnections() {
  const [connections, setConnections] = useState([]);
  const hiddenRef = useRef(document.hidden);

  useEffect(() => {
    let unlisten = null;
    let cancelled = false;

    const sync = () => {
      invoke("get_connections")
        .then((conns) => { if (!cancelled) setConnections(conns); })
        .catch((e) => console.error("Failed to get connections:", e));
    };

    const onVisibility = () => {
      hiddenRef.current = document.hidden;
      if (!document.hidden) sync();
    };
    document.addEventListener("visibilitychange", onVisibility);

    sync();
    listen("connections-updated", (event) => {
      if (!hiddenRef.current) setConnections(event.payload);
    }).then((fn) => {
      if (cancelled) fn(); else unlisten = fn;
    });

    return () => {
      cancelled = true;
      document.removeEventListener("visibilitychange", onVisibility);
      if (unlisten) unlisten();
    };
  }, []);

  return connections;
}
