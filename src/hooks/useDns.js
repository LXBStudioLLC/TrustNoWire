import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// Event-driven: backend pushes `dns-updated` each refresh cycle. Hidden
// window ignores pushes; one resync on return. See useConnections.js.
export function useDns() {
  const [dnsLog, setDnsLog] = useState([]);
  const hiddenRef = useRef(document.hidden);

  useEffect(() => {
    let unlisten = null;
    let cancelled = false;

    const sync = () => {
      invoke("get_dns_log")
        .then((entries) => { if (!cancelled) setDnsLog(entries); })
        .catch((e) => console.error("Failed to get DNS log:", e));
    };

    const onVisibility = () => {
      hiddenRef.current = document.hidden;
      if (!document.hidden) sync();
    };
    document.addEventListener("visibilitychange", onVisibility);

    sync();
    listen("dns-updated", (event) => {
      if (!hiddenRef.current) setDnsLog(event.payload);
    }).then((fn) => {
      if (cancelled) fn(); else unlisten = fn;
    });

    return () => {
      cancelled = true;
      document.removeEventListener("visibilitychange", onVisibility);
      if (unlisten) unlisten();
    };
  }, []);

  return dnsLog;
}
