import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";

export function useDns() {
  const [dnsLog, setDnsLog] = useState([]);

  useEffect(() => {
    const poll = setInterval(async () => {
      try {
        const entries = await invoke("get_dns_log");
        setDnsLog(entries);
      } catch (e) {
        console.error("Failed to get DNS log:", e);
      }
    }, 2000);
    return () => clearInterval(poll);
  }, []);

  return dnsLog;
}
