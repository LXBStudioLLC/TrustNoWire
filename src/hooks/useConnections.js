import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";

export function useConnections() {
  const [connections, setConnections] = useState([]);

  useEffect(() => {
    const poll = setInterval(async () => {
      try {
        const conns = await invoke("get_connections");
        setConnections(conns);
      } catch (e) {
        console.error("Failed to get connections:", e);
      }
    }, 1000);
    return () => clearInterval(poll);
  }, []);

  return connections;
}
