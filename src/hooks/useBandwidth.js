import { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";

export function useBandwidth() {
  const [bandwidthHistory, setBandwidthHistory] = useState(() =>
    Array.from({ length: 60 }, () => ({ in: 0, out: 0 }))
  );
  const [totals, setTotals] = useState({ in: 0, out: 0 });
  const prevTotals = useRef({ in: 0, out: 0 });

  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const bw = await invoke("get_bandwidth");
        const totalIn = bw.bytesIn || 0;
        const totalOut = bw.bytesOut || 0;

        const deltaIn = Math.max(0, totalIn - prevTotals.current.in);
        const deltaOut = Math.max(0, totalOut - prevTotals.current.out);

        prevTotals.current = { in: totalIn, out: totalOut };
        setTotals({ in: totalIn, out: totalOut });

        setBandwidthHistory(prev => [
          ...prev.slice(1),
          { in: deltaIn, out: deltaOut },
        ]);
      } catch {
        setBandwidthHistory(prev => [
          ...prev.slice(1),
          { in: 0, out: 0 },
        ]);
      }
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  return { bandwidthHistory, totals };
}
