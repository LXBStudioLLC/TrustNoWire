import { useState, useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";

// Event-driven: backend emits `bandwidth-updated` every second with the
// cumulative counters; the graph plots per-second deltas. While hidden we
// still track the running totals (so no delta spike on return) but skip
// history/render updates.
export function useBandwidth() {
  const [bandwidthHistory, setBandwidthHistory] = useState(() =>
    Array.from({ length: 60 }, () => ({ in: 0, out: 0 }))
  );
  const [totals, setTotals] = useState({ in: 0, out: 0 });
  const prevTotals = useRef(null); // null until first event — first sample is baseline, not a spike

  useEffect(() => {
    let unlisten = null;
    let cancelled = false;

    listen("bandwidth-updated", (event) => {
      const totalIn = event.payload.bytesIn || 0;
      const totalOut = event.payload.bytesOut || 0;

      if (prevTotals.current === null) {
        prevTotals.current = { in: totalIn, out: totalOut };
        return;
      }

      const deltaIn = Math.max(0, totalIn - prevTotals.current.in);
      const deltaOut = Math.max(0, totalOut - prevTotals.current.out);
      prevTotals.current = { in: totalIn, out: totalOut };

      if (document.hidden) return;

      setTotals({ in: totalIn, out: totalOut });
      setBandwidthHistory(prev => [
        ...prev.slice(1),
        { in: deltaIn, out: deltaOut },
      ]);
    }).then((fn) => {
      if (cancelled) fn(); else unlisten = fn;
    });

    return () => {
      cancelled = true;
      if (unlisten) unlisten();
    };
  }, []);

  return { bandwidthHistory, totals };
}
