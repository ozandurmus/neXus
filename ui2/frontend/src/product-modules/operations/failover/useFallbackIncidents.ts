import { useCallback, useEffect, useState } from "react";
import { listFailoverIncidents, type FailoverIncidents } from "../../../auth/adminApi";
import type { SharedIncidents } from "../FailoverIncidentsPanel";

/**
 * One incidents read for a failover detail mounted without a screen-level read (Inventory). Every panel of that detail
 * (the incidents list and the run's Release incident) takes this one state, so a release in one is seen by the other.
 * `enabled` false (a screen hands its own read down) makes no request.
 */
export function useFallbackIncidents(enabled: boolean): SharedIncidents {
  const [data, setData] = useState<FailoverIncidents | null>(null);
  const [failed, setFailed] = useState(false);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick(t => t + 1), []);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    (async () => listFailoverIncidents())().then(value => {
      if (!alive) return;
      setData({ canRelease: value?.canRelease === true, roleNote: value?.roleNote ?? null,
        incidents: Array.isArray(value?.incidents) ? value.incidents : [] });
      setFailed(false);
    }).catch(() => { if (alive) { setData(null); setFailed(true); } });
    return () => { alive = false; };
  }, [enabled, tick]);
  return { data, failed, reload };
}
