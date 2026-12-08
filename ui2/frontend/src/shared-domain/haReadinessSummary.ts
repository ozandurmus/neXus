import type { CpFailoverSummary, DeviceSummary } from "../auth/adminApi";
import { isPastFresh } from "../ui-kit/freshness";

export type HaReadinessStatus = "READY" | "NOT_READY" | "UNKNOWN" | "UNSUPPORTED";
export type HaClusterGroup = { ref: string; title: string; members: DeviceSummary[] };

function evaluationAgeMs(at: string | null | undefined, now: Date): number | null {
  if (!at) return null;
  const t = new Date(at).getTime();
  return Number.isNaN(t) ? null : Math.max(0, now.getTime() - t);
}

/** Shared by the list and KPI: virtual systems never count as extra clusters. */
export function haReadinessItems(clusters: readonly HaClusterGroup[], rows: Record<string, readonly CpFailoverSummary[]>) {
  return clusters.map((cluster) => {
    const units: CpFailoverSummary[] = [...(rows[cluster.ref] ?? [])];
    const base = units.find((row) => row.unitId === row.clusterId);
    const vendor = cluster.members[0]?.vendor_hint ?? base?.vendor ?? units[0]?.vendor;
    const hasReadinessUnit = units.some((unit) => unit.readinessAvailable === true
      || (unit.readinessAvailable !== false && (!unit.vendor || unit.vendor === vendor)));
    const asaReadiness = vendor === "cisco_asa" && hasReadinessUnit;
    const fgtReadiness = vendor === "fortinet" && hasReadinessUnit;
    const unsupported = Boolean(vendor && !["check_point", "palo_alto"].includes(vendor) && !asaReadiness && !fgtReadiness);
    const status: HaReadinessStatus = unsupported ? "UNSUPPORTED" : base?.readiness?.status ?? "UNKNOWN";
    return { cluster, units, base, vendor, status };
  });
}

export const CLUSTER_COUNT_NOTE = "Counts enrolled clusters: each cluster counts once";

/** The enrolled clusters from the device list (cluster reference -> members); the grouping the Operations screen and the Overview share. */
export function groupClusters(devices: readonly DeviceSummary[]): HaClusterGroup[] {
  const byRef = new Map<string, DeviceSummary[]>();
  for (const d of devices) if (d.cluster_member_ref) byRef.set(d.cluster_member_ref, [...(byRef.get(d.cluster_member_ref) ?? []), d]);
  return [...byRef.entries()].map(([ref, members]) => ({ ref, title: ref, members }));
}

/** Counts per readiness word over the shared items; every cluster lands in exactly one, so the parts add up to the whole. */
export function readinessCounts(items: ReadonlyArray<{ status: HaReadinessStatus }>) {
  const counts = { total: items.length, ready: 0, notReady: 0, unknown: 0, unsupported: 0 };
  for (const item of items) {
    if (item.status === "READY") counts.ready++;
    else if (item.status === "NOT_READY") counts.notReady++;
    else if (item.status === "UNSUPPORTED") counts.unsupported++;
    else counts.unknown++;
  }
  return counts;
}

/**
 * How old the evaluations are (presentation only; a status is never changed by age). `mostlyStale` is the list's own
 * rule for its warning: more than half of the evaluated clusters were last evaluated over 24 h ago.
 */
export function readinessFreshness(items: ReturnType<typeof haReadinessItems>, now: Date) {
  const evaluatedAts = items.filter((item) => item.status !== "UNSUPPORTED")
    .map((item) => item.base?.readiness?.observedAt)
    .filter((at): at is string => evaluationAgeMs(at, now) !== null);
  const staleAts = evaluatedAts.filter((at) => isPastFresh(at, now));
  return { evaluatedAts, staleAts, mostlyStale: staleAts.length > 0 && staleAts.length * 2 > evaluatedAts.length, newestStale: staleAts.slice().sort().at(-1) };
}
