import type { GenericConnectionResult, GenericDeviceRow } from "../../../auth/adminApi";
import { vendorLabel } from "../../../ui-kit/presenters";
import { relativeAge } from "../../../ui-kit/time";
import type { Tone } from "../../../ui-kit/tone";
import { sortRows, type SortColumn, type TableSort } from "../../../ui-kit/tableSort";
import { jobRunning, jobWords } from "../genericReadWords";

/** The rules of the Generic Devices list: what a row says, what a tile counts, the order and who may take which action. */

export const RESULT_WORDS: Readonly<Record<GenericConnectionResult, string>> = {
  REACHABLE: "reachable",
  NO_ROUTE_OR_REFUSED: "no route or connection refused",
  NO_TLS_ANSWER: "connection accepted but no TLS answer",
  CERTIFICATE_CHANGED: "certificate changed",
  NO_SSH_BANNER: "no SSH banner",
  TIMEOUT: "timeout",
};

/** The connection word of a row. UNKNOWN is never shown as reachable, and neither is a failure that is not yet confirmed. */
export function connectionWord(d: GenericDeviceRow): { readonly tone: Tone; readonly word: string } {
  if (d.disabled) return { tone: "neutral", word: "disabled, not checked" };
  if (d.connection_state === "NOT_REACHABLE") return { tone: "bad", word: "not reachable" };
  if (d.connection_state !== "REACHABLE") return { tone: "unknown", word: "UNKNOWN" };
  return d.last_check_result === "REACHABLE" ? { tone: "ok", word: "reachable" } : { tone: "warn", word: "last check failed" };
}

export function lastCheckWords(d: GenericDeviceRow): string {
  if (!d.last_check_result || !d.last_checked_at) return "never checked";
  return `${RESULT_WORDS[d.last_check_result] ?? "UNKNOWN"} · ${relativeAge(d.last_checked_at)}`;
}

const KIND_LABELS: Readonly<Record<string, string>> = {
  cisco_nxos: "Cisco switch",
  cisco_iosxr: "IOS XR router",
  cisco_ios: "IOS router",
  cisco_apic: "Cisco ACI",
  citrix_adc: "NetScaler",
  f5_bigip: "F5",
};

/** The short word for a kind; a kind this list does not name keeps the product's vendor word. */
export const kindLabel = (vendor: string): string => KIND_LABELS[vendor] ?? vendorLabel(vendor);

export const identityNotConfirmed = (d: GenericDeviceRow): boolean => d.read_supported && d.enrollment_state === "DRAFT";

/** Of the kinds with a regular read only: the others have nothing that could have been read. */
export const neverRead = (d: GenericDeviceRow): boolean => d.read_supported && !d.last_successful_read_at;

const FAILED_JOB_STATES = new Set(["FAILED", "REJECTED", "OUTCOME_UNKNOWN"]);

const readJobFailed = (d: GenericDeviceRow): boolean => d.last_job?.kind === "read" && FAILED_JOB_STATES.has(d.last_job.state);

export function lastReadPartialOrFailed(d: GenericDeviceRow): boolean {
  if (!d.read_supported) return false;
  return d.read?.state === "PARTIAL" || d.read?.state === "FAILED" || readJobFailed(d);
}

export interface ReadState {
  readonly tone: Tone;
  readonly word: string;
  /** The age of the evidence the word comes from; null where no time is known. */
  readonly at: string | null;
  /** The longer reason, on hover. */
  readonly detail: string | null;
  /** Worst first; null sorts last. */
  readonly rank: number | null;
}

export function readState(d: GenericDeviceRow): ReadState {
  if (!d.read_supported) return { tone: "neutral", word: "no regular read", at: null, detail: null, rank: null };
  const detail = jobWords(d);
  if (jobRunning(d)) {
    return { tone: "unknown", word: d.last_job?.kind === "confirm" ? "confirming identity" : "reading", at: null, detail, rank: 3 };
  }
  if (d.enrollment_state === "DRAFT") {
    const failed = d.last_job !== null && FAILED_JOB_STATES.has(d.last_job.state);
    return { tone: failed ? "bad" : "warn", word: failed ? "not confirmed, last try failed" : "identity not confirmed",
      at: null, detail, rank: failed ? 1 : 2 };
  }
  const identity = d.vendor === "cisco_apic" ? "confirmed, fabric identity UNKNOWN"
    : d.vendor === "citrix_adc" || d.vendor === "f5_bigip" ? "confirmed, unit identity UNKNOWN" : null;
  const hover = [detail, identity].filter(Boolean).join(" · ") || null;
  if (readJobFailed(d) && d.last_job?.state === "OUTCOME_UNKNOWN") {
    return { tone: "unknown", word: "read outcome UNKNOWN", at: null, detail: hover, rank: 0 };
  }
  if (readJobFailed(d) || d.read?.state === "FAILED") {
    // A job refused before it ran has no stored run of its own; the older run's time would not be its age.
    return { tone: "bad", word: "read failed", at: d.read?.state === "FAILED" ? d.read.finished_at : null, detail: hover, rank: 0 };
  }
  if (d.read?.state === "PARTIAL") return { tone: "warn", word: "partial", at: d.read.finished_at, detail: hover, rank: 1 };
  if (d.read?.state === "COMPLETE_EXCEPT_COUNTS") {
    return { tone: "ok", word: "read; pools not evaluated yet", at: d.read.finished_at, detail: hover, rank: 5 };
  }
  const at = d.last_successful_read_at ?? (d.read?.state === "COMPLETE" ? d.read.finished_at : null);
  if (at) return { tone: "ok", word: "read", at, detail: hover, rank: 5 };
  return { tone: "unknown", word: "never read", at: null, detail: hover, rank: 4 };
}

export type TileId = "all" | "reachable" | "unreachable" | "unconfirmed" | "never-read" | "read-problem";

export const TILES: ReadonlyArray<{ readonly id: TileId; readonly label: string; readonly matches: (d: GenericDeviceRow) => boolean }> = [
  { id: "all", label: "All", matches: () => true },
  // The same word as the row's chip, so UNKNOWN, disabled and an unconfirmed failure are never counted as reachable.
  { id: "reachable", label: "Reachable", matches: (d) => connectionWord(d).word === "reachable" },
  { id: "unreachable", label: "Not reachable", matches: (d) => connectionWord(d).word === "not reachable" },
  { id: "unconfirmed", label: "Identity not confirmed", matches: identityNotConfirmed },
  { id: "never-read", label: "Never read", matches: neverRead },
  { id: "read-problem", label: "Last read partial or failed", matches: lastReadPartialOrFailed },
];

export interface View {
  readonly q: string;
  readonly kind: string;
  readonly tile: TileId;
  readonly sort: TableSort | null;
}

export const VIEW_PARAMS = ["gd_q", "gd_kind", "gd_tile", "gd_sort"] as const;

export function viewFromSearch(search: string): View {
  const params = new URLSearchParams(search);
  const tile = params.get("gd_tile");
  const [key, direction] = (params.get("gd_sort") ?? "").split(":");
  return {
    q: (params.get("gd_q") ?? "").slice(0, 100),
    kind: params.get("gd_kind") ?? "",
    tile: TILES.find((t) => t.id === tile)?.id ?? "all",
    sort: key && (direction === "asc" || direction === "desc") ? { key, direction } : null,
  };
}

/** Search and kind, before the tile: what every tile counts, so a tile's number is the number of rows its filter shows. */
export function searchAndKind(devices: readonly GenericDeviceRow[], q: string, kind: string): GenericDeviceRow[] {
  const needle = q.trim().toLowerCase();
  return devices.filter((d) => {
    if (kind && d.vendor !== kind) return false;
    if (!needle) return true;
    // A device with no name carries its address as its name (the service sends no separate address).
    return [d.name ?? "", d.vendor, vendorLabel(d.vendor), kindLabel(d.vendor)].some((v) => v.toLowerCase().includes(needle));
  });
}

export function applyTile(devices: readonly GenericDeviceRow[], tile: TileId): GenericDeviceRow[] {
  const matches = TILES.find((t) => t.id === tile)?.matches ?? (() => true);
  return devices.filter(matches);
}

/** Not reachable, then identity not confirmed, then a failed or partial read, then the rest; a disabled device waits for nobody. */
export function attentionRank(d: GenericDeviceRow): number {
  if (d.disabled) return 4;
  if (d.connection_state === "NOT_REACHABLE") return 0;
  if (identityNotConfirmed(d)) return 1;
  if (lastReadPartialOrFailed(d)) return 2;
  return 3;
}

const byName = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

const CONNECTION_RANK: Readonly<Record<string, number>> = {
  "not reachable": 0, "last check failed": 1, reachable: 2, "disabled, not checked": 3,
};

export const SORT_COLUMNS: ReadonlyArray<SortColumn<GenericDeviceRow>> = [
  { key: "name", value: (d) => d.name },
  { key: "kind", value: (d) => kindLabel(d.vendor) },
  // UNKNOWN has no rank and so sorts last in both directions.
  { key: "connection", kind: "number", value: (d) => CONNECTION_RANK[connectionWord(d).word] },
  { key: "checked", kind: "time", firstDirection: "desc", value: (d) => d.last_checked_at },
  { key: "read-at", kind: "time", firstDirection: "desc", value: (d) => d.last_successful_read_at },
  { key: "read", kind: "number", value: (d) => readState(d).rank },
];

/** The default order, and on top of it the chosen column (a stable sort, so ties keep the default order). */
export function orderDevices(devices: readonly GenericDeviceRow[], sort: TableSort | null): GenericDeviceRow[] {
  const standard = [...devices].sort((a, b) => attentionRank(a) - attentionRank(b) || byName.compare(a.name ?? "", b.name ?? ""));
  return sortRows(standard, SORT_COLUMNS, sort);
}

export type BulkAction = "check" | "confirm" | "read";

export const ACTION_LABELS: Readonly<Record<BulkAction, string>> = {
  check: "Check connection", confirm: "Confirm identity", read: "Read now",
};

/** Why this device cannot take the action now; null when it can. */
export function refusalFor(action: BulkAction, d: GenericDeviceRow): string | null {
  if (d.disabled) return "disabled";
  if (action === "check") return d.check_requested ? "a check is already waiting" : null;
  if (!d.read_supported) return "no regular read for this kind";
  if (action === "confirm" && d.enrollment_state !== "DRAFT") return "already confirmed";
  if (action === "read" && d.enrollment_state === "DRAFT") return "identity not confirmed";
  return jobRunning(d) ? "a job is running" : null;
}

/**
 * What only a bulk confirm or read leaves out (F5_REGULAR_READ_CONTRACT_2026_12_25 4.3): a unit whose own last login was
 * refused, and the units of a held account. Each can still be started by itself from its row or its page.
 */
function bulkRefusalFor(action: BulkAction, d: GenericDeviceRow): string | null {
  if (action === "check") return null;
  if (d.login_refused) return "its last login was refused, start it alone";
  return d.login_held ? "its account is on hold after a refused login, start one unit alone" : null;
}

export interface Eligibility {
  readonly can: readonly GenericDeviceRow[];
  /** Reason to number of devices it keeps out. */
  readonly cannot: ReadonlyArray<readonly [string, number]>;
}

export function eligibility(action: BulkAction, devices: readonly GenericDeviceRow[]): Eligibility {
  const can: GenericDeviceRow[] = [];
  const cannot = new Map<string, number>();
  for (const d of devices) {
    const refusal = refusalFor(action, d) ?? bulkRefusalFor(action, d);
    if (refusal === null) can.push(d);
    else cannot.set(refusal, (cannot.get(refusal) ?? 0) + 1);
  }
  return { can, cannot: [...cannot] };
}
