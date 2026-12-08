import type { TopologyConflictView, TopologyCountsView, TopologyOverrideView, TopologySnapshotView } from "../../../auth/adminApi";
import { relativeAge } from "../../../ui-kit/time";
import {
  CONFLICT_KIND_WORDS, CONFLICT_ROW_CAP, OVERRIDE_ROW_CAP, OVERRIDDEN_WORDS, OPEN_WORDS, UNKNOWN_KIND_WORDS,
} from "./topologyPanelWords";

/** The pure model of the topology conflicts and overrides panel (no clock, no fetch except the `now` the caller passes). */

export const KIND_ORDER: readonly string[] = Object.keys(CONFLICT_KIND_WORDS);

export interface ConflictGroup {
  readonly kind: string;
  readonly known: boolean;
  readonly total: number;
  readonly open: number;
  readonly overridden: number;
  readonly description: string;
  readonly rows: readonly TopologyConflictView[];
  readonly more: number;
}

/** Groups by kind: known kinds in the guide's order, then any other kind alphabetically. Rows keep the server's order. */
export function groupConflicts(conflicts: readonly TopologyConflictView[], cap: number = CONFLICT_ROW_CAP): readonly ConflictGroup[] {
  const byKind = new Map<string, TopologyConflictView[]>();
  for (const c of conflicts) {
    const kind = typeof c.conflict_kind === "string" && c.conflict_kind ? c.conflict_kind : "UNKNOWN";
    const list = byKind.get(kind);
    if (list) list.push(c); else byKind.set(kind, [c]);
  }
  const known = KIND_ORDER.filter((k) => byKind.has(k));
  const other = [...byKind.keys()].filter((k) => !KIND_ORDER.includes(k)).sort();
  return [...known, ...other].map((kind) => {
    const all = byKind.get(kind) ?? [];
    const description = CONFLICT_KIND_WORDS[kind];
    return {
      kind, known: description !== undefined, total: all.length,
      open: all.filter((c) => c.resolution !== "OVERRIDDEN").length,
      overridden: all.filter((c) => c.resolution === "OVERRIDDEN").length,
      description: description ?? UNKNOWN_KIND_WORDS,
      rows: all.slice(0, cap), more: Math.max(0, all.length - cap),
    };
  });
}

/** An `OVERRIDDEN` conflict says so; every other value (OPEN, a missing or unknown word) is shown as not resolved. */
export function resolutionWord(resolution: string | null | undefined): string {
  return resolution === "OVERRIDDEN" ? OVERRIDDEN_WORDS : resolution && resolution !== "OPEN" ? `${resolution} (not resolved)` : OPEN_WORDS;
}

export interface OverrideLists {
  readonly active: readonly TopologyOverrideView[];
  readonly activeMore: number;
  readonly revoked: readonly TopologyOverrideView[];
  readonly revokedMore: number;
}

export const isRevoked = (o: TopologyOverrideView): boolean => o.override_status === "REVOKED" || Boolean(o.revoked_at);

export function splitOverrides(overrides: readonly TopologyOverrideView[], cap: number = OVERRIDE_ROW_CAP): OverrideLists {
  const active = overrides.filter((o) => !isRevoked(o));
  const revoked = overrides.filter(isRevoked);
  return {
    active: active.slice(0, cap), activeMore: Math.max(0, active.length - cap),
    revoked: revoked.slice(0, cap), revokedMore: Math.max(0, revoked.length - cap),
  };
}

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export interface HeaderModel {
  readonly built: boolean;
  readonly builtAt: string | null;
  readonly evidenceAge: string | null;
  readonly newerBuildExists: boolean;
  readonly countLines: readonly string[];
}

/** What the header line says; counts only when the server sent them, each naming what it counts. */
export function headerModel(view: Pick<TopologySnapshotView, "status" | "built_at" | "held_is_latest" | "counts">, now: Date): HeaderModel {
  const built = view.status === "BUILT";
  const counts: TopologyCountsView = view.counts ?? {};
  const lines: string[] = [];
  const conflicts = num(counts.conflicts);
  if (built && conflicts !== null) lines.push(`${plural(conflicts, "conflict", "conflicts")} in the held topology`);
  const applied = num(counts.overrides_applied);
  const unmatched = num(counts.overrides_unmatched);
  if (built && (applied !== null || unmatched !== null)) {
    lines.push(`${applied ?? "UNKNOWN"} overrides applied, ${unmatched ?? "UNKNOWN"} unmatched`);
  }
  return {
    built,
    builtAt: built && view.built_at ? view.built_at : null,
    evidenceAge: built && view.built_at ? relativeAge(view.built_at, now) : null,
    newerBuildExists: built && view.held_is_latest === false,
    countLines: lines,
  };
}

/** True when the answer is a usable topology header: `NOT_BUILT`, or `BUILT` with a conflicts list the panel can count (any other shape is UNKNOWN). */
export function topologyReadable(view: unknown): view is TopologySnapshotView {
  const v = view as Partial<TopologySnapshotView> | null | undefined;
  if (!v || typeof v.status !== "string") return false;
  if (v.status === "BUILT") return Array.isArray(v.conflicts);
  return v.status === "NOT_BUILT";
}

/** A device reference as the Trace screen shows one: the opaque id, never a guessed name. */
export function deviceRef(id: string | null | undefined): string {
  return id ? id : "UNKNOWN";
}

/** One end of an override: device, context and interface, each only when present. */
export function endLabel(end: { device_id?: string | null; context?: string | null; interface_name?: string | null } | null | undefined): string {
  if (!end) return "UNKNOWN";
  const parts = [deviceRef(end.device_id)];
  if (end.context) parts.push(`context ${end.context}`);
  if (end.interface_name) parts.push(`interface ${end.interface_name}`);
  return parts.join(" · ");
}
