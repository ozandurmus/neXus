import { getLogFindingChips } from "../../auth/adminApi";
import type { LogFindingSeverity } from "../../auth/adminApi";

/**
 * The Home attention source added for design note rule 20 (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md section 3):
 * the per-device log chips (`GET /api/v2/log-findings/chips`, the read the Devices list already makes; design
 * docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). This file types only the fields the row uses and checks them at
 * runtime, so a body that lacks one becomes an UNKNOWN row instead of a crash or a zero.
 *
 * The answer names a device by `device_id` only. Names come from the overview's device list (`attentionRules.ts` joins on the id and
 * prints the hostname the server sent, masked for a masked session); an id is never shown in place of a name.
 */

/** The same gate as the Devices list (`normalizeLogChipsAnswer`): only `enabled && !shadow` shows chips; shadow and off show none. */
export type LogDetectionGate = "off" | "shadow" | "live";

export interface LogFindingsAttention {
  readonly gate: LogDetectionGate;
  /** Devices whose chip is FINDINGS with severity CRITICAL / ATTENTION (each device once); empty unless `gate` is `live`. */
  readonly criticalDeviceIds: readonly string[];
  readonly attentionDeviceIds: readonly string[];
  /** Devices whose chip says UNKNOWN (coverage not proven); never counted as findings, never as clean. */
  readonly unknownDevices: number;
  /** The distinct devices behind `unknownDevices` (same length), in the order the answer lists them; empty unless `gate` is `live`. */
  readonly unknownDeviceIds: readonly string[];
  /** The look-back the answer says its findings cover; null when it does not say (the text then names no window). */
  readonly windowDays: number | null;
  /** The answer hit its read bound: per-device counts are partial, so the row says "at least". */
  readonly truncated: boolean;
}

const CHIP_STATES: readonly string[] = ["FINDINGS", "NO_FINDINGS", "UNKNOWN"];
/** The vocabulary of `LogFindingSeverity`; a FINDINGS chip with any other word is unreadable, not "not critical". */
const SEVERITIES: readonly LogFindingSeverity[] = ["CRITICAL", "ATTENTION", "INFO", "UNKNOWN"];

const NONE = { criticalDeviceIds: [], attentionDeviceIds: [], unknownDevices: 0, unknownDeviceIds: [] } as const;

/**
 * The open CRITICAL / ATTENTION devices of a chips answer, or null when the body is not a readable chips answer (the source then
 * reads as failed). Shadow and off need no chips: they give a gate and nothing to count.
 */
export function parseLogFindingsAttention(body: unknown): LogFindingsAttention | null {
  const b = body as { enabled?: unknown; shadow?: unknown; chips?: unknown; truncated?: unknown; window_days?: unknown } | null | undefined;
  if (!b || typeof b !== "object" || Array.isArray(b) || typeof b.enabled !== "boolean") return null;
  const windowDays = typeof b.window_days === "number" && Number.isInteger(b.window_days) && b.window_days >= 1 ? b.window_days : null;
  if (!b.enabled) return { gate: "off", ...NONE, windowDays, truncated: false };
  if (typeof b.shadow !== "boolean") return null;
  if (b.shadow) return { gate: "shadow", ...NONE, windowDays, truncated: false };
  // `truncated` decides "at least": a body that does not say is unreadable, never "complete".
  if (!Array.isArray(b.chips) || typeof b.truncated !== "boolean") return null;
  const critical = new Set<string>(), attention = new Set<string>(), unknown = new Set<string>();
  for (const raw of b.chips) {
    const c = raw as { device_id?: unknown; state?: unknown; severity?: unknown } | null;
    if (!c || typeof c !== "object" || typeof c.device_id !== "string" || !c.device_id || typeof c.state !== "string" || !CHIP_STATES.includes(c.state)) return null;
    if (c.state === "UNKNOWN") unknown.add(c.device_id);
    else if (c.state === "FINDINGS") {
      if (typeof c.severity !== "string" || !(SEVERITIES as readonly string[]).includes(c.severity)) return null;
      if (c.severity === "CRITICAL") critical.add(c.device_id);
      else if (c.severity === "ATTENTION") attention.add(c.device_id);
    }
  }
  // A device the answer lists twice is counted once, under the worse severity.
  return { gate: "live", criticalDeviceIds: [...critical], attentionDeviceIds: [...attention].filter((id) => !critical.has(id)), unknownDevices: unknown.size, unknownDeviceIds: [...unknown], windowDays, truncated: b.truncated };
}

/** The read, as the Home screen issues it (only for a session entitled to the owning modules). */
export const readLogFindingChipsForOverview = (): Promise<unknown> => getLogFindingChips();
