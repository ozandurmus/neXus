import type { LogCohortPreview, LogSuppression, LogSuppressionRequest } from "../auth/adminApi";

/**
 * The pure rules of a log suppression that both the device finding card (product-modules) and the fleet finding row
 * (shared-domain) use (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3). No fetch, no component.
 */
export const SUPPRESSION_MAX_DAYS = 90;
export const SUPPRESSION_MAX_REASON = 500;
/** The server's cap on the devices of one suppression (`LogSuppressionRules.MAX_DEVICES`). */
export const SUPPRESSION_MAX_DEVICES = 20;

/** A days field and a reason field as typed: null when both are valid, else the sentence that says what is wrong. */
export function suppressionInputError(daysText: string, reason: string): string | null {
  const days = Number(daysText);
  if (daysText.trim() === "" || !Number.isInteger(days) || days < 1 || days > SUPPRESSION_MAX_DAYS) {
    return `The expiry is a whole number of days from 1 to ${SUPPRESSION_MAX_DAYS}.`;
  }
  const r = reason.trim();
  if (r.length === 0) return "A reason is required.";
  if (r.length > SUPPRESSION_MAX_REASON) return `The reason is at most ${SUPPRESSION_MAX_REASON} characters.`;
  return null;
}

/** "5 further devices are not covered" / "1 further device is not covered". */
function uncoveredWords(n: number): string {
  return `${n} further device${n === 1 ? " is" : "s are"} not covered`;
}

/**
 * What a suppression of one template on its listed devices needs to know of the thing that lists them. A fleet finding and a
 * rare-template detail both fit: only the template id and text and the (capped) device list with its totals are read.
 */
export interface SuppressibleTemplate {
  readonly template_id: string;
  readonly template_text?: string | null;
  readonly device_list: readonly { readonly device_id: string }[];
  readonly devices_total: number;
  readonly devices_more: number;
}

/** What one fleet suppression covers: the listed device ids (at most 20, each once) and how many devices of the finding are left out. */
export interface FleetSuppressionPlan {
  readonly deviceIds: readonly string[];
  /** Devices of the finding (`devices_total`) that this request does not name; never silent. */
  readonly uncovered: number;
}

export function fleetSuppressionPlan(f: Pick<SuppressibleTemplate, "device_list" | "devices_total" | "devices_more">): FleetSuppressionPlan {
  const ids: string[] = [];
  for (const d of f.device_list) {
    if (!ids.includes(d.device_id)) ids.push(d.device_id);
  }
  const deviceIds = ids.slice(0, SUPPRESSION_MAX_DEVICES);
  // The server may have capped the list (`devices_more`): the finding then has more devices than the list names.
  const uncovered = Math.max(0, f.devices_total - deviceIds.length, f.devices_more > 0 ? f.devices_more : 0);
  return { deviceIds, uncovered };
}

/** The request body: the template id is the rule key of a layer-B suppression; nothing but the listed ids is sent. */
export function fleetSuppressionRequest(f: Pick<SuppressibleTemplate, "template_id">, plan: FleetSuppressionPlan, days: number, reason: string): LogSuppressionRequest {
  return { rule_key: f.template_id, device_ids: plan.deviceIds, days, reason };
}

/** The date `days` from `now`, as YYYY-MM-DD (UTC, the form the server stores `expires_at` in). */
export function suppressionExpiryDate(now: number, days: number): string {
  return new Date(now + days * 86_400_000).toISOString().slice(0, 10);
}

/** The confirmation sentence: the template, how many devices, until when, what is not lost and what is not covered. */
export function fleetSuppressionConfirmText(
  f: Pick<SuppressibleTemplate, "template_id" | "template_text">, plan: FleetSuppressionPlan, days: number, now: number,
): string {
  const n = plan.deviceIds.length;
  const length = `${days} day${days === 1 ? "" : "s"}`;
  const template = `${f.template_text ?? "UNKNOWN (template text not in the catalog)"} (${f.template_id})`;
  const kept = "The findings stay created and counted and are listed under suppressed; they leave the chip and the open counts until the "
    + "suppression expires or is revoked.";
  const rest = plan.uncovered > 0 ? ` ${uncoveredWords(plan.uncovered)}.` : "";
  return `Suppress template ${template} on ${n} device${n === 1 ? "" : "s"} for ${length}, until ${suppressionExpiryDate(now, days)}? ${kept}${rest}`;
}

/**
 * The expiry date (YYYY-MM-DD) of the active suppression of `templateId` that names each device, by device id. A device no active
 * suppression of this template names is absent. A cohort suppression names no device and is not read here.
 */
export function suppressedUntilByDevice(suppressions: readonly LogSuppression[], templateId: string, now: number): ReadonlyMap<string, string> {
  const until = new Map<string, string>();
  for (const s of suppressions) {
    if (s.rule_key !== templateId || s.state !== "ACTIVE" || s.scope === "COHORT") continue;
    const expires = Date.parse(s.expires_at);
    if (!Number.isFinite(expires) || expires <= now) continue;
    const day = s.expires_at.slice(0, 10);
    for (const id of s.device_ids) {
      const prev = until.get(id);
      if (prev === undefined || day > prev) until.set(id, day);
    }
  }
  return until;
}

/** The closed word next to a device chip; null when no active suppression of the template names the device. */
export function suppressedWord(device: { readonly device_id: string }, until: ReadonlyMap<string, string>): string | null {
  const day = until.get(device.device_id);
  return day === undefined ? null : `suppressed until ${day}`;
}

/** A source-only cohort preview that names one vendor with devices: only then can a catalog row confirm a cohort suppression. */
export type OfferedSourceCohort = LogCohortPreview & { readonly vendor: string; readonly source_key: string };

export function sourceCohortOffered(preview: LogCohortPreview | null | undefined): preview is OfferedSourceCohort {
  return !!preview && preview.available === true && !!preview.vendor && !!preview.source_key && (preview.devices ?? 0) > 0;
}

/** The request body of a cohort suppression of one catalog template: the template id is the rule key, the cohort the preview's own vendor and source. */
export function templateCohortSuppressionRequest(templateId: string, cohort: OfferedSourceCohort, days: number, reason: string): LogSuppressionRequest {
  return { rule_key: templateId, scope: "COHORT", vendor: cohort.vendor, source_key: cohort.source_key, days, reason };
}

/** The confirmation sentence of a cohort suppression started from a catalog row: template, cohort, today's device count, until when, what is kept. */
export function templateCohortConfirmText(
  t: { readonly template_id: string; readonly template_text?: string | null }, cohort: OfferedSourceCohort, days: number, now: number,
): string {
  const n = cohort.devices ?? 0;
  const length = `${days} day${days === 1 ? "" : "s"}`;
  const template = `${t.template_text ?? "UNKNOWN (template text not in the catalog)"} (${t.template_id})`;
  const kept = "The findings stay created and counted and are listed under suppressed; they leave the chip and the open counts until the "
    + "suppression expires or is revoked.";
  return `Suppress template ${template} for the cohort ${cohort.vendor_words ?? cohort.vendor}, source ${cohort.source_words ?? cohort.source_key} `
    + `(${n} stored device${n === 1 ? "" : "s"} today; devices that join later are covered too) for ${length}, until ${suppressionExpiryDate(now, days)}? ${kept}`;
}
