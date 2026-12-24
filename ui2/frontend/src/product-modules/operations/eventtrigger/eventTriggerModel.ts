import { vendorLabel } from "../../../ui-kit/presenters";
import type { Tone } from "../../../ui-kit/tone";

/**
 * Pure read-only types and view helpers for the policy-change event-trigger operator
 * and masked replay-viewer status panel.
 *
 * Mirrors:
 * - EventTriggerOperatorProjection.java
 * - EventTriggerKillSwitch.java
 * - POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md §7.1–§7.2
 */

export type UnitKind = "DOMAIN" | "DEVICE_GROUP" | "DEVICE" | "CLUSTER";

export type PendingDeferState =
  | "NONE"
  | "DEBOUNCING"
  | "DEFERRED_SOURCE_BUSY"
  | "DEFERRED_BACKUP_WINDOW"
  | "DEFERRED_WINDOW_GUARD"
  | "DISPATCHED"
  | "COOLING_DOWN";

export type KnownLivenessState =
  | "CONNECTED"
  | "HEARTBEAT_OK"
  | "DISCONNECTED"
  | "HEARTBEAT_STALE"
  | "PASSIVE_NO_HEARTBEAT"
  | "DEGRADED"
  | "NOT_ENROLLED";

export type LivenessState = KnownLivenessState | "UNKNOWN";

export const NO_CHANGE_EVENTS_CODE = "NO_CHANGE_EVENTS_N_DAYS";
export const GAP_DISPLAY_NAME = "GAP";

export interface ProjectedUnitRow {
  readonly unitKind: UnitKind;
  readonly displayName: string;
  readonly vendor: string;
  readonly livenessState: string | null | undefined;
  readonly livenessHealthy: boolean;
  readonly lastDeviceEventAt: string | null;
  readonly lastReceivedAt: string | null;
  readonly lastPolicyCollectedAt: string | null;
  readonly pendingDeferState: PendingDeferState;
  readonly pendingStatusText: string | null;
  readonly triggerDueAt: string | null;
  readonly noChangeEventsFlag: boolean;
  readonly noChangeEventsCode: string | null;
  readonly noChangeEventsMessage: string | null;
  readonly noChangeEventsAlarm: boolean;
}

export interface VendorFleetCoverage {
  readonly vendor: string;
  readonly healthyLiveUnits: number;
  readonly totalUnits: number;
}

export interface EventTriggerProjection {
  readonly masked: boolean;
  readonly projectedAt: string;
  readonly units: readonly ProjectedUnitRow[];
  readonly fleetCoverageByVendor: Readonly<Record<string, VendorFleetCoverage>>;
  /**
   * After how many silent days the informational notice appears: the server's stored setting (default 14). The browser holds no
   * number of its own; an older answer without it simply has no "(after N days)" in the tooltip.
   */
  readonly silenceThresholdDays?: number;
}

export interface EventTriggerKillSwitchSettingsSnapshot {
  readonly globalEnabled: boolean | null | undefined;
  readonly vendorEnabled: Readonly<Record<string, boolean | null | undefined>> | null;
  readonly eventSourceEnabled: Readonly<Record<string, boolean | null | undefined>> | null;
}

export interface EventTriggerKillSwitchSummary {
  readonly globalEnabled: boolean;
  readonly haltedVendors: readonly string[];
  readonly haltedSources: readonly string[];
  readonly failClosedUnknown: boolean;
  /** Halted vendors / sources the server left out of the capped lists ("+N more"). */
  readonly haltedVendorsMore?: number;
  readonly haltedSourcesMore?: number;
}

export interface LivenessMeta {
  readonly state: LivenessState;
  readonly label: string;
  readonly tone: Tone;
  readonly healthy: boolean;
  readonly wording: string;
}

const LIVENESS_META: Readonly<Record<KnownLivenessState, LivenessMeta>> = {
  CONNECTED: {
    state: "CONNECTED",
    label: "Connected",
    tone: "ok",
    healthy: true,
    wording: "Live TLS session connected.",
  },
  HEARTBEAT_OK: {
    state: "HEARTBEAT_OK",
    label: "Heartbeat OK",
    tone: "ok",
    healthy: true,
    wording: "Relay heartbeat healthy.",
  },
  DISCONNECTED: {
    state: "DISCONNECTED",
    label: "Disconnected",
    tone: "bad",
    healthy: false,
    wording: "TLS event stream disconnected; covered by 6h scheduled collection.",
  },
  HEARTBEAT_STALE: {
    state: "HEARTBEAT_STALE",
    label: "Heartbeat stale",
    tone: "warn",
    healthy: false,
    wording: "Event pipeline stalled (relay heartbeat or MDS Log Exporter unhealthy).",
  },
  PASSIVE_NO_HEARTBEAT: {
    state: "PASSIVE_NO_HEARTBEAT",
    label: "Passive (no heartbeat)",
    tone: "neutral",
    healthy: false,
    wording: "Passive event source configured; liveness between change events is not measurable.",
  },
  DEGRADED: {
    state: "DEGRADED",
    label: "Degraded",
    tone: "warn",
    healthy: false,
    // The look-back is the operator's setting (V389); describeLiveness puts the live number in. Without one this is all it can say.
    wording: "Event stream degraded (dropped or unmatched frames in the lookback window); see source counters.",
  },
  NOT_ENROLLED: {
    state: "NOT_ENROLLED",
    label: "Not enrolled",
    tone: "neutral",
    healthy: false,
    wording: "Not covered by change events; collected on schedule (6h policy / 00:00 daily config).",
  },
};

const UNKNOWN_LIVENESS_META: LivenessMeta = {
  state: "UNKNOWN",
  label: "UNKNOWN",
  tone: "unknown",
  healthy: false,
  wording: "Event pipeline liveness unknown",
};

/**
 * Normalizes a liveness token against the 7 closed states from §7.1.
 * Null, blank, or unrecognized values fail closed to `UNKNOWN`.
 */
export function normalizeLivenessState(raw: string | null | undefined): LivenessState {
  if (typeof raw !== "string") {
    return "UNKNOWN";
  }
  const trimmed = raw.trim();
  if (!trimmed || !Object.prototype.hasOwnProperty.call(LIVENESS_META, trimmed)) {
    return "UNKNOWN";
  }
  return trimmed as KnownLivenessState;
}

/**
 * Maps any liveness state to its §7.1 wording and chip tone, failing closed to `UNKNOWN`.
 */
export function describeLiveness(
  raw: string | null | undefined,
  degradedLookbackDays?: number | null,
  identityOnly?: boolean,
): LivenessMeta {
  const normalized = normalizeLivenessState(raw);
  if (normalized === "UNKNOWN") {
    return UNKNOWN_LIVENESS_META;
  }
  if (normalized === "DEGRADED" && typeof degradedLookbackDays === "number" && Number.isInteger(degradedLookbackDays) && degradedLookbackDays >= 1) {
    // The number the server read the stored counters with, never a guess of the page's own. A source degraded by an identity
    // problem alone (design 7.1 IDENTITY_PROBLEM) says so; any dropped or lost frame keeps the general sentence.
    const frames = identityOnly === true ? "frames that did not match the enrolled vendor or could not be evaluated" : "dropped or unmatched frames";
    return {
      ...LIVENESS_META.DEGRADED,
      wording: `Event stream degraded (${frames} in the last ${degradedLookbackDays} ${degradedLookbackDays === 1 ? "day" : "days"}); see source counters.`,
    };
  }
  return LIVENESS_META[normalized];
}

export interface PendingDeferMeta {
  readonly state: PendingDeferState | "UNKNOWN";
  readonly badgeLabel: string;
  readonly tone: Tone;
  readonly isPending: boolean;
  readonly detailText: string | null;
}

const PENDING_DEFER_META: Readonly<Record<PendingDeferState, Omit<PendingDeferMeta, "detailText"> & { readonly defaultDetail: string | null }>> = {
  NONE: {
    state: "NONE",
    badgeLabel: "Idle",
    tone: "neutral",
    isPending: false,
    defaultDetail: null,
  },
  DEBOUNCING: {
    state: "DEBOUNCING",
    badgeLabel: "DEBOUNCING",
    tone: "brand",
    isPending: true,
    defaultDetail: "Change detected — collection debouncing",
  },
  DEFERRED_SOURCE_BUSY: {
    state: "DEFERRED_SOURCE_BUSY",
    badgeLabel: "DEFERRED_SOURCE_BUSY",
    tone: "warn",
    isPending: true,
    defaultDetail: "Deferred: management source busy (DEFERRED_SOURCE_BUSY)",
  },
  DEFERRED_BACKUP_WINDOW: {
    state: "DEFERRED_BACKUP_WINDOW",
    badgeLabel: "DEFERRED_BACKUP_WINDOW",
    tone: "warn",
    isPending: true,
    defaultDetail: "Held for 01:45–04:00 backup window (DEFERRED_BACKUP_WINDOW)",
  },
  DEFERRED_WINDOW_GUARD: {
    state: "DEFERRED_WINDOW_GUARD",
    badgeLabel: "DEFERRED_WINDOW_GUARD",
    tone: "warn",
    isPending: true,
    defaultDetail: "Held for scheduled collection window guard (DEFERRED_WINDOW_GUARD)",
  },
  DISPATCHED: {
    state: "DISPATCHED",
    badgeLabel: "DISPATCHED",
    tone: "brand",
    isPending: true,
    defaultDetail: "Collection dispatched for the detected change",
  },
  COOLING_DOWN: {
    state: "COOLING_DOWN",
    badgeLabel: "COOLING_DOWN",
    tone: "neutral",
    isPending: true,
    defaultDetail: "Cooling down after a triggered collection (COOLING_DOWN)",
  },
};

const DEBOUNCE_DUE_SUFFIX_RE = /^ \(due \d{4}-\d{2}-\d{2}T[\d:.]+Z\)$/;

// Free text from the projection is rendered only when it is the server's own closed wording.
function isKnownPendingWording(state: PendingDeferState, text: string | null | undefined): boolean {
  const fixed = PENDING_DEFER_META[state].defaultDetail;
  if (typeof text !== "string" || !fixed) {
    return false;
  }
  const trimmed = text.trim();
  if (trimmed === fixed) {
    return true;
  }
  return state === "DEBOUNCING" && trimmed.startsWith(fixed) && DEBOUNCE_DUE_SUFFIX_RE.test(trimmed.slice(fixed.length));
}

/**
 * Maps a `PendingDeferState` to badge label, chip tone, and human-readable status text.
 */
export function describePendingDefer(
  state: PendingDeferState | string | null | undefined,
  pendingStatusText?: string | null,
): PendingDeferMeta {
  if (typeof state !== "string" || !Object.prototype.hasOwnProperty.call(PENDING_DEFER_META, state)) {
    return {
      state: "UNKNOWN",
      badgeLabel: "UNKNOWN",
      tone: "unknown",
      isPending: false,
      detailText: "Pending defer state unknown",
    };
  }
  const spec = PENDING_DEFER_META[state as PendingDeferState];
  const customDetail = isKnownPendingWording(state as PendingDeferState, pendingStatusText)
    ? pendingStatusText!.trim()
    : null;
  return {
    state: spec.state,
    badgeLabel: spec.badgeLabel,
    tone: spec.tone,
    isPending: spec.isPending,
    detailText: spec.isPending ? (customDetail ?? spec.defaultDetail) : null,
  };
}

export interface NoChangeEventsNotice {
  readonly code: typeof NO_CHANGE_EVENTS_CODE;
  readonly message: string;
  readonly tone: "neutral";
  readonly alarm: false;
}

const VALID_SILENCE_MESSAGE_RE = /^No policy-install events received for \d+ days$/;

export const NO_CHANGE_EVENTS_UNKNOWN_DAYS_MESSAGE =
  "No policy-install events received (day count unavailable)";

/**
 * Returns the strictly informational `NO_CHANGE_EVENTS_N_DAYS` notice when the flag is raised,
 * or `null` when absent or `NOT_ENROLLED`. A missing or malformed message never gets an
 * invented day count.
 * Never returns an alarm tone and never emits the phrase "no changes".
 */
export function describeNoChangeEvents(row: ProjectedUnitRow): NoChangeEventsNotice | null {
  const liveness = normalizeLivenessState(row.livenessState);
  if (!row.noChangeEventsFlag || liveness === "NOT_ENROLLED") {
    return null;
  }
  const rawMessage = typeof row.noChangeEventsMessage === "string" ? row.noChangeEventsMessage.trim() : "";
  const safeMessage = VALID_SILENCE_MESSAGE_RE.test(rawMessage)
    ? rawMessage
    : NO_CHANGE_EVENTS_UNKNOWN_DAYS_MESSAGE;

  return {
    code: NO_CHANGE_EVENTS_CODE,
    message: safeMessage,
    tone: "neutral",
    alarm: false,
  };
}

/**
 * The tooltip of the notice: its code and, when the server said so, "(after N days)" - the stored setting of
 * `projection.silenceThresholdDays`. Only a whole number from 1 to 90 is printed; the browser holds no number of its own, so an
 * answer without it has the code alone.
 */
export function describeSilenceTooltip(thresholdDays: number | null | undefined): string {
  return typeof thresholdDays === "number" && Number.isInteger(thresholdDays) && thresholdDays >= 1 && thresholdDays <= 90
    ? `${NO_CHANGE_EVENTS_CODE} (after ${thresholdDays} days)`
    : NO_CHANGE_EVENTS_CODE;
}

/**
 * Formats per-vendor fleet coverage as `healthyLiveUnits / totalUnits`, failing closed
 * to `"UNKNOWN"` if counts are invalid.
 */
export function isCoverageKnown(coverage: VendorFleetCoverage | null | undefined): boolean {
  return formatCoverageRatio(coverage) !== "UNKNOWN";
}

export function isProjectionMasked(projection: EventTriggerProjection | null | undefined): boolean {
  return projection?.masked === true;
}

export function formatCoverageRatio(coverage: VendorFleetCoverage | null | undefined): string {
  if (!coverage) {
    return "UNKNOWN";
  }
  const { healthyLiveUnits, totalUnits } = coverage;
  if (
    !Number.isInteger(healthyLiveUnits)
    || !Number.isInteger(totalUnits)
    || healthyLiveUnits < 0
    || totalUnits < 0
    || healthyLiveUnits > totalUnits
  ) {
    return "UNKNOWN";
  }
  return `${healthyLiveUnits} / ${totalUnits}`;
}

const VENDOR_ALIASES: Readonly<Record<string, string>> = {
  checkpoint: "check_point",
  paloalto: "palo_alto",
};

/**
 * The key the kill-switch lists use for a vendor, derived only through the alias map the display label already uses
 * (`checkpoint` becomes `check_point`); any other value is kept as the server sent it.
 */
export function eventTriggerVendorKey(vendor: string | null | undefined): string {
  const trimmed = (vendor ?? "").trim();
  return Object.prototype.hasOwnProperty.call(VENDOR_ALIASES, trimmed) ? VENDOR_ALIASES[trimmed] : trimmed;
}

/**
 * Normalizes event-trigger vendor identifiers (`checkpoint` / `check_point`, etc.) to
 * display names via the shared presenter map.
 */
export function eventTriggerVendorLabel(vendor: string | null | undefined): string {
  const trimmed = (vendor ?? "").trim();
  if (!trimmed) {
    return "UNKNOWN";
  }
  const canonical = Object.prototype.hasOwnProperty.call(VENDOR_ALIASES, trimmed)
    ? VENDOR_ALIASES[trimmed]
    : trimmed;
  return vendorLabel(canonical);
}

/** The source kinds that can be enrolled (`SourceVendor` on the server); a manager is a source of its own. */
export const EVENT_SOURCE_VENDORS: ReadonlyArray<readonly [string, string]> = [
  ["CHECK_POINT", "Check Point management"],
  ["PALO_ALTO", "Palo Alto firewall"],
  ["PANORAMA", "Panorama"],
  ["FORTIGATE", "FortiGate"],
  ["FORTIMANAGER", "FortiManager"],
  ["CISCO_ASA", "Cisco ASA"],
];

export function eventSourceVendorLabel(vendor: string | null | undefined): string {
  const known = EVENT_SOURCE_VENDORS.find(([key]) => key === (vendor ?? "").trim());
  return known ? known[1] : eventTriggerVendorLabel(vendor);
}

/** Source kinds whose events are recorded only: no vendor switch exists for them and no event of theirs starts a collection. */
export const RECORD_ONLY_SOURCE_VENDORS: readonly string[] = ["PALO_ALTO", "PANORAMA", "FORTIGATE", "FORTIMANAGER", "CISCO_ASA"];

const UNIT_KIND_LABELS: Readonly<Record<UnitKind, string>> = {
  DOMAIN: "Domain",
  DEVICE_GROUP: "Device group",
  DEVICE: "Device",
  CLUSTER: "Cluster",
};

export function unitKindLabel(kind: UnitKind | string | null | undefined): string {
  if (typeof kind === "string" && Object.prototype.hasOwnProperty.call(UNIT_KIND_LABELS, kind)) {
    return UNIT_KIND_LABELS[kind as UnitKind];
  }
  return "UNKNOWN";
}

export function safeUnitDisplayName(displayName: string | null | undefined): string {
  const trimmed = (displayName ?? "").trim();
  return trimmed || GAP_DISPLAY_NAME;
}

/**
 * Derives a read-only `EventTriggerKillSwitchSummary` from a `SettingsSnapshot`.
 * Fails closed (`failClosedUnknown: true`) when snapshot or its maps are missing.
 */
export function summarizeKillSwitchSettings(
  snapshot: EventTriggerKillSwitchSettingsSnapshot | null | undefined,
): EventTriggerKillSwitchSummary {
  if (!snapshot || typeof snapshot.globalEnabled !== "boolean"
    || snapshot.vendorEnabled == null || snapshot.eventSourceEnabled == null) {
    return {
      globalEnabled: false,
      haltedVendors: [],
      haltedSources: [],
      failClosedUnknown: true,
    };
  }
  const haltedVendors = Object.entries(snapshot.vendorEnabled)
    .filter(([, enabled]) => enabled !== true)
    .map(([vendor]) => vendor);
  const haltedSources = Object.entries(snapshot.eventSourceEnabled)
    .filter(([, enabled]) => enabled !== true)
    .map(([sourceId]) => sourceId);
  return {
    globalEnabled: snapshot.globalEnabled,
    haltedVendors,
    haltedSources,
    failClosedUnknown: false,
  };
}

/** `, +N more` for a capped list; nothing when no entry was left out. */
export function moreSuffix(more: number | null | undefined): string {
  return typeof more === "number" && Number.isInteger(more) && more > 0 ? `, +${more} more` : "";
}

export type KillSwitchBannerStatus = "ACTIVE" | "GLOBAL_HALTED" | "PARTIAL_HALTED" | "UNKNOWN";

export interface KillSwitchBannerMeta {
  readonly status: KillSwitchBannerStatus;
  readonly pillLabel: string;
  readonly tone: Tone;
  readonly title: string;
  readonly detail: string;
}

/**
 * Converts a `EventTriggerKillSwitchSummary` into operator banner metadata.
 * Null/undefined or `failClosedUnknown` always resolves fail-closed to `UNKNOWN`.
 */
export function describeKillSwitchBanner(
  summary: EventTriggerKillSwitchSummary | null | undefined,
): KillSwitchBannerMeta {
  if (!summary || summary.failClosedUnknown) {
    return {
      status: "UNKNOWN",
      pillLabel: "UNKNOWN",
      tone: "unknown",
      title: "Kill-switch settings unavailable: the trigger is fail-closed",
      detail: "The kill-switch settings cannot be read, so the event trigger is failing closed and no event starts a collection. Scheduled 6-hourly policy and daily configuration collection continue.",
    };
  }
  if (!summary.globalEnabled) {
    return {
      status: "GLOBAL_HALTED",
      pillLabel: "Off",
      tone: "neutral",
      title: "Event-triggered collection is off",
      detail: "The global switch is off, so incoming events do not start collections; scheduled 6-hourly policy and daily configuration collection continue.",
    };
  }
  const haltedVendors = summary.haltedVendors ?? [];
  const haltedSources = summary.haltedSources ?? [];
  if (haltedVendors.length > 0 || haltedSources.length > 0) {
    const parts: string[] = [];
    const vendorsMore = moreSuffix(summary.haltedVendorsMore);
    const sourcesMore = moreSuffix(summary.haltedSourcesMore);
    if (haltedVendors.length > 0) {
      parts.push(`Halted vendors: ${haltedVendors.map(eventTriggerVendorLabel).join(", ")}${vendorsMore}`);
    }
    if (haltedSources.length > 0) {
      parts.push(`Halted sources: ${haltedSources.join(", ")}${sourcesMore}`);
    }
    return {
      status: "PARTIAL_HALTED",
      pillLabel: "Partially halted",
      tone: "warn",
      title: "Event-triggered collection halted for selected vendors or sources",
      detail: `${parts.join(". ")}. Scheduled 6-hourly policy and daily configuration collection continue.`,
    };
  }
  return {
    status: "ACTIVE",
    pillLabel: "Active",
    tone: "ok",
    title: "Event-triggered collection is active",
    detail: "Global, vendor, and enrolled event-source switches permit event-triggered collection.",
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Receiver card, sources counts and write validation (PO record 2026-12-02 section 2.1). Pure helpers; the server's
// body is the only source of truth and a missing receiver is UNKNOWN, never "not listening".
// ---------------------------------------------------------------------------------------------------------------

export const REASON_MIN = 8;
export const REASON_MAX = 500;
export const PORT_MIN = 1;
export const PORT_MAX = 65535;
export const PRIVILEGED_PORT_LIMIT = 1024;
export const COUNT_CHIPS_SHOWN = 4;

export interface ReceiverSettingLike {
  readonly transport: string | null;
  readonly port: number | null;
}

export interface ReceiverLike {
  readonly configured: ReceiverSettingLike;
  readonly effective: ReceiverSettingLike;
  readonly listening: boolean;
  readonly problem: string;
  readonly warnings: readonly string[];
  readonly mayWrite: boolean;
}

export interface ReceiverMeta {
  readonly pillLabel: "Listening" | "Not listening" | "UNKNOWN";
  readonly tone: Tone;
  /** One plain sentence for the problem word; `null` when there is no problem. */
  readonly sentence: string | null;
}

const PROBLEM_SENTENCES: Readonly<Record<string, string>> = {
  NOT_CONFIGURED: "No transport and port are set: nothing listens.",
  BIND_FAILED: "The port could not be bound: the stored setting is not in effect.",
  DEDUPE_KEY_MISSING: "No privacy HMAC key is configured: the listener is not started.",
};

export const RECEIVER_UNREADABLE_SENTENCE = "The receiver state could not be read.";
export const PRIVILEGED_PORT_WARNING = "Port below 1024 is privileged: the service may lack the right to bind it. Saving is still allowed.";

/** Fails closed: a missing receiver, a non-boolean `listening` or an unrecognised problem word is UNKNOWN. */
export function describeReceiver(receiver: ReceiverLike | null | undefined): ReceiverMeta {
  if (!receiver || typeof receiver.listening !== "boolean" || typeof receiver.problem !== "string") {
    return { pillLabel: "UNKNOWN", tone: "unknown", sentence: RECEIVER_UNREADABLE_SENTENCE };
  }
  const problem = receiver.problem;
  const known = problem === "NONE" || Object.prototype.hasOwnProperty.call(PROBLEM_SENTENCES, problem);
  if (!known) {
    return { pillLabel: "UNKNOWN", tone: "unknown", sentence: `The receiver reports a problem this page does not know: ${problem}.` };
  }
  const sentence = problem === "NONE" ? null : PROBLEM_SENTENCES[problem];
  if (receiver.listening) {
    return { pillLabel: "Listening", tone: problem === "NONE" ? "ok" : "warn", sentence };
  }
  return { pillLabel: "Not listening", tone: problem === "NOT_CONFIGURED" || problem === "NONE" ? "neutral" : "bad", sentence };
}

export function describeReceiverSetting(setting: ReceiverSettingLike | null | undefined): string {
  if (!setting || (setting.transport == null && setting.port == null)) {
    return "not set";
  }
  const transport = setting.transport ?? "UNKNOWN";
  return setting.port == null ? transport : `${transport} ${setting.port}`;
}

export function receiverWarningLines(receiver: ReceiverLike | null | undefined): readonly string[] {
  const warnings = Array.isArray(receiver?.warnings) ? receiver!.warnings : [];
  return warnings.map((w) => (w === "PRIVILEGED_PORT" ? PRIVILEGED_PORT_WARNING : `Receiver warning: ${w}`));
}

/** The one syslog port the cluster exposes (UDP and TCP), `deploy/ui2/50-service-deployment.yaml`. */
export const EXPOSED_SYSLOG_PORT = 5514;

export const UNEXPOSED_PORT_WARNING =
  `The cluster exposes UDP and TCP ${EXPOSED_SYSLOG_PORT} only: a listener on another port receives nothing from outside the cluster. Saving is still allowed.`;

/** `null` when `port` is the exposed one or not set; otherwise the warning. */
export function unexposedPortWarning(port: number | null | undefined): string | null {
  return typeof port === "number" && port !== EXPOSED_SYSLOG_PORT ? UNEXPOSED_PORT_WARNING : null;
}

/** `null` when the port text is a valid port; otherwise the one reason it cannot be sent. */
export function portProblem(text: string): string | null {
  const trimmed = text.trim();
  if (!/^\d{1,5}$/.test(trimmed) || Number(trimmed) < PORT_MIN || Number(trimmed) > PORT_MAX) {
    return `Enter a port from ${PORT_MIN} to ${PORT_MAX}.`;
  }
  return null;
}

export function isPrivilegedPortText(text: string): boolean {
  return portProblem(text) === null && Number(text.trim()) < PRIVILEGED_PORT_LIMIT;
}

export function reasonProblem(reason: string): string | null {
  const length = reason.trim().length;
  if (length < REASON_MIN) return `Enter a reason of at least ${REASON_MIN} characters.`;
  if (length > REASON_MAX) return `Enter a reason of at most ${REASON_MAX} characters.`;
  return null;
}

export interface CountChips {
  /** `null`: not measured. */
  readonly chips: readonly string[] | null;
  readonly more: number;
}

/** `word: count` chips, highest first; a null or malformed record is "not measured", never zero. */
export function describeCounts(counts: Readonly<Record<string, number>> | null | undefined): CountChips {
  if (counts == null || typeof counts !== "object" || Array.isArray(counts)) {
    return { chips: null, more: 0 };
  }
  const entries = Object.entries(counts)
    .sort(([ka, a], [kb, b]) => (Number.isInteger(b) ? b : -1) - (Number.isInteger(a) ? a : -1) || ka.localeCompare(kb))
    .map(([word, count]) => (typeof count === "number" && Number.isInteger(count) && count >= 0
      ? `${word}: ${count.toLocaleString("en-US")}` : `${word}: not measured`));
  return { chips: entries.slice(0, COUNT_CHIPS_SHOWN), more: Math.max(0, entries.length - COUNT_CHIPS_SHOWN) };
}

export interface WriteFailure {
  /** Empty when the server sent a code without a message: the page writes no reason text of its own. */
  readonly message: string;
  readonly code: string | null;
}

/** The server's own `message` and `code` as sent; never a reason text of the page's own. */
export function describeWriteFailure(err: unknown): WriteFailure {
  const e = err as { status?: number; body?: { code?: unknown; message?: unknown; error?: unknown } } | null;
  const body = e?.body;
  const code = typeof body?.code === "string" ? body.code : typeof body?.error === "string" ? body.error : null;
  if (typeof body?.message === "string" && body.message) return { message: body.message, code };
  if (code) return { message: "", code };
  return { message: typeof e?.status === "number" && e.status > 0 ? `The request failed (HTTP ${e.status}).` : "The request failed.", code: null };
}
