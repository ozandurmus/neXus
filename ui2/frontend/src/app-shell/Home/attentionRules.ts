import type {
  ChangeFeedPage, ComplianceControlItem, CpFailoverSummary, DeviceSummary, LifecycleDevice, LifecycleFleet, OverviewView,
} from "../../auth/adminApi";
import { parseEntitledModules, type ActiveBusinessModuleId } from "../../contracts/modules";
import { planeGranted } from "../actionAccess";
import { AGEING_UNTIL_MS, FRESH_UNDER_MS } from "../../ui-kit/freshness";
import { plural } from "../../ui-kit/plural";
import { failureCauseLabel } from "../../ui-kit/presenters";
import { groupClusters, haReadinessItems } from "../../shared-domain/haReadinessSummary";
import { parseZoneMatrixAttention, type ZoneMatrixAttentionSummary } from "./zoneMatrixAttention";
import { coverageAsSummaryBlock, parseEndedSchedules, parseGatewayCoverage, parseIncidentsAttention, type EndedScheduleAttention, type GatewayCoverage, type IncidentAttention } from "./incidentScheduleAttention";
import { parseLogFindingsAttention, type LogFindingsAttention } from "./logFindingsAttention";
import { parseLogPipelineAttention, type LogPipelineAttention } from "./logPipelineAttention";
import { parseScriptRunsAttention, type ScriptRunsAttention } from "./scriptRunsAttention";
import { parseEventFeedAttention, type EventFeedAttention } from "./eventFeedAttention";
import { missingGatewayReasons, missingGateways } from "../../modules/policy/gatewayCoverage";
import { formatStamp } from "../../ui-kit/time";
import { automaticReadWords } from "../../shared-domain/automaticReadWords";

/**
 * The Overview attention list: "what should I look at today" (PO direction 2026-11-13). Every rule, threshold,
 * severity, target screen and role plane lives here and only here; the design note is
 * docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md (DRAFT, §3 is this table).
 *
 * Pure functions over reads the app already makes (overview, device list, failover summary, lifecycle, change feed).
 * A source that could not be read gives one UNKNOWN row, never a silent zero; a source the server refused for this
 * role gives nothing. Names are the ones the server sent (`hostname`, `cluster_member_ref`), which it masks for a
 * masked session; this module never invents or unmasks a name.
 */

export type AttentionSeverity = "critical" | "serious" | "unknown" | "warning";

/** The severity words on the screen. */
export const SEVERITY_WORD: Readonly<Record<AttentionSeverity, string>> = {
  critical: "Act now", serious: "Review", unknown: "UNKNOWN", warning: "Watch",
};
const SEVERITY_ORDER: Readonly<Record<AttentionSeverity, number>> = { critical: 0, serious: 1, unknown: 2, warning: 3 };

/**
 * The three thresholds an operator may change (Administration > Home attention thresholds, PO rule "configurable, not
 * constant"); whole days. `licenseSoonDays` + 1 to `LICENSE_WATCH_DAYS` is the "watch" band.
 */
export interface AttentionThresholds {
  /** A backup target whose newest backup is older than this many days is listed (1 to 90). */
  readonly backupStaleDays: number;
  /** A license or subscription ending within this many days is "soon" (1 to 59). */
  readonly licenseSoonDays: number;
  /** The unknown-actor change row looks back this many days (1 to 31). */
  readonly changeWindowDays: number;
}

/** The numbers the list used while they were constants, and the ones in force when the settings cannot be read. */
export const DEFAULT_ATTENTION_THRESHOLDS: AttentionThresholds = { backupStaleDays: 7, licenseSoonDays: 30, changeWindowDays: 7 };

const wholeIn = (v: unknown, min: number, max: number): v is number => typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;

/**
 * The thresholds a `GET /api/v2/overview/attention-settings` answer carries, or null when any of the three is missing or outside
 * its range (the Home list then uses the defaults and says so; a half-usable answer is never mixed with defaults).
 */
export function thresholdsOf(answer: unknown): AttentionThresholds | null {
  const a = answer as { backup_stale_days?: unknown; license_soon_days?: unknown; change_window_days?: unknown } | null | undefined;
  if (!a || !wholeIn(a.backup_stale_days, 1, 90) || !wholeIn(a.license_soon_days, 1, 59) || !wholeIn(a.change_window_days, 1, 31)) return null;
  return { backupStaleDays: a.backup_stale_days, licenseSoonDays: a.license_soon_days, changeWindowDays: a.change_window_days };
}

/** "46–60 days"; "60 days" when the soon band leaves a one-day watch band (soon = 59). */
const watchBandWords = (soonDays: number): string => (soonDays + 1 >= LICENSE_WATCH_DAYS ? `${LICENSE_WATCH_DAYS} days` : `${soonDays + 1}–${LICENSE_WATCH_DAYS} days`);

/** The upper edge of the "watch" band: the Lifecycle screen's own "within 60 days" window, not a setting. */
export const LICENSE_WATCH_DAYS = 60;
/** Names shown per row before "and N more". */
export const MAX_NAMES = 3;
/** Rows shown before "Show all"; UNKNOWN rows are always shown. */
export const VISIBLE_ROWS = 8;

const DAY_MS = 86_400_000;
const PLANE_DEVICES = "Devices";
const PLANE_COMPLIANCE = "Compliance";
const PLANE_POLICY = "Policy";

const q = (params: Record<string, string>) => `?${new URLSearchParams(params).toString()}`;
/** Administration > Notifications and logging > Log detection pipeline: the panel with the per-status table (administrator only). */
const LOG_PIPELINE_ADMIN_HREF = q({ screen: "administration", tab: "platform", section: "log-detection-pipeline" });
const LOG_PIPELINE_ADMIN_LABEL = "Open Log detection pipeline";
/** Operations > Automation and routes > Script execution (the leaf `operations-script-execution` of the nav model; the legacy address resolves to it). */
const SCRIPTS_HREF = q({ screen: "operations", tab: "script-execution" });
/** Operations > Fleet setup > Event trigger (the leaf `operations-event-trigger` of the nav model; the legacy address resolves to it). */
const EVENT_FEED_HREF = q({ screen: "operations", tab: "event-trigger" });
const LIFECYCLE_HREF = q({ screen: "inventory", view: "lifecycle" });
/** The Lifecycle view narrowed to what the item names (`focus`: exploited, affected, licenses, live_patch); read by the Lifecycle screen. */
const lifecycleHref = (focus: string) => q({ screen: "inventory", view: "lifecycle", focus });

export type RuleKey =
  | "ha-not-ready" | "backup-missing" | "advisory-exploited" | "compliance-critical" | "advisory-critical-high"
  | "backup-stale" | "failed-jobs" | "not-read" | "license-expired" | "license-30" | "license-60" | "read-ageing"
  | "live-patch-missing" | "ha-unknown" | "change-unknown-actor" | "zone-matrix-violations"
  | "failover-incident-open" | "policy-schedule-ended" | "policy-schedule-expiring" | "policy-gateway-coverage" | "log-findings-open" | "log-pipeline-blind"
  | "script-runs-runner" | "script-runs" | "automatic-reads-off" | "event-feed-dead" | "log-coverage-unknown" | "log-collection-refused";

export type SourceKey = "overview" | "failover" | "lifecycle" | "changes" | "compliance" | "zonematrix" | "incidents" | "schedules" | "logfindings" | "logpipeline" | "scriptruns" | "eventfeed";

interface RuleSpec {
  readonly rank: number;
  readonly severity: AttentionSeverity;
  readonly module: ActiveBusinessModuleId;
  /** The product plane the target screen needs (legacy fallback when `entitledModules` is absent); null when none. */
  readonly plane: string | null;
  readonly href: string;
  readonly linkLabel: string;
}

/** The rule table (design note §3), in rank order, each tagged with its owning Overwatch module. */
export const RULES: Readonly<Record<RuleKey, RuleSpec>> = {
  "ha-not-ready": { rank: 1, severity: "critical", module: "operations", plane: null, href: q({ screen: "operations", readiness: "NOT_READY" }), linkLabel: "Open HA readiness" },
  "backup-missing": { rank: 2, severity: "critical", module: "recovery", plane: null, href: q({ screen: "backups", artefact: "none" }), linkLabel: "Open Backups" },
  "advisory-exploited": { rank: 3, severity: "critical", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("exploited"), linkLabel: "Open Lifecycle" },
  "compliance-critical": { rank: 4, severity: "critical", module: "inventory", plane: PLANE_COMPLIANCE, href: q({ screen: "compliance", severity: "critical", result: "fail" }), linkLabel: "Open Compliance" },
  "advisory-critical-high": { rank: 5, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("affected"), linkLabel: "Open Lifecycle" },
  "backup-stale": { rank: 6, severity: "serious", module: "recovery", plane: null, href: q({ screen: "backups" }), linkLabel: "Open Backups" },
  "failed-jobs": { rank: 7, severity: "serious", module: "operations", plane: null, href: q({ screen: "operations", tab: "jobs", state: "FAILED", since_hours: "24" }), linkLabel: "Open Jobs" },
  "not-read": { rank: 8, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: q({ screen: "inventory", inventory_age: "stale" }), linkLabel: "Open Devices" },
  "license-expired": { rank: 9, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("licenses"), linkLabel: "Open Lifecycle" },
  "license-30": { rank: 10, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("licenses"), linkLabel: "Open Lifecycle" },
  "license-60": { rank: 11, severity: "warning", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("licenses"), linkLabel: "Open Lifecycle" },
  "read-ageing": { rank: 12, severity: "warning", module: "inventory", plane: PLANE_DEVICES, href: q({ screen: "inventory", inventory_age: "24h_72h" }), linkLabel: "Open Devices" },
  "live-patch-missing": { rank: 13, severity: "warning", module: "inventory", plane: PLANE_DEVICES, href: lifecycleHref("live_patch"), linkLabel: "Open Lifecycle" },
  "ha-unknown": { rank: 14, severity: "warning", module: "operations", plane: null, href: q({ screen: "operations", readiness: "UNKNOWN" }), linkLabel: "Open HA readiness" },
  "change-unknown-actor": { rank: 15, severity: "warning", module: "policy", plane: PLANE_POLICY, href: q({ screen: "changes", view: "feed", actor: "unknown" }), linkLabel: "Open Changes" },
  // Zone matrix (contract 7.2). The severity here is the default; `zoneMatrixRows` sets critical / serious / unknown from the
  // stored headline. The mapping is an engineering default awaiting the Product Owner (design note section 3), never a warning.
  "zone-matrix-violations": { rank: 16, severity: "serious", module: "policy", plane: PLANE_POLICY, href: q({ screen: "zone_matrix" }), linkLabel: "Open Zone matrix" },
  // Open failover incident and ended schedules (design note section 3, rules 17 and 18). Severity and rank are an engineering
  // default awaiting the Product Owner: the incident row is critical when an unresolved send blocks every failover, else serious.
  "failover-incident-open": { rank: 17, severity: "serious", module: "operations", plane: null, href: q({ screen: "operations" }), linkLabel: "Open failover incidents" },
  "policy-schedule-ended": { rank: 18, severity: "serious", module: "policy", plane: PLANE_POLICY, href: q({ screen: "policy", tab: "insights" }), linkLabel: "Open Policy insights" },
  // Enrolled ASA / FortiGate gateways missing from the policy counts (rule 19): Watch, an engineering default awaiting the Product Owner.
  "policy-gateway-coverage": { rank: 19, severity: "warning", module: "policy", plane: PLANE_POLICY, href: q({ screen: "policy", tab: "insights" }), linkLabel: "Open Policy insights" },
  // Devices with an open CRITICAL / ATTENTION log finding (rule 20), outside the shadow period only. `logFindingsRows` sets Act now
  // (a CRITICAL exists) or Review and the `log=` filter; both are an engineering default awaiting the Product Owner (design note section 3).
  "log-findings-open": { rank: 20, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: q({ screen: "inventory", log: "attention" }), linkLabel: "Open Devices" },
  // The log detection indexer cannot read chunks, or is stuck (rule 21): Review, an engineering default awaiting the Product Owner.
  // `logPipelineRows` sets the target: the Administration pipeline panel for a session that can open it, else the Devices list.
  "log-pipeline-blind": { rank: 21, severity: "serious", module: "operations", plane: null, href: LOG_PIPELINE_ADMIN_HREF, linkLabel: LOG_PIPELINE_ADMIN_LABEL },
  // Script runs (rule 22): Review, an engineering default awaiting the Product Owner. One rule, two causes, one row each at the same
  // rank, the runner row first (`AttentionRow.order`): the script runner is not available while scripts are scheduled, and enabled
  // scripts whose latest finished run failed or timed out.
  "script-runs-runner": { rank: 22, severity: "serious", module: "operations", plane: null, href: SCRIPTS_HREF, linkLabel: "Open Script execution" },
  "script-runs": { rank: 22, severity: "serious", module: "operations", plane: null, href: SCRIPTS_HREF, linkLabel: "Open Script execution" },
  // The policy-change event feed is configured but not delivering (rule 23): Review, an engineering default awaiting the Product Owner.
  // One row, never split by vendor; scheduled collection stays the fallback and the row says so.
  "event-feed-dead": { rank: 23, severity: "serious", module: "operations", plane: null, href: EVENT_FEED_HREF, linkLabel: "Open Event trigger" },
  // Scheduled configuration / discovery (policy) reads switched off or locked (rule 24): Review, an engineering default awaiting the
  // Product Owner. Read from the change feed's `automatic_reads` block (the `changes` source, no new request); one row, never split.
  "automatic-reads-off": { rank: 24, severity: "serious", module: "policy", plane: PLANE_POLICY, href: q({ screen: "changes", view: "feed" }), linkLabel: "Open Changes" },
  // Devices whose log coverage is UNKNOWN (rule 25; design 7.4 "a device with incomplete coverage is never shown green"): Review, an
  // engineering default awaiting the Product Owner. Read from the chips answer rule 20 reads (no new request); one row, never split.
  "log-coverage-unknown": { rank: 25, severity: "serious", module: "inventory", plane: PLANE_DEVICES, href: q({ screen: "inventory", log: "unknown" }), linkLabel: "Open Devices" },
  // Log collection refused for lack of artefact space (rule 26; design 7.4 "coverage is shown, never hidden"): Review, an engineering
  // default awaiting the Product Owner. Read from the pipeline answer rule 21 reads (its `collection` section, no new request), in every
  // pipeline state; `logCollectionRefusedRows` sets the target like rule 21: the pipeline panel for a session that can open Administration.
  "log-collection-refused": { rank: 26, severity: "serious", module: "operations", plane: null, href: LOG_PIPELINE_ADMIN_HREF, linkLabel: LOG_PIPELINE_ADMIN_LABEL },
  // Rules whose stored schedule ends within the expiring horizon (rule 27): Watch, an engineering default awaiting the Product Owner.
  // Read from the same stored hygiene summary as rule 18 (the `schedules` source, no new request); never summed into rule 18's count.
  "policy-schedule-expiring": { rank: 27, severity: "warning", module: "policy", plane: PLANE_POLICY, href: q({ screen: "policy", tab: "insights" }), linkLabel: "Open Policy insights" },
};

/** One UNKNOWN row per source that could not be read; same shape as a rule, ranked by source. */
const UNKNOWN_SOURCE: Readonly<Record<SourceKey, RuleSpec & { readonly label: string; readonly what: string; readonly detail: string }>> = {
  overview: { rank: 19, severity: "unknown", module: "operations", plane: null, href: q({ screen: "operations" }), linkLabel: "Open Operations",
    label: "Overview", what: "Parts of the overview could not be read", detail: "backup, device-read, compliance and failed-job rows are missing from this list" },
  failover: { rank: 20, severity: "unknown", module: "operations", plane: null, href: q({ screen: "operations" }), linkLabel: "Open HA readiness",
    label: "HA readiness", what: "HA readiness could not be read", detail: "clusters not ready for failover are missing from this list" },
  compliance: { rank: 21, severity: "unknown", module: "inventory", plane: PLANE_COMPLIANCE, href: q({ screen: "compliance" }), linkLabel: "Open Compliance",
    label: "Compliance", what: "Compliance has not been evaluated", detail: "critical check failures are missing from this list" },
  lifecycle: { rank: 22, severity: "unknown", module: "inventory", plane: PLANE_DEVICES, href: LIFECYCLE_HREF, linkLabel: "Open Lifecycle",
    label: "Lifecycle", what: "Lifecycle facts could not be read", detail: "license, Live Patch and advisory rows are missing from this list" },
  changes: { rank: 23, severity: "unknown", module: "policy", plane: PLANE_POLICY, href: q({ screen: "changes", view: "feed" }), linkLabel: "Open Changes",
    label: "Changes", what: "The change feed could not be read", detail: "changes without a known actor are missing from this list" },
  zonematrix: { rank: 24, severity: "unknown", module: "policy", plane: PLANE_POLICY, href: q({ screen: "zone_matrix" }), linkLabel: "Open Zone matrix",
    label: "Zone matrix", what: "The zone matrix summary could not be read", detail: "rules that violate the zone matrix are missing from this list" },
  incidents: { rank: 25, severity: "unknown", module: "operations", plane: null, href: q({ screen: "operations" }), linkLabel: "Open failover incidents",
    label: "Failover incidents", what: "The failover incidents could not be read", detail: "open failover incidents are missing from this list" },
  schedules: { rank: 26, severity: "unknown", module: "policy", plane: PLANE_POLICY, href: q({ screen: "policy", tab: "insights" }), linkLabel: "Open Policy insights",
    label: "Policy hygiene", what: "The policy hygiene summary could not be read", detail: "rules whose schedule has ended are missing from this list" },
  logfindings: { rank: 27, severity: "unknown", module: "inventory", plane: PLANE_DEVICES, href: q({ screen: "inventory" }), linkLabel: "Open Devices",
    label: "Log findings", what: "The log findings could not be read", detail: "devices with an open CRITICAL or ATTENTION log finding are missing from this list" },
  logpipeline: { rank: 28, severity: "unknown", module: "operations", plane: null, href: LOG_PIPELINE_ADMIN_HREF, linkLabel: LOG_PIPELINE_ADMIN_LABEL,
    label: "Log detection pipeline", what: "The log detection indexer state could not be read", detail: "chunks the indexer could not read, and an indexer that has stopped, are missing from this list" },
  scriptruns: { rank: 29, severity: "unknown", module: "operations", plane: null, href: SCRIPTS_HREF, linkLabel: "Open Script execution",
    label: "Script runs", what: "The script run state could not be read", detail: "enabled scripts whose latest run failed or timed out, and an unavailable script runner, are missing from this list" },
  eventfeed: { rank: 30, severity: "unknown", module: "operations", plane: null, href: EVENT_FEED_HREF, linkLabel: "Open Event trigger",
    label: "Event feed", what: "The event feed state could not be read", detail: "a receiver that is not listening, and enrolled event sources that are disconnected, stale or degraded, are missing from this list" },
};

/** What a read gave: its value, a refusal for this role, a failure, or "not read" (its target plane is not granted). */
export type SourceRead<T> =
  | { readonly state: "ok"; readonly value: T }
  | { readonly state: "restricted" }
  | { readonly state: "failed" }
  | { readonly state: "skipped" };

export interface AttentionInputs {
  readonly now: Date;
  readonly overview: OverviewView;
  readonly failover: SourceRead<{ readonly devices: readonly DeviceSummary[]; readonly rows: readonly CpFailoverSummary[] }>;
  readonly lifecycle: SourceRead<LifecycleFleet>;
  readonly changes: SourceRead<ChangeFeedPage>;
  /** The thresholds in force (Administration > Home attention thresholds); absent: the defaults. */
  readonly thresholds?: AttentionThresholds;
  /** The stored zone matrix summary body (`GET /api/v2/zone-matrix/summary`), checked here; absent for a caller that does not read it. */
  readonly zoneMatrix?: SourceRead<unknown>;
  /** The open failover incidents body (`GET /api/v2/cp-failover/incidents`), checked here; absent for a caller that does not read it. */
  readonly incidents?: SourceRead<unknown>;
  /** The stored fleet hygiene summary body (`GET /api/v2/policy/hygiene-summary`), checked here; absent for a caller that does not read it. */
  readonly schedules?: SourceRead<unknown>;
  /** The per-device log chips body (`GET /api/v2/log-findings/chips`), checked here; absent for a caller that does not read it. */
  readonly logFindings?: SourceRead<unknown>;
  /** The log detection indexer body (`GET /api/v2/log-findings/pipeline`), checked here; absent for a caller that does not read it. */
  readonly logPipeline?: SourceRead<unknown>;
  /** The session can open Administration (`can_read_administration`): the log pipeline row then links to its panel, else to the Devices list. */
  readonly canReadAdministration?: boolean;
  /** The script list body (`GET /api/v2/scripts`), checked here; absent for a caller that does not read it. */
  readonly scriptRuns?: SourceRead<unknown>;
  /** The event trigger status body (`GET /api/v2/event-trigger/status`), checked here; absent for a caller that does not read it. */
  readonly eventFeed?: SourceRead<unknown>;
  /** The compliance control list, for the compliance row's detail line (most widespread failing critical control). */
  readonly controls?: readonly ComplianceControlItem[] | null;
}

export interface AttentionRow {
  /** `unknown-<source>`: a source that could not be read. `unevaluated-<rule>`: the rule itself threw on the data it was given. */
  readonly key: RuleKey | `unknown-${SourceKey}` | `unevaluated-${RuleKey}`;
  readonly module?: ActiveBusinessModuleId;
  readonly severity: AttentionSeverity;
  readonly rank: number;
  /** The finding with its count, in plain words. */
  readonly what: string;
  /** Masked names as the server sent them, at most {@link MAX_NAMES}. */
  readonly names: readonly string[];
  /** How many more affected objects there are beyond `names`. */
  readonly more: number;
  /** The word before the names when they are a sample, not the whole set ("latest on"). */
  readonly namesLead?: string;
  readonly count: number;
  /** Order among the rows of one rank (lower first), for a rule that answers with more than one row; absent otherwise. */
  readonly order?: number;
  readonly detail: string | null;
  /** The time behind the row; `atKind` says whether it is shown as an age ("2 h ago") or a date (an expiry). */
  readonly at: string | null;
  readonly atKind: "age" | "date";
  /** What the time is ("checked", "last read", "expires"); shown before it. With no time, the whole age text. */
  readonly atLabel: string;
  readonly href: string;
  readonly linkLabel: string;
}

export interface SourceStatus {
  readonly key: SourceKey;
  readonly label: string;
  readonly state: SourceRead<unknown>["state"];
  /** What the source could not say although it was read (for example the schedule split); shown in the status line, never as a count. */
  readonly note?: string;
}

export interface AttentionResult {
  readonly rows: readonly AttentionRow[];
  readonly sources: readonly SourceStatus[];
  readonly evaluatedAt: string;
}

const time = (iso: string | null | undefined): number | null => {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  return Number.isNaN(t) ? null : t;
};
const newest = (ats: ReadonlyArray<string | null | undefined>): string | null =>
  ats.filter((a): a is string => time(a) !== null).sort((a, b) => time(b)! - time(a)!)[0] ?? null;
const oldest = (ats: ReadonlyArray<string | null | undefined>): string | null =>
  ats.filter((a): a is string => time(a) !== null).sort((a, b) => time(a)! - time(b)!)[0] ?? null;

interface Affected { readonly name: string; readonly at?: string | null }

function namesOf(items: readonly Affected[]): { names: string[]; more: number } {
  const unique = [...new Set(items.map((i) => i.name))];
  return { names: unique.slice(0, MAX_NAMES), more: Math.max(0, unique.length - MAX_NAMES) };
}

function row(key: RuleKey, items: readonly Affected[], what: string, at: string | null, atLabel: string,
  extra: { detail?: string | null; atKind?: "age" | "date"; count?: number; namesLead?: string; names?: string[]; more?: number } = {}): AttentionRow {
  const spec = RULES[key];
  const listed = extra.names ? { names: extra.names, more: extra.more ?? 0 } : namesOf(items);
  return { key, module: spec.module, severity: spec.severity, rank: spec.rank, what, ...listed, namesLead: extra.namesLead, count: extra.count ?? items.length,
    detail: extra.detail ?? null, at, atKind: extra.atKind ?? "age", atLabel, href: spec.href, linkLabel: spec.linkLabel };
}

/** What each rule checks, in the words of the "could not be evaluated" row. */
const CHECK_NAME: Readonly<Record<RuleKey, string>> = {
  "ha-not-ready": "HA clusters not ready for failover", "backup-missing": "backup targets without a stored backup",
  "advisory-exploited": "devices affected by an actively exploited advisory", "compliance-critical": "firewalls failing a critical check",
  "advisory-critical-high": "devices matching a critical or high advisory", "backup-stale": "backup targets with an old newest backup",
  "failed-jobs": "jobs failed in the last 24 h", "not-read": "devices not read for over 72 h", "license-expired": "expired licenses",
  "license-30": "licenses expiring within 30 days", "license-60": `licenses expiring in 31–${LICENSE_WATCH_DAYS} days`, "read-ageing": "devices last read 24–72 h ago",
  "live-patch-missing": "Check Point devices without a Live Patch package", "ha-unknown": "HA clusters with UNKNOWN readiness",
  "change-unknown-actor": "changes without a known actor", "zone-matrix-violations": "rules that violate the zone matrix",
  "failover-incident-open": "open failover incidents", "policy-schedule-ended": "rules whose schedule has ended",
  "policy-schedule-expiring": "rules whose schedule ends within the expiring horizon",
  "policy-gateway-coverage": "enrolled Cisco ASA / FortiGate gateways missing from the policy counts",
  "log-findings-open": "devices with an open CRITICAL or ATTENTION log finding",
  "log-pipeline-blind": "log chunks the detection indexer could not read, and an indexer that has stopped",
  "script-runs-runner": "enabled scheduled scripts while the script runner is not available",
  "script-runs": "enabled scripts whose latest finished run failed or timed out",
  "automatic-reads-off": "scheduled configuration and policy reads that are switched off or locked",
  "log-coverage-unknown": "devices whose log coverage is UNKNOWN",
  "log-collection-refused": "log collections refused for lack of artefact space",
  "event-feed-dead": "an event feed receiver that is not listening, and enrolled event sources that are not delivering",
};

/** The one row a rule that threw leaves behind: UNKNOWN, never the silence of "nothing found". */
function unevaluatedRow(key: RuleKey, t: AttentionThresholds = DEFAULT_ATTENTION_THRESHOLDS): AttentionRow {
  const spec = RULES[key];
  const check = key === "license-30" ? `licenses expiring within ${plural(t.licenseSoonDays, "day", "days")}`
    : key === "license-60" ? `licenses expiring in ${watchBandWords(t.licenseSoonDays)}` : CHECK_NAME[key];
  return { key: `unevaluated-${key}`, module: spec.module, severity: "unknown", rank: spec.rank, what: `This check could not be evaluated: ${check}`,
    names: [], more: 0, count: 0, detail: "the rule failed on the data it was given; its findings are missing from this list",
    at: null, atKind: "age", atLabel: "—", href: spec.href, linkLabel: spec.linkLabel };
}

/**
 * Runs one rule (or the shared step of several): its rows, or -- when it throws, e.g. on a field the server sent as null --
 * one "could not be evaluated" row per rule it stands for, so one bad rule never takes down the list.
 */
function guarded(keys: readonly RuleKey[], build: () => AttentionRow | readonly AttentionRow[] | null, t: AttentionThresholds = DEFAULT_ATTENTION_THRESHOLDS): AttentionRow[] {
  try {
    const built = build();
    return built === null ? [] : Array.isArray(built) ? [...built] : [built as AttentionRow];
  } catch {
    return keys.map((k) => unevaluatedRow(k, t));
  }
}

const deviceName = (d: { hostname: string | null; device_id: string | null }) => d.hostname?.trim() || (d.device_id ? d.device_id.slice(0, 8) : "unknown device");

type EstateDevice = NonNullable<NonNullable<OverviewView["estate"]>["devices"]>[number];

/** The estate's device list, or null when the section failed (`{state: "READ_FAILED"}` carries none) or an older backend sent none. */
const estateDevices = (o: OverviewView): readonly EstateDevice[] | null => (Array.isArray(o.estate?.devices) ? o.estate!.devices! : null);

/**
 * True when an old age comes from a paused manager (V458): the evidence was still within `windowMs` when the reads were
 * paused. Evidence that was already old, or never there, stays listed.
 */
const agedByPause = (d: EstateDevice, evidenceAt: string | null | undefined, windowMs: number): boolean => {
  const paused = time(d.reads_paused_at);
  const at = time(evidenceAt);
  return paused !== null && at !== null && paused - at <= windowMs;
};

/** What the list says instead of raising an age row for a device that is old only because its reads are paused. */
function pausedAgeNote(o: OverviewView, now: number, t: AttentionThresholds): string | null {
  const count = (estateDevices(o) ?? []).filter((d) => {
    // A malformed entry is the rules' own "could not be evaluated", never a crash of the whole list.
    if (!d) return false;
    const read = time(d.last_read_at);
    const backup = time(d.last_backup_at);
    return (read !== null && now - read > FRESH_UNDER_MS && agedByPause(d, d.last_read_at, FRESH_UNDER_MS))
      || (backup !== null && now - backup > t.backupStaleDays * DAY_MS && agedByPause(d, d.last_backup_at, t.backupStaleDays * DAY_MS));
  }).length;
  return count === 0 ? null
    : `${plural(count, "manager has", "managers have")} old evidence because reads are paused; not listed as stale`;
}

/** The parts of the overview body this list reads that the server could not build, by name; empty when all were read. */
export function unreadableOverviewParts(o: OverviewView): string[] {
  const parts: string[] = [];
  if (o.estate && estateDevices(o) === null) parts.push("device list");
  const failedTotal = o.exceptions?.failed_jobs?.total;
  if (o.exceptions?.state === "READ_FAILED" || (o.exceptions && !o.exceptions.failed_jobs)
    || (o.exceptions?.failed_jobs && (typeof failedTotal !== "number" || !Number.isFinite(failedTotal)))) parts.push("failed jobs");
  return parts;
}

function overviewRows(o: OverviewView, controls: readonly ComplianceControlItem[] | null | undefined, now: number, t: AttentionThresholds): AttentionRow[] {
  const out: AttentionRow[] = [];
  const devices = estateDevices(o);
  const byName = (d: EstateDevice, at?: string | null): Affected => ({ name: deviceName(d), at });

  if (devices) {
    // Backups: a target without any stored archive, then a target whose newest archive is older than the threshold.
    out.push(...guarded(["backup-missing"], () => {
      const missing = devices.filter((d) => d.no_archive);
      return missing.length === 0 ? null : row("backup-missing", missing.map((d) => byName(d)),
        `${plural(missing.length, "backup target has", "backup targets have")} no stored backup`, null, "never backed up");
    }));
    out.push(...guarded(["backup-stale"], () => {
      const stale = devices.filter((d) => !d.no_archive && d.backup_target !== false && d.last_backup_at
        && now - time(d.last_backup_at)! > t.backupStaleDays * DAY_MS
        && !agedByPause(d, d.last_backup_at, t.backupStaleDays * DAY_MS))
        .sort((a, b) => time(a.last_backup_at)! - time(b.last_backup_at)!);
      return stale.length === 0 ? null : row("backup-stale", stale.map((d) => byName(d, d.last_backup_at)),
        `${plural(stale.length, "backup target's newest backup is", "backup targets' newest backups are")} older than ${plural(t.backupStaleDays, "day", "days")}`,
        oldest(stale.map((d) => d.last_backup_at)), "oldest backup");
    }));

    // Compliance: a firewall failing at least one critical check (only once the evaluation is warm).
    if (o.estate?.compliance_state === "OK") {
      out.push(...guarded(["compliance-critical"], () => {
        const failing = devices.filter((d) => (d.critical_fail ?? 0) > 0).sort((a, b) => (b.critical_fail ?? 0) - (a.critical_fail ?? 0));
        if (failing.length === 0) return null;
        const top = (controls ?? []).filter((c) => c.severity === "CRITICAL" && c.fail_count > 0)
          .sort((a, b) => b.fail_count - a.fail_count || a.control_id.localeCompare(b.control_id))[0];
        return row("compliance-critical", failing.map((d) => byName(d)), `${plural(failing.length, "firewall fails", "firewalls fail")} at least one critical check`,
          o.evidence?.compliance?.at ?? null, "compliance data",
          { detail: top ? `most widespread: ${top.title} (${top.fail_count} of ${top.target_device_count} firewalls)` : null });
      }));
    }
  }

  // Jobs failed in 24 h: the overview's own list (the latest five) names where; the reasons give the cause.
  const failed = o.exceptions?.failed_jobs;
  if (failed && failed.total > 0) {
    out.push(...guarded(["failed-jobs"], () => {
      const reasons = [...(failed.reasons ?? [])].sort((a, b) => b.count - a.count);
      const rows = failed.rows ?? [];
      // A job without a target device (e.g. a cluster-level policy collection) has device_id null (crash 2026-11-23 13:15).
      const labels = [...new Set(rows.map((r) => r.label?.trim() || (r.device_id ? r.device_id.slice(0, 8) : "no device")))];
      return row("failed-jobs", [], `${plural(failed.total, "job", "jobs")} failed in the last 24 h`,
        o.attention?.failed_jobs_24h?.last_at ?? newest(rows.map((r) => r.finished_at)), "latest",
        { count: failed.total, names: labels.slice(0, MAX_NAMES), more: 0, namesLead: labels.length ? "latest on" : undefined,
          detail: reasons[0] ? `most common cause: ${failureCauseLabel(reasons[0].reason)} (${reasons[0].count})` : null });
    }));
  }

  if (devices) {
    // Reads: never read or over 72 h (Review), 24-72 h (Watch) -- the product's one freshness scale.
    const age = (d: EstateDevice) => (time(d.last_read_at) === null ? null : now - time(d.last_read_at)!);
    out.push(...guarded(["not-read"], () => {
      const notRead = devices.filter((d) => { const a = age(d); return a === null || (a > AGEING_UNTIL_MS && !agedByPause(d, d.last_read_at, FRESH_UNDER_MS)); })
        .sort((a, b) => (time(a.last_read_at) ?? -Infinity) - (time(b.last_read_at) ?? -Infinity));
      if (notRead.length === 0) return null;
      const never = notRead.filter((d) => !d.last_read_at).length;
      return row("not-read", notRead.map((d) => byName(d, d.last_read_at)),
        never === notRead.length ? `${plural(never, "device has", "devices have")} never been read` : `${plural(notRead.length, "device", "devices")} not read for over 72 h`,
        oldest(notRead.map((d) => d.last_read_at)), never === notRead.length ? "never read" : "oldest read",
        { detail: never > 0 && never < notRead.length ? `${never} never read` : null });
    }));
    out.push(...guarded(["read-ageing"], () => {
      const ageing = devices.filter((d) => { const a = age(d); return a !== null && a > FRESH_UNDER_MS && a <= AGEING_UNTIL_MS && !agedByPause(d, d.last_read_at, FRESH_UNDER_MS); })
        .sort((a, b) => time(a.last_read_at)! - time(b.last_read_at)!);
      return ageing.length === 0 ? null : row("read-ageing", ageing.map((d) => byName(d, d.last_read_at)), `${plural(ageing.length, "device", "devices")} last read 24–72 h ago`,
        oldest(ageing.map((d) => d.last_read_at)), "oldest read");
    }));
  }
  return out;
}

function failoverRows(value: { devices: readonly DeviceSummary[]; rows: readonly CpFailoverSummary[] }): AttentionRow[] {
  type Items = ReturnType<typeof haReadinessItems>;
  let items: Items;
  try {
    const byRef: Record<string, CpFailoverSummary[]> = {};
    for (const r of value.rows) (byRef[r.cluster_member_ref] ??= []).push(r);
    items = haReadinessItems(groupClusters(value.devices), byRef);
  } catch {
    return (["ha-not-ready", "ha-unknown"] as const).map((k) => unevaluatedRow(k));
  }
  return [
    ...guarded(["ha-not-ready"], () => {
      const notReady = items.filter((i) => i.status === "NOT_READY");
      if (notReady.length === 0) return null;
      const checks = [...new Set(notReady.map((i) => i.base?.readiness?.failedCheck).filter((c): c is string => Boolean(c)))];
      return row("ha-not-ready", notReady.map((i) => ({ name: i.cluster.title })),
        `${plural(notReady.length, "HA cluster", "HA clusters")} not ready for failover`,
        newest(notReady.map((i) => i.base?.readiness?.observedAt)), "checked",
        { detail: checks.length ? `failed check: ${checks.slice(0, 2).join(", ")}${checks.length > 2 ? ` and ${checks.length - 2} more` : ""}` : null });
    }),
    ...guarded(["ha-unknown"], () => {
      const unknown = items.filter((i) => i.status === "UNKNOWN");
      return unknown.length === 0 ? null : row("ha-unknown", unknown.map((i) => ({ name: i.cluster.title })),
        `${plural(unknown.length, "HA cluster has", "HA clusters have")} UNKNOWN readiness`,
        newest(unknown.map((i) => i.base?.readiness?.observedAt)), "checked");
    }),
  ];
}

/** A device's worst license state: expired, within the "soon" days, within 60 days, or null. Permanent and undated items never count. */
export function licenseState(d: LifecycleDevice, t: AttentionThresholds = DEFAULT_ATTENTION_THRESHOLDS): { state: "expired" | "soon" | "watch"; label: string; expiry: string | null; days: number | null } | null {
  let worst: { state: "expired" | "soon" | "watch"; label: string; expiry: string | null; days: number | null } | null = null;
  const order = { expired: 0, soon: 1, watch: 2 } as const;
  for (const l of d.licenses ?? []) {
    if (l.status === "PERMANENT") continue;
    const days = typeof l.days_remaining === "number" ? l.days_remaining : null;
    const state: "expired" | "soon" | "watch" | null = l.status === "EXPIRED" || (days !== null && days < 0) ? "expired"
      : days !== null && days <= t.licenseSoonDays ? "soon" : days !== null && days <= LICENSE_WATCH_DAYS ? "watch" : null;
    if (!state) continue;
    const candidate = { state, label: l.label, expiry: l.expiry ?? null, days };
    if (!worst || order[state] < order[worst.state] || (state === worst.state && (days ?? 0) < (worst.days ?? 0))) worst = candidate;
  }
  return worst;
}

function lifecycleRows(fleet: LifecycleFleet, enrolled: ReadonlySet<string> | null, t: AttentionThresholds): AttentionRow[] {
  const LIFECYCLE_RULES = ["advisory-exploited", "advisory-critical-high", "license-expired", "license-30", "license-60", "live-patch-missing"] as const;
  let devices: LifecycleDevice[];
  try {
    devices = fleet.devices.filter((d) => !enrolled || enrolled.has(d.device_id));
  } catch {
    return LIFECYCLE_RULES.map((k) => unevaluatedRow(k, t));
  }
  const out: AttentionRow[] = [];
  const name = (d: LifecycleDevice) => deviceName(d);
  const evaluated = (): LifecycleDevice[] => devices.filter((d) => d.vulnerabilities?.state === "EVALUATED");
  out.push(...guarded(["advisory-exploited"], () => {
    const exploited = evaluated().filter((d) => (d.vulnerabilities?.affected_exploited ?? 0) > 0);
    return exploited.length === 0 ? null : row("advisory-exploited", exploited.map((d) => ({ name: name(d) })),
      `${plural(exploited.length, "device is", "devices are")} affected by an actively exploited advisory`,
      newest(exploited.map((d) => d.vulnerabilities?.compared?.loaded_at)), "advisories loaded",
      { detail: "a CVE of the advisory is in the CISA Known Exploited Vulnerabilities catalog" });
  }));
  out.push(...guarded(["advisory-critical-high"], () => {
    const criticalHigh = evaluated().filter((d) => (d.vulnerabilities?.affected_exploited ?? 0) === 0 && (d.vulnerabilities?.affected_critical_high ?? 0) > 0);
    if (criticalHigh.length === 0) return null;
    const total = criticalHigh.reduce((n, d) => n + (d.vulnerabilities?.affected_critical_high ?? 0), 0);
    return row("advisory-critical-high", criticalHigh.map((d) => ({ name: name(d) })),
      `${plural(criticalHigh.length, "device matches", "devices match")} a critical or high advisory for its version`,
      newest(criticalHigh.map((d) => d.vulnerabilities?.compared?.loaded_at)), "advisories loaded",
      { detail: `${plural(total, "advisory match", "advisory matches")} in all` });
  }));
  let withLicense: Array<{ d: LifecycleDevice; l: NonNullable<ReturnType<typeof licenseState>> }> = [];
  let licenseFailed = false;
  try {
    withLicense = devices.flatMap((d) => { const l = licenseState(d, t); return l ? [{ d, l }] : []; });
  } catch {
    licenseFailed = true;
  }
  const bucket = (state: "expired" | "soon" | "watch") => withLicense.filter((x) => x.l.state === state)
    .sort((a, b) => (a.l.days ?? 0) - (b.l.days ?? 0));
  if (licenseFailed) out.push(...(["license-expired", "license-30", "license-60"] as const).map((k) => unevaluatedRow(k, t)));
  else {
    out.push(...guarded(["license-expired"], () => {
      const expired = bucket("expired");
      if (expired.length === 0) return null;
      const latest = [...expired].sort((a, b) => (b.l.days ?? -Infinity) - (a.l.days ?? -Infinity))[0];
      return row("license-expired", expired.map((x) => ({ name: name(x.d) })),
        `${plural(expired.length, "device has", "devices have")} an expired license, subscription or support contract`,
        latest.l.expiry, "latest expired", { atKind: "date", detail: `latest: ${latest.l.label}` });
    }));
    for (const [state, key, words] of [["soon", "license-30", `within ${plural(t.licenseSoonDays, "day", "days")}`], ["watch", "license-60", `in ${watchBandWords(t.licenseSoonDays)}`]] as const) {
      out.push(...guarded([key], () => {
        const items = bucket(state);
        if (items.length === 0) return null;
        const first = items[0];
        return row(key, items.map((x) => ({ name: name(x.d) })),
          `${plural(items.length, "device has", "devices have")} a license or subscription expiring ${words}`,
          first.l.expiry, "nearest expires",
          { atKind: "date", detail: `nearest: ${first.l.label}${first.l.days !== null ? `, in ${plural(first.l.days, "day", "days")}` : ""}` });
      }, t));
    }
  }
  out.push(...guarded(["live-patch-missing"], () => {
    const noLivePatch = devices.filter((d) => d.vendor === "check_point" && d.live_patch?.missing === true);
    return noLivePatch.length === 0 ? null : row("live-patch-missing", noLivePatch.map((d) => ({ name: name(d) })),
      `${plural(noLivePatch.length, "Check Point device reports", "Check Point devices report")} no Live Patch package`,
      newest(noLivePatch.map((d) => d.live_patch?.observed_at)), "read");
  }));
  return out;
}

/**
 * A user change whose actor the collection could not name (`null`, or the "UNKNOWN (observed by collection)" text). The
 * Change feed's `actor` filter applies the same rule on the server (`ChangeEvent.actorUnknown`); keep the two in step.
 */
export function actorUnknown(actor: string | null | undefined): boolean {
  return !actor || /^\s*UNKNOWN\b/i.test(actor);
}

function changeRows(page: ChangeFeedPage, t: AttentionThresholds): AttentionRow[] {
  return [...changeActorRows(page, t), ...guarded(["automatic-reads-off"], () => automaticReadsRows(page), t)];
}

const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";

/**
 * The scheduled reads row (design note rule 24), from the change feed's optional `automatic_reads` block. One row, never split per
 * family. A block that is absent or null (an older service, or no schedule service wired) says nothing; a block with zero items says
 * nothing and is never "all on". A family whose state is OFF or LOCKED is named by the server's `label` and `feeds`; a family whose
 * state is UNKNOWN or any other word is counted as unknown: with no OFF/LOCKED family it is the one UNKNOWN row, otherwise a tail on
 * the OFF/LOCKED row. A block that is not an object with an `items` array is unreadable: the UNKNOWN row, never "all on". No time is
 * printed for a family, and none is computed here; the block's own `as_of` is printed as the server sent it.
 */
function automaticReadsRows(page: ChangeFeedPage): AttentionRow | null {
  const block = (page as { automatic_reads?: unknown }).automatic_reads;
  if (block === undefined || block === null) return null;
  const spec = RULES["automatic-reads-off"];
  const switchesUnreadable = (): AttentionRow => ({ ...row("automatic-reads-off", [], "The scheduled read switches could not be read", null, "—",
    { count: 0, detail: "whether the scheduled configuration and policy reads are on is not known; nothing here says they are" }), severity: "unknown" });
  if (typeof block !== "object" || Array.isArray(block)) return switchesUnreadable();
  const b = block as { items?: unknown; as_of?: unknown };
  if (!Array.isArray(b.items)) return switchesUnreadable();
  const off: Array<{ label: string; feeds: string | null; locked: boolean; words: string }> = [];
  let unknown = 0;
  for (const raw of b.items) {
    const it = raw as Record<string, unknown> | null;
    const state = it && typeof it === "object" && !Array.isArray(it) ? it.state : null;
    if (state === "ON") continue;
    if (state !== "OFF" && state !== "LOCKED") { unknown += 1; continue; }
    const label = nonEmpty(it!.label) ? it!.label.trim() : nonEmpty(it!.family) ? it!.family.trim() : "A scheduled read";
    const feeds = nonEmpty(it!.feeds) ? it!.feeds.trim() : null;
    const words = automaticReadWords({ state, will_run: null, next_window_at: null, next_window_reads: null }).text;
    off.push({ label, feeds, locked: state === "LOCKED", words });
  }
  if (off.length === 0) return unknown > 0 ? switchesUnreadable() : null;
  const named = off.map((f) => (f.feeds ? `${f.label} (${f.feeds})` : f.label)).join("; ");
  const tail = unknown > 0 ? ` and ${unknown} unknown` : "";
  const detail = [
    ...off.map((f) => `${f.label}: ${f.words}`),
    "nothing is pulled automatically for these until they are switched on; manual collection still works",
    ...(unknown > 0 ? [`${plural(unknown, "scheduled read has", "scheduled reads have")} a switch state that could not be read`] : []),
    ...(nonEmpty(b.as_of) ? [`as of ${b.as_of}`] : []),
  ].join("; ");
  return { ...row("automatic-reads-off", [], `Scheduled reads are switched off: ${named}${tail}`, null, "—", { count: off.length, detail }), href: spec.href };
}

/** How many changes the Home read asks the feed for; the "first N" in the cut-off reason is this number. */
export const HOME_CHANGE_FEED_LIMIT = 200;

/** A coverage state that proves the source was read in full; every other word (PARTIAL, UNAVAILABLE, OFF, EMPTY, NOT_PERMITTED, unknown words) is not proof. */
const COVERAGE_READ_IN_FULL: ReadonlySet<string> = new Set(["OK", "COMPLETE"]);

/**
 * Why the list of user changes may be shorter than the Timeline's, in words; empty when the answer is the whole filtered list. A non-empty
 * `next_cursor` means the feed was cut at its limit; a USER-kind coverage entry that is not read in full means a source was only partly
 * read.
 */
function changeCutReasons(page: ChangeFeedPage): string[] {
  const reasons: string[] = [];
  if (typeof page.next_cursor === "string" && page.next_cursor.trim() !== "") reasons.push(`the feed returned its first ${HOME_CHANGE_FEED_LIMIT} changes and more exist`);
  const coverage = Array.isArray(page.coverage) ? page.coverage : [];
  const partial = coverage.filter((c) => c && c.kind === "USER" && !COVERAGE_READ_IN_FULL.has(String(c.state))).length;
  if (partial > 0) reasons.push(`${plural(partial, "source of user changes was", "sources of user changes were")} only partly read or not read`);
  return reasons;
}

function changeActorRows(page: ChangeFeedPage, t: AttentionThresholds): AttentionRow[] {
  return guarded(["change-unknown-actor"], () => {
    // The feed was asked for `actor=unknown` and echoes the filter it applied; without the echo (an older service) the filter is applied here.
    const withEcho = page.actor === "unknown";
    const events = page.events.filter((e) => e.kind === "USER" && (withEcho || actorUnknown(e.actor)));
    const reasons = changeCutReasons(page);
    if (events.length === 0) {
      if (reasons.length === 0) return null;
      // No change was seen, but the answer is not whole: never the silence of "nothing found".
      return { ...row("change-unknown-actor", [], "No change without a known actor was found in the part of the feed that could be read", null, "—",
        { count: 0, detail: `${reasons.join("; ")}; the Changes timeline may list some` }), severity: "unknown" };
    }
    const sorted = [...events].sort((a, b) => (time(b.time) ?? 0) - (time(a.time) ?? 0));
    const named = sorted.map((e) => ({ name: e.device_name?.trim() || (e.device_id ? e.device_id.slice(0, 8) : "unknown device") }));
    const counted = `${plural(events.length, "change", "changes")} in the last ${plural(t.changeWindowDays, "day", "days")} without a known actor`;
    // An older service does not filter by actor: only the newest changes were checked here, so the count is a lower bound as well.
    if (!withEcho) reasons.push(`this service did not confirm the actor filter, so only the newest ${HOME_CHANGE_FEED_LIMIT} user changes were checked here`);
    // A lower bound is never printed as an exact number.
    return row("change-unknown-actor", named, reasons.length > 0 ? `at least ${counted}` : counted, sorted[0].time, "newest",
      { count: events.length, detail: reasons.length > 0 ? `${reasons.join("; ")}; the Changes timeline lists the rest` : null });
  }, t);
}

/** The detail line parts, each saying what it counts; a zero count is left out, never printed as a reassurance. */
function zoneMatrixDetail(s: ZoneMatrixAttentionSummary, staleCount: number): string[] {
  const h = s.headline!;
  const parts: string[] = [];
  if (h.outside_headline_text) parts.push(h.outside_headline_text);
  if (s.state !== "READY" && s.state_text) parts.push(s.state_text);
  if (h.not_evaluable_findings > 0) parts.push(`${plural(h.not_evaluable_findings, "finding is", "findings are")} NOT_EVALUABLE`);
  if (h.unknown_findings > 0) parts.push(`${plural(h.unknown_findings, "finding is", "findings are")} UNKNOWN`);
  if (h.became_undecided_findings > 0) {
    parts.push(`${plural(h.became_undecided_findings, "open finding", "open findings")} became undecided (were violations, now NOT_EVALUABLE or UNKNOWN)`);
  }
  if (staleCount > 0) {
    const t = s.staleness_threshold;
    const limit = t ? `${t.hours !== null ? `${t.hours} h` : `${t.seconds} s`}${t.interim ? " (interim value set by the Product Owner, not the bank's)" : ""}` : "the staleness threshold";
    parts.push(`${plural(staleCount, "policy is", "policies are")} STALE (snapshot older than ${limit}, last run failed, or not on the active version)`);
  }
  if (h.incomplete_policies > 0) parts.push(`${plural(h.incomplete_policies, "policy is", "policies are")} INCOMPLETE (collection incomplete)`);
  if (h.not_evaluated_policies > 0) parts.push(`${plural(h.not_evaluated_policies, "policy is", "policies are")} not evaluated`);
  if (h.older_version_policies > 0) parts.push(`${plural(h.older_version_policies, "policy is", "policies are")} still on an older matrix version`);
  if (h.resolved_by_version_change_last_7_days > 0) {
    parts.push(`${plural(h.resolved_by_version_change_last_7_days, "finding", "findings")} resolved by a version change in the last ${plural(s.resolved_window_days ?? 7, "day", "days")}`);
  }
  return parts;
}

/**
 * The zone matrix row (contract 7.2, ZM-26, ZM-35): one row, never split. Silent when there is no active version, and
 * when everything is evaluated, current, complete and clean with nothing resolved by a version change; otherwise the
 * server's headline sentence ("at least N" unless every covered policy is CURRENT and COMPLETE) plus what is undecided.
 * Severity is an engineering default awaiting the Product Owner: critical when a critical rule violates, serious when
 * rules violate (or a version change resolved findings), UNKNOWN when nothing is proven but something is undecided.
 */
function zoneMatrixRows(s: ZoneMatrixAttentionSummary): AttentionRow[] {
  const h = s.headline;
  if (s.state === "NO_ACTIVE_VERSION" || !h) return [];
  const spec = RULES["zone-matrix-violations"];
  const staleCount = Math.max(h.stale_policies, s.policies.filter((p) => p.staleness_verdict !== "CURRENT").length);
  const undecided = h.not_evaluable_findings + h.unknown_findings + h.became_undecided_findings + h.outside_headline_ordered_layer
    + staleCount + h.incomplete_policies + h.not_evaluated_policies + h.older_version_policies;
  const proven = h.distinct_violating_rules > 0;
  const resolved = h.resolved_by_version_change_last_7_days > 0;
  if (!proven && !resolved && undecided === 0 && h.exact) return [];
  const severity: AttentionSeverity = h.critical_rules > 0 ? "critical" : proven || resolved ? "serious" : "unknown";
  // The server's text decides "at least N"; a "0" it would print for a count that is not exact is never shown.
  const what = !h.exact && /^\s*0\b/.test(h.text) ? "no proven violations in evaluated rules" : h.text;
  const detail = zoneMatrixDetail(s, staleCount);
  const at = oldest(s.policies.map((p) => p.collected_at));
  return [{ key: "zone-matrix-violations", module: spec.module, severity, rank: spec.rank, what, names: [], more: 0, count: h.distinct_violating_rules,
    detail: detail.length ? detail.join("; ") : null, at, atKind: "age", atLabel: at ? "oldest policy snapshot" : "policy snapshot age",
    href: spec.href, linkLabel: spec.linkLabel }];
}

/**
 * The open failover incident row (design note rule 17): one row, the count of listed incidents; critical when any of them has an
 * unresolved send that blocks every failover in the estate, otherwise serious. Names are the masked unit names the server sent;
 * "since" is the oldest `openedAt`. No incident, no row.
 */
function incidentRows(incidents: readonly IncidentAttention[]): AttentionRow[] {
  if (incidents.length === 0) return [];
  const blocking = incidents.filter((i) => i.blocksEstate);
  const ordered = [...blocking, ...incidents.filter((i) => !i.blocksEstate)];
  const named = ordered.flatMap((i) => (i.name ? [{ name: i.name }] : []));
  const unnamed = ordered.length - named.length;
  const blocks = blocking.length > 0 ? `; ${blocking.length} ${blocking.length === 1 ? "blocks" : "block"} every failover in the estate` : "";
  const r = row("failover-incident-open", named, `${plural(incidents.length, "failover incident", "failover incidents")} open${blocks}`,
    oldest(incidents.map((i) => i.openedAt)), "oldest opened",
    { count: incidents.length, detail: unnamed > 0 ? `${plural(unnamed, "incident has", "incidents have")} no unit name in the answer` : null });
  return [{ ...r, severity: blocking.length > 0 ? "critical" : "serious" }];
}

const SCHEDULE_SCOPE = "Counts rules whose stored schedule was evaluated and has ended; Cisco ASA and FortiGate rules whose schedule is not evaluated are not in this count";

const SCHEDULE_EXPIRING_SCOPE = "Counts rules whose stored schedule was evaluated and ends within the expiring horizon, not rules whose schedule has already ended; Cisco ASA and FortiGate rules whose schedule is not evaluated are not in this count";

/** The ended-schedule row (design note rule 18): the server's `expiredDetailTotals.ended`, "as of" its oldest analysis instant; none ended, no row. */
function endedScheduleRows(s: EndedScheduleAttention): AttentionRow[] {
  if (s.ended === null || s.ended === 0) return [];
  const asOf = s.asOf && time(s.asOf) !== null ? s.asOf : null;
  return [row("policy-schedule-ended", [], `${plural(s.ended, "rule has", "rules have")} a schedule that has ended (as of ${asOf ? formatStamp(asOf) : "UNKNOWN"})`,
    asOf, "analysed", { count: s.ended, detail: SCHEDULE_SCOPE })];
}

/**
 * The expiring-schedule row (design note rule 27): the server's `expiredDetailTotals.expiring`, rules whose stored schedule ends
 * within the horizon the analysis ran with. The horizon is the installation's setting as the server sent it, never a constant here;
 * without it (or with 0) the row says "the stored expiring horizon". "As of" is the server's own instant. None, or not claimed: no row.
 */
function expiringScheduleRows(s: EndedScheduleAttention): AttentionRow[] {
  if (s.expiring === null || s.expiring === 0) return [];
  const asOf = s.asOf && time(s.asOf) !== null ? s.asOf : null;
  const within = s.horizonDays !== null && s.horizonDays > 0 ? `the next ${plural(s.horizonDays, "day", "days")}` : "the stored expiring horizon";
  return [row("policy-schedule-expiring", [], `${plural(s.expiring, "rule has", "rules have")} a schedule that ends within ${within} (as of ${asOf ? formatStamp(asOf) : "UNKNOWN"})`,
    asOf, "analysed", { count: s.expiring, detail: SCHEDULE_EXPIRING_SCOPE })];
}

/**
 * The gateway coverage row (design note rule 19): one row, never split by vendor, counting the enrolled Cisco ASA / FortiGate
 * gateways that are not in the stored policy counts (no stored configuration yet, or one that could not be read). Counts only: no
 * name, so the row is the same for a masked session. No "since": the answer carries no stamp for the coverage. None missing: no row.
 */
function gatewayCoverageRows(c: Extract<GatewayCoverage, { state: "read" }>): AttentionRow[] {
  const m = missingGateways(coverageAsSummaryBlock(c));
  if (m.total === 0) return [];
  const r = row("policy-gateway-coverage", [], `${m.total} enrolled Cisco ASA / FortiGate ${m.total === 1 ? "gateway is" : "gateways are"} not in the policy counts: ${missingGatewayReasons(m)}.`,
    null, "—", { count: m.total, detail: "Their policy is UNKNOWN, not 'no findings'." });
  return [r];
}

/**
 * The open log findings row (design note rule 20): one row counting the devices whose Devices-list chip is FINDINGS with severity
 * CRITICAL, and those with ATTENTION; Act now when a CRITICAL exists, else Review (engineering default awaiting the Product Owner).
 * Names are the hostnames the server sent in the overview's device list, joined on the chip's `device_id` (a device the list does not
 * carry is counted, not named, and never shown by id). "at least N" when the chips answer was truncated. No "since": the answer
 * carries no evidence time. Nothing open, or log detection off / in shadow: no row.
 */
function logFindingsRows(s: LogFindingsAttention, estate: readonly EstateDevice[] | null): AttentionRow[] {
  const c = s.criticalDeviceIds.length, a = s.attentionDeviceIds.length;
  if (s.gate !== "live" || c + a === 0) return [];
  const hostnameOf = new Map<string, string>();
  for (const d of estate ?? []) if (d && typeof d.device_id === "string" && d.hostname?.trim()) hostnameOf.set(d.device_id, d.hostname.trim());
  const ordered = [...s.criticalDeviceIds, ...s.attentionDeviceIds];
  const named = [...new Set(ordered.flatMap((id) => (hostnameOf.has(id) ? [hostnameOf.get(id)!] : [])))];
  const unnamed = ordered.length - ordered.filter((id) => hostnameOf.has(id)).length;
  const n = (v: number) => (s.truncated ? `at least ${v}` : `${v}`);
  const window = s.windowDays === null ? "" : ` (${s.windowDays === 1 ? "last day" : `last ${s.windowDays} days`})`;
  const lead = c > 0 ? c : a;
  const subject = `${n(lead)} ${lead === 1 ? "device has" : "devices have"} an open ${c > 0 ? "CRITICAL" : "ATTENTION"} log finding`;
  const what = `${s.truncated ? subject.charAt(0).toUpperCase() + subject.slice(1) : subject}${c > 0 && a > 0 ? `, ${n(a)} an open ATTENTION finding` : ""}${window}`;
  const detail = ["Counts devices, not findings or clusters; a device is counted once, under the severity its chip in the Devices list shows",
    ...(s.truncated ? ["the findings read reached its limit, so per-device counts are partial and more devices may have open findings"] : []),
    ...(s.unknownDevices > 0 ? [`${plural(s.unknownDevices, "device has", "devices have")} an UNKNOWN log state (not counted above)${logCoverageRows(s, estate).length > 0 ? " (see the log coverage row)" : ""}`] : []),
    ...(unnamed > 0 ? [`${plural(unnamed, "device is", "devices are")} not in the overview's device list, so ${unnamed === 1 ? "it has" : "they have"} no name here`] : []),
  ].join("; ");
  const r = row("log-findings-open", [], what, null, "—",
    { count: c + a, names: named.slice(0, MAX_NAMES), more: Math.max(0, named.length - MAX_NAMES), detail });
  return [{ ...r, severity: c > 0 ? "critical" : "serious", href: q({ screen: "inventory", log: c > 0 ? "critical" : "attention" }) }];
}

/**
 * The log coverage row (design note rule 25; design 7.4: a device with incomplete coverage is never shown green): one Review row
 * counting the devices whose Devices-list chip is UNKNOWN, so a fleet whose log collections fail does not read as a quiet fleet.
 * Same gate and read as rule 20 (live only; shadow and off give no row), no threshold: one device is enough. Counts devices, not
 * windows. Names are the hostnames the server sent in the overview's device list (a device the list lacks is counted, not named,
 * never shown by id); "at least N" when the chips answer was truncated. No "since": the answer carries no evidence time.
 */
function logCoverageRows(s: LogFindingsAttention, estate: readonly EstateDevice[] | null, refusedRowPresent = false): AttentionRow[] {
  const ids = s.unknownDeviceIds;
  if (s.gate !== "live" || ids.length === 0) return [];
  const hostnameOf = new Map<string, string>();
  for (const d of estate ?? []) if (d && typeof d.device_id === "string" && d.hostname?.trim()) hostnameOf.set(d.device_id, d.hostname.trim());
  const named = [...new Set(ids.flatMap((id) => (hostnameOf.has(id) ? [hostnameOf.get(id)!] : [])))];
  const unnamed = ids.length - ids.filter((id) => hostnameOf.has(id)).length;
  const count = ids.length;
  const subject = `${s.truncated ? "At least " : ""}${count} ${count === 1 ? "device has" : "devices have"} UNKNOWN log coverage`;
  const what = `${subject}: their log windows were not collected, have a gap or could not be read, so no finding there is not proof of a quiet device`;
  const detail = ["Counts devices, not windows; a device is counted once",
    "UNKNOWN means the device's log coverage is not proven (a window was not collected, has a gap or could not be read), never 'no findings'",
    `the cause is on the device's Log findings panel and, for an administrator, under Administration > Log detection pipeline${refusedRowPresent ? " (see the log collection row)" : ""}`,
    ...(s.truncated ? ["the findings read reached its limit, so more devices may have UNKNOWN coverage"] : []),
    ...(unnamed > 0 ? [`${plural(unnamed, "device is", "devices are")} not in the overview's device list, so ${unnamed === 1 ? "it has" : "they have"} no name here`] : []),
  ].join("; ");
  return [row("log-coverage-unknown", [], what, null, "—", { count, names: named.slice(0, MAX_NAMES), more: Math.max(0, named.length - MAX_NAMES), detail })];
}

/** The indexer is "stuck" when chunks wait and nothing was indexed for this many of the server's own pass lengths (engineering default; the minutes come from the answer, none are fixed here). */
export const STUCK_PASS_MULTIPLIER = 12;

/** "5 minutes", "about 3 hours", "about 2 days": the age of the newest indexed chunk in words. */
function ageWords(minutes: number): string {
  if (minutes < 90) return plural(Math.round(minutes), "minute");
  if (minutes < 48 * 60) return `about ${plural(Math.round(minutes / 60), "hour")}`;
  return `about ${plural(Math.round(minutes / 1440), "day")}`;
}

/** Where the row sends the reader: the pipeline panel for a session that can open Administration, else the Devices list. */
function logPipelineTarget(canReadAdministration: boolean | undefined): { href: string; linkLabel: string } {
  return canReadAdministration ? { href: LOG_PIPELINE_ADMIN_HREF, linkLabel: LOG_PIPELINE_ADMIN_LABEL } : { href: q({ screen: "inventory" }), linkLabel: "Open Devices" };
}

/** Whether the indexer looks stuck: chunks wait and the newest indexed chunk is older than {@link STUCK_PASS_MULTIPLIER} passes. Never true without an age. */
export function logPipelineStuck(s: LogPipelineAttention): boolean {
  return s.pending > 0 && s.newestIndexedAgeMinutes !== null && s.passMinutes !== null && s.newestIndexedAgeMinutes > STUCK_PASS_MULTIPLIER * s.passMinutes;
}

/**
 * The log detection pipeline row (design note rule 21): one Review row when chunks sit in a fault status (their device-days are
 * not evaluated) and/or the indexer looks stuck. Shown in shadow too (said in the row); no row while detection is off, with no
 * chunks stored, or with nothing wrong. Counts say "chunks", never devices; the row never says the pipeline is fine.
 */
function logPipelineRows(s: LogPipelineAttention, canReadAdministration: boolean | undefined): AttentionRow[] {
  const stuck = logPipelineStuck(s);
  if (!s.enabled || s.state === "NO_CHUNKS" || (s.faultChunks === 0 && !stuck)) return [];
  const clauses: string[] = [];
  if (s.faultChunks > 0) {
    clauses.push(`${plural(s.faultChunks, "log chunk", "log chunks")} could not be read, so ${s.faultChunks === 1 ? "its device-day is" : "their device-days are"} not evaluated (statuses: ${s.faultStatuses.map((f) => `${f.status} ${f.chunks}`).join(", ")})`);
  }
  if (stuck) clauses.push(`the log detection indexer looks stuck: ${plural(s.pending, "chunk is", "chunks are")} waiting and the newest indexed chunk was indexed ${ageWords(s.newestIndexedAgeMinutes!)} ago`);
  const joined = clauses.join("; ");
  const what = `${joined.charAt(0).toUpperCase()}${joined.slice(1)}${s.shadow ? " (log detection is in shadow)" : ""}`;
  const detail = ["Counts chunks, not devices",
    ...(stuck ? [`stuck means chunks are waiting and nothing was indexed for more than ${STUCK_PASS_MULTIPLIER} times the ${s.passMinutes}-minute pass the server reports`] : []),
    ...(s.nonFaultChunks > 0 ? [`${plural(s.nonFaultChunks, "chunk")} with the status UNSUPPORTED, PRUNED or NOT_APPLICABLE ${s.nonFaultChunks === 1 ? "is" : "are"} not counted above (the source is not analysed in this phase, the chunk is gone, or the device has no such log)`] : []),
    ...(canReadAdministration ? [] : ["the per-status table is under Administration, which this session cannot open"]),
  ].join("; ");
  const r = row("log-pipeline-blind", [], what, stuck ? s.newestIndexedAt : null, s.newestIndexedAt && stuck ? "newest chunk indexed" : "—", { count: s.faultChunks + (stuck ? s.pending : 0), detail });
  return [{ ...r, ...logPipelineTarget(canReadAdministration) }];
}

/**
 * The log collection refused row (design note rule 26; design 7.4: coverage is shown, never hidden): one Review row when the
 * pipeline answer's collection section counts runs of the last days that were refused for lack of artefact space. Same read as
 * rule 21 and no other; shown in every pipeline state (OFF, shadow, live: collection does not depend on the detection switch).
 * Counts runs, never devices (the answer's per-device count includes other reasons); names the source keys the server sent.
 * No row when the section is absent or unreadable (never a zero); no "since": the count carries no evidence time.
 */
export function logCollectionRefusedRows(s: LogPipelineAttention, canReadAdministration: boolean | undefined): AttentionRow[] {
  const c = s.collection;
  if (c === null || c.lowSpaceRuns <= 0) return [];
  const window = c.windowDays === 1 ? "last day" : `last ${c.windowDays} days`;
  const sources = c.lowSpaceSources.length > 0 ? ` (sources: ${c.lowSpaceSources.join(", ")})` : "";
  const what = `Log collection was refused for lack of space on the artefact volume in ${plural(c.lowSpaceRuns, "run")} of the ${window}${sources}`;
  const detail = ["Counts runs (one run is one source on one device in one job), not devices",
    "the devices' log windows in those runs were not collected, so no finding there is not proof of a quiet device",
    "free space on the artefact volume (the collectors refuse to write below their free-space guard, 15 % free by default) and the next collection runs fill the gap; old windows stay UNKNOWN",
    "collection runs whether or not log detection is on",
    ...(canReadAdministration ? [] : ["the collection table is under Administration, which this session cannot open"]),
  ].join("; ");
  const r = row("log-collection-refused", [], what, null, "—", { count: c.lowSpaceRuns, detail });
  return [{ ...r, ...logPipelineTarget(canReadAdministration) }];
}

/**
 * The script runs rows (design note rule 22): up to two Review rows, the runner first. The runner row needs the runner flag false
 * and at least one enabled scheduled script (nothing is expected to start otherwise); the failure row lists enabled scripts whose
 * latest FINISHED run failed or timed out, with the age of the oldest of those runs. Neither says anything works or is fine.
 */
function scriptRunsRows(s: ScriptRunsAttention): AttentionRow[] {
  const rows: AttentionRow[] = [];
  if (!s.runnerAvailable && s.scheduledEnabled > 0) {
    const r = row("script-runs-runner", [], `The script runner is not available; ${plural(s.scheduledEnabled, "enabled scheduled script", "enabled scheduled scripts")} will not run`, null, "—",
      { count: s.scheduledEnabled, detail: "counts enabled scripts that have a schedule; the script list reports the runner as not available, and that answer carries no time" });
    rows.push({ ...r, order: 0 });
  }
  if (s.failed.length > 0) {
    const labels = s.failed.map((f) => `${f.name} (${f.outcome})`);
    const first = oldest(s.failed.map((f) => f.at))!;
    const last = newest(s.failed.map((f) => f.at))!;
    const r = row("script-runs", [], `${plural(s.failed.length, "enabled script")} ${s.failed.length === 1 ? "failed its" : "failed their"} latest run`, first, "oldest failed run finished",
      { count: s.failed.length, names: labels.slice(0, MAX_NAMES), more: Math.max(0, labels.length - MAX_NAMES),
        detail: `counts enabled scripts, not runs; only the latest finished run of each script is read, so a script that ran again since is judged by that run; oldest of these runs finished ${formatStamp(first)}, newest ${formatStamp(last)}` });
    rows.push({ ...r, order: 1 });
  }
  return rows;
}

/** "at least 3" while the answer did not list every source (its cap), else "3". */
const atLeast = (n: number, partial: boolean): string => (partial ? `at least ${n}` : `${n}`);

/** What the server did not say although the status was read: the reasons the feed state is not fully known. */
function eventFeedUnknowns(s: EventFeedAttention): string[] {
  return [
    ...(s.statusReadable ? [] : ["the server could not read the enrolled event sources"]),
    ...(s.receiverKnown ? [] : ["the server did not report the receiver"]),
    ...(s.unknownSources > 0 ? [`${plural(s.unknownSources, "enrolled event source has", "enrolled event sources have")} UNKNOWN liveness`] : []),
  ];
}

/**
 * The event feed row (design note rule 23): one Review row when the receiver is configured but not listening (or reports a bind or
 * dedupe-key problem) and/or an enrolled source is DISCONNECTED, HEARTBEAT_STALE or DEGRADED. Never split by vendor, never says the
 * feed is fine, and always says that scheduled collection continues. PASSIVE_NO_HEARTBEAT sources are not faults (their liveness is
 * not measurable); the counts are counts of sources read from the answer, no number comes from a timestamp here.
 */
function eventFeedRows(s: EventFeedAttention): AttentionRow[] {
  const faulty = s.faultySources > 0;
  if (!s.receiverFault && !faulty) return [];
  const partial = s.sourcesMore > 0;
  const clauses: string[] = [];
  if (s.receiverNotListening) clauses.push(`the receiver is not listening${s.receiverProblem ? ` (${s.receiverProblem})` : ""}`);
  else if (s.receiverProblem) clauses.push(`the receiver reports ${s.receiverProblem}`);
  if (faulty) clauses.push(`${atLeast(s.faultySources, partial)} of ${atLeast(s.totalSources, partial)} enrolled event sources not delivering (disconnected, stale or degraded)`);
  const joined = clauses.join("; ");
  const what = `Event feed: ${joined}. Policy collection continues on its schedule (6-hourly policy, daily configuration)`;
  const detail = ["Counts enrolled event sources, not devices; the liveness words come from the server and no number is derived from a time here",
    ...(partial ? ["the status lists only part of the sources, so the counts are at least these numbers"] : []),
    ...(s.notMeasurable > 0 ? [`${plural(s.notMeasurable, "source has", "sources have")} liveness not measurable (PASSIVE_NO_HEARTBEAT), not counted as faults`] : []),
  ].join("; ");
  return [row("event-feed-dead", [], what, s.generatedAt, "status read", { count: (s.receiverFault ? 1 : 0) + s.faultySources, detail })];
}

function unknownRow(source: SourceKey, what?: string): AttentionRow {
  const s = UNKNOWN_SOURCE[source];
  return { key: `unknown-${source}`, module: s.module, severity: "unknown", rank: s.rank, what: what ?? s.what, names: [], more: 0, count: 0, detail: s.detail,
    at: null, atKind: "age", atLabel: "—", href: s.href, linkLabel: s.linkLabel };
}

/** Severity, then the rule's rank, then affected count (most first), then newest evidence first. */
export function compareRows(a: AttentionRow, b: AttentionRow): number {
  return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.rank - b.rank || (a.order ?? 0) - (b.order ?? 0) || b.count - a.count
    || (time(b.at) ?? -Infinity) - (time(a.at) ?? -Infinity);
}

function specOfRow(r: AttentionRow): RuleSpec {
  return r.key.startsWith("unknown-")
    ? UNKNOWN_SOURCE[r.key.slice("unknown-".length) as SourceKey]
    : RULES[(r.key.startsWith("unevaluated-") ? r.key.slice("unevaluated-".length) : r.key) as RuleKey];
}

/**
 * Whether a row's target module is entitled for this session.
 * When `entitledModules` is defined (all live sessions through `AuthGate`), filters strictly by `entitled_modules`.
 * Falls back to legacy plane check only when `entitledModules` is omitted in older unit tests.
 */
export function rowAllowed(
  r: AttentionRow,
  permissions: readonly string[] | undefined,
  entitledModules?: readonly string[] | undefined,
): boolean {
  const spec = specOfRow(r);
  const mod = r.module ?? spec.module;
  if (entitledModules !== undefined) {
    return parseEntitledModules(entitledModules).includes(mod);
  }
  return !spec.plane || planeGranted(permissions, spec.plane);
}

/**
 * Whether a cross-module attention source should be fetched for this session:
 * checks `entitled_modules` when defined so unentitled module reads are never issued (avoiding 403 refusals).
 */
export function sourceWanted(
  source: "failover" | "compliance" | "lifecycle" | "changes" | "zonematrix" | "incidents" | "schedules" | "logfindings" | "logpipeline" | "scriptruns" | "eventfeed",
  permissions: readonly string[] | undefined,
  entitledModules?: readonly string[] | undefined,
  canReadAdministration?: boolean,
): boolean {
  if (entitledModules !== undefined) {
    const entitled = parseEntitledModules(entitledModules);
    if (source === "failover" || source === "incidents") return entitled.includes("operations");
    if (source === "changes" || source === "zonematrix" || source === "schedules") return entitled.includes("policy");
    // The log chips are read from Operations (`SYSTEM_LOG_READ`) and the row links to the Devices list (Inventory): both are needed.
    if (source === "logfindings") return entitled.includes("operations") && entitled.includes("inventory");
    // The pipeline read is Operations (`SYSTEM_LOG_READ`); the row opens the Administration panel (an administrator) or the Devices
    // list (Inventory), so a session that can follow neither link is not asked.
    // The script list read is Operations (`script_read`) and the row opens an Operations screen: Operations alone is enough.
    if (source === "scriptruns") return entitled.includes("operations");
    // The event trigger status read is Operations (`SYSTEM_LOG_READ`) and the row opens an Operations screen: Operations alone is enough.
    if (source === "eventfeed") return entitled.includes("operations");
    if (source === "logpipeline") return entitled.includes("operations") && (canReadAdministration === true || entitled.includes("inventory"));
    return entitled.includes("inventory");
  }
  if (source === "failover" || source === "incidents" || source === "scriptruns" || source === "eventfeed") return true;
  // The Devices list shows the log chips for the Devices plane with the PacketAnalysis plane (`InventoryScreen`); Home follows it.
  if (source === "logfindings") return planeGranted(permissions, PLANE_DEVICES) && planeGranted(permissions, "PacketAnalysis");
  if (source === "logpipeline") return canReadAdministration === true || (planeGranted(permissions, PLANE_DEVICES) && planeGranted(permissions, "PacketAnalysis"));
  if (source === "compliance") return planeGranted(permissions, PLANE_COMPLIANCE);
  return planeGranted(permissions, source === "changes" || source === "zonematrix" || source === "schedules" ? PLANE_POLICY : PLANE_DEVICES);
}

/** The cross-module attention list: every rule over the reads given, filtered to the session's entitled modules, most severe first. */
export function buildAttention(
  x: AttentionInputs,
  permissions: readonly string[] | undefined,
  entitledModules?: readonly string[] | undefined,
): AttentionResult {
  const now = x.now.getTime();
  const t = x.thresholds ?? DEFAULT_ATTENTION_THRESHOLDS;
  const rows: AttentionRow[] = [...overviewRows(x.overview, x.controls, now, t)];
  // A part of the overview the server could not build is UNKNOWN, not an empty result (the rules above skipped it).
  const unreadable = unreadableOverviewParts(x.overview);
  if (unreadable.length > 0) rows.push(unknownRow("overview", `The overview's ${unreadable.join(" and ")} could not be read`));
  const pausedNote = pausedAgeNote(x.overview, now, t);
  const sources: SourceStatus[] = [{ key: "overview", label: "Overview", state: unreadable.length > 0 ? "failed" : "ok", ...(pausedNote ? { note: pausedNote } : {}) }];

  const wantCompliance = sourceWanted("compliance", permissions, entitledModules);
  const compliance: SourceRead<unknown>["state"] = !wantCompliance
    ? "skipped"
    : x.overview.estate?.compliance_state === "OK"
      ? "ok"
      : x.overview.estate
        ? "failed"
        : "skipped";
  if (compliance === "failed") rows.push(unknownRow("compliance"));
  sources.push({ key: "compliance", label: "Compliance", state: compliance });

  const estate = estateDevices(x.overview);
  const enrolled = estate ? new Set(estate.flatMap((d) => (d ? [d.device_id] : []))) : null;
  const reads: Array<[Exclude<SourceKey, "overview" | "compliance" | "zonematrix" | "incidents" | "schedules" | "logfindings" | "logpipeline" | "scriptruns" | "eventfeed">, SourceRead<never>["state"], () => AttentionRow[]]> = [
    ["failover", x.failover.state, () => (x.failover.state === "ok" ? failoverRows(x.failover.value) : [])],
    ["lifecycle", x.lifecycle.state, () => (x.lifecycle.state === "ok" ? lifecycleRows(x.lifecycle.value, enrolled, t) : [])],
    ["changes", x.changes.state, () => (x.changes.state === "ok" ? changeRows(x.changes.value, t) : [])],
  ];
  for (const [key, state, build] of reads) {
    sources.push({ key, label: UNKNOWN_SOURCE[key].label, state });
    if (state === "ok") rows.push(...build());
    else if (state === "failed") rows.push(unknownRow(key));
  }
  if (x.zoneMatrix) {
    const read = x.zoneMatrix;
    let state: SourceRead<unknown>["state"] = read.state;
    if (read.state === "ok") {
      const summary = parseZoneMatrixAttention(read.value);
      if (!summary) {
        // A body without its headline or counts is unreadable, not "nothing to report".
        state = "failed";
        rows.push(unknownRow("zonematrix"));
      } else rows.push(...guarded(["zone-matrix-violations"], () => zoneMatrixRows(summary)));
    } else if (read.state === "failed") rows.push(unknownRow("zonematrix"));
    sources.push({ key: "zonematrix", label: UNKNOWN_SOURCE.zonematrix.label, state });
  }
  if (x.incidents) {
    const read = x.incidents;
    let state: SourceRead<unknown>["state"] = read.state;
    if (read.state === "ok") {
      const incidents = parseIncidentsAttention(read.value);
      if (!incidents) {
        // A body that is not a list of incidents (or an incident that does not say whether it blocks) is unreadable, not "none open".
        state = "failed";
        rows.push(unknownRow("incidents"));
      } else rows.push(...guarded(["failover-incident-open"], () => incidentRows(incidents)));
    } else if (read.state === "failed") rows.push(unknownRow("incidents"));
    sources.push({ key: "incidents", label: UNKNOWN_SOURCE.incidents.label, state });
  }
  if (x.schedules) {
    const read = x.schedules;
    let state: SourceRead<unknown>["state"] = read.state;
    const notes: string[] = [];
    if (read.state === "ok") {
      const schedules = parseEndedSchedules(read.value);
      if (!schedules) {
        state = "failed";
        rows.push(unknownRow("schedules"));
      } else {
        // A summary without the split is not a zero: no row, and the status line says the split is not available.
        if (schedules.ended === null) notes.push("the schedule split is not available, so rules whose schedule has ended are not counted");
        else if (schedules.expiring === null) notes.push("the schedule split carries no count of rules ending soon, so rules whose schedule ends within the expiring horizon are not counted");
        rows.push(...guarded(["policy-schedule-ended"], () => endedScheduleRows(schedules)));
        rows.push(...guarded(["policy-schedule-expiring"], () => expiringScheduleRows(schedules)));
        // The same body's gateway coverage (rule 19): absent or malformed is not a zero and not a row, only a status note.
        const coverage = parseGatewayCoverage(read.value);
        if (coverage.state === "read") rows.push(...guarded(["policy-gateway-coverage"], () => gatewayCoverageRows(coverage)));
        else notes.push("the gateway coverage is not available, so gateways missing from the policy counts are not counted");
      }
    } else if (read.state === "failed") rows.push(unknownRow("schedules"));
    sources.push({ key: "schedules", label: UNKNOWN_SOURCE.schedules.label, state, ...(notes.length > 0 ? { note: notes.join("; ") } : {}) });
  }
  // Rule 25 points at rule 26 only when rule 26 is present for the same answer (the pipeline answer rule 21 reads).
  let refusedRowPresent = false;
  if (x.logPipeline?.state === "ok") {
    const pipe = parseLogPipelineAttention(x.logPipeline.value);
    refusedRowPresent = pipe !== null && logCollectionRefusedRows(pipe, x.canReadAdministration).length > 0;
  }
  if (x.logFindings) {
    const read = x.logFindings;
    let state: SourceRead<unknown>["state"] = read.state;
    let note: string | undefined;
    if (read.state === "ok") {
      const logs = parseLogFindingsAttention(read.value);
      if (!logs) {
        // A body that is not a chips answer is unreadable, not "nothing open".
        state = "failed";
        rows.push(unknownRow("logfindings"));
      } else if (logs.gate === "off") note = "log detection is off, so open log findings are not counted";
      else if (logs.gate === "shadow") note = "log findings are in shadow, so open log findings are not counted";
      else {
        rows.push(...guarded(["log-findings-open"], () => logFindingsRows(logs, estate)));
        rows.push(...guarded(["log-coverage-unknown"], () => logCoverageRows(logs, estate, refusedRowPresent)));
        if (logs.truncated) note = "the open log findings read reached its limit, so devices with open findings may be missing";
      }
    } else if (read.state === "failed") rows.push(unknownRow("logfindings"));
    sources.push({ key: "logfindings", label: UNKNOWN_SOURCE.logfindings.label, state, ...(note ? { note } : {}) });
  }
  if (x.logPipeline) {
    const read = x.logPipeline;
    let state: SourceRead<unknown>["state"] = read.state;
    let note: string | undefined;
    const target = logPipelineTarget(x.canReadAdministration);
    if (read.state === "ok") {
      const pipe = parseLogPipelineAttention(read.value);
      if (!pipe) {
        // A body that is not a pipeline answer (state UNKNOWN, a missing field, a word outside the closed lists) is unreadable, not "nothing wrong".
        state = "failed";
        rows.push({ ...unknownRow("logpipeline"), ...target });
      } else if (!pipe.enabled) {
        note = "log detection is off, so the log detection indexer is not checked";
        rows.push(...guarded(["log-collection-refused"], () => logCollectionRefusedRows(pipe, x.canReadAdministration)));
      } else {
        rows.push(...guarded(["log-collection-refused"], () => logCollectionRefusedRows(pipe, x.canReadAdministration)));
        rows.push(...guarded(["log-pipeline-blind"], () => logPipelineRows(pipe, x.canReadAdministration)));
        const notes: string[] = [];
        if (pipe.pending > 0 && pipe.newestIndexedAgeMinutes === null) notes.push("no chunk is indexed yet, so whether the indexer has stopped is not known");
        if (pipe.shadow) notes.push("log detection is in shadow");
        if (notes.length > 0) note = notes.join("; ");
      }
    } else if (read.state === "failed") rows.push({ ...unknownRow("logpipeline"), ...target });
    sources.push({ key: "logpipeline", label: UNKNOWN_SOURCE.logpipeline.label, state, ...(note ? { note } : {}) });
  }
  if (x.scriptRuns) {
    const read = x.scriptRuns;
    let state: SourceRead<unknown>["state"] = read.state;
    let note: string | undefined;
    if (read.state === "ok") {
      const runs = parseScriptRunsAttention(read.value);
      if (!runs) {
        // A body that is not a script list answer (a missing field, an outcome word outside the closed list) is unreadable, not "no failures".
        state = "failed";
        rows.push(unknownRow("scriptruns"));
      } else {
        rows.push(...guarded(["script-runs-runner", "script-runs"], () => scriptRunsRows(runs)));
        const notes: string[] = [];
        if (!runs.runnerAvailable && runs.scheduledEnabled === 0) notes.push("the script runner is not available, but no enabled script has a schedule");
        if (runs.enabledNoFinishedRun > 0) notes.push(`${plural(runs.enabledNoFinishedRun, "enabled script has", "enabled scripts have")} no finished run yet`);
        if (runs.disabled > 0) notes.push(`${plural(runs.disabled, "disabled script is", "disabled scripts are")} not counted`);
        if (notes.length > 0) note = notes.join("; ");
      }
    } else if (read.state === "failed") rows.push(unknownRow("scriptruns"));
    sources.push({ key: "scriptruns", label: UNKNOWN_SOURCE.scriptruns.label, state, ...(note ? { note } : {}) });
  }
  if (x.eventFeed) {
    const read = x.eventFeed;
    let state: SourceRead<unknown>["state"] = read.state;
    let note: string | undefined;
    if (read.state === "ok") {
      const feed = parseEventFeedAttention(read.value);
      if (!feed) {
        // A body that is not a status answer (a missing field, a word outside the closed lists) is unreadable, not "nothing wrong".
        state = "failed";
        rows.push(unknownRow("eventfeed"));
      } else {
        const feedRows = guarded(["event-feed-dead"], () => eventFeedRows(feed));
        rows.push(...feedRows);
        const unknowns = eventFeedUnknowns(feed);
        const notes: string[] = [];
        if (feedRows.length === 0 && unknowns.length > 0) {
          // Nothing proven wrong, but part of the feed could not be read: UNKNOWN, never "all well".
          state = "failed";
          rows.push(unknownRow("eventfeed", `The event feed state could not be fully read: ${unknowns.join("; ")}`));
        } else notes.push(...unknowns);
        if (!feed.inUse && unknowns.length === 0) notes.push("no event receiver is configured and no source is enrolled, so the event feed is not checked");
        if (feed.notMeasurable > 0) notes.push(`${plural(feed.notMeasurable, "enrolled event source")} ${feed.notMeasurable === 1 ? "has" : "have"} liveness not measurable (PASSIVE_NO_HEARTBEAT), not counted as faults`);
        if (feed.sourcesMore > 0 && feed.faultySources === 0) notes.push("the status lists only part of the sources, so sources that are not delivering may be missing");
        if (notes.length > 0) note = notes.join("; ");
      }
    } else if (read.state === "failed") rows.push(unknownRow("eventfeed"));
    sources.push({ key: "eventfeed", label: UNKNOWN_SOURCE.eventfeed.label, state, ...(note ? { note } : {}) });
  }
  return { rows: rows.filter((r) => rowAllowed(r, permissions, entitledModules)).sort(compareRows), sources, evaluatedAt: x.now.toISOString() };
}

/** The rows shown before "Show all": the first {@link VISIBLE_ROWS}, plus every UNKNOWN row after them. */
export function visibleRows(rows: readonly AttentionRow[], expanded: boolean): readonly AttentionRow[] {
  if (expanded || rows.length <= VISIBLE_ROWS) return rows;
  return rows.filter((r, i) => i < VISIBLE_ROWS || r.severity === "unknown");
}

/** "2 Act now · 5 Review · 1 UNKNOWN · 3 Watch" parts, zero counts left out. */
export function severityCounts(rows: readonly AttentionRow[]): Array<{ severity: AttentionSeverity; count: number }> {
  return (Object.keys(SEVERITY_ORDER) as AttentionSeverity[])
    .map((severity) => ({ severity, count: rows.filter((r) => r.severity === severity).length }))
    .filter((c) => c.count > 0);
}
