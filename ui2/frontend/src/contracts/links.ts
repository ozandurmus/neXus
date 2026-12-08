import { isProductModuleId, type ProductModuleId } from "./modules";

export {
  parseTraceTuple,
  traceTupleHref,
  type TraceTuple,
  type TraceTupleInput,
  type TraceTupleProtocol,
} from "./traceTupleLink";

/**
 * Unified route and deep-link schema v1 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 6).
 *
 * Opaque identifier law (section 6.1): cross-module URLs carry opaque record IDs only
 * (never raw hostnames, customer names, management/HA IPs, serial numbers, rule names, or usernames).
 *
 * Anti-confused-deputy law (section 6.2): deep links are untrusted navigation pointers;
 * `from` is presentation-only and validated against `ProductModuleId`; `correlation_id` is UUID-validated.
 */
export const ROUTE_SCHEMA_VERSION = 1 as const;

export const ALLOWED_OPAQUE_ID_PARAMS = [
  "device_id",
  "device",
  "cluster_ref",
  "policy_id",
  "container_id",
  "rule_id",
  "rule",
  "job_id",
  "job",
  "artefact_id",
  "artefact",
  "control_id",
  "control",
  "segment_id",
  "segment",
  "assessment_id",
  "assessment",
  "proposal_id",
  "case_id",
  "bundle_id",
  "run_id",
  "run",
  "source_id",
  "script_id",
  "correlation_id",
] as const;

export type OpaqueIdParam = (typeof ALLOWED_OPAQUE_ID_PARAMS)[number];

export interface RouteSchemaEntry {
  readonly id: string;
  readonly owner: ProductModuleId;
  readonly canonicalPaths: readonly string[];
  readonly opaqueIdParams: readonly OpaqueIdParam[];
  readonly subViewParams: readonly string[];
  readonly legacyAddresses: readonly string[];
  readonly reserved?: boolean;
}

export const ROUTE_SCHEMA_V1: readonly RouteSchemaEntry[] = [
  {
    id: "shell-home",
    owner: "shell",
    canonicalPaths: ["/home"],
    opaqueIdParams: [],
    subViewParams: [],
    legacyAddresses: ["/", "?screen=overview"],
  },
  {
    id: "shell-reports",
    owner: "shell",
    canonicalPaths: ["/reports"],
    opaqueIdParams: ["run", "assessment_id"],
    subViewParams: ["tab", "template", "category"],
    legacyAddresses: ["?screen=reports"],
  },
  {
    id: "shell-admin",
    owner: "shell",
    canonicalPaths: [
      "/admin/registry",
      "/admin/collection",
      "/admin/access",
      "/admin/platform",
      "/admin/platform-status",
      "/admin/audit",
      "/admin/product",
    ],
    opaqueIdParams: [],
    subViewParams: ["section"],
    legacyAddresses: [
      "?screen=administration",
      "?screen=administration&tab=registry",
      "?screen=administration&tab=access",
      "?screen=administration&tab=scheduled-jobs",
      "?screen=administration&tab=platform",
      "?screen=administration&tab=platform-status",
      "?screen=administration&tab=audit",
      "?screen=administration&tab=product",
      "?screen=operations&tab=event-trigger",
      "?screen=operations&tab=platform-status",
      "?screen=operations&tab=schedules",
      "?screen=operations&tab=health&focus=platform",
      "?screen=administration&tab=system",
      "?screen=administration&tab=platform&section=system",
      "?screen=administration&tab=platform&section=scheduled-jobs",
    ],
  },
  {
    id: "inventory",
    owner: "inventory",
    canonicalPaths: [
      "/m/inventory/devices",
      "/m/inventory/devices/:device_id",
      "/m/inventory/lifecycle",
      "/m/inventory/compliance",
    ],
    opaqueIdParams: ["device_id", "device", "cluster_ref", "control"],
    subViewParams: [
      "tab",
      "config_tab",
      "view",
      "section",
      "focus",
      "framework",
      "vendor",
      "inventory_age",
      "form",
      "scope",
      "problems",
      "hotfix_level",
      "sw_version",
      "sw_major",
      "hw_model",
      "change_state",
      "cluster_diff",
      "log",
    ],
    legacyAddresses: [
      "?screen=inventory",
      "?screen=devices",
      "/devices/:id",
      "?screen=configuration",
      "?screen=inventory&view=lifecycle",
      "?screen=compliance",
      "/compliance",
    ],
  },
  {
    id: "policy",
    owner: "policy",
    canonicalPaths: [
      "/m/policy/rules",
      "/m/policy/trace",
      "/m/policy/changes",
      "/m/policy/rule-usage",
      "/m/policy/zone-matrix",
      "/m/policy/cutover",
    ],
    opaqueIdParams: ["source_id", "policy_id", "container_id", "rule", "device_id", "segment", "assessment"],
    subViewParams: ["tab", "mode", "view"],
    legacyAddresses: [
      "?screen=policy",
      "?screen=policy&tab=changes",
      "?screen=policy&tab=lookup",
      "?screen=policy&tab=offline",
      "?screen=policy&tab=offline-analysis",
      "?screen=policy&tab=installation",
      "?screen=trace",
      "?screen=path_analysis",
      "?screen=changes",
      "?screen=operations&tab=policy-install",
      "?screen=rule_usage",
      "?screen=offline_analysis",
      "?screen=zone_matrix",
      "?screen=cutover",
    ],
  },
  {
    id: "recovery",
    owner: "recovery",
    canonicalPaths: [
      "/m/recovery/fleet",
      "/m/recovery/deviations",
      "/m/recovery/retention",
      "/m/recovery/jobs",
    ],
    opaqueIdParams: ["artefact", "device_id", "job"],
    subViewParams: ["section"],
    legacyAddresses: ["?screen=backups", "/backups"],
  },
  {
    id: "operations",
    owner: "operations",
    canonicalPaths: [
      "/m/operations/ha",
      "/m/operations/jobs",
      "/m/operations/health",
      "/m/operations/automation",
      "/m/operations/diagnostics",
      "/m/operations/forensics",
    ],
    opaqueIdParams: ["cluster_ref", "device_id", "job", "script_id", "case_id", "bundle_id"],
    subViewParams: ["tab", "view", "state", "job_type", "since_hours", "q"],
    legacyAddresses: [
      "?screen=operations",
      "?job=:id",
      "?screen=administration&job=:id",
      "?screen=administration&tab=job-logs",
      "?screen=diagnostics",
      "?screen=operations&tab=diagnostics",
      "?screen=support_bundles",
      "?screen=packet_analysis",
      "?screen=sanitizer",
      "?screen=administration&tab=platform&section=log-fleet-findings",
      "?screen=administration&tab=platform&section=log-rare-events",
    ],
  },
  {
    id: "change",
    owner: "change",
    canonicalPaths: ["/m/change/proposals", "/m/change/proposals/:proposal_id"],
    opaqueIdParams: ["proposal_id"],
    subViewParams: [],
    legacyAddresses: [],
    reserved: true,
  },
];

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidFromModule(value: string | null | undefined): value is ProductModuleId {
  return isProductModuleId(value);
}

export function isValidCorrelationId(value: string | null | undefined): boolean {
  return typeof value === "string" && UUID_PATTERN.test(value);
}

/**
 * Extracts and validates the presentation-only `from` query parameter against the closed 6-value `ProductModuleId` set
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 6.2). Reserved `change` is rejected while unmounted.
 */
export function parseFromModule(search: string): Exclude<ProductModuleId, "change"> | null {
  const raw = new URLSearchParams(search).get("from");
  if (!isValidFromModule(raw) || raw === "change") return null;
  return raw;
}

/** Extracts a UUID-validated `correlation_id` query parameter, or `null` when absent/invalid. */
export function parseCorrelationId(search: string): string | null {
  const raw = new URLSearchParams(search).get("correlation_id");
  return isValidCorrelationId(raw) ? raw : null;
}

/** Default active SPA entry address for each active module and Home (permanent backward-compatible query routes). */
export function moduleEntryHref(moduleId: Exclude<ProductModuleId, "change">): string {
  switch (moduleId) {
    case "inventory":
      return "?screen=inventory";
    case "policy":
      return "?screen=policy";
    case "operations":
      return "?screen=operations";
    case "recovery":
      return "?screen=backups";
    case "shell":
      return "?screen=overview";
  }
}

export interface HandoffOptions {
  readonly from?: ProductModuleId;
  readonly correlationId?: string;
}

/** Appends presentation-only `from` and UUID-validated `correlation_id` query parameters before any fragment. */
export function withHandoffParams(href: string, options?: HandoffOptions): string {
  if (!options?.from && !options?.correlationId) return href;
  const hashIdx = href.indexOf("#");
  const base = hashIdx >= 0 ? href.slice(0, hashIdx) : href;
  const hash = hashIdx >= 0 ? href.slice(hashIdx) : "";
  const parts: string[] = [];
  if (options.from && isValidFromModule(options.from)) {
    parts.push(`from=${encodeURIComponent(options.from)}`);
  }
  if (options.correlationId && isValidCorrelationId(options.correlationId)) {
    parts.push(`correlation_id=${encodeURIComponent(options.correlationId)}`);
  }
  if (parts.length === 0) return href;
  const sep = base.includes("?") ? "&" : "?";
  return `${base}${sep}${parts.join("&")}${hash}`;
}

function assertNonEmptyOpaqueId(value: string, name: string): string {
  const trimmed = value.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) {
    throw new Error(`Invalid opaque identifier for ${name}`);
  }
  return encodeURIComponent(trimmed);
}

// ---------------------------------------------------------------------------
// Canonical schema v1 path builders (section 6.3; activated in router Step 7)
// ---------------------------------------------------------------------------

export type AdminCanonicalPage =
  | "registry"
  | "collection"
  | "access"
  | "platform"
  | "platform-status"
  | "audit"
  | "product";

export const canonicalHomeHref = (handoff?: HandoffOptions): string =>
  withHandoffParams("/home", handoff);

export const canonicalReportsHref = (
  params?: { readonly template?: string; readonly run?: string; readonly tab?: string; readonly category?: string },
  handoff?: HandoffOptions,
): string => {
  const q: string[] = [];
  if (params?.tab) q.push(`tab=${encodeURIComponent(params.tab)}`);
  if (params?.template) q.push(`template=${encodeURIComponent(params.template)}`);
  if (params?.category) q.push(`category=${encodeURIComponent(params.category)}`);
  if (params?.run) q.push(`run=${assertNonEmptyOpaqueId(params.run, "run")}`);
  return withHandoffParams(q.length > 0 ? `/reports?${q.join("&")}` : "/reports", handoff);
};

export const canonicalAdminHref = (
  page: AdminCanonicalPage,
  section?: string,
  handoff?: HandoffOptions,
): string =>
  withHandoffParams(section ? `/admin/${page}?section=${encodeURIComponent(section)}` : `/admin/${page}`, handoff);

export const canonicalInventoryDevicesHref = (deviceId?: string, handoff?: HandoffOptions): string =>
  withHandoffParams(
    deviceId ? `/m/inventory/devices/${assertNonEmptyOpaqueId(deviceId, "device_id")}` : "/m/inventory/devices",
    handoff,
  );

export const canonicalPolicyEntryHref = (
  entry: "rules" | "trace" | "changes" | "rule-usage" | "zone-matrix" | "cutover",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/policy/${entry}`, handoff);

export const canonicalOperationsEntryHref = (
  entry: "ha" | "jobs" | "health" | "automation" | "diagnostics" | "forensics",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/operations/${entry}`, handoff);

export const canonicalRecoveryEntryHref = (
  entry: "fleet" | "deviations" | "retention" | "jobs",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/recovery/${entry}`, handoff);

// ---------------------------------------------------------------------------
// Active SPA cross-module deep-link builders (permanent backward-compatible
// addresses; zero visual or URL behaviour change in Step 5).
// ---------------------------------------------------------------------------

export function inventoryDeviceHref(
  deviceId: string,
  options?: {
    readonly rootRelative?: boolean;
    readonly tab?: string;
    readonly configTab?: string;
    readonly standard?: boolean;
    readonly handoff?: HandoffOptions;
  },
): string {
  const prefix = options?.rootRelative ? "/?screen=inventory" : "?screen=inventory";
  const parts = [`${prefix}&device_id=${assertNonEmptyOpaqueId(deviceId, "device_id")}`];
  if (options?.tab) parts.push(`tab=${encodeURIComponent(options.tab)}`);
  if (options?.configTab) parts.push(`config_tab=${encodeURIComponent(options.configTab)}`);
  if (options?.standard) parts.push("standard=1");
  return withHandoffParams(parts.join("&"), options?.handoff);
}

export function inventoryConfigChangesHref(deviceId: string, handoff?: HandoffOptions): string {
  return inventoryDeviceHref(deviceId, { tab: "configuration", configTab: "changes", handoff });
}

export function inventoryDeviceLogsHref(
  deviceId: string,
  options?: { readonly logDay?: string | null; readonly handoff?: HandoffOptions },
): string {
  const q = new URLSearchParams({ screen: "inventory", device_id: deviceId.trim(), tab: "logs" });
  if (!deviceId.trim() || /[\r\n\0]/.test(deviceId)) {
    throw new Error("Invalid opaque identifier for device_id");
  }
  if (options?.logDay) q.set("log_day", options.logDay);
  return withHandoffParams(`?${q.toString()}`, options?.handoff);
}

export function policyForDeviceHref(
  deviceId: string,
  options?: { readonly rootRelative?: boolean; readonly standard?: boolean; readonly handoff?: HandoffOptions },
): string {
  const prefix = options?.rootRelative ? "/?screen=policy" : "?screen=policy";
  const suffix = options?.standard ? "&standard=1" : "";
  return withHandoffParams(`${prefix}&device_id=${assertNonEmptyOpaqueId(deviceId, "device_id")}${suffix}`, options?.handoff);
}

export function changesForDeviceHref(
  deviceId: string,
  options?: { readonly standard?: boolean; readonly handoff?: HandoffOptions },
): string {
  const suffix = options?.standard ? "&standard=1" : "";
  return withHandoffParams(`?screen=changes&device_id=${assertNonEmptyOpaqueId(deviceId, "device_id")}${suffix}`, options?.handoff);
}

export function operationsClusterReadinessHref(clusterRef: string, handoff?: HandoffOptions): string {
  return withHandoffParams(`?screen=operations&cluster_ref=${assertNonEmptyOpaqueId(clusterRef, "cluster_ref")}`, handoff);
}

export function operationsJobsHref(
  params?: { readonly jobId?: string; readonly jobType?: string; readonly scriptId?: string },
  handoff?: HandoffOptions,
): string {
  const parts = ["?screen=operations&tab=jobs"];
  if (params?.jobId) parts.push(`job=${assertNonEmptyOpaqueId(params.jobId, "job")}`);
  if (params?.jobType) parts.push(`job_type=${encodeURIComponent(params.jobType)}`);
  if (params?.scriptId) parts.push(`script_id=${assertNonEmptyOpaqueId(params.scriptId, "script_id")}`);
  return withHandoffParams(parts.join("&"), handoff);
}

export function recoveryBackupsHref(query?: string, handoff?: HandoffOptions): string {
  return withHandoffParams(
    query ? `?screen=backups&q=${assertNonEmptyOpaqueId(query, "q")}` : "?screen=backups",
    handoff,
  );
}

export function shellReportsHref(
  params?: { readonly template?: string; readonly run?: string },
  handoff?: HandoffOptions,
): string {
  const parts = ["?screen=reports"];
  if (params?.template) parts.push(`template=${encodeURIComponent(params.template)}`);
  if (params?.run) parts.push(`run=${assertNonEmptyOpaqueId(params.run, "run")}`);
  return withHandoffParams(parts.join("&"), handoff);
}

export function shellAdminHref(
  params?: { readonly tab?: string; readonly section?: string },
  handoff?: HandoffOptions,
): string {
  const parts = ["?screen=administration"];
  if (params?.tab) parts.push(`tab=${encodeURIComponent(params.tab)}`);
  if (params?.section) parts.push(`section=${encodeURIComponent(params.section)}`);
  return withHandoffParams(parts.join("&"), handoff);
}
