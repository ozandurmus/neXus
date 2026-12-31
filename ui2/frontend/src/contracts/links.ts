import { isProductModuleId, type ProductModuleId } from "./modules";

export {
  parseTraceTuple,
  traceTupleHref,
  type TraceTuple,
  type TraceTupleInput,
  type TraceTupleProtocol,
} from "./traceTupleLink";

/**
 * Unified route and deep-link schema v1 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 6 & section 9 row 7).
 *
 * Opaque identifier law (section 6.1): cross-module URLs carry opaque record IDs only
 * (never raw hostnames, customer names, management/HA IPs, serial numbers, rule names, usernames, or `target_ref`).
 *
 * Anti-confused-deputy law (section 6.2): deep links are untrusted navigation pointers;
 * `from` is presentation-only and validated against `ProductModuleId`; `correlation_id` is UUID-validated;
 * `target_ref` is prohibited in URLs and ignored by authorization.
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

/** Query parameters strictly prohibited in cross-module URLs (§6.1 opaque identifier law & §6.2 anti-confused-deputy law). */
export const FORBIDDEN_URL_PARAM_NAMES = [
  "target_ref",
  "hostname",
  "host",
  "ip",
  "management_ip",
  "ha_ip",
  "serial",
  "serial_number",
  "rule_name",
  "username",
  "password",
  "secret",
  "token",
] as const;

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
    subViewParams: ["wall"],
    legacyAddresses: ["/", "?screen=overview"],
  },
  {
    id: "shell-reports",
    owner: "shell",
    canonicalPaths: ["/reports"],
    opaqueIdParams: ["run", "assessment_id", "policy_id", "proposal_id"],
    subViewParams: ["tab", "template", "category", "finding_queue", "unused_days", "month", "policyId", "period", "day", "dateFrom", "dateTo"],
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
      "?screen=administration&tab=collection&section=scheduled-jobs",
      "?screen=administration&tab=collection&section=event-trigger",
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
      "?screen=administration&tab=device-management",
      "?screen=administration&tab=inventory-exclusions",
      "?screen=administration&tab=credentials",
      "?screen=administration&tab=ssh-trust",
      "?screen=administration&tab=local-identities",
      "?screen=administration&tab=sessions",
      "?screen=administration&tab=roles-permissions",
      "?screen=administration&tab=ldap-settings",
      "?screen=administration&tab=notifications",
      "?screen=administration&tab=system-logs",
      "?screen=administration&tab=delivery-plan",
      "?screen=administration&tab=audit-logs",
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
      "/m/inventory/labels",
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
      "log_day",
      "standard",
      "result",
      "severity",
      "family",
      "group",
      "q",
      "vuln_severity",
      "lifecycle_device",
      "device_search",
      "labels",
    ],
    legacyAddresses: [
      "?screen=inventory",
      "?screen=devices",
      "/devices/:id",
      "?screen=configuration",
      "?screen=inventory&view=lifecycle",
      "?screen=inventory&view=labels",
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
      "/m/policy/rule-activity",
      "/m/policy/zone-matrix",
      "/m/policy/cutover",
    ],
    opaqueIdParams: ["source_id", "policy_id", "container_id", "rule", "device_id", "segment", "assessment"],
    subViewParams: ["tab", "mode", "view", "standard", "vendor", "reason", "display", "text"],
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
      "?screen=operations&tab=changes",
      "?screen=operations&tab=policy-install",
      "?screen=rule_usage",
      "?screen=rule_activity",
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
    opaqueIdParams: ["artefact", "device_id", "cluster_ref", "job"],
    subViewParams: ["section"],
    legacyAddresses: [
      "?screen=backups",
      "/backups",
      "?screen=backups&section=deviations",
      "?screen=backups&section=retention",
      "?screen=backups&section=jobs",
    ],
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
      "/m/change/rule-jobs",
      "/m/change/rule-jobs/:job_id",
    ],
    opaqueIdParams: ["cluster_ref", "device_id", "job", "script_id", "case_id", "bundle_id", "job_id", "run_id"],
    subViewParams: ["tab", "view", "state", "job_type", "since_hours", "q", "readiness", "stage"],
    legacyAddresses: [
      "?screen=operations",
      "?screen=operations&tab=ha",
      "?screen=operations&tab=jobs",
      "?screen=operations&tab=queue",
      "?screen=operations&tab=history",
      "?screen=operations&tab=health",
      "?screen=operations&tab=routes",
      "?screen=operations&tab=script-execution",
      "?job=:id",
      "?screen=administration&job=:id",
      "?screen=administration&tab=job-logs",
      "?screen=diagnostics",
      "?screen=operations&tab=diagnostics",
      "?screen=support_bundles",
      "?screen=packet_analysis",
      "?screen=sanitizer",
      "?screen=rule_changes",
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
const IPV4_ADDRESS_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/;
const IPV6_ADDRESS_PATTERN = /^\[?[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\]?(?:\/\d{1,3})?$/i;

export function isRawIpLiteral(value: string): boolean {
  const trimmed = value.trim();
  return IPV4_ADDRESS_PATTERN.test(trimmed) || IPV6_ADDRESS_PATTERN.test(trimmed);
}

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

/** Canonical active SPA entry address for each active module and Home (Step 7, section 6.3). */
export function moduleEntryHref(moduleId: Exclude<ProductModuleId, "change">): string {
  switch (moduleId) {
    case "inventory":
      return "/m/inventory/devices";
    case "policy":
      return "/m/policy/rules";
    case "operations":
      return "/m/operations/ha";
    case "recovery":
      return "/m/recovery/fleet";
    case "shell":
      return "/home";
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

/**
 * Validates and URI-encodes an opaque record identifier for cross-module deep links (§6.1):
 * refuses empty/control-character strings and raw IPv4/IPv6 network addresses.
 */
export function assertOpaqueIdentifier(value: string, name: string): string {
  const trimmed = value.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed) || isRawIpLiteral(trimmed)) {
    throw new Error(`Invalid opaque identifier for ${name}`);
  }
  return encodeURIComponent(trimmed);
}

// ---------------------------------------------------------------------------
// Canonical schema v1 path builders (section 6.3; active in Step 7)
// ---------------------------------------------------------------------------

export type AdminCanonicalPage =
  | "registry"
  | "collection"
  | "access"
  | "platform"
  | "platform-status"
  | "audit"
  | "product";

export const ADMIN_CANONICAL_PAGES: readonly AdminCanonicalPage[] = [
  "registry",
  "collection",
  "access",
  "platform",
  "platform-status",
  "audit",
  "product",
] as const;

export function isAdminCanonicalPage(value: string | null | undefined): value is AdminCanonicalPage {
  return typeof value === "string" && (ADMIN_CANONICAL_PAGES as readonly string[]).includes(value);
}

const LEGACY_ADMIN_SLUG_TO_CANONICAL: Readonly<Record<string, { readonly page: AdminCanonicalPage; readonly section?: string }>> = {
  registry: { page: "registry" },
  collection: { page: "collection" },
  "scheduled-jobs": { page: "collection" },
  access: { page: "access" },
  platform: { page: "platform" },
  "platform-status": { page: "platform-status" },
  audit: { page: "audit" },
  product: { page: "product" },
  "device-management": { page: "registry", section: "device-management" },
  "inventory-exclusions": { page: "registry", section: "inventory-exclusions" },
  credentials: { page: "registry", section: "credentials" },
  "ssh-trust": { page: "registry", section: "ssh-trust" },
  "local-identities": { page: "access", section: "local-identities" },
  sessions: { page: "access", section: "sessions" },
  "roles-permissions": { page: "access", section: "roles-permissions" },
  "ldap-settings": { page: "access", section: "ldap-settings" },
  notifications: { page: "platform", section: "notifications" },
  "system-logs": { page: "platform", section: "system-logs" },
  "delivery-plan": { page: "product", section: "delivery-plan" },
  "audit-logs": { page: "audit", section: "audit-logs" },
};

export const canonicalHomeHref = (handoff?: HandoffOptions): string =>
  withHandoffParams("/home", handoff);

export const canonicalReportsHref = (
  params?: {
    readonly template?: string;
    readonly run?: string;
    readonly assessmentId?: string;
    readonly tab?: string;
    readonly category?: string;
  },
  handoff?: HandoffOptions,
): string => {
  const q: string[] = [];
  if (params?.tab) q.push(`tab=${encodeURIComponent(params.tab)}`);
  if (params?.template) q.push(`template=${encodeURIComponent(params.template)}`);
  if (params?.category) q.push(`category=${encodeURIComponent(params.category)}`);
  if (params?.run) q.push(`run=${assertOpaqueIdentifier(params.run, "run")}`);
  if (params?.assessmentId) q.push(`assessment_id=${assertOpaqueIdentifier(params.assessmentId, "assessment_id")}`);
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
    deviceId ? `/m/inventory/devices/${assertOpaqueIdentifier(deviceId, "device_id")}` : "/m/inventory/devices",
    handoff,
  );

export const canonicalInventoryEntryHref = (
  entry: "devices" | "lifecycle" | "compliance" | "labels",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/inventory/${entry}`, handoff);

export const canonicalPolicyEntryHref = (
  entry: "rules" | "trace" | "changes" | "rule-usage" | "rule-activity" | "zone-matrix" | "cutover",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/policy/${entry}`, handoff);

export const canonicalOperationsEntryHref = (
  entry: "ha" | "jobs" | "health" | "automation" | "diagnostics" | "forensics",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/operations/${entry}`, handoff);

/** The New job form of Rule changes. It takes no parameter: rule data never goes into an address. */
export const ruleJobNewHref = (): string => "/m/change/rule-jobs/new";

/** The same form for one approved stage of a cleanup run: an opaque run id and the stage number, which the form reads itself. */
export const ruleJobFromCleanupHref = (runId: string, stage: number): string =>
  `${ruleJobNewHref()}?run_id=${assertOpaqueIdentifier(runId, "run_id")}&stage=${Math.trunc(stage)}`;

export const canonicalRecoveryEntryHref = (
  entry: "fleet" | "deviations" | "retention" | "jobs",
  handoff?: HandoffOptions,
): string => withHandoffParams(`/m/recovery/${entry}`, handoff);

// ---------------------------------------------------------------------------
// Active SPA cross-module deep-link builders (canonical Schema v1 addresses
// carrying opaque IDs only; section 6.1-6.3 & section 9 row 7).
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
  const parts = [`device_id=${assertOpaqueIdentifier(deviceId, "device_id")}`];
  if (options?.tab) parts.push(`tab=${encodeURIComponent(options.tab)}`);
  if (options?.configTab) parts.push(`config_tab=${encodeURIComponent(options.configTab)}`);
  if (options?.standard) parts.push("standard=1");
  return withHandoffParams(`/m/inventory/devices?${parts.join("&")}`, options?.handoff);
}

export function inventoryConfigChangesHref(deviceId: string, handoff?: HandoffOptions): string {
  return inventoryDeviceHref(deviceId, { tab: "configuration", configTab: "changes", handoff });
}

export function inventoryDeviceLogsHref(
  deviceId: string,
  options?: { readonly logDay?: string | null; readonly handoff?: HandoffOptions },
): string {
  const encodedId = assertOpaqueIdentifier(deviceId, "device_id");
  const parts = [`device_id=${encodedId}`, "tab=logs"];
  if (options?.logDay) parts.push(`log_day=${encodeURIComponent(options.logDay)}`);
  return withHandoffParams(`/m/inventory/devices?${parts.join("&")}`, options?.handoff);
}

export function policyForDeviceHref(
  deviceId: string,
  options?: { readonly rootRelative?: boolean; readonly standard?: boolean; readonly handoff?: HandoffOptions },
): string {
  const suffix = options?.standard ? "&standard=1" : "";
  return withHandoffParams(
    `/m/policy/rules?device_id=${assertOpaqueIdentifier(deviceId, "device_id")}${suffix}`,
    options?.handoff,
  );
}

export function changesForDeviceHref(
  deviceId: string,
  options?: { readonly standard?: boolean; readonly handoff?: HandoffOptions },
): string {
  const suffix = options?.standard ? "&standard=1" : "";
  return withHandoffParams(
    `/m/policy/changes?device_id=${assertOpaqueIdentifier(deviceId, "device_id")}${suffix}`,
    options?.handoff,
  );
}

export function operationsClusterReadinessHref(clusterRef: string, handoff?: HandoffOptions): string {
  return withHandoffParams(
    `/m/operations/ha?cluster_ref=${assertOpaqueIdentifier(clusterRef, "cluster_ref")}`,
    handoff,
  );
}

export function operationsJobsHref(
  params?: { readonly jobId?: string; readonly jobType?: string; readonly scriptId?: string },
  handoff?: HandoffOptions,
): string {
  const q: string[] = [];
  if (params?.jobId) q.push(`job=${assertOpaqueIdentifier(params.jobId, "job")}`);
  if (params?.jobType) q.push(`job_type=${encodeURIComponent(params.jobType)}`);
  if (params?.scriptId) q.push(`script_id=${assertOpaqueIdentifier(params.scriptId, "script_id")}`);
  return withHandoffParams(q.length > 0 ? `/m/operations/jobs?${q.join("&")}` : "/m/operations/jobs", handoff);
}

export interface RecoveryBackupsTarget {
  readonly deviceId?: string;
  readonly clusterRef?: string;
  readonly artefact?: string;
  readonly jobId?: string;
}

export function recoveryBackupsHref(
  target?: string | RecoveryBackupsTarget,
  handoff?: HandoffOptions,
): string {
  if (!target) {
    return withHandoffParams("/m/recovery/fleet", handoff);
  }
  if (typeof target === "string") {
    return withHandoffParams(
      `/m/recovery/fleet?device_id=${assertOpaqueIdentifier(target, "device_id")}`,
      handoff,
    );
  }
  const q: string[] = [];
  if (target.deviceId) q.push(`device_id=${assertOpaqueIdentifier(target.deviceId, "device_id")}`);
  if (target.clusterRef) q.push(`cluster_ref=${assertOpaqueIdentifier(target.clusterRef, "cluster_ref")}`);
  if (target.artefact) q.push(`artefact=${assertOpaqueIdentifier(target.artefact, "artefact")}`);
  if (target.jobId) q.push(`job=${assertOpaqueIdentifier(target.jobId, "job")}`);
  return withHandoffParams(q.length > 0 ? `/m/recovery/fleet?${q.join("&")}` : "/m/recovery/fleet", handoff);
}

export function shellReportsHref(
  params?: { readonly template?: string; readonly run?: string; readonly assessmentId?: string },
  handoff?: HandoffOptions,
): string {
  return canonicalReportsHref(params, handoff);
}

export function shellAdminHref(
  params?: { readonly tab?: string; readonly section?: string },
  handoff?: HandoffOptions,
): string {
  const mapped = params?.tab ? LEGACY_ADMIN_SLUG_TO_CANONICAL[params.tab] : undefined;
  const page: AdminCanonicalPage = mapped?.page ?? "registry";
  const section = params?.section ?? mapped?.section;
  return canonicalAdminHref(page, section, handoff);
}

export interface CanonicalLinkValidation {
  readonly valid: boolean;
  readonly owner: ProductModuleId | null;
  readonly schemaId: string | null;
  readonly errors: readonly string[];
}

function matchesCanonicalPattern(pattern: string, pathname: string): Record<string, string> | null {
  const patternSegs = pattern.split("/");
  const pathSegs = pathname.split("/");
  if (patternSegs.length !== pathSegs.length) return null;
  const captured: Record<string, string> = {};
  for (let i = 0; i < patternSegs.length; i++) {
    const p = patternSegs[i];
    const s = pathSegs[i];
    if (p.startsWith(":")) {
      if (!s) return null;
      captured[p.slice(1)] = decodeURIComponent(s);
    } else if (p !== s) {
      return null;
    }
  }
  return captured;
}

/**
 * Validates that a built canonical deep-link conforms to `ROUTE_SCHEMA_V1`, carries zero forbidden params
 * (including `target_ref`), and passes opaque-ID checks on every path/query identifier (§6.1-§6.3).
 */
export function validateCanonicalDeepLink(href: string): CanonicalLinkValidation {
  const errors: string[] = [];
  let url: URL;
  try {
    url = new URL(href, "http://overwatch.local/");
  } catch {
    return { valid: false, owner: null, schemaId: null, errors: ["Malformed URL"] };
  }

  let matchedEntry: RouteSchemaEntry | null = null;
  let pathIds: Record<string, string> = {};
  for (const entry of ROUTE_SCHEMA_V1) {
    for (const pattern of entry.canonicalPaths) {
      const captured = matchesCanonicalPattern(pattern, url.pathname);
      if (captured !== null) {
        matchedEntry = entry;
        pathIds = captured;
        break;
      }
    }
    if (matchedEntry) break;
  }

  if (!matchedEntry) {
    return {
      valid: false,
      owner: null,
      schemaId: null,
      errors: [`Path "${url.pathname}" is not a registered canonical route in ROUTE_SCHEMA_V1`],
    };
  }

  for (const [paramName, paramValue] of Object.entries(pathIds)) {
    if (!paramValue.trim() || /[\r\n\0]/.test(paramValue) || isRawIpLiteral(paramValue)) {
      errors.push(`Path parameter "${paramName}" is not a valid opaque identifier`);
    }
  }

  const forbidden = new Set<string>(FORBIDDEN_URL_PARAM_NAMES);
  const opaqueSet = new Set<string>(matchedEntry.opaqueIdParams);
  const allowedSub = new Set<string>([
    ...matchedEntry.subViewParams,
    "from",
    "correlation_id",
    "wall",
    "aiview",
  ]);

  for (const [key, value] of url.searchParams.entries()) {
    if (forbidden.has(key)) {
      errors.push(`Forbidden URL parameter "${key}" (§6.1/§6.2)`);
      continue;
    }
    if (key === "from") {
      if (!isValidFromModule(value)) errors.push(`Invalid "from" module "${value}"`);
      continue;
    }
    if (key === "correlation_id") {
      if (!isValidCorrelationId(value)) errors.push(`Invalid "correlation_id" UUID`);
      continue;
    }
    if (opaqueSet.has(key)) {
      if (!value.trim() || /[\r\n\0]/.test(value) || isRawIpLiteral(value)) {
        errors.push(`Opaque ID parameter "${key}" is invalid or carries a raw IP literal`);
      }
      continue;
    }
    if (!allowedSub.has(key)) {
      errors.push(`Unregistered query parameter "${key}" on ${matchedEntry.id} (${url.pathname})`);
    }
  }

  return {
    valid: errors.length === 0,
    owner: matchedEntry.owner,
    schemaId: matchedEntry.id,
    errors,
  };
}
