/**
 * Platform (identities, sessions, roles, sign-in settings, notifications, jobs, system, search, overview, target summary,
 * administration: credential store, device registry, discovery, SSH trust, event trigger, log detection, system-log and
 * SNMP settings): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import {
  JOB_WINDOW_STALE_MS, NOTIFICATIONS_STALE_MS, SYSTEM_PODS_STALE_MS, call, invalidateDevicesAfter, invalidateNotificationsCache, readSharedCache, type ApiError
} from "../../auth/apiClient";
import type { DeviceRole, DeviceSummary, Vendor } from "../devices/api";

export interface LocalIdentityView {
  readonly local_identity_id: string;
  readonly local_identity_name: string;
  readonly enabled: boolean;
  readonly must_change_password: boolean;
  readonly created_at: string;
  readonly password_set_at: string;
}

export interface GlobalSearchDevice {
  readonly device_id: string;
  readonly name: string | null;
  readonly serial: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly cluster: string | null;
  readonly management_address: string | null;
  readonly vendor: string | null;
  readonly href: string;
}

export interface GlobalSearchSetting {
  readonly device: string | null;
  readonly cluster: string | null;
  readonly section: string;
  readonly setting: string;
  readonly value_excerpt: string;
  /** How many devices carry a matching value for this setting (one hit per section/setting). */
  readonly device_count?: number;
  readonly href: string;
}

export interface GlobalSearchEvidence {
  readonly kind: "job" | "backup";
  readonly label: string;
  readonly detail: string;
  readonly href: string;
}

export type IpSearchGroup = "interfaces" | "routes" | "policy_objects";

export interface GlobalSearchInterface {
  readonly device_id: string;
  readonly device: string | null;
  readonly context: string;
  readonly interface: string;
  readonly address: string;
  readonly href: string;
}

export interface GlobalSearchRoute extends Omit<GlobalSearchInterface, "address"> {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly protocol: string;
  readonly route_table: string | null;
  readonly default_fallback: boolean;
}

export interface GlobalSearchPolicyObject {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly rule_count: number;
  readonly href: string;
}

export interface GlobalSearchResponse {
  readonly interfaces?: readonly GlobalSearchInterface[];
  readonly routes?: readonly GlobalSearchRoute[];
  readonly policy_objects?: readonly GlobalSearchPolicyObject[];
  readonly counts?: Partial<Record<IpSearchGroup, number>>;
  readonly devices: readonly GlobalSearchDevice[];
  readonly settings: readonly GlobalSearchSetting[];
  readonly evidence: readonly GlobalSearchEvidence[];
}

export function globalSearch(q: string, limit = 20, group?: IpSearchGroup, offset = 0): Promise<GlobalSearchResponse> {
  return call(`/api/v2/search?q=${encodeURIComponent(q)}&limit=${limit}${group ? `&group=${group}&offset=${offset}` : ""}`, "GET");
}

export function listLocalIdentities(): Promise<{ identities: LocalIdentityView[] }> {
  return call("/local-identities", "GET");
}

export interface SessionView {
  readonly session_id: string;
  readonly actor_fingerprint: string;
  readonly created_at: string;
  readonly last_seen_at: string;
  readonly idle_deadline_at: string;
  readonly absolute_expires_at: string;
  readonly state: string;
  readonly end_reason: string | null;
  readonly ended_by_actor_fingerprint: string | null;
  readonly superseded_by_session_id: string | null;
}

export interface SessionsView {
  readonly sessions: SessionView[];
  readonly identity_labels: Record<string, string>;
  readonly idle_timeout_seconds: number;
  readonly absolute_lifetime_seconds: number;
}

export function listSessions(): Promise<SessionsView> {
  return call("/sessions", "GET");
}

export function revokeSession(sessionId: string): Promise<{ ok: boolean }> {
  return call("/sessions/revoke", "POST", { sessionId });
}

/** Every recorded backup artefact across the fleet, newest first as the store returns them. */
export type LdapTrustMode = "TRUST_ANY" | "TRUST_PEM";

/** The fields a Security Admin sets for the Active Directory service bind (LDAP_SERVICE_BIND_DESIGN_2026_11_11, section 2). */
export interface LdapSettingsFields {
  readonly enabled: boolean;
  readonly serverType: "ACTIVE_DIRECTORY";
  /** 1..5 host names or IP literals, tried in order. */
  readonly servers: readonly string[];
  readonly port: number;
  readonly domainDn: string;
  readonly adminGroupDn: string;
  readonly usersGroupDn: string;
  readonly bindDn: string;
  readonly connectTimeoutSeconds: number;
  readonly ldaps: boolean;
  readonly trustMode: LdapTrustMode;
  readonly trustPem: string;
}

/** `GET/PUT /api/v2/config/ldap`: the password never comes back, only whether one is stored. */
export interface LdapSettingsView extends LdapSettingsFields {
  readonly configured: boolean;
  readonly bindPasswordSet: boolean;
  readonly updatedAt: string | null;
  readonly adminGroupRoles: readonly string[];
  readonly usersGroupRoles: readonly string[];
}

/** The write body. `bindPassword: ""` keeps the stored password; the server refuses that when the connection target changed. */
export interface LdapSettingsBody extends LdapSettingsFields {
  readonly bindPassword: string;
}

/** One entry of a 400 `INVALID_SETTINGS` answer; `field` is a request field name, or "" for the whole form. */
export interface LdapSettingsProblem {
  readonly field: string;
  readonly message: string;
}

export type LdapUserMatch = "found" | "not_found" | "ambiguous" | "not_run" | "error";

/** `POST /api/v2/config/ldap/test`: outcomes only, never a DN, an attribute or any other directory value. */
export interface LdapTestResult {
  readonly servers: readonly { readonly server: string; readonly outcome: string }[];
  readonly serviceBindOk: boolean;
  readonly domainDnExists: boolean | null;
  readonly adminGroupExists: boolean | null;
  readonly usersGroupExists: boolean | null;
  readonly userMatch: LdapUserMatch;
  readonly inAdminGroup: boolean | null;
  readonly inUsersGroup: boolean | null;
}

/** The LDAP settings (security_admin; 403 otherwise). Defaults come back with `configured: false` when nothing is saved. */
export function getLdapSettings(): Promise<LdapSettingsView> {
  return call<LdapSettingsView>("/api/v2/config/ldap", "GET");
}

/** Save the LDAP settings (security_admin). Goes through call() so the CSRF token is sent like every other write. */
export function saveLdapSettings(body: LdapSettingsBody): Promise<LdapSettingsView> {
  return call<LdapSettingsView>("/api/v2/config/ldap", "PUT", body);
}

/** Test the form as entered, unsaved: service bind, user search and group membership; never a user sign-in. */
export function testLdapSettings(settings: LdapSettingsBody, testUser: string): Promise<LdapTestResult> {
  return call<LdapTestResult>("/api/v2/config/ldap/test", "POST", { settings, testUser });
}

/** SAML 2.0 (ADFS) sign-in settings and group mapping (migration plan Step 4; security_admin). The SP private key is write-only. */
export interface SamlSpKeyView {
  /** NONE, FILE (environment paths) or SETTINGS (stored encrypted). */
  readonly source: "NONE" | "FILE" | "SETTINGS";
  readonly certPem: string;
  readonly privateKeySet: boolean;
}

export interface SamlSettingsView {
  readonly configured: boolean;
  readonly enabled: boolean;
  readonly spBaseUrl: string;
  readonly spEntityId: string;
  readonly acsUrl: string;
  readonly metadataUrl: string;
  readonly loginUrl: string;
  readonly idpEntityId: string;
  readonly idpSsoUrl: string;
  readonly idpSsoBinding: "REDIRECT" | "POST";
  readonly idpSigningCertPem: string;
  readonly groupClaimAttribute: string;
  readonly adminGroupValue: string;
  readonly usersGroupValue: string;
  readonly clockSkewSeconds: number;
  readonly signAuthnRequests: boolean;
  readonly spKey: SamlSpKeyView;
  readonly updatedAt: string | null;
  readonly adminGroupRoles: readonly string[];
  readonly usersGroupRoles: readonly string[];
}

export interface SamlSettingsBody {
  readonly enabled?: boolean;
  readonly spBaseUrl?: string;
  readonly spEntityId?: string;
  readonly idpMetadataXml?: string;
  readonly idpEntityId?: string;
  readonly idpSsoUrl?: string;
  readonly idpSsoBinding?: string;
  readonly idpSigningCertPem?: string;
  readonly groupClaimAttribute?: string;
  readonly adminGroupValue?: string;
  readonly usersGroupValue?: string;
  readonly clockSkewSeconds?: number;
  readonly signAuthnRequests?: boolean;
  readonly spCertPem?: string;
  /** Blank keeps the stored key. */
  readonly spPrivateKeyPem?: string;
  readonly clearSpKey?: boolean;
}

export interface SamlSettingsProblem {
  readonly field: string;
  readonly message: string;
}

export function getSamlSettings(): Promise<SamlSettingsView> {
  return call<SamlSettingsView>("/api/v2/config/saml", "GET");
}

/** Save the form; a body of only `{ enabled: false }` switches SAML sign-in off and keeps every setting. */
export function saveSamlSettings(body: SamlSettingsBody): Promise<SamlSettingsView> {
  return call<SamlSettingsView>("/api/v2/config/saml", "PUT", body);
}

/** Which local accounts may sign in with a password (migration plan Step 3; security_admin). */
export type LocalAuthMode = "ALL_LOCAL" | "BREAK_GLASS_ONLY";

export interface LocalAuthModeView {
  readonly mode: LocalAuthMode;
  readonly modes: readonly LocalAuthMode[];
  readonly break_glass_accounts: readonly string[];
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write: boolean;
}

export function getLocalAuthMode(): Promise<LocalAuthModeView> {
  return call<LocalAuthModeView>("/api/v2/config/local-auth-mode", "GET");
}

/** Switch the scope. Refused with 409 and a message when it could lock the administrator out. */
export function saveLocalAuthMode(mode: LocalAuthMode): Promise<LocalAuthModeView> {
  return call<LocalAuthModeView>("/api/v2/config/local-auth-mode", "PUT", { mode });
}

export function createLocalIdentity(localIdentityName: string, initialPassword: string): Promise<LocalIdentityView> {
  return call("/local-identities", "POST", {
    local_identity_name: localIdentityName,
    initial_password: initialPassword,
  });
}

export function setLocalIdentityPassword(localIdentityId: string, newPassword: string): Promise<LocalIdentityView> {
  return call("/local-identities/set-password", "POST", {
    local_identity_id: localIdentityId,
    new_password: newPassword,
  });
}

export function disableLocalIdentity(localIdentityId: string): Promise<LocalIdentityView> {
  return call("/local-identities/disable", "POST", { local_identity_id: localIdentityId });
}

export function enableLocalIdentity(localIdentityId: string): Promise<LocalIdentityView> {
  return call("/local-identities/enable", "POST", { local_identity_id: localIdentityId });
}

export interface RoleBindingView {
  readonly binding_id: string;
  readonly role_token: string;
  readonly binding_kind: string;
  readonly directory_profile_id: string;
  readonly group_reference: string;
  readonly created_at: string;
  readonly created_by_actor_fingerprint: string;
}

export function listRoleBindings(): Promise<RoleBindingView[]> {
  return call("/role-bindings", "GET");
}

export function createDirectoryRoleBinding(params: {
  roleToken: string;
  groupReference: string;
  directoryProfileId?: string;
}): Promise<{ binding_id: string }> {
  return call("/role-bindings", "POST", {
    role_token: params.roleToken,
    binding_kind: "DIRECTORY_GROUP",
    group_reference: params.groupReference,
    directory_profile_id: params.directoryProfileId || "default",
  });
}

/** LIA-3.4: this calls the existing role-bindings resource -- never re-implemented here. */
export function createRoleBinding(
  roleToken: string,
  localIdentityId: string,
): Promise<{ binding_id: string }> {
  return call("/role-bindings", "POST", {
    role_token: roleToken,
    local_identity_id: localIdentityId,
  });
}

export function revokeRoleBinding(bindingId: string): Promise<{ binding_id: string; outcome?: "REVOKED" | "ALREADY_REVOKED" }> {
  return call("/role-bindings/revoke", "POST", { bindingId });
}

export interface ConfigurationNotificationView {
  readonly notification_id: string;
  readonly device_id: string;
  readonly run_id: string;
  readonly kind: string;
  readonly summary: string;
  readonly override_paths: string[];
  readonly created_at: string;
  readonly read_at: string | null;
}

export function listNotifications(): Promise<{ notifications: ConfigurationNotificationView[] }> {
  return readSharedCache("notifications", NOTIFICATIONS_STALE_MS, () => call("/notifications", "GET"));
}

/**
 * Mark notifications read (`POST /notifications/read`, `notifications_mark_read`: the two administrators, never aiview):
 * the listed ids, or every unread row. The read state is one per installation. The shared notifications cache is dropped
 * before and after the call, so the badge and the list read the server's state next.
 */
export async function markNotificationsRead(
  request: { readonly notification_ids: readonly string[] } | { readonly all: true },
): Promise<{ marked: number; already_read: number; unknown: number }> {
  invalidateNotificationsCache();
  try {
    return await call("/notifications/read", "POST", request);
  } finally {
    invalidateNotificationsCache();
  }
}

/**
 * Project plan read model (movement NXS-LOCAL-0174): the Administration
 * screen's "Project plan" tab, backed by a real read of the repository's
 * own roadmap/feature-registry/backlog/build-history sources -- the earlier
 * product's own payload envelope, field for field.
 */
export interface ProjectPlanFeature {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly introduced: string | null;
  readonly target: string | null;
  readonly weight: number;
  readonly summary: string | null;
  readonly why: string | null;
  readonly evidence: string | null;
  readonly progress_percent: number;
}

export interface ProjectPlanTrack {
  readonly id: string;
  readonly title: string;
  readonly theme: string | null;
  readonly status: string;
  readonly weight: number;
  readonly progress_percent: number;
  readonly done_features: number;
  readonly feature_count: number;
  readonly features: ProjectPlanFeature[];
}

export interface ProjectPlanHorizonEntry {
  readonly build: string;
  readonly title: string;
  readonly status: string;
  readonly goal?: string | null;
  readonly detail?: string | null;
}

export interface ProjectPlanNowNext {
  readonly horizon_contract?: string | null;
  readonly now?: ProjectPlanHorizonEntry | null;
  readonly next?: ProjectPlanHorizonEntry | null;
  readonly upcoming?: ProjectPlanHorizonEntry[];
}

export interface ProjectPlanBacklogItem {
  readonly classification?: string;
  readonly id: string;
  /** An opaque grouping key, never an enum. */
  readonly category: string;
  readonly title: string;
  readonly status: string;
  readonly priority: string | null;
  readonly target: string | null;
  readonly note: string | null;
}

export interface ProjectPlanBuild {
  readonly build: string;
  readonly status: string;
  readonly title: string;
  readonly summary: string | null;
  readonly detail: string | null;
}

export interface ProjectPlanLesson {
  readonly id: string;
  readonly title: string;
  readonly source_id: string;
  readonly source_status: string;
  readonly java_application: string;
  readonly target: string;
}

export interface ProjectPlanView {
  readonly product_scope?: string;
  readonly current_product_build?: string | null;
  /** The exact commit and UTC timestamp HOST-A's build script baked into the running image
   * (project/deploy_info.json, generated per build, never hand-authored) -- null until the
   * first build using that step has been deployed. */
  readonly deployed_commit?: string | null;
  readonly deployed_at?: string | null;
  readonly excluded_backlog_count?: number;
  readonly source_metadata?: {
    readonly revision: string;
    readonly reviewed_at: string | null;
    readonly reviewed_current_build: string | null;
    readonly freshness: string;
    readonly update_policy: string;
  };
  readonly converted_lessons?: ProjectPlanLesson[];
  readonly schema_version: string;
  readonly generated_at: string;
  readonly current_build: string | null;
  readonly current_track: string | null;
  readonly progress_contract: string | null;
  readonly overall_progress_percent: number;
  readonly current_track_progress_percent: number;
  readonly tracks: ProjectPlanTrack[];
  readonly now_next: ProjectPlanNowNext;
  readonly roadmap_notes: string[];
  readonly backlog: ProjectPlanBacklogItem[];
  readonly backlog_counts: Record<string, number>;
  readonly completed_features: ProjectPlanFeature[];
  readonly build_history: ProjectPlanBuild[];
  readonly archived_build_count: number;
  readonly metadata_warnings: string[];
}

export function getProjectPlan(): Promise<ProjectPlanView> {
  return call("/project-plan", "GET");
}

export interface AuditEventView {
  readonly id: string;
  readonly occurred_at: string;
  readonly actor: string;
  readonly action: string;
  readonly target: string;
  readonly outcome: string;
}

export function listAuditEvents(): Promise<{ events: AuditEventView[] }> {
  return call("/audit-logs", "GET");
}

export interface JobEventView {
  readonly job_id: string;
  readonly job_type: string;
  readonly target_device_id?: string | null;
  /** Resolved target label at read time; absent when no target is recorded. */
  readonly device_name?: string | null;
  readonly target_kind?: string | null;
  readonly target_name?: string | null;
  readonly target_ref?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly container_name?: string | null;
  readonly source_name?: string | null;
  readonly target_device_count?: number | null;
  readonly device_count?: number | null;
  readonly state: string;
  readonly outcome?: string | null;
  readonly terminal_reason?: string;
  readonly submitted_at: string;
  readonly finished_at?: string;
  readonly duration_ms?: number;
  readonly has_transcript: boolean;
  /** Log lines a system-log collection run stored (its chunk ledger); absent or null for other jobs and for a run without a chunk row. */
  readonly lines_stored?: number | null;
}

export interface JobTranscriptEntry {
  readonly seq: number;
  readonly at: string;
  readonly elapsedMs: number;
  readonly channel: "ssh" | "https" | "scp" | "sftp" | "backup" | "job";
  /** Session the entry belongs to when the server names one (several device sessions in one job); absent today. */
  readonly sessionId?: string;
  readonly kind: string;
  readonly text: string;
}

export async function getJobTranscript(jobId: string): Promise<JobTranscriptEntry[]> {
  const value = await call<unknown>(`/jobs/${encodeURIComponent(jobId)}/transcript`, "GET");
  // A truncated 200 response must be an error, never an empty transcript.
  if (!Array.isArray(value) || !value.every((entry) => entry && typeof entry === "object"
    && typeof entry.seq === "number" && typeof entry.at === "string" && typeof entry.elapsedMs === "number"
    && typeof entry.channel === "string" && typeof entry.kind === "string" && typeof entry.text === "string")) {
    throw { status: 200, body: { error: "TRANSCRIPT_PARSE_FAILED" } } satisfies ApiError;
  }
  return value as JobTranscriptEntry[];
}

export interface JobQueryParams {
  readonly state?: string;
  readonly job_type?: string;
  readonly device_id?: string;
  /** ISO-8601 instants. */
  readonly since?: string;
  readonly until?: string;
  readonly q?: string;
  readonly page?: number;
  readonly page_size?: number;
  readonly sort?: string;
  readonly order?: "asc" | "desc";
  readonly latest_per_device?: boolean;
  /** Only the script_run jobs of this script (Script Execution contract 3.6). A malformed id answers 400, an unknown one an empty page. */
  readonly script_id?: string;
}

export const cancelJob = (id: string) => call<{ jobId: string; state: string; cancelRequested: boolean }>(`/api/v2/jobs/${encodeURIComponent(id)}/cancel`, "POST");

/** The three outcomes a person may record for a job whose outcome is unknown (C2 section 3.5). */
export type JobReconcileOutcome = "RECONCILED_SUCCESS" | "RECONCILED_FAILURE" | "RECONCILED_STILL_UNKNOWN";

/**
 * Records the human decision that closes an OUTCOME_UNKNOWN job. A decision only: the server never contacts a device and
 * never makes the job claimable again. Refusals: 400 JOB_RECONCILIATION_INVALID, 404 JOB_NOT_FOUND, 409
 * JOB_NOT_OUTCOME_UNKNOWN or JOB_BELONGS_TO_FAILOVER_RUN.
 */
export const reconcileJob = (id: string, outcome: JobReconcileOutcome, evidence: string) =>
  call<{ jobId: string; state: string; reconciledOutcome: string }>(`/api/v2/jobs/${encodeURIComponent(id)}/reconcile`, "POST", { outcome, evidence });

export interface JobPageView {
  readonly can_cancel?: boolean;
  readonly items: readonly JobEventView[];
  readonly page: number;
  readonly page_size: number;
  readonly total: number;
  /** False for the masked (aiview) view: a sort by target would follow the real names (security review 2026-11-05 M-2). */
  readonly target_sortable?: boolean;
  /** "ids" for the masked view: the search matches job id and device id only, never a name or reason text. */
  readonly search_scope?: "full" | "ids";
}

export interface JobFacetsView {
  readonly states: readonly string[];
  readonly job_types: readonly string[];
}

function jobQueryString(params: JobQueryParams): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && String(value) !== "") search.set(key, String(value));
  }
  const s = search.toString();
  return s ? `?${s}` : "";
}

/** Jobs screen (PO P0, 2026-09-22): the whole history, filtered and paged on the server. */
export function listJobs(params: JobQueryParams = {}): Promise<JobPageView> {
  return call(`/api/v2/jobs${jobQueryString(params)}`, "GET");
}

/** Latest job per target device in one batched call (Backups fleet table). */
export function listLatestJobsByDevice(params: Pick<JobQueryParams, "job_type" | "state"> = {}): Promise<JobPageView> {
  return listJobs({ ...params, latest_per_device: true });
}

/** One window for every headline job count: terminal states FINISHED in the last 24 h (total_24h = the five below). */
export interface JobStatsView {
  readonly total: number;
  readonly total_24h: number;
  readonly completed_24h: number;
  readonly failed_24h: number;
  readonly outcome_unknown_24h?: number;
  readonly rejected_24h?: number;
  readonly cancelled_24h?: number;
  readonly submitted_24h?: number;
  readonly running: number;
  /** Every job ever recorded, by upper-case state word (the Jobs screen's state pills count from this, all time). */
  readonly by_state?: Readonly<Record<string, number>>;
}

/** The headline job counts in one request. */
export function getJobStats(): Promise<JobStatsView> {
  return call("/api/v2/jobs/stats", "GET");
}

export function jobFacets(): Promise<JobFacetsView> {
  return call("/api/v2/jobs/facets", "GET");
}

/** The same filter as a CSV file (newest first, at most 50 000 rows). */
export async function downloadJobsCsv(params: JobQueryParams): Promise<{ blob: Blob; fileName: string }> {
  const { page: _page, page_size: _pageSize, ...filters } = params;
  const response = await fetch(`/api/v2/jobs/export.csv${jobQueryString(filters)}`, { credentials: "include" });
  if (!response.ok) {
    const error: ApiError = { status: response.status, body: await response.json().catch(() => ({})) };
    throw error;
  }
  const match = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "");
  return { blob: await response.blob(), fileName: match ? match[1] : "nexus-jobs.csv" };
}

// ---------------------------------------------------------------------------------------------
// Administration › Notifications and System (2026-09-22)
// ---------------------------------------------------------------------------------------------

export interface NotificationSettingsView {
  syslog_enabled: boolean;
  syslog_host: string | null;
  syslog_port: number;
  syslog_protocol: "udp" | "tcp";
  syslog_facility: number;
  smtp_enabled: boolean;
  smtp_host: string | null;
  smtp_port: number;
  smtp_starttls: boolean;
  smtp_from: string | null;
  smtp_to: string | null;
  forward_audit_to_syslog: boolean;
  notify_job_failure: boolean;
  /** V193: "masked" (default) sends the AIView pseudonyms in mail and syslog; "raw" sends real device names. */
  notification_identity: "masked" | "raw";
  /** Contract 3.5: the credential-store reference id of the relay login, or null for no login. Never a secret. */
  smtp_credential_ref?: string | null;
  /** notification.mail.mode: "combined" (default) = one alert mail per cycle and recipient set; "per_type" = one mail per type. */
  mail_mode?: "combined" | "per_type";
  updated_at?: string | null;
  routes: NotificationRouteView[];
}

export interface NotificationRouteView {
  type: "admin_event" | "login_security" | "backup_failure" | "job_failure" | "config_change" | "compliance_regression" | "device_health" | "security_scan" | "device_crash_file" | "backup_size_anomaly" | "log_finding_critical" | "generic_device_connection" | "rule_change";
  enabled: boolean;
  recipients: string | null;
  last_sent_at: string | null;
  last_error: string | null;
}

export function getNotificationSettings(): Promise<NotificationSettingsView> {
  return call("/api/v2/config/notifications", "GET");
}

export function saveNotificationSettings(settings: NotificationSettingsView): Promise<NotificationSettingsView> {
  return call("/api/v2/config/notifications", "PUT", settings);
}

export function testNotification(kind: "syslog" | "mail", type?: NotificationRouteView["type"], settings?: NotificationSettingsView): Promise<{ sent: boolean; detail: string }> {
  return call(`/api/v2/config/notifications/test-${kind}`, "POST", type ? { type, settings } : {});
}

export interface PodStatusView {
  readonly name: string;
  readonly component: string;
  readonly phase: string;
  readonly state: string;
  readonly ready: string;
  readonly restarts: number;
  readonly started_at: string | null;
  readonly image_digest: string | null;
  readonly cpu_millicores: number | null;
  readonly cpu_limit_millicores: number | null;
  readonly memory_bytes: number | null;
  readonly memory_limit_bytes: number | null;
  /** The pod's controlling owner (ReplicaSet, StatefulSet, DaemonSet, Job), `null` for a bare pod; absent from older servers. */
  readonly owner_kind?: string | null;
  readonly owner_name?: string | null;
  readonly created_at?: string | null;
}

export interface ModuleStatusView {
  readonly module: string;
  readonly owner: string;
  readonly quarantined_permits: number;
}

/** One measured volume of the disk headroom check; `used_percent` is `df`'s figure, null when it could not be measured. */
export interface DiskVolumeView {
  readonly name: string;
  readonly total_bytes: number | null;
  readonly usable_bytes: number | null;
  readonly used_percent: number | null;
  readonly level: DiskLevel;
}

export type DiskLevel = "ok" | "warning" | "critical" | "unknown";

export interface DiskHeadroomView {
  /** The worst measured level; an unmeasurable volume never makes it worse. */
  readonly level: DiskLevel;
  readonly thresholds: { readonly warning_percent: number; readonly critical_percent: number };
  readonly volumes: readonly DiskVolumeView[];
}

export interface PodsView {
  readonly available: boolean;
  /** Current disk usage against the headroom thresholds (absent from an older service). */
  readonly disk?: DiskHeadroomView;
  readonly reason?: string;
  readonly metrics_note?: string | null;
  readonly read_at: string;
  readonly pods: readonly PodStatusView[];
  readonly modules?: readonly ModuleStatusView[];
  readonly quarantined_by_role?: ReadonlyArray<Pick<ModuleStatusView, "owner" | "quarantined_permits">>;
}

export function getSystemPods(): Promise<PodsView> {
  return readSharedCache("system-pods", SYSTEM_PODS_STALE_MS, () => call("/api/v2/system/pods", "GET"));
}

export interface StorageView {
  readonly read_at: string;
  readonly backups: ReadonlyArray<{ vendor: string; class: string; artefacts: number; devices: number; stored_bytes: number; original_bytes: number; oldest: string | null; newest: string | null }>;
  readonly top_devices: ReadonlyArray<{ device_id: string; hostname: string | null; artefacts: number; stored_bytes: number }>;
  readonly configuration: { artefacts: number; stored_bytes: number; text_in_database_bytes: number };
  readonly database_bytes: number;
  readonly artefact_volume: {
    total_bytes?: number;
    usable_bytes?: number;
    used_percent?: number | null;
    level?: DiskLevel;
    quota_bytes?: number;
    used_bytes?: number;
    remaining_bytes?: number;
    usage_percent?: number;
    near_limit?: boolean;
    quota_exceeded?: boolean;
    warning?: string | null;
    note?: string;
  };
}

export function getSystemStorage(): Promise<StorageView> {
  return call("/api/v2/system/storage", "GET");
}

export type ScanSeverity = "UNKNOWN" | "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface ScanCountCell { readonly new: number; readonly fixed: number; readonly accepted: number; readonly existing: number }

export interface ScanFindingRow {
  readonly tool: string;
  readonly rule: string;
  readonly severity: "CRITICAL" | "HIGH" | "MEDIUM";
  /** A file path, or an image and package. Never a source line, match, secret value or URL. */
  readonly location: string;
  readonly status: "new" | "existing" | "accepted";
  readonly fix_available: boolean;
}

export interface SecurityScanMailState {
  readonly route_enabled: boolean;
  readonly smtp_configured: boolean;
  readonly recipients_configured: boolean;
  readonly delivering: boolean;
  readonly last_sent_at: string | null;
  readonly last_error: string | null;
}

/** The latest daily security scan (GET /api/v2/security/scan-summary/latest). */
export interface SecurityScanSummaryView {
  readonly available: boolean;
  readonly reason?: "NO_DAILY_SUMMARY" | "SUMMARY_UNREADABLE";
  readonly mail: SecurityScanMailState;
  readonly stale_after_hours: number;
  readonly generated_at?: string;
  readonly age_hours?: number;
  readonly stale?: boolean;
  readonly passed?: boolean;
  readonly scan_errors?: number;
  readonly blocking?: number;
  readonly counts?: Readonly<Record<string, Readonly<Record<string, ScanCountCell>>>>;
  /** False for a summary written before the list existed. */
  readonly findings_listed_in_summary?: boolean;
  readonly findings_total?: number;
  readonly findings?: readonly ScanFindingRow[];
  readonly failed?: ReadonlyArray<{ file: string; cause: string }>;
}

export function getSecurityScanSummary(): Promise<SecurityScanSummaryView> {
  return call("/api/v2/security/scan-summary/latest", "GET");
}

// ---------------------------------------------------------------------------------------------
// Overview (OVERVIEW_EXCEPTION_SCREEN_CONTRACT, FROZEN 2026-09-23)
// ---------------------------------------------------------------------------------------------

export type EvidenceState = "OK" | "UNKNOWN" | "READ_FAILED";

export interface EvidenceChip { readonly at: string | null; readonly state: EvidenceState }

export interface CountTile { readonly count: number; readonly of?: number; readonly unknown?: number; readonly terminal_24h?: number; readonly other_terminal_24h?: number; readonly last_at?: string | null; readonly previous?: number | null; /** stale_inventory only (V458): managers old because their reads are paused, not counted. */ readonly reads_paused?: number; readonly state: EvidenceState }

export interface FailureReason { readonly reason: string; readonly count: number; readonly devices: number; readonly job_types: readonly string[]; readonly last_at: string | null }

export interface VersionSlice { readonly label: string | null; readonly count: number }

/**
 * Every section of the overview body except `denominators` is built on its own: a section that threw arrives as
 * `{ state: "READ_FAILED", reason }` with none of its other fields (OverviewService.section), and `attention` and
 * `exceptions` fail together. So every field below a section is optional, and a missing field is UNKNOWN, never 0.
 */
export interface OverviewView {
  readonly generated_at: string;
  readonly masked: boolean;
  readonly denominators: { active_devices: number; enrolled_devices?: number; gateways: number; clusters: number; clusters_enrolled?: number; backup_targets: number };
  readonly evidence: Partial<Record<"inventory" | "configuration" | "compliance" | "backup" | "jobs" | "platform_facts", EvidenceChip>> & { state?: EvidenceState };
  readonly attention: {
    failed_jobs_24h?: CountTile; stale_inventory?: CountTile; cluster_diff?: CountTile; config_changed?: CountTile; backup_missing?: CountTile; managed_not_enrolled?: CountTile;
    state?: EvidenceState;
  };
  readonly exceptions: {
    /** `device_id` is null for a job without a target device (a cluster-level collection); `label` is null for an unknown device. */
    failed_jobs?: { total: number; rows: Array<{ job_id: string; job_type: string; device_id: string | null; label: string | null; cluster?: string | null; terminal_reason: string | null; finished_at: string }>; reasons?: FailureReason[] };
    config_changes?: { total: number; rows: Array<{ device_id: string; label: string | null; cluster?: string | null; run_id: string; sections_latest: number; collected_at: string }> };
    cluster_diff?: { total: number; unknown: number; all_refs: string[]; rows: Array<{ cluster_ref: string; diff_section_count: number; diff_setting_count: number; diff_sections: string[]; computed_at: string }> };
    state?: EvidenceState;
  };
  readonly inventory_age: { lt24h?: number; h24_72?: number; gt72h?: number; never?: number; of?: number; state?: EvidenceState };
  readonly compliance: {
    state: EvidenceState; reason?: string | null; evaluated?: number; of_firewalls?: number; observed_pct?: number; assured_pct?: number;
    coverage_pct?: number; critical_deficiencies?: number; data_gaps?: number; pending_reevaluation?: number;
    frameworks?: Array<{ name: string; pass: number; fail: number; unavailable: number; total: number; score_pct: number }>;
  };
  readonly platform: {
    devices?: number; check_point?: number; palo_alto?: number; clusters?: number;
    hotfix_levels?: Array<{ level: string | null; count: number }>; evidence_at?: string | null; state?: EvidenceState;
    /** Per vendor: major (CP software version / PAN x.y) and minor (CP jumbo take / PAN full version); null label = UNKNOWN. */
    versions?: Record<"check_point" | "palo_alto", { major: VersionSlice[]; minor: VersionSlice[]; model?: VersionSlice[] }>;
  };
  readonly policy_install?: {
    readonly state: EvidenceState; readonly of?: number; readonly today?: number; readonly yesterday?: number;
    readonly days_2_7?: number; readonly older?: number; readonly unknown?: number;
    readonly oldest_at?: string | null; readonly newest_at?: string | null; readonly last_read_at?: string | null;
  };
  readonly nexus: { completed_24h?: number; running?: number; oldest_running_submitted_at?: string | null; last_inventory?: { check_point: string | null; palo_alto: string | null }; state?: EvidenceState };
  /** Executive estate map (EXEC_OVERVIEW_DESIGN_2026_09_25_FABLE.md): every active device and its worst evidenced condition. */
  readonly estate?: EstateView;
}

export type EstateCondition = "critical" | "ageing" | "partly_assessed" | "not_assessed" | "clear";

/** Why a cell is not assessed (OverviewService.estateConditionReason); absent from older payloads. */
export type EstateConditionReason = "not_evaluated" | "no_evidence" | "no_critical_control" | "reads_paused";

export interface EstateView {
  /** Absent, with `counts`, `no_archive`, `compliance_state` and `facts`, when the section failed (state READ_FAILED). */
  readonly state?: EvidenceState;
  readonly devices?: ReadonlyArray<{ device_id: string; hostname: string | null; vendor: string; model: string | null;
    condition: EstateCondition; condition_reason?: EstateConditionReason | null; no_archive: boolean; critical_fail: number | null;
    last_read_at: string | null;
    /** The newest live backup archive and whether the device is a backup target (absent on an older backend). */
    backup_target?: boolean; last_backup_at?: string | null;
    /** A management server whose reads are paused (V458): since when; null or absent otherwise. */
    reads_paused_at?: string | null }>;
  readonly counts?: Readonly<Record<EstateCondition, number>>;
  readonly no_archive?: number;
  readonly compliance_state?: EvidenceState;
  readonly facts?: {
    readonly critical: { k?: number; n?: number; state?: string };
    readonly backups: { a: number; b: number };
    readonly evidence: { r: number; d: number; never: number };
  };
}

/** The estate section when the server built it (devices, counts and facts all present); null when it failed or an older backend sent none. */
export type EstateViewRead = Required<Omit<EstateView, "state">> & Pick<EstateView, "state">;

export function readableEstate(estate: EstateView | null | undefined): EstateViewRead | null {
  return estate && Array.isArray(estate.devices) && estate.counts && estate.facts && typeof estate.no_archive === "number" && estate.compliance_state
    ? (estate as EstateViewRead) : null;
}

export function getOverview(): Promise<OverviewView> {
  return call("/api/v2/overview", "GET");
}

export type { JobWindowStatus } from "../../contracts/dtos";

/** Server-owned device job policy; no local timezone or duration guess. */
export function getJobWindow(): Promise<import("../../contracts/dtos").JobWindowStatus> {
  return readSharedCache("job-window", JOB_WINDOW_STALE_MS, () => call("/api/v2/job-window", "GET"));
}

// ---------------------------------------------------------------------------------------------------------------
// Scheduled jobs: one on/off switch per scheduled job family (Administration > Platform > Scheduled jobs)
// ---------------------------------------------------------------------------------------------------------------

export type ScheduledJobFamilyKey =
  | "discovery_refresh" | "nightly_inventory" | "configuration_refresh" | "ha_readiness" | "scheduled_backup" | "system_log_collection";

export interface ScheduledJobFamily {
  /** One of {@link ScheduledJobFamilyKey}; kept a string so a family the server adds later still renders. */
  readonly family: ScheduledJobFamilyKey | (string & {});
  readonly label: string;
  readonly description: string;
  readonly cadence: string;
  /** The stored on/off for this family. */
  readonly enabled: boolean;
  /** The effective state. LOCKED: a deployment switch stops the family whatever the stored toggle says. */
  readonly state: "ON" | "OFF" | "LOCKED" | (string & {});
  readonly lock_reason: string | null;
  /**
   * True only when the state is ON and nothing else stops the family. ON with `will_run` false is "ON, but idle"
   * (today: scheduled backup while the backup policy schedule is off); `note` says why.
   */
  readonly will_run: boolean;
  readonly note: string | null;
  readonly window_open_now: boolean;
  /** True when the window is open and the family admits work all through it: switched ON now, it may start within a minute. */
  readonly resumes_in_open_window?: boolean;
  /** ISO-8601 instant with offset: the family's next window start, also when OFF or LOCKED (the window it would use). */
  readonly next_window_at: string | null;
  /** The last job this family's scheduler submitted; null if never. */
  readonly last_run_at: string | null;
  /** Null when never changed since the seed; a USR- token under the masked view. */
  readonly changed_by: string | null;
  readonly changed_at: string | null;
  /** Free text; withheld (null) under the masked view. */
  readonly reason: string | null;
}

export interface ScheduledJobsView {
  /** The deployment switch named by `master_env`. False locks every family. */
  readonly master_enabled: boolean;
  readonly master_env: string;
  /** Decided by the server: the caller is security_admin or operation_admin and not the masked viewer. */
  readonly can_write: boolean;
  /** True for the aiview persona: actors are tokens and reasons are withheld. */
  readonly masked: boolean;
  readonly business_hours: { readonly start: string; readonly end: string; readonly zone: string; readonly inside_now: boolean } | null;
  readonly families: readonly ScheduledJobFamily[];
}

/** The updated family plus what switching it OFF cleaned up (both 0 when it was switched ON). */
export interface ScheduledJobFamilyUpdate extends ScheduledJobFamily {
  readonly cancelled_jobs: number;
  readonly closed_runs: number;
}

export const getScheduledJobs = () => call<ScheduledJobsView>("/api/v2/config/scheduled-jobs", "GET");

/**
 * Turns one family on or off. Inside business hours the server answers 409 BUSINESS_HOURS_CONFIRM_REQUIRED and
 * {@link call} asks the shared confirmation, then repeats the request once with the acknowledgement header.
 */
export const setScheduledJobFamily = (family: string, enabled: boolean, reason: string) =>
  call<ScheduledJobFamilyUpdate>(`/api/v2/config/scheduled-jobs/${encodeURIComponent(family)}`, "PUT", { enabled, reason });

/** `GET /api/v2/estate/as-of?at=<ISO>`: stored evidence as of a moment (Estate Rewind). Read-only; names masked server-side for aiview. */
export interface EstateAsOfFigure {
  readonly state?: string;
  readonly verdict?: string;
  readonly reason?: string | null;
  readonly evidence_at?: string | null;
  readonly age_seconds?: number | null;
  readonly pass_count?: number | null;
  readonly fail_count?: number | null;
  readonly no_evidence_count?: number | null;
  readonly critical_fail_count?: number | null;
}

export interface EstateAsOfUnit {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly vendor?: string | null;
  readonly role?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly enrolled_at_moment?: boolean;
  readonly failover?: EstateAsOfFigure;
  readonly backup?: EstateAsOfFigure;
  readonly compliance?: EstateAsOfFigure;
}

export interface EstateAsOfView {
  readonly as_of: string;
  readonly generated_at: string;
  readonly masked?: boolean;
  readonly warnings?: ReadonlyArray<{ readonly code?: string; readonly message?: string }>;
  readonly units: readonly EstateAsOfUnit[];
}

export const getEstateAsOf = (at: string) =>
  call<EstateAsOfView>(`/api/v2/estate/as-of?at=${encodeURIComponent(at)}`, "GET");

// ---------------------------------------------------------------------------------------------------------------
// Administration › Credential store, device registry, discovery and SSH trust (moved from the devices module, module
// structure step 2: these routes are platform-shared administration routes).
// ---------------------------------------------------------------------------------------------------------------

/**
 * 2026-09-14 PO decision record CS-1..CS-5: credential store administration.
 * `secret`/`passphrase` are write-only on every call below -- no function
 * here, and no server response it reads, ever returns one back.
 */
export interface SnmpSettings {
  readonly securityLevel: "noAuthNoPriv" | "authNoPriv" | "authPriv";
  readonly authProtocol: string | null;
  readonly privProtocol: string | null;
}

export interface CredentialView {
  readonly credential_id: string;
  readonly credential_reference_id: string;
  readonly display_name: string;
  readonly kind: "ssh_password" | "ssh_private_key" | "api_password" | "snmp_v1_v2c" | "snmp_v3";
  readonly snmp?: SnmpSettings;
  readonly community?: "set" | "not set";
  readonly auth_secret?: "set" | "not set";
  readonly priv_secret?: "set" | "not set";
  readonly username: string;
  readonly allows_check_point: boolean;
  readonly allows_palo_alto: boolean;
  readonly created_at: string;
  readonly secret_set_at: string;
}

export function listCredentials(): Promise<{ credentials: CredentialView[] }> {
  return call("/credentials", "GET");
}

export function createCredential(
  displayName: string,
  kind: string,
  username: string,
  allowsCheckPoint: boolean,
  allowsPaloAlto: boolean,
  secret: string,
  passphrase: string,
  snmp?: SnmpSettings,
): Promise<CredentialView> {
  return call("/credentials", "POST", {
    display_name: displayName,
    kind,
    username,
    allows_check_point: allowsCheckPoint,
    allows_palo_alto: allowsPaloAlto,
    secret,
    passphrase: passphrase || undefined,
    snmp,
  });
}

export function replaceCredentialSecret(
  credentialId: string,
  secret: string,
  passphrase: string,
  snmp?: SnmpSettings,
  usernameOverride?: string,
): Promise<CredentialView> {
  return call("/credentials/replace-secret", "POST", {
    credential_id: credentialId,
    username: usernameOverride,
    secret,
    passphrase: passphrase || undefined,
    snmp,
  });
}

export function deleteCredential(credentialId: string): Promise<{ credential_id: string; deleted: boolean }> {
  return call("/credentials/delete", "POST", { credential_id: credentialId });
}

export interface AddDeviceSingleResult {
  readonly device_id: string;
  /** Null for a vendor with no enrollment check: the device is registered DRAFT and no job runs. */
  readonly job_id: string | null;
  readonly enrollment_state: "DRAFT";
}

export function addDeviceSingle(
  address: string,
  role: DeviceRole,
  vendor: Vendor,
  credentialReferenceId: string,
  exportPassphraseCredentialReferenceId?: string,
): Promise<AddDeviceSingleResult> {
  // One call, one transaction: the device, its export passphrase (Radware) and its confirm job, or none of them.
  return invalidateDevicesAfter(call("/devices/add-single", "POST", {
    address,
    role,
    vendor,
    credential_reference_id: credentialReferenceId,
    ...(exportPassphraseCredentialReferenceId ? { export_passphrase_credential_reference_id: exportPassphraseCredentialReferenceId } : {}),
  }));
}

/** Replace a device's login credential (a reference, never a value); the next job uses it. */
export function setDeviceCredential(deviceId: string, credentialReferenceId: string): Promise<{ ok: boolean; changed: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/credential`, "PUT", { credential_reference_id: credentialReferenceId }));
}

export type BackupDisposition = "KEEP" | "REMOVE";

export function deleteDevice(deviceId: string, backupDisposition?: BackupDisposition): Promise<{ deleted: boolean; device_id: string; backup_artefact_count: number }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/delete`, "POST",
    backupDisposition ? { backup_disposition: backupDisposition } : undefined));
}

/** V64: bind a credential-store reference as a device's second secret (Radware's export passphrase); never a value. */
export function setDeviceSecret(deviceId: string, purpose: "export_passphrase" | "backup_receiver", credentialReferenceId: string): Promise<{ ok: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/secrets/${purpose}`, "POST", { credential_reference_id: credentialReferenceId }));
}

/**
 * Discovery from the UI (14F section 3): the management-server toggle's own
 * three routes. `outcome_summary` is counts-only (PR-3); a candidate row's
 * `own_address`/`management_address`/`display_name` are CLASS 2 and shown
 * only here, never logged. `import_outcome` is `null` until import runs.
 */
export type DiscoveryRunState = "REQUESTED" | "RUNNING" | "FINISHED" | "FAILED";

export interface DiscoveryCandidate {
  readonly candidate_id: string;
  readonly kind: string;
  readonly importable: boolean;
  readonly display_name: string | null;
  readonly own_address: string | null;
  readonly management_address: string | null;
  readonly cluster_reference: string | null;
  readonly parent_candidate_id: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly connection_state: string | null;
  readonly import_outcome: "new" | "already_imported" | "conflicting" | null;
  /**
   * The read-time RD-5 projection (NXS-LOCAL-0173 AC-1): what the device
   * registry says right now, computed on every read -- distinct from
   * `import_outcome` above, which stays `null` until an import runs and then
   * records what that import actually did.
   */
  readonly registry_state: "new" | "already_imported" | "conflicting";
  readonly existing_device_id: string | null;
}

export interface DiscoveryRunView {
  readonly run_id: string;
  readonly vendor: Vendor;
  readonly state: DiscoveryRunState;
  readonly job_id: string | null;
  readonly outcome_summary: Record<string, number>;
  readonly candidates: DiscoveryCandidate[];
}

export interface StartDiscoveryRunResult {
  readonly run_id: string;
  readonly job_id: string;
}

export function startDiscoveryRun(
  managementAddress: string,
  vendor: Vendor,
  credentialReferenceId: string,
): Promise<StartDiscoveryRunResult> {
  return call("/discovery/runs", "POST", {
    management_address: managementAddress,
    vendor,
    credential_reference_id: credentialReferenceId,
  });
}

export function getDiscoveryRun(runId: string): Promise<DiscoveryRunView> {
  return call(`/discovery/runs/${encodeURIComponent(runId)}`, "GET");
}

export interface DiscoveryImportResult {
  readonly candidate_id: string;
  readonly outcome: "new" | "already_imported" | "conflicting" | "refused";
  readonly device_id: string | null;
  readonly job_id: string | null;
  readonly reason: string | null;
}

export function importDiscoveryCandidates(
  runId: string,
  candidateIds: string[],
  credentialReferenceId?: string,
  exportPassphraseCredentialReferenceId?: string,
): Promise<{ results: DiscoveryImportResult[] }> {
  return invalidateDevicesAfter(call(`/discovery/runs/${encodeURIComponent(runId)}/import`, "POST", {
    candidate_ids: candidateIds,
    credential_reference_id: credentialReferenceId,
    // Radware discovery (2026-09-24): Radware DefensePro imports carry the export passphrase credential (one for the selection)
    ...(exportPassphraseCredentialReferenceId ? { export_passphrase_credential_reference_id: exportPassphraseCredentialReferenceId } : {}),
  }));
}

export interface SshHostKeyObservation {
  observation_id: string; device_id: string | null; hostname: string;
  key_algorithm: string; presented_fingerprint: string; expected_fingerprint_prefix: string;
  first_seen: string; last_seen: string; seen_count: number; status: "OPEN" | "ACCEPTED" | "REJECTED";
  strict_refusal: boolean; ssh_identity_unverified: boolean; model: string | null; software_version: string | null;
  serial_number: string | null; management_source: string;
}

export interface SshHostKeyView { mode: "WARN" | "STRICT"; observations: SshHostKeyObservation[] }

export async function getSshHostKeyView(deviceId?: string): Promise<SshHostKeyView> {
  const view = await call<SshHostKeyView>(`/api/v2/ssh-trust${deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ""}`, "GET");
  if (!Array.isArray(view.observations) || !["WARN", "STRICT"].includes(view.mode)) throw new Error("INVALID_SSH_TRUST_RESPONSE");
  return view;
}

export const setSshTrustMode = (mode: "WARN" | "STRICT") => call("/api/v2/ssh-trust/mode", "PUT", { mode });

export const acceptSshHostKey = (id: string, confirmation: string) => invalidateDevicesAfter(call(
  `/api/v2/ssh-trust/observations/${encodeURIComponent(id)}/accept`, "POST", { confirmation }));

export const rejectSshHostKey = (id: string) => invalidateDevicesAfter(call(
  `/api/v2/ssh-trust/observations/${encodeURIComponent(id)}/reject`, "POST"));

// ---------------------------------------------------------------------------------------------------------------
// Log detection settings and catalogs (Administration; moved from the operations module, module structure step 2).
// ---------------------------------------------------------------------------------------------------------------

export interface LogDetectionSettings {
  readonly enabled: boolean;
  readonly shadow_until: string | null;
  readonly shadow: boolean;
  readonly p2_enabled: boolean;
  readonly p2_runs: boolean;
  /** Send one syslog line and one mail row per CRITICAL card of the closed list; off by default (V337). */
  readonly notify_critical: boolean;
  /** Fleet finding: the same new template first counted on at least this many devices of one vendor within 24 h (V340). */
  readonly fleet_finding_min_devices: number;
  /** Alert budget targets (design section 7.2): a tuning target, not a filter (V340). */
  readonly budget_median_device_week: number;
  readonly budget_p95_device_week: number;
  readonly budget_fleet_day: number;
  /** Fleet finding: the first-seen days of one finding may be at most this many days apart; 1 is "within 24 hours". PROVISIONAL. */
  readonly fleet_finding_spread_days: number;
  /** Coverage: a window with more unparsed lines than this share (basis points of lines, 500 = 5 %) is UNPARSED_HIGH. PROVISIONAL (V383). */
  readonly unparsed_share_bp: number;
  /** Layer C: corrected memory error lines on one slot-label token in one device-local day that raise the memory card. PROVISIONAL (V384). */
  readonly card_ce_threshold: number;
  /** Layer C: io.error lines in one device-local hour that raise the disk card. PROVISIONAL (V384). */
  readonly card_io_error_threshold: number;
  /** Findings of one device and one template at most this many minutes apart form one incident; applies to evaluations made after a change. PROVISIONAL (V387). */
  readonly incident_gap_minutes: number;
  /** Minutes after a software upgrade or policy install in which a layer B finding is EXPECTED_WINDOW, capped INFO; applies to evaluations made after a change (V390). */
  readonly expected_window_minutes: number;
  /** The default and the technical range of each tuning number. */
  readonly tuning_limits: LogDetectionTuningLimits;
  /** Retention (design section 8.5, V356): event counts older than this many days are rolled up to days. */
  readonly retention_event_count_days: number;
  /** Findings, roll-ups, coverage and finding actions older than this many days are removed; an open finding is kept. */
  readonly retention_keep_days: number;
  /** The default and the technical range of each retention age, in days. */
  readonly retention_limits: LogDetectionRetentionLimits;
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write?: boolean;
}

export type LogDetectionTuningKey =
  | "fleet_finding_min_devices"
  | "budget_median_device_week"
  | "budget_p95_device_week"
  | "budget_fleet_day"
  | "fleet_finding_spread_days"
  | "unparsed_share_bp"
  | "card_ce_threshold"
  | "card_io_error_threshold"
  | "incident_gap_minutes"
  | "expected_window_minutes";

export type LogDetectionRetentionKey = "retention_event_count_days" | "retention_keep_days";

export type LogDetectionRetentionLimits = Readonly<Record<LogDetectionRetentionKey, LogDetectionTuningLimit>>;

export interface LogDetectionTuningLimit {
  readonly default: number;
  readonly min: number;
  readonly max: number;
}

export type LogDetectionTuningLimits = Readonly<Record<LogDetectionTuningKey, LogDetectionTuningLimit>>;

export interface LogDetectionSettingsPatch {
  readonly enabled?: boolean;
  readonly shadow_days?: number;
  readonly p2_enabled?: boolean;
  readonly notify_critical?: boolean;
  readonly fleet_finding_min_devices?: number;
  readonly budget_median_device_week?: number;
  readonly budget_p95_device_week?: number;
  readonly budget_fleet_day?: number;
  readonly fleet_finding_spread_days?: number;
  readonly unparsed_share_bp?: number;
  readonly card_ce_threshold?: number;
  readonly card_io_error_threshold?: number;
  readonly incident_gap_minutes?: number;
  readonly expected_window_minutes?: number;
  readonly retention_event_count_days?: number;
  readonly retention_keep_days?: number;
}

export interface LogCatalogSummary {
  readonly catalog_version: string;
  readonly state: "DRAFT" | "FROZEN" | (string & {});
  readonly previous_version: string | null;
  readonly template_count: number;
  readonly digest: string;
  readonly created_at: string | null;
  readonly frozen_at: string | null;
}

export interface LogCatalogBuildState {
  readonly state: "IDLE" | "RUNNING" | "DONE" | "REFUSED" | "FAILED" | (string & {});
  readonly from?: string;
  readonly to?: string;
  readonly started_at?: string;
  readonly finished_at?: string;
  readonly reason?: string;
  readonly catalog_version?: string | null;
  readonly templates?: number;
  readonly chunks_read?: number;
  readonly chunks_skipped?: number;
  readonly digest?: string | null;
}

export interface LogCatalogListAnswer {
  readonly catalogs: readonly LogCatalogSummary[];
  readonly active: string | null;
  readonly build: LogCatalogBuildState;
  readonly note: string;
}

export interface LogCatalogDiffShareEntry {
  readonly template_id: string;
  readonly source_key: string;
  readonly line_share: number;
}

export interface LogCatalogDiffPayload {
  readonly from_version?: string | null;
  readonly to_version?: string;
  readonly added?: readonly LogCatalogDiffShareEntry[];
  readonly removed?: readonly LogCatalogDiffShareEntry[];
  readonly merged?: readonly (LogCatalogDiffShareEntry & { readonly from: readonly string[] })[];
  readonly split?: readonly (LogCatalogDiffShareEntry & { readonly into: readonly string[]; readonly history: string })[];
  readonly class_changes?: readonly {
    readonly template_id: string;
    readonly class_from: string;
    readonly class_to: string;
    readonly s_from: number;
    readonly s_to: number;
    readonly marker_from: string | null;
    readonly marker_to: string | null;
    /** True when a security admin reclassified this template in the DRAFT (design section 7.3). */
    readonly reclassified?: boolean;
  }[];
  readonly mapping?: Readonly<Record<string, readonly string[]>>;
  readonly marker_list?: { readonly from: string; readonly to: string };
  readonly normaliser?: { readonly from: string; readonly to: string };
  readonly masking_rule_set?: { readonly from: string; readonly to: string };
  readonly counts?: {
    readonly templates_from: number;
    readonly templates_to: number;
    readonly added: number;
    readonly removed: number;
    readonly merged: number;
    readonly split: number;
    readonly class_changes: number;
  };
}

export interface LogCatalogManifest {
  readonly catalog_version?: string;
  readonly normaliser_version?: string;
  readonly vocabulary_version?: string;
  readonly masking_rule_set?: string;
  readonly marker_list_version?: string;
  readonly drain?: { readonly depth: number; readonly similarity: number; readonly max_children?: number; readonly max_clusters_per_source?: number; readonly max_tokens?: number };
  readonly training_window?: { readonly from: string; readonly to: string; readonly time_basis: string };
  readonly sources?: readonly string[];
  readonly source_lines?: Readonly<Record<string, number>>;
  readonly cohort_devices?: Readonly<Record<string, number>>;
  readonly chunks?: number;
  readonly lines?: number;
  readonly unparsed_lines?: number;
  readonly overflow_lines?: number;
  readonly outside_window_lines?: number;
  readonly truncated?: boolean;
  readonly truncated_reason?: string | null;
  readonly template_count?: number;
  readonly baseline_grain?: string;
  readonly segments?: string;
}

export interface LogCatalogDetailAnswer {
  readonly catalog_version?: string;
  readonly state?: string;
  readonly previous_version?: string | null;
  readonly manifest?: LogCatalogManifest | null;
  readonly diff: LogCatalogDiffPayload | null;
  readonly class_counts?: Readonly<Record<string, Readonly<Record<string, number>>>>;
}

export interface LogCatalogFreezeAnswer {
  readonly catalog_version: string;
  readonly state: string;
  readonly previous_version: string | null;
  readonly digest: string;
  readonly diff: LogCatalogDiffPayload | null;
}

export const getLogDetectionSettings = () =>
  call<LogDetectionSettings>("/api/v2/config/log-detection", "GET");

export const saveLogDetectionSettings = (patch: LogDetectionSettingsPatch) =>
  call<LogDetectionSettings>("/api/v2/config/log-detection", "PUT", patch);

export const listLogCatalogs = () =>
  call<LogCatalogListAnswer>("/api/v2/config/log-detection/catalogs", "GET");

export const getLogCatalogDetail = (version: string, from?: string) =>
  call<LogCatalogDetailAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}${from ? `?from=${encodeURIComponent(from)}` : ""}`,
    "GET",
  );

export const startLogCatalogBuild = (window: { readonly from: string; readonly to: string }) =>
  call<LogCatalogBuildState>("/api/v2/config/log-detection/catalogs", "POST", window);

export const freezeLogCatalog = (version: string) =>
  call<LogCatalogFreezeAnswer>(`/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/freeze`, "POST", {});

// Templates of one catalog version and the reclassification of a DRAFT template (design section 7.3; CLI
// `log-templates-draft`, `log-template-reclassify`). Vocabulary form only, never a log line; the reason is operator free text.
export type LogTemplateClass = "MARKER" | "VENDOR_SEVERITY" | "UNCLASSED";

export interface LogCatalogTemplate {
  readonly template_id: string;
  readonly source_key: string;
  readonly template_text: string;
  readonly template_class: LogTemplateClass;
  readonly s_weight: number;
  readonly marker_id: string | null;
  readonly provenance: string;
  readonly prevalence_devices: number;
  readonly cohort_devices: number;
  readonly line_count: number;
  readonly reclassified: boolean;
  readonly reclassified_reason?: string;
  readonly reclassified_at?: string | null;
  /** Lines / usable days summed over the devices that have the template (one decimal); null with NOT_MEASURED when unread or nothing to divide. */
  readonly lines_per_day?: number | null;
  readonly lines_per_day_state?: "OK" | "NOT_MEASURED";
  /** Devices with a baseline row of the template, and the chronic ones (present on at least 80 % of at least 7 usable days). */
  readonly stat_devices?: number | null;
  readonly chronic_devices?: number | null;
  readonly chronic_share?: number | null;
  readonly chronic_state?: "OK" | "NO_BASELINE" | "NOT_MEASURED";
  /** Active suppressions whose rule is this template or its marker; null with NOT_MEASURED when the read failed. */
  readonly active_suppressions?: number | null;
  readonly suppressions_state?: "OK" | "NOT_MEASURED";
  /** Scenario cards derived from this template's marker (fixed ids and names); [] when none; absent in an older answer. */
  readonly linked_cards?: readonly LogCatalogLinkedCard[];
}

export interface LogCatalogLinkedCard {
  readonly card_id: string;
  readonly name: string;
}

export interface LogCatalogTemplatesAnswer {
  readonly catalog_version: string;
  readonly state: string;
  /** Templates matching the filter (all pages). */
  readonly matching: number;
  readonly shown: number;
  /** Matching templates not shown ("+N more"). */
  readonly more: number;
  readonly limit: number;
  readonly templates: readonly LogCatalogTemplate[];
}

export interface LogTemplateReclassifyRequest {
  readonly s_weight?: number;
  readonly template_class?: LogTemplateClass;
  readonly reason: string;
}

export interface LogTemplateReclassifyAnswer {
  readonly catalog_version: string;
  readonly template_id: string;
  readonly from: { readonly template_class: LogTemplateClass; readonly s_weight: number };
  readonly to: { readonly template_class: LogTemplateClass; readonly s_weight: number };
  readonly reclassified: boolean;
  readonly digest: string;
  readonly warning?: string;
}

export const listLogCatalogTemplates = (
  version: string,
  filter: { readonly source?: string; readonly q?: string; readonly limit?: number } = {},
) => {
  const pairs: string[] = [];
  if (filter.source) pairs.push(`source=${encodeURIComponent(filter.source)}`);
  if (filter.q) pairs.push(`q=${encodeURIComponent(filter.q)}`);
  if (filter.limit) pairs.push(`limit=${filter.limit}`);
  return call<LogCatalogTemplatesAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/templates${pairs.length ? `?${pairs.join("&")}` : ""}`,
    "GET",
  );
};

export const reclassifyLogTemplate = (version: string, templateId: string, body: LogTemplateReclassifyRequest) =>
  call<LogTemplateReclassifyAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/reclassify`,
    "POST",
    { template_id: templateId, ...body },
  );

// ---------------------------------------------------------------------------------------------------------------
// Operations › Event trigger (`GET /api/v2/event-trigger/status`; docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md §7).
// Read-only: the kill-switch state, the liveness of each event source and the per-unit trigger state. Names arrive
// already projected by the server (pseudonyms and keyed tokens for aiview); the page never decides masking.
// ---------------------------------------------------------------------------------------------------------------

export interface EventTriggerStatusUnitRow {
  readonly unitKind: string;
  readonly displayName: string;
  readonly vendor: string;
  readonly livenessState: string;
  readonly livenessHealthy: boolean;
  readonly lastDeviceEventAt: string | null;
  readonly lastReceivedAt: string | null;
  readonly lastPolicyCollectedAt: string | null;
  readonly pendingDeferState: string;
  readonly pendingStatusText: string | null;
  readonly triggerDueAt: string | null;
  readonly noChangeEventsFlag: boolean;
  readonly noChangeEventsCode: string | null;
  readonly noChangeEventsMessage: string | null;
  readonly noChangeEventsAlarm: boolean;
}

export interface EventTriggerStatusSourceRow {
  readonly sourceRef: string;
  readonly vendor: string;
  readonly transport: string;
  readonly livenessState: string;
  readonly livenessHealthy: boolean;
  readonly lastEventAt: string | null;
  readonly lastHeartbeatAt: string | null;
  /** When the newest frame of this source arrived, whatever became of it (in memory, since the service started); absent on an older server. */
  readonly lastReceivedAt?: string | null;
  /** Optional label of the domain the source belongs to; absent on an older server. */
  readonly domainLabel?: string | null;
  /** Events counted per word since the pod started (in memory, not stored); a null or missing record is not measured, never zero. */
  readonly countsSinceStart?: Readonly<Record<string, number>> | null;
  /**
   * The stored hourly counters of the whole lookback summed per closed outcome word (they survive a pod restart); absent or `null` =
   * not measured, never zeros. Words and counts only.
   */
  readonly outcomeWindow?: EventTriggerStatusOutcomeWindow | null;
  /** Stored event rows of the last 24 hours (durable store); absent = not reported, `null` = the store could not be read (never zero). */
  readonly eventsStoredTotal24h?: number | null;
  /** The per-source debounce scope; absent = not reported. `UNKNOWN` carries a `reason` word. */
  readonly scope?: EventTriggerStatusScope | null;
  /** The liveness window in use with the age of its evidence ("No heartbeat for 20 min, window 15 min"); absent or null = no window applies to this source. */
  readonly livenessWindowNote?: string | null;
  /** What the source's events re-read and the newest read one of them started; absent or `null` = not known. */
  readonly trigger?: EventTriggerSourceTrigger | null;
}

export interface EventTriggerSourceTrigger {
  /** `null` = the source is not bound to a management server, so its events start nothing. */
  readonly binding: {
    readonly managerDeviceId: string;
    readonly managerName: string | null;
    /** `null` = the whole manager (changed domains only). */
    readonly domainRef: string | null;
    readonly domainName: string | null;
  } | null;
  /** `null` = no event of this source has started a read. */
  readonly latestRead: { readonly jobId: string; readonly state: string; readonly submittedAt: string | null } | null;
}

/** A management server a Check Point source may be bound to, with the domains a policy is stored for. */
export interface EventTriggerManagerOption {
  readonly managerDeviceId: string;
  readonly name: string;
  readonly domains: readonly { readonly domainRef: string; readonly name: string | null }[];
}

export interface EventTriggerStatusOutcomeWindow {
  /** The lookback in force, in days (the audited degraded-lookback setting). */
  readonly days: number;
  /** Every closed receiver outcome word of the lookback; 0 is a counted 0 only when `measured`. */
  readonly counts: Readonly<Record<string, number>>;
  /** At least one receiver flush heartbeat was stored in the lookback, so the receiver was up and a 0 is a counted 0. */
  readonly measured: boolean;
  /** The newest stored hour that carries a flush heartbeat (the age of the evidence); the newest hour can be short by the last flush interval. */
  readonly newestHourCounted: string | null;
}

export interface EventTriggerStatusScope {
  readonly state: "IDLE" | "DEBOUNCING" | "UNKNOWN";
  readonly triggerDueAt: string | null;
  readonly maxDueAt: string | null;
  /** Says when a remembered change starts a read. */
  readonly note: string;
  readonly reason: string | null;
}

export type EventTriggerReceiverTransport = "UDP" | "TCP";
export type EventTriggerReceiverProblem = "NONE" | "NOT_CONFIGURED" | "BIND_FAILED" | "DEDUPE_KEY_MISSING";

export interface EventTriggerReceiverSetting {
  readonly transport: EventTriggerReceiverTransport | null;
  readonly port: number | null;
}

/** The syslog receiver as the server reports it; a missing or `null` receiver means it could not be read (UNKNOWN). */
export interface EventTriggerReceiver {
  readonly configured: EventTriggerReceiverSetting;
  readonly effective: EventTriggerReceiverSetting;
  readonly listening: boolean;
  readonly problem: EventTriggerReceiverProblem;
  /** Closed words, e.g. `PRIVILEGED_PORT`. */
  readonly warnings: readonly string[];
  /** The server's own decision whether this session may change the receiver, the sources and the kill switches. */
  readonly mayWrite: boolean;
}

export interface EventTriggerStatusTraffic {
  readonly countedSince: string;
  readonly unenrolledRfc1918: number;
  readonly unenrolledOtherIpv4: number;
  readonly unenrolledIpv6: number;
  readonly refusedRateLimited: number;
  readonly refusedQueueFull: number;
  readonly refusedFloodFuse: number;
}

/** Events per submit-decision outcome in the last 24 h, counted in memory since `countedSince`; counts only. */
export interface EventTriggerDecisionOutcomes {
  readonly countedSince: string;
  readonly last24h: Readonly<Record<string, number>>;
}

/** Counts of the silent publish trial over the retained results; no id. */
export interface EventTriggerSilentTrial {
  readonly judged: number;
  readonly wouldRead: number;
  /** Results by the closed word why they are not determined. */
  readonly notDetermined: Readonly<Record<string, number>>;
  readonly waitingForRead: number;
  readonly match: number;
  readonly missed: number;
  readonly extra: number;
  /** Results that could not be compared, by closed word. */
  readonly notEvaluable: Readonly<Record<string, number>>;
  readonly uidFound: number;
  readonly uidNotFound: number;
  /** What the newest publish did; null: none received. Absent: not reported. */
  readonly lastPublish?: EventTriggerLastPublish | null;
}

export interface EventTriggerLastPublish {
  readonly publishedAt: string;
  /** JUDGING, PENDING, STARTED, NOT_STARTED or NOT_RECORDED. */
  readonly state: string;
  /** Closed word why a read waits or was not started. */
  readonly reason: string | null;
  /** Policies listed for a read. */
  readonly policies: number;
  /** Reads started. */
  readonly started: number;
  /** A policy outside the list stores a changed object; absent: not reported. */
  readonly objectElsewhere?: boolean;
}

export interface EventTriggerStatus {
  readonly masked: boolean;
  readonly generatedAt: string;
  readonly killSwitch: {
    readonly globalEnabled: boolean;
    readonly haltedVendors: readonly string[];
    readonly haltedVendorsMore: number;
    readonly haltedSources: readonly string[];
    readonly haltedSourcesMore: number;
    readonly failClosedUnknown: boolean;
  };
  /** False when the server could not read the event source status: UNKNOWN, no claim about configured sources. */
  readonly sourceStatusAvailable: boolean;
  readonly eventSourceConfigured: boolean;
  readonly emptyStateMessage: string | null;
  readonly fallbackMessage: string;
  readonly sources: readonly EventTriggerStatusSourceRow[];
  readonly sourcesMore: number;
  readonly projection: {
    readonly masked: boolean;
    readonly projectedAt: string;
    readonly units: readonly EventTriggerStatusUnitRow[];
    readonly fleetCoverageByVendor: Readonly<Record<string, { readonly vendor: string; readonly healthyLiveUnits: number; readonly totalUnits: number }>>;
  };
  readonly unitsMore: number;
  /** `null`: the counters are not measured (never zero). */
  readonly traffic: EventTriggerStatusTraffic | null;
  /** Absent (older server) or `null`: the receiver state could not be read, which is UNKNOWN, never "not listening". */
  readonly receiver?: EventTriggerReceiver | null;
  /** Absent or `null`: decision counts are not measured (never zero). */
  readonly decisionOutcomes?: EventTriggerDecisionOutcomes | null;
  /** Sent only to a session that may change the sources; absent or empty otherwise. */
  readonly managerOptions?: readonly EventTriggerManagerOption[];
  /** The DEGRADED lookback in days the stored receiver counters were read with (operator setting); absent on an older server. */
  readonly degradedLookbackDays?: number;
  /** True when the counter retention cut the lookback: the screen says "lookback limited by counter retention". */
  readonly degradedLookbackLimitedByRetention?: boolean;
  /** True when the setting could not be read and the shipped 7 days apply. */
  readonly degradedLookbackSettingUnreadable?: boolean;
  /** Absent (older server) or `null`: the silent trial counts are not known (never zero). */
  readonly silentTrial?: EventTriggerSilentTrial | null;
}

export const getEventTriggerStatus = () => call<EventTriggerStatus>("/api/v2/event-trigger/status", "GET");

// Event trigger settings writes (security_admin; PO record 2026-12-02 section 2.1). Each write is one request, the status
// is re-read afterwards and is the only source of truth; a refusal is a 4xx `{ code, message }` the screen shows as sent.

export interface EventTriggerReceiverPut {
  readonly transport: EventTriggerReceiverTransport | "NONE";
  readonly port: number | null;
  readonly reason: string;
}

export interface EventTriggerSourcePost {
  readonly sourceId: string;
  /** CHECK_POINT, PALO_ALTO, PANORAMA, FORTIGATE, FORTIMANAGER or CISCO_ASA; absent = CHECK_POINT. */
  readonly vendor?: string;
  readonly sourceAddress: string;
  readonly domainLabel: string | null;
  /** The management server whose policy the source's events re-read, and optionally one of its domains. */
  readonly managerId?: string;
  readonly managerDomainRef?: string;
  readonly reason: string;
}

export type EventTriggerKillSwitchLevel = "GLOBAL" | "VENDOR" | "EVENT_SOURCE";

export interface EventTriggerKillSwitchPut {
  readonly level: EventTriggerKillSwitchLevel;
  readonly key: string;
  readonly enabled: boolean;
  readonly reason: string;
}

// Pilot measurement (`GET /api/v2/event-trigger/pilot-measurement?days=N`, N 1 to 14) and receiver rate caps
// (`GET` and `PUT /api/v2/event-trigger/receiver-limits`). Both answer in snake_case. Either route may be absent on an older
// server: a 404, a missing field or a null reads as "not reported", never as zero, healthy or OK.

export type EventTriggerPilotDayState = "COMPLETE" | "INCOMPLETE" | "NOT_RECORDED";

export interface EventTriggerPilotSourceRow {
  /** Opaque reference, as the server sends it (a keyed token for aiview). */
  readonly source_ref: string;
  readonly frames_by_outcome: Readonly<Record<string, number>> | null;
}

export interface EventTriggerPilotDay {
  readonly date: string;
  readonly partial: boolean;
  readonly hours_recorded: number;
  readonly hours_expected: number;
  readonly hours_missing: number;
  readonly state: EventTriggerPilotDayState;
  /** `null` when the day is NOT_RECORDED: unknown, never zero. */
  readonly frames_by_outcome: Readonly<Record<string, number>> | null;
  readonly accepted_share_percent?: number | null;
  readonly source_frames_by_outcome?: readonly EventTriggerPilotSourceRow[] | null;
  readonly sources_omitted?: number | null;
  readonly unenrolled_frames_by_outcome?: Readonly<Record<string, number>> | null;
}

export interface EventTriggerPilotMeasurement {
  readonly generated_at: string;
  readonly window_days: number;
  readonly window_first_date: string;
  readonly window_last_date: string;
  readonly time_basis: string;
  readonly retention_days: number;
  readonly frames_by_outcome_note: string;
  readonly days: readonly EventTriggerPilotDay[];
}

export const getEventTriggerPilotMeasurement = (days: number) =>
  call<EventTriggerPilotMeasurement | { readonly masked: boolean; readonly body: EventTriggerPilotMeasurement }>(
    `/api/v2/event-trigger/pilot-measurement?days=${encodeURIComponent(String(days))}`, "GET");

export type EventTriggerLimitKey = "per_source_rate_per_sec" | "per_source_burst" | "global_rate_per_sec" | "global_burst";
export type EventTriggerLimitsSource = "STORED" | "DEFAULT" | "UNKNOWN";

export interface EventTriggerLimits {
  readonly source: EventTriggerLimitsSource;
  readonly per_source_rate_per_sec: number | null;
  readonly per_source_burst: number | null;
  readonly global_rate_per_sec: number | null;
  readonly global_burst: number | null;
  readonly effective_per_source_rate_per_sec: number | null;
  readonly effective_per_source_burst: number | null;
  readonly effective_global_rate_per_sec: number | null;
  readonly effective_global_burst: number | null;
  /** The value the receiver ships with: the server refuses anything above it. */
  readonly ceilings: Readonly<Record<EventTriggerLimitKey, number>>;
  readonly updated_at: string | null;
  readonly may_write: boolean;
  /** Only on a PUT answer. */
  readonly changed?: boolean;
  /** Only on a PUT answer after a lowering; never a refusal. */
  readonly warning?: string | null;
}

export type EventTriggerLimitsPut = Partial<Record<EventTriggerLimitKey, number>> & { readonly reason: string };

export const getEventTriggerLimits = () =>
  call<{ readonly limits: EventTriggerLimits }>("/api/v2/event-trigger/receiver-limits", "GET");
export const putEventTriggerLimits = (body: EventTriggerLimitsPut) =>
  call<{ readonly limits: EventTriggerLimits }>("/api/v2/event-trigger/receiver-limits", "PUT", body);

// Event trigger timing (`GET` and `PUT /api/v2/event-trigger/timing`, PO rule 2026-12-02 01:00): the backup blackout, the pre-window
// guard, the debounce, the cooldown and the hourly caps. Each key lists the value in force, the shipped value (the loosest allowed) and
// the bounds; a PUT can only make a value stricter, and `{ default: true }` writes the shipped values back.

export type EventTriggerTimingKey =
  | "blackout_start_minute" | "blackout_end_minute" | "guard_start_minute" | "quiet_debounce_seconds"
  | "max_debounce_wait_seconds" | "unit_cooldown_seconds" | "unit_hourly_cap" | "fleet_hourly_cap";
export type EventTriggerTimingSource = "SETTING" | "DEFAULT" | "UNKNOWN";

export interface EventTriggerTimingSetting {
  /** `null` when the stored value could not be read: unknown, never the shipped value. */
  readonly value: number | null;
  readonly shipped: number;
  readonly min: number;
  readonly max: number;
  readonly unit: string;
  /** Which way a value gets stricter. */
  readonly stricter: "LOWER" | "HIGHER";
  readonly source: "DEFAULT" | "SETTING" | "UNKNOWN";
}

export interface EventTriggerTiming {
  readonly source: EventTriggerTimingSource;
  readonly settings: Readonly<Record<EventTriggerTimingKey, EventTriggerTimingSetting>>;
  readonly updated_at: string | null;
  readonly may_write: boolean;
  /** Only on a PUT answer. */
  readonly changed?: boolean;
  /** Only on a PUT answer after a stricter write; never a refusal. */
  readonly warning?: string | null;
}

export type EventTriggerTimingPut =
  | (Partial<Record<EventTriggerTimingKey, number>> & { readonly reason: string })
  | { readonly default: true; readonly reason: string };

export const getEventTriggerTiming = () =>
  call<{ readonly timing: EventTriggerTiming }>("/api/v2/event-trigger/timing", "GET");
export const putEventTriggerTiming = (body: EventTriggerTimingPut) =>
  call<{ readonly timing: EventTriggerTiming }>("/api/v2/event-trigger/timing", "PUT", body);

export const putEventTriggerReceiver = (body: EventTriggerReceiverPut) =>
  call<{ readonly receiver: EventTriggerReceiver }>("/api/v2/event-trigger/receiver", "PUT", body);
export const postEventTriggerSource = (body: EventTriggerSourcePost) =>
  call<{ readonly source: EventTriggerStatusSourceRow }>("/api/v2/event-trigger/sources", "POST", body);
export const postEventTriggerSourceBinding = (sourceId: string, body: { readonly managerId: string | null; readonly managerDomainRef: string | null; readonly reason: string }) =>
  call<{ readonly bound: boolean }>(`/api/v2/event-trigger/sources/${encodeURIComponent(sourceId)}/binding`, "POST", body);
export const removeEventTriggerSource = (sourceId: string, reason: string) =>
  call<{ readonly removed: true }>(`/api/v2/event-trigger/sources/${encodeURIComponent(sourceId)}/remove`, "POST", { reason });
export const putEventTriggerKillSwitch = (body: EventTriggerKillSwitchPut) =>
  call<{ readonly killSwitch: EventTriggerStatus["killSwitch"] }>("/api/v2/event-trigger/kill-switch", "PUT", body);

// ---------------------------------------------------------------------------------------------------------------
// System-log collection settings (contract section 14, `GET/PUT /api/v2/config/system-logs`; Administration › Platform ›
// System logs). One row: retention, caps and the two switches. `can_write` is the server's own decision about this
// session; the screen offers edit controls only when it is true and never decides that itself.
// ---------------------------------------------------------------------------------------------------------------

export const SYSTEM_LOG_SETTING_KEYS = [
  "raw_retention_days", "device_cap_bytes", "hcp_retention_days", "spike_data_retention_days", "spike_data_cap_bytes",
  "ledger_retention_days", "include_management_servers", "spike_data_enabled",
  "health_cpu_p95_threshold_percent", "health_cpu_days_critical", "health_restarts_per_hour_attention",
  "min_free_percent",
] as const;

export type SystemLogSettingKey = (typeof SYSTEM_LOG_SETTING_KEYS)[number];

export interface SystemLogSettingsView {
  readonly raw_retention_days: number;
  readonly device_cap_bytes: number;
  readonly hcp_retention_days: number;
  readonly spike_data_retention_days: number;
  readonly spike_data_cap_bytes: number;
  readonly ledger_retention_days: number;
  readonly include_management_servers: boolean;
  readonly spike_data_enabled: boolean;
  /** Device health: CPU p95 above this percent counts as a day over the threshold (1 to 100, default 85). */
  readonly health_cpu_p95_threshold_percent: number;
  /** Device health: this many consecutive stored days over the threshold make a device Critical (1 to 7, default 3). */
  readonly health_cpu_days_critical: number;
  /** Device health: this many process restarts in one hour make a device Attention (1 to 60, default 3). */
  readonly health_restarts_per_hour_attention: number;
  /**
   * Collection free-space guard (contract section 5.1; 5 to 50, default 15): no system-log chunk is written when less than this
   * percent of the artefact volume is free. A change applies to later collection runs only.
   */
  readonly min_free_percent: number;
  /** When the row was last written (the database clock), or null before any write. */
  readonly updated_at: string | null;
  /** Who wrote it last: an actor fingerprint, or the migration that seeded the defaults. */
  readonly updated_by: string | null;
  /** Whether this session may change the row (holds the write action and is not the aiview persona). */
  readonly can_write: boolean;
  /** The service's own bounds per key, so the form limits what it offers. */
  readonly bounds: Readonly<Record<SystemLogSettingKey, { readonly type: "integer" | "boolean"; readonly min?: number; readonly max?: number }>>;
}

/** Any subset of the documented keys; the service merges it over the stored row and refuses the whole body on any problem. */
export type SystemLogSettingsPatch = Partial<Pick<SystemLogSettingsView, SystemLogSettingKey>>;

export const getSystemLogSettings = () => call<SystemLogSettingsView>("/api/v2/config/system-logs", "GET");

export const saveSystemLogSettings = (patch: SystemLogSettingsPatch) =>
  call<SystemLogSettingsView>("/api/v2/config/system-logs", "PUT", patch);

// ---------------------------------------------------------------------------------------------------------------
// SNMP polling (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md section 11, option B; `GET/PUT /api/v2/config/snmp-polling`).
// The fleet switch, the interval, the fleet default credential and per-vendor / per-device rows. Credentials are
// picked from the credential store by opaque reference; the browser never sees a secret or a username.
// ---------------------------------------------------------------------------------------------------------------

export type SnmpScopeMode = "VENDORS" | "DEVICES";

export interface SnmpVendorRow {
  readonly vendor: string;
  readonly in_scope: boolean;
  readonly credential_reference_id: string | null;
}

export interface SnmpDeviceRow {
  readonly device_id: string;
  readonly in_scope: boolean;
  readonly credential_reference_id: string | null;
}

export interface SnmpCredentialOption {
  readonly credential_reference_id: string;
  readonly display_name: string;
  readonly security_level: string | null;
  readonly auth_protocol: string | null;
  readonly priv_protocol: string | null;
  /** authPriv with SHA-2 authentication and AES privacy: the only kind the poller uses. */
  readonly suitable: boolean;
}

export interface SnmpPollingView {
  readonly enabled: boolean;
  readonly interval_s: number;
  readonly scope_mode: SnmpScopeMode;
  readonly default_credential_reference_id: string | null;
  readonly raw_retention_days: number;
  readonly hourly_retention_days: number;
  readonly vendors: readonly SnmpVendorRow[];
  readonly devices: readonly SnmpDeviceRow[];
  readonly credentials: readonly SnmpCredentialOption[];
  readonly eligible_devices: readonly { readonly device_id: string; readonly vendor: string }[];
  /** Devices by the outcome of their last poll in the last day (OK, PARTIAL, SNMP_NO_ANSWER, ...). */
  readonly last_outcome_counts: Readonly<Record<string, number>>;
  readonly pilot_vendors: readonly string[];
  readonly interval_min_s: number;
  readonly interval_max_s: number;
  readonly warnings: readonly string[];
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write: boolean;
}

export interface SnmpPollingPatch {
  readonly enabled?: boolean;
  readonly interval_s?: number;
  readonly scope_mode?: SnmpScopeMode;
  readonly default_credential_reference_id?: string | null;
  readonly vendors?: readonly SnmpVendorRow[];
  readonly devices?: readonly SnmpDeviceRow[];
}

export const getSnmpPolling = () => call<SnmpPollingView>("/api/v2/config/snmp-polling", "GET");

export const saveSnmpPolling = (patch: SnmpPollingPatch) =>
  call<SnmpPollingView>("/api/v2/config/snmp-polling", "PUT", patch);

// ---------------------------------------------------------------------------------------------------------------
// Target summary (`GET /api/v2/targets/summary`): the narrow device list a screen outside Devices needs (Backups,
// Operations failover clusters) for a role that may not read the device inventory. The server masks it for aiview.
// ---------------------------------------------------------------------------------------------------------------

export interface TargetSummary {
  readonly device_id: string;
  readonly display_name: string | null;
  readonly vendor_hint: string;
  readonly role: string | null;
  readonly cluster_member_ref: string | null;
  readonly ha_peer_unconfirmed: boolean;
  readonly backup_capable: boolean;
  readonly backup_target: boolean;
  readonly enrollment_state: string;
  /** Observed HA role from the latest inventory read; null when none was observed. */
  readonly ha_role?: string | null;
  /** When that inventory read was collected (the age of the HA role evidence); null when never. */
  readonly inventory_collected_at?: string | null;
}

export function listTargetSummaries(): Promise<{ targets: TargetSummary[] }> {
  return call<{ targets: TargetSummary[] }>("/api/v2/targets/summary", "GET");
}

/**
 * A target summary in the DeviceSummary shape the Backups and Operations screens already read: the summary's fields
 * copied, every inventory-only field null (or absent where DeviceSummary makes it optional), which those screens read as
 * not known.
 */
export function targetSummaryAsDevice(t: TargetSummary): DeviceSummary {
  return {
    device_id: t.device_id,
    role: t.role ?? undefined,
    vendor_hint: t.vendor_hint,
    enrollment_state: t.enrollment_state,
    hostname: t.display_name,
    model: null,
    software_version: null,
    ha_role: t.ha_role ?? null,
    inventory_collected_at: t.inventory_collected_at ?? null,
    cluster_member_ref: t.cluster_member_ref,
    ha_peer_unconfirmed: t.ha_peer_unconfirmed,
    backup_target: t.backup_target,
  };
}

/** One line of a running job's live view; the server builds (and masks) the text. */
export interface JobLiveLine {
  readonly seq: number;
  readonly at: string;
  readonly kind: "sent" | "answer" | "note" | "progress" | "warning" | "error";
  readonly text: string;
}

export interface JobLiveView {
  readonly jobId: string;
  readonly state: string;
  readonly ended: boolean;
  readonly serverTime: string;
  readonly lines: readonly JobLiveLine[];
  readonly more: boolean;
}

export async function getJobLive(jobId: string, after: number): Promise<JobLiveView> {
  const value = await call<JobLiveView>(`/api/v2/jobs/${encodeURIComponent(jobId)}/live?after=${after}`, "GET");
  // A malformed 200 answer must never read as "no new lines".
  if (!value || !Array.isArray(value.lines) || typeof value.state !== "string" || typeof value.ended !== "boolean") {
    throw { status: 200, body: { error: "LIVE_VIEW_PARSE_FAILED" } } satisfies ApiError;
  }
  return value;
}

// Rule change switches, permissions and accepted certificates (RuleChangeSettingsController.java; these routes answer
// snake_case). The routes are administration routes of PlatformRoutes, so the client lives here.

export interface RuleCertificate {
  readonly entry_id: string; readonly status: string; readonly fingerprint_sha256: string;
  readonly subject_cn: string; readonly issuer_cn: string; readonly not_after: string;
}
export interface RuleManagerSettings {
  readonly device_id: string; readonly name: string; readonly vendor: string; readonly reads_paused: boolean;
  readonly targets: readonly { readonly target_name: string; readonly allowed: boolean }[];
  readonly accounts: readonly { readonly credential_reference_id: string; readonly allowed: boolean }[];
  readonly certificates: readonly RuleCertificate[];
  /** How many new rules may be written on this manager in one day. */
  readonly daily_rule_limit?: number;
  /** How many new rules one job may write on this manager. */
  readonly job_rule_limit?: number;
}
export interface RuleChangeSettings {
  readonly lock_enabled: boolean;
  readonly vendors: readonly { readonly vendor: string; readonly enabled: boolean; readonly reason: string | null; readonly changed_at: string | null }[];
  readonly managers: readonly RuleManagerSettings[];
  /** Management servers left out of the list: no stored policy, permission or certificate. */
  readonly managers_without_policy?: number;
}
export interface RuleAccount {
  readonly credential_reference_id: string; readonly name: string; readonly kind: string; readonly allowed: boolean;
}

const RULE_SETTINGS = "/api/v2/rule-change-settings";
const ruleManager = (managerId: string) => `${RULE_SETTINGS}/managers/${encodeURIComponent(managerId)}`;

export const getRuleSettings = () => call<RuleChangeSettings>(RULE_SETTINGS, "GET");
export const listRuleAccounts = (managerId: string) =>
  call<{ readonly accounts: readonly RuleAccount[] }>(`${ruleManager(managerId)}/accounts`, "GET");
export const setRuleSwitch = (vendor: string, on: boolean, reason: string) =>
  call<unknown>(`${RULE_SETTINGS}/vendors/${encodeURIComponent(vendor)}/${on ? "on" : "off"}`, "PUT", { reason });
export const setRuleTarget = (managerId: string, targetName: string, allowed: boolean) =>
  call<unknown>(`${ruleManager(managerId)}/target-permission`, "PUT", { target_name: targetName, allowed });
export const setRuleAccount = (managerId: string, credentialReferenceId: string, allowed: boolean) =>
  call<unknown>(`${ruleManager(managerId)}/account-permission`, "PUT", { credential_reference_id: credentialReferenceId, allowed });
export const setRuleDailyLimit = (managerId: string, newRulesPerDay: number) =>
  call<unknown>(`${ruleManager(managerId)}/daily-rule-limit`, "PUT", { new_rules_per_day: newRulesPerDay });
export const setRuleJobLimit = (managerId: string, newRulesPerJob: number) =>
  call<unknown>(`${ruleManager(managerId)}/daily-rule-limit`, "PUT", { new_rules_per_job: newRulesPerJob });
export const acceptRuleCertificate = (managerId: string, entryId: string, fingerprint: string) =>
  call<unknown>(`${ruleManager(managerId)}/certificate/accept`, "POST", { entry_id: entryId, fingerprint_sha256: fingerprint });

// ---- Protected sites of rule change jobs (ProtectedSiteSettingsController.java) ----
export interface ProtectedSiteSettings {
  readonly revision: number; readonly extra_networks: readonly string[];
  readonly reason: string | null; readonly changed_by: string | null; readonly changed_at: string | null;
  /** The protected sites of the policy schedule settings, shown only; null when they could not be read. */
  readonly locations: readonly string[] | null; readonly locations_readable: boolean;
}
const PROTECTED_SITES = `${RULE_SETTINGS}/protected-sites`;
export const getProtectedSites = () => call<ProtectedSiteSettings>(PROTECTED_SITES, "GET");
export const saveProtectedSites = (extraNetworks: readonly string[], revision: number, reason: string) =>
  call<ProtectedSiteSettings>(PROTECTED_SITES, "PUT", { extra_networks: extraNetworks, revision, reason });

// ---- Policy editing formats (V470): settings only, nothing is written to a manager ----
export type PolicyLabelKind = "WORD" | "RULE_NAME" | "TAG";
export type PolicyLabelEntry = { readonly kind: PolicyLabelKind; readonly text: string };
export type PolicyEditValues = {
  readonly formats: Readonly<Record<string, string>>;
  readonly label_text: string;
  readonly passed_over: readonly PolicyLabelEntry[];
  readonly not_existing_access: readonly PolicyLabelEntry[];
};
export type PolicyEditProblem = { readonly field: string; readonly code: string; readonly message: string };
export type PolicyEditChecked = {
  readonly examples: Readonly<Record<string, Readonly<Record<string, { readonly text: string | null; readonly problem: string | null }>>>>;
  readonly errors: readonly PolicyEditProblem[];
  readonly warnings: readonly PolicyEditProblem[];
};
export type PolicyEditFormats = PolicyEditChecked & {
  readonly revision: number;
  readonly changed_by: string | null;
  readonly changed_at: string | null;
  readonly reason: string | null;
  readonly settings: PolicyEditValues;
  readonly defaults: PolicyEditValues;
};
const POLICY_FORMATS = `${RULE_SETTINGS}/policy-editing-formats`;
const policyValues = (values: PolicyEditValues, revision: number, reason: string) => ({ ...values, revision, reason });
export const getPolicyEditFormats = () => call<PolicyEditFormats>(POLICY_FORMATS, "GET");
export const checkPolicyEditFormats = (values: PolicyEditValues) =>
  call<PolicyEditChecked>(`${POLICY_FORMATS}/examples`, "POST", policyValues(values, 0, ""));
export const savePolicyEditFormats = (values: PolicyEditValues, revision: number, reason: string) =>
  call<PolicyEditFormats>(POLICY_FORMATS, "PUT", policyValues(values, revision, reason));
