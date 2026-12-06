/**
 * Platform (identities, sessions, roles, sign-in settings, notifications, jobs, system, search, overview): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import {
  JOB_WINDOW_STALE_MS, NOTIFICATIONS_STALE_MS, SYSTEM_PODS_STALE_MS, call, invalidateNotificationsCache, readSharedCache, type ApiError
} from "../../auth/apiClient";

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
  type: "admin_event" | "login_security" | "backup_failure" | "job_failure" | "config_change" | "compliance_regression" | "device_health" | "security_scan" | "device_crash_file" | "backup_size_anomaly";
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

export interface CountTile { readonly count: number; readonly of?: number; readonly unknown?: number; readonly terminal_24h?: number; readonly other_terminal_24h?: number; readonly last_at?: string | null; readonly previous?: number | null; readonly state: EvidenceState }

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
export type EstateConditionReason = "not_evaluated" | "no_evidence" | "no_critical_control";

export interface EstateView {
  /** Absent, with `counts`, `no_archive`, `compliance_state` and `facts`, when the section failed (state READ_FAILED). */
  readonly state?: EvidenceState;
  readonly devices?: ReadonlyArray<{ device_id: string; hostname: string | null; vendor: string; model: string | null;
    condition: EstateCondition; condition_reason?: EstateConditionReason | null; no_archive: boolean; critical_fail: number | null;
    last_read_at: string | null;
    /** The newest live backup archive and whether the device is a backup target (absent on an older backend). */
    backup_target?: boolean; last_backup_at?: string | null }>;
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

/** Server-owned device job policy; no local timezone or duration guess. */
export function getJobWindow(): Promise<import("../../shell/JobWindow").JobWindowStatus> {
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
