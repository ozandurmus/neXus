/**
 * 13G local identity administration: thin fetch client for
 * `/local-identities*` and the existing `/role-bindings*` endpoints.
 */

export interface LocalIdentityView {
  readonly local_identity_id: string;
  readonly local_identity_name: string;
  readonly enabled: boolean;
  readonly must_change_password: boolean;
  readonly created_at: string;
  readonly password_set_at: string;
}

export interface ApiError {
  readonly status: number;
  readonly body: Record<string, unknown>;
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

interface SharedCacheEntry<T> {
  value?: T;
  hasValue: boolean;
  expiresAt: number;
  inFlight?: Promise<T>;
  fetchRef: typeof fetch | undefined;
}

const sharedCache = new Map<string, SharedCacheEntry<unknown>>();

function readSharedCache<T>(
  key: string,
  staleMs: number,
  loader: () => Promise<T>,
  shouldStayFresh?: (value: T) => boolean,
): Promise<T> {
  const currentFetch = typeof fetch === "function" ? fetch : undefined;
  let entry = sharedCache.get(key) as SharedCacheEntry<T> | undefined;
  if (!entry || entry.fetchRef !== currentFetch) {
    entry = { hasValue: false, expiresAt: 0, fetchRef: currentFetch };
    sharedCache.set(key, entry);
  }
  const now = Date.now();
  if (entry.hasValue && now < entry.expiresAt) {
    return Promise.resolve(entry.value as T);
  }
  if (entry.inFlight) {
    return entry.inFlight;
  }
  const activeEntry = entry;
  const request = loader()
    .then((result) => {
      if (sharedCache.get(key) === activeEntry) {
        const keepCached = shouldStayFresh ? shouldStayFresh(result) : true;
        activeEntry.value = result;
        activeEntry.hasValue = keepCached;
        activeEntry.expiresAt = keepCached ? Date.now() + staleMs : 0;
      }
      return result;
    })
    .finally(() => {
      if (activeEntry.inFlight === request) {
        activeEntry.inFlight = undefined;
      }
    });
  activeEntry.inFlight = request;
  return request;
}

export const DEVICES_STALE_MS = 30_000;
export const SESSION_STATUS_STALE_MS = 30_000;
export const NOTIFICATIONS_STALE_MS = 30_000;
export const JOB_WINDOW_STALE_MS = 25_000;
export const SYSTEM_PODS_STALE_MS = 10_000;

export function invalidateDevicesCache(): void {
  sharedCache.delete("devices");
}

export function invalidateSessionStatusCache(): void {
  sharedCache.delete("session-status");
}

export function resetSharedApiCache(): void {
  sharedCache.clear();
  maskingEpoch += 1;
  maskedSeen = false;
  lastResponseMasked = false;
  if (typeof window !== "undefined") window.dispatchEvent(new Event("nx-masked"));
}

function invalidateDevicesAfter<T>(work: Promise<T>): Promise<T> {
  invalidateDevicesCache();
  return work.finally(() => {
    invalidateDevicesCache();
  });
}

/** True when the last signed-out `GET /session/status` answered `saml_enabled: true` (SAML sign-in is switched on). */
let samlLoginOffered = false;
export function isSamlLoginOffered(): boolean {
  return samlLoginOffered;
}

export function getSessionStatus(options?: { readonly force?: boolean }): Promise<Record<string, unknown> | null> {
  if (options?.force) invalidateSessionStatusCache();
  return readSharedCache(
    "session-status",
    SESSION_STATUS_STALE_MS,
    async () => {
      const response = await fetch("/session/status", { credentials: "include" });
      if (!response.ok) {
        // The signed-out answer says whether single sign-on (SAML) is on; read it from the one request already made.
        samlLoginOffered = await response.text().then((raw) => (JSON.parse(raw) as { saml_enabled?: unknown } | null)?.saml_enabled === true, () => false); // reading the error body also keeps a no-store response from staying pending in Chrome
        return null;
      }
      samlLoginOffered = false;
      return (await response.json()) as Record<string, unknown>;
    },
    (result) => result !== null,
  );
}

async function csrfToken(): Promise<string | undefined> {
  try {
    const response = await fetchWithTimeout("/session/status", { credentials: "include" }, 20_000);
    const body = await response.json();
    return typeof body?.csrf_token === "string" ? body.csrf_token : undefined;
  } catch {
    return undefined;
  }
}

/**
 * End this browser's session: `POST /session/logout` carries the CSRF token like every other state change (PO 2026-11-15;
 * the service refuses a sign-out without it). Best effort: the caller returns to the login screen either way.
 */
export async function logoutSession(): Promise<void> {
  const token = await csrfToken();
  await fetch("/session/logout", {
    method: "POST",
    credentials: "include",
    headers: token ? { "X-CSRF-Token": token } : {},
  });
}

function withTimeout<T>(work: Promise<T>, timeoutMs: number, onTimeout?: () => void): Promise<T> {
  let timeoutId: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timeoutId = setTimeout(() => {
      onTimeout?.();
      reject({ status: 0, body: { error: "TIMEOUT" } } satisfies ApiError);
    }, timeoutMs);
  });
  return Promise.race([work, timeout]).finally(() => {
    if (timeoutId !== undefined) clearTimeout(timeoutId);
  });
}

function fetchWithTimeout(input: RequestInfo | URL, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  return withTimeout(fetch(input, { ...init, signal: controller.signal }), timeoutMs, () => controller.abort());
}

/**
 * PO decision 2026-10-20: an administrator's manual device job inside business hours answers 409
 * BUSINESS_HOURS_CONFIRM_REQUIRED and admits nothing. {@link call} then asks the registered confirmation (the
 * BusinessHoursConfirmProvider dialog) and, on "Continue", repeats that same request once with the acknowledgement
 * header. The answer belongs to that one request only (Argon review 2026-10-20 P1-2): nothing is remembered, so a later
 * request -- a failover start above all -- asks again. The single exception is explicit: a bulk action creates a
 * {@link BusinessHoursAckScope} and passes it to its own requests; one "Continue" then covers that scope's requests and
 * no others.
 */
export const BUSINESS_HOURS_CONFIRM_REQUIRED = "BUSINESS_HOURS_CONFIRM_REQUIRED";
export const BUSINESS_HOURS_ACK_HEADER = "X-Nexus-Business-Hours-Ack";
export const BUSINESS_HOURS_DEFAULT_MESSAGE = "Business hours (08:00\u201320:00 GMT+3). This sends commands to the device. Continue?";
type BusinessHoursConfirm = (message: string) => Promise<boolean>;
let businessHoursConfirm: BusinessHoursConfirm | null = null;
/** Dialogs are shown one at a time; each request waits for its own answer. */
let businessHoursQueue: Promise<unknown> = Promise.resolve();
/** Registers the dialog that asks; returns the unregister function. Without one, the 409 is reported as an error. */
export function setBusinessHoursConfirm(confirm: BusinessHoursConfirm | null): () => void {
  businessHoursConfirm = confirm;
  return () => { if (businessHoursConfirm === confirm) businessHoursConfirm = null; };
}
/**
 * One bulk action's confirmation (the bulk HA readiness run): created by that action, passed only to its own requests,
 * discarded when it ends. Never pass one to a failover start.
 */
export interface BusinessHoursAckScope { answer: Promise<boolean> | null }
export function newBusinessHoursAckScope(): BusinessHoursAckScope {
  return { answer: null };
}
function askBusinessHours(message: string): Promise<boolean> {
  if (!businessHoursConfirm) return Promise.resolve(false);
  const answer = businessHoursQueue.then(() => businessHoursConfirm ? businessHoursConfirm(message) : false);
  businessHoursQueue = answer.catch(() => false);
  return answer.catch(() => false);
}
function confirmBusinessHours(message: string, scope?: BusinessHoursAckScope): Promise<boolean> {
  if (!scope) return askBusinessHours(message);
  scope.answer ??= askBusinessHours(message);
  return scope.answer;
}

export async function call<T>(path: string, method: "GET" | "POST" | "PUT" | "PATCH", body?: unknown,
    scope?: BusinessHoursAckScope, businessHoursAck = false): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (method !== "GET") {
    const token = await csrfToken();
    if (token) headers["X-CSRF-Token"] = token;
    if (businessHoursAck) headers[BUSINESS_HOURS_ACK_HEADER] = "true";
  }
  const timeoutMs = method === "GET" ? 20_000 : 60_000;
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(path, {
    method,
    credentials: "include",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  }, timeoutMs);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await withTimeout(response.json().catch(() => ({})), timeoutMs);
  if (!response.ok) {
    if (response.status === 409 && parsed.code === BUSINESS_HOURS_CONFIRM_REQUIRED && method !== "GET" && !businessHoursAck) {
      if (await confirmBusinessHours(typeof parsed.message === "string" ? parsed.message : BUSINESS_HOURS_DEFAULT_MESSAGE, scope)) {
        return call<T>(path, method, body, scope, true);
      }
      parsed.message = "Not started: business hours were not confirmed.";
    }
    if (parsed.code === "OUTSIDE_JOB_WINDOW" || parsed.code === BUSINESS_HOURS_CONFIRM_REQUIRED) {
      parsed.error = parsed.message;
      parsed.reason = parsed.message;
    }
    const error: ApiError = { status: response.status, body: parsed };
    throw error;
  }
  return parsed as T;
}

/**
 * The one JSON request path (CSRF token, masking notice, timeouts, `ApiError` on refusal) for an API client kept in its
 * own file beside its screen, so this file does not grow with every feature.
 */
export function apiCall<T>(path: string, method: "GET" | "POST" | "PUT" | "PATCH", body?: unknown): Promise<T> {
  return call<T>(path, method, body);
}

export * from "./lifecycleApi";
export * from "./packetAnalysisApi";

/**
 * The server marks a masked (aiview) response with `X-Nexus-Masked: true`; the shell shows the mask chip on every
 * screen from that header alone -- the browser never infers masking from a role token.
 */
let maskingEpoch = 0;
let maskedSeen = false;
let lastResponseMasked = false;
export function responsesAreMasked(): boolean {
  return maskedSeen;
}
function noteMasking(response: Response) {
  lastResponseMasked = response.headers?.get?.("X-Nexus-Masked") === "true";
  if (!maskedSeen && lastResponseMasked) {
    maskedSeen = true;
    if (typeof window !== "undefined") window.dispatchEvent(new Event("nx-masked"));
  }
}

/** Like {@link call}, but for a {@code text/plain} response (the Check Point sanitized configuration view) -- never JSON-parsed. */
async function callText(path: string): Promise<string> {
  const response = await fetchWithTimeout(path, { method: "GET", credentials: "include" }, 20_000);
  const text = await response.text();
  if (!response.ok) {
    const error: ApiError = { status: response.status, body: { error: text || "NOT_FOUND" } };
    throw error;
  }
  return text;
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

export interface BackupArtefact {
  readonly artefact_id: string;
  readonly device_id: string;
  /** From the artefact manifest itself (backup_artefact.vendor), never assumed. */
  readonly vendor?: string;
  readonly artefact_class?: string;
  readonly collected_at: string;
  readonly size_bytes: number;
  readonly digest_prefix: string;
  readonly validation_level: string;
  readonly deviation_state: "unchanged" | "changed" | "first" | null;
}

/** V70: ask for a backup whose device no longer exists to be removed (the worker deletes it within a minute). */
export function requestOrphanBackupDelete(artefactId: string, reason: string): Promise<{ queued: boolean }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/delete`, "POST", { reason });
}

export function listDeviceBackups(deviceId: string): Promise<{ backups: BackupArtefact[]; baseline_artefact_id?: string | null }> {
  return call(`/devices/${encodeURIComponent(deviceId)}/backups`, "GET");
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

export function listFleetBackups(): Promise<{ backups: BackupArtefact[]; baselines?: Record<string, string> }> {
  return call("/backups", "GET");
}

/** V44: the one audited policy row -- schedule (cron, UTC) and retention. */
export interface BackupPolicy {
  readonly policy_id: string;
  readonly schedule_enabled: boolean;
  readonly daily_backup_cron: string;
  readonly backup_retention_days: number;
  readonly snapshot_retention_depth: number;
  readonly last_scheduled_run_at?: string | null;
  readonly updated_at?: string;
}

export interface BackupPolicyUpdate {
  readonly schedule_enabled: boolean;
  readonly daily_backup_cron: string;
  readonly backup_retention_days: number;
  readonly snapshot_retention_depth: number;
}

export function updateBackupPolicy(update: BackupPolicyUpdate): Promise<BackupPolicy> {
  return call("/api/v2/backups/policies", "PUT", update);
}

/** V44: declare (or clear, with null) the artefact that is a device's reference point. */
export function setBackupBaseline(deviceId: string, artefactId: string | null): Promise<{ device_id: string; baseline_artefact_id: string | null; changed: boolean }> {
  return call(`/devices/${encodeURIComponent(deviceId)}/backup-baseline`, "PUT", { artefact_id: artefactId });
}

export function getBackupPolicy(): Promise<BackupPolicy> {
  return call("/api/v2/backups/policies", "GET");
}

/** V225: one artefact store (the first directory level, the vendor) with its optional byte quota; null quota = unlimited. */
export interface BackupStoreQuotaRow {
  readonly store: string;
  readonly used_bytes: number | null;
  readonly quota_bytes: number | null;
  readonly remaining_bytes: number | null;
  readonly percent: number | null;
  readonly near_limit: boolean;
  readonly quota_exceeded: boolean;
  readonly warning?: string;
}

export interface BackupStoreQuotas {
  readonly store_mounted: boolean;
  readonly note?: string;
  readonly stores: ReadonlyArray<BackupStoreQuotaRow>;
}

export function getBackupStoreQuotas(): Promise<BackupStoreQuotas> {
  return call("/api/v2/backups/store-quotas", "GET");
}

/** Sets a store's byte quota, or removes it (back to unlimited) with null; audited, backup_admin. */
export function setBackupStoreQuota(store: string, quotaBytes: number | null): Promise<BackupStoreQuotas> {
  return call(`/api/v2/backups/store-quotas/${encodeURIComponent(store)}`, "PUT", { quota_bytes: quotaBytes });
}

/** One (device, major category) row of GET /api/v2/backups/deviations (docs/design/BACKUP_MAJOR_DEVIATIONS_2026_10_23.md). */
export interface BackupMajorDeviation {
  readonly device_id: string;
  /** Masked for the replay viewer by the server, like every device name. */
  readonly hostname: string | null;
  readonly cluster_member_ref?: string | null;
  readonly vendor: string;
  /** interfaces | routing | access_rules | nat | admin_access | high_availability */
  readonly category: string;
  readonly changed_at: string;
  /** Comparisons in the window that touched this category. */
  readonly count: number;
  readonly sections: readonly string[];
}

/**
 * One device's open backup size anomaly (V180, PO decision 2026-10-30, docs/design/BACKUP_SIZE_ANOMALY_RETENTION.md):
 * the newest anomalous backup against the median of the last 3 good ones. While it is open, retention keeps the
 * device's last good backup whatever its age and only the newest anomalous copy.
 */
export interface BackupSizeAnomaly {
  readonly device_id: string;
  /** Masked for the replay viewer by the server, like every device name. */
  readonly hostname: string | null;
  readonly cluster_member_ref?: string | null;
  readonly deviation_id: string;
  readonly artefact_id: string;
  readonly last_good_artefact_id: string;
  /** growth | shrink */
  readonly direction: string;
  readonly plaintext_bytes: number;
  readonly median_bytes: number;
  readonly ratio: number;
  readonly summary: string;
  readonly detected_at: string;
  /** Anomalous copies recorded since the anomaly opened (older ones are pruned). */
  readonly open_copies: number;
}

/** V253: the saved (startup) vs running configuration relation of an ASA's newest backup; counts only. */
export interface AsaConfigRelation {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly relation: "MATCH" | "MISMATCH" | "NOT_EVALUABLE";
  readonly lines_differing: number;
  /** Command keyword to number of differing lines (top 10). */
  readonly differing_keywords: Readonly<Record<string, number>>;
  readonly backup_created_at?: string | null;
  readonly derived_at?: string | null;
}

export interface BackupDeviations {
  readonly asa_config_relations?: readonly AsaConfigRelation[];
  readonly active_major_deviations: readonly BackupMajorDeviation[];
  readonly size_anomalies?: readonly BackupSizeAnomaly[];
  /** security_admin only; the replay viewer never. */
  readonly can_accept_size?: boolean;
  readonly size_role_note?: string | null;
  /** Devices with at least one valid comparison in the window. */
  readonly total_deviations_checked: number;
  /** Devices with any primary configuration run; the "of M" of "N of M devices compared". */
  readonly devices_known?: number;
  readonly window_days?: number;
  readonly evaluated_at?: string;
  readonly not_compared?: Readonly<Record<string, number>>;
  readonly major_devices?: number;
  readonly minor_devices?: number;
  readonly unchanged_devices?: number;
  readonly devices?: readonly { readonly device_id: string; readonly vendor: string; readonly deviation: "MAJOR" | "MINOR" | "NONE"; readonly last_compared_at: string; readonly categories: readonly string[] }[];
  readonly coverage?: Readonly<Record<string, string>>;
}

export function getBackupDeviations(): Promise<BackupDeviations> {
  return call("/api/v2/backups/deviations", "GET");
}

/** security_admin: accept a device's new backup size; the server takes the actor from the session, the body is the reason. */
export function acceptBackupSize(deviceId: string, reason: string): Promise<{ device_id: string; resolved: number; status: string }> {
  return call(`/api/v2/backups/deviations/size-anomalies/${encodeURIComponent(deviceId)}/accept`, "POST", { reason });
}

/** BK-12 manual backup (14K BW-4): posts to the collect route with a required reason. */
export function collectDeviceBackup(deviceId: string, reason: string, type: "backup" | "snapshot" | "mds_export" = "backup"): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/backup/collect`, "POST", { reason, type }));
}

/** V41: one archive member -- name, type, size, digest prefix; never content. */
export interface BackupArchiveEntry {
  readonly path: string;
  readonly type: "file" | "dir" | "symlink" | "other";
  readonly bytes: number;
  readonly digest_prefix?: string;
}

export interface BackupArchiveListing {
  readonly artefact_id: string;
  readonly listing_state: "LISTED" | "FAILED" | "NOT_LISTED";
  readonly reason?: string;
  readonly listed_at?: string;
  readonly entry_count?: number;
  readonly truncated?: boolean;
  readonly entries: readonly BackupArchiveEntry[];
}

export function listBackupEntries(artefactId: string): Promise<BackupArchiveListing> {
  return call(`/backups/${encodeURIComponent(artefactId)}/entries`, "GET");
}

/** "List now" for an artefact stored before listing existed; decrypts on the service, so it is role-gated like the download. */
export function relistBackupContents(artefactId: string): Promise<{ listing_state: "LISTED" | "FAILED"; entry_count?: number }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/relist`, "POST", {});
}

export interface BackupCompareSide {
  readonly artefact_id: string;
  readonly device_id: string;
  readonly collected_at: string;
  readonly size_bytes: number;
  readonly vendor: string;
}

export interface BackupCompareResult {
  readonly left: BackupCompareSide;
  readonly right: BackupCompareSide;
  readonly identical: boolean;
  readonly unchanged: number;
  readonly added: readonly string[];
  readonly removed: readonly string[];
  readonly changed: readonly { readonly path: string; readonly left_bytes: number; readonly right_bytes: number }[];
}

/** Structural compare of two listings of one device: which members were added, removed or changed. */
export function compareBackups(leftId: string, rightId: string): Promise<BackupCompareResult> {
  return call(`/backups/${encodeURIComponent(leftId)}/compare?with=${encodeURIComponent(rightId)}`, "GET");
}

export interface BackupDownload {
  readonly blob: Blob;
  readonly fileName: string;
}

/**
 * PO decision record 2026-09-22: {@code POST /backups/{id}/download} -- the backup administrator role, a reason
 * of at least eight characters, audited server-side before the first byte. The response is the
 * decrypted archive itself, so it is read as a Blob, never JSON-parsed; the file name comes from
 * the server's Content-Disposition (vendor + opaque id prefix + collection time).
 */
/**
 * A browser-native download (2026-09-24): a single-use ticket for this artefact and reason, then the browser's own
 * download manager fetches it -- streamed to disk with its own progress bar, never buffered in the page.
 */
export function requestBackupDownloadTicket(artefactId: string, reason: string): Promise<{ ticket: string; href: string; expires_in_s: number }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/download-ticket`, "POST", { reason });
}

export async function downloadBackupArtefact(artefactId: string, reason: string): Promise<BackupDownload> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = await csrfToken();
  if (token) headers["X-CSRF-Token"] = token;
  const response = await fetch(`/backups/${encodeURIComponent(artefactId)}/download`, {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify({ reason }),
  });
  if (!response.ok) {
    const parsed = await response.json().catch(() => ({}));
    const error: ApiError = { status: response.status, body: parsed };
    throw error;
  }
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(disposition);
  return { blob: await response.blob(), fileName: match ? match[1] : `nexus-backup-${artefactId.slice(0, 8)}.tgz` };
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

/**
 * Device enrollment (NXS-LOCAL-0157). `add-single` is the one write path;
 * every other function here is a read against a device the backend already
 * knows about. `job.state` is a C2 job state machine -- callers must treat
 * an unrecognized value as `OUTCOME_UNKNOWN`-shaped rather than throwing.
 */
export type Vendor = "check_point" | "palo_alto" | "infoblox" | "radware" | "bluecoat" | "cisco_asa" | "fortinet" | "pulse_secure";

/** V64: bind a credential-store reference as a device's second secret (Radware's export passphrase); never a value. */
export function setDeviceSecret(deviceId: string, purpose: "export_passphrase" | "backup_receiver", credentialReferenceId: string): Promise<{ ok: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/secrets/${purpose}`, "POST", { credential_reference_id: credentialReferenceId }));
}

export interface JobView {
  readonly job_id: string;
  readonly state: string;
  readonly outcome: string | null;
  readonly terminal_reason: string | null;
}

export interface DeviceFacts {
  readonly hostname: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly ha_role: string | null;
}

export interface AddDeviceSingleResult {
  readonly device_id: string;
  readonly job_id: string;
  readonly enrollment_state: "DRAFT";
}

/** V77 onboarding flow (DEVICE_ONBOARDING_FLOW_CONTRACT): identity, then inventory, then configuration. */
export interface OnboardingView {
  readonly state: "RUNNING" | "COMPLETED" | "STOPPED";
  readonly step: "identity" | "inventory" | "configuration";
  readonly step_number: number;
  readonly step_total: number;
  readonly step_job_id: string | null;
  readonly reason: string | null;
  /** Steps this vendor/role has no read for, "step:CODE". */
  readonly skipped: readonly string[];
  readonly source: string;
  readonly started_at: string | null;
  readonly completed_at: string | null;
}

export function retryOnboarding(deviceId: string): Promise<{ admitted: boolean; step: string; job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/onboarding/retry`, "POST", {}));
}

export interface DeviceDetail {
  readonly device_id: string;
  readonly vendor_hint: string;
  readonly enrollment_state: string;
  readonly disabled: boolean;
  readonly facts: DeviceFacts | null;
  readonly peer_follow_outcome: "NONE" | "CORROBORATED" | "NOT_CONFIRMED" | null;
  readonly peer_follow_reason: string | null;
  readonly identity_mismatch_state: "NONE" | "OPEN";
  readonly cluster_member_ref: string | null;
  readonly job: JobView | null;
  /** null for a device added before the flow existed (treated as onboarded). */
  readonly onboarding?: OnboardingView | null;
  readonly identity_check?: IdentityCheckView;
}

/**
 * What "Identity verified" rests on (PO decision 2026-10-18): the worker's last comparison of the SSH host key or HTTPS
 * certificate the device presented with the fingerprint pinned for it. VERIFIED matched; MISMATCH did not match (or the
 * device's recorded first-contact identity is in conflict); NOT_VERIFIED means no comparison is on record (never
 * compared, pinned on first use, or a transport with no pin). A verdict and a time, never a fingerprint.
 */
export interface IdentityCheckView {
  readonly state: "VERIFIED" | "MISMATCH" | "NOT_VERIFIED";
  readonly basis: "SSH_HOST_KEY" | "HTTPS_CERTIFICATE" | "RECORDED_IDENTITY" | "NONE";
  /** The newest connection pinned the fingerprint itself, so there was nothing to compare yet. */
  readonly first_use: boolean;
  readonly checked_at: string | null;
}

export interface DeviceSummary {
  readonly device_id: string;
  readonly role?: string;
  readonly vendor_hint: string;
  readonly backup_receiver_supported?: boolean;
  readonly enrollment_state: string;
  readonly hostname: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly ha_role: string | null;
  readonly cluster_member_ref: string | null;
  readonly ha_peer_unconfirmed?: boolean;
  readonly latest_job_state?: string | null;
  readonly latest_job_type?: string | null;
  readonly latest_job_terminal_reason?: string | null;
  readonly virtual_systems?: string | null;
  readonly management_ip?: string | null;
  readonly ip_addresses?: string | null;
  readonly backup_target?: boolean;
  /** Platform identity facts (V46); null = not collected, and the screen says UNKNOWN. */
  readonly serial_number?: string | null;
  readonly hotfix_level?: string | null;
  readonly platform_family?: string | null;
  readonly content_versions?: Readonly<Record<string, string>> | null;
  readonly uptime_text?: string | null;
  readonly platform_facts_observed_at?: string | null;
  /** Which read produced the platform facts (read-kind token; amendment A-2026-09-23). */
  readonly platform_facts_source?: string | null;
  /**
   * Set only for a Palo Alto firewall (PO 2026-10-21): show system info is retired, so content versions, uptime and
   * platform family are withheld (UNKNOWN) and this says why, once. Serial, model and software version come from the
   * type=version read (`platform_facts_source` is `pan_type_version`). Null for every other device.
   */
  readonly platform_facts_not_collected_reason?: string | null;
  /** Installed policy (V60), read every evening at 23:00 Europe/Istanbul: name (Check Point), time parsed and as reported, read time. */
  readonly policy_name?: string | null;
  readonly policy_installed_at?: string | null;
  readonly policy_installed_at_text?: string | null;
  readonly policy_read_at?: string | null;
  /** Newest inventory run of the device (Overview "inventory evidence age" filters). */
  readonly inventory_collected_at?: string | null;
  /** Present only while the device's onboarding flow is RUNNING or STOPPED. */
  readonly onboarding?: OnboardingView | null;
  /** The last pinned-identity comparison (PO decision 2026-10-18); absent from an older service, read as NOT_VERIFIED. */
  readonly identity_check?: IdentityCheckView;
}

export type DeviceRole = "gateway" | "management_server" | "appliance";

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

export function getDevice(deviceId: string): Promise<DeviceDetail> {
  return call(`/devices/${encodeURIComponent(deviceId)}`, "GET");
}

export function setBackupTarget(deviceId: string, enabled: boolean): Promise<{ device_id: string; backup_target: boolean; changed: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/backup-target`, "PUT", { enabled }));
}

export function requestFleetBackup(reason: string): Promise<{ targets: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call("/backups/collect-all", "POST", { reason }));
}

/**
 * Shell-level device list cache (`DEVICES_STALE_MS` = 30 s): shared across screens so navigating between Devices,
 * Backups, Operations, Administration and GlobalSearch does not re-fetch `/devices` within the staleness window.
 * Invalidated after device mutations and bypassed while a device job is actively executing/claimed/requested.
 */
export function listDevices(): Promise<{ devices: DeviceSummary[] }> {
  return readSharedCache(
    "devices",
    DEVICES_STALE_MS,
    () => call<{ devices: DeviceSummary[] }>("/devices", "GET"),
    (result) =>
      !(result.devices ?? []).some((d) => {
        const state = d.latest_job_state?.toUpperCase();
        return state === "EXECUTING" || state === "CLAIMED" || state === "REQUESTED";
      }),
  );
}

export type BackupDisposition = "KEEP" | "REMOVE";

export function deleteDevice(deviceId: string, backupDisposition?: BackupDisposition): Promise<{ deleted: boolean; device_id: string; backup_artefact_count: number }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/delete`, "POST",
    backupDisposition ? { backup_disposition: backupDisposition } : undefined));
}

export interface TransportEntry {
  readonly endpoint_id: string;
  readonly transport_kind: string;
}

export interface TransportSummary {
  readonly presence: "PRESENT" | "MISSING";
  readonly transports: TransportEntry[];
}

export interface ActionAffordance {
  readonly outcome: "PERMITTED" | "NO_APPLICABLE_AUTHORITY" | "DENIED" | "AUTHZ_NOT_EVALUATED";
  readonly authority: string | null;
  readonly reason_code: string | null;
}

export interface DeviceWorkspaceView {
  readonly device_id: string;
  readonly vendor_hint: string;
  readonly registration_source: string;
  readonly created_at: string;
  readonly is_test_target: boolean;
  readonly credential_configured: boolean;
  readonly enrollment_state: "DRAFT" | "ENROLLED" | "UNREACHABLE" | "DEGRADED" | "NOT_EVALUABLE";
  readonly disabled: boolean;
  readonly transport: TransportSummary;
  readonly action_affordance: Record<string, ActionAffordance>;
}

export function getDeviceWorkspace(deviceId: string): Promise<DeviceWorkspaceView> {
  return call(`/devices/${encodeURIComponent(deviceId)}`, "GET");
}

/**
 * Inventory read model (NXS-LOCAL-0160): the READ CONTRACT shared with
 * NXS-LOCAL-0159's persistence layer. `collected_at` is `null` until a
 * device's first inventory run lands -- never a placeholder timestamp.
 */
export interface InventoryAddress {
  readonly address: string;
  readonly family: "ipv4" | "ipv6";
  readonly role: "member" | "cluster_virtual";
}

export interface InventoryInterface {
  readonly name: string;
  readonly parent: string | null;
  readonly kind: string;
  readonly state: string;
  readonly vlan_id: number | null;
  /** V148: the link-layer address the device reported for this interface; masked to its vendor prefix for aiview. */
  readonly mac_address?: string | null;
  /** V148: Palo Alto zone the interface is bound to; a pseudonym for aiview. */
  readonly zone?: string | null;
  readonly addresses: InventoryAddress[];
}

/** device_inventory_ha (migration V17): a context's HA role and cluster mode, when the run recorded one. */
export interface InventoryHa {
  readonly role: string;
  readonly cluster_mode: string | null;
}

export interface InventoryRoute {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface: string | null;
  readonly protocol: string;
  readonly table: string | null;
}

export interface InventoryContext {
  readonly context: string;
  readonly vs_name?: string | null;
  readonly interfaces: InventoryInterface[];
  readonly routes: InventoryRoute[];
  readonly ha: InventoryHa | null;
}

/** V72: one Infoblox grid member as the Grid Manager reports it; the name arrives masked for aiview like a virtual system. */
export interface GridMemberView {
  readonly virtual_system: string;
  readonly address: string | null;
  readonly platform: string | null;
  readonly hardware_type: string | null;
  readonly hypervisor: string | null;
  readonly grid_master: boolean;
  readonly master_candidate: boolean;
  readonly ha_enabled: boolean;
  readonly ha_status: string | null;
  readonly node_status: string | null;
  readonly replication: string | null;
  readonly disk_percent: number | null;
  readonly memory_percent: number | null;
  readonly cpu_percent: number | null;
  readonly db_percent: number | null;
  readonly services: readonly { readonly service: string; readonly status: string }[];
  /** A Management Center's managed-device health (V271, manager-reported); absent or null when the read was not made. */
  readonly health_state?: "ERROR" | "WARNING" | "OK" | "INACTIVE" | "UNKNOWN" | null;
  readonly health_errors?: number | null;
  readonly health_warnings?: number | null;
  readonly health_checked_at?: string | null;
  /** At most three scrubbed vendor texts, or the closed reason token of an UNKNOWN (GATE_NOT_APPROVED, HEALTH_READ_FAILED, ...). */
  readonly health_messages?: readonly string[] | null;
}

export interface DeviceInventory {
  readonly device_id: string;
  readonly collected_at: string | null;
  readonly job: JobView | null;
  readonly contexts: InventoryContext[];
  readonly virtual_systems?: readonly string[] | string | null;
  readonly grid_members?: readonly GridMemberView[];
  readonly grid_summary?: GridSummaryView | null;
  /**
   * Reads this run deliberately did not send (PO 2026-10-21: a Palo Alto firewall read switched off), as read-kind
   * tokens -- e.g. `pan_show_interface_all`. What they provide is UNKNOWN, never "none".
   */
  readonly not_collected?: readonly string[];
  readonly not_collected_reason?: string | null;
  /**
   * PO 2026-10-24 (replace_12): `configuration` when this run's interfaces were derived from the stored configuration
   * (PAN-OS 12 or later): configured, not observed -- link state UNKNOWN except HA ports. Null otherwise.
   */
  readonly interfaces_source?: "configuration" | null;
}

export interface GridSummaryView {
  readonly dns_views: number | null;
  readonly dns_views_at_least: boolean;
  readonly auth_zones: number | null;
  readonly auth_zones_at_least: boolean;
  readonly dhcp_networks: number | null;
  readonly dhcp_networks_at_least: boolean;
  readonly dhcp_ranges: number | null;
  readonly dhcp_ranges_at_least: boolean;
  readonly top_networks: readonly { readonly network: string; readonly percent: number }[] | null;
  readonly licenses: readonly { readonly member: string; readonly type?: string; readonly kind?: string; readonly expiry_date?: string }[] | null;
}

export interface ClusterMember {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly ha_role?: string | null;
  readonly latest_job_state?: string | null;
  readonly latest_job_type?: string | null;
  readonly latest_job_terminal_reason?: string | null;
  readonly virtual_systems?: string | null;
}

/** `"all"` when every member has the row; otherwise the member device ids that do. */
export type Presence = "all" | string[];

export interface ClusterDifference {
  readonly device_id: string;
  readonly field: string;
  readonly value: string;
}

export interface ClusterInterface {
  readonly name: string;
  readonly kind: string;
  /** Present when the row came from a single device's own inventory (toClusterContexts); the cluster API does not carry it. */
  readonly vlan_id?: number | null;
  readonly addresses: InventoryAddress[];
  readonly presence: Presence;
  readonly differences: ClusterDifference[];
  readonly member_addresses?: Record<string, InventoryAddress[]>;
  readonly member_states?: Record<string, string>;
  /** V148: each member's own link-layer address (member-specific, never merged). */
  readonly member_macs?: Record<string, string>;
  /** V148: each member's zone for this interface. */
  readonly member_zones?: Record<string, string>;
}

export interface ClusterRoute {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface: string | null;
  readonly protocol: string;
  readonly presence: Presence;
  readonly differences: ClusterDifference[];
}

export interface ClusterContext {
  readonly context: string;
  readonly vs_name?: string | null;
  readonly interfaces: ClusterInterface[];
  readonly routes: ClusterRoute[];
}

export interface ClusterInventory {
  readonly cluster_member_ref: string;
  readonly members: ClusterMember[];
  readonly contexts: ClusterContext[];
  readonly virtual_systems?: readonly string[];
}

export function getDeviceInventory(deviceId: string): Promise<DeviceInventory> {
  return call(`/devices/${encodeURIComponent(deviceId)}/inventory`, "GET");
}

export interface DiagnosticTarget {
  readonly deviceId: string;
  readonly target: string;
  readonly vendor: string;
  readonly cluster?: string | null;
  readonly virtualSystems?: readonly string[];
  readonly commands: ReadonlyArray<{ gate_id: string; command_template: string; description?: string; timeout_s: number; runnable: boolean }>;
}

export function listFmgDiagnosticTargets(): Promise<{ targets: DiagnosticTarget[]; canExecute: boolean }> {
  return call("/api/v2/diagnostics/targets", "GET");
}

export interface DiagnosticHistoryRow {
  jobId: string; targetDeviceId: string; target: string; command: string; actor: string;
  submittedAt: string; state: string; exitStatus: number | null;
  description?: string; startedAt?: string | null; finishedAt?: string | null; durationMs?: number | null;
}
export function diagnosticHistory(deviceId: string, page: number, sort = "", order = ""): Promise<{ runs: DiagnosticHistoryRow[] }> {
  const sortQuery = sort ? `&sort=${encodeURIComponent(sort)}${order ? `&order=${encodeURIComponent(order)}` : ""}` : "";
  return call(`/api/v2/diagnostics/history?page=${page}${deviceId ? `&device_id=${encodeURIComponent(deviceId)}` : ""}${sortQuery}`, "GET");
}
export function runDiagnostic(deviceId: string, gateId: string, parameter: string | undefined, requestId: string): Promise<{ job_id: string }> {
  return call("/api/v2/diagnostics", "POST", { device_id: deviceId, gate_id: gateId,
    ...(parameter === undefined ? {} : { parameter }), request_id: requestId });
}

export interface DiagnosticResult extends DiagnosticHistoryRow {
  readonly queuePosition?: number | null;
  readonly terminalReason?: string | null;
  readonly output: string | null;
  readonly masked: boolean;
  readonly legacySummary: boolean;
  readonly jobId: string;
  readonly targetDeviceId: string;
  readonly port: string;
  readonly state: string;
  readonly statusToken: "UP" | "DOWN" | "OTHER" | "ABSENT" | null;
  readonly statusPresent: boolean;
  readonly lineCount: number | null;
  readonly shapeId: string | null;
  readonly maskedOutput: string | null;
}

export function getFmgDiagnostic(jobId: string): Promise<DiagnosticResult> {
  return call(`/api/v2/diagnostics/${encodeURIComponent(jobId)}`, "GET");
}

/** GET /devices/{id}/management-tree: what a Check Point management server manages (latest discovery run). */
export interface ManagementTreeNode {
  readonly kind: string;
  readonly cluster_member_ref?: string;
  readonly hostname?: string;
  readonly virtual_system?: string;
  readonly device_id: string | null;
  readonly imported: boolean;
  readonly ha_role: string | null;
  readonly enrollment_state: string | null;
  readonly last_collection_state: string | null;
  readonly last_collection_at: string | null;
  readonly category: "cluster" | "virtual_system" | "management_appliance" | "device";
  readonly model: string | null;
  readonly candidate_id: string | null;
  readonly ack_token: string | null;
  readonly acknowledged: boolean;
  readonly acknowledged_reason: string | null;
  readonly children: readonly ManagementTreeNode[];
}
/** One Multi-Domain Server hosting a Domain Management Server for a Domain, and whether that one is the Active one. */
export interface DomainHaServer {
  readonly hostname: string;
  readonly active: boolean;
}
/** A Domain's Active/Standby placement across the Multi-Domain Servers (servers sorted active first by the backend). */
export interface DomainHaEntry {
  readonly domain: string;
  readonly servers: readonly DomainHaServer[];
}
/**
 * Per-Domain HA placement of a Check Point MDS, from the latest policy collection. `observed_at` is null when it was
 * never collected; the list may name Domains the tree has no section for (Global, a Domain with no gateways).
 */
export interface DomainHa {
  readonly observed_at: string | null;
  readonly domains: readonly DomainHaEntry[];
}
export interface ManagementTree {
  readonly device_id: string;
  readonly vendor: string;
  readonly run_id: string | null;
  readonly discovered_at: string | null;
  readonly domains: ReadonlyArray<{ readonly domain: string | null; readonly nodes: readonly ManagementTreeNode[] }>;
  readonly counts: {
    readonly domains?: number; readonly clusters?: number; readonly gateways?: number; readonly virtual_systems?: number;
    readonly imported?: number; readonly management_appliances?: number; readonly not_in_nexus?: number; readonly acknowledged?: number;
  };
  /** Only for vendor check_point, and only from backends that collect it: absent otherwise. */
  readonly domain_ha?: DomainHa;
}

export function acknowledgeManagedItem(deviceId: string, token: string, acknowledge: boolean, reason?: string): Promise<{ ok: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/management-tree/acknowledge`, "POST", { token, acknowledge, reason }));
}

export function getManagementTree(deviceId: string): Promise<ManagementTree> {
  return call(`/devices/${encodeURIComponent(deviceId)}/management-tree`, "GET");
}

export function getClusterInventory(clusterMemberRef: string): Promise<ClusterInventory> {
  return call(`/clusters/${encodeURIComponent(clusterMemberRef)}/inventory`, "GET");
}

export type MemberDiffStatus = "SAME" | "DIFFERS" | "UNKNOWN";

export interface ClusterMemberDiffField {
  readonly key: string;
  readonly label: string;
  readonly note: string | null;
  readonly status: MemberDiffStatus;
  /** Each member's stored value; null when nothing is stored for that member (UNKNOWN, never a guess). */
  readonly values: Readonly<Record<string, string | null>>;
  /** Names that not every member has, for set-like fields (interfaces, routes, sections). */
  readonly detail: readonly string[];
}

export interface ClusterMemberDiff {
  readonly cluster_member_ref: string;
  readonly members: readonly { readonly device_id: string }[];
  readonly comparable: boolean;
  readonly reason: string | null;
  readonly summary: { readonly same: number; readonly differs: number; readonly unknown: number };
  readonly fields: readonly ClusterMemberDiffField[];
}

export function getClusterMemberDiff(clusterMemberRef: string): Promise<ClusterMemberDiff> {
  return call(`/clusters/${encodeURIComponent(clusterMemberRef)}/member-diff`, "GET");
}

export function requestInventoryCollect(deviceId: string, nonce?: string): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/inventory/collect`, "POST", nonce ? { nonce } : {}));
}

export function retryDeviceConfirm(deviceId: string): Promise<{ admitted: boolean; job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/confirm`, "POST", {}));
}

export function requestBulkInventoryCollect(): Promise<{ enrolled_devices: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call(`/devices/inventory/collect-all`, "POST", {}));
}

export function requestBulkConfigurationCollect(): Promise<{ enrolled_devices: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call(`/devices/configuration/collect-all`, "POST", {}));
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

/**
 * Configuration collection read model (14G, movement NXS-LOCAL-0165):
 * mirrors the inventory read model's own shape above. `change_state` is
 * `null` until a device's first configuration run lands.
 */
export interface ConfigurationIndexEntry {
  readonly context: string;
  readonly section: string;
  readonly source: "tpl" | "dg" | "shared" | "local" | null;
  readonly entry_count: number;
  readonly has_override: boolean;
}

export interface ConfigurationOverride {
  readonly context: string;
  readonly category: string;
  readonly element_path: string;
  readonly panorama_source: string | null;
}

export interface ConfigurationSupplementaryRun {
  readonly read_kind: string;
  readonly collected_at: string;
  readonly canonical_hash: string;
  readonly change_state: "changed" | "unchanged" | "first_run";
}

/** V22 configuration_run_deviation_summary: what changed between this run and the previous one, by section. */
export interface ConfigurationDeviationEntry {
  readonly context: string;
  readonly section: string;
  readonly kind: string;
  readonly old_count: number | null;
  readonly new_count: number | null;
  /** The Backups screen's major category for this section; null when the change is minor (2026-10-23). */
  readonly category?: string | null;
}

export interface ConfigurationDeviationSummary {
  readonly status: string;
  readonly entries: ConfigurationDeviationEntry[];
}

export interface DeviceConfiguration {
  readonly device_id: string;
  readonly collected_at: string | null;
  readonly vendor: string | null;
  readonly read_kind: string | null;
  readonly canonical_hash: string | null;
  readonly change_state: "changed" | "unchanged" | "first_run" | null;
  readonly change_deviation_summary?: ConfigurationDeviationSummary | null;
  readonly withheld_line_count: number;
  readonly sanitized_text_available: boolean;
  readonly text_readable: boolean;
  readonly index: ConfigurationIndexEntry[];
  readonly overrides: ConfigurationOverride[];
  readonly supplementary_runs: ConfigurationSupplementaryRun[];
}

export interface ConfigurationDeviceListEntry {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly vendor: string;
  readonly last_collected_at: string | null;
  readonly change_state: "changed" | "unchanged" | "first_run" | null;
  /** Design language section 2: members are grouped under this cluster reference (null for a standalone device). */
  readonly cluster_member_ref?: string | null;
  /** Section 3: agreement between members is judged by these, never by eye. */
  readonly canonical_hash?: string | null;
  readonly projected_settings?: number | null;
}

export function getDeviceConfiguration(deviceId: string): Promise<DeviceConfiguration> {
  return call(`/devices/${encodeURIComponent(deviceId)}/configuration`, "GET");
}

export function getDeviceConfigurationText(deviceId: string): Promise<string> {
  return callText(`/devices/${encodeURIComponent(deviceId)}/configuration/text`);
}

export function requestConfigurationCollect(deviceId: string, nonce?: string): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/configuration/collect`, "POST", nonce ? { nonce } : {}));
}

/** One stored administrator account (ADM-01): safe fields only, never a password, hash, key or real name. */
export interface AdminAccountRow {
  /** The account name; a keyed `USR-` token in the masked (AIView) view. */
  readonly account_name: string;
  readonly role: string;
  readonly auth_source: string;
  /** YES, NO or UNKNOWN: the configuration's own statement; UNKNOWN means it does not say. */
  readonly two_factor: string;
  readonly public_key: string;
  readonly password_set: string;
  readonly detail: string;
  readonly source: string;
  readonly collected_at: string;
}

export interface DeviceAdminAccounts {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly vendor: string;
  readonly device_kind: string;
  readonly collected_at: string | null;
  readonly accounts: AdminAccountRow[];
}

export function getDeviceAdminAccounts(deviceId: string): Promise<DeviceAdminAccounts> {
  return call(`/devices/${encodeURIComponent(deviceId)}/configuration/admin-accounts`, "GET");
}

export function listConfigurations(): Promise<{ devices: ConfigurationDeviceListEntry[] }> {
  return call("/configuration", "GET");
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

export interface ComplianceOverview {
  readonly total_firewalls: number;
  readonly evaluated_firewalls: number;
  readonly assured_compliance_pct: number;
  readonly evidence_coverage_pct: number;
  readonly observed_compliance_pct: number;
  readonly critical_deficiencies: number;
  readonly data_gaps: number;
  /** pass + fail + unavailable over every control on every evaluated firewall; NOT_APPLICABLE is not a check. */
  readonly control_checks?: number;
  /** Devices shown with their previous evaluation while the background re-evaluates a changed configuration or rule set. */
  readonly pending_reevaluation?: number;
  readonly frameworks: readonly {
    readonly framework: string;
    readonly score_pct: number;
    readonly total_controls: number;
    readonly pass_count: number;
    readonly fail_count: number;
    readonly data_unavailable_count: number;
  }[];
}

export interface ComplianceFrameworkMapping {
  readonly framework: string;
  readonly reference?: string;
  readonly clauseId?: string;
  readonly version?: string;
  readonly frameworkVersion?: string;
  readonly profile?: string;
  readonly mappingStrength?: string;
  readonly relationship?: string;
}

export interface ComplianceControlItem {
  readonly control_id: string;
  readonly title: string;
  readonly description: string | null;
  readonly family?: string | null;
  readonly severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  readonly category: string;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly status: "PASS" | "FAIL" | "DATA_UNAVAILABLE";
  readonly compliance_pct: number;
  readonly target_device_count: number;
  readonly pass_count: number;
  readonly fail_count: number;
  readonly data_unavailable_count: number;
  readonly missing_reason?: string;
  readonly affected_devices: readonly string[];
  /** Vendors whose devices this check was evaluated on (two vendors' checks can share a title). */
  readonly vendors?: readonly string[];
}

export interface ComplianceControlsResponse {
  readonly total_controls: number;
  readonly controls: readonly ComplianceControlItem[];
}

export interface ComplianceGuidance {
  readonly summary: string;
  readonly steps: readonly string[];
  readonly cli?: string | null;
  readonly references: readonly string[];
  readonly caution?: string | null;
}

export interface DeviceComplianceItem {
  readonly controlId: string;
  readonly title: string;
  readonly severity: string;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly verdict: string;
  readonly reasonCode: string;
  readonly displayStatus: string;
  readonly missingEvidenceId?: string;
  readonly requiredGateEntry?: string;
  readonly message?: string;
  readonly observedValue?: string | null;
  readonly rationale?: string | null;
  readonly guidance?: ComplianceGuidance | null;
}

export interface DeviceComplianceResult {
  readonly device_id: string;
  readonly hostname: string;
  readonly vendor: string;
  readonly totalAssigned: number;
  readonly passCount: number;
  readonly failCount: number;
  readonly dataUnavailableCount: number;
  readonly observedCompliance: number;
  readonly evidenceCoverage: number;
  readonly assuredCompliance: number;
  readonly items: readonly DeviceComplianceItem[];
}

export function getComplianceOverview(): Promise<ComplianceOverview> {
  return call<ComplianceOverview>("/compliance/overview", "GET");
}

export function getComplianceControls(): Promise<ComplianceControlsResponse> {
  return call<ComplianceControlsResponse>("/compliance/controls", "GET");
}

export interface ComplianceControlDetail {
  readonly control_id: string;
  readonly title: string;
  readonly severity: string;
  readonly status: string;
  readonly rationale: string | null;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly expected: readonly { vendor: string; text: string }[];
  readonly devices: readonly { device_id: string; hostname: string | null; vendor: string; status: string; observed_value: string | null; message: string | null; guidance?: ComplianceGuidance | null }[];
}

export function getComplianceControlDetail(id: string): Promise<ComplianceControlDetail> {
  return call<ComplianceControlDetail>(`/api/v2/compliance/controls/${encodeURIComponent(id)}`, "GET");
}

export function getDeviceCompliance(deviceId: string): Promise<DeviceComplianceResult> {
  return call<DeviceComplianceResult>(`/devices/${encodeURIComponent(deviceId)}/compliance`, "GET");
}

export function triggerComplianceEvaluation(deviceId?: string): Promise<ComplianceOverview> {
  return call<ComplianceOverview>("/compliance/evaluate", "POST", deviceId ? { device_id: deviceId } : {});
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

export type CpFailoverState = "PLANNED" | "PRECHECK" | "FAILING_OVER" | "SWITCHED" | "POSTCHECK" | "RETURNING" | "DONE" | "STOPPED";
export type CpFailoverCheckStatus = "PASS" | "FAIL" | "UNKNOWN" | "WARN" | "NOT_EVALUATED";
export interface ReadinessMember { device_id: string; hostname: string | null; ha_role: string | null }
export interface CpFailoverUnit { maskedName?: string; maskedMembers?: Array<Omit<ReadinessMember, "hostname"> & { maskedLabel: string }>; masked?: boolean; members?: ReadinessMember[]; unitId: string; clusterId: string; cluster_member_ref: string; vendor?: "check_point" | "palo_alto" | "cisco_asa" | "fortinet"; virtual_system?: string;
  /** VSX: the chassis and each Virtual System are separate units; the chassis is listed first (VSX_CHASSIS_FAILOVER_UNIT_2026_10_23.md). */
  unitKind?: "CLUSTER" | "VSX_CHASSIS" | "VIRTUAL_SYSTEM";
  /** Set when the server offers no failover for this unit (a VSX chassis whose mode is unknown); approvals and starts are refused with this code. */
  failoverRefusal?: string | null;
  /** VSX chassis (PO_DECISION_RECORD_2026_11_23_VSX_VS0_INDEPENDENT.md): VS0 and every VS are independent units. The VS0 mode
   * of its latest readiness; `chassisAction` FAILOVER = "Fail over VS0" (HA or VSLS mode; null while the mode is unknown);
   * `chassisStartRefusal` why a VS0 start would be refused now (the chassis's own readiness); `sequenceAction` the optional
   * "Fail over all virtual systems" (one VS run after another) and `sequenceStartRefusal` why it would be refused now (a VS
   * not ready); the latest such sequence. */
  chassisMode?: "HA" | "VSLS" | "UNKNOWN"; chassisAction?: "FAILOVER" | null;
  chassisStartRefusal?: string | null; sequenceAction?: "FAILOVER_ALL_VIRTUAL_SYSTEMS" | null; sequenceStartRefusal?: string | null;
  sequence?: CpFailoverSequence;
  canApprove: boolean; canStart: boolean; canSchedule: boolean; canRunReadiness?: boolean; mode?: string; recoveryMode?: "ACTIVE_UP" | "PRIMARY_UP" | "UNKNOWN"; refusalReason?: string | null; readinessObservedAt?: string | null;
  /** Palo Alto units only: the server's config-sync facts (PAN_CONFIG_SYNC_REMEDIATION_2026_10_24.md §6). */
  configSync?: PanConfigSyncFacts;
  /**
   * FortiGate units only (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md): true while the server offers the failover
   * itself (readiness on, the execution switch ON, the global mutation switch on); absent or false = readiness only.
   */
  executionOffered?: boolean }
export type PanConfigSyncState = "QUEUED" | "READING_STATE" | "SYNCING" | "DONE" | "STOPPED";
/** One configuration sync request and its end; opaque member ids only. */
export interface PanConfigSyncRecord { syncId: string; state: PanConfigSyncState; outcome: string | null; deviceStatus: "success" | "error" | null;
  sourceRef: string; targetRef: string; requestedAt: string; startedAt: string | null; finishedAt: string | null; mutationPossible: boolean;
  readinessRunId: string | null; readinessRefusal: string | null }
/**
 * `offered`: the newest readiness recorded check 4 (Configuration sync) FAIL. `canRun`: the server offers this session the
 * button. `refusal`: why the server would refuse now (the button is then disabled with it). The UI decides nothing itself.
 */
export interface PanConfigSyncFacts { offered: boolean; canRun: boolean; refusal: string | null; sourceRef: string | null; targetRef: string | null;
  readinessObservedAt: string | null; readinessOutcome?: "PASS" | "FAIL" | "IN_PROGRESS" | "UNKNOWN" | null; settling?: boolean; latest: PanConfigSyncRecord | null }
export interface ReadinessCheck { device_id?: string; checkNo: number; title: string; member: string; result: CpFailoverCheckStatus; summary: string; blocking: boolean;
  /** The stored derived evidence (an object from the summary, a JSON string from a run detail) and its observation time. */
  derived?: unknown; observedAt?: string;
  /** Palo Alto check 4 with config sync off on a member: this row's own member state; absent on older evidence. */
  memberSync?: "off" | "on" | "unknown" }
/** One "Fail over all virtual systems" sequence of a VSLS chassis; opaque references and VSIDs only. */
export interface CpFailoverSequence { sequenceId: string; state: "RUNNING" | "DONE" | "STOPPED"; outcome: string | null; total: number;
  started: number; vsIds: string[]; currentRunId: string | null; failedVsId: string | null; requestedAt: string; finishedAt: string | null }
export interface HaPairViewFacts { vendor: string; state: "HEALTHY" | "DEGRADED" | "UNKNOWN"; reason: string | null;
  sync: "IN_SYNC" | "NOT_IN_SYNC" | "UNKNOWN"; syncReason: string | null; syncObservedAt?: string | null;
  syncBasis?: "BOTH_MEMBERS" | "PRIMARY_REPORT" | null; members: Array<{ device_id: string; role: string }> }
export interface CpFailoverSummary extends Pick<CpFailoverUnit, "unitId" | "clusterId" | "cluster_member_ref" | "vendor" | "virtual_system" | "members" | "masked" | "mode" | "refusalReason" | "readinessObservedAt" | "unitKind" | "failoverRefusal" | "configSync" | "chassisMode" | "chassisAction" | "sequenceAction" | "executionOffered"> {
  activeWindow: boolean; lastRunState: string | null; lastRunOutcome: string | null; lastRunAt: string | null; canRunReadiness: boolean;
  /** False for a listed pair whose vendor has no readiness yet (Cisco ASA while its readiness switch is off): shown, never run. */
  readinessAvailable?: boolean;
  /**
   * The platform's two readiness switches by vendor id (ids and booleans only), the reason a Cisco ASA or FortiGate pair has no
   * readiness. Absent when the server could not read them: that is "unknown", never "off".
   */
  readinessSwitches?: { cisco_asa?: boolean; fortinet?: boolean };
  /** Cisco ASA / FortiGate pairs only: the stored HA roles in cluster-view form; `sync` comes from the latest stored readiness run's Configuration sync check. */
  haView?: HaPairViewFacts;
  readiness: { status: "READY" | "NOT_READY" | "UNKNOWN"; observedAt: string; failedCheck: string; stopCode?: string; checks: Array<ReadinessCheck & { status: CpFailoverCheckStatus; derived: Record<string, unknown> }> } | null;
}
export interface CpFailoverApproval { approvalId: string; windowFrom: string; windowUntil: string; reason: string; revokedAt: string | null; requestId?: string; revision?: number; policy?: "ADMIN_SINGLE" | "OPERATION_ADMIN_TWO_PERSON"; approved?: boolean; executionNonce?: string; canStart?: boolean; canApprove?: boolean }
export interface CpFailoverRun {
  runId: string; approvalId: string; scheduledFor: string; state: CpFailoverState; step: string;
  outcome: string | null; failedCheck: string | null; message: string | null; steps: string[]; kind?: "FAILOVER" | "READINESS";
  mutationPossible?: boolean | null; incidentRef?: string | null; lastConfirmedRoles?: Record<string, string>;
  /** Check Point FAILOVER runs only: "Resume return step" (CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md §6). */
  resume?: CpFailoverResume;
}
/** EXPIRED: a request that never started and outlived its 30 minutes (contract §2.1 row 12); terminal, spent. */
export type CpFailoverResumeState = "PENDING_APPROVAL" | "QUEUED" | "READING_STATE" | "RETURNING" | "POST_RETURN" | "DONE" | "STOPPED" | "EXPIRED";
/** The server's resume verdict for a stopped run and, once requested, the resume's own state. Opaque member refs only. */
export interface CpFailoverResume {
  eligible: boolean; refusal: string | null; canResume: boolean; businessHoursInside: boolean; businessHours: string;
  resumeId?: string; state?: CpFailoverResumeState; step?: string; outcome?: string | null; failedCheck?: string | null;
  message?: string | null; policy?: "ADMIN_SINGLE" | "OPERATION_ADMIN_TWO_PERSON"; requestedAt?: string; expiresAt?: string;
  businessHoursAcknowledged?: boolean; approved?: boolean; formerActiveRef?: string; peerRef?: string; canApprove?: boolean;
}
/** Workers write "post_return" for the checks after the return step; "final" is the older name, still accepted. */
export interface CpFailoverCheck extends ReadinessCheck { phase: "pre" | "post" | "post_return" | "final"; device_id: string; hostname: string | null; cluster_member_ref: string; checkNo: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16; status: CpFailoverCheckStatus; derived: string; observedAt: string }
export interface CpFailoverRunDetail extends CpFailoverRun { checks: CpFailoverCheck[] }

/** Cisco ASA has the read endpoints and the readiness request only (PO_DECISION_REQUEST_2026_11_13_ASA_FAILOVER_READINESS.md). */
/** FortiGate likewise, plus the Palo Alto write flow while its execution switch is on (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md). */
const failoverPath = (vendor?: string) => vendor === "palo_alto" ? "/api/v2/pan-failover" : vendor === "cisco_asa" ? "/api/v2/asa-failover" : vendor === "fortinet" ? "/api/v2/fgt-failover" : "/api/v2/cp-failover";
const cpQuery = (unit: CpFailoverUnit) => `clusterId=${encodeURIComponent(unit.clusterId)}&unitId=${encodeURIComponent(unit.unitId)}`;
/** By a member's device id; display names are masked by the server for aiview. */
export const listCpFailoverUnits = (memberDeviceId: string, vendor?: string) => call<CpFailoverUnit[]>(`${failoverPath(vendor)}/units?memberDeviceId=${encodeURIComponent(memberDeviceId)}`, "GET");
export const listCpFailoverSummary = () => call<CpFailoverSummary[]>("/api/v2/cp-failover/summary", "GET");
export const listCpFailoverApprovals = (unit: CpFailoverUnit) => call<CpFailoverApproval[]>(`${failoverPath(unit.vendor)}/approvals?${cpQuery(unit)}`, "GET");
export const listCpFailoverRuns = (unit: CpFailoverUnit) => call<CpFailoverRun[]>(`${failoverPath(unit.vendor)}/runs?${cpQuery(unit)}`, "GET");
export const getCpFailoverRun = (runId: string, vendor?: string) => call<CpFailoverRunDetail>(`${failoverPath(vendor)}/runs/${encodeURIComponent(runId)}`, "GET");
/** `operation`: omitted for the unit's own failover (a VSX chassis's VS0 run); FAILOVER_ALL_VIRTUAL_SYSTEMS for the chassis sequence. */
export const approveCpFailover = (unit: CpFailoverUnit, from: string, until: string, reason: string, requestId: string,
  operation?: CpFailoverOperation) =>
  call<CpFailoverApproval>(`${failoverPath(unit.vendor)}/approvals`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, windowFrom: from, windowUntil: until, reason, requestId,
    ...(operation && operation !== "FAILOVER" ? { operation } : {}) });
export type CpFailoverOperation = "FAILOVER" | "FAILOVER_ALL_VIRTUAL_SYSTEMS";
export const secondApproveCpFailover = (unit: CpFailoverUnit, requestId: string, revision: number) =>
  call<CpFailoverApproval>(`${failoverPath(unit.vendor)}/approvals/${encodeURIComponent(requestId)}/approve`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, revision });
/** Why a withdrawal did not happen (an older server sends no `reason`): the server refuses once a run or a sequence started. */
export type CpFailoverRevokeReason = "REVOKED" | "ALREADY_REVOKED" | "ALREADY_USED" | "NOT_FOUND";
/** Withdraw a request that has not started a run; `revoked: false` = it was already withdrawn, used or unknown (`reason` says which). */
export const revokeCpFailoverApproval = (unit: CpFailoverUnit, approvalId: string) =>
  call<{ revoked: boolean; reason?: CpFailoverRevokeReason }>(`${failoverPath(unit.vendor)}/approvals/${encodeURIComponent(approvalId)}/revoke`, "POST", {});
export const startCpFailover = (unit: CpFailoverUnit, binding: { requestId: string; revision: number; executionNonce: string; warningConfirmed: true }) =>
  call<{ runId: string }>(`${failoverPath(unit.vendor)}/runs`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, scheduledFor: null, ...binding });
/** {@code scope}: only the bulk readiness run passes one, so its units share one business-hours confirmation. */
export const runCpFailoverReadiness = (unit: Pick<CpFailoverUnit, "clusterId" | "unitId" | "vendor">, scope?: BusinessHoursAckScope) =>
  call<{ runId: string }>(`${failoverPath(unit.vendor)}/units/${encodeURIComponent(unit.unitId)}/readiness`, "POST",
    { clusterId: unit.clusterId, unitId: unit.unitId }, scope);
/** Request "Resume return step" for a stopped Check Point run; the actor is the session, never the body. */
export const resumeCpFailoverReturn = (runId: string, expectedIncidentId: string, reason: string, businessHoursAck: boolean) =>
  call<{ runId: string; resumeId: string; state: "QUEUED" | "PENDING_APPROVAL" }>(`/api/v2/cp-failover/runs/${encodeURIComponent(runId)}/resume-return`,
    "POST", { expectedIncidentId, reason, businessHoursAck });
/** A second, distinct administrator approves a pending two-person resume. */
export const approveCpFailoverResume = (runId: string, resumeId: string, businessHoursAck: boolean) =>
  call<{ runId: string; resumeId: string; state: "QUEUED" }>(`/api/v2/cp-failover/runs/${encodeURIComponent(runId)}/resume-return/approve`,
    "POST", { resumeId, businessHoursAck });
/** Palo Alto only: sync the running configuration from the named active member to the named passive one. */
export const requestPanConfigSync = (unit: Pick<CpFailoverUnit, "clusterId" | "unitId">, sourceDeviceId: string, targetDeviceId: string) =>
  call<PanConfigSyncRecord>(`/api/v2/pan-failover/units/${encodeURIComponent(unit.unitId)}/config-sync`, "POST",
    { clusterId: unit.clusterId, sourceDeviceId, targetDeviceId });
export const getPanConfigSync = (syncId: string) =>
  call<PanConfigSyncRecord>(`/api/v2/pan-failover/config-syncs/${encodeURIComponent(syncId)}`, "GET");
/** One open failover incident, or a stopped run whose unresolved send blocks every failover in the estate. */
export interface FailoverIncident {
  incidentRef: string; clusterId: string; unitId: string; cluster_member_ref: string; maskedName?: string;
  vendor?: string | null; reason: string; openedAt: string; incidentActive: boolean; blocksEstate: boolean;
  unresolvedSends: number; members: Array<{ device_id: string }>;
}
export interface FailoverIncidents { canRelease: boolean; roleNote: string | null; incidents: FailoverIncident[] }
export const listFailoverIncidents = () => call<FailoverIncidents>("/api/v2/cp-failover/incidents", "GET");
/** security_admin only; the server takes the actor from the session, the body carries the reason only. */
export const releaseFailoverIncident = (incidentRef: string, reason: string) =>
  call<{ incidentRef: string; status: string }>(`/api/v2/cp-failover/runs/${encodeURIComponent(incidentRef)}/incident/release`, "POST", { reason });

export interface HttpsCertificateView {
  readonly available: boolean;
  readonly strict?: boolean;
  readonly certificate_changed?: boolean;
  readonly can_accept?: boolean;
  readonly can_set_strict?: boolean;
  readonly certificates?: readonly {
    trust_entry_id: string;
    status: "ACTIVE" | "PENDING";
    fingerprint_sha256: string;
    subject_cn: string;
    issuer_cn: string;
    not_after: string;
  }[];
}
export function getHttpsCertificate(deviceId: string): Promise<HttpsCertificateView> {
  return call(`/devices/${encodeURIComponent(deviceId)}/https-certificate`, "GET");
}
export function acceptHttpsCertificate(deviceId: string, trustEntryId: string): Promise<unknown> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/https-certificate/accept`, "POST", { trustEntryId }));
}
export function setHttpsCertificateStrict(deviceId: string, strict: boolean): Promise<unknown> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/https-certificate/strict`, "PUT", { strict }));
}

/** Secondary field: the recorded serial of an enrolled Palo Alto firewall shown by its hostname. */
export interface PolicyTarget { deviceId: string; name: string; context: string; syncStatus: string; serial?: string }
/** A Panorama target selector (a firewall serial) resolved against the inventory; `name` is the hostname when enrolled. */
export interface PolicyFirewallRef { serial: string; deviceId: string; name: string; enrolled: boolean }
export interface PolicyMetadata {
  id: string; sourceId: string; sourceName: string; vendor: string; containerId: string;
  containerName: string; name: string; collectedAt: string; artefactRef: string; targets: PolicyTarget[]; ruleCount?: number;
}
export interface PolicySchedule {
  kind: "one-time" | "recurring" | "unknown"; start: string | null; end: string | null;
  windows: { days: number[]; monthDays: number[]; months?: number[]; start: string; end: string }[];
  timezone: string; timezoneKnown: boolean;
}
export interface PolicyRevision {
  revision: number; ruleId: string; identityFallback: boolean; changeType: "added" | "removed" | "modified";
  collectedAt: string; changedOn: string | null; changedBy: string | null;
  changes: { field: string; before: unknown; after: unknown }[];
  targetDevices?: PolicyFirewallRef[];
}
export const getPolicyHistory = (id: string, rule = "", page = 0) => call<{ revisions: PolicyRevision[]; page: number }>(
  `/api/v2/policy/policies/${encodeURIComponent(id)}/history?rule=${encodeURIComponent(rule)}&page=${page}`, "GET");
export interface PolicyObject {
  id: string; name: string; type: string; status: string; members?: string[]; values?: string[]; children?: PolicyObject[]; schedule?: PolicySchedule | null;
}
export interface PolicyCell { refs: string[]; negated: boolean }
export interface PolicyHitCounts {
  hits: number | null; firstHit: string | null; lastHit: string | null; source: "device" | "mds";
  collectedAt: string; level?: string | null;
  firewalls: { deviceId: string; context: string; hits: number | null; firstHit: string | null; lastHit: string | null;
    createdAt: string | null; modifiedAt: string | null; collectedAt: string }[];
}
export interface PolicyHygieneFinding { findingClass: string; severity: "HIGH" | "MEDIUM" | "LOW"; evidence: string }
export interface PolicyHygieneAssessment {
  shadowStatus: "UNKNOWN" | "NOT_SHADOWED" | "REDUNDANT" | "CONFLICT"; shadowReason: string | null; coveringRuleId: string | null;
  /** For "earlier rule has unsupported constraints": the earliest earlier rule that kept this one from being proven, with its number. Absent from an older service. */
  blockingRuleId?: string | null; blockingRuleNumber?: number | null;
  findings: PolicyHygieneFinding[]; permissiveness: NonNullable<PolicyRule["permissiveness"]>;
  timeStatus: string; expiring: boolean; counterWindow: string; hitSource: string; hitsCollectedAt: string | null;
}
/** Policy-wide analysis coverage, two separate questions: what the shadow analysis decided, and which rules carry hit counters at all. */
export interface PolicyHygieneCoverage { rules: number; shadowProven: number; shadowUnknown: number; hitsCollected: number; hitsMissing: number }
export interface PolicyHygienePage {
  rows: { ruleId: string; number: number; name: string; sectionId: string; findings: PolicyHygieneFinding[]; hygiene: PolicyHygieneAssessment }[];
  counts: Record<string, number>; total: number; page: number; pageSize: number; budgetReached: boolean; days: number;
  /** Absent from an older service; the tab then says the coverage is UNKNOWN rather than deriving it from a page. */
  coverage?: PolicyHygieneCoverage;
  /** Every `unknown` evidence string counted over the whole policy (rules carrying it), most frequent first. */
  unknownReasons?: { evidence: string; rules: number }[];
  /** Policy-wide: how many distinct earlier rules keep others from being proven, and the five that block the most (ids, numbers, counts). Absent from an older service. */
  blockers?: { distinct: number; top: { ruleId: string; number: number; blocks: number }[];
    split?: { class: string; cell: string; status: string; type: string; nativeType: string; partialPrior: boolean | "UNKNOWN"; blockers: number; blockedRules: number }[] };
}
/** Policy Insights phase P1 (POLICY_INSIGHTS_DESIGN_2026_11_24.md): the closed vocabularies the service sends. */
export type InsightType = "I1" | "I2" | "I3" | "I4" | "I5" | "I6" | "I7" | "I8" | "I9" | "I10" | "I11" | "I12" | "I13";
export type InsightGrade = "PROVEN" | "SUPPORTED" | "INDICATED" | "NOT_ESTABLISHED" | "NOT_EVALUABLE";
export type InsightNeeds = "NONE" | "TRAFFIC_LOGS" | "COUNTER_SAMPLES" | "NEW_COLLECTION" | "VENDOR_REPORT" | "NOT_RESOLVABLE";
export interface InsightRuleRef { ruleId: string; number: number; name: string; insightRole: "subject" | "covering" | "overlapping" | "promoteAbove" | "crossed" | "merged" | "UNKNOWN" }
export interface PolicyInsight {
  insightId: string; insightType: InsightType; evidenceGrade: InsightGrade; insightScope: "package" | "domain";
  rules: InsightRuleRef[]; objectIds: string[];
  raiseTo: { evidenceGrade: InsightGrade; insightNeeds: InsightNeeds };
  insightCaveats: string[]; evidence: string[];
  /**
   * I10: the counter evidence (hits, first/last hit, source, collection time, window); I11/I12: counts; I3: coveringRules
   * and coverAction (SAME | DIFFERENT | INLINE_LAYER), or unionReason when the work budget ran out; I4: overlappingRules and
   * moreOverlapping (the overlapping rules listed are capped at 10), or partialReason when the work budget ran out; I7:
   * reorderResult (SAFE | SAFE_INSPECTION_CHANGES), equivalence (EQUIVALENT | CHANGES | NOT_PROVEN), crossedRules,
   * moreCrossed, decidingRules, changedRules, changedBoxes and crossedProof (per rule: ruleId, crossedReason, inspectionChanges),
   * or reorderReason when the work budget ran out.
   */
  counter: Record<string, string | number | boolean | string[] | null>;
}
export interface PolicyInsightWaiting {
  blockingRuleId: string | null;
  blockingRuleNumber: number | null;
  shadowReason: string;
  reasonClass: "LOGS" | "COLLECTION" | "NOT_RESOLVABLE";
  rules: number;
}
/** I7: why one rule the promote crosses (or the broad rule itself) is harmless, and whether its profile or log setting differs. */
export interface InsightCrossedProof { ruleId: string; crossedReason: "disjoint" | "same verdict effect" | "UNKNOWN"; inspectionChanges: boolean }
export interface PolicyInsightCounts {
  rules: number; decided: number; upToWithLogs: number; logResolvable: number; collectionResolvable: number; notResolvable: number;
  notReadable?: number; waiting?: number;
  notDecidable: { shadowReason: string; reasonClass: "LOGS" | "COLLECTION" | "NOT_RESOLVABLE"; rules: number }[];
  waitingRules?: PolicyInsightWaiting[];
  hitsCollected: number; hitsMissing: number; disabledRules: number; outsideSecurityRules: number;
}
export interface PolicyInsightNotEvaluable {
  insightType: InsightType; evidenceGrade: "NOT_EVALUABLE"; evidence: string[]; rules: number | null;
  raiseTo: { evidenceGrade: InsightGrade; insightNeeds: string };
}
export interface PolicyInsightsPage {
  vendor: string;
  /** False for a package whose vendor has no insights (neither Check Point nor Palo Alto): that is not "nothing found". */
  supported: boolean;
  /** Types or passes the service could not evaluate for this package, each with its reason: never a zero (design 3.1). `rules` null means the whole package. Absent from an older service. */
  notEvaluable?: PolicyInsightNotEvaluable[];
  insights?: PolicyInsight[]; counts?: PolicyInsightCounts;
  byType?: Record<string, number>; byGrade?: Record<string, number>;
  /** Phase P2a: the I3 union-cover pass in numbers. Absent from an older service. */
  unionCover?: { evaluated: number; covered: number; notProven: number; notEvaluable: { unionReason: string; rules: number }[] };
  /** Phase P2b: the I4 partial-shadow pass in numbers. Absent from an older service. */
  partialShadow?: { evaluated: number; partial: number; differentAction: number; notProven: number; notEvaluable: { partialReason: string; rules: number }[] };
  /** Phase P2c-2a: the I5 adjacent-merge pass in numbers. Absent from an older service. */
  merge?: { evaluated: number; candidates: number; alreadyShadowed: number; differsInSeveralCells: number;
    differentEffect: number; differentInstallOn: number; anchorBlocked: number; notProven: number;
    notEvaluable: { mergeReason: string; rules: number }[] };
  /** Phase P2c-1: the I7 safe-reorder pass in numbers (one move per I4 rule). Absent from an older service. */
  safeReorder?: { evaluated: number; safe: number; safeInspectionChanges: number; unsafeDifferentEffect: number; anchorBlocked: number; crossesSection: number;
    notProven: number; notEvaluable: { reorderReason: string; rules: number }[] };
  total?: number; page?: number; pageSize?: number; days?: number; collectedAt?: string; complete?: boolean;
}
export interface PolicyInsightDetail {
  insight: PolicyInsight; rules: PolicyRuleDetail["rule"][]; objects: { id: string; uid: string; name: string; type: string; values?: string[]; members?: string[]; ruleCount?: number; groupCount?: number }[];
  /** The objects the involved rules' cells and reference extras name (id, name, type, status), for the cell-by-cell comparison. Absent from an older service. */
  ruleObjects?: PolicyObject[];
  days: number; collectedAt?: string; complete?: boolean;
}
export const getPolicyInsights = (id: string, page = 0, type = "", grade = "", days = 90) =>
  call<PolicyInsightsPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/insights?page=${page}&${new URLSearchParams({ type, grade, days: String(days) })}`, "GET");
/** The insight list for the type / grade filter as one CSV file (no paging); the same error shape as `call`, so a 503 POLICY_BUSY reads as a wait. */
export async function downloadPolicyInsights(id: string, type: string, grade: string, days: number) {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/insights.csv?${new URLSearchParams({ type, grade, days: String(days) })}`, { credentials: "include" });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Insights export failed" })) } satisfies ApiError;
  return response.blob();
}
export interface ProposalRuleRef { ruleId: string; ruleName: string; ruleNumber: number }
export interface ProposalStep {
  subject: ProposalRuleRef | null; above: ProposalRuleRef | null; result: string; reason?: string | null; accepted: boolean;
  equivalence?: string | null; crossedRules?: ProposalRuleRef[] | number | null; inspectionChanges?: boolean;
}
export interface ProposalMerge {
  surviving: ProposalRuleRef | null; merged: ProposalRuleRef | null; differingCell?: string | null; result?: string | null; reason?: string | null;
  accepted: boolean; equivalence?: string | null;
}
export interface ProposalSectionOrder {
  sectionId: string; offset: number; totalRules: number; before: string[]; after: string[]; moreRules: number; more?: string | null;
}
export interface PolicyProposalResponse {
  vendor: string;
  supported: boolean;
  days?: number; collectedAt?: string; complete?: boolean;
  packageVerdict?: string; label?: string | null; accepted?: number; refused?: Record<string, number>; inspectionChanges?: number;
  budgetStopped?: boolean; emptyReason?: string | null; maxSubjects?: number; candidatesTotal?: number; tried?: number; notTried?: number;
  truncated?: boolean; notTriedNote?: string | null;
  steps?: ProposalStep[]; order?: ProposalSectionOrder[]; caveat?: string; insightCaveats?: string[];
  merges?: ProposalMerge[]; mergesAccepted?: number; mergesRefused?: Record<string, number>; mergesBudgetStopped?: boolean; mergesEmptyReason?: string | null; mergesNote?: string | null;
}
/** Read-only and can take seconds on a large package: call it only when the user asks. */
export const getPolicyProposal = (id: string, days = 90) =>
  call<PolicyProposalResponse>(`/api/v2/policy/policies/${encodeURIComponent(id)}/proposal?${new URLSearchParams({ days: String(days) })}`, "GET");
export const getPolicyInsight = (id: string, insightId: string, days = 90) =>
  call<PolicyInsightDetail>(`/api/v2/policy/policies/${encodeURIComponent(id)}/insight?${new URLSearchParams({ insightId, days: String(days) })}`, "GET");
export interface PolicyRuleDetail { metadata: PolicyMetadata; rule: PolicyRule; section: PolicySection; objects: PolicyObject[] }
const hygieneParams = (findingClass: string, severity: string, days: number) => new URLSearchParams({ findingClass, severity, days: String(days) });
export const getPolicyHygiene = (id: string, page = 0, findingClass = "", severity = "", days = 90) =>
  call<PolicyHygienePage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/hygiene?page=${page}&${hygieneParams(findingClass, severity, days)}`, "GET");
/** The fleet hygiene summary (counts of rules carrying a finding of the class, per stored container); PENDING rows have no counts. */
export interface PolicyHygieneSummaryRow {
  sourceId: string; sourceName: string; vendor: string; containerId: string; containerName: string;
  snapshotAt: string; state: "READY" | "PENDING"; rules?: number; counts?: Record<string, number>;
  unknownReasons?: Record<string, number>; blockerReasons?: Record<string, number>;
}
/** Counts only: enrolled gateways of one vendor, how many are in the policy list, and why the rest are not (absent coverage is unknown, not zero). */
export interface PolicyLocalGatewayCoverage { enrolled: number; listed: number; noStoredConfiguration: number; notReadable: number }
export interface PolicyHygieneSummary { containers: PolicyHygieneSummaryRow[]; totals: Record<string, number>; rules: number; pending: number; days: number; unknownReasons?: Record<string, number>; blockerReasons?: Record<string, number>; localGateways?: { cisco_asa?: PolicyLocalGatewayCoverage; fortinet?: PolicyLocalGatewayCoverage } }
export const getPolicyHygieneSummary = () => call<PolicyHygieneSummary>("/api/v2/policy/hygiene-summary", "GET");
/** Outcome of comparing the two members' policy content in one context; a word this build does not know is shown as the word. */
export type PolicyHaOutcome = "SAME" | "HA_POLICY_DIVERGENT" | "UNKNOWN" | (string & {});
/** Why a context was not compared (null for SAME and HA_POLICY_DIVERGENT); a word this build does not know is shown as the word. */
export type PolicyHaReason = "MEMBER_POLICY_MISSING" | "PAIR_IDENTITY_NOT_MATCH" | "SNAPSHOT_HAS_COLLECTION_FAILURES" | "CONTEXT_SET_DIFFERS" | (string & {});
/** One ASA context or FortiGate VDOM of an enrolled HA pair. `pairRef` is opaque (a React key only); neither the content hash nor the rules are returned. */
export interface PolicyHaPairRow {
  pairRef: string; vendor: "ASA" | "FGT" | (string & {}); haContext: string;
  haOutcome: PolicyHaOutcome; haReason: PolicyHaReason | null;
  memberDevices: { deviceId: string; name?: string | null }[];
  newerSnapshotAgeSeconds: number | null; olderSnapshotAgeSeconds: number | null;
}
export interface PolicyHaPairsResponse {
  pairCount: number; contextRowCount: number;
  contextRowsByOutcome: Record<string, number>;
  contextRows: PolicyHaPairRow[];
}
/** Read-only; the Hygiene fleet view calls it only when the operator opens the HA pair details. */
export const getPolicyHaPairs = () => call<PolicyHaPairsResponse>("/api/v2/policy/ha-pairs", "GET");
export const getPolicyRule = (id: string, rule: string, days = 90) =>
  call<PolicyRuleDetail>(`/api/v2/policy/policies/${encodeURIComponent(id)}/rules?ruleId=${encodeURIComponent(rule)}&days=${days}`, "GET");
export async function downloadPolicyHygiene(id: string, findingClass: string, severity: string, days: number) {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/hygiene.csv?${hygieneParams(findingClass, severity, days)}`, { credentials: "include" });
  // The same error shape as `call`, so the bulkhead's 503 POLICY_BUSY reads as a wait on the export too.
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Hygiene export failed" })) } satisfies ApiError;
  return response.blob();
}
export interface PolicyRule {
  id: string; uuid: string; number: number; name: string; enabled: boolean | null;
  source: PolicyCell; destination: PolicyCell; service: PolicyCell; application: PolicyCell;
  action: string; log: string; comment: string; extras: Record<string, string[]>;
  /** The firewalls named by the rule's target selectors, resolved server side. */
  targetDevices?: PolicyFirewallRef[];
  hitCounts?: PolicyHitCounts | null;
  hygiene?: PolicyHygieneAssessment;
  identityFallback?: boolean; timeStatus?: string; schedules?: PolicySchedule[]; expiring?: boolean;
  permissiveness?: { level: "Low" | "Medium" | "High" | "Unknown"; reasons: string[]; score?: number };
}
export interface PolicySection { id: string; name: string; source: string; parentRuleId: string | null; rules: PolicyRule[]; total: number }
export interface PolicyPage { failures?: { layerRef: string; reason: string; layerName?: string; offset?: number }[]; policyKind?: "LOCAL_FIREWALL" | "MANAGEMENT"; metadata: PolicyMetadata; sections: PolicySection[]; objects: PolicyObject[]; page: number; pageSize: number; total: number }
export const listPolicies = () => call<{ policies: PolicyMetadata[]; devices: PolicyTarget[] }>("/api/v2/policy/devices", "GET");
const policySortParam = (sort = "", order = "") =>
  sort ? `&sort=${encodeURIComponent(sort)}${order ? `&order=${encodeURIComponent(order)}` : ""}` : "";
export const getPolicy = (id: string, page: number, q: string, hitFilter = "", days = 90, sort = "", order = "") =>
  call<PolicyPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}?page=${page}&q=${encodeURIComponent(q)}${hitFilter ? `&hitFilter=${hitFilter}&days=${days}` : ""}${policySortParam(sort, order)}`, "GET");
export const getPolicyObject = (id: string, policy: string) => call<{ object: PolicyObject }>(`/api/v2/policy/objects/${encodeURIComponent(id)}?policy=${encodeURIComponent(policy)}`, "GET");

/** The stored schedule evaluated at `asOf` by the server (closed words only); absent for an object without a schedule. */
export interface PolicyScheduleState {
  status: "active" | "upcoming" | "expired" | "always" | "unknown"; expiring: boolean;
  daysLeft?: number | null; timezoneKnown: boolean; asOf: string;
}
export interface PolicyInventoryObject extends Omit<PolicyObject, "status"> {
  scheduleState?: PolicyScheduleState | null;
  uid: string; unused: boolean | null; emptyGroup: boolean; singleMember: boolean;
  duplicateId: string | null; ruleCount: number; groupCount: number;
  /** True only when a zero/total count is proven; otherwise counts are a lower bound and usageReasons explain why. */
  usageComplete?: boolean; managementInUse?: boolean; usageReasons?: string[]; unusedReasons?: string[];
}
export interface PolicyTypeState { type: string; status: string; collectedAt: string; objects: number }
/**
 * What a Palo Alto device group's object list was built from (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.8): one row per chain scope
 * (Shared first) with the age of its evidence and its latest attempt. Present only when the stored snapshot has inventory links.
 */
export interface PolicyPanScope { scopeRef: string; scopeKind: "SHARED" | "DEVICE_GROUP" | "UNKNOWN"; scopeName: string | null; depth: number;
  collectedAt: string | null; attemptedAt: string | null; attemptStatus: string; objectCount: number | null }
export interface PolicyPanInventory { inventoryStatus: string; inventoryReason: string | null; scopes: PolicyPanScope[];
  oldestCollectedAt: string | null; inventoryNote: string }
export interface PolicyObjectPage { objects: PolicyInventoryObject[]; total: number; page: number; pageSize: number; types: PolicyTypeState[]; usageGaps?: string[]; inventory?: PolicyPanInventory }
export interface PolicyUsage {
  object: PolicyInventoryObject; rules: { policyId: string; policyName: string; layerRef: string; layerName: string; ruleId: string; number: number }[];
  groups: { id: string; uid: string; name: string; type: string }[]; ruleCount: number; groupCount: number; page: number; pageSize: number;
  usageComplete?: boolean; managementInUse?: boolean; usageReasons?: string[];
}
export interface PolicyInstallation {
  id: string; policyId: string; policyName: string; name: string; deviceId: string;
  targeted: boolean | null; allTargets: boolean; installed: boolean | null;
}
export interface PolicyInstallationPage { installations: PolicyInstallation[]; total: number; page: number; pageSize: number; types: PolicyTypeState[] }
const policyDomainPath = (source: string, domain: string, view: string, page: number, q = "") =>
  `/api/v2/policy/domains/${encodeURIComponent(domain)}/${view}?source=${encodeURIComponent(source)}&page=${page}&q=${encodeURIComponent(q)}`;
export const getPolicyObjects = (source: string, domain: string, page = 0, q = "", type = "", hygiene = "", sort = "", order = "", scheduleState = "") =>
  call<PolicyObjectPage>(`${policyDomainPath(source, domain, "objects", page, q)}&type=${encodeURIComponent(type)}&hygiene=${encodeURIComponent(hygiene)}${policySortParam(sort, order)}${scheduleState ? `&scheduleState=${encodeURIComponent(scheduleState)}` : ""}`, "GET");
export const getPolicyUsage = (source: string, domain: string, uid: string, page = 0, sort = "", order = "") =>
  call<PolicyUsage>(`${policyDomainPath(source, domain, "object-usage", page)}&uid=${encodeURIComponent(uid)}${policySortParam(sort, order)}`, "GET");
export const getPolicyInstallations = (source: string, domain: string, page = 0, q = "", policy = "", sort = "", order = "") =>
  call<PolicyInstallationPage>(`${policyDomainPath(source, domain, "installation", page, q)}&policy=${encodeURIComponent(policy)}${policySortParam(sort, order)}`, "GET");

export type PolicyCollectionSource = { sourceId: string; sourceName: string; vendor: string; collection?: PolicyCollectionStatus };
export const listPolicySources = () => call<{ sources: PolicyCollectionSource[]; canCollect: boolean; canCancel?: boolean }>("/api/v2/policy/sources", "GET");
export type PolicyCollectionMode = "CHANGED_ONLY" | "FULL";
export const collectPolicies = (sourceId: string, domainRef = "", mode: PolicyCollectionMode = "CHANGED_ONLY") => call<{ jobId: string }>(
  `/api/v2/policy/sources/${encodeURIComponent(sourceId)}/collect`, "POST", { domainRef, mode });

export type PolicyUnknownPart = { part: "NAT" | "UNKNOWN"; reasonCode: "VENDOR_NAME_NOT_UNIQUE" | "UNKNOWN"; units: number };
export type PolicyCollectionStatus = { domainsReused?: number; domainsCollected?: number; rulesReused?: number; domains?: { containerId: string; status: "COLLECTING" | "COLLECTED" | "REUSED"; complete?: boolean; rules: number; publishTime?: string; hitsCollectedAt?: string }[]; unknownParts?: PolicyUnknownPart[]; cancelRequested?: boolean; jobId: string; state: string; outcome?: string; reason: string; step: number; total: number; layer?: number; layers?: number; rulesFetched?: number; packagesDone?: number; packagesTotal?: number; domainsDone?: number; domainsTotal?: number; startedAt?: string; lastActivityAt?: string; readTimeoutSeconds?: number; gapUnits?: number; unitFailureCodes?: string[]; collectedAt?: string; hasTranscript?: boolean };
export const getPolicyCollectionStatus = (id: string) => call<PolicyCollectionStatus>(`/api/v2/policy/collections/${encodeURIComponent(id)}`, "GET");

/** Server-owned device job policy; no local timezone or duration guess. */
export function getJobWindow(): Promise<import("../shell/JobWindow").JobWindowStatus> {
  return readSharedCache("job-window", JOB_WINDOW_STALE_MS, () => call("/api/v2/job-window", "GET"));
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

export interface PolicyLookupQuery {
  source: string; destination: string; service: string; sourceZone?: string; destinationZone?: string; target?: string; context?: string;
}
export interface PolicyLookupRule { ruleId: string; number: number; name: string; sectionId: string; sectionName: string; action: string; lookupReason?: string }
export interface PolicyLookupDecision {
  verdict: "ALLOWED" | "DENIED" | "PARTIAL" | "UNKNOWN"; lookupReason: string;
  decidingRule: PolicyLookupRule | null; undecidableRules: PolicyLookupRule[];
}
export interface PolicyLookupResult extends PolicyLookupDecision {
  policyId: string; collectedAt: string; limitations: string;
  query: { querySource: string; queryDestination: string; queryService: string };
  parts: (PolicyLookupDecision & { querySource: string; queryDestination: string })[];
}
export const lookupPolicy = (id: string, query: PolicyLookupQuery) =>
  call<PolicyLookupResult>(`/api/v2/policy/policies/${encodeURIComponent(id)}/lookup`, "POST", query);

export interface OfflineAnalysisSummary {
  id: string; policyId: string; fileName: string; uploader: string; createdAt: string;
  rowCount: number; periodStart: string; periodEnd: string;
  /** Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md): absent from an analysis stored before the modes existed, which is a whole-policy one. */
  mode?: OfflineAnalysisMode; ruleId?: string | null;
}
export type OfflineAnalysisMode = "ONE_RULE" | "WHOLE_POLICY";
export type RuleObjectDimension = "source" | "destination" | "service";
export type RuleObjectState = "USED" | "NOT_SEEN" | "NOT_AUDITABLE" | "UNKNOWN";
/** One object or nested member of a rule cell, in tree order; `parentId` is null for an object the rule names directly. */
export interface RuleObjectUsage {
  dimension: RuleObjectDimension; objectId: string; name: string; parentId: string | null; depth: number;
  state: RuleObjectState; flowCount: number; reason?: string | null;
  /** First and last time the object was seen in the file (ISO-8601 UTC text). Absent from an analysis stored before the field existed and for every state but USED; both or none. */
  firstSeen?: string | null; lastSeen?: string | null;
}
export interface RuleCellStates { dimension: RuleObjectDimension; used: number; notSeen: number; notAuditable: number; unknown: number }
export interface OfflineRule {
  ruleId: string; name: string; number: number; action: string; sectionName: string; flowCount: number;
  firstTime: string; lastTime: string; distinctSources: number; distinctDestinations: number; distinctServices: number;
  topObserved: { observedSource?: string; observedDestination?: string; observedService?: string; count: number }[];
  zeroTraffic: string; severity: string; memberStatus: string; lookupReason?: string;
  unseenMembers: { memberId: string; name: string; dimension: string }[];
  narrowing: { memberStatus?: string; suggestionNote?: string; observedSource?: string[]; observedDestination?: string[];
    observedService?: string[]; coveragePercent?: number; coveredFlows?: number; caution?: string };
  /** One-rule mode: every object and nested member of the rule's source, destination and service cells. Whole-policy mode: a capped list (NOT_SEEN first), see objectUsageTruncated. */
  objectUsage?: RuleObjectUsage[];
  /** Whole-policy mode only (ROU ledger L7). */
  attributionChangedRows?: number;
  objectStates?: { used: number; notSeen: number; notAuditable: number; unknown: number };
  /** The same counts per rule cell, over every entry (not only the capped list). Absent from an analysis stored before the field existed. */
  objectStatesByCell?: RuleCellStates[];
  objectUsageTruncated?: boolean;
  /** How many objects of this rule are UNKNOWN, per reason, over every entry (not only the capped list). Absent from an analysis stored before the field existed. */
  objectUnknownReasons?: { objectReason: string; count: number }[];
  /** Whole-policy mode with a rule column: flows the log gave to this rule while the lookup engine could not decide, per reason. */
  unknownStats?: { statReason: string; count: number }[];
}
export interface OfflineAnalysisResult extends OfflineAnalysisSummary {
  /** Collection time of the stored policy snapshot the sample was evaluated against; absent from an analysis stored before it was recorded. */
  collectedAt?: string | null;
  flowCount: number; attributedFlows: number; invalidRows: number; agreementCount: number; disagreementCount: number;
  comparisonUnknownCount: number; comparisonEnabled: boolean; comparisonNote: string; attributionNote: string; limitations: string; caution: string;
  parseStats: { statReason: string; count: number }[]; unknownStats: { statReason: string; count: number }[];
  verdictStats: { statReason: string; count: number }[]; rules: OfflineRule[];
  /** One-rule mode: rows that belong to other rules, counted and set aside. */
  otherRuleRows?: number;
  /** One-rule mode: of otherRuleRows, the rows the log gives to another rule while the lookup engine decides this rule (ROU-10); absent when there are none. */
  otherRuleRowsEngineThisRule?: number;
  /** Whole-policy mode with a rule column: reasons every evaluated flow carries, said once; policyLimitedFlows is the number of evaluated flows they apply to. */
  policyLimitations?: { statReason: string }[]; policyLimitedFlows?: number;
  /** Whole-policy mode with a rule column: of attributedFlows, the flows whose rule the log itself named; the rest were attributed by the lookup engine. Absent from an older analysis. */
  attributedByLogRule?: number;
  /** An analysis made by an upload bound by rule identity (D17): where this policy's rows came from. Counters only. */
  binding?: { uploadId?: string; policyRows?: number; policyFlows?: number; totalRows?: number; totalFlows?: number; policiesInUpload?: number };
}
export function listOfflineAnalyses(policy: string, page = 0): Promise<{ analyses: OfflineAnalysisSummary[]; canManage: boolean }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/offline-analyses?page=${page}`, "GET");
}
export function getOfflineAnalysis(id: string): Promise<OfflineAnalysisResult> {
  return call(`/api/v2/policy/offline-analyses/${encodeURIComponent(id)}`, "GET");
}
async function offlineMutation<T>(path: string, method: "POST" | "DELETE", body?: FormData): Promise<T> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(path, { method, credentials: "include", body,
    headers: token ? { "X-CSRF-Token": token } : {} }, 600_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as T;
}
/** `mapping` is the column mapping; One-rule mode adds the chosen rule to it as `ruleId` (the server reads both from the one JSON part). */
export function uploadOfflineAnalysis(policy: string, file: File, mapping: Record<string, string>): Promise<{ id: string }> {
  const body = new FormData(); body.append("mapping", JSON.stringify(mapping)); body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/offline-analyses`, "POST", body);
}
/** What became of the rows of one upload bound by rule identity (ROU ledger amendment D17); counters only, never an identity value. */
export interface OfflineBinding {
  totalRows: number; totalFlows: number; storedPolicies: number; otherRuleRows: number;
  rows: Record<string, number>; flows: Record<string, number>;
}
export interface OfflineBoundAnalysis { id: string; policyId: string; rowCount: number; flowCount: number; attributedFlows: number }
export interface OfflineBoundUpload { id: string; uploadId: string; analyses: OfflineBoundAnalysis[]; binding: OfflineBinding }
/** An upload with no policy: the service gives each row to the stored policy that holds its rule identity. Needs the `rule` column in the mapping. */
export function uploadBoundOfflineAnalysis(file: File, mapping: Record<string, string>): Promise<OfflineBoundUpload> {
  const body = new FormData(); body.append("mapping", JSON.stringify(mapping)); body.append("file", file);
  return offlineMutation("/api/v2/policy/offline-analyses", "POST", body);
}
export function deleteOfflineAnalysis(id: string): Promise<{ deleted: boolean }> {
  return offlineMutation(`/api/v2/policy/offline-analyses/${encodeURIComponent(id)}`, "DELETE");
}
/** includeInitial also lists a policy's initial baseline capture (every rule "added" when no baseline existed). */
export interface PolicyChangeFilters { from: string; to: string; policy: string; device: string; actor: string; changeType: string; field: string; q: string; includeInitial?: boolean }
export interface PolicyChangeRow {
  revision: string; currentSnapshotLabel?: boolean; policyId: string; policyName: string; targets: PolicyTarget[]; ruleId: string;
  number: number | null; name: string; changedOn: string; observedAtCollection: boolean;
  changedBy: string; changeType: string; changedFields: string[]; changes: { field: string; before: unknown; after: unknown }[];
  /** The collection that recorded the revision (UTC ISO); groups the list. */
  collectedAt?: string; initialCapture?: boolean;
  /** Palo Alto: how the administrator was resolved from the Panorama config log. AMBIGUOUS carries the candidate count only. */
  actorState?: "MATCHED" | "AMBIGUOUS"; actorCandidates?: number;
  targetDevices?: PolicyFirewallRef[];
  /** Additive provenance split (design 2026-12-02): who and when kept apart. `actorName` is null when unnamed or ambiguous. */
  actorName?: string | null; attributionState?: AttributionState; actorReason?: string | null;
  changedAt?: string | null; changedAtBasis?: ChangedAtBasis; observedAt?: string | null;
}
export type AttributionState = "VENDOR_STAMPED" | "MATCHED" | "AMBIGUOUS" | "UNKNOWN" | "UNSUPPORTED";
export type ChangedAtBasis = "VENDOR_STAMP" | "OBSERVED_AT_COLLECTION";
export interface PolicyChangesPage {
  rows: PolicyChangeRow[]; summary: { total: number; actors: number; rules: number; counts: Record<string, number>; initialCaptures?: number; initialCapturesIncluded?: boolean };
  nextCursor: string; rangeStart: string; rangeEnd: string;
}
const changeParams = ({ includeInitial, ...filters }: PolicyChangeFilters) => {
  const params = new URLSearchParams({ ...filters });
  if (includeInitial) params.set("includeInitial", "true");
  return params;
};
export const getPolicyChanges = (filters: PolicyChangeFilters, cursor = "") =>
  call<PolicyChangesPage>(`/api/v2/policy/changes?${changeParams(filters)}&cursor=${encodeURIComponent(cursor)}`, "GET");
/** The candidate administrators of an AMBIGUOUS change; authorised roles only (403 for the masked persona). */
export const getPolicyActorCandidates = (revision: string) =>
  call<{ revision: string; candidates: string[] }>(`/api/v2/policy/changes/actor-candidates?revision=${encodeURIComponent(revision)}`, "GET");
export async function downloadPolicyChanges(filters: PolicyChangeFilters) {
  const response = await fetch(`/api/v2/policy/changes.csv?${changeParams(filters)}`, { credentials: "include" });
  if (!response.ok) {
    await response.text().catch(() => {}); // consume the error body: an unread no-store body leaves the request pending in Chrome
    throw new Error("Change export failed");
  }
  return response.blob();
}

// ---- Change feed (Operations > Change feed; mockup 2026-10-17 screen 3, PO 2026-10-20) -------------------------
export type ChangeKind = "USER" | "NEXUS_JOB" | "DEVICE_EVENT";
export interface ChangeFeedEvent {
  readonly key: string;
  readonly kind: ChangeKind;
  readonly source: string;
  /** The ordering instant (ISO). For a DEVICE_LOCAL event this is the device text read as Europe/Istanbul, for ordering only. */
  readonly time: string;
  readonly time_basis: "UTC" | "DEVICE_LOCAL";
  /** The verbatim device-clock text when `time_basis` is DEVICE_LOCAL; null otherwise. */
  readonly device_time: string | null;
  readonly vendor: string | null;
  readonly device_id: string | null;
  readonly device_name: string | null;
  readonly actor: string | null;
  readonly what: string;
  readonly detail: string | null;
  readonly tone: "OK" | "WARN" | "BAD" | "NEUTRAL" | "UNKNOWN";
  readonly diff: readonly { readonly op: "-" | "+" | " "; readonly text: string }[];
  readonly links: { readonly device: string | null; readonly policy_id: string | null; readonly rule_id: string | null; readonly job_id: string | null; readonly job_type: string | null };
  /** Additive provenance of a stored rule revision (policy_rule_history only): closed state and reason, the time split, the collection batch. */
  readonly actor_state?: AttributionState | null;
  readonly actor_reason?: string | null;
  readonly changed_at?: string | null;
  readonly changed_at_basis?: ChangedAtBasis | null;
  readonly observed_at?: string | null;
  readonly targets?: readonly string[];
  readonly batch?: { readonly key: string; readonly kind: string; readonly policy_id: string; readonly observed_at: string | null } | null;
}
export interface ChangeFeedCoverage { readonly source: string; readonly kind: ChangeKind; readonly state: string; readonly note: string; readonly events: number }
export interface ChangeFeedPage {
  readonly events: readonly ChangeFeedEvent[];
  readonly next_cursor: string;
  readonly range_start: string;
  readonly range_end: string;
  readonly kinds: readonly ChangeKind[];
  readonly vendor: string | null;
  readonly device_id: string | null;
  readonly masked: boolean;
  readonly ordering_note: string;
  readonly coverage: readonly ChangeFeedCoverage[];
}
export interface ChangeFeedQuery { from?: string; to?: string; kinds?: readonly ChangeKind[]; vendor?: string; device?: string; cursor?: string; limit?: number }
export const getChangeFeed = (query: ChangeFeedQuery) => {
  const params = new URLSearchParams();
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);
  if (query.kinds && query.kinds.length > 0) params.set("kinds", query.kinds.join(","));
  if (query.vendor) params.set("vendor", query.vendor);
  if (query.device) params.set("device", query.device);
  if (query.cursor) params.set("cursor", query.cursor);
  if (query.limit) params.set("limit", String(query.limit));
  const text = params.toString();
  return call<ChangeFeedPage>(`/api/v2/changes/feed${text ? `?${text}` : ""}`, "GET");
};

// ---- Packet Analysis (PO decision record 2026-10-15) -------------------------------------------------------
/** What the server says this session may do; the screen renders it and decides nothing itself. */
export interface PacketAnalysisPermissions { readonly run: boolean; readonly raw_view: boolean; readonly masked: boolean }
export interface PacketCase {
  readonly case_id: string; readonly title: string; readonly created_by?: string; readonly created_at: string;
  readonly expires_at: string; readonly state: "OPEN" | "QUEUED" | "ANALYZING" | "ANALYZED" | "FAILED";
  readonly total_bytes: number; readonly capture_count: number; readonly payload_zeroing: boolean;
  readonly latest_job_id: string | null;
}
export interface PacketCapture {
  readonly capture_id: string; readonly display_name: string; readonly format: "pcap" | "pcapng";
  readonly size_bytes: number; readonly sha256?: string; readonly uploaded_by?: string; readonly uploaded_at: string;
}
export type PacketTelemetryFormat = "sar" | "vmstat" | "pidstat" | "snapshots" | "syslog" | "unknown";
/**
 * A host telemetry text file attached to a case (server-side sar, vmstat, pidstat, qdisc/softnet snapshots, syslog). The
 * format is detected from the content. A file whose time zone is not confirmed is read as UTC by the expert report,
 * which says so.
 */
export interface PacketTelemetry {
  readonly telemetry_id: string; readonly display_name: string; readonly size_bytes: number;
  readonly detected_format: PacketTelemetryFormat; readonly recognized: boolean; readonly recognition_note: string | null;
  readonly time_zone: string | null; readonly zone_confirmed: boolean; readonly offset_seconds: number;
  readonly anchor_local: string | null; readonly sha256?: string; readonly uploaded_by?: string;
  readonly uploaded_at: string; readonly aligned_at: string | null;
}
/** What the user confirms about a telemetry file's clock; a null zone means "not confirmed" (UTC assumed). */
export interface PacketTelemetryAlignment {
  readonly time_zone: string | null; readonly offset_seconds: number; readonly anchor_local: string | null;
}
export interface PacketStageSummary { readonly stage: string; readonly verdict: string; readonly reason?: string }
/** The window the budget guard chose for a range over budget (numbers and fixed words; absent within budget). */
export interface PacketAnalysisWindow {
  readonly mode?: string; readonly reason?: string; readonly start?: number | null; readonly end?: number | null;
  readonly seconds?: number | null; readonly range_max_packets_per_capture?: number; readonly max_packets_per_capture?: number;
}
export interface PacketRunSummary {
  readonly verdict?: string; readonly reason?: string; readonly stages?: readonly PacketStageSummary[];
  readonly capture_count?: number; readonly total_bytes?: number; readonly finding_count?: number;
  readonly analysis_window?: PacketAnalysisWindow;
}
export interface PacketRun {
  readonly job_id: string; readonly case_id: string; readonly state: "REQUESTED" | "RUNNING" | "COMPLETED" | "FAILED";
  readonly requested_by?: string; readonly requested_at: string; readonly started_at: string | null;
  readonly finished_at: string | null; readonly engine_version: string | null; readonly failure_reason: string | null;
  readonly summary: PacketRunSummary | null;
}
export interface PacketCaseList {
  readonly cases: readonly PacketCase[]; readonly permissions: PacketAnalysisPermissions;
  readonly limits: { readonly max_file_bytes: number; readonly max_store_bytes: number; readonly used_bytes: number; readonly retention_days: number;
    readonly max_telemetry_bytes?: number };
}
export interface PacketCaseDetail extends PacketCase {
  readonly captures: readonly PacketCapture[]; readonly runs: readonly PacketRun[]; readonly permissions: PacketAnalysisPermissions;
  readonly telemetry?: readonly PacketTelemetry[];
}
export interface PacketReport {
  readonly job_id: string; readonly case_id: string; readonly projection: "full" | "masked";
  readonly report?: Record<string, unknown>; readonly summary?: PacketRunSummary | null;
}
const PA = "/api/v2/packet-analysis";
export const listPacketCases = () => call<PacketCaseList>(`${PA}/cases`, "GET");
export const createPacketCase = (title: string, payloadZeroing: boolean) =>
  call<PacketCase>(`${PA}/cases`, "POST", { title, payload_zeroing: payloadZeroing });
export const getPacketCase = (caseId: string) => call<PacketCaseDetail>(`${PA}/cases/${encodeURIComponent(caseId)}`, "GET");
export const analyzePacketCase = (caseId: string) =>
  call<{ job_id: string; state: string }>(`${PA}/cases/${encodeURIComponent(caseId)}/analyze`, "POST", {});
export const getPacketReport = (jobId: string) => call<PacketReport>(`${PA}/runs/${encodeURIComponent(jobId)}/report`, "GET");
export async function deletePacketCase(caseId: string): Promise<{ deleted: boolean }> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`${PA}/cases/${encodeURIComponent(caseId)}`, { method: "DELETE", credentials: "include",
    headers: token ? { "X-CSRF-Token": token } : {} }, 60_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as { deleted: boolean };
}
/** The browser's own download (streamed to disk); the server ledgers it before the first byte. */
export const packetCaptureDownloadHref = (captureId: string) => `${PA}/captures/${encodeURIComponent(captureId)}/download`;
/** XMLHttpRequest upload with progress (fetch reports none): the browser streams the file from disk, never into page memory. */
async function uploadPacketFile<T>(path: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest): Promise<T> {
  const token = await csrfToken();
  const body = new FormData();
  body.append("file", file, file.name);
  return new Promise((resolve, reject) => {
    const xhr = makeRequest();
    xhr.open("POST", path);
    xhr.withCredentials = true;
    if (token) xhr.setRequestHeader("X-CSRF-Token", token);
    xhr.upload.onprogress = event => { if (event.lengthComputable) onProgress(event.loaded, event.total); };
    xhr.onload = () => {
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(xhr.responseText || "{}"); } catch { parsed = {}; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(parsed as T);
      else reject({ status: xhr.status, body: parsed } satisfies ApiError);
    };
    xhr.onerror = () => reject({ status: 0, body: { error: "NETWORK" } } satisfies ApiError);
    xhr.send(body);
  });
}
/** Upload one capture with progress. */
export function uploadPacketCapture(caseId: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<{ capture_id: string; size_bytes: number; format: string }> {
  return uploadPacketFile(`${PA}/cases/${encodeURIComponent(caseId)}/captures`, file, onProgress, makeRequest);
}
/** Attach one host telemetry text file to a case (200 MB at most); the answer says what the content was recognised as. */
export function uploadPacketTelemetry(caseId: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<PacketTelemetry> {
  return uploadPacketFile(`${PA}/cases/${encodeURIComponent(caseId)}/telemetry`, file, onProgress, makeRequest);
}
/** Replace the clock alignment of one telemetry file. */
export const alignPacketTelemetry = (telemetryId: string, alignment: PacketTelemetryAlignment) =>
  call<PacketTelemetry>(`${PA}/telemetry/${encodeURIComponent(telemetryId)}`, "PUT", alignment);
export async function deletePacketTelemetry(telemetryId: string): Promise<{ deleted: boolean }> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`${PA}/telemetry/${encodeURIComponent(telemetryId)}`, { method: "DELETE", credentials: "include",
    headers: token ? { "X-CSRF-Token": token } : {} }, 60_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as { deleted: boolean };
}

// ---- Data Sanitizer (docs/design/DATA_SANITIZER_CONTRACT.md §3.1) ---------------------------------------------
/** What the server says this session may do; the screen renders it and decides nothing itself. */
export interface SanitizerPermissions { readonly run: boolean; readonly revert: boolean; readonly revert_any_job: boolean }
export interface SanitizerInfo {
  readonly permissions: SanitizerPermissions;
  readonly limits: { readonly max_file_bytes: number; readonly vault_retention_days: number;
    readonly output_ttl_minutes: number; readonly vault_available: boolean };
}
export type SanitizerState = "RUNNING" | "SUCCEEDED" | "FAILED";
export interface SanitizeJob {
  readonly job_id: string; readonly state: SanitizerState; readonly file_type: string | null;
  readonly created_at: string; readonly finished_at: string | null; readonly input_bytes: number | null;
  readonly output_bytes: number | null; readonly counts: Record<string, number>; readonly failure_reason: string | null;
  readonly output_state: string; readonly vault_entries: number; readonly vault_expires_at: string; readonly vault_pruned: boolean;
}
export interface RevertJob {
  readonly revert_id: string; readonly state: SanitizerState; readonly scope: string; readonly source_job_id: string | null;
  readonly file_type: string | null; readonly created_at: string; readonly finished_at: string | null;
  readonly input_bytes: number | null; readonly output_bytes: number | null; readonly counts: Record<string, number>;
  readonly failure_reason: string | null; readonly output_state: string;
}
const SANITIZE = "/api/v2/sanitize";
export const getSanitizerInfo = () => call<SanitizerInfo>(`${SANITIZE}/jobs`, "GET");
export const getSanitizeJob = (jobId: string) => call<SanitizeJob>(`${SANITIZE}/jobs/${encodeURIComponent(jobId)}`, "GET");
export const getRevertJob = (revertId: string) => call<RevertJob>(`${SANITIZE}/reverts/${encodeURIComponent(revertId)}`, "GET");
/** The browser's own download (streamed to disk); the server serves each result once and then deletes it. */
export const sanitizeDownloadHref = (jobId: string) => `${SANITIZE}/jobs/${encodeURIComponent(jobId)}/download`;
export const revertDownloadHref = (revertId: string) => `${SANITIZE}/reverts/${encodeURIComponent(revertId)}/download`;

/**
 * Upload one file with progress (XMLHttpRequest: fetch reports no upload progress); the browser streams it from disk.
 * Form fields go before the file part, as the server reads them.
 */
export async function uploadForSanitizer(route: "sanitize" | "revert", file: File, fields: Record<string, string>,
  onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<{ job_id?: string; revert_id?: string; state: string }> {
  const token = await csrfToken();
  const body = new FormData();
  for (const [name, value] of Object.entries(fields)) body.append(name, value);
  body.append("file", file, file.name);
  return new Promise((resolve, reject) => {
    const xhr = makeRequest();
    xhr.open("POST", route === "sanitize" ? SANITIZE : `${SANITIZE}/revert`);
    xhr.withCredentials = true;
    if (token) xhr.setRequestHeader("X-CSRF-Token", token);
    xhr.upload.onprogress = event => { if (event.lengthComputable) onProgress(event.loaded, event.total); };
    xhr.onload = () => {
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(xhr.responseText || "{}"); } catch { parsed = {}; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(parsed as { job_id?: string; revert_id?: string; state: string });
      else reject({ status: xhr.status, body: parsed } satisfies ApiError);
    };
    xhr.onerror = () => reject({ status: 0, body: { error: "NETWORK" } } satisfies ApiError);
    xhr.send(body);
  });
}


// ---------------------------------------------------------------------------------------------------------------
// System logs, phase B read side (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 14). The server decides what a session
// may see: `can_view_unmasked` is a flag the server computes, and every text page says whether it was masked.
// ---------------------------------------------------------------------------------------------------------------

export interface SystemLogSource {
  readonly source_key: string;
  /** OK, BACKLOG, GAP, UNKNOWN, or another outcome word (ABSENT, UNSUPPORTED, TOO_LARGE, STORAGE_REFUSED). */
  readonly status: string;
  readonly last_outcome: string | null;
  readonly last_run_at: string | null;
  readonly last_job_id: string | null;
  readonly last_bytes_read: number | null;
  readonly last_bytes_stored: number | null;
  readonly pending_bytes: number;
  readonly fast_rotating: boolean;
  readonly retention_horizon_seconds: number | null;
  readonly cursor: { readonly offset_bytes: number | null; readonly device_epoch_at_read: number | null; readonly pan_last_receive_time: string | null; readonly updated_at: string | null } | null;
  readonly stored: { readonly chunks: number; readonly bytes: number; readonly lines: number; readonly newest_chunk_at: string | null };
}

export interface SystemLogSources {
  readonly device_id: string;
  /**
   * `DISABLED_ON_MANAGEMENT` and `VENDOR_UNSUPPORTED` are answers (200, no sources, with `code` and `message`), not
   * errors: the device is not one the collection covers. A GET never answers 409 for that.
   */
  readonly collection_state: "NO_COLLECTION_YET" | "COLLECTED" | "DISABLED_ON_MANAGEMENT" | "VENDOR_UNSUPPORTED";
  /** Present with the two "does not apply" states: the stable code and a sentence. */
  readonly code?: string;
  readonly message?: string;
  readonly can_view_unmasked: boolean;
  readonly default_page_bytes: number;
  readonly max_page_bytes: number;
  readonly last_job: {
    readonly job_id: string;
    readonly at: string | null;
    readonly outcomes: Record<string, number>;
    readonly window_from: string | null;
    readonly window_to: string | null;
    readonly window_time_basis: string;
  } | null;
  readonly sources: readonly SystemLogSource[];
}

export interface SystemLogChunk {
  readonly chunk_id: string;
  readonly source_key: string;
  readonly job_id: string;
  readonly collected_at: string | null;
  readonly log_day: string;
  readonly start_offset: number;
  readonly end_offset: number;
  readonly bytes: number;
  readonly lines: number;
  readonly first_line_time: string | null;
  readonly last_line_time: string | null;
  readonly line_time_basis: string;
  readonly redaction_count: number;
  readonly redaction_rule_set: string | null;
  readonly flags: readonly string[];
  readonly stored_bytes: number;
  readonly outcome: string | null;
  readonly pruned: boolean;
  readonly prune_reason: string | null;
}

export interface SystemLogChunks {
  readonly device_id: string;
  readonly source: string | null;
  readonly day: string | null;
  readonly truncated: boolean;
  readonly chunks: readonly SystemLogChunk[];
}

export interface SystemLogGap {
  readonly gap_id: string;
  readonly device_id: string;
  readonly source_key: string;
  readonly job_id: string;
  readonly kind: string;
  readonly known_lost_bytes: number;
  readonly pending_bytes: number;
  readonly extent_unknown: boolean;
  readonly window_start_epoch: number | null;
  readonly window_end_epoch: number | null;
  readonly recorded_at: string | null;
}

export interface SystemLogCrashFile {
  readonly entry_id: string;
  readonly device_id: string;
  readonly directory: string;
  readonly process: string;
  readonly size: number;
  readonly mtime_epoch: number;
  readonly state: "NEW" | "PRESENT" | "PRESENT_BEFORE_MONITORING" | "REMOVED";
  readonly first_seen_at: string | null;
  readonly removed_at: string | null;
}

export interface SystemLogCrashFiles {
  readonly device_id: string | null;
  readonly new_window_days: number;
  readonly counts: Record<string, number>;
  readonly truncated: boolean;
  readonly files: readonly SystemLogCrashFile[];
  readonly alerts: readonly { readonly alert_id: string; readonly process: string; readonly file_count: number; readonly newest_mtime_epoch: number; readonly recorded_at: string | null }[];
}

export interface SystemLogHcpFile {
  readonly file_id: string;
  readonly name_time: string | null;
  readonly size: number;
  readonly mtime_epoch: number;
  readonly status: string;
  readonly flags: readonly string[];
  readonly collected_at: string | null;
  readonly expires_at: string | null;
  readonly pruned: boolean;
  readonly stored_bytes: number;
}

export interface SystemLogHcp {
  readonly device_id: string;
  /** NOT_AVAILABLE until the service can list archive members behind the masking projection. */
  readonly member_listing: string;
  readonly files: readonly SystemLogHcpFile[];
}

/** One member-name class of a Spike Detective data directory (a class, never a name). */
export interface SystemLogSpikeMemberClass {
  readonly type: string;
  readonly class: string;
  readonly count: number;
  readonly bytes: number;
  readonly fetched: number;
}

export interface SystemLogSpikeDirectory {
  readonly directory_id: string;
  readonly name_class: string;
  readonly mtime_epoch: number;
  /** COLLECTED, NOTHING_TO_FETCH, TOO_LARGE, NAME_REJECTED or ABSENT (baseline rows are only counted). */
  readonly state: string;
  readonly member_count: number;
  readonly fetched_files: number;
  readonly member_bytes: number;
  readonly fetched_bytes: number;
  readonly member_classes: readonly SystemLogSpikeMemberClass[];
  readonly recorded_at: string | null;
  readonly expires_at: string | null;
  readonly pruned: boolean;
  readonly stored_bytes: number | null;
}

export interface SystemLogSpikeData {
  readonly device_id: string;
  readonly enabled: boolean;
  readonly retention_days?: number;
  /** Directory rows per state, BASELINE ("present before monitoring") included. */
  readonly counts: Record<string, number>;
  readonly truncated?: boolean;
  readonly directories: readonly SystemLogSpikeDirectory[];
}

export interface SystemLogTextPage {
  readonly text: string;
  /** The masked projection of `text` on an unmasked page, so a pseudonym filter still finds and highlights the real line; null on a masked page. */
  readonly masked_text?: string | null;
  /** What the server did, from its own header: never what the browser asked for. */
  readonly masked: boolean;
  readonly source: string;
  readonly offset: number;
  readonly next_offset: number;
  readonly eof: boolean;
  readonly lines: number;
  /** The masking rule set a masked page went through (`X-Syslog-Mask-Rules`, e.g. `logmask-v5`); null when unmasked or not sent. */
  readonly mask_rules: string | null;
}

const syslogBase = (deviceId: string) => `/api/v2/system-logs/${encodeURIComponent(deviceId)}`;

export const getSystemLogSources = (deviceId: string) => call<SystemLogSources>(`${syslogBase(deviceId)}/sources`, "GET");

export function getSystemLogChunks(deviceId: string, source?: string, day?: string): Promise<SystemLogChunks> {
  const q = new URLSearchParams();
  if (source) q.set("source", source);
  if (day) q.set("day", day);
  const qs = q.toString();
  return call<SystemLogChunks>(`${syslogBase(deviceId)}/chunks${qs ? `?${qs}` : ""}`, "GET");
}

export const getSystemLogGaps = (deviceId: string) =>
  call<{ readonly device_id: string | null; readonly truncated: boolean; readonly gaps: readonly SystemLogGap[] }>(
    `/api/v2/system-logs/gaps?deviceId=${encodeURIComponent(deviceId)}`, "GET");

export const getSystemLogCrashFiles = (deviceId: string) =>
  call<SystemLogCrashFiles>(`/api/v2/system-logs/crash-files?deviceId=${encodeURIComponent(deviceId)}`, "GET");

export const getSystemLogHcp = (deviceId: string) => call<SystemLogHcp>(`${syslogBase(deviceId)}/hcp`, "GET");

export const getSystemLogSpikeData = (deviceId: string) => call<SystemLogSpikeData>(`${syslogBase(deviceId)}/spike-data`, "GET");

// ---------------------------------------------------------------------------------------------------------------
// Log detection engine, phases P1 & P2 (`/api/v2/log-findings`, `/api/v2/config/log-detection`,
// docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9).
// Findings carry counts, device-local times, closed-vocabulary templates/labels and pointers; never a raw log line.
export type LogFindingSeverity = "CRITICAL" | "ATTENTION" | "INFO" | "UNKNOWN";

export type LogFindingLayerBKind = "NEW_ON_DEVICE" | "FLEET_RARE" | "RATE_SPIKE" | "SILENCE" | "BOOT_BURST" | (string & {});

export interface LogFindingLayerB {
  readonly template_id: string;
  /** Closed-vocabulary template text only (non-vocabulary words replaced by `<W>`, variables by typed placeholders). */
  readonly template_text: string;
  readonly kinds: readonly LogFindingLayerBKind[];
  readonly z: number | null;
  readonly baseline_median: number | null;
  readonly baseline_mad: number | null;
  readonly device_first_seen: string | null;
  readonly fleet_first_seen: string | null;
  readonly prevalence: string;
}

/**
 * The peer member's own count beside a finding on a cluster member (design section 9). Detail route only; a device that is no
 * cluster member has no `peer`. Never corroboration: one member's lines are one member's lines (AGENTS.md evidence laws).
 * `label` is the registry name, a pseudonym for the replay viewer; `device_ref` is an opaque device id.
 */
export type LogFindingPeerReason = "PEER_NOT_RESOLVED" | "PEER_AMBIGUOUS" | "PEER_COVERAGE_NOT_EVALUATED" | "PEER_NOT_INDEXED" | "PEER_READ_FAILED";

export interface LogFindingPeer {
  readonly device_ref: string | null;
  readonly label: string | null;
  readonly cluster_member_ref?: string | null;
  readonly source: string;
  readonly marker_id: string | null;
  /** Present on a layer B finding: the template compared under the same catalog version. */
  readonly template_id?: string;
  readonly day: string;
  readonly state: "COUNT" | "UNKNOWN";
  /** Only for COUNT: the peer's lines of the marker (or template) on its device-local day; 0 only where its coverage was evaluated. */
  readonly lines?: number;
  /** Only for UNKNOWN. */
  readonly reason?: LogFindingPeerReason | (string & {});
  readonly note: string;
}

export interface LogFindingSuppressionRef {
  readonly suppression_id: string;
  /** Operator free text (masked for aiview by the server). */
  readonly reason: string;
  readonly expires_at: string;
  /** The finding was also acknowledged on its own; revoking the suppression leaves that as it was. */
  readonly acknowledged: boolean;
}

export interface LogFinding {
  readonly finding_id: string;
  readonly device_id: string;
  readonly source_key: string;
  readonly phase?: string;
  readonly layer: string;
  readonly rule_id: string;
  readonly rule_version?: string;
  readonly kind: string;
  readonly marker_id: string;
  readonly key_token: string;
  readonly window_day: string;
  readonly window_start: string;
  readonly window_end: string;
  readonly time_basis: string;
  readonly severity: LogFindingSeverity;
  readonly severity_rule: string;
  readonly score: { readonly s: number; readonly r: number | null; readonly c: number | null; readonly score: number | null; readonly note: string };
  readonly layer_b?: LogFindingLayerB | null;
  readonly provenance: string;
  readonly counts: {
    readonly lines: number; readonly peak_bucket_lines: number; readonly history_days: number; readonly baseline_days: number;
    readonly presence_days: number; readonly cohort_devices: number; readonly prevalence_devices: number; readonly counts: string;
  };
  readonly chronic: boolean;
  readonly fleet_background: boolean;
  readonly labels: readonly string[];
  readonly incident_group: string;
  readonly coverage_state: string;
  readonly evidence_pointers: readonly { readonly chunk_id: string; readonly offset: number; readonly length: number }[];
  /**
   * Whether the evidence behind the finding can still be read (design section 8.5). EXPIRED: rolled up or removed by retention; the
   * counts above stay as stored. UNKNOWN: the store could not be read or shows neither evidence nor a roll-up; never an expiry.
   * Absent on an older server: read as AVAILABLE only where the pointers say so, never as expired.
   */
  readonly evidence_state?: "AVAILABLE" | "EXPIRED" | "UNKNOWN";
  readonly evidence_note?: string;
  readonly versions: {
    readonly masking_rule_set: string;
    readonly marker_list: string;
    readonly config: string;
    readonly catalog: string | null;
    readonly normaliser?: string | null;
  };
  readonly review_state: "OPEN" | "ACKNOWLEDGED" | "SUPPRESSED" | "CLOSED";
  /** The suppression that holds a SUPPRESSED finding (design section 7.3); null on every other finding. */
  readonly suppression?: LogFindingSuppressionRef | null;
  readonly review_at: string | null;
  readonly first_raised_at: string | null;
  readonly updated_at: string | null;
  /** The detail route only (`getLogFinding`), and only for a device that is a cluster member. */
  readonly peer?: LogFindingPeer;
}

export interface LogFindingEnvelope {
  readonly enabled: boolean;
  readonly shadow: boolean;
  readonly shadow_until: string | null;
  readonly phase: string;
  readonly layers: readonly string[];
  readonly p2_enabled?: boolean;
  readonly time_basis: string;
}

/** One evidence line of a scenario card: what is counted, and its value (design section 5). */
export interface LogScenarioCardLine {
  readonly label: string;
  readonly value: string;
}

/** A layer C scenario card of one device-day, derived by the server from the stored layer A findings (`card.memory.dimm`, `card.disk`). */
export interface LogScenarioCard {
  readonly card_id: string;
  readonly name: string;
  readonly device_id: string;
  readonly window_day: string;
  readonly state: "RAISED" | "NOT_EVALUATED";
  readonly severity: LogFindingSeverity | null;
  readonly severity_rule: string | null;
  readonly provenance: string;
  readonly labels: readonly string[];
  readonly evidence: readonly LogScenarioCardLine[];
  readonly action_text: string | null;
  readonly finding_ids: readonly string[];
  readonly review_state: string;
  readonly reason: string | null;
}

export interface LogFindingsAnswer extends LogFindingEnvelope {
  readonly device_id: string | null;
  readonly days: number;
  readonly truncated: boolean;
  readonly findings: readonly LogFinding[];
  /** Absent from a server that predates the cards. */
  readonly cards?: readonly LogScenarioCard[];
  /** False when the findings read reached its bound: a card may be missing or its counts partial. */
  readonly cards_complete?: boolean;
  readonly cards_counts?: string;
}

export interface LogCoverageSummary {
  readonly windows_total: number;
  readonly windows_evaluated: number;
  readonly by_state: Readonly<Record<string, number>>;
  readonly counts: string;
}

export interface LogCoverageAnswer extends LogFindingEnvelope {
  readonly device_id: string;
  readonly window_days: number;
  readonly summary: LogCoverageSummary;
  readonly sources: readonly (LogCoverageSummary & { readonly source_key: string })[];
  readonly windows: readonly { readonly source_key: string; readonly job_id: string; readonly window_day: string; readonly state: string; readonly reason: string; readonly history_days: number }[];
  /** The device timeline's boot anchors (device-local, labelled by `time_basis`); absent from a server that predates them. */
  readonly boot_anchors?: readonly LogBootAnchor[];
  /** What `boot_anchors` counts, as the server words it. */
  readonly boot_anchors_counts?: string;
  /** True when the server's read cap was reached: older anchors are not listed. */
  readonly boot_anchors_truncated?: boolean;
}

/** One stored `kern.boot` anchor: a device-local time (yyyy-MM-ddTHH:mm:ss) and its device-local day. Nothing else. */
export interface LogBootAnchor {
  readonly at: string;
  readonly day: string;
}

export interface LogFindingChipData {
  readonly device_id: string;
  readonly state: "FINDINGS" | "NO_FINDINGS" | "UNKNOWN";
  readonly severity: LogFindingSeverity | null;
  readonly count: number;
  readonly text: string;
  readonly coverage: LogCoverageSummary;
}

export interface LogFindingChipsAnswer extends LogFindingEnvelope {
  readonly window_days: number;
  readonly counts: string;
  readonly chips: readonly LogFindingChipData[];
  readonly truncated: boolean;
  readonly truncated_note?: string;
}

export const getLogFindings = (deviceId: string, days = 7) =>
  call<LogFindingsAnswer>(`/api/v2/log-findings?device_id=${encodeURIComponent(deviceId)}&days=${days}`, "GET");

export const getLogCoverage = (deviceId: string) =>
  call<LogCoverageAnswer>(`/api/v2/log-findings/coverage?device_id=${encodeURIComponent(deviceId)}`, "GET");

export const getLogFinding = (findingId: string) =>
  call<LogFindingEnvelope & { readonly finding: LogFinding }>(`/api/v2/log-findings/${encodeURIComponent(findingId)}`, "GET");

export const getLogFindingChips = () =>
  call<LogFindingChipsAnswer>("/api/v2/log-findings/chips", "GET");

export const acknowledgeLogFinding = (findingId: string, note?: string) =>
  call<LogFindingEnvelope & { readonly finding: LogFinding }>(
    `/api/v2/log-findings/${encodeURIComponent(findingId)}/acknowledge`, "POST", note ? { note } : {});

// Suppression of a finding rule on chosen devices (`/api/v2/log-suppressions`, design section 7.3).
export interface LogSuppression {
  readonly suppression_id: string;
  readonly rule_kind: "MARKER" | "TEMPLATE";
  readonly rule_key: string;
  /** DEVICES: `device_ids` lists 1 to 20 devices. COHORT: no devices; every device of `cohort_vendor` with log source `cohort_source_key`. */
  readonly scope?: "DEVICES" | "COHORT";
  readonly device_ids: readonly string[];
  readonly cohort_vendor?: string;
  readonly cohort_source_key?: string;
  /** "Cohort: Check Point, source cp messages" (closed words; no device name). */
  readonly cohort_label?: string;
  readonly state: "ACTIVE" | "EXPIRED" | "REVOKED";
  readonly reason: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly revoked_at: string | null;
  readonly revoke_reason: string | null;
}

/** The cohort a suppression of one device's finding would name (design 6.4: same vendor and same source). */
export interface LogCohortPreview {
  /** False when the device's vendor is not stored or no stored device of that vendor has coverage of the source. */
  readonly available: boolean;
  readonly vendor?: string;
  readonly vendor_words?: string;
  readonly source_key?: string;
  readonly source_words?: string;
  /** Stored devices of the vendor with log coverage of the source today. */
  readonly devices?: number;
  readonly counts?: string;
  readonly note?: string;
}

export interface LogSuppressionsAnswer {
  readonly suppressions: readonly LogSuppression[];
  /** Present when the request named a device and a source (see {@link getLogCohortPreview}). */
  readonly cohort_preview?: LogCohortPreview;
  readonly include: "active" | "expired";
  readonly counts: string;
  /** Whether this session may create and revoke; decided by the server, so no role is read here. */
  readonly may_write: boolean;
}

export const getLogSuppressions = (includeExpired = false) =>
  call<LogSuppressionsAnswer>(`/api/v2/log-suppressions${includeExpired ? "?include=expired" : ""}`, "GET");

export const getLogCohortPreview = (deviceId: string, sourceKey: string) =>
  call<LogSuppressionsAnswer>(
    `/api/v2/log-suppressions?cohort_device_id=${encodeURIComponent(deviceId)}&cohort_source_key=${encodeURIComponent(sourceKey)}`, "GET");

export type LogSuppressionRequest =
  | { readonly rule_key: string; readonly device_ids: readonly string[]; readonly days: number; readonly reason: string }
  | { readonly rule_key: string; readonly scope: "COHORT"; readonly vendor: string; readonly source_key: string; readonly days: number; readonly reason: string };

export const createLogSuppression = (body: LogSuppressionRequest) =>
  call<{ readonly suppression: LogSuppression }>("/api/v2/log-suppressions", "POST", body);

export const revokeLogSuppression = (suppressionId: string, reason: string) =>
  call<{ readonly suppression: LogSuppression }>(`/api/v2/log-suppressions/${encodeURIComponent(suppressionId)}/revoke`, "POST", { reason });

export interface LogDetectionSettings {
  readonly enabled: boolean;
  readonly shadow_until: string | null;
  readonly shadow: boolean;
  readonly p2_enabled: boolean;
  readonly p2_runs: boolean;
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write?: boolean;
}

export interface LogDetectionSettingsPatch {
  readonly enabled?: boolean;
  readonly shadow_days?: number;
  readonly p2_enabled?: boolean;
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
// Fleet rare log events (`GET /api/v2/log-templates`, `GET /api/v2/log-templates/{id}`; CLI `log-templates`, `log-template`;
// LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). Read-only: template ids, vocabulary forms, counts and closed words,
// never a log line.

export type LogRareState = "P2_OFF" | "NO_FROZEN_CATALOG" | "NOT_ENOUGH_COVERAGE" | "OK";
export type LogRareTrend = "NEW" | "RISING" | "FALLING" | "FLAT" | "UNKNOWN";

export interface LogRareCoverage {
  readonly source_key: string;
  readonly cohort_devices: number;
  readonly cohort_devices_needed: number;
  readonly device_days_needed: number;
  readonly indexed_days: number;
  readonly newest_indexed_day: string | null;
  readonly judged: boolean;
}

export interface LogRareTemplate {
  readonly template_id: string;
  readonly template_text: string | null;
  readonly source_key: string;
  readonly provenance: string;
  readonly severity_weight: number;
  readonly template_class: string;
  readonly devices: number;
  readonly cohort_devices: number;
  readonly fleet_first_seen: string | null;
  readonly fleet_first_seen_basis: string;
  readonly first_counted_day: string | null;
  readonly lines: number;
  readonly trend: LogRareTrend;
  readonly max_score: number | null;
}

export interface LogRareEnvelope {
  readonly state: LogRareState;
  readonly p2_enabled: boolean;
  readonly catalog_version: string | null;
  readonly window: { readonly days: number; readonly from: string; readonly to: string; readonly basis: string };
  readonly time_basis: string;
  readonly coverage: readonly LogRareCoverage[];
  readonly cohort_devices: number;
  readonly indexed_days: number;
  readonly newest_indexed_day: string | null;
  readonly counts: string;
  readonly summary: string;
}

export interface LogRareAnswer extends LogRareEnvelope {
  readonly total: number;
  readonly shown: number;
  readonly more: number;
  readonly more_text: string | null;
  readonly templates: readonly LogRareTemplate[];
}

export interface LogRareDevice {
  readonly device_id: string;
  readonly hostname: string | null;
}

export interface LogRareDay {
  readonly day: string;
  readonly lines: number;
  readonly devices: number;
  readonly indexed: boolean;
}

export interface LogRareFinding extends LogRareDevice {
  readonly finding_id: string;
  readonly severity: string;
  readonly score: number;
  readonly review_state: string;
  readonly window_day: string;
}

export interface LogRareTemplateDetail extends LogRareTemplate {
  readonly rare: boolean | null;
  readonly other_devices: number | null;
  readonly rare_reason: string | null;
  readonly daily: readonly LogRareDay[];
  readonly device_list: readonly LogRareDevice[];
  readonly devices_total: number;
  readonly devices_more: number;
  readonly devices_more_text: string | null;
  readonly findings: readonly LogRareFinding[];
  readonly findings_total: number;
  readonly findings_total_is_lower_bound: boolean;
  readonly findings_more: number;
  readonly findings_more_text: string | null;
}

export interface LogRareDetailAnswer extends LogRareEnvelope {
  readonly template: LogRareTemplateDetail | null;
}

export const getLogRareTemplates = (days = 7, source = "", limit = 50) =>
  call<LogRareAnswer>(
    `/api/v2/log-templates?rare=true&days=${days}&limit=${limit}${source ? `&source=${encodeURIComponent(source)}` : ""}`, "GET");

export const getLogRareTemplate = (templateId: string, days = 7) =>
  call<LogRareDetailAnswer>(`/api/v2/log-templates/${encodeURIComponent(templateId)}?days=${days}`, "GET");

// ---------------------------------------------------------------------------------------------------------------
// Operations › Device health (`GET /api/v2/system-logs/health`, `syslog-health`; docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md).
// Counters and state words over what the system-log programme already stores; the server computes a snapshot in the
// background and says so (`computation.state`): COMPUTING until the first snapshot, REFRESHING while a stale one is served.
// ---------------------------------------------------------------------------------------------------------------

export type HealthFactLevel = "CRITICAL" | "ATTENTION" | "NORMAL" | "UNKNOWN" | "NOT_APPLICABLE";
export type HealthState = "CRITICAL" | "ATTENTION" | "NORMAL" | "UNKNOWN";

export interface SystemHealthSarDay {
  readonly day: string;
  readonly status: "PARSED" | "UNREADABLE" | "CORRUPT" | string;
  readonly p95_percent: number | null;
  readonly max_percent: number | null;
  readonly samples: number | null;
  readonly cpus: number | null;
  readonly unparsed_rows: number | null;
}

export interface SystemHealthDevice {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly vendor_hint: string;
  readonly role: string;
  readonly cluster_member_ref: string | null;
  readonly monitored: boolean;
  readonly state: HealthState;
  readonly state_reason: string | null;
  readonly cpu: {
    readonly level: HealthFactLevel; readonly reason: string | null; readonly threshold_percent: number;
    readonly newest_p95_percent: number | null; readonly days_over_threshold: number; readonly longest_run_over_threshold: number;
    readonly days: readonly SystemHealthSarDay[]; readonly day_basis: string;
    /** Where CPU came from: SNMP samples, sar texts (Check Point fallback), or null (no source). */
    readonly source?: "SNMP" | "SAR" | null;
    /** Palo Alto over SNMP: the data plane's newest-day p95 (cpu is the management plane). */
    readonly dataplane_newest_p95_percent?: number | null;
  };
  readonly memory: {
    readonly level: "EVIDENCED" | "UNKNOWN" | "NOT_APPLICABLE"; readonly reason: string | null; readonly newest_used_p95_percent: number | null;
    readonly source?: "SNMP" | "SAR" | null;
  };
  readonly restarts: {
    readonly level: HealthFactLevel; readonly reason: string | null; readonly count: number | null; readonly max_in_one_hour: number | null;
    readonly termination_lines: number | null; readonly busiest_hour: string | null; readonly rule: string;
  };
  readonly crash: { readonly level: HealthFactLevel; readonly reason: string | null; readonly new_alerts: number | null; readonly newest_alert_at: string | null };
  readonly collection: {
    readonly state: "OK" | "FAILED" | "UNSUPPORTED" | "OFF" | "NEVER"; readonly reason: string | null;
    readonly last_job_at: string | null; readonly last_job_id: string | null; readonly outcomes: Readonly<Record<string, string>>;
  };
  readonly logs_day: string | null;
}

export interface SystemHealth {
  readonly computation: {
    readonly state: "COMPUTING" | "REFRESHING" | "READY" | "FAILED";
    readonly computed_at: string | null;
    readonly duration_ms: number | null;
    readonly snapshot_ttl_seconds: number;
    readonly store_available: boolean;
    readonly scheduling_enabled?: boolean;
    readonly reason?: string | null;
    readonly error?: string | null;
  };
  readonly window_days: number;
  readonly cpu_p95_threshold_percent: number;
  readonly time_basis: string;
  readonly rules: {
    readonly critical: readonly string[]; readonly attention: readonly string[]; readonly normal: string; readonly unknown: string;
    readonly state_order: readonly HealthState[]; readonly p95: string;
    readonly restart_rule: { readonly id: string; readonly status: string; readonly text: string };
  };
  readonly kpis: {
    readonly monitored: { readonly devices: number; readonly by_vendor: Readonly<Record<string, number>>; readonly not_collected_listed: number } | null;
    readonly crash_alerts: { readonly devices: number; readonly alerts: number; readonly truncated: boolean } | null;
    readonly cpu_over_threshold: { readonly devices: number; readonly evidenced: number; readonly unknown: number; readonly not_applicable: number; readonly basis: string } | null;
    readonly collection_not_ok: { readonly devices: number; readonly by_state: Readonly<Record<string, number>> } | null;
  };
  readonly devices: readonly SystemHealthDevice[];
}

export const getSystemHealth = () => call<SystemHealth>("/api/v2/system-logs/health", "GET");

// ---------------------------------------------------------------------------------------------------------------
// System-log collection settings (contract section 14, `GET/PUT /api/v2/config/system-logs`; Administration › Platform ›
// System logs). One row: retention, caps and the two switches. `can_write` is the server's own decision about this
// session; the screen offers edit controls only when it is true and never decides that itself.
// ---------------------------------------------------------------------------------------------------------------

export const SYSTEM_LOG_SETTING_KEYS = [
  "raw_retention_days", "device_cap_bytes", "hcp_retention_days", "spike_data_retention_days", "spike_data_cap_bytes",
  "ledger_retention_days", "include_management_servers", "spike_data_enabled",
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

export interface SystemLogCollectOutcome {
  readonly targets: number;
  readonly admitted: number;
  readonly deduplicated: number;
  readonly refused: number;
  readonly refusal_codes: readonly string[];
  readonly job_ids?: readonly string[];
}

export const requestSystemLogCollect = (deviceId?: string) =>
  call<SystemLogCollectOutcome>(
    "/api/v2/system-logs/collect",
    "POST",
    deviceId ? { device_id: deviceId } : {},
  );

function decodeBase64Utf8(value: string): string {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return value;
  }
}

/**
 * One page of a chunk's text. The page is `text/plain` (or `application/json` on an unmasked page carrying its masked
 * projection alongside) with its paging facts in `X-Syslog-*` headers; a response without them (a proxy that stripped
 * them, a truncated body) is an error, never an empty page that reads as the end.
 */
export async function getSystemLogText(chunkId: string, options: { readonly offset?: number; readonly limit?: number; readonly unmasked?: boolean } = {}): Promise<SystemLogTextPage> {
  const q = new URLSearchParams({ offset: String(options.offset ?? 0) });
  if (options.limit) q.set("limit", String(options.limit));
  if (options.unmasked) q.set("unmasked", "true");
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`/api/v2/system-logs/chunks/${encodeURIComponent(chunkId)}/text?${q.toString()}`,
    { method: "GET", credentials: "include", headers: { Accept: "application/json, text/plain" } }, 30_000);
  if (epoch === maskingEpoch) noteMasking(response);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error: ApiError = { status: response.status, body };
    throw error;
  }
  const h = (name: string) => response.headers.get(name);
  const contentType = h("Content-Type") ?? "";
  let text: string;
  let maskedText: string | null = null;
  if (contentType.includes("application/json")) {
    const body = (await response.json()) as { text?: unknown; masked_text?: unknown };
    text = typeof body.text === "string" ? body.text : "";
    maskedText = typeof body.masked_text === "string" ? body.masked_text : null;
  } else {
    text = await response.text();
    const headerMasked = h("X-Syslog-Masked-Text");
    if (headerMasked !== null) {
      maskedText = decodeBase64Utf8(headerMasked);
    }
  }
  const next = Number(h("X-Syslog-Next-Offset"));
  const masked = h("X-Syslog-Masked");
  if (h("X-Syslog-Eof") === null || masked === null || !Number.isFinite(next)) {
    throw { status: 200, body: { error: "SYSTEM_LOG_TEXT_HEADERS_MISSING" } } satisfies ApiError;
  }
  const isMasked = masked === "true";
  return {
    text, masked_text: isMasked ? null : maskedText, masked: isMasked, source: h("X-Syslog-Source") ?? "",
    offset: Number(h("X-Syslog-Offset") ?? options.offset ?? 0), next_offset: next, eof: h("X-Syslog-Eof") === "true",
    lines: Number(h("X-Syslog-Lines") ?? 0), mask_rules: h("X-Syslog-Mask-Rules"),
  };
}

export * from "./adminApiPathAnalysis";

// -------------------------------------------------------------------------------------------------------------------
// Reports R1 (docs/design/REPORTS_R1_CONTRACT.md): catalogue, on-screen preview, generated files and history. Every
// body arrives already projected by the server (MASKED for aiview); the screen only renders it.
// -------------------------------------------------------------------------------------------------------------------

export type ReportFormat = "PDF" | "XLSX" | "CSV";
export type ReportProjection = "MASKED" | "RAW";

export interface ReportTemplateCard {
  readonly template_id: string;
  readonly title: string;
  readonly audience: string;
  readonly question: string;
  readonly formats: readonly ReportFormat[];
  readonly framework_parameter: boolean;
  /** ZM-01 only: the server takes `policy_id`, `outcome` and `include_blocks_appendix` for this template. */
  readonly zone_matrix_parameters: boolean;
  /** ACI-01 only: the template takes one stored cutover assessment id (`assessment_id`) and no date range. */
  readonly assessment_parameter?: boolean;
  /** LIC-01 only: the template takes the closed `license_scope` (EXPIRED by default) and the usual date-free run. */
  readonly license_scope_parameter?: boolean;
  /** Underlying domain reads this session lacks; non-empty means the report is refused. */
  readonly missing_reads: readonly string[];
}

export interface ReportPermissions {
  readonly masked: boolean;
  readonly raw_view: boolean;
}

export interface ReportCatalogue {
  readonly templates: readonly ReportTemplateCard[];
  readonly frameworks: readonly string[];
  readonly license_scopes?: readonly string[];
  readonly permissions: ReportPermissions;
  readonly retention_days: number;
}

export interface ReportPlaneAsOf {
  readonly plane: string;
  readonly newest: string | null;
  readonly oldest: string | null;
  readonly covered: number;
  readonly total: number;
  readonly stale: number;
  readonly unit: string;
}

export interface ReportCell {
  readonly text: string;
  readonly kind: string;
}

export interface ReportTableView {
  readonly id: string;
  readonly title: string;
  readonly columns: readonly { readonly key: string; readonly label: string }[];
  readonly rows: readonly (readonly ReportCell[])[];
  readonly empty_text: string | null;
}

export interface ReportSectionView {
  readonly id: string;
  readonly title: string;
  readonly data_as_of: readonly ReportPlaneAsOf[];
  readonly kpis: readonly { readonly label: string; readonly value: string; readonly tone: string }[];
  readonly tables: readonly ReportTableView[];
  readonly notes: readonly string[];
}

export interface ReportDocumentView {
  readonly template_id: string;
  readonly title: string;
  readonly audience: string;
  readonly question: string;
  readonly generated_at: string;
  readonly projection: ReportProjection;
  readonly parameters: Readonly<Record<string, string>>;
  readonly data_as_of: readonly ReportPlaneAsOf[];
  readonly notices: readonly string[];
  readonly sections: readonly ReportSectionView[];
}

export interface ReportRunView {
  readonly run_id: string;
  readonly template_id: string;
  readonly title: string;
  readonly state: "QUEUED" | "RUNNING" | "SUCCEEDED" | "FAILED";
  readonly projection: ReportProjection;
  readonly format: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly data_as_of: { readonly planes?: readonly ReportPlaneAsOf[] };
  readonly plaintext_bytes: number | null;
  readonly error_code: string | null;
  readonly requested_at: string;
  readonly finished_at: string | null;
  readonly expires_at: string;
  readonly downloadable: boolean;
  readonly mine: boolean;
}

export interface ReportRequest {
  readonly template_id: string;
  readonly from?: string;
  readonly to?: string;
  readonly framework?: string;
  /** ZM-01 only (the server refuses these on every other template). `policy_id` is an opaque id. */
  readonly policy_id?: string;
  readonly outcome?: string;
  readonly include_blocks_appendix?: boolean;
  /** ACI-01 only: the opaque id of one stored cutover assessment (the server refuses it on every other template). */
  readonly assessment_id?: string;
  /** LIC-01 only: EXPIRED, EXPIRING_30, EXPIRING_90 or ALL; refused on every other template. */
  readonly license_scope?: string;
  readonly projection: ReportProjection;
  readonly format?: ReportFormat;
}

export const getReportCatalogue = () => call<ReportCatalogue>("/api/v2/reports/catalogue", "GET");
export const previewReport = (request: ReportRequest) => call<ReportDocumentView>("/api/v2/reports/preview", "POST", request);
export const generateReport = (request: ReportRequest) => call<ReportRunView>("/api/v2/reports/runs", "POST", request);
/**
 * One page of the report history. `next_cursor` (null at the end) and `total_matching` (the rows matching the filters
 * that this session may see) are always sent by the server; they stay optional here so a caller built before them
 * (the Estate reports screen and its fixtures) keeps compiling.
 */
export interface ReportRunPage {
  readonly runs: readonly ReportRunView[];
  readonly permissions: ReportPermissions;
  readonly next_cursor?: string | null;
  readonly total_matching?: number;
}
export interface ReportRunsParams {
  /** A catalogue template id; the server answers 400 INVALID_TEMPLATE for an unknown one. */
  readonly template?: string;
  readonly state?: ReportRunView["state"];
  /** The `next_cursor` of the previous page. */
  readonly before?: string;
  /** Default 100 on the server; above 200 it is clamped. */
  readonly limit?: number;
}
/** No argument: the unfiltered first page, the same request as before the filters existed. */
export const listReportRuns = (params?: ReportRunsParams) => {
  const query = new URLSearchParams();
  if (params?.template) query.set("template", params.template);
  if (params?.state) query.set("state", params.state);
  if (params?.before) query.set("before", params.before);
  if (params?.limit !== undefined) query.set("limit", String(params.limit));
  const text = query.toString();
  return call<ReportRunPage>(`/api/v2/reports/runs${text ? `?${text}` : ""}`, "GET");
};
export const getReportRun = (runId: string) => call<ReportRunView>(`/api/v2/reports/runs/${encodeURIComponent(runId)}`, "GET");
/** A plain GET with the session cookie: the server audits the download before the first byte. */
export const reportDownloadHref = (runId: string) => `/api/v2/reports/runs/${encodeURIComponent(runId)}/download`;

/*
 * Pre-cutover impact analysis (ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md section 4, step 1;
 * CUTOVER_IMPACT_UI_BRIEF_2026_11_14.md). Reads stored policies, the held topology and uploaded traffic-log CSV files;
 * aiview answers arrive masked from the server. The browser computes no verdict.
 */
export type CutoverDecision = "WOULD_DROP" | "NOT_DECIDED" | "NOT_EVALUABLE" | "WOULD_ALLOW";
export type CutoverReadiness = "BLOCKERS_FOUND" | "NOT_DECIDED" | "NO_BLOCKERS_IN_EVALUATED_FLOWS" | "NO_EVIDENCE";
export type CutoverTargetSource = "PATH" | "OPERATOR_OVERRIDE";
export interface CutoverSegment {
  segmentId: string; name: string; revision: number; blocks: string[]; peerBlocks: string[];
  createdBy?: string; createdAt?: string; updatedBy?: string; updatedAt?: string;
  /** The newest assessment head, on the segment list answer only; absent when the segment was never assessed. */
  latestAssessment?: CutoverAssessmentHead;
  /** True when the server could not read the newest assessments: an absent head then means "not read", not "none". */
  latestAssessmentUnavailable?: boolean;
}
export interface CutoverCounts {
  tuples?: number; flows?: number; blockingTuples?: number; openTuples?: number; alreadyDroppedTuples?: number; missingRuleGroups?: number;
  WOULD_DROP?: number; NOT_DECIDED?: number; NOT_EVALUABLE?: number; WOULD_ALLOW?: number;
}
export interface CutoverAssessmentHead {
  assessmentId: string; segmentId: string; segmentRevision: number; createdAt: string; actor?: string;
  targetSource: CutoverTargetSource | string; targetDeviceId?: string | null; topologySnapshotId?: string | null;
  targetPolicyId?: string | null; targetCollectedAt?: string | null; oldPolicyId?: string | null; oldCollectedAt?: string | null;
  engineVersion?: string; status: "COMPLETE" | "INCOMPLETE" | string; readiness: CutoverReadiness | string; headline?: string; counts?: CutoverCounts;
}
export interface CutoverCoverageItem { code: string; count?: number; periodStart?: string; periodEnd?: string }
export interface CutoverUpload { index: number; rowCount: number; invalidRows: number; inScopeFlows: number; periodStart?: string; periodEnd?: string;
  parseStats?: { statReason: string; count: number }[] }
export interface CutoverAssessmentView extends CutoverAssessmentHead {
  coverage?: CutoverCoverageItem[]; uploads?: CutoverUpload[]; targetVendor?: string; segmentZone?: string; peerZone?: string;
  oldDeviceId?: string; stale?: boolean; staleReasons?: string[];
}
export interface CutoverRule { ruleId?: string; number?: number | string | null; name?: string; sectionName?: string; action?: string }
export interface CutoverPathFirewall { deviceId: string; vendor?: string; hopVerdict?: string; decidingRule?: CutoverRule | null }
export interface CutoverFlowItem {
  direction: string; flowSource: string; flowDestination: string; protocol: string; port: number; flowCount: number;
  firstSeen?: string; lastSeen?: string; decision: CutoverDecision | string; decisionReason?: string; targetSource?: string;
  pathFirewalls?: CutoverPathFirewall[]; decidingRule?: CutoverRule | null; flags?: string[];
  conditionalRule?: CutoverRule | null; droppedConstraints?: string[]; oldPathDecision?: string; oldPathReason?: string; oldPathRule?: CutoverRule | null;
}
export interface CutoverMissingRuleItem {
  direction: string; flowDestination: string; protocol: string; port: number; sourceCount: number; flowSources?: string[]; sourceRange?: string;
  flowCount: number; firstSeen?: string; lastSeen?: string; decisionCounts?: { decision: string; count: number }[]; oldPathRule?: CutoverRule | null;
}
/** {@code flowsExpired}: the assessment is past retention (Q7) and its flow rows were removed; the verdict and counts are kept. */
export interface CutoverFlowPage<T> {
  total: number; page: number; items: T[]; flowsExpired?: boolean; retentionDays?: number;
  /** Only the Not decided FLOW answer: every decision reason and its flow count over the whole decision (never the reason filter). */
  reasonCounts?: CutoverReasonCount[];
  /** How many further reasons the capped list left out. */
  reasonCountsMore?: number;
}
export interface CutoverReasonCount { decisionReason: string; count: number }
export interface CutoverTargetOverride { deviceId: string; policyId?: string; context?: string; segmentZone?: string; peerZone?: string }
export interface CutoverSpec {
  targetOverride?: CutoverTargetOverride; oldPolicyId?: string; oldDeviceId?: string; oldContext?: string;
  mappings: Record<string, string>[];
}
export interface CutoverSegmentInput { name: string; blocks: string[]; peerBlocks: string[] }

const CUTOVER = "/api/v2/cutover";
export const listCutoverSegments = () => call<{ segments: CutoverSegment[]; canManage: boolean }>(`${CUTOVER}/segments`, "GET");
export const getCutoverSegment = (id: string) =>
  call<CutoverSegment & { assessments: CutoverAssessmentHead[]; canManage: boolean }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "GET");
export const createCutoverSegment = (input: CutoverSegmentInput) => call<{ segmentId: string }>(`${CUTOVER}/segments`, "POST", input);
export const updateCutoverSegment = (id: string, revision: number, input: CutoverSegmentInput) =>
  call<{ segmentId: string; revision: number }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "PUT", { ...input, revision });
export const deleteCutoverSegment = (id: string) => offlineMutation<{ deleted: boolean }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "DELETE");
/** Multipart in the server's order: the `spec` field first, then one `file` part per mapping, in the same order. */
export function runCutoverAssessment(segmentId: string, spec: CutoverSpec, files: readonly File[]) {
  const body = new FormData(); body.append("spec", JSON.stringify(spec));
  for (const file of files) body.append("file", file);
  return offlineMutation<{ assessmentId: string; readiness: string; status: string }>(`${CUTOVER}/segments/${encodeURIComponent(segmentId)}/assessments`, "POST", body);
}
export const getCutoverAssessment = (id: string) => call<CutoverAssessmentView>(`${CUTOVER}/assessments/${encodeURIComponent(id)}`, "GET");
export function getCutoverFlows(id: string, kind: "FLOW", decision: CutoverDecision | null, page: number, reason?: string | null): Promise<CutoverFlowPage<CutoverFlowItem>>;
export function getCutoverFlows(id: string, kind: "MISSING_RULE", decision: null, page: number): Promise<CutoverFlowPage<CutoverMissingRuleItem>>;
export function getCutoverFlows(id: string, kind: "FLOW" | "MISSING_RULE", decision: CutoverDecision | null, page: number, reason?: string | null) {
  const query = new URLSearchParams({ kind, page: String(page) });
  if (decision) query.set("decision", decision);
  if (reason) query.set("reason", reason);
  return call(`${CUTOVER}/assessments/${encodeURIComponent(id)}/flows?${query}`, "GET");
}
export const deleteCutoverAssessment = (id: string) => offlineMutation<{ deleted: boolean }>(`${CUTOVER}/assessments/${encodeURIComponent(id)}`, "DELETE");

// ---- Support bundles (docs/design/SUPPORT_BUNDLE_COLLECTION_DESIGN_2026_11_14.md, FROZEN 2026-11-15) -------------------
export interface SupportBundleItem {
  readonly kind: string; readonly ordinal: number; readonly state: string; readonly outcome_code: string | null;
  readonly size_bytes: number | null; readonly digest_prefix: string | null; readonly detail: string | null;
  readonly vs_id?: number | null; readonly domain_ref?: string | null;
}
export interface SupportBundleRequest {
  readonly id: string; readonly device_id: string; readonly device_pseudonym: string; readonly vendor: string;
  readonly run_mode: string; readonly run_at: string; readonly requested_at: string;
  readonly started_at?: string | null; readonly finished_at: string | null;
  readonly expires_at: string; readonly expiry_warning: boolean; readonly downloaded_at: string | null; readonly download_count: number;
  readonly state: string; readonly outcome: string | null; readonly items: readonly SupportBundleItem[];
  readonly previous_request_id?: string | null; readonly retry_request_id?: string | null;
  readonly auto_retry?: boolean; readonly retry_outcome?: string | null;
  readonly hold_reasons?: readonly string[]; readonly not_started_summary?: string | null;
  /** A work directory the run left on the device and did not remove (V240); the admin may have it removed. */
  readonly work_dir_pending?: boolean; readonly cleanup_state?: string | null; readonly cleanup_outcome?: string | null;
  /** Absent for the replay viewer (aiview). */
  readonly reason?: string; readonly case_ref?: string | null; readonly requested_by?: string;
}
export interface SupportBundleKindRow {
  readonly kind: string; readonly vendor: string; readonly load: string; readonly default_ticked: boolean;
  readonly enabled: boolean; readonly heavy: boolean;
  /** Offered for a Check Point management server or Multi-Domain Server (heavy items and the presence read). */
  readonly check_point_management?: boolean;
}
export interface SupportBundleCatalogueResponse {
  readonly kinds: SupportBundleKindRow[];
  readonly module_draining?: boolean;
  readonly collection_window_open?: boolean;
  readonly collection_window_ends_at?: string | null;
}
export interface SupportBundleRequestInput {
  readonly kinds: string[];
  readonly reason: string;
  readonly run_at?: string;
  readonly case_ref?: string;
  readonly previous_request_id?: string;
  readonly vs_ids?: readonly number[];
  readonly domain_ref?: string;
}
const SUPPORT_BUNDLES = "/api/v2/support-bundles";
export const getSupportBundleCatalogue = () => call<SupportBundleCatalogueResponse>(`${SUPPORT_BUNDLES}/catalogue`, "GET");
export const listSupportBundles = () => call<{ support_bundles: SupportBundleRequest[] }>(SUPPORT_BUNDLES, "GET");
export const requestSupportBundle = (deviceId: string, input: SupportBundleRequestInput) =>
  call<{ id: string; job_id: string; status: string; mds_warning?: boolean; warning?: string }>(`/api/v2/devices/${encodeURIComponent(deviceId)}/support-bundles`, "POST", input);
export const cancelSupportBundle = (id: string, reason: string) =>
  call<{ id: string; state: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/cancel`, "POST", { reason });
export const deleteSupportBundle = (id: string, reason: string) =>
  call<{ id: string; state: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/delete`, "POST", { reason });
export const requestSupportBundleDownloadTicket = (id: string, reason: string, sanitized: boolean) =>
  call<{ ticket: string; href: string; expires_in_s: number }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/download-ticket`, "POST",
    sanitized ? { reason, mode: "sanitized" } : { reason });

export const cleanupSupportBundleWorkDir = (id: string, reason: string) =>
  call<{ id: string; job_id: string; status: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/cleanup-workdir`, "POST", { reason, confirm: true });

/** Vendor upload (V240; PO 2026-11-15/16): no four-eyes, the credential is typed per upload and never stored or shown again. */
export interface SupportBundleUploadDestination {
  readonly id: string; readonly label: string; readonly method: string; readonly vendor: string | null;
  readonly host: string | null; readonly port: number; readonly generic: boolean;
}
export interface SupportBundleUpload {
  readonly id: string; readonly request_id: string; readonly destination: string; readonly destination_host: string;
  readonly destination_port: number; readonly remote_name: string; readonly state: string; readonly started_at: string | null;
  readonly finished_at: string | null; readonly attempts: number; readonly bytes_total: number | null; readonly bytes_sent: number;
  readonly sha256: string | null; readonly remote_status: string | null; readonly error_code: string | null;
  readonly error_detail: string | null; readonly host_key_changed: boolean; readonly item_count: number;
  /** Absent for the replay viewer (aiview). */
  readonly requested_by?: string; readonly remote_user?: string; readonly case_ref?: string | null; readonly reason?: string;
}
export const getSupportBundleUploadDestinations = () =>
  call<{ destinations: SupportBundleUploadDestination[]; manual_only_vendors: string[] }>(`${SUPPORT_BUNDLES}/upload-destinations`, "GET");
export const listSupportBundleUploads = (id: string) =>
  call<{ uploads: SupportBundleUpload[] }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/uploads`, "GET");
export interface SupportBundleUploadInput {
  readonly destination: string; readonly user: string; readonly password: string; readonly reason: string;
  readonly item_kinds?: readonly string[]; readonly case_ref?: string; readonly host?: string; readonly port?: number;
}
export const startSupportBundleUpload = (id: string, input: SupportBundleUploadInput) =>
  call<{ upload_id: string; status: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/uploads`, "POST", { ...input, confirm: true });

// ---- Operations > Policy installation, Phase 1 (OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md, FROZEN) ----
export type PolicyInstallState =
  | "INSTALLED"
  | "OUT_OF_DATE"
  | "NOT_INSTALLED"
  | "SAVED"
  | "UNSAVED"
  | "NOT_APPLICABLE"
  | "UNKNOWN";

export type PolicyInstallHaParity = "EQUAL" | "DIFFER" | "UNKNOWN";

export interface PolicyInstallStatusRow {
  readonly row_id: string;
  readonly device_id: string | null;
  readonly hostname: string;
  readonly context: string;
  readonly vendor: string;
  readonly container_id: string;
  readonly container_name: string;
  readonly package_id: string;
  readonly package_name: string;
  readonly state: PolicyInstallState;
  readonly ha_parity: PolicyInstallHaParity | null;
  readonly policy_name: string | null;
  readonly installed_at: string | null;
  readonly last_change_at: string | null;
  readonly reason: string;
}

export interface PolicyInstallStatusResponse {
  readonly counts: Readonly<Record<PolicyInstallState, number>>;
  readonly total: number;
  readonly page: number;
  readonly page_size: number;
  readonly masked: boolean;
  readonly contract_ref: string;
  readonly rows: readonly PolicyInstallStatusRow[];
}

export function getPolicyInstallStatus(params: {
  vendor?: string;
  state?: string;
  q?: string;
  page?: number;
} = {}): Promise<PolicyInstallStatusResponse> {
  const qs = new URLSearchParams();
  if (params.vendor) qs.set("vendor", params.vendor);
  if (params.state) qs.set("state", params.state);
  if (params.q) qs.set("q", params.q);
  if (params.page !== undefined && params.page > 0) qs.set("page", String(params.page));
  const suffix = qs.toString();
  return call(`/api/v2/operations/policy-install/status${suffix ? `?${suffix}` : ""}`, "GET");
}

// ---- Operations > Static routes, Phase R0 (OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md, APPROVED) ----
export interface StaticRouteTargetOption {
  readonly unit_id: string;
  readonly device_id: string;
  readonly cluster_id: string | null;
  readonly target_label: string;
  readonly vendor: "check_point" | "palo_alto" | "cisco_asa";
  readonly ha_role: string;
  readonly routing_contexts: readonly string[];
  readonly interfaces: readonly string[];
}

export interface StaticRoutePreCheckRow {
  readonly check_number: number;
  readonly check_id: string;
  readonly stage: string;
  readonly status: "PASS" | "FAIL" | "WARN" | "UNKNOWN";
  readonly reason_code: string;
  readonly detail: string;
}

export interface StaticRouteBeforePath {
  readonly representative_host: string;
  readonly verdict: string;
  readonly reason_code: string;
  readonly selected_prefix: string | null;
  readonly next_hop_ip: string | null;
  readonly egress_interface: string | null;
  readonly protocol: string | null;
  readonly digest: string | null;
}

export interface StaticRoutePreviewStep {
  readonly step_no: number;
  readonly phase: string;
  readonly member_device_id: string;
  readonly member_label: string;
  readonly command_text: string;
  readonly command_sha256: string;
}

export interface StaticRouteCommandPlan {
  readonly gate_version: string;
  readonly request_digest: string;
  readonly mutation_possible: false;
  readonly note: string;
  readonly forward_steps: readonly StaticRoutePreviewStep[];
  readonly approved_command_sha256_set: readonly string[];
  readonly inverse_steps: readonly StaticRoutePreviewStep[];
  readonly inverse_command_sha256_set: readonly string[];
}

export interface StaticRoutePreviewRecord {
  readonly preview_id: string;
  readonly idempotency_key: string;
  readonly requested_at: string;
  readonly completed_at: string | null;
  readonly requested_by: string | null;
  readonly unit_id: string;
  readonly target_device_id: string;
  readonly target_label: string;
  readonly vendor: string;
  readonly routing_context: string;
  readonly operation: "ADD" | "DELETE";
  readonly destination_prefix: string;
  readonly next_hop_ip: string;
  readonly interface_name: string | null;
  readonly distance: number | null;
  readonly metric: number | null;
  readonly priority: number | null;
  readonly route_name: string | null;
  readonly device_comment: string | null;
  readonly representative_host: string;
  readonly change_ticket_ref: string | null;
  readonly reason: string | null;
  readonly job_id: string | null;
  readonly job_state: string | null;
  readonly state: "QUEUED" | "RUNNING" | "DONE" | "STOPPED";
  readonly verdict: "PENDING" | "PASS" | "FAIL" | "UNKNOWN";
  readonly stop_code: string | null;
  readonly mutation_possible: false;
  readonly preview_badge: string;
  readonly pre_route_table_sha256: string | null;
  readonly pre_checks: readonly StaticRoutePreCheckRow[];
  readonly before_path: StaticRouteBeforePath | null;
  readonly command_plan: StaticRouteCommandPlan | null;
  readonly inverse_plan: readonly StaticRoutePreviewStep[];
}

export interface StaticRoutePreviewListResponse {
  readonly preview_badge: string;
  readonly mutation_possible: false;
  readonly targets: readonly StaticRouteTargetOption[];
  readonly previews: readonly StaticRoutePreviewRecord[];
}

export interface StaticRoutePreviewInput {
  readonly idempotency_key: string;
  readonly unit_id: string;
  readonly vendor?: string;
  readonly routing_context: string;
  readonly operation: "ADD" | "DELETE";
  readonly destination_prefix: string;
  readonly next_hop_ip: string;
  readonly interface_name?: string;
  readonly distance?: number;
  readonly metric?: number;
  readonly priority?: number;
  readonly route_name?: string;
  readonly device_comment?: string;
  readonly representative_host?: string;
  readonly change_ticket_ref?: string;
  readonly reason?: string;
}

const STATIC_ROUTE_PREVIEW_BASE = "/api/v2/operations/static-route/preview";

export function listStaticRoutePreviews(): Promise<StaticRoutePreviewListResponse> {
  return call(STATIC_ROUTE_PREVIEW_BASE, "GET");
}

export function getStaticRoutePreview(previewId: string): Promise<StaticRoutePreviewRecord> {
  return call(`${STATIC_ROUTE_PREVIEW_BASE}/${encodeURIComponent(previewId)}`, "GET");
}

export function submitStaticRoutePreview(input: StaticRoutePreviewInput): Promise<StaticRoutePreviewRecord> {
  return call(STATIC_ROUTE_PREVIEW_BASE, "POST", input);
}

// ---- Operations > Script execution, slices 1 + reworked slice 2 + slice 4 (SCRIPT_EXECUTION_CONTRACT.md §3.6, FROZEN,
//      amended by PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md and Amendment 2026-11-18 (b)) ----
export type ScriptKind = "sh" | "bash" | "py" | "jar" | "js" | "mjs" | "pl" | "rb" | "bin";
export type ScriptNotifyMode = "syslog" | "smtp" | "both" | "none";

export interface ScriptSecretFindingItem {
  readonly line: number;
  readonly pattern_class: string;
}

export interface ScriptSecretFindings {
  readonly count: number;
  readonly line_numbers: readonly number[];
  readonly findings: readonly ScriptSecretFindingItem[];
}

export interface ScriptVersionSummary {
  readonly version: number;
  readonly sha256: string;
  readonly size_bytes: number;
  readonly secret_findings: ScriptSecretFindings;
  readonly credential_refs: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly created_by: string;
  readonly created_at: string;
}

export interface ScriptSummary {
  readonly script_id: string;
  readonly name: string;
  readonly kind: ScriptKind | string;
  readonly current_version: number;
  readonly sha256: string | null;
  readonly size_bytes: number;
  readonly secret_findings: ScriptSecretFindings;
  readonly enabled: boolean;
  readonly schedule: string | null;
  readonly next_five_fires: readonly string[];
  readonly timeout_s: number;
  readonly egress: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly credential_refs: readonly string[];
  readonly notify: ScriptNotifyMode | string;
  /** V266: the run-end mail only for a run that did not succeed (with notify smtp or both). */
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as: string;
  readonly created_by_actor_fingerprint: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly warnings: readonly string[];
  /** Outcome token of the latest FINISHED run (SUCCESS, FAILURE, TIMED_OUT, ...); null when the script never finished a run. */
  readonly last_run_outcome?: string | null;
  /** Finish time (ISO-8601) of that run; null together with `last_run_outcome`. */
  readonly last_run_at?: string | null;
  readonly versions?: readonly ScriptVersionSummary[];
  readonly can_write?: boolean;
  readonly can_run?: boolean;
  readonly can_read_output?: boolean;
  readonly runner_available?: boolean;
  readonly run_as_options?: readonly string[];
  readonly schedule_zone?: string;
}

export interface ScriptListResponse {
  readonly scripts: readonly ScriptSummary[];
  readonly masked: boolean;
  readonly can_write?: boolean;
  readonly can_run?: boolean;
  readonly can_read_output?: boolean;
  readonly runner_available?: boolean;
  readonly run_as_options?: readonly string[];
  readonly schedule_zone?: string;
}

export interface ScriptRunSummary {
  readonly job_id: string;
  readonly run_id: string;
  readonly script_id: string;
  readonly version: number;
  readonly state: string;
  readonly outcome: string | null;
  readonly trigger_kind: string;
  readonly scheduled_slot: string | null;
  readonly run_as: string;
  readonly requested_by: string;
  readonly requested_at: string;
  readonly started_at: string | null;
  readonly finished_at: string | null;
  readonly duration_ms: number | null;
  readonly exit_code: number | null;
  readonly stdout_bytes: number;
  readonly stderr_bytes: number;
  readonly stdout_truncated: boolean;
  readonly stderr_truncated: boolean;
  readonly has_output: boolean;
  readonly output_sha256: string | null;
  readonly output_size_bytes: number | null;
  readonly output_tail: string | null;
  /** True once the run finished more than 30 days ago: no output or tail is served for it (PO 2026-11-30). */
  readonly output_expired?: boolean;
  readonly egress: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly credential_refs_used: readonly string[];
  readonly failure_reason: string | null;
  /** V266: the run-end notification outcome; null until the notification forwarder records it. */
  readonly notification?: ScriptRunNotification | null;
}

export type ScriptRunNotificationState = "SENT" | "FAILED" | "SKIPPED" | "NOT_REQUESTED";

export interface ScriptRunNotification {
  readonly syslog: ScriptRunNotificationState | string;
  readonly syslog_code: string | null;
  readonly smtp: ScriptRunNotificationState | string;
  readonly smtp_code: string | null;
  readonly notified_at: string;
}

export interface ScriptRunListResponse {
  readonly script_id: string;
  readonly runs: readonly ScriptRunSummary[];
  readonly masked: boolean;
}

export interface CreateScriptInput {
  readonly name?: string;
  readonly file_name?: string;
  readonly kind?: string;
  readonly body?: string;
  readonly content_base64?: string;
  readonly schedule?: string;
  readonly enabled?: boolean;
  readonly timeout_s?: number;
  readonly egress?: readonly string[];
  readonly credential_refs?: readonly string[];
  readonly notify?: ScriptNotifyMode;
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as?: string;
}

export interface NewScriptVersionInput {
  readonly file_name?: string;
  readonly kind?: string;
  readonly body?: string;
  readonly content_base64?: string;
  readonly credential_refs?: readonly string[];
}

export interface PatchScriptSettingsInput {
  readonly schedule?: string;
  readonly clear_schedule?: boolean;
  readonly enabled?: boolean;
  readonly timeout_s?: number;
  readonly egress?: readonly string[];
  readonly credential_refs?: readonly string[];
  readonly notify?: ScriptNotifyMode;
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as?: string;
}

export async function listScripts(): Promise<ScriptListResponse> {
  const raw = await call<{
    scripts?: readonly ScriptSummary[];
    masked?: boolean;
    can_write?: boolean;
    can_run?: boolean;
    can_read_output?: boolean;
    runner_available?: boolean;
    run_as_options?: readonly string[];
    schedule_zone?: string;
  }>("/api/v2/scripts", "GET");
  return {
    scripts: raw.scripts ?? [],
    masked: lastResponseMasked || raw.masked === true,
    can_write: raw.can_write,
    can_run: raw.can_run,
    can_read_output: raw.can_read_output,
    runner_available: raw.runner_available,
    run_as_options: raw.run_as_options,
    schedule_zone: raw.schedule_zone,
  };
}

export function getScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}`, "GET");
}

export function createScript(input: CreateScriptInput): Promise<ScriptSummary> {
  return call("/api/v2/scripts", "POST", input);
}

export function addScriptVersion(scriptId: string, input: NewScriptVersionInput): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/versions`, "POST", input);
}

export function updateScriptSettings(scriptId: string, input: PatchScriptSettingsInput): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}`, "PATCH", input);
}

export function enableScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/enable`, "POST", {});
}

export function disableScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/disable`, "POST", {});
}

export function runScriptNow(scriptId: string): Promise<ScriptRunSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/run`, "POST", {});
}

export async function listScriptRuns(scriptId: string): Promise<ScriptRunListResponse> {
  const raw = await call<{ script_id?: string; runs?: readonly ScriptRunSummary[] }>(
    `/api/v2/scripts/${encodeURIComponent(scriptId)}/runs`,
    "GET",
  );
  return {
    script_id: raw.script_id ?? scriptId,
    runs: raw.runs ?? [],
    masked: lastResponseMasked,
  };
}

export function getScriptRun(runId: string): Promise<ScriptRunSummary> {
  return call(`/api/v2/scripts/runs/${encodeURIComponent(runId)}`, "GET");
}

/**
 * Operator+ audited output download ({@code GET /api/v2/scripts/runs/{runId}/output}, {@code SCRIPT_EXECUTION_CONTRACT.md}
 * Amendment 2026-11-18 (b) item 11): records one audit row server-side before returning the masked UTF-8 capture.
 */
export async function downloadScriptRunOutput(runId: string): Promise<string> {
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(
    `/api/v2/scripts/runs/${encodeURIComponent(runId)}/output`,
    { credentials: "include" },
    60_000,
  );
  if (epoch === maskingEpoch) noteMasking(response);
  if (!response.ok) {
    const error: ApiError = { status: response.status, body: await response.json().catch(() => ({})) };
    throw error;
  }
  return withTimeout(response.text(), 60_000);
}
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

/**
 * The FortiGate failover execution switch (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2): ON, OFF, or UNKNOWN when the
 * server could not read it (never shown as off). `canChange`: this session is a security_admin outside the masked view.
 */
export interface FgtExecutionSwitch { state: "ON" | "OFF" | "UNKNOWN"; updatedAt: string | null; executionOffered: boolean; canChange?: boolean }
export const getFgtExecutionSwitch = () => call<FgtExecutionSwitch>("/api/v2/fgt-failover/execution-switch", "GET");
/** security_admin only; the reason (8 to 500 characters) is recorded in the audit log. */
export const setFgtExecutionSwitch = (enabled: boolean, reason: string) =>
  call<FgtExecutionSwitch>("/api/v2/fgt-failover/execution-switch", "POST", { enabled, reason });

/**
 * {@code GET /api/v2/scripts/schedule-preview?schedule=...} (SCRIPT_EXECUTION_CONTRACT.md section 3.6): the next five fires
 * of a schedule, or the closed reason it is refused, from the parser the save path uses. Stores and runs nothing.
 */
export interface ScriptSchedulePreview {
  readonly valid: boolean;
  readonly next_five_fires?: readonly string[];
  readonly timezone?: string;
  readonly reason?: string;
  readonly detail?: string;
  readonly message?: string;
}
export const previewScriptSchedule = (schedule: string) =>
  call<ScriptSchedulePreview>(`/api/v2/scripts/schedule-preview?schedule=${encodeURIComponent(schedule)}`, "GET");
