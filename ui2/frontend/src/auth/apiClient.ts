/**
 * The shared request path of every API client: the CSRF token, the shared read cache, the masking notice
 * (`X-Nexus-Masked`), timeouts, the business-hours confirmation and `ApiError` on refusal. Split out of adminApi.ts
 * unchanged (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3); its mutable state lives here only, so every
 * module's `api.ts` reads it through these exports. adminApi.ts re-exports the names it always exported.
 */
export interface ApiError {
  readonly status: number;
  readonly body: Record<string, unknown>;
}

interface SharedCacheEntry<T> {
  value?: T;
  hasValue: boolean;
  expiresAt: number;
  inFlight?: Promise<T>;
  fetchRef: typeof fetch | undefined;
}

const sharedCache = new Map<string, SharedCacheEntry<unknown>>();

export function readSharedCache<T>(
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

export function invalidateNotificationsCache(): void {
  sharedCache.delete("notifications");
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

export function invalidateDevicesAfter<T>(work: Promise<T>): Promise<T> {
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

export async function csrfToken(): Promise<string | undefined> {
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

export function withTimeout<T>(work: Promise<T>, timeoutMs: number, onTimeout?: () => void): Promise<T> {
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

export function fetchWithTimeout(input: RequestInfo | URL, init: RequestInit, timeoutMs: number): Promise<Response> {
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

/**
 * The server marks a masked (aiview) response with `X-Nexus-Masked: true`; the shell shows the mask chip on every
 * screen from that header alone -- the browser never infers masking from a role token.
 */
export let maskingEpoch = 0;

let maskedSeen = false;

export let lastResponseMasked = false;

export function responsesAreMasked(): boolean {
  return maskedSeen;
}

export function noteMasking(response: Response) {
  lastResponseMasked = response.headers?.get?.("X-Nexus-Masked") === "true";
  if (!maskedSeen && lastResponseMasked) {
    maskedSeen = true;
    if (typeof window !== "undefined") window.dispatchEvent(new Event("nx-masked"));
  }
}

/** Like {@link call}, but for a {@code text/plain} response (the Check Point sanitized configuration view) -- never JSON-parsed. */
export async function callText(path: string): Promise<string> {
  const response = await fetchWithTimeout(path, { method: "GET", credentials: "include" }, 20_000);
  const text = await response.text();
  if (!response.ok) {
    const error: ApiError = { status: response.status, body: { error: text || "NOT_FOUND" } };
    throw error;
  }
  return text;
}
