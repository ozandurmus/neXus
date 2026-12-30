import { apiCall } from "./apiClient";

// ---- Read-only API accounts (`/api/v2/api-accounts`, `/api/v2/api-access`, V502; security_admin only, reading included).
// A key is in exactly one answer, the one that made it (create, rotate). The caller takes it out of the answer at once and
// never stores it; nothing here caches or logs an answer.

export type ApiNames = "MASKED" | "REAL";
/** The closed set of the server (V505). Empty on an account: it may read nothing. */
export type ApiFeature = "IPAM" | "FIREWALLS" | "OTHER_DEVICES" | "NETWORK_MAP" | "POLICY";
export type ApiKeyState = "LIVE" | "EXPIRED" | "REVOKED";

export interface ApiKeyView {
  readonly key_id: string;
  readonly state: ApiKeyState;
  readonly created_by: string | null;
  readonly created_at: string | null;
  readonly expires_at: string | null;
  readonly revoked_at: string | null;
}

export interface ApiAccountLimits {
  readonly requests_per_minute: number;
  readonly device_lists_per_minute: number;
  readonly parallel_requests: number;
}

export interface ApiAccountView {
  readonly account_id: string;
  readonly display_name: string;
  readonly purpose: string;
  readonly responsible_person: string;
  readonly names: ApiNames;
  readonly allowed_addresses: readonly string[];
  readonly features: readonly ApiFeature[];
  readonly limits: ApiAccountLimits;
  readonly enabled: boolean;
  readonly revision: number;
  readonly warnings: readonly { readonly code: string; readonly message: string; readonly network?: string }[];
  readonly keys: readonly ApiKeyView[];
  /** Not sent yet: use is recorded from the API port on. Absent reads as UNKNOWN, never as "never used". */
  readonly last_used_at?: string | null;
}

export interface ApiAccountsView {
  readonly access: { readonly enabled: boolean; readonly key_validity_days: number; readonly changed_by: string | null; readonly changed_at: string | null };
  readonly accounts: readonly ApiAccountView[];
}

export interface ApiAccountKeyAnswer extends ApiAccountsView {
  readonly account_id: string;
  readonly key_id: string;
  readonly key: string;
}

export interface ApiAccountEntry {
  readonly display_name: string;
  readonly purpose: string;
  readonly responsible_person: string;
  readonly names: ApiNames;
  readonly allowed_addresses: readonly string[];
  readonly features: readonly ApiFeature[];
  readonly requests_per_minute: number;
  readonly device_lists_per_minute: number;
  readonly parallel_requests: number;
  readonly reason: string;
}

const ACCOUNTS = "/api/v2/api-accounts";
const account = (id: string) => `${ACCOUNTS}/${encodeURIComponent(id)}`;

export const getApiAccounts = () => apiCall<ApiAccountsView>(ACCOUNTS, "GET");
export const createApiAccount = (entry: ApiAccountEntry) => apiCall<ApiAccountKeyAnswer>(ACCOUNTS, "POST", entry);
export const changeApiAccount = (id: string, entry: ApiAccountEntry, revision: number) =>
  apiCall<ApiAccountsView>(account(id), "PUT", { ...entry, revision });
export const switchApiAccount = (id: string, enabled: boolean, reason: string) =>
  apiCall<ApiAccountsView>(`${account(id)}/switch`, "POST", { enabled, reason });
export const rotateApiAccountKey = (id: string, reason: string) => apiCall<ApiAccountKeyAnswer>(`${account(id)}/keys`, "POST", { reason });
export const revokeApiAccount = (id: string, reason: string) => apiCall<ApiAccountsView>(`${account(id)}/revoke`, "POST", { reason });
export const revokeApiKey = (keyId: string, reason: string) =>
  apiCall<ApiAccountsView>(`/api/v2/api-account-keys/${encodeURIComponent(keyId)}/revoke`, "POST", { reason });
export const saveApiAccess = (enabled: boolean, keyValidityDays: number, reason: string) =>
  apiCall<ApiAccountsView>("/api/v2/api-access", "PUT", { enabled, key_validity_days: keyValidityDays, reason });
export const revokeAllApiKeys = (reason: string) => apiCall<ApiAccountsView & { readonly revoked_keys: number }>("/api/v2/api-access/revoke-all", "POST", { reason });
