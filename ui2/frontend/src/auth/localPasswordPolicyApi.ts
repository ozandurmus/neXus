import { apiCall } from "./apiClient";

// ---- Local-account password policy (`GET/PUT /api/v2/config/local-password-policy`, V223; security_admin for both).
// `enabled` off means the original rules only; on, the other fields apply to the next password that is set or changed.
// The bounds come from the answer: the screen never hard-codes them.

export type LocalPasswordPolicyKey =
  | "enabled" | "min_length" | "require_upper" | "require_lower" | "require_digit" | "require_symbol" | "history_count" | "max_age_days";

export interface LocalPasswordPolicyBound {
  readonly type: "boolean" | "integer";
  readonly min?: number;
  readonly max?: number;
}

export interface LocalPasswordPolicyView {
  readonly enabled: boolean;
  readonly min_length: number;
  readonly require_upper: boolean;
  readonly require_lower: boolean;
  readonly require_digit: boolean;
  readonly require_symbol: boolean;
  readonly history_count: number;
  readonly max_age_days: number;
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write: boolean;
  readonly bounds: Readonly<Partial<Record<LocalPasswordPolicyKey, LocalPasswordPolicyBound>>>;
}

/** A save body: any subset of the eight setting keys; the server validates the whole body and writes nothing if one is invalid. */
export type LocalPasswordPolicyPatch = Partial<Pick<LocalPasswordPolicyView, LocalPasswordPolicyKey>>;

/** A refusal's body: `LOCAL_PASSWORD_POLICY_INVALID` / `_EMPTY` (400) or `_NOT_PERMITTED` (403). */
export interface LocalPasswordPolicyRefusal {
  readonly code?: string;
  readonly message?: string;
  readonly problems?: readonly string[];
}

export function getLocalPasswordPolicy(): Promise<LocalPasswordPolicyView> {
  return apiCall<LocalPasswordPolicyView>("/api/v2/config/local-password-policy", "GET");
}

export function saveLocalPasswordPolicy(patch: LocalPasswordPolicyPatch): Promise<LocalPasswordPolicyView> {
  return apiCall<LocalPasswordPolicyView>("/api/v2/config/local-password-policy", "PUT", patch);
}
