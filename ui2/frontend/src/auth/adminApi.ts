/**
 * The API client of the whole console, as one import. Since module step 3 (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md
 * section 3.3) this file only re-exports: the shared request path from ./apiClient and each module's client from
 * src/modules/<module>/api.ts (owners in ui2/MODULE_MAP.yaml). Add a new call to its module's api.ts, not here; callers
 * may import from the module file directly.
 */
export {
  DEVICES_STALE_MS, SESSION_STATUS_STALE_MS, NOTIFICATIONS_STALE_MS, JOB_WINDOW_STALE_MS, SYSTEM_PODS_STALE_MS,
  invalidateDevicesCache, invalidateNotificationsCache, invalidateSessionStatusCache, resetSharedApiCache, isSamlLoginOffered, getSessionStatus,
  logoutSession, BUSINESS_HOURS_CONFIRM_REQUIRED, BUSINESS_HOURS_ACK_HEADER, BUSINESS_HOURS_DEFAULT_MESSAGE,
  setBusinessHoursConfirm, newBusinessHoursAckScope, call, apiCall, responsesAreMasked
} from "./apiClient";
export type { ApiError, BusinessHoursAckScope } from "./apiClient";
export * from "../modules/policy/api";
export * from "../modules/backup/api";
export * from "../modules/devices/api";
export * from "../modules/configuration/api";
export * from "../modules/compliance/api";
export * from "../modules/operations/api";
export * from "../modules/tools/api";
export * from "../modules/sanitizer/api";
export * from "../modules/reporting/api";
export * from "../modules/change/api";
export * from "../modules/platform-shared/api";
export * from "./lifecycleApi";
export * from "./packetAnalysisApi";
export * from "./adminApiPathAnalysis";
