import { moduleEntryHref } from "../contracts/links";
import {
  isActiveBusinessModuleId,
  parseEntitledModules,
  type ActiveBusinessModuleId,
} from "../contracts/modules";
import { readPreference, removePreference, writePreference } from "../ui-kit/preference";

/**
 * Sign-in entry and last-used module persistence (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.1, Council D5):
 *
 * - First sign-in (no persisted last-used module): land on Home (`shell`).
 * - Subsequent sign-ins: land directly in the last-used module, provided it is still present in the session's
 *   server-computed `entitled_modules`. If the stored module is no longer entitled (e.g. after a role change),
 *   fall back fail-closed to Home and clear the stale preference.
 * - Explicit URL / bookmark / deep link: always takes precedence over last-used landing.
 *
 * Stores only the closed enum value (`inventory | policy | operations | recovery`), never usernames or identifiers.
 */
export const LAST_USED_MODULE_KEY = "nx.module.last";

export function readLastUsedModule(): ActiveBusinessModuleId | null {
  const raw = readPreference(LAST_USED_MODULE_KEY);
  return isActiveBusinessModuleId(raw) ? raw : null;
}

export function writeLastUsedModule(moduleId: ActiveBusinessModuleId): void {
  writePreference(LAST_USED_MODULE_KEY, moduleId);
}

export function clearLastUsedModule(): void {
  removePreference(LAST_USED_MODULE_KEY);
}

/** True when the browser address explicitly names a destination, preview, job, or display mode rather than bare root `/`. */
export function isExplicitEntryUrl(pathname: string, search: string): boolean {
  const cleanPath = pathname.trim();
  if (cleanPath !== "" && cleanPath !== "/") return true;
  const params = new URLSearchParams(search);
  return (
    params.has("screen") ||
    params.has("preview") ||
    params.has("job") ||
    params.has("wall")
  );
}

export interface EntryLandingResolution {
  readonly targetModule: ActiveBusinessModuleId | null;
  readonly redirectHref: string | null;
  readonly clearedStalePreference: boolean;
}

/**
 * Resolves bare-root sign-in landing against the session's server-computed `entitled_modules`.
 * When `entitledModules` is `undefined` (standalone shell tests or previews outside `AuthGate`), no redirect occurs.
 */
export function resolveSignInEntry(
  pathname: string,
  search: string,
  entitledModules: readonly string[] | undefined,
): EntryLandingResolution {
  if (isExplicitEntryUrl(pathname, search) || entitledModules === undefined) {
    return { targetModule: null, redirectHref: null, clearedStalePreference: false };
  }
  const raw = readPreference(LAST_USED_MODULE_KEY);
  if (raw === null) {
    return { targetModule: null, redirectHref: null, clearedStalePreference: false };
  }
  const entitled = parseEntitledModules(entitledModules);
  if (!isActiveBusinessModuleId(raw) || !entitled.includes(raw)) {
    clearLastUsedModule();
    return { targetModule: null, redirectHref: null, clearedStalePreference: true };
  }
  return {
    targetModule: raw,
    redirectHref: moduleEntryHref(raw),
    clearedStalePreference: false,
  };
}
