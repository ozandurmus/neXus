/**
 * The policy bulkhead answers `503 {"error":"POLICY_BUSY"}` (Retry-After: 5) when every analysis slot is taken. It is a
 * wait, never bad input, a rejected upload or a broken snapshot: every Policy tab says so in the same words.
 */
export const POLICY_BUSY_MESSAGE = "Policy analysis is busy; retry in a few seconds.";
export function isPolicyBusy(error: unknown): boolean {
  const failure = error as { status?: unknown; body?: { error?: unknown } } | null;
  return failure?.body?.error === "POLICY_BUSY";
}
