/** What the operator reads when the server did not withdraw a failover request (the server answers `reason`; an older one does not). */
const WORDS: Readonly<Record<string, string>> = {
  ALREADY_USED: "The failover has already started, so the request can no longer be withdrawn.",
  ALREADY_REVOKED: "This request was already withdrawn.",
  NOT_FOUND: "This request no longer exists.",
};
/** An older server, or a reason this screen does not know, keeps the one sentence that covers all three. */
export const REVOKE_FALLBACK_WORDS = "The request was already withdrawn or used.";

export function revokeRefusalWords(reason: string | null | undefined): string {
  return (reason ? WORDS[reason] : undefined) ?? REVOKE_FALLBACK_WORDS;
}
