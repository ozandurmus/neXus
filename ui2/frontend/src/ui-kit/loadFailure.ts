/**
 * The reason line of a failed read: what the server answered, never the raw body. A refusal (403) is handled
 * by `isRestricted`; this covers everything else so the error card can say why and offer Retry.
 */
export function loadFailureReason(error: unknown): string {
  const status = (error as { status?: unknown } | null)?.status;
  if (typeof status === "number" && status >= 500) return `The server answered with an error (HTTP ${status}).`;
  if (typeof status === "number" && status === 404) return "The server has no data for this view yet (HTTP 404).";
  if (typeof status === "number" && status >= 400) return `The server refused the request (HTTP ${status}).`;
  return "The server did not answer. Check the connection and retry.";
}
