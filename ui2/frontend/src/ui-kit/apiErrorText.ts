interface ApiErrorLike {
  readonly status?: number;
  readonly body?: { readonly error?: unknown };
}

/**
 * Shared text for a failed API call: the server's `error` string when present,
 * otherwise a generic request-failed line that carries the HTTP status if known.
 */
export function describeApiError(err: unknown): string {
  const apiErr = err as ApiErrorLike;
  const serverError = typeof apiErr?.body?.error === "string" ? apiErr.body.error : undefined;
  if (serverError) return serverError;
  return `request failed${apiErr?.status ? ` (status ${apiErr.status})` : ""}`;
}
