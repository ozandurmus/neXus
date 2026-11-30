/**
 * Plain words for the unit failure codes of a policy collection (the closed allowlist of `PolicyPrivacy.failureCode`).
 * Each sentence states only what the code itself says, read from where the collector produces it; a code whose meaning
 * the code does not define reads NO_DESCRIPTION (UNKNOWN / fail-closed law), never a guessed cause. `retry` is set only
 * where the producing code treats the condition as temporary.
 */
export interface FailureWords { sentence: string; retry?: string }

export const NO_DESCRIPTION = "No description is recorded for this code.";
/** The default when the job carries no itemised unit failure (the code the API itself falls back to). */
export const NOT_ITEMISED = "The unit failure was not itemised.";

const TIME_LIMIT_RETRY = "A later collection may succeed.";
const FIXED: Readonly<Record<string, FailureWords>> = {
  COLLECTION_FAILED: { sentence: NOT_ITEMISED },
  COLLECTION_PENDING: { sentence: "The unit's collection was still pending when the job ended." },
  THROTTLED: {
    sentence: "The automatic six-hour collection allowance for this domain was already used, so the unit was not read this time.",
    retry: "Temporary: the allowance renews six hours after the last attempt.",
  },
  TIMEOUT: { sentence: "A read reached its time limit.", retry: TIME_LIMIT_RETRY },
  STREAMING_TIMEOUT: { sentence: "A streaming read reached its time limit.", retry: TIME_LIMIT_RETRY },
  TimedOut: { sentence: "A read timed out.", retry: TIME_LIMIT_RETRY },
  JOB_DEADLINE: { sentence: "The time limit of the collection job was reached before this unit was read." },
  LEASE_LOST: { sentence: "The collection job lost its lease." },
  INTERRUPTED: { sentence: "The read was interrupted." },
  API_SESSION_PRESSURE: { sentence: "The management API answered with a session, lock or too-many-requests error." },
  SIZE_LIMIT: { sentence: "A reply was larger than the size limit." },
  POLICY_GATE_UNAVAILABLE: { sentence: "A command the collection needs is not enabled in the gate registry." },
  PANORAMA_TARGET_NOT_FOUND: { sentence: "The source is not a Palo Alto source with a management address." },
  PANORAMA_COLLECTOR_NOT_WIRED: { sentence: "The Palo Alto collector is not wired in this deployment." },
  POLICY_REQUEST_NOT_FOUND: { sentence: "The collection request was not found." },
  DISCOVERY_RUN_NOT_FOUND: { sentence: "The discovery run of the source was not found." },
  POLICY_SOURCE_NOT_ELIGIBLE: { sentence: "The source is not eligible for policy collection." },
  CREDENTIAL_UNRESOLVABLE: { sentence: "The stored credential could not be resolved." },
  CREDENTIAL_UNUSABLE: { sentence: "The credential is missing or has no user name or password." },
  TRANSPORT_NOT_REGISTERED: { sentence: "No transport adapter is registered for this connection." },
  TLS_TARGET_UNRESOLVABLE: { sentence: "The TLS target or its trust could not be resolved." },
  TRANSPORT_FAILED: { sentence: "The transport failed; no further detail is recorded." },
  ChannelFailed: { sentence: "The command channel failed." },
  HostKeyRejected: { sentence: "The device host key was rejected." },
  AuthenticationFailed: { sentence: "Authentication was refused." },
  XML_PARSE_OR_SIZE_FAILED: { sentence: "The XML reply could not be parsed or exceeded the size limit." },
  API_RESPONSE_ERROR: { sentence: "The management API answered with an error." },
  INVALID_OR_INCOMPLETE_RESPONSE: { sentence: "The reply was invalid or incomplete." },
  VENDOR_NAME_NOT_UNIQUE: { sentence: "The vendor reported a name that is not unique." },
  // Recorded by the ASA / FortiGate mappers on a stored snapshot; the configuration itself was read. Lookup, hygiene and
  // Trace answer UNKNOWN for a snapshot that carries any failure. None of these is temporary: a re-collection of an
  // unchanged configuration reads the same, so no retry hint.
  FGT_CONFIG_UNBALANCED: {
    sentence: "The configuration was read, but its block structure is damaged (a stray next or end, an unclosed quote, or a block left open), so the policy list cannot be proven complete and the implicit deny is not a fact. Lookups, hygiene and Trace answer UNKNOWN for this snapshot.",
  },
  FGT_DEFAULTS_UNPROVEN: {
    sentence: "The configuration was read, but the defaults of this FortiOS minor version are not proven, so a setting the configuration omits is UNKNOWN for the rules and objects that depend on it.",
  },
  FGT_UNSUPPORTED_MODE: {
    sentence: "The configuration was read, but the VDOM is in transparent mode or NGFW policy-based mode, which is not evaluated, so no rules are recorded and its policy is UNKNOWN.",
  },
  ASA_UNSUPPORTED_MODE: {
    sentence: "The configuration was read, but the device is in transparent mode or multiple-context mode, which is not evaluated, so no rules are recorded and its policy is UNKNOWN.",
  },
  ASA_NAT_SECTION2_ORDER_UNPROVEN: {
    sentence: "The configuration was read, but two section 2 object NAT rules cannot be ordered by the documented keys, so the NAT order is kept as configured and NAT answers are UNKNOWN.",
  },
};

/** The fixed-token failures the ASA / FortiGate mappers record on a snapshot (their reason is the bare token). */
export const MAPPER_FAILURE_TOKENS: readonly string[] = ["FGT_CONFIG_UNBALANCED", "FGT_DEFAULTS_UNPROVEN", "FGT_UNSUPPORTED_MODE",
  "ASA_UNSUPPORTED_MODE", "ASA_NAT_SECTION2_ORDER_UNPROVEN"];
export const isMapperFailure = (reason: string) => MAPPER_FAILURE_TOKENS.includes(reason);

/** The words for one code; a pattern code keeps its number (or error type) in the sentence. */
export function failureWords(code: string): FailureWords {
  const fixed = Object.prototype.hasOwnProperty.call(FIXED, code) ? FIXED[code] : undefined;
  if (fixed) return fixed;
  const http = /^HTTP_([0-9]{3})$/.exec(code);
  if (http) return { sentence: `The management API answered HTTP ${http[1]}.` };
  const api = /^API_ERROR_([0-9]{1,6})$/.exec(code);
  if (api) return { sentence: `The management API returned error code ${api[1]}.` };
  const exit = /^EXIT_([0-9]+)$/.exec(code);
  if (exit) return { sentence: `The command exited with status ${exit[1]}.` };
  const failed = /^FAILED_([A-Za-z]+)$/.exec(code);
  if (failed) return { sentence: `An unexpected error of type ${failed[1]} ended the read.` };
  return { sentence: NO_DESCRIPTION };
}

/** Sentence plus the retry hint when the code says the condition is temporary. */
export function failureText(code: string): string {
  const { sentence, retry } = failureWords(code);
  return retry ? `${sentence} ${retry}` : sentence;
}

/** One line per distinct code, most frequent first (ties by code), at most `cap` lines plus a count of the rest. */
export function failureLines(codes: readonly string[], cap = 8): { lines: { code: string; count: number; text: string }[]; more: number } {
  const counts = new Map<string, number>();
  codes.forEach(code => counts.set(code, (counts.get(code) ?? 0) + 1));
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return {
    lines: sorted.slice(0, cap).map(([code, count]) => ({ code, count, text: failureText(code) })),
    more: Math.max(0, sorted.length - cap),
  };
}

/** The short cause of a failed collection, from its reason text (unchanged wording of the headline sentence). */
export function failureProblem(reason: string): string {
  return /TIMEOUT|TimedOut|JOB_DEADLINE/.test(reason) ? "the time limit was reached"
    : /HTTP_403|AuthenticationFailed|HostKeyRejected/.test(reason) ? "access was refused"
    : /PARSE|INVALID|RESPONSE|XML/.test(reason) ? "the reply was incomplete" : "the source did not answer";
}
