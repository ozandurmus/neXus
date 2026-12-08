import { render, screen, within } from "@testing-library/react";
import { expect, it } from "vitest";
import { CollectionDetails } from "../src/product-modules/policy/PolicyScreen";
import { failureWords, failureLines, NO_DESCRIPTION } from "../src/product-modules/policy/policyCollectionFailureWords";
import type { PolicyCollectionStatus } from "../src/auth/adminApi";

// The closed allowlist of PolicyPrivacy.failureCode, pinned literally (pattern codes with sample numbers).
const ALLOWLIST = ["HTTP_503", "API_ERROR_16", "EXIT_2", "FAILED_IllegalStateException", "THROTTLED", "TIMEOUT", "STREAMING_TIMEOUT",
  "API_SESSION_PRESSURE", "SIZE_LIMIT", "JOB_DEADLINE", "LEASE_LOST", "POLICY_GATE_UNAVAILABLE", "PANORAMA_TARGET_NOT_FOUND",
  "PANORAMA_COLLECTOR_NOT_WIRED", "POLICY_REQUEST_NOT_FOUND", "DISCOVERY_RUN_NOT_FOUND", "POLICY_SOURCE_NOT_ELIGIBLE",
  "CREDENTIAL_UNRESOLVABLE", "CREDENTIAL_UNUSABLE", "TRANSPORT_NOT_REGISTERED", "TLS_TARGET_UNRESOLVABLE", "TRANSPORT_FAILED",
  "INTERRUPTED", "XML_PARSE_OR_SIZE_FAILED", "API_RESPONSE_ERROR", "INVALID_OR_INCOMPLETE_RESPONSE", "VENDOR_NAME_NOT_UNIQUE",
  "ChannelFailed", "TimedOut", "HostKeyRejected", "AuthenticationFailed", "COLLECTION_FAILED", "COLLECTION_PENDING",
  "INLINE_LAYER_NAME_MISSING"];
// No producer of these codes defines a meaning; they must say so rather than invent one.
const UNDEFINED_MEANING = ["INLINE_LAYER_NAME_MISSING"];

const job = (unitFailureCodes?: string[]): PolicyCollectionStatus => ({ jobId: "job-1", state: "COMPLETED", outcome: "PARTIAL", reason: "", step: 1, total: 1, gapUnits: unitFailureCodes?.length ?? 0, unitFailureCodes });
const mount = (j: PolicyCollectionStatus) => render(<CollectionDetails job={j} partial allowed={false} domainName={id => id} />);

it("has a non-empty sentence for every allowlisted code", () => {
  for (const code of ALLOWLIST) {
    const { sentence } = failureWords(code);
    expect(sentence.length, code).toBeGreaterThan(0);
    if (!UNDEFINED_MEANING.includes(code)) expect(sentence, code).not.toBe(NO_DESCRIPTION);
  }
  UNDEFINED_MEANING.forEach(code => expect(failureWords(code).sentence).toBe(NO_DESCRIPTION));
});

it("words the five mapper snapshot failures without a retry hint", () => {
  for (const code of ["FGT_CONFIG_UNBALANCED", "FGT_DEFAULTS_UNPROVEN", "FGT_UNSUPPORTED_MODE", "ASA_UNSUPPORTED_MODE", "ASA_NAT_SECTION2_ORDER_UNPROVEN"]) {
    const { sentence, retry } = failureWords(code);
    expect(sentence, code).not.toBe(NO_DESCRIPTION);
    expect(sentence, code).toContain("UNKNOWN");
    expect(retry, code).toBeUndefined();
  }
  expect(failureWords("FGT_CONFIG_UNBALANCEDX").sentence).toBe(NO_DESCRIPTION);
});

it("sets a retry hint only for the temporary codes", () => {
  const withRetry = ALLOWLIST.filter(code => failureWords(code).retry !== undefined).sort();
  expect(withRetry).toEqual(["STREAMING_TIMEOUT", "THROTTLED", "TIMEOUT", "TimedOut"]);
});

it("keeps the number or type of a pattern code in the sentence", () => {
  expect(failureWords("HTTP_503").sentence).toContain("503");
  expect(failureWords("HTTP_404").sentence).toContain("404");
  expect(failureWords("API_ERROR_16").sentence).toContain("16");
  expect(failureWords("EXIT_127").sentence).toContain("127");
  expect(failureWords("FAILED_IllegalStateException").sentence).toContain("IllegalStateException");
});

it("says plainly when a code has no recorded meaning", () => {
  expect(failureWords("SOMETHING_NEW")).toEqual({ sentence: NO_DESCRIPTION });
  expect(failureWords("constructor").sentence).toBe(NO_DESCRIPTION);
  mount(job(["SOMETHING_NEW"]));
  expect(screen.getByText(`1 unit: ${NO_DESCRIPTION} (SOMETHING_NEW)`)).toBeInTheDocument();
});

it("lists one line per distinct code, most frequent first, with the code visible", () => {
  mount(job(["THROTTLED", "THROTTLED", "HTTP_503"]));
  const items = within(screen.getByRole("list", { name: "Unit failures" })).getAllByRole("listitem");
  expect(items).toHaveLength(2);
  expect(items[0]).toHaveTextContent(/^2 units: .*six-hour.* \(THROTTLED\)$/);
  expect(items[1]).toHaveTextContent("1 unit: The management API answered HTTP 503. (HTTP_503)");
  expect(screen.queryByText(/Unit failure codes/)).toBeNull();
});

it("caps the list at 8 lines and counts the rest", () => {
  const codes = Array.from({ length: 11 }, (_, i) => `HTTP_${500 + i}`);
  expect(failureLines(codes)).toMatchObject({ more: 3 });
  mount(job(codes));
  const items = within(screen.getByRole("list", { name: "Unit failures" })).getAllByRole("listitem");
  expect(items).toHaveLength(9);
  expect(screen.getByText("+3 more codes")).toBeInTheDocument();
});

it("does not list VENDOR_NAME_NOT_UNIQUE as a failure", () => {
  mount(job(["VENDOR_NAME_NOT_UNIQUE", "TIMEOUT"]));
  const items = within(screen.getByRole("list", { name: "Unit failures" })).getAllByRole("listitem");
  expect(items).toHaveLength(1);
  expect(screen.queryByText(/VENDOR_NAME_NOT_UNIQUE/)).toBeNull();
});

it("says the failure was not itemised when a partial job carries no codes", () => {
  mount(job([]));
  expect(screen.getByText("The unit failure was not itemised.")).toBeInTheDocument();
  expect(screen.queryByRole("list", { name: "Unit failures" })).toBeNull();
});
