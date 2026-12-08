import { expect, it } from "vitest";
import { REVOKE_FALLBACK_WORDS, revokeRefusalWords } from "../src/product-modules/operations/failover/failoverRevokeWords";

it.each([
  ["ALREADY_USED", "The failover has already started, so the request can no longer be withdrawn."],
  ["ALREADY_REVOKED", "This request was already withdrawn."],
  ["NOT_FOUND", "This request no longer exists."],
])("%s reads in words", (reason, words) => {
  expect(revokeRefusalWords(reason)).toBe(words);
});

it.each([undefined, null, "", "REVOKED", "SOMETHING_NEW"])("no known reason (%s) keeps the old sentence", reason => {
  expect(revokeRefusalWords(reason)).toBe("The request was already withdrawn or used.");
  expect(REVOKE_FALLBACK_WORDS).toBe("The request was already withdrawn or used.");
});
