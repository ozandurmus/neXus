import { expect, it } from "vitest";
import { errorText } from "../src/product-modules/operations/failover/failoverShared";

it.each([
  ["SELF_APPROVAL", 403, "The person who asked cannot approve their own request; a second administrator must. (SELF_APPROVAL, HTTP 403)"],
  ["REQUEST_CHANGED", 409, "The approval request changed after you looked at it; read it again and use the new revision. (REQUEST_CHANGED, HTTP 409)"],
  ["WARNING_CONFIRMATION_REQUIRED", 422, "The failover warning must be confirmed; tick the confirmation and repeat. (WARNING_CONFIRMATION_REQUIRED, HTTP 422)"],
  ["FAILOVER_MUTATION_DISABLED", 409, "Failover writes are switched off on this server; nothing was sent. (FAILOVER_MUTATION_DISABLED, HTTP 409)"],
  ["SETTING_UNAVAILABLE", 503, "The setting could not be read or changed; nothing was changed. (SETTING_UNAVAILABLE, HTTP 503)"],
  ["SETTING_NOT_SUPPORTED", 422, "This setting exists for FortiGate only. (SETTING_NOT_SUPPORTED, HTTP 422)"],
  ["FGT_FAILOVER_EXECUTION_OFF", 409, "FortiGate failover execution is switched off; a security_admin turns it on with a reason. (FGT_FAILOVER_EXECUTION_OFF, HTTP 409)"],
])("a refused request %s reads in words with the code and status beside them", (code, status, text) => {
  expect(errorText({ status, body: { code } })).toBe(text);
  // The `error` field carries the same code on bodies without `code`.
  expect(errorText({ status, body: { error: code } })).toBe(text);
});

it("a refusal code without words keeps today's `CODE (HTTP n)` form, never a guessed sentence", () => {
  expect(errorText({ status: 409, body: { code: "SOME_NEW_REFUSAL" } })).toBe("SOME_NEW_REFUSAL (HTTP 409)");
  expect(errorText({ status: 500, body: {} })).toBe("Request failed (HTTP 500)");
});

it("the special cases and the VSX chassis words are unchanged", () => {
  expect(errorText({ status: 422, body: { code: "INVALID_WINDOW" } })).toBe("The approval window must last 30 to 120 minutes.");
  expect(errorText({ status: 409, body: { code: "VSX_CHASSIS_MODE_UNKNOWN" } })).toBe("VSX chassis mode not known: run the chassis pre-checks (VSX_CHASSIS_MODE_UNKNOWN (HTTP 409))");
});

it("a code with words and no HTTP status prints the code alone beside the words", () => {
  expect(errorText({ body: { code: "SELF_APPROVAL" } })).toBe("The person who asked cannot approve their own request; a second administrator must. (SELF_APPROVAL)");
});
