import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import type { CpFailoverSummary, HaPairViewFacts } from "../src/auth/adminApi";
import { HaPairLine } from "../src/product-modules/operations/HaPairLine";

afterEach(cleanup);

const at = "2026-11-30T10:15:00Z";
const view = (extra: Partial<HaPairViewFacts> = {}): HaPairViewFacts => ({
  vendor: "cisco_asa", state: "HEALTHY", reason: null, sync: "UNKNOWN", syncReason: "NOT_COLLECTED", syncObservedAt: null, syncBasis: null,
  members: [{ device_id: "m1", role: "active" }, { device_id: "m2", role: "standby" }], ...extra,
});
const row = (v: HaPairViewFacts) => ({
  unitId: "CLS-ROMEO-01", clusterId: "CLS-ROMEO-01", cluster_member_ref: "CLS-ROMEO-01", masked: false, haView: v,
  members: [{ device_id: "m1", hostname: "FW-TANGO-04" }, { device_id: "m2", hostname: "FW-JULIET-06" }],
}) as unknown as CpFailoverSummary;
const sync = (c: HTMLElement) => c.querySelector("[data-ha-sync]") as HTMLElement;

it("an in-sync ASA pair says in sync, as of the run, on both members' own state", () => {
  const { container } = render(<HaPairLine row={row(view({ sync: "IN_SYNC", syncReason: null, syncObservedAt: at, syncBasis: "BOTH_MEMBERS" }))} />);
  const s = sync(container);
  expect(s.getAttribute("data-ha-sync")).toBe("IN_SYNC");
  expect(s.textContent).toContain("Configuration sync: in sync");
  expect(s.textContent).toContain("as of");
  expect(s.textContent).toContain("both members' own state");
  expect(s.querySelector("time")?.getAttribute("datetime")).toBe(at);
  expect(s.textContent).not.toMatch(/healthy|ok/i);
});

it("a FortiGate not-in-sync line says NOT in sync with the reason and the primary's report", () => {
  const { container } = render(<HaPairLine row={row(view({ vendor: "fortinet", sync: "NOT_IN_SYNC", syncReason: "CHECKSUM_DIFFERS", syncObservedAt: at, syncBasis: "PRIMARY_REPORT" }))} />);
  const s = sync(container);
  expect(s.getAttribute("data-ha-sync")).toBe("NOT_IN_SYNC");
  expect(s.textContent).toContain("Configuration sync: NOT in sync");
  expect(s.textContent).toContain("as of");
  expect(s.textContent).toContain("the configuration checksums differ");
  expect(s.textContent).toContain("as the primary reports");
  expect(s.textContent).not.toContain("both members");
});

it("unknown reasons print sentences, and an unrecognised code prints as itself", () => {
  const cases: Array<[string, string]> = [["NO_READINESS_EVIDENCE", "no readiness run has read it yet"],
    ["NOT_COLLECTED", "not collected for this pair"], ["CONFIGURATION_STATE_MISSING", "a member's configuration state was not read"],
    ["SOMETHING_NEW", "SOMETHING_NEW"]];
  for (const [code, words] of cases) {
    const { container, unmount } = render(<HaPairLine row={row(view({ sync: "UNKNOWN", syncReason: code }))} />);
    const s = sync(container);
    expect(s.getAttribute("data-ha-sync")).toBe("UNKNOWN");
    expect(s.textContent).toContain("Configuration sync: unknown");
    expect(s.textContent).toContain(words);
    expect(s.textContent).not.toContain("as of");
    unmount();
  }
});

it("pair state and sync are independent: HEALTHY with NOT_IN_SYNC renders both, DEGRADED with IN_SYNC renders both", () => {
  const a = render(<HaPairLine row={row(view({ state: "HEALTHY", sync: "NOT_IN_SYNC", syncReason: "SYNC_NOT_DONE", syncObservedAt: at, syncBasis: "BOTH_MEMBERS" }))} />);
  expect(a.container.textContent).toContain("Pair healthy");
  expect(sync(a.container).getAttribute("data-ha-sync")).toBe("NOT_IN_SYNC");
  a.unmount();
  const b = render(<HaPairLine row={row(view({ state: "DEGRADED", reason: "MEMBER_FAILED", sync: "IN_SYNC", syncReason: null, syncObservedAt: at, syncBasis: "BOTH_MEMBERS" }))} />);
  expect(b.container.textContent).toContain("Pair degraded");
  expect(sync(b.container).getAttribute("data-ha-sync")).toBe("IN_SYNC");
});

it("keeps the pair and member attributes and the member names", () => {
  const { container } = render(<HaPairLine row={row(view())} />);
  expect(container.querySelector("[data-ha-pair='cisco_asa']")).not.toBeNull();
  expect(container.querySelectorAll("[data-ha-member]").length).toBe(2);
  expect(container.textContent).toContain("FW-TANGO-04: Active");
});
