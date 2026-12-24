import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTable, RuleMetrics, usageWords } from "../src/product-modules/policy/PolicyRuleViewer";
import { queueHitFacts } from "../src/product-modules/policy/policyInsightQueueColumns";
import { zeroHitSentence } from "../src/product-modules/policy/policyZeroHitWords";
import type { PolicyMetadata, PolicyRule, PolicySection } from "../src/auth/adminApi";

// 22:30 UTC on 15 June is already 16 June in the display zone, as the server prints it.
const OLDEST = "2026-06-15T22:30:00Z";
const DATED = "The manager reports zero hits and no last-hit date. The oldest hit in this policy's counters is 2026-06-16; use before that date is not visible here.";
const UNDATED = "The manager reports zero hits and no last-hit date. Since when the counters count is not known.";
const now = new Date("2026-10-19T12:00:00Z");
const counts = { hits: 0, firstHit: null, lastHit: null, source: "mds" as const, collectedAt: "2026-10-19T00:00:00Z", firewalls: [] };
const empty = { refs: [], negated: false };
const base: PolicyRule = { id: "rule-1", uuid: "uuid-1", name: "OBJ-RULE-01", number: 1, enabled: true, source: empty, destination: empty, service: empty, application: empty,
  action: "Accept", log: "Log", comment: "", extras: {}, hitCounts: counts };
const used: PolicyRule = { ...base, id: "rule-2", number: 2, hitCounts: { ...counts, hits: 12, firstHit: OLDEST, lastHit: "2026-10-16T12:00:00Z" } };
const section: PolicySection = { id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: [base, used], total: 2 };
const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "domain-1", containerName: "DOM-TANGO-01",
  collectedAt: "2026-10-19T00:00:00Z", artefactRef: "a1", targets: [], oldestFirstHit: OLDEST };
const table = (meta: PolicyMetadata) => render(<ThemeProvider theme={m3Theme}><PolicyRuleTable sections={[section]} collapsed={new Set()} scrollTop={0} toggle={vi.fn()} objects={new Map()}
  metadata={meta} openObject={vi.fn()} selected={new Set()} onSelect={vi.fn()} now={now} /></ThemeProvider>);
const lastHitCell = (number: number) => screen.getByRole("row", { name: `Rule ${number}: OBJ-RULE-01` }).querySelector<HTMLElement>('[data-field="lastHit"]')!;

it("says in the rule list since when the counters count, and leaves a rule with hits as it was", () => {
  table(metadata);
  expect(lastHitCell(1)).toHaveTextContent("none since 2026-06-16");
  expect(lastHitCell(1).parentElement!.getAttribute("title")).toContain(DATED);
  expect(lastHitCell(2)).toHaveTextContent("last 3 d ago");
  expect(lastHitCell(2).parentElement!.getAttribute("title")).not.toContain("zero hits");
  expect(document.body.textContent).not.toMatch(/never used|unused since/i);
});

it("keeps today's words and adds that the start is not known when no rule of the policy has a first hit", () => {
  table({ ...metadata, oldestFirstHit: undefined });
  expect(lastHitCell(1)).toHaveTextContent("no last-hit date returned · since when the counters count is not known");
  expect(lastHitCell(1).parentElement!.getAttribute("title")).toContain(UNDATED);
});

it("says the sentence in the open rule's usage card", () => {
  render(<ThemeProvider theme={m3Theme}><RuleMetrics rule={base} now={now} vendor="CP" oldestFirstHit={OLDEST} /></ThemeProvider>);
  const card = document.querySelector<HTMLElement>('[data-usage-state="never"]')!;
  expect(card).toHaveTextContent("none since 2026-06-16");
  expect(card).toHaveTextContent(DATED);
});

it("words a zero-hit counter from one function, in the usage words and in a queue row", () => {
  expect(zeroHitSentence(OLDEST)).toBe(DATED);
  expect(zeroHitSentence(undefined)).toBe(UNDATED);
  expect(usageWords({ hitCounts: counts }, now, 90, "CP", OLDEST).detail).toContain(DATED);
  expect(usageWords({ hitCounts: used.hitCounts }, now, 90, "CP", OLDEST)).toEqual(usageWords({ hitCounts: used.hitCounts }, now, 90, "CP"));
  expect(queueHitFacts({ hits: 0, lastHit: null }, OLDEST)).toMatchObject({ lastHit: "none since 2026-06-16", zeroHit: DATED });
  expect(queueHitFacts({ hits: 57, lastHit: "2026-10-16T12:00:00Z" }, OLDEST).zeroHit).toBeNull();
  expect(queueHitFacts({ hits: null, lastHit: null }, OLDEST)).toMatchObject({ lastHit: "no counter returned", zeroHit: null });
});
