import { cleanup, render, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import type { PolicyInsight, StoredProposalDetail, StoredProposalItem } from "../src/auth/adminApi";
import { BasketDrawerPanel } from "../src/product-modules/policy/PolicyInsightDetail";
import { PolicySavedProposalsDrawer, PolicySavedProposalsList, type ProposalActionCallbacks } from "../src/product-modules/policy/PolicySavedProposals";
import { NAME_IDENTITY_LABEL, NAME_IDENTITY_TITLE, NameIdentityTag, basketKeyIsNameOnly } from "../src/product-modules/policy/PolicyNameIdentityTag";
import { formatStamp } from "../src/ui-kit/time";
import { buildBasketItem } from "../src/product-modules/policy/policyInsightActions";

/**
 * Policy Insights proposals, Part R 2.4.2 and next-phase design section 3: a rule identified by name only is tagged on the
 * saved-proposal screen and in the basket rows, and the ledger event list shows the report run (REPORT_GENERATED) with its own
 * time and actor. Synthetic pseudonyms only (RULE-ALPHA-*).
 */

const T0 = "2026-12-07T10:00:00Z";
const T_REPORT = "2026-12-08T12:30:00Z";
const ID = "11111111-1111-4111-8111-111111111111";
const CORRELATION = "55555555-5555-4555-8555-555555555555";
const NAME_KEY = 'name:["src-alpha", "LAYER-ALPHA", "RULE-ALPHA-044"]';
const UUID_KEY = "uuid:00000000-0000-4000-8000-000000000043";

function item(over: Partial<StoredProposalItem> & Pick<StoredProposalItem, "itemId" | "stepOrder" | "number" | "ruleName" | "ruleKey" | "identityFallback">): StoredProposalItem {
  return {
    ruleId: `r${over.number}`, inlineParentPath: "", sectionId: "sec-alpha-01", hashVersion: 1, ruleHash: "a".repeat(64),
    objectsHash: "b".repeat(64), objectsHashUnknown: false, findingQueue: "expired", insightType: "I9", evidenceGrade: "PROVEN",
    evidenceCodes: ["COLLECTION_COMPLETE"], optionKind: "DISABLE_RULE", targetRuleKey: null, targetRuleHash: null,
    differingCell: null, changeEffect: "BEHAVIOUR_MAY_CHANGE", policyWarnings: [], decisionReason: null,
    itemObservation: "PENDING", observedAt: null, ...over,
  };
}

function detail(): StoredProposalDetail {
  const items = [
    item({ itemId: "it-1", stepOrder: 1, number: 43, ruleName: "RULE-ALPHA-043", ruleKey: UUID_KEY, identityFallback: false }),
    item({ itemId: "it-2", stepOrder: 2, number: 44, ruleName: "RULE-ALPHA-044", ruleKey: NAME_KEY, identityFallback: true }),
  ];
  const event = (eventId: number, eventType: string, fromState: string | null, toState: string, occurredAt: string, actor: string, digest: string | null) => ({
    eventId, eventType, fromState, toState, actor, occurredAt, proposalDigest: digest, snapshotCollectedAt: T0, itemCount: 2, correlationId: CORRELATION,
  });
  return {
    proposalId: ID, correlationId: CORRELATION, productModule: "policy", policyId: "pol-alpha", sourceId: "src-alpha", containerId: "dom-alpha-01",
    vendor: "CP", proposalTitle: "Cleanup wave", changeTicketRef: null, summaryNote: null, snapshotCollectedAt: T0, snapshotComplete: true,
    snapshotSha256: "c".repeat(64), acrossSections: false, packageEquivalence: "MIXED_NON_EQUIVALENT", proposalState: "APPROVED",
    observationState: "WAITING_COLLECTION", proposalDigest: "d".repeat(64), digestPinned: true, itemCount: items.length,
    createdBy: "USR-ADMIN-01", createdAt: T0, submittedBy: null, submittedAt: null, approvedBy: "USR-ADMIN-01", approvedAt: T0,
    rejectedBy: null, rejectedAt: null, rejectionReason: null, withdrawnBy: null, withdrawnAt: null, supersedesProposalId: null,
    items,
    events: [
      event(1, "CREATED", null, "DRAFT", T0, "USR-ADMIN-01", null),
      event(2, "APPROVED", "DRAFT", "APPROVED", T0, "USR-ADMIN-01", "d".repeat(64)),
      event(3, "REPORT_GENERATED", "APPROVED", "APPROVED", T_REPORT, "USR-AUDITOR-02", "d".repeat(64)),
    ],
  };
}

const callbacks: ProposalActionCallbacks = {
  mayWrite: false, mayApprove: false, masked: false, busyProposalId: null,
  onSubmit: () => {}, onApprove: () => {}, onReject: () => {}, onWithdraw: () => {}, onClone: () => {}, onEditInBasket: () => {}, onInspect: () => {},
};

function insight(ruleKey: string): PolicyInsight {
  return {
    insightId: "i9-1", insightType: "I9", evidenceGrade: "PROVEN", insightScope: "package",
    rules: [{ ruleId: "r44", number: 44, name: "RULE-ALPHA-044", insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: [], counter: { ruleKey },
  };
}

afterEach(() => cleanup());

describe("name identity tag and the report event", () => {
  it("shows the tag only for a flag that is true, with the rule viewer's own title", () => {
    const { container, rerender } = render(<NameIdentityTag identityFallback={true} />);
    const tag = container.querySelector("[data-name-identity]") as HTMLElement;
    expect(tag.textContent).toBe(NAME_IDENTITY_LABEL);
    expect(tag.getAttribute("title")).toBe(NAME_IDENTITY_TITLE);
    expect(NAME_IDENTITY_LABEL).toBe("Name identity");
    expect(NAME_IDENTITY_TITLE).toBe("Identified by name only; the source did not keep a stable identifier");
    for (const flag of [false, null, undefined]) {
      rerender(<NameIdentityTag identityFallback={flag} />);
      expect(container.querySelector("[data-name-identity]")).toBeNull();
    }
  });

  it("reads a basket key as name-only, keyed or unknown without guessing", () => {
    expect(basketKeyIsNameOnly(NAME_KEY)).toBe(true);
    expect(basketKeyIsNameOnly(UUID_KEY)).toBe(false);
    expect(basketKeyIsNameOnly("r44")).toBeNull();
    expect(basketKeyIsNameOnly("object:I11:o-1")).toBeNull();
  });

  it("tags only the name-only item on the saved proposal card", () => {
    const d = detail();
    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <PolicySavedProposalsList proposals={[d]} detailsById={new Map([[ID, d]])} loading={false} error="" onRetry={() => {}} callbacks={callbacks} />
      </ThemeProvider>,
    );
    const card = container.querySelector(`[data-saved-proposal="${ID}"]`) as HTMLElement;
    const tags = card.querySelectorAll("[data-name-identity]");
    expect(tags).toHaveLength(1);
    const row = tags[0].closest("li") as HTMLElement;
    expect(row.textContent).toContain("RULE-ALPHA-044");
    expect(row.textContent).not.toContain("RULE-ALPHA-043");
  });

  it("tags the name-only item in the drawer table and lists the report run with its own time and actor", () => {
    const d = detail();
    render(
      <ThemeProvider theme={m3Theme}>
        <PolicySavedProposalsDrawer open onClose={() => {}} proposals={[d]} detailsById={new Map([[ID, d]])} selectedProposalId={ID}
          onSelectProposal={() => {}} loadingDetail={false} callbacks={callbacks} />
      </ThemeProvider>,
    );
    const sheet = document.querySelector(`[data-proposal-detail-sheet="${ID}"]`) as HTMLElement;
    const table = within(sheet).getByRole("table", { name: "Proposal items" });
    const tagged = table.querySelectorAll("[data-name-identity]");
    expect(tagged).toHaveLength(1);
    expect((tagged[0].closest("tr") as HTMLElement).textContent).toContain("RULE-ALPHA-044");
    const events = within(sheet).getByRole("list", { name: "Proposal ledger events" });
    const report = events.querySelector('[data-proposal-event="REPORT_GENERATED"]') as HTMLElement;
    expect(report).toBeTruthy();
    expect(within(report).getByText("Report generated")).toBeTruthy();
    expect(report.textContent).toContain("(Approved)");
    expect(report.textContent).not.toContain("Approved → Approved");
    expect(report.textContent).toContain("snapshot collected");
    expect(report.textContent).toContain(formatStamp(T_REPORT));
    expect(report.textContent).toContain("USR-AUDITOR-02");
    expect(events.querySelectorAll("[data-proposal-event]")).toHaveLength(3);
  });

  it("tags a name-only basket row and not a keyed one", () => {
    const named = buildBasketItem(insight(NAME_KEY), "DISABLE_RULE", { snapshotAt: T0, queue: "expired" });
    const keyed = buildBasketItem({ ...insight(UUID_KEY), insightId: "i9-2", rules: [{ ruleId: "r43", number: 43, name: "RULE-ALPHA-043", insightRole: "subject" }] },
      "DISABLE_RULE", { snapshotAt: T0, queue: "expired" });
    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <BasketDrawerPanel items={[named, keyed]} onUpdateReason={() => {}} onRemoveRule={() => {}} onSaveDraft={() => {}}
          onExportCsv={() => {}} onClearAll={() => {}} close={() => {}} />
      </ThemeProvider>,
    );
    const rows = container.querySelectorAll("[data-basket-item]");
    expect(rows).toHaveLength(2);
    expect(rows[0].querySelector("[data-name-identity]")).toBeTruthy();
    expect(rows[1].querySelector("[data-name-identity]")).toBeNull();
  });
});
