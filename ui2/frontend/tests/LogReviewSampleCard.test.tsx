import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { LogReviewSampleCard } from "../src/app-shell/admin/settings/LogReviewSampleCard";
import type {
  ReviewGroupResult, ReviewSampleAnswer, ReviewSampleItem, ReviewSampleListAnswer, ReviewSampleResultAnswer, ReviewSampleSummary, ReviewShare,
} from "../src/app-shell/admin/settings/logReviewSampleApi";
import { m3Theme } from "../src/theme/m3Theme";

/** The review sample card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6). Synthetic ids, devices and counts only. */
const api = vi.hoisted(() => ({
  list: vi.fn(), one: vi.fn(), result: vi.fn(), finding: vi.fn(), draw: vi.fn(), label: vi.fn(),
}));

vi.mock("../src/app-shell/admin/settings/logReviewSampleApi", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/app-shell/admin/settings/logReviewSampleApi")>();
  return {
    ...real,
    listReviewSamples: api.list,
    getReviewSample: api.one,
    getReviewSampleResult: api.result,
    getReviewFinding: api.finding,
    drawReviewSample: api.draw,
    labelReviewItem: api.label,
  };
});

const SAMPLE_ID = "00000000-0000-4000-8000-000000000001";

function fid(n: number): string {
  return n.toString(16).padStart(32, "0");
}

function summary(over: Partial<ReviewSampleSummary> = {}): ReviewSampleSummary {
  return {
    sample_id: SAMPLE_ID,
    period_from: "2026-11-08",
    period_to: "2026-12-05",
    seed: 42,
    ordering_rule: "LAYER_B_SCORE_OR_LAYER_A_SEVERITY_WEIGHT_X100",
    ordering_rule_note: "orders findings: the layer B score, or for a layer A finding its severity weight x 100",
    pool_size: 400,
    pool_counts: "findings of the period that were not SUPPRESSED when the sample was drawn",
    item_count: 100,
    asked: { TOP_DECILE: 40, RANDOM: 40, BOTTOM_HALF: 20 },
    drawn: { TOP_DECILE: 40, RANDOM: 40, BOTTOM_HALF: 20 },
    shortfall_note: null,
    created_by_actor_fingerprint: "USR-0001",
    created_at: "2026-12-06T08:00:00Z",
    ...over,
  };
}

function item(n: number, over: Partial<ReviewSampleItem> = {}): ReviewSampleItem {
  return {
    finding_id: fid(n),
    stratum: "TOP_DECILE",
    rank_in_stratum: n,
    key_value: 100 - n,
    finding: {
      finding_id: fid(n), device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
      marker_id: "hw.edac.ce", window_day: "2026-12-01", severity: n === 1 ? "CRITICAL" : "ATTENTION",
      score: { s: 0.8, r: null, c: null, score: null, note: "layer A finding" }, provenance: "PROVISIONAL",
    },
    finding_state: "STORED",
    labelled_by_count: 0,
    labelled_by: [],
    i_labelled: false,
    my_label: null,
    other_label: null,
    ...over,
  };
}

function sampleAnswer(over: Partial<ReviewSampleAnswer> = {}): ReviewSampleAnswer {
  return {
    sample: summary(),
    labellers: [
      { ref: "LABELLER_1", is_you: true, labelled: 12, of: 100, progress: "12 of 100 labelled" },
      { ref: "LABELLER_2", is_you: false, labelled: 5, of: 100, progress: "5 of 100 labelled" },
    ],
    items: [item(1), item(2, { i_labelled: true, my_label: "NOISE", other_label: "ACTIONABLE", labelled_by_count: 2, labelled_by: ["LABELLER_1", "LABELLER_2"] }), item(3)],
    counts: "items of the sample",
    may_draw: true,
    may_label: true,
    ...over,
  };
}

function listAnswer(over: Partial<ReviewSampleListAnswer> = {}): ReviewSampleListAnswer {
  return { samples: [summary()], counts: "review samples, newest first", may_draw: true, may_label: true, ...over };
}

function share(numerator: number, denominator: number): ReviewShare {
  return {
    value: denominator === 0 ? null : numerator / denominator,
    state: denominator === 0 ? "UNKNOWN" : "KNOWN",
    numerator, denominator, counts: "a synthetic count sentence",
  };
}

function group(ref: string, over: Partial<ReviewGroupResult> = {}): ReviewGroupResult {
  return {
    ref,
    labelled: 4,
    per_label: { ACTIONABLE: 2, INFORMATIVE: 1, NOISE: 1, CANNOT_TELL: 0 },
    precision_proxy: share(3, 4),
    by_severity: [
      { severity: "CRITICAL", items: 2, labelled: 2, per_label: { ACTIONABLE: 2, INFORMATIVE: 0, NOISE: 0, CANNOT_TELL: 0 }, actionable_share: share(2, 2), useful_share: share(2, 2) },
      { severity: "ATTENTION", items: 2, labelled: 2, per_label: { ACTIONABLE: 0, INFORMATIVE: 0, NOISE: 0, CANNOT_TELL: 2 }, actionable_share: share(0, 0), useful_share: share(0, 0) },
    ],
    ...over,
  };
}

function resultAnswer(over: Partial<ReviewSampleResultAnswer> = {}): ReviewSampleResultAnswer {
  return {
    items: 100, labellers: 2, status: "PROVISIONAL", counts: "items of the sample and the labels given on them",
    labelling_state: "COMPLETE",
    per_labeller: [group("LABELLER_1"), group("LABELLER_2")],
    together: group("TOGETHER", { precision_proxy: share(0, 0) }),
    agreement: { ...share(3, 4), items_both_labelled: 4, same_word: 3, reason: null },
    targets: [
      { id: "CRITICAL_ACTIONABLE", target: "CRITICAL: at least 90 % ACTIONABLE", provisional: true, threshold: 0.9, status: "MET", reason: null, observed: share(4, 4) },
      { id: "ATTENTION_USEFUL", target: "ATTENTION: at least 60 % ACTIONABLE or INFORMATIVE", provisional: true, threshold: 0.6, status: "NOT_EVALUABLE", reason: "NO_READABLE_LABEL", observed: share(0, 0) },
    ],
    sample: summary(),
    your_ref: "LABELLER_1",
    independence_note: "Read the result after you have finished labelling",
    ...over,
  };
}

function renderCard() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <LogReviewSampleCard />
    </ThemeProvider>,
  );
}

describe("LogReviewSampleCard", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.list.mockResolvedValue(listAnswer());
    api.one.mockResolvedValue(sampleAnswer());
    api.result.mockResolvedValue(resultAnswer());
    api.finding.mockResolvedValue({ finding: item(1).finding, cards: [], cards_complete: true });
    api.draw.mockResolvedValue({ sample: summary() });
    api.label.mockResolvedValue({ finding_id: fid(1), label: "ACTIONABLE", outcome: "CREATED" });
  });

  it("lists the samples and says who may draw and label", async () => {
    renderCard();
    expect(await screen.findByText("Review sample")).toBeTruthy();
    const row = await screen.findByTestId("review-sample-row");
    expect(row.textContent).toContain("2026-11-08 to 2026-12-05");
    expect(row.textContent).toContain("100");
    expect(row.textContent).toContain("400");
    expect(screen.getByTestId("review-roles").textContent).toContain("Security Admin draws a sample");
    expect(screen.getByTestId("review-roles").textContent).toContain("aiview persona only reads it");
    expect(screen.getByText("Draw sample")).toBeTruthy();
  });

  it("offers no draw to a session that cannot and no labelling buttons to a reader", async () => {
    api.list.mockResolvedValue(listAnswer({ may_draw: false, may_label: false }));
    api.one.mockResolvedValue(sampleAnswer({ may_draw: false, may_label: false, labellers: [] }));
    renderCard();
    expect(await screen.findByTestId("review-cannot-draw")).toBeTruthy();
    expect(screen.queryByText("Draw sample")).toBeNull();
    fireEvent.click(await screen.findByText("Open"));
    const view = (await screen.findAllByText("View"))[0].closest("button") as HTMLButtonElement;
    await waitFor(() => expect(view).toBeEnabled());
    fireEvent.click(view);
    expect(await screen.findByTestId("review-cannot-label")).toBeTruthy();
    expect(screen.queryByTestId("review-label-buttons")).toBeNull();
  });

  it("draws with the dates and seed given and opens the new sample", async () => {
    renderCard();
    await screen.findByTestId("review-draw");
    fireEvent.change(screen.getByLabelText("Period from"), { target: { value: "2026-11-08" } });
    fireEvent.change(screen.getByLabelText("Period to"), { target: { value: "2026-12-05" } });
    fireEvent.change(screen.getByLabelText("Seed (optional)"), { target: { value: "42" } });
    const draw = screen.getByText("Draw sample").closest("button") as HTMLButtonElement;
    await waitFor(() => expect(draw).toBeEnabled());
    fireEvent.click(draw);
    await waitFor(() => expect(api.draw).toHaveBeenCalledWith({ period_from: "2026-11-08", period_to: "2026-12-05", seed: 42 }));
    expect(await screen.findByTestId("review-sample-view")).toBeTruthy();
    expect(api.one).toHaveBeenCalledWith(SAMPLE_ID);
  });

  it("draws with no body fields when the dates and seed are empty, and refuses half a period", async () => {
    renderCard();
    await screen.findByTestId("review-draw");
    const draw = screen.getByText("Draw sample").closest("button") as HTMLButtonElement;
    await waitFor(() => expect(draw).toBeEnabled());
    fireEvent.click(draw);
    await waitFor(() => expect(api.draw).toHaveBeenCalledWith({}));
    fireEvent.change(screen.getByLabelText("Period from"), { target: { value: "2026-11-08" } });
    expect((screen.getByText("Draw sample").closest("button") as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/Give both dates, or neither/)).toBeTruthy();
  });

  it("shows the drawn strata, the ordering key, the seed and a shortfall in words", async () => {
    api.one.mockResolvedValue(sampleAnswer({
      sample: summary({ item_count: 60, pool_size: 60, drawn: { TOP_DECILE: 6, RANDOM: 34, BOTTOM_HALF: 20 },
        shortfall_note: "Shortfall, nothing padded: TOP_DECILE held 6 of 40 asked; RANDOM held 34 of 40 asked." }),
    }));
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    expect((await screen.findByTestId("review-strata")).textContent).toContain("Top score decile: 6 of 40");
    expect(screen.getByTestId("review-strata").textContent).toContain("Uniform at random: 34 of 40");
    expect(screen.getByTestId("review-shortfall").textContent).toContain("TOP_DECILE held 6 of 40 asked");
    expect(screen.getByTestId("review-ordering-key").textContent).toContain("severity weight x 100");
    expect(screen.getByTestId("review-sample-facts").textContent).toContain("Seed 42");
  });

  it("shows a progress line per labeller", async () => {
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    expect((await screen.findByTestId("review-progress-LABELLER_1")).textContent).toBe("You (labeller 1): 12 of 100 labelled");
    expect(screen.getByTestId("review-progress-LABELLER_2").textContent).toBe("Labeller 2: 5 of 100 labelled");
  });

  it("labels an item with one of four words, and shows the other labeller only for an item the caller has labelled", async () => {
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    const rows = await screen.findAllByTestId("review-item-row");
    expect(rows).toHaveLength(3);
    // item 1: not labelled by me: the panel shows no other-labeller line
    fireEvent.click(within(rows[0]).getByText("Open"));
    const panel = await screen.findByTestId("review-item-panel");
    expect(panel.getAttribute("data-finding")).toBe(fid(1));
    expect(panel.textContent).toContain("not labelled");
    expect(panel.textContent).not.toContain("Other labeller:");
    expect(within(panel).getAllByRole("button").map((b) => b.textContent)).toEqual(expect.arrayContaining(["ACTIONABLE", "INFORMATIVE", "NOISE", "CANNOT_TELL"]));
    api.one.mockResolvedValue(sampleAnswer({ items: [
      item(1, { i_labelled: true, my_label: "ACTIONABLE", labelled_by_count: 1, labelled_by: ["LABELLER_1"] }),
      item(2, { i_labelled: true, my_label: "NOISE", other_label: "ACTIONABLE", labelled_by_count: 2, labelled_by: ["LABELLER_1", "LABELLER_2"] }),
      item(3),
    ] }));
    fireEvent.click(within(panel).getByText("ACTIONABLE"));
    await waitFor(() => expect(api.label).toHaveBeenCalledWith(SAMPLE_ID, fid(1), "ACTIONABLE"));
    // after the reload the item reads as labelled by me and says the other labeller has not
    await waitFor(() => expect(screen.getByTestId("review-item-panel").textContent).toContain("Other labeller:"));
    expect(screen.getByTestId("review-item-state").textContent).toContain("has not labelled this item");
    // item 2 was labelled by both: both words show
    fireEvent.click(within((await screen.findAllByTestId("review-item-row"))[1]).getByText("Open"));
    await waitFor(() => expect(screen.getByTestId("review-item-panel").getAttribute("data-finding")).toBe(fid(2)));
    expect(screen.getByTestId("review-item-state").textContent).toContain("NOISE");
    expect(screen.getByTestId("review-item-state").textContent).toContain("ACTIONABLE");
  });

  it("says a finding that is no longer stored cannot be labelled", async () => {
    api.one.mockResolvedValue(sampleAnswer({ items: [item(1, { finding: null, finding_state: "NOT_STORED" })] }));
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    fireEvent.click(within(await screen.findByTestId("review-item-row")).getByText("Open"));
    expect(await screen.findByTestId("review-item-not-stored")).toBeTruthy();
    expect(screen.queryByTestId("review-label-buttons")).toBeNull();
    expect(api.finding).not.toHaveBeenCalled();
  });

  it("shows a server refusal of a label with its code", async () => {
    api.label.mockRejectedValue({ status: 409, body: { code: "REVIEW_SAMPLE_LABELLERS_FULL", message: "This sample already has its two labellers; a third cannot label it." } });
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    fireEvent.click(within((await screen.findAllByTestId("review-item-row"))[0]).getByText("Open"));
    fireEvent.click(within(await screen.findByTestId("review-item-panel")).getByText("NOISE"));
    expect((await screen.findByTestId("review-error")).textContent).toContain("REVIEW_SAMPLE_LABELLERS_FULL");
  });

  it("shows the result: UNKNOWN as UNKNOWN, the actionable share per severity, the agreement and the PROVISIONAL targets", async () => {
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    // the independence warning shows while the caller has unlabelled items
    expect((await screen.findByTestId("review-independence-warning")).textContent).toContain("You have labelled 12 of 100");
    fireEvent.click(screen.getByText("Show result"));
    const together = await screen.findByTestId("review-result-TOGETHER");
    expect(within(together).getByTestId("review-precision").textContent).toBe("UNKNOWN");
    const mine = screen.getByTestId("review-result-LABELLER_1-all");
    expect(within(mine).getByTestId("review-precision").textContent).toBe("75% (3 of 4)");
    expect(screen.getByTestId("review-result-LABELLER_1-CRITICAL").textContent).toContain("100% (2 of 2)");
    // an ATTENTION share with no readable label is UNKNOWN, never 0 % or 100 %
    const attention = screen.getByTestId("review-result-LABELLER_1-ATTENTION");
    expect(within(attention).getByTestId("review-actionable-share").textContent).toBe("UNKNOWN");
    expect(screen.getByTestId("review-agreement").textContent).toContain("75% (3 of 4)");
    expect(screen.getByTestId("review-agreement").textContent).toContain("items both labelled: 4");
    expect(screen.getByTestId("review-targets").textContent).toContain("PROVISIONAL");
    expect(screen.getByTestId("review-target-CRITICAL_ACTIONABLE").textContent).toContain("MET");
    expect(screen.getByTestId("review-target-ATTENTION_USEFUL").textContent).toContain("NOT_EVALUABLE");
    expect(screen.getByTestId("review-target-ATTENTION_USEFUL").textContent).toContain("every label there is CANNOT_TELL");
    expect(screen.getByTestId("review-result-counts").textContent).toBe("items of the sample and the labels given on them");
  });

  it("says nothing is known yet when nobody has labelled", async () => {
    api.result.mockResolvedValue(resultAnswer({
      labelling_state: "NOT_STARTED", labellers: 0, per_labeller: [],
      together: group("TOGETHER", { labelled: 0, precision_proxy: share(0, 0), by_severity: [] }),
      agreement: { ...share(0, 0), items_both_labelled: 0, same_word: 0, reason: "FEWER_THAN_2_LABELLERS" },
      targets: [
        { id: "CRITICAL_ACTIONABLE", target: "CRITICAL: at least 90 % ACTIONABLE", provisional: true, threshold: 0.9, status: "NOT_EVALUABLE", reason: "FEWER_THAN_2_LABELLERS", observed: share(0, 0) },
        { id: "ATTENTION_USEFUL", target: "ATTENTION: at least 60 % ACTIONABLE or INFORMATIVE", provisional: true, threshold: 0.6, status: "NOT_EVALUABLE", reason: "FEWER_THAN_2_LABELLERS", observed: share(0, 0) },
      ],
      your_ref: null,
    }));
    renderCard();
    fireEvent.click(await screen.findByText("Open"));
    fireEvent.click(await screen.findByText("Show result"));
    expect((await screen.findByTestId("review-result-incomplete")).textContent).toContain("Nobody has labelled yet");
    expect(screen.getByTestId("review-agreement").textContent).toContain("UNKNOWN");
    expect(screen.getByTestId("review-agreement").textContent).toContain("fewer than two labellers have labelled");
    expect(screen.getByTestId("review-target-CRITICAL_ACTIONABLE").textContent).toContain("NOT_EVALUABLE");
  });

  it("shows the restricted panel on a 403 and an error with the server message on a 500", async () => {
    api.list.mockRejectedValueOnce({ status: 403, body: { code: "ACTION_REFUSED" } });
    const first = renderCard();
    expect(await screen.findByText(/This account cannot view or change it/)).toBeTruthy();
    first.unmount();
    api.list.mockRejectedValueOnce({ status: 500, body: { code: "REVIEW_SAMPLE_UNAVAILABLE", message: "the store is unreadable" } });
    renderCard();
    expect((await screen.findByTestId("review-card-error")).textContent).toContain("REVIEW_SAMPLE_UNAVAILABLE: the store is unreadable");
  });

  it("says no sample has been drawn when the list is empty", async () => {
    api.list.mockResolvedValue(listAnswer({ samples: [] }));
    renderCard();
    expect(await screen.findByTestId("review-empty")).toBeTruthy();
    expect(screen.queryByTestId("review-sample-row")).toBeNull();
  });
});
