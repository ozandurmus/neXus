import { cleanup, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerSilentTrial } from "../src/auth/adminApi";
import { EventTriggerSilentTrialCard } from "../src/product-modules/operations/eventtrigger/EventTriggerSilentTrialCard";
import { m3Theme } from "../src/theme/m3Theme";

const EMPTY: EventTriggerSilentTrial = {
  judged: 0, wouldRead: 0, notDetermined: {}, waitingForRead: 0, match: 0, missed: 0, extra: 0, notEvaluable: {}, uidFound: 0, uidNotFound: 0,
};

function show(trial: EventTriggerSilentTrial | null | undefined) {
  render(<ThemeProvider theme={m3Theme}><EventTriggerSilentTrialCard trial={trial} /></ThemeProvider>);
}

const line = (id: string) => screen.getByTestId(`silent-trial-${id}`);

describe("Silent trial card", () => {
  it("shows zero counts before anything was judged", () => {
    show(EMPTY);
    for (const id of ["judged", "would-read", "not-determined", "match", "missed", "extra", "not-evaluable", "waiting"]) {
      expect(line(id)).toHaveTextContent(/^0/);
    }
  });

  it("shows the results, each reason, and a reason word it does not know as it is", () => {
    show({
      ...EMPTY, judged: 9, wouldRead: 6, notDetermined: { NOT_BOUND: 2, SYNTHETIC_NEW_WORD: 1 }, waitingForRead: 1, match: 2,
      missed: 1, extra: 1, notEvaluable: { ANOTHER_PUBLISH: 1 }, uidFound: 7, uidNotFound: 3,
    });
    expect(line("judged")).toHaveTextContent(/^9/);
    expect(line("not-determined")).toHaveTextContent(/^3/);
    expect(line("reason-NOT_BOUND")).toHaveTextContent("2the source names no management server and domain (NOT_BOUND)");
    expect(line("reason-SYNTHETIC_NEW_WORD")).toHaveTextContent(/^1SYNTHETIC_NEW_WORD$/);
    expect(line("not-evaluable")).toHaveTextContent(/^1/);
    expect(line("unevaluated-ANOTHER_PUBLISH")).toHaveTextContent("another publish in between");
    expect(line("uid-not-found")).toHaveTextContent(/^3changed uids not found/);
  });

  const published = { publishedAt: "2026-12-30T07:30:00Z", reason: null, policies: 1, started: 0 };

  it.each([
    [{ ...published, state: "STARTED", started: 1 }, "started the read of 1 policy."],
    [{ ...published, state: "NOT_STARTED", reason: "KILL_SWITCH_GLOBAL_OFF", policies: 0 },
      "no read started: the global switch is off (KILL_SWITCH_GLOBAL_OFF)."],
    [{ ...published, state: "PENDING", reason: "DEFERRED_SOURCE_BUSY", policies: 2 },
      "the read of 2 policies is waiting: the management server is busy (DEFERRED_SOURCE_BUSY)."],
    [{ ...published, state: "STARTED", started: 1, objectElsewhere: true },
      "started the read of 1 policy. Other policies may use a changed object; the scheduled read covers them."],
    [{ ...published, state: "NOT_STARTED", reason: "NO_STORED_RULE", policies: 0 },
      "no read started: no changed access rule is stored yet: only new rules or objects; the scheduled read catches them (NO_STORED_RULE)."],
    [{ ...published, state: "JUDGING", policies: 0 }, "not judged yet; no read started so far."],
    [{ ...published, state: "SYNTHETIC_STATE" }, "UNKNOWN (SYNTHETIC_STATE)."],
  ])("says what the last publish did: %o", (lastPublish, text) => {
    show({ ...EMPTY, lastPublish });
    expect(line("last-publish")).toHaveTextContent(text);
    expect(line("last-publish").textContent?.includes("Other policies")).toBe("objectElsewhere" in lastPublish);
  });

  it("says when no publish was received, and UNKNOWN when it is not reported", () => {
    show({ ...EMPTY, lastPublish: null });
    expect(line("last-publish")).toHaveTextContent("Last publish: none received.");
    cleanup();
    show(EMPTY);
    expect(line("last-publish")).toHaveTextContent("Last publish: UNKNOWN.");
  });

  it("is unknown, never zero, when the server reports no block", () => {
    show(null);
    expect(screen.getByText("Silent trial not reported")).toBeInTheDocument();
    expect(screen.queryByTestId("silent-trial-judged")).toBeNull();
  });
});
