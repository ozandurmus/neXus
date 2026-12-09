import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache } from "../src/auth/adminApi";
import { CreateScriptDialog } from "../src/product-modules/operations/ScriptCreateDialog";
import {
  CHECKING_SENTENCE,
  NEXT_FIVE_FIRES_DISABLED_HEADING,
  NEXT_FIVE_FIRES_ENABLED_HEADING,
  NO_SCHEDULE_SENTENCE,
  SCHEDULE_PREVIEW_DEBOUNCE_MS,
  UNREADABLE_SENTENCE,
} from "../src/product-modules/operations/ScriptSchedulePreview";
import { m3Theme } from "../src/theme/m3Theme";

const FIRES = [
  "2026-12-02T00:00:00Z",
  "2026-12-03T00:00:00Z",
  "2026-12-04T00:00:00Z",
  "2026-12-05T00:00:00Z",
  "2026-12-06T00:00:00Z",
];

type Answer = { readonly status: number; readonly body: unknown } | "reject";

function stubPreview(answer: (schedule: string) => Answer) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      const prefix = "/api/v2/scripts/schedule-preview?schedule=";
      if (url.startsWith(prefix)) {
        const schedule = decodeURIComponent(url.slice(prefix.length));
        calls.push(schedule);
        const reply = answer(schedule);
        if (reply === "reject") return Promise.reject(new TypeError("network down"));
        return Promise.resolve(new Response(JSON.stringify(reply.body), { status: reply.status }));
      }
      return Promise.resolve(new Response("{}", { status: 200 }));
    }),
  );
  return calls;
}

function renderDialog() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <CreateScriptDialog
        open
        onClose={() => {}}
        onCreated={() => {}}
        credentials={[]}
        credentialsError={null}
        runAsOptions={["role:operator"]}
        scheduleZone="Europe/Istanbul"
      />
    </ThemeProvider>,
  );
}

async function type(dialog: HTMLElement, value: string) {
  fireEvent.change(within(dialog).getByLabelText(/Schedule \(five-field cron\)/i), { target: { value } });
}

async function elapse(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

function fillRequiredFields(dialog: HTMLElement) {
  fireEvent.change(within(dialog).getByLabelText(/File name/i), { target: { value: "nightly_check.sh" } });
  fireEvent.change(within(dialog).getByLabelText(/Script code/i), { target: { value: "echo ok" } });
}

describe("Script create form: next five fires of the schedule before saving (contract 3.6)", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(new Date("2026-12-01T12:00:00Z"));
    resetSharedApiCache();
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("waits 400 ms after the last keystroke, says it is checking, then lists the five fires in both zones", async () => {
    const calls = stubPreview(() => ({
      status: 200,
      body: { valid: true, next_five_fires: FIRES, timezone: "Europe/Istanbul" },
    }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    expect(within(dialog).getByText(CHECKING_SENTENCE)).toBeInTheDocument();
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS - 50);
    await type(dialog, "0 3 * * 1");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS - 50);
    expect(calls).toEqual([]);

    await elapse(60);
    expect(calls).toEqual(["0 3 * * 1"]);
    const preview = within(dialog).getByTestId("script-schedule-preview");
    const schedulerLines = within(preview).getAllByTestId("script-schedule-fire-scheduler");
    const browserLines = within(preview).getAllByTestId("script-schedule-fire-browser");
    expect(schedulerLines).toHaveLength(5);
    expect(browserLines).toHaveLength(5);
    expect(schedulerLines[0].textContent).toContain("Scheduler (Europe/Istanbul)");
    expect(schedulerLines[0].textContent).toContain("03:00");
    expect(browserLines[0].textContent).toContain("Your browser");
    expect(within(dialog).queryByText(CHECKING_SENTENCE)).toBeNull();
  });

  it("shows the closed reason in the field's helper text and never blocks Save on it", async () => {
    stubPreview(() => ({
      status: 200,
      body: { valid: false, reason: "INVALID_SCHEDULE", detail: "FIELD_NOT_UNDERSTOOD", timezone: "Europe/Istanbul" },
    }));
    renderDialog();
    const dialog = screen.getByRole("dialog");
    fillRequiredFields(dialog);

    await type(dialog, "61 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(within(dialog).getByText(/INVALID_SCHEDULE: one of the five fields is not a valid cron value/)).toBeInTheDocument();
    expect(within(dialog).queryByTestId("script-schedule-preview")).toBeNull();
    expect(within(dialog).getByRole("button", { name: "Save script" })).toBeEnabled();
  });

  it("says the schedule could not be checked when the answer is unreadable, and Save stays available", async () => {
    stubPreview(() => "reject");
    renderDialog();
    const dialog = screen.getByRole("dialog");
    fillRequiredFields(dialog);

    await type(dialog, "0 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(within(dialog).getByText(new RegExp(UNREADABLE_SENTENCE))).toBeInTheDocument();
    expect(within(dialog).queryByTestId("script-schedule-preview")).toBeNull();
    expect(within(dialog).getByRole("button", { name: "Save script" })).toBeEnabled();
  });

  it("treats an answer without a valid flag as unreadable, never as OK", async () => {
    stubPreview(() => ({ status: 200, body: {} }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(within(dialog).getByText(new RegExp(UNREADABLE_SENTENCE))).toBeInTheDocument();
    expect(within(dialog).queryByTestId("script-schedule-preview")).toBeNull();
  });

  it("a refusal from the server (not signed in as an admin) is unreadable, not a verdict on the schedule", async () => {
    stubPreview(() => ({ status: 403, body: { error: "ACTION_REFUSED" } }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(within(dialog).getByText(new RegExp(UNREADABLE_SENTENCE))).toBeInTheDocument();
  });

  it("an empty schedule says the script runs only by hand and sends nothing", async () => {
    const calls = stubPreview(() => ({ status: 200, body: { valid: true, next_five_fires: [] } }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    await type(dialog, "");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(within(dialog).getByText(NO_SCHEDULE_SENTENCE)).toBeInTheDocument();
    expect(calls).toEqual([]);
  });

  it("a text the form already refuses by shape is not sent to the server", async () => {
    const calls = stubPreview(() => ({ status: 200, body: { valid: true, next_five_fires: FIRES } }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    expect(calls).toEqual([]);
    expect(within(dialog).getByText(/exactly five cron fields/i)).toBeInTheDocument();
  });

  it("drops a late answer for an older text", async () => {
    let release: (() => void) | null = null;
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const schedule = decodeURIComponent(String(input).split("schedule=")[1] ?? "");
        calls.push(schedule);
        if (schedule === "0 3 * * *") {
          return new Promise<Response>((resolve) => {
            release = () =>
              resolve(new Response(JSON.stringify({ valid: true, next_five_fires: FIRES, timezone: "Europe/Istanbul" })));
          });
        }
        return Promise.resolve(
          new Response(JSON.stringify({ valid: false, reason: "INVALID_SCHEDULE", detail: "FIELD_NOT_UNDERSTOOD" })),
        );
      }),
    );
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);
    await type(dialog, "61 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);
    await act(async () => {
      release?.();
    });

    expect(calls).toEqual(["0 3 * * *", "61 3 * * *"]);
    expect(within(dialog).queryByTestId("script-schedule-preview")).toBeNull();
    expect(within(dialog).getByText(/INVALID_SCHEDULE/)).toBeInTheDocument();
  });

  it("labels the preview as off when the create dialog starts disabled, and switches to the normal heading when enabled", async () => {
    stubPreview(() => ({
      status: 200,
      body: { valid: true, next_five_fires: FIRES, timezone: "Europe/Istanbul" },
    }));
    renderDialog();
    const dialog = screen.getByRole("dialog");

    await type(dialog, "0 3 * * *");
    await elapse(SCHEDULE_PREVIEW_DEBOUNCE_MS + 10);

    const preview = within(dialog).getByTestId("script-schedule-preview");
    expect(preview).toHaveTextContent(NEXT_FIVE_FIRES_DISABLED_HEADING);

    fireEvent.click(within(dialog).getByLabelText(/Enable scheduled execution immediately/i));
    expect(preview).toHaveTextContent(NEXT_FIVE_FIRES_ENABLED_HEADING);
    expect(preview).not.toHaveTextContent("schedule is off");
  });
});
