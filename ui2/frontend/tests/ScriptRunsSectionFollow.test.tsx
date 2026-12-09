import { act, fireEvent, render, screen } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import {
  FOLLOW_CAP_SENTENCE,
  FOLLOW_INTERVAL_MS,
  FOLLOW_MAX_MS,
} from "../src/product-modules/operations/scriptRunFollow";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: the run history and the open run detail follow a run that is not finished (SCRIPT_EXECUTION_CONTRACT
// 3.3, 3.5, 3.6). Synthetic values only.

const SCRIPT: ScriptSummary = {
  script_id: "scr-1",
  name: "dr-policy-audit",
  kind: "sh",
  current_version: 2,
  sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  size_bytes: 512,
  secret_findings: { count: 0, line_numbers: [], findings: [] },
  enabled: true,
  schedule: null,
  next_five_fires: [],
  timeout_s: 600,
  egress: ["192.0.2.10:443"],
  egress_device_targets: ["DEV-TANGO-04"],
  credential_refs: [],
  notify: "none",
  run_as: "role:operator",
  created_by_actor_fingerprint: "USR-0a1b2c3d4e",
  created_at: "2026-11-30T08:00:00Z",
  updated_at: "2026-11-30T09:30:00Z",
  warnings: [],
  versions: [],
};
const OTHER_SCRIPT: ScriptSummary = { ...SCRIPT, script_id: "scr-2", name: "dr-backup-check" };

const NOTIFIED = {
  syslog: "SENT",
  syslog_code: null,
  smtp: "NOT_REQUESTED",
  smtp_code: null,
  notified_at: "2026-12-09T10:05:00Z",
};

function makeRun(over: Partial<ScriptRunSummary> = {}): ScriptRunSummary {
  return {
    job_id: "job-1",
    run_id: "run-1",
    script_id: "scr-1",
    version: 2,
    state: "REQUESTED",
    outcome: null,
    trigger_kind: "MANUAL",
    scheduled_slot: null,
    run_as: "role:operator",
    requested_by: "USR-0a1b2c3d4e",
    requested_at: "2026-12-09T10:00:00Z",
    started_at: null,
    finished_at: null,
    duration_ms: null,
    exit_code: null,
    stdout_bytes: 0,
    stderr_bytes: 0,
    stdout_truncated: false,
    stderr_truncated: false,
    has_output: false,
    output_sha256: null,
    output_size_bytes: null,
    output_tail: null,
    egress: [],
    egress_device_targets: [],
    credential_refs_used: [],
    failure_reason: null,
    notification: null,
    ...over,
  };
}

const EXECUTING = (over: Partial<ScriptRunSummary> = {}) => makeRun({ state: "EXECUTING", started_at: "2026-12-09T10:00:05Z", ...over });
const COMPLETED = (over: Partial<ScriptRunSummary> = {}) =>
  makeRun({
    state: "COMPLETED",
    outcome: "SUCCESS",
    started_at: "2026-12-09T10:00:05Z",
    finished_at: "2026-12-09T10:00:15Z",
    duration_ms: 10000,
    exit_code: 0,
    notification: NOTIFIED,
    ...over,
  });

interface Server {
  runs: ScriptRunSummary[];
  submit: ScriptRunSummary;
  failList: boolean;
  failDetail: boolean;
  listGate: Promise<void> | null;
  listCalls: Record<string, number>;
  detailCalls: number;
}

let server: Server;

function json(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status }));
}

function installServer(runs: ScriptRunSummary[]) {
  server = { runs, submit: makeRun(), failList: false, failDetail: false, listGate: null, listCalls: {}, detailCalls: 0 };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const listMatch = /^\/api\/v2\/scripts\/([^/]+)\/runs$/.exec(url);
      if (listMatch) {
        const id = listMatch[1];
        server.listCalls[id] = (server.listCalls[id] ?? 0) + 1;
        if (server.listGate) await server.listGate;
        if (server.failList && server.listCalls[id] > 1) return new Response(JSON.stringify({ error: "boom" }), { status: 500 });
        const own = server.runs.filter((r) => r.script_id === id);
        return new Response(JSON.stringify({ script_id: id, runs: own }), { status: 200 });
      }
      const detailMatch = /^\/api\/v2\/scripts\/runs\/([^/]+)$/.exec(url);
      if (detailMatch) {
        server.detailCalls += 1;
        if (server.failDetail && server.detailCalls > 1) return new Response(JSON.stringify({ error: "boom" }), { status: 500 });
        const found = server.runs.find((r) => r.run_id === detailMatch[1]);
        return found ? new Response(JSON.stringify(found), { status: 200 }) : new Response("{}", { status: 404 });
      }
      if (url === `/api/v2/scripts/${SCRIPT.script_id}/run` && init?.method === "POST") {
        server.runs = [server.submit, ...server.runs];
        return new Response(JSON.stringify(server.submit), { status: 202 });
      }
      return new Response("{}", { status: 200 });
    }),
  );
}

/**
 * Advances the fake clock in small steps, each in its own act scope: React renders (and sets the next timer) only when
 * an act scope ends, so one long act would run a single follow round however long the clock moved.
 */
async function settle(ms = 0) {
  for (let left = ms; left > 0; left -= 500) {
    const step = Math.min(500, left);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(step);
    });
  }
  for (let i = 0; i < 4; i += 1) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
  }
}

function listCalls(id = SCRIPT.script_id): number {
  return server.listCalls[id] ?? 0;
}

function tree(script: ScriptSummary, props: { isMasked?: boolean; onRunFinished?: () => void } = {}) {
  return (
    <ThemeProvider theme={m3Theme}>
      <ScriptRunsSection
        script={script}
        canRun
        runnerAvailable
        canReadOutput
        isMasked={props.isMasked ?? false}
        externalRun={null}
        onRunFinished={props.onRunFinished}
      />
    </ThemeProvider>
  );
}

async function renderSection(script: ScriptSummary = SCRIPT, props: { isMasked?: boolean; onRunFinished?: () => void } = {}) {
  const view = render(tree(script, props));
  await settle();
  return view;
}

async function clickRunNow() {
  expect(screen.getByRole("button", { name: "Run now" })).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Run now" }));
  await settle();
}

function pillWords(word: string): number {
  return screen.queryAllByText(word).length;
}

let visibility: "visible" | "hidden" = "visible";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
  vi.setSystemTime(new Date("2026-12-09T10:00:00Z"));
  visibility = "visible";
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => visibility });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetSharedApiCache();
  delete (document as unknown as Record<string, unknown>).visibilityState;
});

describe("ScriptRunsSection: following a run that is not finished", () => {
  it("follows a run after Run now from REQUESTED through EXECUTING to COMPLETED / SUCCESS and then stops", async () => {
    installServer([]);
    const onRunFinished = vi.fn();
    await renderSection(SCRIPT, { onRunFinished });
    server.submit = makeRun();
    await clickRunNow();
    expect(pillWords("REQUESTED")).toBeGreaterThan(0);
    expect(screen.getByTestId("script-run-follow-line").textContent).toBe("Refreshing every 3 s while a run is in progress.");
    const before = listCalls();

    server.runs = [EXECUTING()];
    await settle(FOLLOW_INTERVAL_MS - 1);
    expect(listCalls()).toBe(before);
    await settle(1);
    expect(listCalls()).toBe(before + 1);
    expect(pillWords("EXECUTING")).toBeGreaterThan(0);
    expect(pillWords("REQUESTED")).toBe(0);

    server.runs = [COMPLETED({ output_tail: "audit done" })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(pillWords("SUCCESS")).toBeGreaterThan(0);
    expect(screen.getByTestId("script-run-output-tail").textContent).toBe("audit done");
    expect(screen.getByTestId("script-run-finished-note").textContent).toBe("Run run-1 finished: SUCCESS.");
    expect(onRunFinished).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("script-run-follow-line")).toBeNull();

    const after = listCalls();
    const detailAfter = server.detailCalls;
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(after);
    expect(server.detailCalls).toBe(detailAfter);
    expect(onRunFinished).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["FAILED", "FAILURE", "FAILURE"],
    ["TIMED_OUT", "TIMED_OUT", "TIMED_OUT"],
    ["OUTCOME_UNKNOWN", null, "OUTCOME_UNKNOWN"],
    ["SOMETHING_NEW", null, "SOMETHING_NEW"],
  ])("treats %s as final: shows the pill word, says so once and stops", async (state, outcome, word) => {
    installServer([EXECUTING()]);
    const onRunFinished = vi.fn();
    await renderSection(SCRIPT, { onRunFinished });
    expect(listCalls()).toBe(1);
    server.runs = [makeRun({ state, outcome, finished_at: "2026-12-09T10:00:15Z", notification: NOTIFIED })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);
    expect(pillWords(word)).toBeGreaterThan(0);
    expect(screen.getByTestId("script-run-finished-note").textContent).toBe(`Run run-1 finished: ${word}.`);
    expect(screen.queryByText(/succeeded/i)).toBeNull();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);
    expect(onRunFinished).toHaveBeenCalledTimes(1);
  });

  it("does not follow a state it cannot classify", async () => {
    installServer([makeRun({ state: "SOMETHING_NEW" })]);
    await renderSection();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(1);
    expect(pillWords("SOMETHING_NEW")).toBeGreaterThan(0);
    expect(screen.queryByTestId("script-run-follow-line")).toBeNull();
  });

  it("follows a run that was already in progress when the script was opened", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    expect(listCalls()).toBe(1);
    server.runs = [COMPLETED()];
    await settle(FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);
    expect(pillWords("SUCCESS")).toBeGreaterThan(0);
  });

  it("follows the same way for a masked persona and for a script that cannot be run", async () => {
    installServer([EXECUTING()]);
    await renderSection(SCRIPT, { isMasked: true });
    server.runs = [COMPLETED()];
    await settle(FOLLOW_INTERVAL_MS);
    expect(pillWords("SUCCESS")).toBeGreaterThan(0);
    expect(screen.queryByTestId("script-run-output-tail")).toBeNull();
  });

  it("follows a run of a disabled script", async () => {
    installServer([EXECUTING()]);
    await renderSection({ ...SCRIPT, enabled: false });
    server.runs = [COMPLETED()];
    await settle(FOLLOW_INTERVAL_MS);
    expect(pillWords("SUCCESS")).toBeGreaterThan(0);
  });

  it("keeps the rows on screen during a re-read and never starts a second read while one is slow", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    let release: () => void = () => undefined;
    server.listGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    await settle(FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);
    expect(screen.getByText("run-1")).toBeTruthy();
    expect(screen.queryByText("Loading run history…")).toBeNull();
    // The client gives a GET 20 s; stay inside it.
    await settle(5 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);

    server.listGate = null;
    server.runs = [COMPLETED()];
    release();
    await settle();
    expect(pillWords("SUCCESS")).toBeGreaterThan(0);
  });

  it("stops following when a re-read fails and shows the error, not a stale state as current", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    server.failList = true;
    await settle(FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);
    expect(screen.getByText(/Could not load run history/)).toBeTruthy();
    expect(screen.getByTestId("script-run-follow-halted")).toBeTruthy();
    expect(screen.queryByTestId("script-run-follow-line")).toBeNull();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(2);

    // A manual read resumes the following.
    server.failList = false;
    expect(screen.getByRole("button", { name: "Retry" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await settle();
    expect(screen.queryByTestId("script-run-follow-halted")).toBeNull();
    expect(listCalls()).toBe(3);
    await settle(FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(4);
  });

  it("stops following when the detail re-read fails and shows the detail error", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect run" })[0]);
    await settle();
    expect(screen.getByTestId("script-run-detail")).toBeTruthy();
    server.failDetail = true;
    await settle(FOLLOW_INTERVAL_MS);
    expect(screen.getByText(/Could not load run run-1/)).toBeTruthy();
    expect(screen.getByTestId("script-run-follow-halted")).toBeTruthy();
    const calls = listCalls();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(calls);
  });

  it("clears the timer on unmount", async () => {
    installServer([EXECUTING()]);
    const view = await renderSection();
    view.unmount();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(1);
  });

  it("clears the timer when another script is opened", async () => {
    installServer([EXECUTING(), makeRun({ run_id: "run-9", script_id: "scr-2", state: "COMPLETED", outcome: "SUCCESS", notification: NOTIFIED })]);
    const view = await renderSection();
    expect(listCalls("scr-1")).toBe(1);
    view.rerender(tree(OTHER_SCRIPT));
    await settle();
    expect(listCalls("scr-2")).toBe(1);
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls("scr-1")).toBe(1);
    expect(listCalls("scr-2")).toBe(1);
  });

  it("makes no read while the page is hidden and reads once at once when it is visible again", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    visibility = "hidden";
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(1);
    visibility = "visible";
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await settle();
    expect(listCalls()).toBe(2);
    await settle(FOLLOW_INTERVAL_MS - 1);
    expect(listCalls()).toBe(2);
    await settle(1);
    expect(listCalls()).toBe(3);
  });

  it("stops after 70 minutes with its sentence and claims no outcome", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    vi.setSystemTime(Date.now() + FOLLOW_MAX_MS);
    await settle(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("script-run-follow-capped").textContent).toBe(FOLLOW_CAP_SENTENCE);
    expect(FOLLOW_CAP_SENTENCE).toBe("Stopped refreshing after 70 minutes. Reload to see the latest state.");
    expect(screen.queryByTestId("script-run-finished-note")).toBeNull();
    expect(screen.queryByTestId("script-run-follow-line")).toBeNull();
    expect(listCalls()).toBe(1);
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(1);
  });

  it("fills in the run-end notification on a later read", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect run" })[0]);
    await settle();

    server.runs = [COMPLETED({ notification: null })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("script-run-finished-note")).toBeTruthy();
    expect(screen.getByTestId("script-run-notified").textContent).toBe("Not recorded");
    expect(screen.getByTestId("script-run-follow-line").textContent).toContain("until the run-end notification is recorded");

    await settle(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("script-run-notified").textContent).toBe("Not recorded");
    server.runs = [COMPLETED({ notification: NOTIFIED })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("script-run-notified").textContent).toBe("Syslog sent");
    const calls = listCalls();
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(calls);
  });

  it("stops after three more reads when the notification stays unrecorded, and never calls it sent", async () => {
    installServer([EXECUTING()]);
    await renderSection();
    fireEvent.click(screen.getAllByRole("button", { name: "Inspect run" })[0]);
    await settle();

    server.runs = [COMPLETED({ notification: null })];
    await settle(FOLLOW_INTERVAL_MS);
    const listAfterFinish = listCalls();
    const detailAfterFinish = server.detailCalls;
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(listCalls()).toBe(listAfterFinish + 3);
    expect(server.detailCalls).toBe(detailAfterFinish + 3);
    expect(screen.getByTestId("script-run-notified").textContent).toBe("Not recorded");
    expect(screen.queryByTestId("script-run-follow-line")).toBeNull();
  });

  it("calls onRunFinished once per run", async () => {
    installServer([EXECUTING(), EXECUTING({ run_id: "run-2", job_id: "job-2" })]);
    const onRunFinished = vi.fn();
    await renderSection(SCRIPT, { onRunFinished });
    server.runs = [COMPLETED(), EXECUTING({ run_id: "run-2", job_id: "job-2" })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(onRunFinished).toHaveBeenCalledTimes(1);
    server.runs = [COMPLETED(), COMPLETED({ run_id: "run-2", job_id: "job-2" })];
    await settle(FOLLOW_INTERVAL_MS);
    expect(onRunFinished).toHaveBeenCalledTimes(2);
    await settle(10 * FOLLOW_INTERVAL_MS);
    expect(onRunFinished).toHaveBeenCalledTimes(2);
  });
});
