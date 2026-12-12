import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { JobLogsPanel } from "../src/product-modules/operations/JobLogsPanel";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: the Jobs screen run detail reads like the Script screen's (failure words, expired output, trigger,
// credential references, checksum), and the run history says when it is cut and can be widened (contract 3.3, 3.6;
// amendment 2026-12-09 section 3). Synthetic values only.

const OPERATOR_SESSION: SessionInfo = {
  displayName: "netops",
  roleTokens: ["role:operator"],
  canReadAdministration: false,
  permissions: ["Devices", "Config", "Compliance", "Operations"],
  onSignOut: () => {},
};

const AIVIEW_SESSION: SessionInfo = {
  displayName: "aiview",
  roleTokens: ["role:viewer", "role:replay_viewer"],
  canReadAdministration: false,
  permissions: ["Devices", "Config", "Compliance", "Policy", "PacketAnalysis"],
  onSignOut: () => {},
};

const SCRIPT: ScriptSummary = {
  script_id: "scr-words-01",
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
  credential_refs: ["cred-ref-alpha"],
  notify: "none",
  run_as: "role:operator",
  created_by_actor_fingerprint: "USR-0a1b2c3d4e",
  created_at: "2026-12-01T08:00:00Z",
  updated_at: "2026-12-01T09:30:00Z",
  warnings: [],
  versions: [],
};

const RUN: ScriptRunSummary = {
  job_id: "run-701",
  run_id: "run-701",
  script_id: SCRIPT.script_id,
  version: 2,
  state: "FAILED",
  outcome: "FAILURE",
  trigger_kind: "SCHEDULED",
  scheduled_slot: "2026-12-10T02:00:00Z",
  run_as: "role:operator",
  requested_by: "system:script_scheduler",
  requested_at: "2026-12-10T02:00:01Z",
  started_at: "2026-12-10T02:00:02Z",
  finished_at: "2026-12-10T02:00:06Z",
  duration_ms: 4000,
  exit_code: null,
  stdout_bytes: 0,
  stderr_bytes: 0,
  stdout_truncated: false,
  stderr_truncated: false,
  has_output: false,
  output_sha256: null,
  output_size_bytes: null,
  output_tail: null,
  egress: ["192.0.2.10:443"],
  egress_device_targets: ["DEV-TANGO-04"],
  credential_refs_used: [],
  failure_reason: null,
};

const OK_BODY = (body: unknown, masked = false) =>
  Promise.resolve(
    new Response(JSON.stringify(body), { status: 200, headers: masked ? { "X-Nexus-Masked": "true" } : {} }),
  );

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-12T08:00:00Z"));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetSharedApiCache();
  window.history.replaceState(null, "", "/");
});

/** Opens the Jobs run detail of `run` (a script_run row) and returns the calls the page made. */
async function openJobsDetail(
  run: ScriptRunSummary,
  session: SessionInfo,
  options: { retentionDays?: number | null; masked?: boolean } = {},
): Promise<string[]> {
  const calls: string[] = [];
  const masked = options.masked === true;
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url.startsWith("/api/v2/jobs/stats")) {
        return OK_BODY({ total: 1, total_24h: 1, completed_24h: 0, failed_24h: 1, running: 0, by_state: { FAILED: 1 } }, masked);
      }
      if (url.startsWith("/api/v2/jobs/facets")) return OK_BODY({ states: ["FAILED"], job_types: ["script_run"] }, masked);
      if (url.startsWith("/api/v2/jobs")) {
        return OK_BODY(
          {
            items: [
              {
                job_id: run.run_id,
                job_type: "script_run",
                device_name: SCRIPT.name,
                target_kind: "script",
                target_ref: `${SCRIPT.script_id}@2`,
                state: "FAILED",
                outcome: "FAILURE",
                submitted_at: "2026-12-10T02:00:01Z",
                finished_at: "2026-12-10T02:00:06Z",
                duration_ms: 4000,
                has_transcript: false,
              },
            ],
            page: 1,
            page_size: 50,
            total: 1,
          },
          masked,
        );
      }
      if (url === "/devices") return OK_BODY({ devices: [] }, masked);
      if (url === `/api/v2/scripts/runs/${run.run_id}`) return OK_BODY(run, masked);
      if (url === "/api/v2/scripts/settings") {
        if (options.retentionDays === undefined || options.retentionDays === null) {
          return Promise.resolve(new Response("{}", { status: 403 }));
        }
        return OK_BODY({
          output_retention_days: options.retentionDays,
          default_output_retention_days: 30,
          min_output_retention_days: 1,
          max_output_retention_days: 365,
          stored: true,
          updated_at: null,
        });
      }
      return Promise.resolve(new Response("{}", { status: 404 }));
    }),
  );
  render(
    <ThemeProvider theme={m3Theme}>
      <SessionContext.Provider value={session}>
        <JobLogsPanel />
      </SessionContext.Provider>
    </ThemeProvider>,
  );
  const table = await screen.findByRole("table", { name: "Job logs" });
  fireEvent.click(within(table).getByText(SCRIPT.name).closest("tr")!);
  await screen.findByTestId("job-script-run-detail");
  return calls;
}

describe("Jobs screen script run detail: the Script screen's words", () => {
  it("words OUTPUT_NOT_STORED and an unresolved credential, keeping the token, instead of the raw reason", async () => {
    await openJobsDetail(
      { ...RUN, failure_reason: "EXIT_CODE_2; OUTPUT_NOT_STORED; START_REFUSED:SCRIPT_CREDENTIAL_UNRESOLVED" },
      OPERATOR_SESSION,
    );
    const alert = await screen.findByTestId("job-script-failure-reason");
    expect(alert).toHaveTextContent(/^Failure reason:/);
    const lines = within(alert)
      .getAllByTestId("job-script-failure-part")
      .map((el) => el.textContent ?? "");
    expect(lines).toEqual([
      "The script ended with exit code 2 (EXIT_CODE_2)",
      "The full output could not be stored for download; only the inline output tail and the byte counts are kept (OUTPUT_NOT_STORED)",
      "A credential reference declared by this script version could not be resolved, so the service refused this start attempt before dispatch (START_REFUSED:SCRIPT_CREDENTIAL_UNRESOLVED)",
    ]);
    expect(within(alert).getByTestId("job-script-failure-attempt-refused")).toHaveTextContent(
      /^This start attempt was refused before dispatch/,
    );
    // The raw joined string is not printed as one line any more.
    expect(alert).not.toHaveTextContent("OUTPUT_NOT_STORED; START_REFUSED");
  });

  it("prints a part it does not recognise as stored", async () => {
    await openJobsDetail({ ...RUN, failure_reason: "SOMETHING_NEW" }, OPERATOR_SESSION);
    const alert = await screen.findByTestId("job-script-failure-reason");
    expect(within(alert).getByTestId("job-script-failure-part")).toHaveTextContent(/^SOMETHING_NEW$/);
  });

  it("says the output expired with the stored retention days, and offers no download", async () => {
    const expired: ScriptRunSummary = {
      ...RUN,
      state: "COMPLETED",
      outcome: "SUCCESS",
      has_output: true,
      output_expired: true,
      output_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      output_size_bytes: 2048,
    };
    await openJobsDetail(expired, OPERATOR_SESSION, { retentionDays: 7 });
    await waitFor(() => expect(screen.getByTestId("job-script-output-expired")).toHaveTextContent("Output expired (kept 7 days)"));
    expect(screen.queryByRole("button", { name: /Download run output/i })).toBeNull();
    expect(screen.queryByTestId("job-script-output-download-section")).toBeNull();
    // An expired output records no checksum line of a stored artefact.
    expect(screen.getByTestId("job-script-stored-output")).toHaveTextContent("Output expired");
    expect(screen.queryByTestId("job-script-stored-output-checksum")).toBeNull();
  });

  it("keeps the expired sentence number-free when the retention cannot be read", async () => {
    const expired: ScriptRunSummary = { ...RUN, state: "COMPLETED", outcome: "SUCCESS", has_output: true, output_expired: true };
    await openJobsDetail(expired, OPERATOR_SESSION, { retentionDays: null });
    const sentence = await screen.findByTestId("job-script-output-expired");
    expect(sentence.textContent).toBe("Output expired");
  });

  it("does not read the retention for a run whose output has not expired", async () => {
    const calls = await openJobsDetail({ ...RUN, state: "COMPLETED", outcome: "SUCCESS" }, OPERATOR_SESSION);
    expect(calls).not.toContain("/api/v2/scripts/settings");
    expect(screen.queryByTestId("job-script-output-expired")).toBeNull();
  });

  it("renders the trigger, the credential references and the recorded checksum lines", async () => {
    const stored: ScriptRunSummary = {
      ...RUN,
      state: "COMPLETED",
      outcome: "SUCCESS",
      has_output: true,
      output_tail: "checked FW-TANGO-04 (192.0.2.10): ok\n",
      output_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      output_size_bytes: 2048,
      credential_refs_used: ["cred-ref-alpha", "cred-ref-beta"],
    };
    await openJobsDetail(stored, OPERATOR_SESSION);
    expect(await screen.findByTestId("job-script-trigger")).toHaveTextContent(/Trigger\s*Scheduled, slot /);
    expect(screen.getByTestId("job-script-credential-refs")).toHaveTextContent("cred-ref-alpha, cred-ref-beta");
    expect(screen.getByTestId("job-script-stored-output-size")).toHaveTextContent("2,048 bytes");
    expect(screen.getByTestId("job-script-stored-output")).toHaveTextContent("SHA-256 of the stored output, before encryption");
    expect(screen.getByTestId("job-script-stored-output-checksum")).toHaveTextContent(stored.output_sha256 as string);
  });

  it("words a manual trigger and a run with no stored output", async () => {
    await openJobsDetail({ ...RUN, trigger_kind: "MANUAL", scheduled_slot: null, requested_by: "USR-0a1b2c3d4e" }, OPERATOR_SESSION);
    expect(await screen.findByTestId("job-script-trigger")).toHaveTextContent(/Run now, requested by /);
    expect(screen.getByTestId("job-script-stored-output")).toHaveTextContent("No stored output artefact for this run.");
    expect(screen.getByTestId("job-script-credential-refs")).toHaveTextContent("None");
  });

  it("keeps the output masked for an aiview session: no tail, no download, no expired sentence", async () => {
    const expired: ScriptRunSummary = {
      ...RUN,
      state: "COMPLETED",
      outcome: "SUCCESS",
      has_output: true,
      output_expired: true,
      failure_reason: "OUTPUT_NOT_STORED",
    };
    await openJobsDetail(expired, AIVIEW_SESSION, { masked: true });
    expect(await screen.findByTestId("job-script-output-gated")).toHaveTextContent(/withheld in masked \(aiview\)/i);
    expect(screen.queryByTestId("job-script-output-expired")).toBeNull();
    expect(screen.queryByTestId("job-script-output-tail")).toBeNull();
    expect(screen.queryByRole("button", { name: /Download run output/i })).toBeNull();
    // The words are not output: they are shown, as the Script screen shows them.
    expect(within(screen.getByTestId("job-script-failure-reason")).getByTestId("job-script-failure-part")).toHaveTextContent(
      "(OUTPUT_NOT_STORED)",
    );
  });
});

function runN(n: number): ScriptRunSummary {
  return { ...RUN, job_id: `run-${n}`, run_id: `run-${n}`, state: "COMPLETED", outcome: "SUCCESS" };
}

function renderRuns() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <SessionContext.Provider value={OPERATOR_SESSION}>
        <ScriptRunsSection script={SCRIPT} canRun runnerAvailable canReadOutput isMasked={false} externalRun={null} />
      </SessionContext.Provider>
    </ThemeProvider>,
  );
}

describe("Script run history: the cut is said and can be widened", () => {
  it("shows the cut notice, widens to 499 on request and drops the notice when nothing older exists", async () => {
    const urls: string[] = [];
    const first = Array.from({ length: 100 }, (_, i) => runN(i));
    const wider = Array.from({ length: 130 }, (_, i) => runN(i));
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        urls.push(url);
        if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) {
          return OK_BODY({ script_id: SCRIPT.script_id, runs: first, limit: 100, truncated: true });
        }
        if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs?limit=499`) {
          return OK_BODY({ script_id: SCRIPT.script_id, runs: wider, limit: 499, truncated: false });
        }
        return OK_BODY({});
      }),
    );
    renderRuns();
    const notice = await screen.findByTestId("script-runs-truncated");
    expect(notice).toHaveTextContent("Showing the newest 100 runs; older runs exist.");
    expect(within(notice).getByRole("link", { name: "Open all runs in Jobs" })).toHaveAttribute(
      "href",
      `?screen=operations&tab=jobs&script_id=${SCRIPT.script_id}`,
    );

    fireEvent.click(within(notice).getByRole("button", { name: "Show up to 499" }));
    await waitFor(() => expect(screen.queryByTestId("script-runs-truncated")).toBeNull());
    expect(urls).toContain(`/api/v2/scripts/${SCRIPT.script_id}/runs?limit=499`);
    const table = screen.getByRole("table", { name: "Script runs table" });
    expect(within(table).getAllByRole("button", { name: "Inspect run" })).toHaveLength(130);
  });

  it("keeps the notice at the largest cut but offers no further widening", async () => {
    const all = Array.from({ length: 499 }, (_, i) => runN(i));
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.startsWith(`/api/v2/scripts/${SCRIPT.script_id}/runs`)) {
          return OK_BODY({ script_id: SCRIPT.script_id, runs: all, limit: 499, truncated: true });
        }
        return OK_BODY({});
      }),
    );
    renderRuns();
    const notice = await screen.findByTestId("script-runs-truncated");
    expect(notice).toHaveTextContent("Showing the newest 499 runs; older runs exist.");
    expect(within(notice).queryByRole("button", { name: "Show up to 499" })).toBeNull();
    expect(within(notice).getByRole("link", { name: "Open all runs in Jobs" })).toBeInTheDocument();
  });

  it("shows no notice when the answer is not cut or carries no cut keys", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) {
          return OK_BODY({ script_id: SCRIPT.script_id, runs: [runN(1)], limit: 100, truncated: false });
        }
        return OK_BODY({});
      }),
    );
    renderRuns();
    await screen.findByRole("table", { name: "Script runs table" });
    expect(screen.queryByTestId("script-runs-truncated")).toBeNull();
  });
});

describe("Jobs screen script run detail: device egress warning", () => {
  it("shows the direct-path warning and the opaque id", async () => {
    await openJobsDetail(RUN, OPERATOR_SESSION);
    const box = await screen.findByTestId("job-script-device-egress");
    expect(box).toHaveTextContent("Enrolled device egress (1): direct path outside Overwatch command gates");
    expect(screen.getByTestId("job-script-device-egress-ids")).toHaveTextContent(/^DEV-TANGO-04$/);
  });

  it("counts two ids as 2", async () => {
    await openJobsDetail({ ...RUN, egress_device_targets: ["DEV-TANGO-04", "DEV-JULIET-06"] }, AIVIEW_SESSION, { masked: true });
    expect(await screen.findByTestId("job-script-device-egress")).toHaveTextContent("Enrolled device egress (2)");
    expect(screen.getByTestId("job-script-device-egress-ids")).toHaveTextContent("DEV-TANGO-04, DEV-JULIET-06");
  });

  it("prints nothing for an empty list", async () => {
    await openJobsDetail({ ...RUN, egress_device_targets: [] }, OPERATOR_SESSION);
    await screen.findByTestId("job-script-integrity");
    expect(screen.queryByTestId("job-script-device-egress")).toBeNull();
    expect(screen.queryByText(/direct path/i)).toBeNull();
  });

  it("prints nothing when the field is absent (an old run record)", async () => {
    const { egress_device_targets: _omitted, ...old } = RUN;
    await openJobsDetail(old as unknown as ScriptRunSummary, OPERATOR_SESSION);
    await screen.findByTestId("job-script-integrity");
    expect(screen.queryByTestId("job-script-device-egress")).toBeNull();
    expect(screen.queryByText(/direct path/i)).toBeNull();
  });
});

