import { fireEvent, render, screen, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import { m3Theme } from "../src/theme/m3Theme";

const SESSION: SessionInfo = {
  displayName: "netops",
  roleTokens: ["role:operator"],
  canReadAdministration: false,
  permissions: ["Devices", "Config", "Compliance", "Operations"],
  onSignOut: () => {},
};

const SCRIPT: ScriptSummary = {
  script_id: "scr-alpha-01",
  name: "dr-sync-verify",
  kind: "sh",
  current_version: 3,
  sha256: "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
  size_bytes: 256,
  secret_findings: { count: 0, line_numbers: [], findings: [] },
  enabled: true,
  schedule: "0 2 * * *",
  next_five_fires: [],
  timeout_s: 300,
  egress: ["192.0.2.10:443"],
  egress_device_targets: ["DEV-TANGO-04"],
  credential_refs: [],
  notify: "none",
  run_as: "role:operator",
  created_by_actor_fingerprint: "USR-0a1b2c3d4e",
  created_at: "2026-11-25T08:00:00Z",
  updated_at: "2026-11-25T08:30:00Z",
  warnings: [],
  versions: [],
};

function run(id: string, state: string, outcome: string | null): ScriptRunSummary {
  return {
    job_id: id,
    run_id: id,
    script_id: SCRIPT.script_id,
    version: 3,
    state,
    outcome,
    trigger_kind: "MANUAL",
    scheduled_slot: null,
    run_as: "role:operator",
    requested_by: "USR-0a1b2c3d4e",
    requested_at: "2026-11-25T02:00:01Z",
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
    output_size_bytes: 0,
    output_tail: null,
    egress: [],
    egress_device_targets: [],
    credential_refs_used: [],
    failure_reason: null,
  } as ScriptRunSummary;
}

const RUNS = [
  run("run-501", "COMPLETED", "SUCCESS"),
  run("run-502", "COMPLETED", null),
  run("run-503", "OUTCOME_UNKNOWN", "SUCCESS"),
  run("run-504", "FAILED", "FAILURE"),
];

afterEach(() => {
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

describe("ScriptRunsSection status pill", () => {
  it("shows green only for COMPLETED + SUCCESS and uses the same words in the list and the run detail", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) {
          return Promise.resolve(new Response(JSON.stringify({ script_id: SCRIPT.script_id, runs: RUNS }), { status: 200 }));
        }
        const hit = RUNS.find((r) => url === `/api/v2/scripts/runs/${r.run_id}`);
        if (hit) return Promise.resolve(new Response(JSON.stringify(hit), { status: 200 }));
        return Promise.resolve(new Response("{}", { status: 404 }));
      }),
    );

    render(
      <ThemeProvider theme={m3Theme}>
        <SessionContext.Provider value={SESSION}>
          <ScriptRunsSection script={SCRIPT} canRun runnerAvailable canReadOutput isMasked={false} externalRun={null} />
        </SessionContext.Provider>
      </ThemeProvider>,
    );

    const history = await screen.findByTestId("script-run-history");
    const table = await within(history).findByRole("table", { name: "Script runs table" });
    const pillOf = (id: string) => {
      const row = within(table).getByText(id).closest("tr")!;
      const pill = row.querySelector("[data-pill]") as HTMLElement;
      return { row, tone: pill.getAttribute("data-pill"), text: pill.textContent };
    };

    expect(pillOf("run-501")).toMatchObject({ tone: "ok", text: "SUCCESS" });
    expect(pillOf("run-502")).toMatchObject({ tone: "warn", text: "COMPLETED · outcome not recorded" });
    expect(pillOf("run-503")).toMatchObject({
      tone: "warn",
      text: "OUTCOME_UNKNOWN · SUCCESS (state and outcome disagree)",
    });
    expect(pillOf("run-504")).toMatchObject({ tone: "bad", text: "FAILURE" });
    expect(table.querySelectorAll('[data-pill="ok"]')).toHaveLength(1);

    fireEvent.click(within(pillOf("run-503").row).getByRole("button", { name: "Inspect run" }));
    const detail = await within(history).findByTestId("script-run-detail");
    const detailPill = detail.querySelector("[data-pill]") as HTMLElement;
    expect(detailPill.getAttribute("data-pill")).toBe("warn");
    expect(detailPill.textContent).toBe("OUTCOME_UNKNOWN · SUCCESS (state and outcome disagree)");
  });
});
