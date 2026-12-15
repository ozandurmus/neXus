import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import { scriptRunFailureParts, startAttemptRefused } from "../src/product-modules/operations/scriptRunFailureWords";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution run detail: the stored failure reason is read as a cause, the token stays visible.
// Synthetic values only.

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
  credential_refs: ["cred-ref-alpha"],
  notify: "none",
  run_as: "role:operator",
  created_by_actor_fingerprint: "USR-0a1b2c3d4e",
  created_at: "2026-11-18T08:00:00Z",
  updated_at: "2026-11-18T09:30:00Z",
  warnings: [],
  versions: [],
};

const RUN: ScriptRunSummary = {
  job_id: "run-101",
  run_id: "run-101",
  script_id: "scr-1",
  version: 2,
  state: "FAILED",
  outcome: "FAILURE",
  trigger_kind: "MANUAL",
  scheduled_slot: null,
  run_as: "role:operator",
  requested_by: "USR-0a1b2c3d4e",
  requested_at: "2026-11-18T11:00:00Z",
  started_at: "2026-11-18T11:00:02Z",
  finished_at: "2026-11-18T11:00:04Z",
  duration_ms: 2100,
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

afterEach(() => {
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

async function openRunDetail(reason: string | null) {
  const run: ScriptRunSummary = { ...RUN, failure_reason: reason };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      const ok = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) return ok({ script_id: SCRIPT.script_id, runs: [run] });
      if (url === `/api/v2/scripts/runs/${run.run_id}`) return ok(run);
      return ok({});
    }),
  );
  render(
    <ThemeProvider theme={m3Theme}>
      <ScriptRunsSection
        script={SCRIPT}
        canRun
        runnerAvailable
        canReadOutput
        isMasked={false}
        externalRun={null}
      />
    </ThemeProvider>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "Inspect run" }));
  await screen.findByTestId("script-run-detail");
  await waitFor(() => expect(screen.queryByText(/Loading run/i)).toBeNull());
}

async function failureLines(reason: string): Promise<string[]> {
  await openRunDetail(reason);
  const alert = await screen.findByTestId("script-run-failure-reason");
  expect(alert).toHaveTextContent(/^Failure reason:/);
  return within(alert)
    .getAllByTestId("script-run-failure-part")
    .map((el) => el.textContent ?? "");
}

describe("scriptRunFailureParts", () => {
  it("splits on '; ' and leaves an unrecognised part without a sentence", () => {
    expect(scriptRunFailureParts(null)).toEqual([]);
    expect(scriptRunFailureParts("")).toEqual([]);
    const parts = scriptRunFailureParts("EXIT_CODE_137; OUTPUT_NOT_STORED; SOMETHING_ELSE");
    expect(parts.map((p) => p.token)).toEqual(["EXIT_CODE_137", "OUTPUT_NOT_STORED", "SOMETHING_ELSE"]);
    expect(parts[0].sentence).toBe("The script ended with exit code 137");
    expect(parts[1].sentence).not.toBeNull();
    expect(parts[2].sentence).toBeNull();
  });

  it("words a refused start attempt only for refusals returned before any dispatch", () => {
    for (const code of [
      "SCRIPT_RUN_AS_NOT_ALLOWED",
      "SCRIPT_OR_VERSION_NOT_FOUND",
      "STORE_UNAVAILABLE",
      "SCRIPT_BODY_UNAVAILABLE",
      "SCRIPT_CREDENTIAL_UNRESOLVED",
      "SCRIPT_RUN_PERMISSION_REVOKED",
    ]) {
      expect(startAttemptRefused(`START_REFUSED:${code}`)).toMatch(/^This start attempt was refused before dispatch \(.+\)\. An earlier attempt of this run may still have started;/);
    }
    for (const code of [
      "SCRIPT_RUN_ALREADY_DISPATCHED",
      "SCRIPT_RUN_LEASE_MISMATCH",
      "SCRIPT_RUN_ALREADY_CLOSED",
      "SCRIPT_RUN_NOT_FOUND",
      "SCRIPT_RUNNER_REQUEST_INVALID",
      "SCRIPT_RUNNER_TOKEN_REFUSED",
      "UNKNOWN_CODE",
    ]) {
      expect(startAttemptRefused(`START_REFUSED:${code}`)).toBeNull();
    }
    expect(startAttemptRefused("START_FAILED")).toBeNull();
    expect(startAttemptRefused("EXIT_CODE_1; OUTPUT_NOT_STORED")).toBeNull();
    expect(startAttemptRefused("INTERRUPTED")).toBeNull();
    expect(startAttemptRefused(null)).toBeNull();
  });
});

describe("ScriptRunsSection failure reason in words", () => {
  it.each([
    ["TIMED_OUT", "The run went past its timeout and was killed (TIMED_OUT)"],
    ["POD_FAILED", "The run's pod failed before an exit code was read (POD_FAILED)"],
    ["POD_FAILED:Evicted", "The run's pod failed before an exit code was read: Evicted (POD_FAILED:Evicted)"],
    ["START_FAILED", "The worker's request to start the run failed; whether the run was dispatched is not known (START_FAILED)"],
    ["INTERRUPTED", "The worker was interrupted while the run was in progress (INTERRUPTED)"],
    [
      "EXECUTION_ERROR:IOException",
      "The worker failed while running the script: IOException (EXECUTION_ERROR:IOException)",
    ],
    [
      "OUTPUT_NOT_STORED",
      "The full output could not be stored for download; only the inline output tail and the byte counts are kept (OUTPUT_NOT_STORED)",
    ],
    [
      "OUTPUT_WITHHELD_CREDENTIAL_UNRESOLVED",
      "The output was withheld because a credential this script declares could not be resolved when the run ended; nothing of it is stored (OUTPUT_WITHHELD_CREDENTIAL_UNRESOLVED)",
    ],
  ])("renders %s as a sentence and keeps the token", async (reason, expected) => {
    expect(await failureLines(reason)).toEqual([expected]);
  });

  it.each([
    ["SCRIPT_RUN_AS_NOT_ALLOWED", true],
    ["SCRIPT_OR_VERSION_NOT_FOUND", true],
    ["STORE_UNAVAILABLE", true],
    ["SCRIPT_BODY_UNAVAILABLE", true],
    ["SCRIPT_CREDENTIAL_UNRESOLVED", true],
    ["SCRIPT_RUN_PERMISSION_REVOKED", true],
    ["SCRIPT_RUN_ALREADY_DISPATCHED", false],
    ["SCRIPT_RUN_NOT_FOUND", false],
    ["SCRIPT_RUN_LEASE_MISMATCH", false],
    ["SCRIPT_RUN_ALREADY_CLOSED", false],
    ["SCRIPT_RUNNER_REQUEST_INVALID", false],
    ["SCRIPT_RUNNER_TOKEN_REFUSED", false],
  ])("renders START_REFUSED:%s as a sentence and keeps the token; attempt banner %s", async (code, banner) => {
    const lines = await failureLines(`START_REFUSED:${code}`);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(new RegExp(`\\(START_REFUSED:${code}\\)$`));
    expect(lines[0].length).toBeGreaterThan(`(START_REFUSED:${code})`.length + 10);
    if (banner) {
      expect(screen.getByTestId("script-run-failure-attempt-refused")).toHaveTextContent(/^This start attempt was refused before dispatch \(.+\)\. An earlier attempt of this run may still have started; check the run's session and output before treating it as not run\.$/);
    } else {
      expect(screen.queryByTestId("script-run-failure-attempt-refused")).toBeNull();
    }
  });

  it("keeps the exit code number as text", async () => {
    expect(await failureLines("EXIT_CODE_3")).toEqual(["The script ended with exit code 3 (EXIT_CODE_3)"]);
    expect(screen.queryByTestId("script-run-failure-attempt-refused")).toBeNull();
  });

  it("keeps a multi-digit exit code", async () => {
    expect(await failureLines("EXIT_CODE_137")).toEqual(["The script ended with exit code 137 (EXIT_CODE_137)"]);
  });

  it("renders one line per part", async () => {
    const lines = await failureLines("EXIT_CODE_2; OUTPUT_NOT_STORED");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe("The script ended with exit code 2 (EXIT_CODE_2)");
    expect(lines[1]).toMatch(/\(OUTPUT_NOT_STORED\)$/);
  });

  it("words a credential refusal as one refused attempt and never names a reference value", async () => {
    const lines = await failureLines("START_REFUSED:SCRIPT_CREDENTIAL_UNRESOLVED");
    expect(lines[0]).toContain("could not be resolved");
    expect(screen.getByTestId("script-run-failure-attempt-refused")).toHaveTextContent("a declared credential reference could not be resolved");
    expect(screen.getByTestId("script-run-failure-reason").textContent).not.toContain("cred-ref-alpha");
  });

  it.each([
    "SCRIPT_RUN_AS_NOT_ALLOWED",
    "SCRIPT_OR_VERSION_NOT_FOUND",
    "STORE_UNAVAILABLE",
    "SCRIPT_BODY_UNAVAILABLE",
    "SCRIPT_CREDENTIAL_UNRESOLVED",
    "SCRIPT_RUN_PERMISSION_REVOKED",
    "SCRIPT_RUN_ALREADY_DISPATCHED",
    "SCRIPT_RUN_NOT_FOUND",
    "SCRIPT_RUN_LEASE_MISMATCH",
    "SCRIPT_RUN_ALREADY_CLOSED",
    "SCRIPT_RUNNER_REQUEST_INVALID",
    "SCRIPT_RUNNER_TOKEN_REFUSED",
  ])("never says the run did not start or never ran for START_REFUSED:%s", async (code) => {
    await failureLines(`START_REFUSED:${code}`);
    expect(screen.getByTestId("script-run-failure-reason").textContent).not.toMatch(/did not start|never ran/i);
  });

  it("prints an unrecognised part and an unrecognised refusal code verbatim, without a sentence", async () => {
    const lines = await failureLines("SOMETHING_ELSE:odd value; START_REFUSED:SCRIPT_NEW_CODE");
    expect(lines).toEqual(["SOMETHING_ELSE:odd value", "START_REFUSED:SCRIPT_NEW_CODE"]);
    expect(screen.getByTestId("script-run-failure-reason").textContent).not.toContain("UNKNOWN");
  });

  it("renders no alert without a failure reason", async () => {
    await openRunDetail(null);
    expect(screen.queryByTestId("script-run-failure-reason")).toBeNull();
  });
});
