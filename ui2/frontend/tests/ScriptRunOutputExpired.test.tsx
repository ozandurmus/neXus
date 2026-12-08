import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import {
  NO_STORED_OUTPUT_SENTENCE,
  outputExpiredSentence,
  scriptRunOutputExpired,
  scriptRunStoredOutput,
} from "../src/product-modules/operations/scriptRunIntegrityLines";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: output older than 30 days is never served (PO 2026-11-30, B2 clause 2). The run detail says
// "Output expired (kept N days)" (N is the stored retention, default 30) instead of an empty box or a download button that would answer 410. Synthetic values only.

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

const SHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SLOT = "2026-11-18T11:00:00Z";

const RUN: ScriptRunSummary = {
  job_id: "run-101",
  run_id: "run-101",
  script_id: "scr-1",
  version: 2,
  state: "SUCCEEDED",
  outcome: "SUCCESS",
  trigger_kind: "MANUAL",
  scheduled_slot: null,
  run_as: "role:operator",
  requested_by: "USR-0a1b2c3d4e",
  requested_at: "2026-11-18T11:00:00Z",
  started_at: "2026-11-18T11:00:02Z",
  finished_at: "2026-11-18T11:00:04Z",
  duration_ms: 2100,
  exit_code: 0,
  stdout_bytes: 10,
  stderr_bytes: 0,
  stdout_truncated: false,
  stderr_truncated: false,
  has_output: true,
  output_sha256: SHA,
  output_size_bytes: 2048,
  output_tail: null,
  egress: [],
  egress_device_targets: [],
  credential_refs_used: [],
  failure_reason: null,
};

afterEach(() => {
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

async function openRunDetail(run: ScriptRunSummary, isMasked = false, outputText = "x", retentionDays: number | null = 30) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      const ok = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) return ok({ script_id: SCRIPT.script_id, runs: [run] });
      if (url === `/api/v2/scripts/runs/${run.run_id}`) return ok(run);
      if (url === `/api/v2/scripts/runs/${run.run_id}/output`) return Promise.resolve(new Response(outputText, { status: 200 }));
      return ok({});
    }),
  );
  render(
    <ThemeProvider theme={m3Theme}>
      <ScriptRunsSection script={SCRIPT} canRun runnerAvailable canReadOutput isMasked={isMasked} externalRun={null} outputRetentionDays={retentionDays} />
    </ThemeProvider>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "Inspect run" }));
  await screen.findByTestId("script-run-detail");
  await waitFor(() => expect(screen.queryByText(/Loading run/i)).toBeNull());
}


const EXPIRED = { ...RUN, output_expired: true, output_tail: null };

describe("scriptRunOutputExpired", () => {
  it("is true only when the server says so and the run had output", () => {
    expect(outputExpiredSentence(30)).toBe("Output expired (kept 30 days)");
    expect(scriptRunOutputExpired(EXPIRED)).toBe(true);
    expect(scriptRunOutputExpired({ ...EXPIRED, has_output: false })).toBe(true);
    expect(scriptRunOutputExpired({ ...RUN, output_expired: false })).toBe(false);
    expect(scriptRunOutputExpired(RUN)).toBe(false);
    expect(
      scriptRunOutputExpired({ ...EXPIRED, has_output: false, stdout_bytes: 0, stderr_bytes: 0, output_tail: null }),
    ).toBe(false);
  });

  it("replaces the stored size and checksum with the sentence", () => {
    expect(scriptRunStoredOutput(EXPIRED, false, 30)).toEqual({ kind: "expired", sentence: outputExpiredSentence(30) });
    expect(
      scriptRunStoredOutput({ ...RUN, has_output: false, stdout_bytes: 0, output_expired: true }, false),
    ).toEqual({ kind: "none", sentence: NO_STORED_OUTPUT_SENTENCE });
  });
});

describe("outputExpiredSentence", () => {
  it("names the stored days, one day in the singular, and no number when the days are unknown", () => {
    expect(outputExpiredSentence(7)).toBe("Output expired (kept 7 days)");
    expect(outputExpiredSentence(365)).toBe("Output expired (kept 365 days)");
    expect(outputExpiredSentence(1)).toBe("Output expired (kept 1 day)");
    expect(outputExpiredSentence(null)).toBe("Output expired");
    expect(outputExpiredSentence(undefined)).toBe("Output expired");
  });
});

describe("run detail of an expired output", () => {
  it("names the stored retention, not a fixed 30", async () => {
    await openRunDetail({ ...EXPIRED, output_tail: null }, false, "x", 7);
    expect(screen.getByTestId("script-run-output-expired")).toHaveTextContent("Output expired (kept 7 days)");
    expect(screen.getByTestId("script-run-stored-output")).toHaveTextContent("Output expired (kept 7 days)");
  });

  it("says the output expired and offers neither a tail nor a download", async () => {
    await openRunDetail({ ...EXPIRED, output_tail: null });
    expect(screen.getByTestId("script-run-output-expired")).toHaveTextContent("Output expired (kept 30 days)");
    expect(screen.getByTestId("script-run-stored-output")).toHaveTextContent("Output expired (kept 30 days)");
    expect(screen.queryByTestId("script-run-output-tail")).toBeNull();
    expect(screen.queryByTestId("script-run-stored-output-checksum")).toBeNull();
    expect(screen.queryByRole("button", { name: "Download run output" })).toBeNull();
  });

  it("keeps the tail and the download for a run inside the retention", async () => {
    await openRunDetail({ ...RUN, output_expired: false, output_tail: "synthetic tail line" });
    expect(screen.queryByTestId("script-run-output-expired")).toBeNull();
    expect(screen.getByTestId("script-run-output-tail")).toHaveTextContent("synthetic tail line");
    expect(screen.getByRole("button", { name: "Download run output" })).toBeTruthy();
  });
});
