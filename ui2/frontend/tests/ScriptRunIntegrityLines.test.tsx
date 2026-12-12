import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache, type ScriptRunSummary, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import {
  NO_STORED_OUTPUT_SENTENCE,
  OUTPUT_CHECKSUM_LABEL,
  scriptRunDeviceEgressWarning,
  scriptRunDownloadSizeNote,
  scriptRunStoredOutput,
  scriptRunTriggerLine,
} from "../src/product-modules/operations/scriptRunIntegrityLines";
import { formatStamp } from "../src/ui-kit/time";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution run detail: trigger and slot, the stored output's recorded size and checksum. Synthetic values only.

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

async function openRunDetail(run: ScriptRunSummary, isMasked = false, outputText = "x") {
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
      <ScriptRunsSection script={SCRIPT} canRun runnerAvailable canReadOutput isMasked={isMasked} externalRun={null} />
    </ThemeProvider>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "Inspect run" }));
  await screen.findByTestId("script-run-detail");
  await waitFor(() => expect(screen.queryByText(/Loading run/i)).toBeNull());
}

describe("scriptRunTriggerLine", () => {
  it("names the slot of a scheduled run, and never invents one", () => {
    const scheduled = { ...RUN, trigger_kind: "SCHEDULED", scheduled_slot: SLOT };
    expect(scriptRunTriggerLine(scheduled, false)).toBe(`Scheduled, slot ${formatStamp(SLOT)}`);
    expect(scriptRunTriggerLine({ ...scheduled, scheduled_slot: null }, false)).toBe("Scheduled, slot not recorded");
    expect(scriptRunTriggerLine({ ...scheduled, scheduled_slot: null }, true)).toBe("Scheduled, slot -");
  });

  it("names the actor of a manual run and prints any other value as it came", () => {
    expect(scriptRunTriggerLine(RUN, false)).toBe("Run now, requested by USR-0a1b2c3d4e");
    expect(scriptRunTriggerLine({ ...RUN, trigger_kind: "RETRY" }, false)).toBe("RETRY");
  });
});

describe("scriptRunDeviceEgressWarning", () => {
  it("says nothing for an empty or an absent list, never that there was no direct path", () => {
    expect(scriptRunDeviceEgressWarning({ egress_device_targets: [] })).toBeNull();
    expect(scriptRunDeviceEgressWarning({})).toBeNull();
    expect(scriptRunDeviceEgressWarning({ egress_device_targets: undefined })).toBeNull();
  });

  it("words one id with the script form's sentence and the product name", () => {
    expect(scriptRunDeviceEgressWarning({ egress_device_targets: ["DEV-TANGO-04"] })).toEqual({
      headline: "Enrolled device egress (1): direct path outside Overwatch command gates",
      ids: ["DEV-TANGO-04"],
    });
  });

  it("counts many ids and keeps their order", () => {
    const warning = scriptRunDeviceEgressWarning({ egress_device_targets: ["DEV-TANGO-04", "DEV-JULIET-06"] });
    expect(warning?.headline).toBe("Enrolled device egress (2): direct path outside Overwatch command gates");
    expect(warning?.ids).toEqual(["DEV-TANGO-04", "DEV-JULIET-06"]);
  });
});

describe("scriptRunStoredOutput", () => {
  it("reads size and checksum, and says plainly when either is not recorded", () => {
    expect(scriptRunStoredOutput(RUN, false)).toMatchObject({
      kind: "stored",
      sizeLine: "2.0 KB (2,048 bytes)",
      checksum: SHA,
      checksumRecorded: true,
    });
    expect(scriptRunStoredOutput({ ...RUN, output_sha256: null }, false)).toMatchObject({
      checksum: "no checksum recorded",
      checksumRecorded: false,
    });
    expect(scriptRunStoredOutput({ ...RUN, output_size_bytes: null }, false)).toMatchObject({ sizeLine: "size not recorded" });
  });

  it("prints a dash for a null value in masked inspection", () => {
    expect(scriptRunStoredOutput({ ...RUN, output_sha256: null, output_size_bytes: null }, true)).toMatchObject({
      sizeLine: "-",
      checksum: "-",
    });
    expect(scriptRunStoredOutput(RUN, true)).toMatchObject({ checksum: SHA });
  });

  it("uses one sentence for a run without a stored output", () => {
    expect(scriptRunStoredOutput({ ...RUN, has_output: false }, false)).toEqual({
      kind: "none",
      sentence: NO_STORED_OUTPUT_SENTENCE,
    });
  });
});

describe("scriptRunDownloadSizeNote", () => {
  it("is empty when the size matches or none was recorded, informational otherwise", () => {
    expect(scriptRunDownloadSizeNote(RUN, 2048)).toBe("");
    expect(scriptRunDownloadSizeNote({ ...RUN, output_size_bytes: null }, 5)).toBe("");
    expect(scriptRunDownloadSizeNote(RUN, 5)).toBe("The downloaded size differs from the recorded size 2048 bytes.");
  });
});

describe("run detail integrity lines", () => {
  it("shows a scheduled run's slot, the stored size and the checksum with its label", async () => {
    await openRunDetail({ ...RUN, trigger_kind: "SCHEDULED", scheduled_slot: SLOT });
    expect(screen.getByTestId("script-run-trigger")).toHaveTextContent(`Scheduled, slot ${formatStamp(SLOT)}`);
    expect(screen.getByTestId("script-run-stored-output-size")).toHaveTextContent("2.0 KB (2,048 bytes)");
    expect(screen.getByTestId("script-run-stored-output")).toHaveTextContent(OUTPUT_CHECKSUM_LABEL);
    expect(screen.getByTestId("script-run-stored-output-checksum")).toHaveTextContent(SHA);
  });

  it("shows a manual run's requester, and a null checksum as not recorded", async () => {
    await openRunDetail({ ...RUN, output_sha256: null });
    expect(screen.getByTestId("script-run-trigger")).toHaveTextContent("Run now, requested by USR-0a1b2c3d4e");
    expect(screen.getByTestId("script-run-stored-output-checksum")).toHaveTextContent("no checksum recorded");
  });

  it("says once that a run has no stored output", async () => {
    await openRunDetail({ ...RUN, has_output: false, output_sha256: null, output_size_bytes: null });
    expect(screen.getAllByText(NO_STORED_OUTPUT_SENTENCE)).toHaveLength(1);
    expect(screen.queryByTestId("script-run-stored-output-checksum")).toBeNull();
  });

  it("adds the size note after a download whose size differs from the record", async () => {
    await openRunDetail(RUN, false, "short");
    fireEvent.click(screen.getByRole("button", { name: "Download run output" }));
    expect(await screen.findByText(/differs from the recorded size 2048 bytes/)).toBeTruthy();
  });

  it("shows dashes for null values in masked inspection", async () => {
    await openRunDetail(
      { ...RUN, trigger_kind: "SCHEDULED", scheduled_slot: null, output_sha256: null, output_size_bytes: null },
      true,
    );
    expect(screen.getByTestId("script-run-trigger")).toHaveTextContent("Scheduled, slot -");
    expect(screen.getByTestId("script-run-stored-output-size")).toHaveTextContent(/^-$/);
    expect(screen.getByTestId("script-run-stored-output-checksum")).toHaveTextContent(/^-$/);
  });

  it("shows what the API sent in masked inspection", async () => {
    await openRunDetail({ ...RUN, trigger_kind: "SCHEDULED", scheduled_slot: SLOT }, true);
    expect(screen.getByTestId("script-run-trigger")).toHaveTextContent(`Scheduled, slot ${formatStamp(SLOT)}`);
    expect(screen.getByTestId("script-run-stored-output-checksum")).toHaveTextContent(SHA);
  });
});

describe("run detail device egress warning", () => {
  it("shows the direct-path warning and the opaque ids, with a count of 2 for two ids", async () => {
    await openRunDetail({ ...RUN, egress: ["192.0.2.10:443"], egress_device_targets: ["DEV-TANGO-04"] });
    const box = screen.getByTestId("script-run-device-egress");
    expect(box).toHaveTextContent("Enrolled device egress (1): direct path outside Overwatch command gates");
    expect(screen.getByTestId("script-run-device-egress-ids")).toHaveTextContent(/^DEV-TANGO-04$/);
    // The Runs table row carries the small word too.
    expect(screen.getByTestId("script-run-row-device-egress")).toHaveTextContent(/Device egress/);
  });

  it("counts two ids as 2", async () => {
    await openRunDetail({ ...RUN, egress_device_targets: ["DEV-TANGO-04", "DEV-JULIET-06"] });
    expect(screen.getByTestId("script-run-device-egress")).toHaveTextContent("Enrolled device egress (2)");
    expect(screen.getByTestId("script-run-device-egress-ids")).toHaveTextContent("DEV-TANGO-04, DEV-JULIET-06");
  });

  it("prints nothing for an empty list", async () => {
    await openRunDetail({ ...RUN, egress_device_targets: [] });
    expect(screen.queryByTestId("script-run-device-egress")).toBeNull();
    expect(screen.queryByTestId("script-run-row-device-egress")).toBeNull();
    expect(screen.queryByText(/direct path/i)).toBeNull();
  });

  it("prints nothing when the field is absent (an old run record)", async () => {
    const { egress_device_targets: _omitted, ...old } = RUN;
    await openRunDetail(old as unknown as ScriptRunSummary);
    expect(screen.queryByTestId("script-run-device-egress")).toBeNull();
    expect(screen.queryByTestId("script-run-row-device-egress")).toBeNull();
    expect(screen.queryByText(/direct path/i)).toBeNull();
  });
});
