import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { resetSharedApiCache, type ScriptSummary } from "../src/auth/adminApi";
import { ScriptRunsSection } from "../src/product-modules/operations/ScriptRunsSection";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: Run now of a disabled script is refused (PO 2026-11-30). The button is off and says why; a server
// answer 409 SCRIPT_DISABLED shows the same sentence. Synthetic values only.

const DISABLED_SENTENCE = "Run now is unavailable: this script is disabled. Enable it in its settings to start a manual run.";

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

afterEach(() => {
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

function stubFetch(runAnswer: { status: number; body: unknown }) {
  const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `/api/v2/scripts/${SCRIPT.script_id}/run` && init?.method === "POST") {
      return Promise.resolve(new Response(JSON.stringify(runAnswer.body), { status: runAnswer.status }));
    }
    if (url === `/api/v2/scripts/${SCRIPT.script_id}/runs`) {
      return Promise.resolve(new Response(JSON.stringify({ script_id: SCRIPT.script_id, runs: [] }), { status: 200 }));
    }
    return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function renderSection(script: ScriptSummary, props: { canRun?: boolean; runnerAvailable?: boolean } = {}) {
  render(
    <ThemeProvider theme={m3Theme}>
      <ScriptRunsSection
        script={script}
        canRun={props.canRun ?? true}
        runnerAvailable={props.runnerAvailable ?? true}
        canReadOutput
        isMasked={false}
        externalRun={null}
      />
    </ThemeProvider>,
  );
}

describe("ScriptRunsSection: Run now of a disabled script", () => {
  it("disables Run now and says why for a disabled script", async () => {
    stubFetch({ status: 202, body: {} });
    renderSection({ ...SCRIPT, enabled: false });
    expect((screen.getByRole("button", { name: "Run now" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(DISABLED_SENTENCE)).toBeTruthy();
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
  });

  it("names the role and runner reasons before the disabled one", async () => {
    stubFetch({ status: 202, body: {} });
    renderSection({ ...SCRIPT, enabled: false }, { runnerAvailable: false });
    expect(screen.getByText(/script runner broker has no active heartbeat/)).toBeTruthy();
    expect(screen.queryByText(DISABLED_SENTENCE)).toBeNull();
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
  });

  it("names the missing role before the disabled one", async () => {
    stubFetch({ status: 202, body: {} });
    renderSection({ ...SCRIPT, enabled: false }, { canRun: false });
    expect(screen.queryByRole("button", { name: "Run now" })).toBeNull();
    expect(screen.getByText(/requires the Script Executor permission or the Security Admin role/)).toBeTruthy();
    expect(screen.queryByText(DISABLED_SENTENCE)).toBeNull();
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
  });

  it("enables Run now for an enabled script with a runner and a role", async () => {
    stubFetch({ status: 202, body: {} });
    renderSection(SCRIPT);
    expect((screen.getByRole("button", { name: "Run now" }) as HTMLButtonElement).disabled).toBe(false);
    expect(screen.queryByText(DISABLED_SENTENCE)).toBeNull();
    await waitFor(() => expect(screen.queryByText(/Loading/i)).toBeNull());
  });

  it("shows the disabled sentence when the server answers 409 SCRIPT_DISABLED", async () => {
    const fetchMock = stubFetch({
      status: 409,
      body: {
        error: "SCRIPT_DISABLED",
        code: "SCRIPT_DISABLED",
        reason: "Script 'scr-1' is disabled: enable it in its settings before starting a manual run",
        message: "Script 'scr-1' is disabled: enable it in its settings before starting a manual run",
      },
    });
    renderSection(SCRIPT);
    await waitFor(() => expect(screen.getByRole("button", { name: "Run now" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Run now" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(DISABLED_SENTENCE);
    expect(
      fetchMock.mock.calls.some(([url, init]) => String(url).endsWith("/run") && (init as RequestInit)?.method === "POST"),
    ).toBe(true);
  });
});
