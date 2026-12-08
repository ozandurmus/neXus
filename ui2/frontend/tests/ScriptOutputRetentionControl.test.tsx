import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { resetSharedApiCache } from "../src/auth/adminApi";
import { OUTPUT_RETENTION_WARNING } from "../src/product-modules/operations/ScriptOutputRetentionControl";
import { ScriptExecutionPanel } from "../src/product-modules/operations/ScriptExecutionPanel";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: the output retention is a security_admin setting (default 30 days, 1 to 365). Synthetic values only.
// The stored date is a fixed past instant; nothing here reads the clock.

const ADMIN: SessionInfo = {
  displayName: "secadmin",
  roleTokens: ["role:security_admin"],
  canReadAdministration: true,
  permissions: ["Devices", "Config", "Compliance", "Operations", "Policy", "Admin"],
  onSignOut: () => {},
};

function settings(days: number, extra: Record<string, unknown> = {}) {
  return {
    output_retention_days: days,
    default_output_retention_days: 30,
    min_output_retention_days: 1,
    max_output_retention_days: 365,
    stored: true,
    updated_at: "2026-12-01T08:00:00Z",
    ...extra,
  };
}

function stubServer(opts: { canWrite: boolean; days: number; puts?: Array<Record<string, unknown>>; refusePut?: boolean }) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const ok = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
      if (url === "/session/status") return ok({ csrf_token: "csrf-1" });
      if (url === "/api/v2/scripts" && method === "GET") {
        return ok({
          scripts: [],
          can_write: opts.canWrite,
          can_run: false,
          can_read_output: false,
          runner_available: true,
          run_as_options: ["role:operator"],
          schedule_zone: "Europe/Istanbul",
        });
      }
      if (url === "/api/v2/scripts/settings" && method === "GET") return ok(settings(opts.days));
      if (url === "/api/v2/scripts/settings" && method === "PUT") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        opts.puts?.push(body);
        if (opts.refusePut) {
          return ok({ code: "INVALID_OUTPUT_RETENTION_DAYS", message: "output_retention_days must be a whole number of days from 1 to 365" }, 400);
        }
        return ok(settings(Number(body.output_retention_days), { changed: true }));
      }
      return ok({});
    }),
  );
  render(
    <ThemeProvider theme={m3Theme}>
      <SessionContext.Provider value={ADMIN}>
        <ScriptExecutionPanel />
      </SessionContext.Provider>
    </ThemeProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

describe("Output retention control", () => {
  it("shows the stored days, the default and the range", async () => {
    stubServer({ canWrite: true, days: 45 });
    const current = await screen.findByTestId("script-output-retention-current");
    expect(current).toHaveTextContent("Run output is kept 45 days");
    expect(current).toHaveTextContent("default 30");
    expect(current).toHaveTextContent("allowed 1 to 365");
    // The input is filled by an effect after the settings render, so await that state before asserting it.
    await waitFor(() => expect(screen.getByLabelText("Output retention days")).toHaveValue(45));
  });

  it("saves a new value with a PUT and shows the one warning sentence", async () => {
    const puts: Array<Record<string, unknown>> = [];
    stubServer({ canWrite: true, days: 30, puts });
    await screen.findByTestId("script-output-retention-current");
    await waitFor(() => expect(screen.getByLabelText("Output retention days")).toHaveValue(30));
    expect(screen.getByTestId("script-output-retention-warning")).toHaveTextContent(OUTPUT_RETENTION_WARNING);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Output retention days"), { target: { value: "7" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(puts).toEqual([{ output_retention_days: 7 }]));
    expect(await screen.findByTestId("script-output-retention-note")).toHaveTextContent("outputs are kept 7 days");
    expect(screen.getByTestId("script-output-retention-current")).toHaveTextContent("Run output is kept 7 days");
  });

  it("does not offer Save for a value outside 1 to 365 or not a whole number", async () => {
    stubServer({ canWrite: true, days: 30 });
    await screen.findByTestId("script-output-retention-current");
    await waitFor(() => expect(screen.getByLabelText("Output retention days")).toHaveValue(30));
    const input = screen.getByLabelText("Output retention days");
    for (const bad of ["0", "366", "2.5"]) {
      fireEvent.change(input, { target: { value: bad } });
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
    fireEvent.change(input, { target: { value: "365" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });

  it("shows the server's refusal words", async () => {
    stubServer({ canWrite: true, days: 30, puts: [], refusePut: true });
    await screen.findByTestId("script-output-retention-current");
    await waitFor(() => expect(screen.getByLabelText("Output retention days")).toHaveValue(30));
    fireEvent.change(screen.getByLabelText("Output retention days"), { target: { value: "9" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByTestId("script-output-retention-error")).toHaveTextContent("from 1 to 365");
  });

  it("is read-only text without can_write", async () => {
    stubServer({ canWrite: false, days: 14 });
    const current = await screen.findByTestId("script-output-retention-current");
    expect(current).toHaveTextContent("Run output is kept 14 days");
    expect(screen.queryByLabelText("Output retention days")).toBeNull();
    expect(screen.queryByTestId("script-output-retention-warning")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });
});
