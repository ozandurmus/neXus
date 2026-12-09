import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { resetSharedApiCache } from "../src/auth/adminApi";
import { CreateScriptDialog } from "../src/product-modules/operations/ScriptCreateDialog";
import { ScriptExecutionPanel } from "../src/product-modules/operations/ScriptExecutionPanel";
import { RUN_TIMING_WARNING } from "../src/product-modules/operations/ScriptRunTimingControl";
import { m3Theme } from "../src/theme/m3Theme";

// Script Execution: the scheduler catch-up window (shipped 3600 s, 60 to 3600, only shortened) and the timeout a new
// script starts with (shipped 300 s, 30 to 3600) are security_admin settings. Synthetic values only; the stored date
// is a fixed past instant and nothing here reads the clock.

const ADMIN: SessionInfo = {
  displayName: "secadmin",
  roleTokens: ["role:security_admin"],
  canReadAdministration: true,
  permissions: ["Devices", "Config", "Compliance", "Operations", "Policy", "Admin"],
  onSignOut: () => {},
};

function settings(catchUp: number, timeout: number, extra: Record<string, unknown> = {}) {
  return {
    output_retention_days: 30,
    default_output_retention_days: 30,
    min_output_retention_days: 1,
    max_output_retention_days: 365,
    catch_up_window_seconds: catchUp,
    default_catch_up_window_seconds: 3600,
    min_catch_up_window_seconds: 60,
    max_catch_up_window_seconds: 3600,
    default_timeout_seconds: timeout,
    shipped_default_timeout_seconds: 300,
    min_default_timeout_seconds: 30,
    max_default_timeout_seconds: 3600,
    stored: true,
    updated_at: "2026-12-01T08:00:00Z",
    ...extra,
  };
}

function stubServer(opts: {
  canWrite: boolean;
  catchUp?: number;
  timeout?: number;
  puts?: Array<Record<string, unknown>>;
  refusePut?: boolean;
  failRead?: boolean;
  legacyServer?: boolean;
}) {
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
      if (url === "/api/v2/scripts/settings" && method === "GET") {
        if (opts.failRead) return ok({ code: "SETTINGS_UNAVAILABLE", message: "settings store unavailable" }, 503);
        if (opts.legacyServer) {
          return ok({
            output_retention_days: 30,
            default_output_retention_days: 30,
            min_output_retention_days: 1,
            max_output_retention_days: 365,
            stored: true,
            updated_at: null,
          });
        }
        return ok(settings(opts.catchUp ?? 3600, opts.timeout ?? 300));
      }
      if (url === "/api/v2/scripts/settings" && method === "PUT") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        opts.puts?.push(body);
        if (opts.refusePut) {
          return ok({ code: "INVALID_CATCH_UP_WINDOW_SECONDS", message: "catch_up_window_seconds must be a whole number of seconds from 60 to 3600" }, 400);
        }
        return ok(
          settings(
            Number(body.catch_up_window_seconds ?? opts.catchUp ?? 3600),
            Number(body.default_timeout_seconds ?? opts.timeout ?? 300),
            { changed: true },
          ),
        );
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

const saveButton = () => screen.getByRole("button", { name: "Save run timing" });

describe("Run timing control", () => {
  it("says in words what the two values do and shows the stored values, the shipped values and the ranges", async () => {
    stubServer({ canWrite: true, catchUp: 900, timeout: 120 });
    const current = await screen.findByTestId("script-run-timing-current");
    expect(current).toHaveTextContent("younger than 900 seconds");
    expect(current).toHaveTextContent("shipped 3600, allowed 60 to 3600");
    expect(current).toHaveTextContent("120 second timeout");
    expect(current).toHaveTextContent("shipped 300, allowed 30 to 3600");
    await waitFor(() => expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(900));
    expect(screen.getByLabelText("Default timeout seconds")).toHaveValue(120);
    expect(screen.getByText(/older misses are dropped, never replayed/)).toBeInTheDocument();
    expect(screen.getByText("Timeout a new script starts with.")).toBeInTheDocument();
    expect(screen.getByTestId("script-run-timing-warning")).toHaveTextContent(RUN_TIMING_WARNING);
  });

  it("saves only the changed value with a PUT and shows the stored values afterwards", async () => {
    const puts: Array<Record<string, unknown>> = [];
    stubServer({ canWrite: true, puts });
    await screen.findByTestId("script-run-timing-current");
    await waitFor(() => expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(3600));
    expect(saveButton()).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Catch-up window seconds"), { target: { value: "600" } });
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    await waitFor(() => expect(puts).toEqual([{ catch_up_window_seconds: 600 }]));
    expect(await screen.findByTestId("script-run-timing-note")).toHaveTextContent("catch-up window is 600 s");
    expect(screen.getByTestId("script-run-timing-current")).toHaveTextContent("younger than 600 seconds");
  });

  it("saves both values in one PUT", async () => {
    const puts: Array<Record<string, unknown>> = [];
    stubServer({ canWrite: true, puts });
    await screen.findByTestId("script-run-timing-current");
    await waitFor(() => expect(screen.getByLabelText("Default timeout seconds")).toHaveValue(300));
    fireEvent.change(screen.getByLabelText("Catch-up window seconds"), { target: { value: "1800" } });
    fireEvent.change(screen.getByLabelText("Default timeout seconds"), { target: { value: "90" } });
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    await waitFor(() => expect(puts).toEqual([{ catch_up_window_seconds: 1800, default_timeout_seconds: 90 }]));
  });

  it("does not offer Save for a value outside its range or not a whole number", async () => {
    stubServer({ canWrite: true });
    await screen.findByTestId("script-run-timing-current");
    await waitFor(() => expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(3600));
    const catchUp = screen.getByLabelText("Catch-up window seconds");
    for (const bad of ["59", "3601", "0", "600.5", ""]) {
      fireEvent.change(catchUp, { target: { value: bad } });
      expect(saveButton()).toBeDisabled();
    }
    fireEvent.change(catchUp, { target: { value: "3600" } });
    const timeout = screen.getByLabelText("Default timeout seconds");
    for (const bad of ["29", "3601", "12.5"]) {
      fireEvent.change(timeout, { target: { value: bad } });
      expect(saveButton()).toBeDisabled();
    }
    fireEvent.change(timeout, { target: { value: "30" } });
    expect(saveButton()).toBeEnabled();
    fireEvent.change(catchUp, { target: { value: "60" } });
    expect(saveButton()).toBeEnabled();
  });

  it("'Use the shipped values' fills 3600 and 300 and Save writes them", async () => {
    const puts: Array<Record<string, unknown>> = [];
    stubServer({ canWrite: true, catchUp: 600, timeout: 45, puts });
    await screen.findByTestId("script-run-timing-current");
    await waitFor(() => expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(600));
    const shipped = screen.getByRole("button", { name: "Use the shipped values" });
    await waitFor(() => expect(shipped).toBeEnabled());
    fireEvent.click(shipped);
    expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(3600);
    expect(screen.getByLabelText("Default timeout seconds")).toHaveValue(300);
    expect(screen.getByRole("button", { name: "Use the shipped values" })).toBeDisabled();
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    await waitFor(() => expect(puts).toEqual([{ catch_up_window_seconds: 3600, default_timeout_seconds: 300 }]));
  });

  it("shows the server's refusal words", async () => {
    stubServer({ canWrite: true, puts: [], refusePut: true });
    await screen.findByTestId("script-run-timing-current");
    await waitFor(() => expect(screen.getByLabelText("Catch-up window seconds")).toHaveValue(3600));
    fireEvent.change(screen.getByLabelText("Catch-up window seconds"), { target: { value: "120" } });
    await waitFor(() => expect(saveButton()).toBeEnabled());
    fireEvent.click(saveButton());
    expect(await screen.findByTestId("script-run-timing-error")).toHaveTextContent("from 60 to 3600");
  });

  it("is read-only text without can_write", async () => {
    stubServer({ canWrite: false, catchUp: 900, timeout: 120 });
    const current = await screen.findByTestId("script-run-timing-current");
    expect(current).toHaveTextContent("younger than 900 seconds");
    expect(screen.queryByLabelText("Catch-up window seconds")).toBeNull();
    expect(screen.queryByLabelText("Default timeout seconds")).toBeNull();
    expect(screen.queryByTestId("script-run-timing-warning")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save run timing" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Use the shipped values" })).toBeNull();
  });

  it("says UNKNOWN, never a value, when the read fails", async () => {
    stubServer({ canWrite: true, failRead: true });
    const unknown = await screen.findByTestId("script-run-timing-unknown");
    expect(unknown).toHaveTextContent("Run timing could not be read");
    expect(screen.queryByTestId("script-run-timing-current")).toBeNull();
    expect(screen.queryByLabelText("Catch-up window seconds")).toBeNull();
  });

  it("says UNKNOWN when the server does not report the run timing at all", async () => {
    stubServer({ canWrite: true, legacyServer: true });
    const unknown = await screen.findByTestId("script-run-timing-unknown");
    expect(unknown).toHaveTextContent("UNKNOWN");
    expect(screen.queryByLabelText("Catch-up window seconds")).toBeNull();
  });
});

describe("Create dialog timeout start value", () => {
  function renderDialog(props: { defaultTimeoutSeconds?: number | null; defaultTimeoutUnreadable?: string | null }) {
    const view = (p: typeof props) => (
      <ThemeProvider theme={m3Theme}>
        <SessionContext.Provider value={ADMIN}>
          <CreateScriptDialog
            open
            onClose={() => {}}
            onCreated={() => {}}
            credentials={[]}
            credentialsError={null}
            runAsOptions={["role:operator"]}
            scheduleZone="Europe/Istanbul"
            {...p}
          />
        </SessionContext.Provider>
      </ThemeProvider>
    );
    const out = render(view(props));
    return { rerender: (p: typeof props) => out.rerender(view(p)) };
  }

  it("starts at 300 when no stored default is given", () => {
    renderDialog({});
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(300);
  });

  it("starts at the stored default of 120", () => {
    renderDialog({ defaultTimeoutSeconds: 120 });
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(120);
  });

  it("follows a stored default that arrives after it opened, until the operator types their own value", () => {
    const { rerender } = renderDialog({ defaultTimeoutSeconds: null });
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(300);
    rerender({ defaultTimeoutSeconds: 120 });
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(120);
    fireEvent.change(screen.getByLabelText("Timeout (seconds)"), { target: { value: "75" } });
    rerender({ defaultTimeoutSeconds: 200 });
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(75);
  });

  it("starts at 300 and says the stored default could not be read when the settings read failed", () => {
    renderDialog({ defaultTimeoutSeconds: null, defaultTimeoutUnreadable: "settings store unavailable" });
    expect(screen.getByLabelText("Timeout (seconds)")).toHaveValue(300);
    expect(screen.getByText(/The stored default could not be read \(settings store unavailable\)/)).toBeInTheDocument();
  });
});
