import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GenericDevicesPanel } from "../src/product-modules/operations/GenericDevicesPanel";
import { TABLE_MIN_WIDTH, genericColumns } from "../src/product-modules/operations/generic/columns";
import { SIDEBAR_PX } from "../src/app-shell/NavigationRail";
import { fitColumns } from "../src/ui-kit/fitColumns";
import { TILES } from "../src/product-modules/operations/generic/model";
import { m3Theme } from "../src/theme/m3Theme";
import { formatStamp } from "../src/ui-kit/time";
import { SessionContext } from "../src/ui-kit/gateContext";
import type { GenericDeviceRow, GenericReadView } from "../src/auth/adminApi";
import { plannedReadWords, readFacts, reasonWords } from "../src/product-modules/operations/genericReadWords";

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

const row = (n: number, over: Record<string, unknown> = {}) => ({
  device_id: `dev-${n}`, name: `SW-TANGO-${String(n).padStart(2, "0")}`, vendor: "cisco_nxos", disabled: false,
  connection_state: "REACHABLE", last_check_result: "REACHABLE", last_checked_at: ago(5), state_changed_at: null,
  check_requested: false, last_successful_read_at: null, enrollment_state: "DRAFT", read_supported: false,
  identity_warning: false, last_job: null, read: null, ...over,
});

const enrolled = (n: number, over: Record<string, unknown> = {}) =>
  row(n, { read_supported: true, enrollment_state: "ENROLLED", last_successful_read_at: ago(120), ...over });

/** A mixed estate: one of each state the tiles count. */
const estate = () => [
  enrolled(1),
  row(2, { vendor: "cisco_apic", connection_state: "NOT_REACHABLE", last_check_result: "CERTIFICATE_CHANGED", read_supported: true }),
  row(3, { vendor: "f5_bigip", connection_state: "UNKNOWN", last_check_result: null, last_checked_at: null }),
  row(4, { vendor: "citrix_adc", last_check_result: "TIMEOUT" }),
  row(5, { read_supported: true }),
  enrolled(6, { read: { state: "PARTIAL", finished_at: ago(180), rows: [], classes: [] } }),
  enrolled(7, { last_successful_read_at: null, last_job: { kind: "read", state: "FAILED", reason: "AUTH_FAILED" } }),
  row(8, { disabled: true, vendor: "f5_bigip" }),
];

/** Serves the list from `devices`; a POST is recorded and handled by `onPost`. */
function serve(devices: Record<string, unknown>[], onPost?: (url: string) => void) {
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    if (url === "/session/status") return Promise.resolve(new Response("{}", { status: 200 }));
    if (init?.method === "POST") {
      posted.push(url);
      onPost?.(url);
      return Promise.resolve(new Response(JSON.stringify({ outcome: "REQUESTED", job_id: "job-1" }), { status: 202 }));
    }
    return Promise.resolve(new Response(
      JSON.stringify({ devices, total: devices.length, check_interval_minutes: 60 }), { status: 200 }));
  }));
  return posted;
}

function open(search = "?tab=generic-devices", permissions?: string[]) {
  window.history.replaceState(null, "", search);
  const panel = <GenericDevicesPanel pollMs={5} refreshMs={60_000} />;
  return render(
    <ThemeProvider theme={m3Theme}>
      {permissions ? (
        <SessionContext.Provider value={{ displayName: "viewer", roleTokens: [], permissions, onSignOut: () => undefined }}>
          {panel}
        </SessionContext.Provider>
      ) : panel}
    </ThemeProvider>);
}

const table = () => screen.getByRole("table", { name: "Generic devices" });
const dataRows = () => [...table().querySelectorAll("tbody tr")].filter((tr) => tr.querySelector('input[type="checkbox"]'));
const names = () => dataRows().map((tr) => tr.querySelector("button")!.textContent);
const rowOf = (name: string) => within(table()).getByRole("button", { name }).closest("tr")!;
/** Clicks a control once it is enabled: a click on a disabled one is dropped without an error. */
async function press(element: HTMLElement) {
  await waitFor(() => expect(element).toBeEnabled());
  fireEvent.click(element);
}

const select = (name: string) => press(screen.getByRole("checkbox", { name: `Select ${name}` }));

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Generic Devices list", () => {
  it("shows the age of the last complete read, marks a stale one and names the next planned read or why there is none", async () => {
    serve([
      enrolled(1, { last_complete_read_at: ago(3000), read_stale: true, next_scheduled_read_at: "2030-01-02T03:00:00Z" }),
      enrolled(2, { scheduled_reads_off: true }),
      row(3, { vendor: "f5_bigip" }),
      row(4, { read_supported: true }),
    ]);
    open();
    await screen.findByRole("table", { name: "Generic devices" });

    expect(within(rowOf("SW-TANGO-01")).getByText("stale")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-01")).getByText(formatStamp("2030-01-02T03:00:00Z"))).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("none: scheduled reads are off")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("no complete read")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).queryByText("stale")).not.toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-03")).getByText("no scheduled read")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-04")).getByText("none: identity not confirmed")).toBeInTheDocument();
  });


  it("shows the state and the last check with its age, never UNKNOWN or a failure as reachable, and checks from the row menu", async () => {
    const posted = serve(estate());
    open();
    await screen.findByRole("table", { name: "Generic devices" });

    expect(within(rowOf("SW-TANGO-01")).getByText("Cisco switch")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-01")).getByText("reachable · 5 min ago")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("not reachable")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("certificate changed · 5 min ago")).toBeInTheDocument();
    const never = rowOf("SW-TANGO-03");
    expect(within(never).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(never).getByText("never checked")).toBeInTheDocument();
    expect(within(never).getByText("no regular read")).toBeInTheDocument();
    expect(within(never).queryByText("reachable")).toBeNull();
    expect(within(rowOf("SW-TANGO-04")).getByText("last check failed")).toBeInTheDocument();
    expect(screen.getByTestId("generic-count")).toHaveTextContent("8 generic devices");

    await press(within(rowOf("SW-TANGO-01")).getByRole("button", { name: "Actions for row dev-1" }));
    await press(screen.getByRole("menuitem", { name: "Check now" }));
    expect(await screen.findByText("Check requested. The list refreshes by itself.")).toBeInTheDocument();
    expect(posted).toEqual(["/api/v2/generic-device-checks/dev-1"]);
  });

  it("counts on every tile exactly the rows its filter shows, under the search and kind too", async () => {
    serve(estate());
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    const count = (id: string) => Number(screen.getByTestId(`generic-tile-${id}`).querySelector("[data-tile-count]")!.textContent);
    const expected: Record<string, number> = { all: 8, reachable: 4, unreachable: 1, unconfirmed: 2, "never-read": 3, "read-problem": 2 };

    for (const tile of TILES) {
      expect([tile.id, count(tile.id)]).toEqual([tile.id, expected[tile.id]]);
      await press(screen.getByTestId(`generic-tile-${tile.id}`));
      // Clicking "All" while it is selected keeps it.
      await waitFor(() => expect(dataRows()).toHaveLength(expected[tile.id]));
      if (tile.id !== "all") {
        expect(window.location.search).toContain(`gd_tile=${tile.id}`);
        await press(screen.getByTestId(`generic-tile-${tile.id}`));
        await waitFor(() => expect(dataRows()).toHaveLength(8));
      }
    }

    await press(screen.getByRole("button", { name: "F5" }));
    await waitFor(() => expect(dataRows()).toHaveLength(2));
    expect(count("all")).toBe(2);
    expect(count("reachable")).toBe(0);
    expect(window.location.search).toContain("gd_kind=f5_bigip");
  });

  it("orders what needs attention first, then by name, and keeps search, kind and sort in the address", async () => {
    serve(estate());
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    // Not reachable; identity not confirmed; failed or partial read; the rest; disabled.
    expect(names()).toEqual(["SW-TANGO-02", "SW-TANGO-05", "SW-TANGO-06", "SW-TANGO-07", "SW-TANGO-01", "SW-TANGO-03",
      "SW-TANGO-04", "SW-TANGO-08"]);
    // The kinds come from the data.
    for (const kind of ["Cisco ACI", "Cisco switch", "F5", "NetScaler"]) {
      expect(screen.getByRole("button", { name: kind })).toBeInTheDocument();
    }

    await press(within(table()).getByText("Name"));
    await waitFor(() => expect(window.location.search).toContain("gd_sort=name%3Aasc"));
    expect(names()).toEqual([1, 2, 3, 4, 5, 6, 7, 8].map((n) => `SW-TANGO-0${n}`));
    await press(within(table()).getByText("Name"));
    await waitFor(() => expect(names()[0]).toBe("SW-TANGO-08"));

    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "netscaler" } });
    await waitFor(() => expect(names()).toEqual(["SW-TANGO-04"]));
    expect(window.location.search).toContain("gd_q=netscaler");
  });

  it("opens a shared view from the address", async () => {
    serve(estate());
    open("?tab=generic-devices&gd_tile=read-problem&gd_sort=name%3Adesc&gd_q=tango");
    await screen.findByRole("table", { name: "Generic devices" });
    expect(names()).toEqual(["SW-TANGO-07", "SW-TANGO-06"]);
    expect(screen.getByTestId("generic-tile-read-problem")).toHaveAttribute("aria-pressed", "true");
  });

  it("shows two or three counts of a kind, the rest as '+N more', never an unread class as zero", async () => {
    const at = ago(180);
    serve([
      enrolled(1, {
        vendor: "cisco_apic",
        read: {
          state: "PARTIAL", finished_at: at,
          rows: [{ row: "A1", outcome: "OK", reason: null }, { row: "A7", outcome: "NOT_READ", reason: "HTTP_ERROR" },
            { row: "A13", outcome: "NOT_READ", reason: "TRUNCATED" }],
          classes: [{ row: "A1", items: 4, skipped: 0, read_at: at }],
        },
      }),
      enrolled(2, {
        vendor: "citrix_adc",
        read: {
          state: "PARTIAL", finished_at: at,
          rows: [{ row: "N7", outcome: "OK", reason: null }, { row: "N9", outcome: "NOT_READ", reason: "NO_OBJECTS_RETURNED" },
            { row: "N11a", outcome: "NOT_READ", reason: "HTTP_ERROR" }],
          classes: [{ row: "N7", items: 5, skipped: 0, read_at: at }],
        },
      }),
      enrolled(3, {
        identity_warning: true,
        read: {
          state: "PARTIAL", finished_at: at,
          rows: [{ row: "N4", outcome: "OK", reason: null }, { row: "N5", outcome: "NOT_READ", reason: "COMMAND_REFUSED" },
            { row: "N6", outcome: "NOT_READ", reason: "TIMED_OUT" }],
          classes: [{ row: "N4", items: 3, skipped: 1, read_at: at }, { row: "N6", items: 40, skipped: 0, read_at: at }],
        },
      }),
    ]);
    open();
    await screen.findByRole("table", { name: "Generic devices" });

    expect(within(rowOf("SW-TANGO-01")).getByText("VRFs: 4 · +2 more")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-01")).getByTitle("confirmed, fabric identity UNKNOWN")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("virtual servers: not read · routes: 5 · +1 more")).toBeInTheDocument();
    const nexus = rowOf("SW-TANGO-03");
    expect(within(nexus).getByText("VRFs: 3, 1 not readable · interfaces: not read · route prefixes: 40 (earlier read)"))
      .toBeInTheDocument();
    expect(within(nexus).getByText("identity changed")).toBeInTheDocument();
    expect(within(nexus).getByText("partial · 3 h ago")).toBeInTheDocument();
    expect(table().textContent).not.toMatch(/: 0\b/);
  });

  it("says per action how many of the selected can take it and why the others cannot", async () => {
    serve([...estate(), enrolled(9, { check_requested: true, last_job: { kind: "read", state: "EXECUTING", reason: null } })]);
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    for (const n of [1, 3, 5, 8, 9]) await select(`SW-TANGO-0${n}`);

    expect(screen.getByTestId("generic-selected-count")).toHaveTextContent("5 selected");
    expect(screen.getByTestId("generic-eligible-check")).toHaveTextContent("Check connection: 3 of 5 can");
    expect(screen.getByTestId("generic-eligible-check")).toHaveTextContent("disabled (1)");
    expect(screen.getByTestId("generic-eligible-check")).toHaveTextContent("a check is already waiting (1)");
    const confirm = screen.getByTestId("generic-eligible-confirm");
    expect(confirm).toHaveTextContent("Confirm identity: 1 of 5 can");
    expect(confirm).toHaveTextContent("already confirmed (2)");
    expect(confirm).toHaveTextContent("no regular read for this kind (1)");
    const read = screen.getByTestId("generic-eligible-read");
    expect(read).toHaveTextContent("Read now: 1 of 5 can");
    expect(read).toHaveTextContent("identity not confirmed (1)");
    expect(read).toHaveTextContent("a job is running (1)");

    await press(screen.getByRole("checkbox", { name: "Select all shown" }));
    expect(screen.getByTestId("generic-selected-count")).toHaveTextContent("9 selected");
    await press(screen.getByRole("button", { name: "F5" }));
    await waitFor(() => expect(screen.getByTestId("generic-selected-count")).toHaveTextContent("7 not shown"));
  });

  it("asks once with the action and number, runs it, and stops by itself after two refused logins", async () => {
    const devices: Record<string, unknown>[] = [1, 2, 3, 4, 5, 6, 7].map((n) => enrolled(n));
    const posted = serve(devices, (url) => {
      const index = devices.findIndex((d) => url.split("?")[0].endsWith(`/${String(d.device_id)}`));
      const reason = index < 2 ? "AUTH_FAILED" : null;
      devices[index] = { ...devices[index], last_job: { kind: "read", state: reason ? "FAILED" : "COMPLETED", reason } };
    });
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    await press(screen.getByRole("checkbox", { name: "Select all shown" }));
    await press(await screen.findByRole("button", { name: "Read now" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("Read now: 7 devices");
    await press(within(dialog).getByRole("button", { name: "Start" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The account was refused by 2 devices. Nothing more was sent, so that it is not locked.");
    await waitFor(() => expect(screen.getByTestId("generic-bulk-counts"))
      .toHaveTextContent("waiting 0 · running 0 · done 3 · failed 2 · not sent 2"));
    expect(posted).toHaveLength(5);
    // Every start of a bulk action says so, with the one id of this run.
    expect(new Set(posted.map((url) => url.split("?run=")[1])).size).toBe(1);
    expect(posted[0]).toContain("/api/v2/generic-device-reads/dev-1?run=");
    expect(within(screen.getByRole("list", { name: "Failures" })).getByText("SW-TANGO-01: login failed")).toBeInTheDocument();
  });

  it("words a router's counts and reasons with its own names and plans no read for a refused login", () => {
    const read = {
      rows: [{ row: "N6", outcome: "OK", reason: null }, { row: "N8", outcome: "NOT_READ", reason: "XR9_TABLE_TOO_LARGE" }],
      classes: [
        { row: "N4", outcome: "OK", items: 3, skipped: 0, read_at: ago(5) },
        { row: "N6", outcome: "OK", items: 12, skipped: 0, read_at: ago(5) },
      ],
    } as unknown as GenericReadView;
    expect(readFacts(read, "cisco_iosxr")).toEqual(
      ["routing tables: 3", "default table route prefixes: 12", "other table route prefixes: not read (the table is too large to read)"]);
    const planned = { vendor: "cisco_ios", next_scheduled_read_at: ago(-60), login_held: true };
    expect(plannedReadWords(enrolled(1, planned) as unknown as GenericDeviceRow)).toBe("none: a router login was refused");
    expect(reasonWords("ROUTER_KIND_CORRECTED")).toContain("start the read again");
    expect(reasonWords("ROUTER_KIND_DIFFERS")).toContain("kind was not changed");
  });

  it("lists a router under its own kind, with the router drawing", async () => {
    serve([enrolled(1), row(2, { vendor: "cisco_iosxr" })]);
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    expect(screen.getByRole("button", { name: "IOS XR router" })).toBeInTheDocument();
    const router = rowOf("SW-TANGO-02");
    expect(router.querySelector('[data-icon="router"]')).not.toBeNull();
    expect(within(router).getByText("no regular read")).toBeInTheDocument();
  });

  it("works on a masked session as the answer gives it, with the actions locked for a role without the plane", async () => {
    serve([row(1, { name: "FW-TANGO-04", read_supported: true })]);
    open("?tab=generic-devices&gd_q=tango-04", ["Read"]);
    await screen.findByRole("table", { name: "Generic devices" });
    expect(names()).toEqual(["FW-TANGO-04"]);
    await press(within(rowOf("FW-TANGO-04")).getByRole("button", { name: "Actions for row dev-1" }));
    for (const item of [/Check now/, /Confirm identity/, /Read now/]) {
      expect(screen.getByRole("menuitem", { name: item })).toHaveAttribute("aria-disabled", "true");
    }
    expect(screen.getByRole("menuitem", { name: "Open" })).not.toHaveAttribute("aria-disabled", "true");
    expect(document.body.textContent).not.toMatch(/192\.0\.2\./);
  });

  it("keeps a long name whole on hover and says the unconfirmed states in words that fit", async () => {
    const name = "SITE-TANGO-DC1-ROOM2-RACK14-PURPOSE-SW01";
    serve([
      row(1, { name, read_supported: true, last_job: { kind: "confirm", state: "FAILED", reason: "AUTH_FAILED" } }),
      row(2, { read_supported: true }),
    ]);
    open();
    await screen.findByRole("table", { name: "Generic devices" });
    const long = rowOf(name);
    expect(within(long).getByRole("button", { name }).closest("td")).toHaveAttribute("title", name);
    expect(within(long).getByText("not confirmed, last try failed")).toBeInTheDocument();
    expect(within(rowOf("SW-TANGO-02")).getByText("identity not confirmed")).toBeInTheDocument();
    expect(within(table()).getByRole("button", { name: "Last good read" })).toBeInTheDocument();
  });
});

describe("a switch without HSRP", () => {
  const at = new Date().toISOString();
  const read = (outcome: "NOT_APPLICABLE" | "NOT_READ"): GenericReadView => ({
    state: outcome === "NOT_READ" ? "PARTIAL" : "COMPLETE", finished_at: at,
    rows: [{ row: "N7", outcome, reason: outcome === "NOT_READ" ? "COMMAND_REFUSED" : "FEATURE_DISABLED" }],
    classes: [{ row: "N7", outcome: "NOT_APPLICABLE", items: null, skipped: 0, read_at: at }],
  });

  it("says HSRP is not in use, and not read once the command was refused again", () => {
    expect(readFacts(read("NOT_APPLICABLE"), "cisco_nxos")).toEqual(["HSRP is not in use on this switch"]);
    expect(readFacts(read("NOT_READ"), "cisco_nxos")).toEqual(["HSRP groups: not read (command refused)"]);
  });
});


describe("the table's columns and product drawings", () => {
  const columns = genericColumns({ selected: new Set(), toggle: () => undefined, all: "none", toggleAll: () => undefined },
    () => undefined);

  it("keeps every header whole with no sideways scroll at 1366, 1600 and 1920 px", () => {
    for (const screenWidth of [1366, 1600, 1920]) {
      // Beside the expanded rail: the page padding (64) and a classic scroll bar (16) are not the table's.
      const width = screenWidth - SIDEBAR_PX - 64 - 16;
      expect(width).toBeGreaterThanOrEqual(TABLE_MIN_WIDTH);
      const { shown } = fitColumns(columns, width);
      expect(shown.map((c) => c.header)).toContain("Complete read");
      // The actions and detail columns take 80; the name, the one column without a width, takes the rest.
      const fixed = shown.reduce((sum, c) => sum + (typeof c.width === "number" ? c.width : 0), 80);
      expect(width - fixed).toBeGreaterThanOrEqual(150);
      for (const c of shown) {
        if (typeof c.header !== "string") continue;
        // An upper-case header letter is about 8.2 px; the gutters take 16 and a sort arrow 22.
        expect([c.header, Math.ceil(c.header.length * 8.2) + 16 + (c.sort ? 22 : 0) <= Number(c.width ?? width - fixed)])
          .toEqual([c.header, true]);
      }
    }
  });

  it("draws each product of the table with its own shape", () => {
    const name = columns.find((c) => c.key === "name")!;
    const shapes = ["cisco_nxos", "cisco_iosxr", "cisco_apic", "citrix_adc", "f5_bigip"].map((vendor, n) => {
      const { container, unmount } = render(
        <ThemeProvider theme={m3Theme}>{name.render(row(n, { vendor }) as unknown as GenericDeviceRow, n)}</ThemeProvider>);
      // Colours are taken out: the shapes themselves have to differ.
      const shape = container.querySelector("svg[data-icon]")!.innerHTML.replace(/ (fill|stroke)="[^"]*"/g, "");
      unmount();
      return shape;
    });
    expect(new Set(shapes).size).toBe(shapes.length);
  });
});
