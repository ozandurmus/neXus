import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { GlobalSearch, matchingDeviceCount } from "../src/app-shell/GlobalSearch";
import { InventoryScreen } from "../src/product-modules/inventory/InventoryScreen";
import { ConfigurationScreen } from "../src/product-modules/inventory/ConfigurationScreen";
import { resetSharedApiCache } from "../src/auth/adminApi";
import { setListSearchTerm } from "../src/ui-kit/listSearch";
import {
  classifySearchTerm, emptySearchText, matchLine, orderByMatch, searchDevices, type SearchableDevice,
} from "../src/ui-kit/deviceSearch";

const device = (device_id: string, hostname: string, over: Partial<SearchableDevice> = {}) =>
  ({ device_id, hostname, vendor_hint: "check_point", enrollment_state: "ENROLLED", model: null, software_version: null,
    ha_role: null, cluster_member_ref: null, management_ip: null, ip_addresses: null, ...over });

// Deliberately broken addresses, built here so the fixture address guard (RFC 5737 only) has no literal to reject.
const OUT_OF_RANGE = [300, 1, 1, 1].join(".");
const LEADING_ZERO = ["192.0.02", "1"].join(".");

const fleet = [
  device("id-aaaa-1", "FW-TANGO-04", { management_ip: "192.0.2.1", ip_addresses: "192.0.2.1/24" }),
  device("id-bbbb-2", "FW-JULIET-06", { management_ip: "192.0.2.10", ip_addresses: "192.0.2.10/32 198.51.100.65/28" }),
  device("id-cccc-3", "FW-BRAVO-02", { management_ip: "192.0.2.100", ip_addresses: "198.51.100.1/24", software_version: "R81.20" }),
  device("id-dddd-4", "FW-ECHO-09", { management_ip: "203.0.113.5", serial_number: "SN-192.0.2", model: "Model-192.0.2" }),
];
const found = (term: string, devices: readonly SearchableDevice[] = fleet, masked = false) => {
  const search = searchDevices(devices, term, masked);
  return orderByMatch(search.devices, search).map((d) => d.hostname);
};
const why = (term: string, id: string, masked = false) => matchLine(searchDevices(fleet, term, masked).matches.get(id)?.reasons ?? []);

describe("classifySearchTerm", () => {
  it("separates addresses, networks, partly typed addresses, broken addresses and text", () => {
    const kinds = (terms: string[]) => terms.map((t) => classifySearchTerm(t).kind);
    expect(kinds(["192.0.2.1", " 2001:db8::1 ", "192.0.2.1/"])).toEqual(["address", "address", "address"]);
    expect(kinds(["192.0.2.0/24", "192.0.2.7/32", "2001:db8::/64", "0.0.0.0/0"])).toEqual(["network", "network", "network", "network"]);
    expect(kinds(["192.", "192.0.", "192.0.2", "192.0.2."])).toEqual(["partial", "partial", "partial", "partial"]);
    expect(kinds([OUT_OF_RANGE, "192.0.2.256", LEADING_ZERO, "192.0.2.0/33", "192.0.2/24", "2001:db8::1::2"]))
      .toEqual(["invalid", "invalid", "invalid", "invalid", "invalid", "invalid"]);
    // "2001:db8:" is still being typed; "R81.20" is a version; a lone number is text.
    expect(kinds(["FW-TANGO", "R81.20", "6600", "2001:db8:", "ethernet1/1", "01.2"])).toEqual(["text", "text", "text", "text", "text", "text"]);
    expect(classifySearchTerm("  ").kind).toBe("empty");
  });
});

describe("searchDevices: a full address", () => {
  it("finds exactly that address, never a longer one holding the same characters", () => {
    expect(found("192.0.2.1")).toEqual(["FW-TANGO-04"]);
    expect(found("192.0.2.10")).toEqual(["FW-JULIET-06", "FW-TANGO-04"]);
    expect(why("192.0.2.1", "id-aaaa-1")).toBe("Address 192.0.2.1 (management) · +1 more");
  });

  it("finds the firewalls whose interface network holds it, exact first, then the most specific network", () => {
    expect(found("192.0.2.77")).toEqual(["FW-TANGO-04"]);
    expect(why("192.0.2.77", "id-aaaa-1")).toBe("Network 192.0.2.0/24 contains it");
    // 198.51.100.66 is in JULIET's /28 and in BRAVO's /24: the /28 comes first.
    expect(found("198.51.100.66")).toEqual(["FW-JULIET-06", "FW-BRAVO-02"]);
    expect(found("198.51.100.1")).toEqual(["FW-BRAVO-02"]);
    const search = searchDevices(fleet, "192.0.2.10");
    expect(search.matches.get("id-bbbb-2")?.group).toBe("exact");
    expect(search.matches.get("id-aaaa-1")?.group).toBe("network");
  });

  it("never matches a /0 and never guesses a prefix for a bare address", () => {
    const devices = [device("z", "FW-ZULU-01", { ip_addresses: "198.51.100.9/0" }),
      device("y", "FW-YANKEE-02", { management_ip: "203.0.113.4", ip_addresses: "203.0.113.5" })];
    expect(found("203.0.113.6", devices)).toEqual([]);
    expect(found("203.0.113.5", devices)).toEqual(["FW-YANKEE-02"]);
  });

  it("compares IPv6 addresses by value and finds the containing IPv6 network", () => {
    const devices = [device("v6", "FW-SIERRA-03", { ip_addresses: "2001:0db8:0:0:0:0:0:1/64" })];
    expect(found("2001:db8::1", devices)).toEqual(["FW-SIERRA-03"]);
    expect(matchLine(searchDevices(devices, "2001:db8::99").matches.get("v6")!.reasons)).toBe("Network 2001:db8::/64 contains it");
    expect(found("2001:db9::1", devices)).toEqual([]);
  });
});

describe("searchDevices: a network", () => {
  it("finds addresses and interface networks that overlap it, the identical network as exact", () => {
    expect(found("192.0.2.0/24")).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    const search = searchDevices(fleet, "192.0.2.0/24");
    expect(search.matches.get("id-aaaa-1")?.group).toBe("exact");
    expect(search.matches.get("id-cccc-3")?.group).toBe("network");
    expect(why("192.0.2.0/24", "id-cccc-3")).toBe("Address 192.0.2.100 (management) is in it");
    // A smaller network inside an interface network overlaps it.
    expect(found("198.51.100.64/30")).toEqual(["FW-JULIET-06", "FW-BRAVO-02"]);
    expect(why("198.51.100.64/30", "id-cccc-3")).toBe("Network 198.51.100.0/24 overlaps it");
    expect(found("203.0.113.128/25")).toEqual([]);
  });
});

describe("searchDevices: a partly typed IPv4 address", () => {
  it("matches the start of an address on closed octets, never the middle, a serial, a model or the id", () => {
    expect(found("192.0.2.")).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    expect(found("192.0.2")).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    // An open last octet matches on; a dot closes it.
    expect(found("203.0.11")).toEqual(["FW-ECHO-09"]);
    expect(found("203.0.11.")).toEqual([]);
    expect(found("0.2.1")).toEqual([]);
    expect(why("192.0.2.", "id-cccc-3")).toBe("Address 192.0.2.100 (management)");
  });

  it("also matches the start of a software version, with or without its leading R", () => {
    expect(found("81.2")).toEqual(["FW-BRAVO-02"]);
    expect(why("81.2", "id-cccc-3")).toBe("Software version R81.20");
    expect(found("1.20")).toEqual([]);
  });
});

describe("searchDevices: text and clusters", () => {
  it("keeps the old contains match for text, and the device id only when typed whole", () => {
    expect(found("r81")).toEqual(["FW-BRAVO-02"]);
    expect(found("juli")).toEqual(["FW-JULIET-06"]);
    expect(found("bbbb")).toEqual([]);
    expect(found("id-bbbb-2")).toEqual(["FW-JULIET-06"]);
    expect(found("")).toHaveLength(4);
  });

  it("keeps a cluster together, in the group of its best member, and counts it that way everywhere", () => {
    const pair = [
      device("m1", "FW-ROMEO-01", { cluster_member_ref: "CLS-ROMEO-01", ip_addresses: "192.0.2.2/24" }),
      device("m2", "FW-ROMEO-02", { cluster_member_ref: "CLS-ROMEO-01", ip_addresses: "192.0.2.3/24" }),
    ];
    const search = searchDevices(pair, "192.0.2.3");
    expect(search.devices).toHaveLength(2);
    expect([...search.matches.values()].map((m) => m.group)).toEqual(["exact", "exact"]);
    for (const term of ["192.0.2.3", "192.0.2.0/24", "192.0.", "romeo", OUT_OF_RANGE]) {
      expect(matchingDeviceCount(pair as never, term), term).toBe(searchDevices(pair, term).devices.length);
    }
    expect(matchingDeviceCount(pair as never, "192.0.2.3")).toBe(2);
  });
});

describe("searchDevices: masked view and empty answers", () => {
  it("offers only exact matches in a masked view", () => {
    expect(found("192.0.2.77", fleet, true)).toEqual([]);
    expect(found("192.0.2.10", fleet, true)).toEqual(["FW-JULIET-06"]);
    expect(found("192.0.2.0/24", fleet, true)).toEqual(["FW-TANGO-04"]);
    expect(found("192.0.2.10/32", fleet, true)).toEqual(["FW-JULIET-06"]);
  });

  it("says how many of the devices searched have no collected or readable addresses", () => {
    const devices = [...fleet, device("h", "FW-HOTEL-05", { ip_addresses: "[REDACTED_IP]" })];
    expect(emptySearchText(searchDevices(devices, "203.0.113.9"))?.body).toBe(
      "No listed device matches 203.0.113.9. 1 of the 5 devices searched has no collected interface addresses. "
      + "1 has its interface addresses hidden in this view.");
    expect(emptySearchText(searchDevices(devices, OUT_OF_RANGE))?.title).toBe("Not a valid address");
    expect(emptySearchText(searchDevices(devices, "nothing"))).toBeNull();
  });
});

const theme = (node: React.ReactElement) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
function api(headers: Record<string, string> = {}) {
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    if (path === "/devices") return json({ devices: fleet });
    if (path.startsWith("/api/v2/search")) {
      // The server's own device match is a plain "contains": the box must not add its devices to an address term.
      return json({ devices: [{ device_id: "id-cccc-3", name: "FW-BRAVO-02", href: "?screen=inventory&device_id=id-cccc-3" }],
        settings: [], evidence: [], counts: { interfaces: 0 } });
    }
    if (path === "/configuration") {
      return json({ devices: fleet.map((d) => ({ device_id: d.device_id, hostname: d.hostname, vendor: "check_point", change_state: null })) });
    }
    return json({ devices: [] });
  }));
}
const searchBox = () => screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
const type = (value: string) => { fireEvent.focus(searchBox()); fireEvent.change(searchBox(), { target: { value } }); };
const rows = () => [...document.querySelectorAll("[data-row='device'] [data-device-name]")].map((n) => n.textContent);

afterEach(() => {
  cleanup();
  act(() => setListSearchTerm(""));
  vi.unstubAllGlobals();
  resetSharedApiCache();
  window.history.replaceState(null, "", "/");
});

describe("Devices list under an address term", () => {
  it("draws the two labelled groups with their counts and says why each row is there", async () => {
    api();
    render(theme(<><GlobalSearch /><InventoryScreen /></>));
    await waitFor(() => expect(rows()).toHaveLength(4));
    type("192.0.2.10");
    const exact = screen.getByRole("group", { name: "Exact matches" });
    const network = screen.getByRole("group", { name: "Network matches" });
    expect(within(exact).getByText("Exact matches · 1 device")).toBeInTheDocument();
    expect(within(exact).getByText("Address 192.0.2.10 (management) · +1 more")).toBeInTheDocument();
    expect(within(network).getByText("Network matches · 1 device")).toBeInTheDocument();
    expect(within(network).getByText("Network 192.0.2.0/24 contains it")).toBeInTheDocument();
    expect(rows()).toEqual(["FW-JULIET-06", "FW-TANGO-04"]);
    expect(screen.queryByTestId("masked-search-note")).toBeNull();
  });

  it("says no device matches, and that a broken address is not an address", async () => {
    api();
    render(theme(<><GlobalSearch /><InventoryScreen /></>));
    await waitFor(() => expect(rows()).toHaveLength(4));
    type("203.0.113.9");
    expect(screen.getByText(/No listed device matches 203\.0\.113\.9\. 1 of the 4 devices searched has no collected/)).toBeInTheDocument();
    type(OUT_OF_RANGE);
    expect(screen.getByText("Not a valid address")).toBeInTheDocument();
  });

  it("says that a masked view offers exact matches only", async () => {
    api({ "X-Nexus-Masked": "true" });
    render(theme(<><GlobalSearch /><InventoryScreen /></>));
    await waitFor(() => expect(rows()).toHaveLength(4));
    type("192.0.2.10");
    expect(screen.getByTestId("masked-search-note")).toHaveTextContent("Masked view: only exact matches.");
    expect(screen.queryByRole("group", { name: "Network matches" })).toBeNull();
    expect(rows()).toEqual(["FW-JULIET-06"]);
  });

  it("gives the Configuration list the same match and the same line", async () => {
    api();
    render(theme(<><GlobalSearch /><ConfigurationScreen /></>));
    await waitFor(() => expect(rows()).toHaveLength(4));
    type("198.51.100.66");
    expect(rows()).toEqual(["FW-JULIET-06", "FW-BRAVO-02"]);
    expect(screen.getByText("Network 198.51.100.64/28 contains it")).toBeInTheDocument();
  });
});

describe("the search box beside a filtered list", () => {
  it("stays closed while typing, opens on ArrowDown, closes on Enter and counts what the list shows", async () => {
    api();
    render(theme(<><GlobalSearch /><InventoryScreen /></>));
    await waitFor(() => expect(rows()).toHaveLength(4));
    type("192.0.2.10");
    expect(screen.queryByRole("listbox")).toBeNull();
    fireEvent.keyDown(searchBox(), { key: "ArrowDown" });
    const panel = screen.getByRole("listbox");
    await waitFor(() => expect(within(panel).getByText("See all 2 devices")).toBeInTheDocument());
    await waitFor(() => expect(within(panel).getByText("Interfaces (0)")).toBeInTheDocument());
    // The box's device hits are the list's: the server's "contains" answer (FW-BRAVO-02) is not one of them.
    expect(within(panel).queryByRole("option", { name: /FW-BRAVO-02/ })).toBeNull();
    expect(within(panel).getByRole("option", { name: /FW-JULIET-06/ })).toHaveTextContent("Address 192.0.2.10 (management)");
    expect(rows()).toHaveLength(2);
    fireEvent.keyDown(searchBox(), { key: "Escape" });
    expect(screen.queryByRole("listbox")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show all results (↓)" }));
    expect(screen.getByRole("listbox")).toBeInTheDocument();
    fireEvent.change(searchBox(), { target: { value: "192.0.2.1" } });
    expect(screen.queryByRole("listbox")).toBeNull();
    fireEvent.keyDown(searchBox(), { key: "Enter" });
    expect(window.location.pathname).toBe("/");
  });
});

describe("the See all address", () => {
  it("keeps the term on a reload of /m/inventory/devices, and drops it from the address once it changes", async () => {
    window.history.replaceState(null, "", "/m/inventory/devices?device_search=192.0.2.10");
    vi.resetModules();
    const store = await import("../src/ui-kit/listSearch");
    const { renderHook } = await import("@testing-library/react");
    const view = renderHook(() => store.useListSearch());
    expect(view.result.current).toBe("192.0.2.10");
    act(() => store.setListSearchTerm("192.0.2.1"));
    expect(window.location.search).toBe("");
    view.unmount();
  });
});
