import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";

// The header's Platform identity panel remembers open/closed in the browser store (PO 2026-11-06): one test must not leave it open for the next.
afterEach(() => { try { window.localStorage.clear(); } catch { /* a blocked store is fine */ } });
import { InventoryScreen } from "../src/product-modules/inventory/InventoryScreen";
import { BackupPanel, GridMembersPanel, buildUnifiedContextTabs } from "../src/product-modules/inventory/InventoryPanels";

describe("Infoblox grid summary", () => {
  it("shows available counts and utilisation while omitting missing parts", () => {
    render(withTheme(<GridMembersPanel members={[]} summary={{
      dns_views: 2, dns_views_at_least: false, auth_zones: 3, auth_zones_at_least: true,
      dhcp_networks: null, dhcp_networks_at_least: false, dhcp_ranges: null, dhcp_ranges_at_least: false,
      top_networks: [{ network: "192.0.2.0/24", percent: 87.5 }], licenses: null,
    }} />));
    expect(screen.getByText(/DNS: 2 views · ≥3 authoritative zones/)).toBeInTheDocument();
    expect(screen.getByText("Most utilised networks")).toBeInTheDocument();
    expect(screen.getByText("87.5%")).toBeInTheDocument();
    expect(screen.queryByText(/DHCP:/)).toBeNull();
    expect(screen.queryByText("Licenses")).toBeNull();
  });

  it("marks expired licenses red", () => {
    render(withTheme(<GridMembersPanel members={[]} summary={{
      dns_views: null, dns_views_at_least: false, auth_zones: null, auth_zones_at_least: false,
      dhcp_networks: null, dhcp_networks_at_least: false, dhcp_ranges: null, dhcp_ranges_at_least: false,
      top_networks: null, licenses: [{ member: "FW-TANGO-04", type: "DNS", expiry_date: "2020-01-01" }],
    }} />));
    expect(screen.getByText(/FW-TANGO-04 · DNS · expires on 2020-01-01/)).toHaveStyle({ color: m3Theme.palette.error.main });
    expect(screen.queryByText("Most utilised networks")).toBeNull();
  });
});

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status });
}

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

const STANDALONE_DEVICE = {
  device_id: "dev-1",
  vendor_hint: "check_point",
  enrollment_state: "ENROLLED",
  hostname: "FW-TANGO-04",
  model: "Quantum",
  software_version: "R81.20",
  ha_role: null,
  cluster_member_ref: null,
};

const CLUSTER_MEMBER_A = {
  device_id: "dev-a",
  vendor_hint: "check_point",
  enrollment_state: "ENROLLED",
  hostname: "FW-ROMEO-01-M1",
  model: "Quantum",
  software_version: "R81.20",
  ha_role: "active",
  cluster_member_ref: "CLS-ROMEO-01",
};

const CLUSTER_MEMBER_B = {
  ...CLUSTER_MEMBER_A,
  device_id: "dev-b",
  hostname: "FW-ROMEO-01-M2",
  ha_role: "standby",
};

describe("InventoryScreen device selection and panels", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each(["check_point", "palo_alto", "fortinet", "cisco_asa"])(
    "opens an uncollected standalone %s gateway without requesting cluster inventory", async (vendor) => {
      const device = { ...STANDALONE_DEVICE, role: "gateway", vendor_hint: vendor, hostname: "FW-TANGO-04" };
      const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = String(input);
        const bodies: Record<string, unknown> = {
          "/devices": { devices: [device] },
          "/devices/dev-1": { ...device, job: null },
          "/devices/dev-1/https-certificate": { available: false },
          "/devices/dev-1/inventory": { device_id: "dev-1", collected_at: null, contexts: [] },
          "/devices/dev-1/lifecycle": { device_id: "dev-1", risk: "UNKNOWN", status: "NO_LIFECYCLE_DATA" },
          "/api/v2/ssh-trust?device_id=dev-1": { mode: "WARN", observations: [] },
          "/api/v2/backups/deviations": { active_major_deviations: [], total_deviations_checked: 0, asa_config_relations: [] },
          "/api/v2/log-findings/chips": { enabled: false, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL", window_days: 7, counts: "", chips: [], truncated: false },
        };
        return Promise.resolve(jsonResponse(url in bodies ? 200 : 404, bodies[url] ?? { error: "NOT_FOUND" }));
      });
      vi.stubGlobal("fetch", fetchMock);
      render(withTheme(<InventoryScreen />));
      fireEvent.click(await screen.findByText("FW-TANGO-04"));
      await screen.findByRole("tablist", { name: "Device detail" });
      // A Cisco ASA fleet also reads the saved-vs-running relations (V253); Check Point and Palo Alto fleets read log-finding chips.
      const hasLogChips = vendor === "check_point" || vendor === "palo_alto";
      const expectedCalls = 10 + (vendor === "cisco_asa" ? 1 : 0) + (hasLogChips ? 1 : 0);
      await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(expectedCalls));
      // The lifecycle is a cell of the Platform identity grid (the header's collapsible panel), so the header no longer reads it on its own; the
      // header's "Config read" age asks the small configuration summary route (F-9), and the state row (roadmap 2.1)
      // reads the backups and, for an assessed vendor, the device's compliance. The approved labels are read once for the list
      // and the detail together. No cluster inventory, no readiness.
      expect(fetchMock.mock.calls.map(([url]) => url).sort()).toEqual([
        ...(vendor === "cisco_asa" ? ["/api/v2/backups/deviations"] : []),
        ...(hasLogChips ? ["/api/v2/log-findings/chips"] : []),
        "/api/v2/labels/assignments",
        "/api/v2/overview", "/api/v2/ssh-trust?device_id=dev-1", "/devices", "/devices/dev-1", "/devices/dev-1/backups", "/devices/dev-1/compliance",
        "/devices/dev-1/configuration", "/devices/dev-1/https-certificate", "/devices/dev-1/inventory",
      ].sort());
      expect(screen.getByText("This device has not been collected yet. Use Collect now to read its interfaces.")).toBeInTheDocument();
      expect(screen.queryByText("Inventory unavailable")).toBeNull();
      expect(screen.queryByRole("alert")).toBeNull();
    },
  );

  it("pairs Identity verified with a red certificate pill and keeps the certificate block in the header's Platform identity panel", async () => {
    const DAY = 86_400_000;
    const device = { ...STANDALONE_DEVICE, role: "appliance", vendor_hint: "infoblox", hostname: "FW-NOVEMBER-02",
      identity_check: { state: "VERIFIED", basis: "HTTPS_CERTIFICATE", first_use: false, checked_at: "2026-10-18T03:00:00Z" } };
    const bodies: Record<string, unknown> = {
      "/devices": { devices: [device] },
      "/devices/dev-1": { ...device, job: null },
      "/devices/dev-1/https-certificate": { available: true, strict: false, certificate_changed: false, can_accept: false,
        can_set_strict: false, certificates: [{ trust_entry_id: "t-1", status: "ACTIVE", fingerprint_sha256: "f".repeat(64),
          subject_cn: "FW-NOVEMBER-02", issuer_cn: "FW-NOVEMBER-02", not_after: new Date(Date.now() - 7 * DAY - 3_600_000).toISOString() }] },
      "/devices/dev-1/inventory": { device_id: "dev-1", collected_at: null, contexts: [], grid_members: [] },
    };
    vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      return Promise.resolve(jsonResponse(url in bodies ? 200 : 404, bodies[url] ?? { error: "NOT_FOUND" }));
    }));
    render(withTheme(<InventoryScreen />));
    fireEvent.click(await screen.findByText("FW-NOVEMBER-02"));
    expect(await screen.findByText("Certificate expired 7 d ago")).toBeInTheDocument();
    expect(screen.getByText("✓ Identity verified")).toBeInTheDocument();
    // Not loose above the header: the block is inside the header's collapsible Platform identity panel (PO 2026-11-06), after the grid.
    expect(screen.queryByText(/^SHA-256:/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show the Platform identity grid" }));
    const card = await screen.findByLabelText("HTTPS certificate");
    expect(within(card).getByText(/^SHA-256:/)).toBeInTheDocument();
    expect(within(card).getByText("Strict mode: Off")).toBeInTheDocument();
    expect(screen.getByText(/^Identity verified means the last connection compared the SSH host key or HTTPS certificate fingerprint/)).toBeInTheDocument();
    // Roadmap 2.6: the grid (with the reference) comes first, then the certificate block, then the badge's basis.
    const reference = screen.getByText("REFERENCE");
    expect(reference.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("fetches and renders a selected standalone device's interfaces and routes", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/devices") {
        return Promise.resolve(jsonResponse(200, { devices: [{ ...STANDALONE_DEVICE, ha_peer_unconfirmed: true }] }));
      }
      if (url === "/devices/dev-1/inventory") {
        return Promise.resolve(
          jsonResponse(200, {
            device_id: "dev-1",
            collected_at: "2026-09-14T12:00:00Z",
            job: { job_id: "job-1", state: "COMPLETED", outcome: "SUCCESS", terminal_reason: null },
            contexts: [
              {
                context: "physical",
                interfaces: [
                  {
                    name: "eth0",
                    parent: null,
                    kind: "physical",
                    state: "up",
                    addresses: [{ address: "198.51.100.5/24", family: "ipv4", role: "member" }],
                  },
                ],
                routes: [
                  { destination: "0.0.0.0/0", next_hop: "198.51.100.1", interface: "eth0", protocol: "default", table: null },
                ],
              },
            ],
          }),
        );
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<InventoryScreen />));

    await waitFor(() => expect(screen.getByText("FW-TANGO-04")).toBeInTheDocument());
    // R2: the tree row carries no HA sentence; the header states it once the device is open
    expect(screen.queryByText(/peer named, not confirmed/)).toBeNull();
    fireEvent.click(screen.getByText("FW-TANGO-04"));

    await waitFor(() => expect(screen.getByText("eth0")).toBeInTheDocument());
    expect(screen.getAllByText(/^HA: peer named, not confirmed/)).toHaveLength(1);
    expect(screen.getByText("198.51.100.5/24")).toBeInTheDocument();
    expect(screen.queryByText("dev-1")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Show the Platform identity grid" }));
    const reference = screen.getByText("REFERENCE").parentElement as HTMLElement;
    expect(within(reference).getByText("dev-1")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Routing" }));
    await waitFor(() => expect(screen.getByText("0.0.0.0/0")).toBeInTheDocument());
  });

  it("renders the VLAN id column and the context's HA role when the run recorded them", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/devices") {
        return Promise.resolve(jsonResponse(200, { devices: [STANDALONE_DEVICE] }));
      }
      if (url === "/devices/dev-1/inventory") {
        return Promise.resolve(
          jsonResponse(200, {
            device_id: "dev-1",
            collected_at: "2026-09-14T12:00:00Z",
            job: { job_id: "job-1", state: "COMPLETED", outcome: "SUCCESS", terminal_reason: null },
            contexts: [
              {
                context: "physical",
                ha: { role: "ACTIVE", cluster_mode: "High Availability" },
                interfaces: [
                  {
                    name: "eth0.100",
                    parent: "eth0",
                    kind: "vlan",
                    state: "up",
                    vlan_id: 100,
                    addresses: [],
                  },
                ],
                routes: [],
              },
            ],
          }),
        );
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<InventoryScreen />));

    await waitFor(() => expect(screen.getByText("FW-TANGO-04")).toBeInTheDocument());
    fireEvent.click(screen.getByText("FW-TANGO-04"));

    await waitFor(() => expect(screen.getByText("eth0.100")).toBeInTheDocument());
    expect(screen.getByText("100")).toBeInTheDocument();
    expect(screen.getByText("ACTIVE")).toBeInTheDocument();
    expect(screen.getByText("High Availability")).toBeInTheDocument();
  });

  it.each([
    { vendor: "check_point", label: "Check Point ClusterXL" },
    { vendor: "cisco_asa", label: "Cisco ASA failover" },
    { vendor: "fortinet", label: "FortiGate HA" },
  ])("renders the $vendor cluster unified view with its label and one VIP", async ({ vendor, label }) => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/devices") {
        return Promise.resolve(jsonResponse(200, { devices: [
          { ...CLUSTER_MEMBER_A, vendor_hint: vendor }, { ...CLUSTER_MEMBER_B, vendor_hint: vendor },
        ] }));
      }
      if (url === "/clusters/CLS-ROMEO-01/inventory") {
        return Promise.resolve(
          jsonResponse(200, {
            cluster_member_ref: "CLS-ROMEO-01",
            members: [
              { device_id: "dev-a", hostname: "FW-ROMEO-01-M1" },
              { device_id: "dev-b", hostname: "FW-ROMEO-01-M2" },
            ],
            contexts: [
              {
                context: "physical",
                interfaces: [
                  {
                    name: "eth0",
                    kind: "physical",
                    addresses: [{ address: "192.0.2.100/24", family: "ipv4", role: "cluster_virtual" }],
                    presence: "all",
                    differences: [{ device_id: "dev-b", field: "state", value: "down" }],
                  },
                ],
                routes: [],
              },
            ],
          }),
        );
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<InventoryScreen />));

    await waitFor(() => expect(screen.getByText("CLS-ROMEO-01")).toBeInTheDocument());
    fireEvent.click(screen.getByText("CLS-ROMEO-01"));

    // The membership marker names both members, and the VIP appears exactly once.
    await waitFor(() => expect(screen.getAllByText("FW-ROMEO-01-M2").length).toBeGreaterThan(0));
    expect(screen.getAllByText("192.0.2.100/24")).toHaveLength(1);
    expect(screen.getByText("VIP")).toBeInTheDocument();
    expect(screen.getByText(/state = down/)).toBeInTheDocument();
    expect(screen.getAllByText(label).length).toBeGreaterThan(0);
  });

  it.each([
    { roles: ["active", "standby"], labels: ["FW-TANGO-01 (active)", "FW-TANGO-01 (standby)"] },
    { roles: [null, null], labels: ["FW-TANGO-01 #1", "FW-TANGO-01 #2"] },
  ])("distinguishes duplicate cluster member names and hides unmatched ids", async ({ roles, labels }) => {
    const unknownId = "123e4567-e89b-12d3-a456-426614174000";
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/devices") {
        return Promise.resolve(jsonResponse(200, { devices: [
          { ...CLUSTER_MEMBER_A, hostname: "FW-TANGO-01", ha_role: roles[0] },
          { ...CLUSTER_MEMBER_B, hostname: "FW-TANGO-01", ha_role: roles[1] },
        ] }));
      }
      if (url === "/clusters/CLS-ROMEO-01/inventory") {
        return Promise.resolve(jsonResponse(200, {
          cluster_member_ref: "CLS-ROMEO-01",
          members: [
            { device_id: "dev-a", hostname: "FW-TANGO-01", ha_role: roles[0] },
            { device_id: "dev-b", hostname: "FW-TANGO-01", ha_role: roles[1] },
          ],
          contexts: [{
            context: "physical",
            interfaces: [{
              name: "eth0", kind: "physical", presence: "all", addresses: [],
              member_addresses: { "dev-a": [{ address: "192.0.2.1/24", family: "ipv4", role: "member" }], "dev-b": [{ address: "192.0.2.2/24", family: "ipv4", role: "member" }] },
              member_states: { "dev-a": "down", "dev-b": "up", [unknownId]: "up" },
              differences: [{ device_id: unknownId, field: "state", value: "up" }],
            }],
            routes: [],
          }],
        }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<InventoryScreen />));

    await waitFor(() => expect(screen.getByText("CLS-ROMEO-01")).toBeInTheDocument());
    fireEvent.click(screen.getByText("CLS-ROMEO-01"));
    for (const label of labels) await waitFor(() => expect(screen.getAllByText(label).length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole("tab", { name: "Interfaces" }));
    await waitFor(() => expect(screen.getByText("eth0")).toBeInTheDocument());
    for (const label of labels) {
      expect(screen.getAllByText(label).length).toBeGreaterThan(0);
      expect(screen.getByRole("columnheader", { name: label })).toBeInTheDocument();
    }
    expect(screen.getByText("Degraded")).toBeInTheDocument();
    expect(screen.queryByText(new RegExp(unknownId))).toBeNull();
  });

  it("Collect now submits, polls the device, and refreshes the inventory once the job is terminal", async () => {
    let devicePollCount = 0;
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/devices") {
        return Promise.resolve(jsonResponse(200, { devices: [STANDALONE_DEVICE] }));
      }
      if (url === "/devices/dev-1/inventory") {
        return Promise.resolve(jsonResponse(200, { device_id: "dev-1", collected_at: null, job: null, contexts: [] }));
      }
      if (url === "/session/status") {
        return Promise.resolve(jsonResponse(200, { csrf_token: "token-1" }));
      }
      if (url === "/devices/dev-1/inventory/collect" && init?.method === "POST") {
        return Promise.resolve(jsonResponse(202, { job_id: "job-2" }));
      }
      if (url === "/devices/dev-1") {
        devicePollCount += 1;
        const terminal = devicePollCount >= 2;
        return Promise.resolve(
          jsonResponse(200, {
            device_id: "dev-1",
            vendor_hint: "check_point",
            enrollment_state: "ENROLLED",
            disabled: false,
            facts: null,
            peer_follow_outcome: null,
            peer_follow_reason: null,
            identity_mismatch_state: "NONE",
            cluster_member_ref: null,
            job: { job_id: "job-2", state: terminal ? "COMPLETED" : "EXECUTING", outcome: terminal ? "SUCCESS" : null, terminal_reason: null },
          }),
        );
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<InventoryScreen />));

    await waitFor(() => expect(screen.getByText("FW-TANGO-04")).toBeInTheDocument());
    fireEvent.click(screen.getByText("FW-TANGO-04"));

    const collectButton = await screen.findByRole("button", { name: "Collect" });
    await waitFor(() => expect(collectButton).toBeEnabled());
    fireEvent.click(collectButton);
    const inventoryItem = await screen.findByRole("menuitem", { name: /Inventory:/ });
    fireEvent.click(inventoryItem);

    await waitFor(() =>
      expect(fetchMock.mock.calls.some((call) => String(call[0]) === "/devices/dev-1/inventory/collect")).toBe(true),
    );
    await waitFor(() => expect(devicePollCount).toBeGreaterThanOrEqual(2), { timeout: 5000 });
  });
});

describe("BackupPanel", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders a loading state rather than no-backups while the request is in flight", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return new Promise(() => {}); // request never resolves
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));

    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(screen.queryByText("No backups")).not.toBeInTheDocument();
  });

  it("renders an empty panel when no backups are retained", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, { backups: [] }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));
    await waitFor(() => expect(screen.getByText("No backups")).toBeInTheDocument());
    expect(screen.getByText("No backup has been retained for this device.")).toBeInTheDocument();
  });

  it("renders a list of backups with their properties, translating a null deviation state to 'not evaluated'", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, {
          backups: [
            {
              artefact_id: "art-1",
              device_id: "dev-1",
              collected_at: "2026-09-14T12:00:00Z",
              size_bytes: 1024,
              digest_prefix: "abcd123",
              validation_level: "trusted",
              deviation_state: null
            },
            {
              artefact_id: "art-2",
              device_id: "dev-1",
              collected_at: "2026-09-13T12:00:00Z",
              size_bytes: 1024,
              digest_prefix: "9876xyz",
              validation_level: "trusted",
              deviation_state: "changed"
            },
            {
              artefact_id: "art-3",
              device_id: "dev-1",
              collected_at: "2026-09-12T12:00:00Z",
              size_bytes: 1024,
              digest_prefix: "3456abc",
              validation_level: "trusted",
              deviation_state: "unchanged"
            },
            {
              artefact_id: "art-4",
              device_id: "dev-1",
              collected_at: "2026-09-11T12:00:00Z",
              size_bytes: 1024,
              digest_prefix: "7890def",
              validation_level: "trusted",
              deviation_state: "first"
            }
          ]
        }));
      }
      if (String(input).startsWith("/api/v2/jobs")) {
        return Promise.resolve(jsonResponse(200, { items: [], total: 0, page: 1, page_size: 25 }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));

    await waitFor(() => expect(screen.getByText("abcd123")).toBeInTheDocument());
    expect(screen.getByText("9876xyz")).toBeInTheDocument();

    // the same words as the fleet table; a byte change is neutral "Bytes changed" until a comparison has run
    expect(screen.getByText("Not evaluated")).toBeInTheDocument();
    expect(screen.getByText("Bytes changed")).toBeInTheDocument();
    expect(screen.getByText("Unchanged")).toBeInTheDocument();
    expect(screen.getByText("First backup")).toBeInTheDocument();
    expect(screen.getByText(/Backup archives are compared by digest only/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows the error rather than an empty table on failure", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(500, { error: "Failed to connect to storage" }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));

    await waitFor(() => expect(screen.getByText("Failed to connect to storage")).toBeInTheDocument());
    expect(screen.getByText("Backup unavailable")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("submits the backup request with the typed reason when reason is long enough", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, { backups: [] }));
      }
      if (url === "/session/status") {
        return Promise.resolve(jsonResponse(200, { csrf_token: "tok-1" }));
      }
      if (url === "/devices/dev-1/backup/collect" && init?.method === "POST") {
        return Promise.resolve(jsonResponse(202, { job_id: "bkjob-1" }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument());

    const field = screen.getByRole("textbox", { name: /Backup reason/i });
    fireEvent.change(field, { target: { value: "scheduled maintenance window" } });

    const button = screen.getByRole("button", { name: "Request backup" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);

    await waitFor(() =>
      expect(fetchMock.mock.calls.some((call) => String(call[0]) === "/devices/dev-1/backup/collect")).toBe(true),
    );
    const collectCall = fetchMock.mock.calls.find((call) => String(call[0]) === "/devices/dev-1/backup/collect");
    const body = JSON.parse(collectCall?.[1]?.body as string);
    expect(body.reason).toBe("scheduled maintenance window");

    await waitFor(() =>
      expect(screen.getByText(/Backup request accepted/i)).toBeInTheDocument(),
    );
  });

  it("refuses locally without sending a request when the reason is shorter than 8 characters", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, { backups: [] }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument());

    const field = screen.getByRole("textbox", { name: /Backup reason/i });
    fireEvent.change(field, { target: { value: "short" } });

    // Both the helper text and the inline validation message mention "at least 8 characters".
    const minMessages = screen.getAllByText(/at least 8 characters/i);
    expect(minMessages.length).toBeGreaterThanOrEqual(1);

    const button = screen.getByRole("button", { name: "Request backup" });
    expect(button).toBeDisabled();

    // No collect call should have been made.
    expect(
      fetchMock.mock.calls.some((call) => String(call[0]) === "/devices/dev-1/backup/collect"),
    ).toBe(false);
  });

  it("shows the server's own code and reason verbatim on a 409 refusal", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, { backups: [] }));
      }
      if (url === "/session/status") {
        return Promise.resolve(jsonResponse(200, { csrf_token: "tok-1" }));
      }
      if (url === "/devices/dev-1/backup/collect" && init?.method === "POST") {
        return Promise.resolve(
          jsonResponse(409, {
            error: "ADMISSION_REFUSED",
            code: "DEVICE_NOT_IN_BACKUP_PILOT_ALLOWLIST",
            reason: "device dev-1 is not on the backup pilot allowlist (14H BK-1) -- refused, never a silent skip",
          }),
        );
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument());

    const field = screen.getByRole("textbox", { name: /Backup reason/i });
    fireEvent.change(field, { target: { value: "scheduled maintenance" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Request backup" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Request backup" }));

    await waitFor(() =>
      expect(
        screen.getByText(
          "DEVICE_NOT_IN_BACKUP_PILOT_ALLOWLIST: device dev-1 is not on the backup pilot allowlist (14H BK-1) -- refused, never a silent skip",
        ),
      ).toBeInTheDocument(),
    );
  });

  it("refreshes the backup list after a 202 admission", async () => {
    let listCallCount = 0;
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/devices/dev-1/backups") {
        listCallCount += 1;
        const second = listCallCount > 1;
        return Promise.resolve(
          jsonResponse(200, {
            backups: second
              ? [
                  {
                    artefact_id: "art-fresh",
                    device_id: "dev-1",
                    collected_at: "2026-09-15T00:00:00Z",
                    size_bytes: 512,
                    digest_prefix: "newone1",
                    validation_level: "trusted",
                    deviation_state: "first",
                  },
                ]
              : [],
          }),
        );
      }
      if (url === "/session/status") {
        return Promise.resolve(jsonResponse(200, { csrf_token: "tok-1" }));
      }
      if (url === "/devices/dev-1/backup/collect" && init?.method === "POST") {
        return Promise.resolve(jsonResponse(202, { job_id: "bkjob-2" }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));
    await waitFor(() => expect(screen.queryByText("Loading…")).not.toBeInTheDocument());

    const field = screen.getByRole("textbox", { name: /Backup reason/i });
    fireEvent.change(field, { target: { value: "post-change verification" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Request backup" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Request backup" }));

    await waitFor(() => expect(screen.getByText("newone1")).toBeInTheDocument());
    expect(listCallCount).toBeGreaterThanOrEqual(2);
  });

  it("has no restore, download, or decrypt control", () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === "/devices/dev-1/backups") {
        return Promise.resolve(jsonResponse(200, { backups: [] }));
      }
      return Promise.resolve(jsonResponse(404, { error: "NOT_FOUND" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(withTheme(<BackupPanel deviceId="dev-1" />));

    // None of these words should ever appear as a button or label.
    expect(screen.queryByRole("button", { name: /restore/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /download/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /decrypt/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/restore/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/download/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/decrypt/i)).not.toBeInTheDocument();
  });
});

describe("buildUnifiedContextTabs", () => {
  it("formats Check Point virtual systems without duplicating (VSID n)", () => {
    const contexts = [
      { context: "physical", interfaces: [] },
      { context: "2", vs_name: "VS-ROMEO-01-02 (VSID 2)", interfaces: [] },
      { context: "3", vs_name: "VS-ROMEO-01-03", interfaces: [] },
    ];
    const virtualSystems = ["VS-ROMEO-01-02 (VSID 2)", "VS-ROMEO-01-03"];

    const { tabs, resolveContext } = buildUnifiedContextTabs(contexts, virtualSystems);

    expect(tabs).toHaveLength(3);
    expect(tabs[0].label).toBe("Physical / VS0");
    // Should NOT be "VS: VS-ROMEO-01-02 (VSID 2) (VSID 2)"
    expect(tabs[1].label).toBe("VS: VS-ROMEO-01-02 (VSID 2)");
    // Should append (VSID 3) because VS-ROMEO-01-03 doesn't have parens
    expect(tabs[2].label).toBe("VS: VS-ROMEO-01-03 (VSID 3)");

    expect(resolveContext("VS-ROMEO-01-02 (VSID 2)")).toBe(contexts[1]);
    expect(resolveContext("2")).toBe(contexts[1]);
  });

  it("formats Palo Alto virtual systems with VR name first and VSYS prefix", () => {
    const contexts = [
      { context: "vsys1", vs_name: "default (vsys1)", interfaces: [] },
      { context: "vsys2", vs_name: "VS-ROMEO-01-02 (vsys2)", interfaces: [] },
    ];
    const virtualSystems = ["default (vsys1)", "VS-ROMEO-01-02 (vsys2)"];

    const { tabs, resolveContext } = buildUnifiedContextTabs(contexts, virtualSystems);

    expect(tabs).toHaveLength(2);
    expect(tabs[0].label).toBe("VSYS: default (vsys1)");
    expect(tabs[1].label).toBe("VSYS: VS-ROMEO-01-02 (vsys2)");

    expect(resolveContext("default (vsys1)")).toBe(contexts[0]);
    expect(resolveContext("vsys1")).toBe(contexts[0]);
  });
});

describe("interface link facts (V148)", () => {
  it("shows Zone and MAC columns only when the device reported them", async () => {
    const { InterfacesPanel } = await import("../src/product-modules/inventory/InventoryPanels");
    const contexts = [{
      context: "physical", vs_name: null, ha: null, routes: [],
      interfaces: [
        { name: "ethernet1/1", parent: null, kind: "physical", state: "up", vlan_id: null,
          mac_address: "00:1b:17:**:**:**", zone: "ZONE-ALPHA-01",
          addresses: [{ address: "192.0.2.1/24", family: "ipv4" as const, role: "member" as const }] },
        { name: "ethernet1/2", parent: null, kind: "physical", state: "up", vlan_id: null, addresses: [] },
      ],
    }];
    render(withTheme(<InterfacesPanel contexts={contexts as never} member={{ device_id: "d1", hostname: "FW-TANGO-04" }} isPaloAlto />));
    expect(await screen.findByText("Zone")).toBeInTheDocument();
    expect(screen.getByText("MAC")).toBeInTheDocument();
    expect(screen.getByText("ZONE-ALPHA-01")).toBeInTheDocument();
    expect(screen.getByText("00:1b:17:**:**:**")).toBeInTheDocument();
  });

  it("hides both columns when no interface carries a zone or MAC", async () => {
    const { InterfacesPanel } = await import("../src/product-modules/inventory/InventoryPanels");
    const contexts = [{ context: "physical", vs_name: null, ha: null, routes: [],
      interfaces: [{ name: "eth0", parent: null, kind: "physical", state: "up", vlan_id: null, addresses: [] }] }];
    render(withTheme(<InterfacesPanel contexts={contexts as never} member={{ device_id: "d1", hostname: "FW-TANGO-04" }} />));
    expect(await screen.findByText("eth0")).toBeInTheDocument();
    expect(screen.queryByText("Zone")).toBeNull();
    expect(screen.queryByText("MAC")).toBeNull();
  });
});

describe("Devices list: Saved config differs filter", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("narrows the list to the ASA units whose saved configuration differs", async () => {
    const asa = (id: string, name: string) => ({ ...STANDALONE_DEVICE, device_id: id, vendor_hint: "cisco_asa", role: "gateway", hostname: name });
    const bodies: Record<string, unknown> = {
      "/devices": { devices: [asa("dev-1", "FW-TANGO-04"), asa("dev-2", "FW-TANGO-05")] },
      "/api/v2/backups/deviations": { active_major_deviations: [], total_deviations_checked: 0, asa_config_relations: [
        { device_id: "dev-1", relation: "MISMATCH", lines_differing: 4, differing_keywords: { "access-list": 3, "object-group": 1 } },
        { device_id: "dev-2", relation: "MATCH", lines_differing: 0, differing_keywords: {} },
      ] },
    };
    vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      return Promise.resolve(jsonResponse(url in bodies ? 200 : 404, bodies[url] ?? { error: "NOT_FOUND" }));
    }));
    render(withTheme(<InventoryScreen />));
    expect(await screen.findByText("FW-TANGO-05")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: /Saved config differs · 1/ }));
    await waitFor(() => expect(screen.queryByText("FW-TANGO-05")).toBeNull());
    expect(screen.getByText("FW-TANGO-04")).toBeInTheDocument();
  });
});
