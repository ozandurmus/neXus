import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { batchCounts, foldBatches, foldJobRuns, ChangeFeedPanel, coverageTone, coverageWord, defaultRangeLabel, kindTone, rangeToQuery } from "../src/product-modules/policy/ChangeFeedPanel";
import { automaticReadWords } from "../src/product-modules/policy/changeFeedConfigModel";
import { loadErrorText } from "../e2e/safety";
import { SessionContext } from "../src/ui-kit/gateContext";
import type { ChangeFeedEvent, ChangeFeedPage } from "../src/auth/adminApi";

/** Synthetic, masked-shaped data: pseudonyms, USR- tokens, RFC 5737 addresses; nothing from a real estate. */
const page: ChangeFeedPage = {
  events: [
    { key: "crash:a1", kind: "DEVICE_EVENT", source: "device_crash_alert", time: "2026-10-17T03:10:00Z", time_basis: "UTC", device_time: null,
      vendor: "check_point", device_id: "d-cp", device_name: "FW-TANGO-04", actor: "device", what: "new crash or dump file · process UNKNOWN · 1",
      detail: "newest file mtime (device epoch) 1760677200", tone: "BAD", diff: [],
      links: { device: "?screen=inventory&device_id=d-cp&tab=logs", policy_id: null, rule_id: null, job_id: "j-log", job_type: null } },
    { key: "pan_config:c:1", kind: "USER", source: "pan_config", time: "2026-10-16T23:14:09Z", time_basis: "DEVICE_LOCAL", device_time: "2026/10/17 02:14:09",
      vendor: "palo_alto", device_id: "d-pan", device_name: "FW-JULIET-06", actor: "USR-0123456789", what: "edit vsys vsys1 rulebase security rules app-backup-allow",
      detail: "result Submitted · client Web · seqno 41", tone: "NEUTRAL",
      diff: [{ op: "-", text: "<action>deny</action>" }, { op: "+", text: "<action>allow</action>" }],
      links: { device: "?screen=inventory&device_id=d-pan&tab=logs", policy_id: null, rule_id: null, job_id: null, job_type: null } },
    { key: "jobs:cp_system_log_collect:1760659200", kind: "NEXUS_JOB", source: "jobs", time: "2026-10-16T21:00:00Z", time_basis: "UTC", device_time: null,
      vendor: "check_point", device_id: null, device_name: null, actor: "Overwatch", what: "47 jobs · 47 devices · 47 completed", detail: "job type cp_system_log_collect",
      tone: "OK", diff: [], links: { device: null, policy_id: null, rule_id: null, job_id: null, job_type: "cp_system_log_collect" } },
    { key: "policy:3", kind: "USER", source: "policy_rule_history", time: "2026-10-16T15:30:00Z", time_basis: "UTC", device_time: null,
      vendor: "check_point", device_id: "d-cp", device_name: "FW-TANGO-04", actor: "USR-abcdef0123", what: "modified rule 7 · RULE-BRAVO-02 · policy POL-ALPHA-01",
      detail: null, tone: "NEUTRAL", diff: [{ op: "-", text: "action: \"allow\"" }, { op: "+", text: "action: \"deny\"" }],
      links: { device: "?screen=inventory&device_id=d-cp&tab=logs", policy_id: "p1", rule_id: "r1", job_id: null, job_type: null } },
  ],
  next_cursor: "synthetic_cursor", range_start: "2026-10-16T09:00:00Z", range_end: "2026-10-17T09:00:00Z",
  kinds: ["USER", "NEXUS_JOB", "DEVICE_EVENT"], vendor: null, device_id: null, masked: true,
  ordering_note: "Device-clock times (DEVICE_LOCAL) are shown as the device wrote them and ordered as Europe/Istanbul; no device prints a zone.",
  coverage: [
    { source: "policy_rule_history", kind: "USER", state: "OK", note: "stored rule revisions", events: 1 },
    { source: "pan_config", kind: "USER", state: "PARTIAL", note: "2 chunks read, 1 unreadable", events: 1 },
    { source: "policy_change_evidence", kind: "USER", state: "OFF", note: "Check Point show-changes: no evidence stored (the V163 reader is off by default)", events: 0 },
    { source: "cp_cpwd_elg", kind: "DEVICE_EVENT", state: "NOT_PERMITTED", note: "needs system_log_read", events: 0 },
    { source: "jobs", kind: "NEXUS_JOB", state: "UNAVAILABLE", note: "query failed: IllegalStateException", events: 0 },
  ],
};

function mount() {
  return render(<ThemeProvider theme={m3Theme}><ChangeFeedPanel /></ThemeProvider>);
}
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
function stub(feed: (url: string) => Response) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    if (url === "/devices") return response({ devices: [{ device_id: "d-cp", vendor_hint: "check_point", enrollment_state: "ENROLLED", hostname: "FW-TANGO-04", model: null, software_version: null, ha_role: null, cluster_member_ref: null }] });
    return feed(url);
  }));
  return calls;
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const revision = (n: number, type: string, extra: Partial<ChangeFeedEvent> = {}): ChangeFeedEvent => ({
  key: `policy:${n}`, kind: "USER", source: "policy_rule_history", time: "2026-10-16T15:30:00Z", time_basis: "UTC", device_time: null,
  vendor: "fortinet", device_id: null, device_name: "FW-JULIET-06, FW-JULIET-07, FW-JULIET-08, FW-JULIET-09", actor: "UNKNOWN (observed by collection)",
  what: `${type} rule ${n} · RULE-ALPHA-0${n} · policy POLICY-ALPHA`, detail: "time observed at collection, not the change time", tone: "NEUTRAL",
  diff: [{ op: "+", text: 'action: "allow"' }],
  links: { device: null, policy_id: "p1", rule_id: `r${n}`, job_id: null, job_type: null },
  actor_state: "UNSUPPORTED", actor_reason: "VENDOR_RECORDS_NO_RULE_AUTHOR", changed_at: null, changed_at_basis: "OBSERVED_AT_COLLECTION",
  observed_at: "2026-10-16T15:30:00Z", targets: ["FW-JULIET-06", "FW-JULIET-07", "FW-JULIET-08", "FW-JULIET-09"],
  batch: { key: "batch:p1:2026-10-16T15:30:00Z", kind: "COLLECTION", policy_id: "p1", observed_at: "2026-10-16T15:30:00Z" }, ...extra,
});

describe("batch folding", () => {
  it("folds revisions that share a collection batch and leaves a batch of one alone", () => {
    const events = [revision(1, "added"), revision(2, "modified"), revision(3, "removed"), { ...revision(4, "added"), batch: { ...revision(4, "added").batch!, key: "batch:p2:x" } }];
    const folded = foldBatches(events);
    expect(folded.map((e) => e.type)).toEqual(["batch", "event"]);
    expect(folded[0].type === "batch" && folded[0].events.length).toBe(3);
    expect(batchCounts(events.slice(0, 3))).toBe("1 added, 1 modified, 1 removed");
  });
  it("renders one Batch Card with the count, a gateways pill with a popover, and the actor and time basis apart", async () => {
    stub(() => response({ ...page, events: [revision(1, "added"), revision(2, "modified"), revision(3, "modified")] }));
    mount();
    const list = await screen.findByRole("list", { name: "Change timeline" });
    expect(within(list).getAllByRole("listitem", { hidden: false }).filter((li) => li.hasAttribute("data-batch"))).toHaveLength(1);
    expect(within(list).getByText("3 rule changes: 1 added, 2 modified")).toBeInTheDocument();
    expect(within(list).getAllByText("Observed at collection")).toHaveLength(1);
    const pill = within(list).getByRole("button", { name: "4 gateways" });
    expect(screen.queryByRole("list", { name: "Gateways" })).toBeNull();
    fireEvent.click(pill);
    expect(within(screen.getByRole("list", { name: "Gateways" })).getAllByRole("listitem")).toHaveLength(4);
    fireEvent.click(within(list).getByRole("button", { name: /Collection batch/ }));
    expect(within(list).getAllByText("UNSUPPORTED").length).toBeGreaterThan(0);
    expect(within(list).getAllByText("This platform's configuration carries no per-rule author.").length).toBeGreaterThan(0);
  });
  it("keeps up to three gateways inline and names the reason of an unknown actor", async () => {
    stub(() => response({ ...page, events: [revision(1, "added", { targets: ["FW-TANGO-01", "FW-TANGO-02"], actor_state: "UNKNOWN", actor_reason: "READER_BACKLOG", batch: null })] }));
    mount();
    const list = await screen.findByRole("list", { name: "Change timeline" });
    expect(within(list).getByText("FW-TANGO-01, FW-TANGO-02")).toBeInTheDocument();
    expect(within(list).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(list).getByText("The log was not read up to this collection yet.")).toBeInTheDocument();
    expect(within(list).queryByText("UNKNOWN (observed by collection)")).toBeNull();
  });
});

describe("ChangeFeedPanel", () => {
  it("renders the timeline newest first with who · device · what, kind pills, device-clock times and deep links", async () => {
    stub(() => response(page));
    mount();
    expect(screen.getByText("Loading changes…")).toBeInTheDocument();
    const list = await screen.findByRole("list", { name: "Change timeline" });
    const items = within(list).getAllByRole("listitem");
    expect(items.map((li) => li.getAttribute("data-source"))).toEqual(["device_crash_alert", "pan_config", "jobs", "policy_rule_history"]);
    // who · device · what, the device a link to its Logs tab
    expect(within(items[1]).getByText("USR-0123456789")).toBeInTheDocument();
    expect(within(items[1]).getByRole("link", { name: "FW-JULIET-06" })).toHaveAttribute("href", "?screen=inventory&device_id=d-pan&tab=logs");
    expect(within(items[1]).getByText(/edit vsys vsys1 rulebase/)).toBeInTheDocument();
    // a device-clock time is the device's own text, never converted, and says so
    expect(within(items[1]).getByText("2026/10/17 02:14:09")).toBeInTheDocument();
    expect(within(items[1]).getByText("device clock")).toBeInTheDocument();
    // a UTC instant is the product's one stamp in GMT+3
    expect(within(items[0]).getByText("2026-10-17 06:10:00 GMT+3")).toBeInTheDocument();
    // kind pills from the role table: user = brand, neXus job = neutral/ok, device event = its state
    expect(within(items[1]).getByText("User").closest("[data-pill]")).toHaveAttribute("data-pill", "brand");
    expect(within(items[0]).getByText("Device event").closest("[data-pill]")).toHaveAttribute("data-pill", "bad");
    expect(within(items[2]).getByText("Overwatch job").closest("[data-pill]")).toHaveAttribute("data-pill", "neutral");
    // the folded jobs line names the job type in words and links to the jobs of that type
    expect(within(items[2]).getByText(/Check Point log collection · 47 jobs/)).toBeInTheDocument();
    expect(within(items[2]).getByRole("link", { name: "Jobs of this type" })).toHaveAttribute("href", "/m/operations/jobs?job_type=cp_system_log_collect");
    expect(within(items[0]).getByRole("link", { name: "Job" })).toHaveAttribute("href", "/m/operations/jobs?job=j-log");
    // an event that carries a rule id opens the rule in Policy > Changes, not only the policy
    expect(within(items[3]).getByRole("link", { name: "Rule history" })).toHaveAttribute("href", "?screen=policy&policy_id=p1&rule=r1");
    expect(within(items[3]).queryByRole("link", { name: "Policy history" })).toBeNull();
    expect(screen.getByText(/2026-10-16 12:00 GMT\+3 — 2026-10-17 12:00 GMT\+3 · page 1 · masked view/)).toBeInTheDocument();
  });

  it("keeps a free-text diff collapsed in mono with added and removed lines coloured apart", async () => {
    stub(() => response(page));
    mount();
    const list = await screen.findByRole("list", { name: "Change timeline" });
    const panItem = within(list).getAllByRole("listitem")[1];
    const details = panItem.querySelector("details") as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect(within(panItem).getByText("Diff · 1 added · 1 removed")).toBeInTheDocument();
    fireEvent.click(within(panItem).getByText("Diff · 1 added · 1 removed"));
    const removed = within(panItem).getByText("- <action>deny</action>");
    const added = within(panItem).getByText("+ <action>allow</action>");
    expect(removed).toHaveAttribute("data-op", "-");
    expect(added).toHaveAttribute("data-op", "+");
    expect(getComputedStyle(removed).color).not.toEqual(getComputedStyle(added).color);
    expect(panItem.querySelector("dl")).toBeNull();
  });

  it("shows a policy rule diff as a summary and readable rows, with the exact lines behind Raw", async () => {
    stub(() => response(page));
    mount();
    const list = await screen.findByRole("list", { name: "Change timeline" });
    const policyItem = within(list).getAllByRole("listitem")[3];
    const details = policyItem.querySelector("details") as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect(details.querySelector("summary")?.textContent).toBe("Diff · Action: allow → deny");
    const row = policyItem.querySelector('[data-field="action"]') as HTMLElement;
    expect(row.querySelector("dt")?.textContent).toBe("Action");
    expect(row.querySelector("dd")?.textContent).toBe("~ Modifiedallow → deny");
    fireEvent.click(within(details).getByText("Raw"));
    expect(within(policyItem).getByText('- action: "allow"')).toHaveAttribute("data-op", "-");
    expect(within(policyItem).getByText('+ action: "deny"')).toHaveAttribute("data-op", "+");
  });

  it("names every source and its state in a live coverage row, with the note on hover, and the ordering note", async () => {
    stub(() => response(page));
    mount();
    const coverage = await screen.findByRole("status", { name: "Coverage" });
    const pill = (source: string) => coverage.querySelector(`[data-fact="coverage:${source}"]`) as HTMLElement;
    expect(pill("policy_rule_history")).toHaveAttribute("data-pill", "neutral");
    expect(pill("policy_rule_history").textContent).toBe("Read · 1 · Policy rule history");
    expect(pill("pan_config")).toHaveAttribute("data-pill", "warn");
    expect(pill("policy_change_evidence")).toHaveAttribute("data-pill", "neutral");
    expect(pill("policy_change_evidence").textContent).toBe("Reader off · Policy change evidence");
    expect(pill("cp_cpwd_elg").textContent).toBe("Not permitted · Check Point cpwd");
    expect(pill("jobs")).toHaveAttribute("data-pill", "unknown");
    expect(pill("jobs").textContent).toBe("UNKNOWN · Overwatch jobs");
    expect(within(coverage).getByText(/ordered as Europe\/Istanbul/)).toBeInTheDocument();
  });

  it("sends the filters it shows: range preset, kinds, vendor, device, and pages with the server cursor", async () => {
    const calls = stub(() => response(page));
    mount();
    await screen.findByRole("list", { name: "Change timeline" });
    const first = calls.find((u) => u.startsWith("/api/v2/changes/feed"))!;
    expect(first).toContain("kinds=USER%2CNEXUS_JOB%2CDEVICE_EVENT");
    expect(first).toContain("limit=50");
    expect(first).not.toMatch(/from=|to=/); // the default range is the server's own: no instants are sent
    fireEvent.click(screen.getByRole("button", { name: "7 d" }));
    fireEvent.click(screen.getByRole("button", { name: "Overwatch job" })); // off
    fireEvent.mouseDown(screen.getByLabelText("Vendor"));
    fireEvent.click(await screen.findByRole("option", { name: "Palo Alto" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply feed filters" }));
    await waitFor(() => expect(calls.filter((u) => u.startsWith("/api/v2/changes/feed")).length).toBe(2));
    const second = calls.filter((u) => u.startsWith("/api/v2/changes/feed"))[1];
    expect(second).toContain("kinds=USER%2CDEVICE_EVENT");
    expect(second).toContain("vendor=palo_alto");
    expect(second).not.toContain("cursor=");
    await waitFor(() => expect(screen.getByRole("button", { name: "Older changes" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Older changes" }));
    await waitFor(() => expect(calls.filter((u) => u.startsWith("/api/v2/changes/feed")).length).toBe(3));
    const third = calls.filter((u) => u.startsWith("/api/v2/changes/feed"))[2];
    expect(third).toContain("cursor=synthetic_cursor");
    // the pages of one read share one window: the second page carries the range the server answered
    expect(third).toContain("from=2026-10-16T09%3A00%3A00Z");
    expect(third).toContain("to=2026-10-17T09%3A00%3A00Z");
    expect(await screen.findByText(/page 2/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Newer changes" })).toBeEnabled();
  });

  it("opens on the server's default range: no from/to on the first read, the chip names the server's hours, and 7 d is offered only while it is served", async () => {
    const settings = { default_range_hours: 6, max_range_days: 3, stale_after_hours: 48, failure_lookback_days: 7 };
    const calls = stub((url) => response(url === "/api/v2/changes/settings" ? settings : page));
    mount();
    await screen.findByRole("list", { name: "Change timeline" });
    const feeds = calls.filter((u) => u.startsWith("/api/v2/changes/feed"));
    expect(feeds).toHaveLength(1);
    expect(feeds[0]).not.toMatch(/from=|to=/);
    expect(await screen.findByRole("button", { name: "Last 6 h" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("button", { name: "7 d" })).toBeNull(); // the longest range is 3 days: a 7-day preset would be refused
    expect(screen.queryByRole("button", { name: "Last 24 h" })).toBeNull();
  });

  it("keeps the 7 d chip and names a default of 7 days once, from the server's hours", async () => {
    stub((url) => response(url === "/api/v2/changes/settings" ? { default_range_hours: 24, max_range_days: 31 } : page));
    mount();
    expect(await screen.findByRole("button", { name: "Last 24 h" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "7 d" })).toBeInTheDocument();
    expect(defaultRangeLabel(168)).toBe("Last 7 d");
    expect(defaultRangeLabel(72)).toBe("Last 3 d");
    expect(defaultRangeLabel(30)).toBe("Last 30 h");
    expect(defaultRangeLabel(null)).toBe("Default range");
  });

  it("lists four vendors and sends vendor=cisco_asa and vendor=fortinet", async () => {
    const calls = stub(() => response(page));
    mount();
    await screen.findByRole("list", { name: "Change timeline" });
    const feedCalls = () => calls.filter((u) => u.startsWith("/api/v2/changes/feed"));
    fireEvent.mouseDown(screen.getByLabelText("Vendor"));
    const options = (await screen.findAllByRole("option")).map((o) => o.textContent);
    expect(options).toEqual(expect.arrayContaining(["All vendors", "Check Point", "Palo Alto", "Cisco ASA", "FortiGate"]));
    fireEvent.click(screen.getByRole("option", { name: "Cisco ASA" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply feed filters" }));
    await waitFor(() => expect(feedCalls().length).toBe(2));
    expect(feedCalls()[1]).toContain("vendor=cisco_asa");
    fireEvent.mouseDown(screen.getByLabelText("Vendor"));
    fireEvent.click(await screen.findByRole("option", { name: "FortiGate" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply feed filters" }));
    await waitFor(() => expect(feedCalls().length).toBe(3));
    expect(feedCalls()[2]).toContain("vendor=fortinet");
  });

  it("shows the empty state as a state panel, never zero events as silence", async () => {
    stub(() => response({ ...page, events: [], next_cursor: "" }));
    mount();
    expect(await screen.findByText("No stored change in this range")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Older changes" })).toBeDisabled();
  });

  it("says a refusal is a restriction and a failure is an error with Retry, both as status notices", async () => {
    stub(() => response({ error: "ACTION_REFUSED" }, 403));
    mount();
    const restricted = await screen.findByText(/Change feed/, { selector: "p" });
    expect(restricted.closest("[data-state]")).toHaveAttribute("data-state", "restricted");
    expect(screen.queryByRole("alert")).toBeNull();
    vi.unstubAllGlobals();
    let failures = 0;
    stub((url) => { if (!url.startsWith("/api/v2/changes/feed")) return response(page); failures++; return failures === 1 ? response({ error: "boom", code: "FEED_DOWN" }, 500) : response(page); });
    mount();
    const error = await screen.findByText("Could not load the change feed");
    expect(error.closest("[data-state]")).toHaveAttribute("data-state", "error");
    expect(error.closest("[role]")).toHaveAttribute("role", "status");
    expect(screen.getByText("FEED_DOWN")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("list", { name: "Change timeline" })).toBeInTheDocument();
  });

  it("stops waiting at the bounded timeout even when the feed request never settles and shows API failure reason", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/devices") return Promise.resolve(response({ devices: [] }));
        return new Promise(() => {});
      }));
      const { unmount } = mount();
      expect(screen.getByText("Loading changes…")).toBeInTheDocument();
      await act(async () => { vi.advanceTimersByTime(20_100); });
      expect(await screen.findByText("Could not load the change feed · the read timed out after 20 s")).toBeInTheDocument();
      expect(screen.queryByText(/Loading changes/)).toBeNull();
      unmount();
    } finally {
      vi.useRealTimers();
    }
    stub(() => response({ code: "FEED_DOWN", message: "History index offline" }, 500));
    mount();
    expect(await screen.findByText("Could not load the change feed")).toBeInTheDocument();
    expect(screen.getByText("History index offline")).toBeInTheDocument();
    expect(screen.getByText("FEED_DOWN")).toBeInTheDocument();
  });
});

describe("ChangeFeedPanel device configuration", () => {
  const NOW = "2026-12-01T09:00:00Z";
  const configPage: ChangeFeedPage = {
    ...page,
    events: [
      { key: "config:d-fg:r1", kind: "USER", source: "config_deviation", time: "2026-12-01T06:00:00Z", time_basis: "UTC", device_time: null,
        vendor: "fortinet", device_id: "d-fg", device_name: "FW-JULIET-06", actor: "UNKNOWN", what: "configuration changed · 4 sections",
        detail: "sections and entry counts only, never a value", tone: "NEUTRAL",
        diff: [{ op: "+", text: "section firewall policy added · context root" }, { op: "-", text: "section router static removed · context root" },
          { op: " ", text: "section address: entries 12 -> 14" }, { op: " ", text: "section system admin modified" }],
        links: { device: "?screen=inventory&device_id=d-fg&tab=logs", policy_id: null, rule_id: null, job_id: null, job_type: null } },
    ],
    next_cursor: "",
    coverage: [{ source: "config_deviation", kind: "USER", state: "OK", note: "stored section-level deviation", events: 1 },
      { source: "jobs", kind: "NEXUS_JOB", state: "EMPTY", note: "nothing", events: 0 }],
    coverage_by_device: {
      state: "OK", note: "n", stale_after_hours: 48, failure_lookback_days: 7, cap: 30, failed_reads: "OK",
      counts: { read: 2, last_read_failed: 1, never_read: 1, stale: 1 }, total: 4, shown: 4, more: 0,
      rows: [
        { device_id: "d-asa", device_name: "FW-TANGO-04", vendor: "cisco_asa", state: "NEVER_READ", newest_read_at: null, stale: false, failed_reads_since: 0 },
        { device_id: "d-pan", device_name: "FW-BRAVO-02", vendor: "palo_alto", state: "LAST_READ_FAILED", newest_read_at: "2026-11-29T03:00:00Z", stale: true, failed_reads_since: 1 },
        { device_id: "d-fg", device_name: "FW-JULIET-06", vendor: "fortinet", state: "READ", newest_read_at: "2026-11-28T09:00:00Z", stale: true, failed_reads_since: 0 },
        { device_id: "d-cp", device_name: "FW-ROMEO-01", vendor: "check_point", state: "READ", newest_read_at: "2026-12-01T05:00:00Z", stale: false, failed_reads_since: 0 },
      ],
    },
  };

  it("lists a configuration run with its sections in words, the context, and the detected-between-collections sentence", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    try {
      stub(() => response(configPage));
      mount();
      const list = await screen.findByRole("list", { name: "Change timeline" });
      const item = within(list).getAllByRole("listitem")[0];
      expect(item).toHaveAttribute("data-source", "config_deviation");
      expect(within(item).getByText("UNKNOWN")).toBeInTheDocument(); // no actor is stored
      expect(within(item).getByText(/configuration changed · 4 sections/)).toBeInTheDocument();
      const sections = within(item).getByRole("list", { name: "Changed sections" });
      expect(within(sections).getByText("section firewall policy added · context root")).toHaveAttribute("data-section-op", "added");
      expect(within(sections).getByText("section router static removed · context root")).toHaveAttribute("data-section-op", "removed");
      expect(within(sections).getByText("section address: entries 12 -> 14")).toBeInTheDocument();
      expect(within(sections).getByText("section system admin modified")).toBeInTheDocument();
      expect(within(item).getByText(/Detected between two collections/)).toBeInTheDocument();
      expect(within(item).getByText(/no configuration value is shown/)).toBeInTheDocument();
      // the source is in the coverage strip with its word
      const strip = screen.getByRole("status", { name: "Coverage" });
      expect(within(strip).getByText(/Device configuration/)).toBeInTheDocument();
      expect(within(strip).getByText(/Nothing stored/)).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("names every device's last successful read: fresh, failed with an older good read, never read, and the stale flag", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    try {
      stub(() => response(configPage));
      mount();
      const block = await screen.findByRole("region", { name: "Last successful read per device" });
      const rows = within(within(block).getByRole("list", { name: "Devices" })).getAllByRole("listitem");
      expect(rows.map((r) => r.getAttribute("data-device-state"))).toEqual(["NEVER_READ", "LAST_READ_FAILED", "READ", "READ"]);
      expect(within(rows[0]).getByText("never read")).toBeInTheDocument();
      expect(within(rows[1]).getByText("last collection failed; newest good read 54 h ago")).toBeInTheDocument();
      expect(within(rows[1]).getByText(/changes since may be missing: the newest read is older than 2 days/)).toBeInTheDocument();
      expect(within(rows[2]).getByText("read 3 days ago")).toBeInTheDocument();
      expect(rows[2]).toHaveAttribute("data-stale", "true");
      expect(within(rows[3]).getByText("read 4 h ago")).toBeInTheDocument();
      expect(rows[3]).toHaveAttribute("data-stale", "false");
      expect(within(block).getByText(/4 devices: 2 with a good last read, 1 with a failed last collection, 1 never read; 1 with a newest read older than 2 days/)).toBeInTheDocument();
      expect(block.textContent ?? "").not.toMatch(loadErrorText);
      expect(document.body.textContent ?? "").not.toMatch(loadErrorText);
    } finally {
      vi.useRealTimers();
    }
  });

  it("prints +N more past the cap and says UNKNOWN, never 'no changes', when the block could not be read", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    try {
      const many = { ...configPage, coverage_by_device: { ...configPage.coverage_by_device!, total: 40, shown: 4, more: 36 } };
      stub(() => response(many));
      const first = mount();
      expect(await screen.findByText(/\+36 more/)).toBeInTheDocument();
      first.unmount();
      const down = { ...configPage, coverage_by_device: { ...configPage.coverage_by_device!, state: "UNAVAILABLE" as const, note: "query failed: IllegalStateException", rows: [], counts: null, total: 0, shown: 0, more: 0, failed_reads: "UNAVAILABLE" as const } };
      stub(() => response(down));
      mount();
      const block = await screen.findByRole("region", { name: "Last successful read per device" });
      expect(within(block).getByText(/UNKNOWN: the per-device configuration read state is unavailable/)).toBeInTheDocument();
      expect(within(block).queryByText(/no changes/i)).toBeNull();
      expect(within(block).queryByRole("list", { name: "Devices" })).toBeNull();
      expect(block.textContent ?? "").not.toMatch(loadErrorText);
      expect(document.body.textContent ?? "").not.toMatch(loadErrorText);
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows no per-device block when an older service does not send it", async () => {
    stub(() => response({ ...configPage, coverage_by_device: undefined }));
    mount();
    await screen.findByRole("list", { name: "Change timeline" });
    expect(screen.queryByRole("region", { name: "Last successful read per device" })).toBeNull();
  });
});

describe("change feed helpers", () => {
  it("maps kinds and coverage states onto the role table", () => {
    expect(kindTone({ kind: "USER", tone: "NEUTRAL" })).toBe("brand");
    expect(kindTone({ kind: "USER", tone: "BAD" })).toBe("bad");
    expect(kindTone({ kind: "NEXUS_JOB", tone: "OK" })).toBe("neutral");
    expect(kindTone({ kind: "NEXUS_JOB", tone: "WARN" })).toBe("neutral");
    expect(kindTone({ kind: "DEVICE_EVENT", tone: "UNKNOWN" })).toBe("unknown");
    expect(coverageTone("OK")).toBe("neutral");
    expect(coverageTone("UNAVAILABLE")).toBe("unknown");
    expect(coverageWord("UNAVAILABLE")).toBe("UNKNOWN");
    expect(coverageWord("OFF")).toBe("Reader off");
  });
  it("turns a preset into the instants the server expects and leaves a custom range to its fields", () => {
    const now = new Date("2026-10-17T09:00:00Z");
    expect(rangeToQuery("default", { from: "", to: "" }, now)).toEqual({});
    expect(rangeToQuery("7d", { from: "", to: "" }, now)).toEqual({ from: "2026-10-10T09:00:00.000Z", to: "2026-10-17T09:00:00.000Z" });
    expect(rangeToQuery("custom", { from: "2026-10-01T00:00:00.000Z", to: "" }, now)).toEqual({ from: "2026-10-01T00:00:00.000Z", to: undefined });
  });
});

describe("ChangeFeedPanel automatic reads", () => {
  const NOTE = "A manual read and an event-triggered read are not predicted here; a read starts at the earliest at its window and may wait for the job queue.";
  const CONFIG_FEEDS = "configuration, all vendors; Cisco ASA and FortiGate policy follows it";
  const POLICY_FEEDS = "policy, Check Point and Palo Alto: runs after each scheduled discovery";
  const item = (over: Partial<NonNullable<ChangeFeedPage["automatic_reads"]>["items"][number]> & { family: string }) => ({
    label: over.family === "configuration_refresh" ? "Configuration refresh" : "Discovery refresh",
    feeds: over.family === "configuration_refresh" ? CONFIG_FEEDS : POLICY_FEEDS,
    state: "ON" as const, will_run: true as boolean | null,
    next_window_at: over.family === "configuration_refresh" ? "2026-12-06T00:00+03:00" : "2026-12-05T12:00+03:00",
    ...(over.family === "discovery_refresh" ? { next_window_reads: { check_point: "CHANGED_ONLY" as const, palo_alto: "FULL" as const } } : {}),
    ...over,
  });
  const withBlock = (items: ReturnType<typeof item>[]): ChangeFeedPage => ({ ...page, automatic_reads: { as_of: "2026-12-05T07:00:00Z", items, note: NOTE } });
  const family = (block: HTMLElement, key: string) => block.querySelector(`[data-family="${key}"]`) as HTMLElement;

  it("says when each family is next read, what the policy read does and as of when, when both are on", async () => {
    stub(() => response(withBlock([item({ family: "configuration_refresh" }), item({ family: "discovery_refresh" })])));
    mount();
    const block = await screen.findByRole("region", { name: "Automatic reads" });
    const config = family(block, "configuration_refresh");
    expect(config).toHaveAttribute("data-read-state", "ON");
    expect(within(config).getByText("Configuration refresh")).toBeInTheDocument();
    expect(within(config).getByText("next window 2026-12-06 00:00 GMT+3")).toBeInTheDocument();
    expect(within(config).getByText(CONFIG_FEEDS)).toBeInTheDocument();
    const discovery = family(block, "discovery_refresh");
    expect(within(discovery).getByText("next window 2026-12-05 12:00 GMT+3")).toBeInTheDocument();
    expect(within(discovery).getByText(POLICY_FEEDS)).toBeInTheDocument();
    expect(within(discovery).getByText("next window reads: Check Point changed only, Palo Alto full")).toBeInTheDocument();
    expect(within(block).getByText(`as of 2026-12-05 10:00 GMT+3. ${NOTE}`)).toBeInTheDocument();
    expect(block.textContent ?? "").not.toMatch(loadErrorText);
  });

  it("says switched off, with no time and no read mode, for an off family", async () => {
    stub(() => response(withBlock([item({ family: "configuration_refresh", state: "OFF", will_run: false }), item({ family: "discovery_refresh", state: "OFF", will_run: false })])));
    mount();
    const block = await screen.findByRole("region", { name: "Automatic reads" });
    for (const key of ["configuration_refresh", "discovery_refresh"]) {
      const row = family(block, key);
      expect(row).toHaveAttribute("data-read-state", "OFF");
      expect(within(row).getByText("switched off: nothing is read on a schedule")).toBeInTheDocument();
      expect(row.textContent ?? "").not.toMatch(/next window/);
      expect(row.textContent ?? "").not.toMatch(/FULL|CHANGED_ONLY/);
    }
  });

  it("says a deployment-locked family reads nothing on a schedule", async () => {
    stub(() => response(withBlock([item({ family: "configuration_refresh", state: "LOCKED", will_run: false }), item({ family: "discovery_refresh" })])));
    mount();
    const block = await screen.findByRole("region", { name: "Automatic reads" });
    const row = family(block, "configuration_refresh");
    expect(row).toHaveAttribute("data-read-state", "LOCKED");
    expect(within(row).getByText("switched off by the deployment: nothing is read on a schedule")).toBeInTheDocument();
    expect(row.textContent ?? "").not.toMatch(/next window/);
    expect(family(block, "discovery_refresh")).toHaveAttribute("data-read-state", "ON");
  });

  it("says the schedule state is unknown when the switch could not be read, never On and never a time", async () => {
    stub(() => response(withBlock([
      item({ family: "configuration_refresh", state: "UNKNOWN", will_run: null, next_window_at: null }),
      item({ family: "discovery_refresh", state: "UNKNOWN", will_run: null, next_window_at: null, next_window_reads: null }),
    ])));
    mount();
    const block = await screen.findByRole("region", { name: "Automatic reads" });
    for (const key of ["configuration_refresh", "discovery_refresh"]) {
      const row = family(block, key);
      expect(row).toHaveAttribute("data-read-state", "UNKNOWN");
      expect(within(row).getByText("schedule state unknown")).toBeInTheDocument();
      expect(row.textContent ?? "").not.toMatch(/next window|switched off/);
    }
  });

  it("draws nothing when an older service sends no block, or null", async () => {
    stub(() => response(page));
    const first = mount();
    await screen.findByRole("list", { name: "Change timeline" });
    expect(screen.queryByRole("region", { name: "Automatic reads" })).toBeNull();
    first.unmount();
    stub(() => response({ ...page, automatic_reads: null }));
    mount();
    await screen.findByRole("list", { name: "Change timeline" });
    expect(screen.queryByRole("region", { name: "Automatic reads" })).toBeNull();
  });
});

describe("automatic read words", () => {
  it("writes a time only for a family that is on and will run", () => {
    expect(automaticReadWords({ state: "ON", will_run: true, next_window_at: "2026-12-06T00:00+03:00" }).text).toBe("next window 2026-12-06 00:00 GMT+3");
    expect(automaticReadWords({ state: "ON", will_run: false, next_window_at: "2026-12-06T00:00+03:00" }).state).toBe("Unknown");
    expect(automaticReadWords({ state: "ON", will_run: null, next_window_at: null }).text).toBe("schedule state unknown");
    expect(automaticReadWords({ state: "OFF", will_run: false, next_window_at: "2026-12-06T00:00+03:00" }).reads).toBeNull();
  });
});

const job = (n: number, jobType: string, extra: Partial<ChangeFeedEvent> = {}): ChangeFeedEvent => ({
  ...revision(n, "added"), key: `job:${n}`, kind: "NEXUS_JOB", source: "jobs", vendor: "check_point", device_name: "FW-TANGO-04", targets: undefined,
  what: "NOT_READY", detail: "", actor: "discovery_run target", actor_state: undefined, actor_reason: undefined, diff: [], batch: undefined,
  links: { device: null, policy_id: null, rule_id: null, job_id: `j${n}`, job_type: jobType }, ...extra,
});

describe("product job rows", () => {
  it("folds three or more consecutive jobs of one type and leaves shorter runs alone", () => {
    const entries = foldJobRuns(foldBatches([job(1, "cp_policy_collect"), job(2, "cp_policy_collect"), job(3, "cp_policy_collect"), job(4, "discovery_run"), job(5, "cp_policy_collect")]));
    expect(entries.map((e) => e.type)).toEqual(["jobs", "event", "event"]);
  });
  it("shows one kind chip, plain words instead of raw tokens and the failure as a word", async () => {
    stub(() => response({ ...page, events: [job(1, "cp_policy_collect", { tone: "BAD", what: "COMPLETED" })] }));
    mount();
    const item = (await screen.findAllByRole("listitem")).find((li) => li.getAttribute("data-source") === "jobs") as HTMLElement;
    expect(within(item).getAllByText(/Overwatch job/)).toHaveLength(1);
    expect(item.textContent).not.toMatch(/COMPLETED|NOT_READY/);
    expect(within(item).getByText("Failed").closest("[data-pill]")).toHaveAttribute("data-pill", "bad");
    expect(within(item).getByText("Overwatch job").closest("[data-pill]")).toHaveAttribute("data-pill", "neutral");
  });
  it("replaces a raw partial-snapshot reason with a sentence and keeps the stored line behind a disclosure", async () => {
    const raw = "PARTIAL_SNAPSHOT access target=layer-1: TIMEOUT";
    stub(() => response({ ...page, events: [job(1, "cp_policy_collect", { detail: raw, what: "completed" })] }));
    mount();
    expect(await screen.findByText("Partial read: the management server returned an incomplete page.")).toBeInTheDocument();
    expect(screen.getByText(raw).closest("details")).not.toBeNull();
  });
  it("puts coverage, automatic reads and the per-device read state behind one Read coverage line", async () => {
    stub(() => response(page));
    mount();
    const box = await screen.findByTestId("read-coverage");
    expect(box.tagName).toBe("DETAILS");
    expect(box.textContent).toMatch(/^Read coverage · /);
  });
});

describe("ChangeFeedPanel event-driven pull intake line", () => {
  const summary = { enabled: true, halted: false, active_sources_count: 3 };
  const mountAs = (permissions: readonly string[] | null) => render(
    <ThemeProvider theme={m3Theme}>
      <SessionContext.Provider value={permissions ? { displayName: "FW-TANGO-04 operator", roleTokens: [], permissions, onSignOut: () => undefined } : null}>
        <ChangeFeedPanel />
      </SessionContext.Provider>
    </ThemeProvider>,
  );
  it("shows one quiet line with the state and the healthy count from the feed's own field, with no event-trigger request", async () => {
    const calls = stub(() => response({ ...page, event_trigger_summary: summary }));
    mount();
    const badge = await screen.findByTestId("event-trigger-badge");
    expect(badge.textContent).toBe("Event-driven pull: on · 3 sources healthy");
    expect(badge.querySelector("[data-fact]")).toHaveAttribute("data-fact", "event-trigger:on");
    expect(calls.some((url) => url.includes("event-trigger"))).toBe(false);
  });
  it("says UNKNOWN for a summary the server could not read and halted for a halted trigger", async () => {
    stub(() => response({ ...page, event_trigger_summary: { enabled: null, halted: null, active_sources_count: null } }));
    const first = mount();
    expect((await screen.findByTestId("event-trigger-badge")).textContent).toBe("Event-driven pull: UNKNOWN");
    first.unmount();
    stub(() => response({ ...page, event_trigger_summary: { enabled: true, halted: true, active_sources_count: 1 } }));
    mount();
    expect((await screen.findByTestId("event-trigger-badge")).textContent).toBe("Event-driven pull: halted");
  });
  it("draws nothing for an older server that sends neither the summary nor the automatic reads", async () => {
    stub(() => response(page));
    mount();
    await screen.findByTestId("read-coverage");
    expect(screen.queryByTestId("event-trigger-badge")).toBeNull();
  });
  it("says UNKNOWN when the automatic reads arrive but the summary key is absent", async () => {
    stub(() => response({ ...page, automatic_reads: { as_of: "2026-10-17T09:00:00Z", items: [], note: "synthetic" } }));
    mount();
    expect((await screen.findByTestId("event-trigger-badge")).textContent).toBe("Event-driven pull: UNKNOWN");
  });
  it("prints no source, unit, device name, address or id in the line", async () => {
    stub(() => response({ ...page, event_trigger_summary: summary }));
    mount();
    const badge = await screen.findByTestId("event-trigger-badge");
    const text = `${badge.textContent} ${badge.innerHTML}`;
    expect(text).not.toMatch(/FW-TANGO-04|FW-JULIET-06|USR-|192\.0\.2\.|198\.51\.100\.|d-cp|d-pan/);
  });
  it("is a link to Collection and intake only for a session that holds the Operations or Admin plane", async () => {
    stub(() => response({ ...page, event_trigger_summary: summary }));
    mountAs(["Operations"]);
    const link = (await screen.findByTestId("event-trigger-badge")).querySelector("a");
    expect(link).toHaveAttribute("href", "/admin/collection?section=event-trigger");
  });
  it("stays plain text without a session and for a session without those planes", async () => {
    stub(() => response({ ...page, event_trigger_summary: summary }));
    const none = mountAs(null);
    expect((await screen.findByTestId("event-trigger-badge")).querySelector("a")).toBeNull();
    none.unmount();
    stub(() => response({ ...page, event_trigger_summary: summary }));
    mountAs(["Policy"]);
    expect((await screen.findByTestId("event-trigger-badge")).querySelector("a")).toBeNull();
  });
});
