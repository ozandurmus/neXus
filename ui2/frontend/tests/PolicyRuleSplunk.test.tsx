import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTightening } from "../src/product-modules/policy/PolicyRuleTightening";
import { downloadText } from "../src/ui-kit/csv";

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const CSV = "time,src,dest,dest_port,proto,rule_uid,action,count\r\n1790000000,192.0.2.10,198.51.100.10,443,6,r1,allowed,5\r\n";
const FILE = "splunk_RULE-A_2026-09-18_2026-12-20.csv";
const run = (over: Record<string, unknown>) => ({ runId: "run-1", state: "RUNNING", elapsedSeconds: 4, part: 2, parts: 3, message: null, rows: 0, fileName: null, ...over });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

/** `answers`: what the status read gives, one after the other; the last one stays. */
function mount(availability: string, answers: unknown[] = [null], asked: Response = json(run({})), ruleKey = "UID", csv = CSV) {
  const sent: { url: string; body?: unknown }[] = [];
  let reads = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url);
    if (path.includes("/offline-analyses?")) return json({ analyses: [], canManage: true });
    if (path.includes("/splunk-log.csv")) return new Response(csv, { status: 200 });
    if (path.includes("/splunk-log")) {
      if (init?.method === "GET") return json({ availability, ruleKey, run: answers[Math.min(reads++, answers.length - 1)] });
      sent.push({ url: path, body: JSON.parse(String(init?.body)) });
      return path.endsWith("/cancel") ? json(run({ state: "CANCELLED", message: "Cancelled." })) : asked;
    }
    if (init?.body instanceof FormData) {
      sent.push({ url: path, body: { mapping: JSON.parse(String(init.body.get("mapping"))), file: (init.body.get("file") as File).name } });
      return json({ error: "CSV_EMPTY" }, 400);
    }
    return json({});
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyRuleTightening policy="p1" ruleId="r1" /></ThemeProvider>);
  return sent;
}
const open = async () => fireEvent.click(await screen.findByRole("button", { name: "Narrow this rule from a log" }));
const ask = async () => {
  await waitFor(() => expect(screen.getByRole("button", { name: "Ask Splunk for this rule" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Ask Splunk for this rule" }));
};
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.mocked(downloadText).mockClear(); });

describe("Ask Splunk for this rule", () => {
  it("makes the answer the chosen file with its columns mapped, and lets the person keep it", async () => {
    const sent = mount("READY", [null, run({ state: "DONE", rows: 1, fileName: FILE })]);
    await open();
    await ask();
    expect((await screen.findByText("Asking Splunk: part 2 of 3, 4 s.")).textContent).toBeTruthy();
    expect(screen.getByText("Choose log export")).toBeTruthy();
    expect(await screen.findByText(FILE, undefined, { timeout: 5000 })).toBeTruthy();
    expect(sent[0].body).toEqual({ ruleId: "r1", days: 93 });

    fireEvent.click(screen.getByRole("button", { name: "Save the file" }));
    expect(downloadText).toHaveBeenCalledWith(FILE, CSV);
    const confirm = screen.getByRole("checkbox", { name: "I confirm the columns" });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1].body).toEqual({ file: FILE, mapping: { source: "src", destination: "dest", port: "dest_port", protocol: "proto",
      rule: "rule_uid", time: "time", action: "action", count: "count", practical: "true", ruleId: "r1" } });
  });

  it("asks for a Palo Alto rule by its name, says so, and maps its columns", async () => {
    const csv = "time,src,dest,dest_port,transport,rule,action,count\r\n1790000000,192.0.2.10,198.51.100.10,443,tcp,RULE-A,allowed,5\r\n";
    const sent = mount("READY", [null, run({ state: "DONE", rows: 1, fileName: FILE })], json(run({})), "NAME", csv);
    await open();
    expect(await screen.findByText(/^Splunk is asked by the name of the rule\./)).toBeTruthy();
    await ask();
    expect(await screen.findByText(FILE, undefined, { timeout: 5000 })).toBeTruthy();
    const confirm = screen.getByRole("checkbox", { name: "I confirm the columns" });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1].body).toEqual({ file: FILE, mapping: { source: "src", destination: "dest", port: "dest_port", protocol: "transport",
      rule: "rule", time: "time", action: "action", count: "count", practical: "true", ruleId: "r1" } });
  });

  it("keeps its period choice and does not take a held answer since the last install", async () => {
    mount("READY", [run({ fromSource: "LAST_INSTALL", from: "2026-12-01T08:00:00Z", to: "2026-12-30T08:00:00Z" })]);
    await open();
    await waitFor(() => expect(screen.getByRole("button", { name: "Ask Splunk for this rule" })).toBeEnabled());
    expect(screen.getByLabelText("Period")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  it("offers one and seven days beside the longer periods and says what a short one misses", async () => {
    const sent = mount("READY", [null]);
    const rare = /^A short period does not show rare traffic/;
    await open();
    const period = await screen.findByRole("combobox", { name: "Period" });
    expect(period.textContent).toBe("93 days");
    expect(screen.queryByText(rare)).toBeNull();
    fireEvent.mouseDown(period);
    expect((await screen.findAllByRole("option")).map(o => o.textContent)).toEqual(["1 day", "7 days", "31 days", "62 days", "93 days"]);
    fireEvent.click(screen.getByRole("option", { name: "1 day" }));
    expect(await screen.findByText(rare)).toBeTruthy();
    await ask();
    await waitFor(() => expect(sent[0]?.body).toEqual({ ruleId: "r1", days: 1 }));
  });

  it("cancels a running question", async () => {
    const sent = mount("READY", [run({})]);
    await open();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(await screen.findByText("Cancelled.")).toBeTruthy();
    expect(sent).toEqual([{ url: expect.stringContaining("/splunk-log/cancel"), body: { runId: "run-1" } }]);
  });

  it("shows why there is no file", async () => {
    mount("READY", [null], json(run({ state: "FAILED", message: "Part 1 of 3: The result is cut: 1 of 5 rows were read." })));
    await open();
    await ask();
    expect((await screen.findByRole("alert")).textContent).toContain("1 of 5 rows");
    expect(screen.queryByRole("button", { name: "Save the file" })).toBeNull();
  });

  it.each([
    ["NOT_SET_UP", /^Splunk is not set up\. .*Splunk integration\.$/],
  ])("says one line and offers no button when %s", async (availability, text) => {
    mount(availability);
    await open();
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Ask Splunk for this rule" })).toBeNull();
  });
});
