import { afterEach, describe, expect, it, vi } from "vitest";
import { TUFIN_STALL_POLLS, askTufin, type TufinProgress } from "../src/modules/reporting/askTufin";

// The second step of source reach: it always ends and says why it ended early. Documentation addresses only.
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const run = (runId: string, state: string, pairsDone: number, failureCode: string | null = null) =>
  ({ run: { runId, state, pairsDone, failureCode } });
const lines = (count: number) => Array.from({ length: count }, (_, i) => `192.0.2.10 198.51.100.${i + 1} tcp 443`).join("\n");

/** `polls` answers the reads of one run; the last one repeats. */
function stub(polls: Record<string, ReturnType<typeof run>[]>, { enabled = true, canRun = true } = {}) {
  const posted: string[] = [];
  let started = 0;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    if (init?.method === "POST") posted.push(path);
    if (path === "/api/v2/access-path-reports") {
      return init?.method === "POST" ? json({ query: { queryId: `q${started + 1}` } }) : json({ enabled, canRun, queries: [] });
    }
    if (path.endsWith("/cancel")) return json(run(`run-${started}`, "CANCELLED", 0));
    if (path.includes("/queries/")) return json(run(`run-${++started}`, "QUEUED", 0));
    const id = path.split("/").pop() ?? "";
    const answers = polls[id];
    if (answers) return json(answers.length > 1 ? answers.shift() : answers[0]);
    return json({});
  }));
  return posted;
}

const sleep = () => Promise.resolve();
afterEach(() => vi.unstubAllGlobals());

describe("askTufin", () => {
  it("asks one request after the other and counts across them", async () => {
    stub({ "run-1": [run("run-1", "RUNNING", 1), run("run-1", "DONE", 2)], "run-2": [run("run-2", "DONE", 1)] });
    const seen: TufinProgress[] = [];
    const answer = await askTufin([lines(2), lines(1)], { sleep, onProgress: p => seen.push(p) });
    expect(answer).toEqual({ runIds: ["run-1", "run-2"], stopped: null });
    expect(seen.map(p => `${p.done} of ${p.total}`)).toEqual(["0 of 3", "1 of 3", "2 of 3", "2 of 3", "3 of 3", "3 of 3"]);
  });

  it("goes on after a run that failed and says so", async () => {
    stub({ "run-1": [run("run-1", "FAILED", 1, "TUFIN_UNREACHABLE")], "run-2": [run("run-2", "DONE", 1)] });
    const answer = await askTufin([lines(2), lines(1)], { sleep });
    expect(answer.runIds).toEqual(["run-1", "run-2"]);
    expect(answer.stopped).toBe("A Tufin run ended FAILED (TUFIN_UNREACHABLE).");
  });

  it("asks nothing with the connection off or without the right to run", async () => {
    let posted = stub({}, { enabled: false });
    expect(await askTufin([lines(1)], { sleep })).toEqual({ runIds: [], stopped: "The Tufin connection is off." });
    expect(posted).toEqual([]);
    posted = stub({}, { canRun: false });
    expect(await askTufin([lines(1)], { sleep })).toEqual({ runIds: [], stopped: "This session may not ask Tufin." });
    expect(posted).toEqual([]);
  });

  it("cancels the run on stop and keeps its id", async () => {
    const posted = stub({ "run-1": [run("run-1", "RUNNING", 1)] });
    let reads = 0;
    const answer = await askTufin([lines(2), lines(1)], { sleep, cancelled: () => ++reads > 2 });
    expect(answer).toEqual({ runIds: ["run-1"], stopped: "Asking Tufin was stopped." });
    expect(posted.some(path => path.endsWith("/runs/run-1/cancel"))).toBe(true);
  });

  it("stops waiting for a run that does not move", async () => {
    stub({ "run-1": [run("run-1", "RUNNING", 0)] });
    let sleeps = 0;
    const answer = await askTufin([lines(2)], { sleep: () => { sleeps++; return Promise.resolve(); } });
    expect(answer.runIds).toEqual(["run-1"]);
    expect(answer.stopped).toMatch(/stopped answering/);
    expect(sleeps).toBeLessThanOrEqual(TUFIN_STALL_POLLS + 2);
  });
});
