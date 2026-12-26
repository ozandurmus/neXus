import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveJobWindow } from "../src/shared-domain/LiveJobWindow";
import type { JobLiveLine, JobLiveView } from "../src/auth/adminApi";

const START = Date.parse("2026-09-27T10:00:00Z");
const line = (seq: number, text: string, kind: JobLiveLine["kind"] = "sent"): JobLiveLine => ({ seq, at: new Date(START).toISOString(), kind, text });
const view = (lines: JobLiveLine[], extra: Partial<JobLiveView> = {}): Response => new Response(JSON.stringify({
  jobId: "job-synthetic", state: "EXECUTING", ended: false, serverTime: new Date(Date.now()).toISOString(), lines, more: false, ...extra,
}));

let asked: number[];
/** Each request takes the next answer; the last one repeats. */
function serve(...answers: (() => Response)[]) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    asked.push(Number(new URL(url, "http://localhost").searchParams.get("after")));
    return answers[Math.min(asked.length, answers.length) - 1]();
  }));
}
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const shown = () => [...screen.getByRole("log").querySelectorAll("[data-kind]")].map((node) => node.textContent?.replace(/^[\d:]+ /, ""));
const status = () => screen.getByRole("status").textContent;
const open = () => render(<LiveJobWindow jobId="job-synthetic" title="Live" onClose={() => undefined} />);

beforeEach(() => { asked = []; vi.useFakeTimers(); vi.setSystemTime(START); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("live window of a running job", () => {
  it("goes on from its last number after a lost connection, with no gap and no repeat", async () => {
    serve(
      () => view([line(1, "one"), line(2, "two")]),
      () => { throw new TypeError("network down"); },
      () => new Response("{}", { status: 502 }),
      // A server that repeats an already delivered line must not make it appear twice.
      () => view([line(2, "two"), line(3, "three")]),
      () => view([]),
    );
    open();
    await pass(0);
    expect(shown()).toEqual(["one", "two"]);
    await pass(1000);
    expect(status()).toBe("Connection lost, the job continues. Trying again.");
    expect(shown()).toEqual(["one", "two"]);
    await pass(2000);
    expect(shown()).toEqual(["one", "two", "three"]);
    await pass(1000);
    expect(asked).toEqual([0, 2, 2, 2, 3]);
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("asks once more after the job ended and then stops", async () => {
    serve(
      () => view([line(1, "one")], { state: "COMPLETED", ended: true }),
      () => view([line(2, "policy collection finished", "note")], { state: "COMPLETED", ended: true }),
    );
    open();
    await pass(0);
    await pass(1000);
    expect(status()).toBe("Job ended: COMPLETED");
    await pass(10_000);
    expect(asked).toEqual([0, 1]);
    expect(shown()).toEqual(["one", "policy collection finished"]);
  });

  it("shows the age of the last line during a long wait", async () => {
    serve(() => view([line(1, "one")]), () => view([]));
    open();
    await pass(0);
    await pass(42_000);
    expect(status()).toBe("Waiting: last line 42 s ago");
  });

  it("says when the role may not see the job and stops asking", async () => {
    serve(() => new Response("{}", { status: 403 }));
    open();
    await pass(0);
    await pass(5000);
    expect(status()).toBe("Your role cannot open the live view of this job.");
    expect(asked).toEqual([0]);
  });

  it("stops following when the person scrolled up and follows again on request", async () => {
    serve(() => view([line(1, "one")]), () => view([]));
    open();
    await pass(0);
    const output = screen.getByRole("log");
    Object.defineProperty(output, "scrollHeight", { configurable: true, value: 1000 });
    Object.defineProperty(output, "clientHeight", { configurable: true, value: 100 });
    output.scrollTop = 10;
    fireEvent.scroll(output);
    fireEvent.click(screen.getByRole("button", { name: "Jump to the newest line" }));
    expect(output.scrollTop).toBe(1000);
    expect(screen.queryByRole("button", { name: "Jump to the newest line" })).toBeNull();
  });
});
