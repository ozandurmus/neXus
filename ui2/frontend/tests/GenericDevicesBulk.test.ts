import { describe, expect, it } from "vitest";

import type { GenericDeviceRow, GenericReadView } from "../src/auth/adminApi";
import { countOf, startBulkRun, type BulkState } from "../src/product-modules/operations/generic/bulkRun";
import { eligibility, lastReadPartialOrFailed, readState, refusalFor, type BulkAction } from "../src/product-modules/operations/generic/model";
import { jobWords, keyCounts, readFacts } from "../src/product-modules/operations/genericReadWords";
import { readinessReasonLabel } from "../src/ui-kit/presenters";

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

/** A run whose refreshes happen only when the test says so. */
function harness(action: BulkAction, count: number, options: {
  readonly vendor?: string;
  readonly send?: (deviceId: string) => Promise<unknown>;
} = {}) {
  const ids = Array.from({ length: count }, (_, i) => `dev-${i + 1}`);
  const vendor = options.vendor ?? "cisco_nxos";
  const rows = new Map(ids.map((id) => [id, {
    device_id: id, vendor, check_requested: true, last_check_result: null, last_job: null,
  } as unknown as GenericDeviceRow]));
  const sent: string[] = [];
  let release: (() => void) | null = null;
  let state: BulkState | null = null;
  const run = startBulkRun({
    action,
    devices: ids.map((id) => ({ deviceId: id, name: id.toUpperCase(), vendor })),
    send: (id) => {
      sent.push(id);
      const job = { kind: action, state: "EXECUTING", reason: null };
      rows.set(id, { ...rows.get(id)!, check_requested: true, last_job: job as GenericDeviceRow["last_job"] });
      return options.send ? options.send(id) : Promise.resolve({});
    },
    reload: () => Promise.resolve([...rows.values()]),
    wait: () => new Promise<void>((resolve) => { release = resolve; }),
    onChange: (next) => { state = next; },
  });
  return {
    run, sent, state: () => state!,
    /** Ends the named jobs, then lets one refresh happen. */
    async end(ended: readonly string[], reason: string | null = null) {
      for (const id of ended) {
        rows.set(id, { ...rows.get(id)!, check_requested: false, last_check_result: "REACHABLE",
          last_job: { kind: action as "confirm" | "read", state: reason ? "FAILED" : "COMPLETED", reason } });
      }
      await settle();
      release?.();
      await settle();
    },
  };
}

const ids = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => `dev-${from + i}`);

describe("Generic Devices bulk run", () => {
  it("sends groups of 5 and starts the next one only when the group's jobs have ended", async () => {
    const h = harness("check", 12);
    expect(h.sent).toEqual(ids(1, 5));
    await h.end(ids(1, 4));
    expect(h.sent).toHaveLength(5);
    expect(countOf(h.state(), "running")).toBe(1);
    await h.end(ids(5, 5));
    expect(h.sent).toEqual(ids(1, 10));
    await h.end(ids(6, 10));
    await h.end(ids(11, 12));
    await h.run.done;
    expect(h.state().finished).toBe(true);
    expect(countOf(h.state(), "done")).toBe(12);
  });

  it("sends nothing new after Stop and still follows what is queued", async () => {
    const h = harness("read", 8);
    await settle();
    h.run.stop();
    expect(countOf(h.state(), "not_sent")).toBe(3);
    await h.end(ids(1, 5));
    await h.run.done;
    expect(h.sent).toHaveLength(5);
    expect(h.state().stop).toBe("user");
    expect(countOf(h.state(), "done")).toBe(5);
  });

  it("stops by itself after two refused logins and never sends a refused one again", async () => {
    const h = harness("confirm", 11);
    await h.end(["dev-1"], "AUTH_FAILED");
    // One refusal does not stop the run.
    expect(h.state().stop).toBeNull();
    await h.end(["dev-2"], "AUTH_FAILED");
    expect(h.state().stop).toBe("auth");
    await h.end(ids(3, 5));
    await h.run.done;
    expect(h.sent).toEqual(ids(1, 5));
    expect(countOf(h.state(), "failed")).toBe(2);
    expect(countOf(h.state(), "not_sent")).toBe(6);
    expect(h.state().items[0].reason).toBe("login failed");
  });

  it("offers at most two APIC or NetScaler reads at once, and keeps the turn of one the service had no room for", async () => {
    let refused = false;
    const h = harness("read", 4, {
      vendor: "citrix_adc",
      send: (id) => {
        if (id === "dev-2" && !refused) {
          refused = true;
          return Promise.reject({ status: 409, body: { error: "SOURCE_RUN_LIMIT_REACHED" } });
        }
        return Promise.resolve({});
      },
    });
    expect(h.sent).toEqual(ids(1, 2));
    await h.end(["dev-1"]);
    expect(h.sent).toEqual(["dev-1", "dev-2", "dev-2", "dev-3"]);
    await h.end(ids(2, 3));
    await h.end(["dev-4"]);
    await h.run.done;
    expect(countOf(h.state(), "done")).toBe(4);
    expect(countOf(h.state(), "failed")).toBe(0);
  });

  it("stops when business hours are not confirmed, and lists another refusal with its reason", async () => {
    const h = harness("read", 7, {
      send: (id) => Promise.reject(id === "dev-1"
        ? { status: 409, body: { error: "DEVICE_DISABLED" } }
        : { status: 409, body: { code: "BUSINESS_HOURS_CONFIRM_REQUIRED" } }),
    });
    await h.run.done;
    expect(h.sent).toHaveLength(5);
    expect(h.state().stop).toBe("business_hours");
    expect(h.state().items[0]).toMatchObject({ status: "failed", reason: "disabled" });
    expect(countOf(h.state(), "not_sent")).toBe(6);
  });

  it("sends nothing and reports nothing more once the screen is left", async () => {
    const h = harness("check", 9);
    await settle();
    h.run.abort();
    await h.end(ids(1, 5));
    await h.run.done;
    expect(h.sent).toHaveLength(5);
    expect(h.state().finished).toBe(false);
  });
});

describe("F5 read words", () => {
  const at = "2026-01-01T00:00:00Z";
  const read: GenericReadView = {
    state: "PARTIAL", finished_at: at,
    rows: [
      { row: "S7", outcome: "OK", reason: null },
      { row: "S8", outcome: "NOT_READ", reason: "PARSER_NOT_VALIDATED" },
      { row: "S5", outcome: "NOT_SENT", reason: null },
    ],
    classes: [{ row: "S7", items: 2, skipped: 0, read_at: at }],
  };

  it("counts virtual servers and says why pools are not shown, never zero", () => {
    expect(keyCounts(read, "f5_bigip").shown).toEqual(["virtual servers: 2"]);
    expect(readFacts(read, "f5_bigip")).toEqual([
      "configured routes: not read (reason not recorded)", "virtual servers: 2",
      "pools: not read (objects returned, their parser is not validated yet)",
    ]);
  });
});

describe("an F5 login that sent no password", () => {
  const failed = (reason: string) =>
    jobWords({ last_job: { kind: "confirm", state: "FAILED", reason } } as unknown as GenericDeviceRow);
  const sentence = "the unit asked a question that is not answered; no password was sent";

  it("is a failed confirmation with the reason in plain words", () => {
    for (const [code, why] of [["PROMPTS_2", "more than one question"], ["ECHO", "visible answer"],
      ["CHANGE_QUESTION", "password change"], ["CHANGE_TEXT", "password change"]]) {
      const reason = `LOGIN_QUESTION_NOT_ANSWERED_${code}`;
      expect(failed(reason)).toBe(`last identity confirmation failed: ${sentence} (${why})`);
      expect(readinessReasonLabel(reason)).toBe(`${sentence} (${why})`);
    }
  });
});

describe("Generic Devices bulk run over F5 units that share an account", () => {
  /** Units named a1.. and b1.. on two accounts; a job ends only when the test says so. */
  function f5(units: ReadonlyArray<readonly [string, number, string?]>, send: (id: string) => Promise<unknown> = () => Promise.resolve({})) {
    const rows = new Map(units.map(([id]) => [id, { device_id: id, vendor: "f5_bigip", last_job: null } as unknown as GenericDeviceRow]));
    const sent: string[] = [];
    let release: (() => void) | null = null;
    let state: BulkState | null = null;
    const job = (id: string, stateName: string, reason: string | null) => rows.set(id,
      { ...rows.get(id)!, last_job: { kind: "read", state: stateName, reason } });
    const run = startBulkRun({
      action: "read",
      devices: units.map(([deviceId, loginAccount, lastLoginAt]) => ({ deviceId, name: deviceId, vendor: "f5_bigip", loginAccount, lastLoginAt })),
      send: (id) => { sent.push(id); job(id, "EXECUTING", null); return send(id); },
      reload: () => Promise.resolve([...rows.values()]),
      wait: () => new Promise<void>((resolve) => { release = resolve; }),
      onChange: (next) => { state = next; },
    });
    return {
      run, sent, state: () => state!,
      async end(ended: ReadonlyArray<readonly [string, string | null]>, stateName?: string) {
        await settle();
        for (const [id, reason] of ended) job(id, stateName ?? (reason ? "FAILED" : "COMPLETED"), reason);
        await settle();
        release?.();
        await settle();
      },
    };
  }

  it("starts one unit of an account at a time, the latest login first", async () => {
    const h = f5([["a1", 1], ["a2", 1, "2026-01-02T00:00:00Z"], ["b1", 2]]);
    expect(h.sent).toEqual(["a2", "b1"]);
    await h.end([["a2", null], ["b1", null]]);
    expect(h.sent).toEqual(["a2", "b1", "a1"]);
    await h.end([["a1", "F5_READ_POOLS_NOT_EVALUATED"]], "COMPLETED");
    await h.run.done;
    expect(countOf(h.state(), "done")).toBe(3);
    expect(h.state().items.map((i) => i.reason)).toContain("read; pools not evaluated yet");
  });

  it("starts nothing else of an account whose first login was refused, and leaves the other account alone", async () => {
    const h = f5([["a1", 1], ["a2", 1], ["a3", 1], ["b1", 2], ["b2", 2]]);
    await h.end([["a1", "AUTH_FAILED"], ["b1", null]]);
    expect(h.sent).toEqual(["a1", "b1", "b2"]);
    await h.end([["b2", null]]);
    await h.run.done;
    expect(countOf(h.state(), "not_sent")).toBe(2);
    expect(h.state().heldAccounts).toBe(1);
    expect(h.state().stop).toBeNull();
  });

  it("goes on after one later refusal and holds the account at the second, an unreachable unit not counting", async () => {
    const h = f5([["a1", 1], ["a2", 1], ["a3", 1], ["a4", 1], ["a5", 1], ["a6", 1]]);
    await h.end([["a1", null]]);
    await h.end([["a2", "AUTH_FAILED"]]);
    await h.end([["a3", "TCP_CONNECT_FAILED"]]);
    expect(h.sent).toEqual(["a1", "a2", "a3", "a4"]);
    await h.end([["a4", "AUTH_FAILED"]]);
    await h.run.done;
    expect(h.sent).toHaveLength(4);
    expect(countOf(h.state(), "not_sent")).toBe(2);
    expect(h.state().heldAccounts).toBe(1);
  });

  it("puts a unit back when another login of its account is running, and never shows it as failed", async () => {
    let refused = false;
    const h = f5([["a1", 1], ["a2", 1]], () => {
      if (refused) return Promise.resolve({});
      refused = true;
      return Promise.reject({ status: 409, body: { error: "F5_CREDENTIAL_IN_USE" } });
    });
    await h.end([]);
    expect(h.sent).toEqual(["a1", "a1"]);
    await h.end([["a1", "F5_CREDENTIAL_IN_USE"]], "REJECTED");
    expect(h.sent).toEqual(["a1", "a1", "a1"]);
    await h.end([["a1", null]]);
    await h.end([["a2", null]]);
    await h.run.done;
    expect(countOf(h.state(), "done")).toBe(2);
    expect(countOf(h.state(), "failed")).toBe(0);
  });

  it("stops the rest of an account the service holds, without calling it a failure", async () => {
    const h = f5([["a1", 1], ["a2", 1]], () => Promise.reject({ status: 409, body: { error: "F5_CREDENTIAL_HOLD" } }));
    await h.run.done;
    expect(h.sent).toEqual(["a1"]);
    expect(countOf(h.state(), "not_sent")).toBe(2);
    expect(countOf(h.state(), "failed")).toBe(0);
  });

  it("is left out of a bulk confirm or read when its last login was refused, and can still be started alone", () => {
    const unit = (change: Partial<GenericDeviceRow>) => ({ device_id: "a1", vendor: "f5_bigip", disabled: false, read_supported: true,
      enrollment_state: "ENROLLED", last_job: null, ...change }) as unknown as GenericDeviceRow;
    for (const change of [{ login_refused: true }, { login_held: true }]) {
      expect(eligibility("read", [unit(change)]).can).toHaveLength(0);
      expect(refusalFor("read", unit(change))).toBeNull();
      expect(eligibility("check", [unit(change)]).can).toHaveLength(1);
    }
  });

  it("shows a read without pools as read, not partial", () => {
    const row = { vendor: "f5_bigip", disabled: false, read_supported: true, enrollment_state: "ENROLLED", last_job: null,
      last_successful_read_at: "2026-01-01T00:00:00Z",
      read: { state: "COMPLETE_EXCEPT_COUNTS", finished_at: "2026-01-01T00:00:00Z", rows: [], classes: [] },
    } as unknown as GenericDeviceRow;
    expect(readState(row)).toMatchObject({ tone: "ok", word: "read; pools not evaluated yet" });
    expect(lastReadPartialOrFailed(row)).toBe(false);
  });
});
