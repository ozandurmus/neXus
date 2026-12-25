import { describe, expect, it } from "vitest";

import type { GenericDeviceRow, GenericReadView } from "../src/auth/adminApi";
import { countOf, startBulkRun, type BulkState } from "../src/product-modules/operations/generic/bulkRun";
import type { BulkAction } from "../src/product-modules/operations/generic/model";
import { keyCounts, readFacts } from "../src/product-modules/operations/genericReadWords";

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
