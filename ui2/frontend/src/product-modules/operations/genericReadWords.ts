import type { GenericDeviceRow, GenericReadView } from "../../auth/adminApi";
import { relativeAge } from "../../ui-kit/time";

/** What each command row of a switch read holds; only the classes with a count are listed beside a device. */
const ROW_NAMES: Readonly<Record<string, string>> = {
  N1: "software version", N2: "chassis identity", N10: "features", N3: "virtual device contexts", N4: "VRFs",
  N5: "interfaces", N6: "route prefixes", N7: "HSRP groups",
};
const COUNTED = ["N4", "N5", "N6", "N7"];

const REASON_WORDS: Readonly<Record<string, string>> = {
  CHASSIS_SERIAL_NOT_READ: "the chassis serial could not be read, so the switch stays unconfirmed",
  COMMAND_REFUSED: "command refused",
  SESSION_LOST: "session lost",
  TIMED_OUT: "timed out",
  OVER_LIMIT: "answer too large",
  AUTH_FAILED: "login failed",
  HOST_KEY_MISMATCH: "host key changed",
  TCP_CONNECT_FAILED: "no connection",
  SSH_CONNECT_TIMEOUT: "connection timed out",
  BUSINESS_HOURS_ACK_REQUIRED: "business hours were not acknowledged",
};

export function reasonWords(reason: string | null): string {
  if (!reason) return "reason not recorded";
  return REASON_WORDS[reason] ?? reason.replace(/_/g, " ").toLowerCase();
}

const TERMINAL = new Set(["COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN", "RECONCILED"]);

export function jobRunning(d: GenericDeviceRow): boolean {
  return !!d.last_job && !TERMINAL.has(d.last_job.state);
}

/** The newest confirm or read in one line: still running, or why it did not complete. Nothing for a completed one. */
export function jobWords(d: GenericDeviceRow): string | null {
  const job = d.last_job;
  if (!job) return null;
  const what = job.kind === "confirm" ? "identity confirmation" : "read";
  if (jobRunning(d)) return `${what} in progress`;
  if (job.state === "COMPLETED") return null;
  if (job.state === "OUTCOME_UNKNOWN") return `last ${what}: outcome UNKNOWN (${reasonWords(job.reason)})`;
  return `last ${what} failed: ${reasonWords(job.reason)}`;
}

/**
 * What the reads hold, one entry per counted class. A class not read in the newest run shows the earlier count with its own
 * age; one never read says why. It is never shown as zero.
 */
export function readFacts(read: GenericReadView): string[] {
  const facts: string[] = [];
  for (const id of COUNTED) {
    const name = ROW_NAMES[id];
    const now = read.rows.find((r) => r.row === id);
    const held = read.classes.find((c) => c.row === id);
    const notRead = !!now && now.outcome !== "OK";
    if (held && held.items !== null) {
      const skipped = held.skipped > 0 ? `, ${held.skipped} not readable` : "";
      const earlier = notRead ? `, read ${relativeAge(held.read_at)}, not read this run` : "";
      facts.push(`${name}: ${held.items}${skipped}${earlier}`);
    } else if (notRead) {
      facts.push(`${name}: not read (${reasonWords(now.reason)})`);
    }
  }
  const others = read.rows.filter((r) => !COUNTED.includes(r.row) && r.outcome === "NOT_READ")
    .map((r) => `${ROW_NAMES[r.row] ?? r.row}: not read (${reasonWords(r.reason)})`);
  return [...facts, ...others];
}
