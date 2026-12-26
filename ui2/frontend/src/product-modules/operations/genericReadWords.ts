import type { GenericDeviceRow, GenericReadView } from "../../auth/adminApi";
import { CONNECTION_CLOSED_AFTER_PASSWORD_WORDS, CONNECTION_CLOSED_WORDS, loginQuestionWords } from "../../ui-kit/presenters";
import { formatStamp, relativeAge } from "../../ui-kit/time";

/** What each command row of a switch read (N) or request of an APIC read (A) holds; only the classes with a count are listed beside a device. */
const ROW_NAMES: Readonly<Record<string, string>> = {
  N1: "software version", N2: "chassis identity", N10: "features", N3: "virtual device contexts", N4: "VRFs",
  N5: "interfaces", N6: "route prefixes", N7: "HSRP groups",
  A1: "VRFs", A2: "bridge domains", A3: "endpoint groups", A4: "external routed networks", A5: "external endpoint groups",
  A6: "external interfaces", A7: "static routes", A8: "contracts", A9: "filter entries", A10: "VRF-wide contract relations",
  A11: "service graph templates", A12: "device selection policies", A13: "redirect policies", A14: "deployed service graphs",
};
const COUNTED = ["N4", "N5", "N6", "N7", "A1", "A2", "A3", "A4", "A7", "A8"];

/** A Cisco router stores its read under the switch's row numbers; N8 holds the routes outside the default table. */
const ROUTER_ROW_NAMES: Readonly<Record<string, string>> = {
  N1: "software version", N2: "chassis identity", N4: "routing tables", N5: "interfaces", N6: "default table route prefixes",
  N7: "HSRP and VRRP groups", N8: "other table route prefixes",
};
const ROUTER_COUNTED = ["N4", "N5", "N6", "N8", "N7"];
const ROUTER_KINDS: ReadonlySet<string> = new Set(["cisco_iosxr", "cisco_ios"]);
const ROUTER_KEY_COUNTS = [["N4", "routing tables"], ["N6", "default table route prefixes"], ["N8", "other table route prefixes"]] as const;

/** A NetScaler numbers its requests N too, so its names are its own (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24 3.1). */
const NETSCALER_ROW_NAMES: Readonly<Record<string, string>> = {
  N15: "forwarding modes", N5: "IP addresses", N6: "subnet to VLAN bindings", N7: "routes",
  N9: "load balancing virtual servers", N11a: "service group bindings", N11b: "service bindings", N12a: "service groups",
  N12b: "service group members", N12c: "services", N12d: "server objects", N13a: "content switching virtual servers",
  N13b: "content switching bindings",
};
const NETSCALER_COUNTED = ["N5", "N7", "N9", "N13a", "N12a", "N12b", "N12c", "N12d"];

/** An F5 numbers its commands S (F5_REGULAR_READ_CONTRACT_2026_12_25 4.1). */
const F5_ROW_NAMES: Readonly<Record<string, string>> = {
  S1: "software version", S2: "partitions", S3: "route domains", S4: "self addresses", S5: "configured routes",
  S6: "route table", S7: "virtual servers", S8: "pools", S9: "source address pools", S10: "source translation addresses",
};
const F5_COUNTED = ["S4", "S5", "S6", "S7"];

const REASON_WORDS: Readonly<Record<string, string>> = {
  CHASSIS_SERIAL_NOT_READ: "the chassis serial could not be read, so the device stays unconfirmed",
  ROUTER_KIND_CORRECTED: "the router answered as the other Cisco kind and its kind was corrected; start the read again",
  ROUTER_KIND_DIFFERS: "the router answered as the other Cisco kind, so nothing more was sent; its kind was not changed",
  ROUTER_LOGIN_HOLD: "a router login of this kind was refused; a security administrator starts one router to try it again",
  ROUTER_LOGIN_REFUSED_LAST_TIME: "its last login was refused; start it alone to try it again",
  COUNT_MISMATCH: "the route count does not match the router's summary",
  TABLE_TOO_LARGE: "the table is too large to read",
  SIZE_UNKNOWN: "the table size could not be read, so it was not asked",
  TABLE_INCOMPLETE: "the answer was not complete",
  ANSWER_NOT_READABLE: "the answer was not understood",
  EMPTY_ANSWER: "empty answer",
  COMMAND_REFUSED: "command refused",
  HTTP_ERROR: "request refused",
  SESSION_LOST: "session lost",
  TIMED_OUT: "timed out",
  OVER_LIMIT: "answer too large",
  AUTH_FAILED: "login failed",
  TMSH_NOT_AVAILABLE: "the login has no tmsh shell",
  PARSER_NOT_VALIDATED: "objects returned, their parser is not validated yet",
  CLASS_NOT_READ: "some parts were not read",
  RUN_CEILING_REACHED: "the run took too long",
  F5_CREDENTIAL_HOLD: "a login with this account was refused; a security administrator starts one unit to try it again",
  F5_LOGIN_REFUSED_LAST_TIME: "its last login was refused; start it alone to try it again",
  F5_CREDENTIAL_IN_USE: "another F5 login with this account is running",
  F5_VERSION_NOT_ANSWERED: "the version command was not answered",
  SSH_NEGOTIATION_FAILED: "no SSH algorithm in common",
  HOST_KEY_MISMATCH: "host key changed",
  TCP_CONNECT_FAILED: "no connection",
  SSH_CONNECT_TIMEOUT: "connection timed out",
  CONNECTION_CLOSED_BEFORE_LOGIN: CONNECTION_CLOSED_WORDS,
  CONNECTION_CLOSED_BEFORE_PASSWORD: CONNECTION_CLOSED_WORDS,
  CONNECTION_CLOSED_AFTER_PASSWORD: CONNECTION_CLOSED_AFTER_PASSWORD_WORDS,
  BUSINESS_HOURS_ACK_REQUIRED: "business hours were not acknowledged",
  NO_OBJECTS_RETURNED: "no objects returned, not confirmed empty",
  BUSINESS_HOURS_CONFIRM_REQUIRED: "business hours were not confirmed",
  DEVICE_DISABLED: "disabled",
  DEVICE_NOT_ENROLLED: "identity not confirmed",
  RUN_ALREADY_ACTIVE: "a job is already running for this device",
  SOURCE_RUN_LIMIT_REACHED: "too many logins of this kind are already running",
  NO_REGULAR_READ_FOR_THIS_KIND: "no regular read for this kind",
  NOT_A_GENERIC_DEVICE: "no longer registered",
};

export function reasonWords(reason: string | null): string {
  if (!reason) return "reason not recorded";
  // A router names the command of a reason (XR8_COUNT_MISMATCH); the class beside it already says what was not read.
  const command = /^(?:XR|IO)\d+_(.+)$/.exec(reason);
  if (command) return reasonWords(command[1]);
  return REASON_WORDS[reason] ?? loginQuestionWords(reason) ?? reason.replace(/_/g, " ").toLowerCase();
}

const TERMINAL = new Set(["COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN", "RECONCILED"]);

/** The age of the last read that answered every class; a read that answered only some is not one. */
export function completeReadWords(d: GenericDeviceRow): string {
  if (!d.read_supported) return "—";
  return d.last_complete_read_at ? relativeAge(d.last_complete_read_at) : "no complete read";
}

/** The next daily read, or why none is planned. */
export function plannedReadWords(d: GenericDeviceRow): string {
  // The daily read leaves a held router kind, and a router whose own login was refused, alone.
  if (ROUTER_KINDS.has(d.vendor) && d.next_scheduled_read_at && (d.login_held || d.login_refused)) {
    return "none: a router login was refused";
  }
  if (d.next_scheduled_read_at) return formatStamp(d.next_scheduled_read_at);
  if (!d.read_supported || d.vendor === "f5_bigip") return "no scheduled read";
  if (d.disabled) return "none: disabled";
  if (d.enrollment_state === "DRAFT") return "none: identity not confirmed";
  return d.scheduled_reads_off ? "none: scheduled reads are off" : "none";
}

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
  if (job.state === "CANCELLED") return `last ${what} not run: ${reasonWords(job.reason)}`;
  if (job.state === "OUTCOME_UNKNOWN") return `last ${what}: outcome UNKNOWN (${reasonWords(job.reason)})`;
  return `last ${what} failed: ${reasonWords(job.reason)}`;
}

/**
 * What the reads hold, one entry per counted class. A class not read in the newest run shows the earlier count with its own
 * age; one never read says why. It is never shown as zero.
 */
export function readFacts(read: GenericReadView, vendor: string): string[] {
  const facts: string[] = [];
  const router = ROUTER_KINDS.has(vendor);
  const names = vendor === "citrix_adc" ? NETSCALER_ROW_NAMES : vendor === "f5_bigip" ? F5_ROW_NAMES : router ? ROUTER_ROW_NAMES : ROW_NAMES;
  const counted = vendor === "citrix_adc" ? NETSCALER_COUNTED : vendor === "f5_bigip" ? F5_COUNTED : router ? ROUTER_COUNTED : COUNTED;
  for (const id of counted) {
    const name = names[id];
    const now = read.rows.find((r) => r.row === id);
    const held = read.classes.find((c) => c.row === id);
    const notRead = !!now && now.outcome !== "OK" && now.outcome !== "NOT_APPLICABLE";
    // HSRP disabled: nothing to read. A later run that sent the command and failed has found it not disabled.
    if (now?.outcome === "NOT_APPLICABLE" || (held?.outcome === "NOT_APPLICABLE" && now?.outcome !== "NOT_READ")) {
      const earlier = notRead && held ? `, read ${relativeAge(held.read_at)}, not read this run` : "";
      facts.push(`HSRP is not in use on this switch${earlier}`);
    } else if (held && held.items !== null) {
      const skipped = held.skipped > 0 ? `, ${held.skipped} not readable` : "";
      const earlier = notRead ? `, read ${relativeAge(held.read_at)}, not read this run` : "";
      facts.push(`${name}: ${held.items}${skipped}${earlier}`);
    } else if (notRead) {
      facts.push(`${name}: not read (${reasonWords(now.reason)})`);
    }
  }
  const others = read.rows.filter((r) => !counted.includes(r.row) && r.outcome === "NOT_READ")
    .map((r) => `${names[r.row] ?? r.row}: not read (${reasonWords(r.reason)})`);
  return [...facts, ...others];
}

/** The few counts a list row shows for a kind; every other one is counted as "more" and read on the device page. */
const KEY_COUNTS: Readonly<Record<string, ReadonlyArray<readonly [string, string]>>> = {
  cisco_nxos: [["N4", "VRFs"], ["N5", "interfaces"], ["N6", "route prefixes"]],
  cisco_apic: [["A1", "VRFs"], ["A2", "bridge domains"], ["A3", "endpoint groups"]],
  citrix_adc: [["N9", "virtual servers"], ["N12a", "service groups"], ["N7", "routes"]],
  f5_bigip: [["S7", "virtual servers"], ["S4", "self addresses"], ["S6", "route table"]],
};

export interface KeyCounts {
  readonly shown: readonly string[];
  /** How many further entries the full list holds. */
  readonly more: number;
  readonly all: readonly string[];
}

/** The two or three counts of a row. A class not read is said as such, never as zero; one the reads say nothing of is left out. */
export function keyCounts(read: GenericReadView, vendor: string): KeyCounts {
  const shown: string[] = [];
  for (const [id, name] of ROUTER_KINDS.has(vendor) ? ROUTER_KEY_COUNTS : KEY_COUNTS[vendor] ?? []) {
    const notRead = read.rows.some((r) => r.row === id && r.outcome !== "OK" && r.outcome !== "NOT_APPLICABLE");
    const held = read.classes.find((c) => c.row === id);
    if (held && held.items !== null) {
      const skipped = held.skipped > 0 ? `, ${held.skipped} not readable` : "";
      shown.push(`${name}: ${held.items}${skipped}${notRead ? " (earlier read)" : ""}`);
    } else if (notRead) {
      shown.push(`${name}: not read`);
    }
  }
  const all = readFacts(read, vendor);
  return { shown, more: Math.max(0, all.length - shown.length), all };
}
