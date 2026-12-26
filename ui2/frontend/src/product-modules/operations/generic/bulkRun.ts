import { BUSINESS_HOURS_CONFIRM_REQUIRED, type ApiError, type GenericDeviceRow } from "../../../auth/adminApi";
import { describeApiError } from "../../../ui-kit/apiErrorText";
import { jobRunning, reasonWords } from "../genericReadWords";
import { RESULT_WORDS, type BulkAction } from "./model";

/**
 * One bulk action over many Generic Devices, driven by the browser with the per-device requests, so every device keeps its
 * own admission, job and audit line. Requests go out in groups; the next group starts when the jobs of this one have ended.
 * SAFETY: the devices share accounts, so the run stops by itself once two of them refused the login, and a refused login
 * is never sent again. F5 units say which of them share an account (F5_REGULAR_READ_CONTRACT_2026_12_25 4.3): one unit of
 * an account runs at a time, the one with the latest login first; a refused first login or a second refused unit ends the
 * run for that account only.
 */
export const BULK_GROUP_SIZE = 5;
/** The service runs at most this many APIC and NetScaler reads at once (confirms are not counted). */
export const SOURCE_READS_AT_ONCE = 2;
export const AUTH_REFUSALS_THAT_STOP = 2;
const SOURCE_KINDS: ReadonlySet<string> = new Set(["cisco_apic", "citrix_adc"]);
const F5 = "f5_bigip";
/** F5 job reasons that say the login itself was accepted although the job failed. */
const LOGGED_IN_REASONS: ReadonlySet<string> = new Set(["TMSH_NOT_AVAILABLE", "F5_VERSION_NOT_ANSWERED", "SESSION_LOST"]);
/** How often a read the service had no room for is offered again before it is given up. */
const MAX_DEFERRALS = 200;
/** How many refreshes may show no job for a device before the run stops waiting for it. */
const MISSING_JOB_REFRESHES = 3;

export type ItemStatus = "waiting" | "running" | "done" | "failed" | "not_sent";

export interface BulkItem {
  readonly deviceId: string;
  readonly name: string;
  readonly vendor: string;
  readonly status: ItemStatus;
  readonly reason: string | null;
  readonly refusedLogin: boolean;
  /** F5 only: which units share an account. */
  readonly loginAccount?: number | null;
  readonly lastLoginAt?: string | null;
  readonly loggedIn?: boolean;
}

export type StopCause = "user" | "auth" | "business_hours";

export interface BulkState {
  readonly action: BulkAction;
  readonly items: readonly BulkItem[];
  readonly stop: StopCause | null;
  readonly finished: boolean;
  /** The newest refresh of the list failed; the run keeps asking. */
  readonly refreshFailed: boolean;
  /** How many F5 accounts the run stopped using after refused logins. */
  readonly heldAccounts: number;
}

export const countOf = (state: BulkState, status: ItemStatus): number => state.items.filter((i) => i.status === status).length;

export const refusedLogins = (state: BulkState): number => state.items.filter((i) => i.refusedLogin).length;

export interface BulkRunOptions {
  readonly action: BulkAction;
  readonly devices: ReadonlyArray<{ readonly deviceId: string; readonly name: string; readonly vendor: string;
    readonly loginAccount?: number | null; readonly lastLoginAt?: string | null }>;
  /** Sends the one request for one device. */
  readonly send: (deviceId: string) => Promise<unknown>;
  /** The list as it is now, asked after the requests were answered. */
  readonly reload: () => Promise<readonly GenericDeviceRow[]>;
  /** The pause between two refreshes. */
  readonly wait: () => Promise<void>;
  readonly onChange: (state: BulkState) => void;
}

export interface BulkRun {
  /** Nothing new is sent; what is queued is still followed to its end. */
  readonly stop: () => void;
  /** The screen is gone: nothing is sent and nothing is followed. */
  readonly abort: () => void;
  readonly done: Promise<void>;
}

type Outcome = { readonly status: "done" | "failed" | "not_sent"; readonly reason: string | null;
  readonly refusedLogin: boolean; readonly loggedIn?: boolean };

/** Codes under which nothing was run: no error of the unit. */
const HELD = "F5_CREDENTIAL_HOLD";
const LEFT_ALONE = "F5_LOGIN_REFUSED_LAST_TIME";
const NOT_SENT: ReadonlySet<string> = new Set([HELD, LEFT_ALONE, "ROUTER_LOGIN_HOLD", "ROUTER_LOGIN_REFUSED_LAST_TIME"]);
/** A router's confirm is its whole read, so both count against the source limit. */
const ROUTER_KINDS: ReadonlySet<string> = new Set(["cisco_iosxr", "cisco_ios"]);
/** Another login with the account is running: the unit keeps its turn. */
const IN_USE = "F5_CREDENTIAL_IN_USE";

/** How the queued work of one device stands in a fresh list row; null while it has not ended. */
function outcomeOf(action: BulkAction, row: GenericDeviceRow): Outcome | "no_job" | "again" | null {
  const failed = (reason: string): Outcome => ({ status: "failed", reason, refusedLogin: false });
  const done = (reason: string | null): Outcome => ({ status: "done", reason, refusedLogin: false, loggedIn: true });
  if (action === "check") {
    if (row.check_requested) return null;
    if (row.last_check_result === "REACHABLE") return done(null);
    return failed(row.last_check_result ? RESULT_WORDS[row.last_check_result] ?? "UNKNOWN" : "no check result");
  }
  const job = row.last_job;
  if (!job) return "no_job";
  if (job.kind !== action) return failed("a later job replaced this one; open the device");
  if (jobRunning(row)) return null;
  if (job.state === "COMPLETED") {
    if (job.reason === "F5_READ_POOLS_NOT_EVALUATED") return done("read; pools not evaluated yet");
    return done(job.reason?.endsWith("_PARTIAL") ? "partial" : null);
  }
  if (job.reason === IN_USE) return "again";
  const words = reasonWords(job.reason);
  if (NOT_SENT.has(job.reason ?? "")) return { status: "not_sent", reason: words, refusedLogin: false };
  return { status: "failed", reason: job.state === "OUTCOME_UNKNOWN" ? `outcome UNKNOWN (${words})` : words,
    refusedLogin: job.reason === "AUTH_FAILED", loggedIn: LOGGED_IN_REASONS.has(job.reason ?? "") };
}

/** Within one F5 account the unit that logged in last goes first; every other device keeps its place. */
function lastLoginFirst(items: readonly BulkItem[]): BulkItem[] {
  const out = [...items];
  const places = new Map<number, number[]>();
  items.forEach((item, index) => {
    if (item.loginAccount != null) places.set(item.loginAccount, [...(places.get(item.loginAccount) ?? []), index]);
  });
  for (const indexes of places.values()) {
    const sorted = indexes.map((i) => items[i])
      .sort((a, b) => (b.lastLoginAt ?? "").localeCompare(a.lastLoginAt ?? ""));
    indexes.forEach((place, n) => { out[place] = sorted[n]; });
  }
  return out;
}

/** A refusal code in plain words; a sentence the service already wrote stays as it is. */
function refusalWords(err: unknown): string {
  const text = describeApiError(err);
  return /^[A-Z][A-Z0-9_]*$/.test(text) ? reasonWords(text) : text;
}

export function startBulkRun({ action, devices, send, reload, wait, onChange }: BulkRunOptions): BulkRun {
  const items: BulkItem[] = lastLoginFirst(devices.map((d) => ({ ...d, status: "waiting", reason: null, refusedLogin: false })));
  const heldAccounts = new Set<number>();
  const deferrals = new Map<string, number>();
  let stopCause: StopCause | null = null;
  let finished = false;
  let aborted = false;
  let refreshFailed = false;

  const emit = () => {
    if (!aborted) onChange({ action, items: [...items], stop: stopCause, finished, refreshFailed, heldAccounts: heldAccounts.size });
  };
  const set = (deviceId: string, change: Partial<BulkItem>) => {
    const index = items.findIndex((i) => i.deviceId === deviceId);
    items[index] = { ...items[index], ...change };
  };
  const stopWith = (cause: StopCause) => {
    // A refused account is the one thing the reader must hear, so it replaces an earlier cause.
    if (stopCause === null || cause === "auth") stopCause = cause;
    for (const item of items) if (item.status === "waiting") set(item.deviceId, { status: "not_sent" });
  };

  const holdAccount = (account: number) => {
    heldAccounts.add(account);
    for (const item of items) {
      if (item.status === "waiting" && item.loginAccount === account) {
        set(item.deviceId, { status: "not_sent", reason: reasonWords(HELD) });
      }
    }
  };

  /** A refused first login of an account, or a second refused unit, ends the run for that account (contract 4.3). */
  const judgeAccounts = () => {
    for (const item of items) {
      const account = item.loginAccount;
      if (account == null || !item.refusedLogin || heldAccounts.has(account)) continue;
      const same = items.filter((i) => i.loginAccount === account);
      if (!same.some((i) => i.loggedIn) || same.filter((i) => i.refusedLogin).length >= AUTH_REFUSALS_THAT_STOP) {
        holdAccount(account);
      }
    }
  };

  const nextGroup = (): BulkItem[] => {
    const group: BulkItem[] = [];
    const accounts = new Set<number>();
    let sources = 0;
    let f5 = 0;
    for (const item of items) {
      if (group.length === BULK_GROUP_SIZE) break;
      if (item.status !== "waiting") continue;
      if (action !== "check" && item.vendor === F5) {
        if (f5 === SOURCE_READS_AT_ONCE || (item.loginAccount != null && accounts.has(item.loginAccount))) continue;
        f5 += 1;
        if (item.loginAccount != null) accounts.add(item.loginAccount);
      }
      if ((action === "read" && SOURCE_KINDS.has(item.vendor)) || (action !== "check" && ROUTER_KINDS.has(item.vendor))) {
        if (sources === SOURCE_READS_AT_ONCE) continue;
        sources += 1;
      }
      group.push(item);
    }
    return group;
  };

  /** Refused or ended without anything being run: it keeps its turn, up to a limit. */
  const again = (item: BulkItem, reason: string) => {
    const count = (deferrals.get(item.deviceId) ?? 0) + 1;
    deferrals.set(item.deviceId, count);
    if (count > MAX_DEFERRALS) {
      set(item.deviceId, { status: "not_sent", reason });
    } else {
      const held = item.loginAccount != null && heldAccounts.has(item.loginAccount);
      set(item.deviceId, { status: stopCause === null && !held ? "waiting" : "not_sent" });
    }
  };

  const sendOne = async (item: BulkItem) => {
    set(item.deviceId, { status: "running" });
    try {
      await send(item.deviceId);
    } catch (err) {
      const body = (err as ApiError).body;
      if (body?.code === BUSINESS_HOURS_CONFIRM_REQUIRED) {
        set(item.deviceId, { status: "not_sent", reason: "business hours were not confirmed" });
        stopWith("business_hours");
      } else if (body?.error === "SOURCE_RUN_LIMIT_REACHED" || body?.error === IN_USE) {
        // Refused before anything was queued, because other logins are running.
        again(item, reasonWords(body.error));
      } else if (body?.error === HELD && item.loginAccount != null) {
        set(item.deviceId, { status: "not_sent", reason: reasonWords(HELD) });
        holdAccount(item.loginAccount);
      } else if (typeof body?.error === "string" && NOT_SENT.has(body.error)) {
        set(item.deviceId, { status: "not_sent", reason: reasonWords(body.error) });
      } else {
        set(item.deviceId, { status: "failed", reason: refusalWords(err) });
      }
    }
    emit();
  };

  const follow = async (group: readonly BulkItem[]) => {
    const ids = new Set(group.map((i) => i.deviceId));
    const missing = new Map<string, number>();
    const running = () => items.filter((i) => ids.has(i.deviceId) && i.status === "running");
    while (!aborted && running().length > 0) {
      await wait();
      if (aborted) return;
      let rows: readonly GenericDeviceRow[];
      try {
        rows = await reload();
      } catch {
        refreshFailed = true;
        emit();
        continue;
      }
      refreshFailed = false;
      for (const item of running()) {
        const row = rows.find((r) => r.device_id === item.deviceId);
        let outcome = row ? outcomeOf(action, row) : { status: "failed" as const, reason: "no longer registered", refusedLogin: false };
        if (outcome === "no_job") {
          const seen = (missing.get(item.deviceId) ?? 0) + 1;
          missing.set(item.deviceId, seen);
          outcome = seen < MISSING_JOB_REFRESHES ? null
            : { status: "failed", reason: "no job to follow; open the device", refusedLogin: false };
        }
        if (outcome === "again") again(item, reasonWords(IN_USE));
        else if (outcome) set(item.deviceId, outcome);
      }
      judgeAccounts();
      // F5 refusals are counted per account above.
      if (items.filter((i) => i.refusedLogin && i.loginAccount == null).length >= AUTH_REFUSALS_THAT_STOP) stopWith("auth");
      emit();
    }
  };

  const run = async () => {
    emit();
    while (!aborted) {
      const group = stopCause === null ? nextGroup() : [];
      if (group.length === 0) break;
      await Promise.all(group.map(sendOne));
      if (aborted) return;
      const queued = group.filter((g) => items.some((i) => i.deviceId === g.deviceId && i.status === "running"));
      if (queued.length > 0) await follow(queued);
      else if (items.some((i) => i.status === "waiting")) await wait();
    }
    finished = true;
    emit();
  };

  return {
    stop: () => { stopWith("user"); emit(); },
    abort: () => { aborted = true; },
    done: run(),
  };
}
