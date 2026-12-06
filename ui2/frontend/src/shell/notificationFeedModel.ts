import type { ConfigurationNotificationView } from "../modules/platform-shared/api";

/**
 * The pure model of the notification feed in the rail footer: what the bell's badge counts, how a row reads, and the words of
 * a refusal. No role is read here; the popover decides what to offer from the masked flag and the server's own answers.
 */

/** `GET /notifications` answers at most this many rows (NotificationController.DEFAULT_LIMIT). */
export const FEED_LIMIT = 50;

export const FEED_UNKNOWN = "UNKNOWN: notifications could not be read.";
export const FEED_EMPTY = "No notifications";
export const FEED_CAPPED = `Showing the newest ${FEED_LIMIT}`;
export const FEED_SCOPE = "The unread count is of the notifications loaded here, not of every stored one.";
export const READ_STATE_SCOPE = "Marking read applies to everyone who uses this installation.";
export const MARK_ALL_SCOPE = "Mark all read marks every unread notification, including any older than the ones listed.";

const KIND_WORDS: Readonly<Record<string, string>> = {
  configuration_override_detected: "Configuration override detected",
};

/** The kind in words; a kind this build does not know is printed as served, never hidden. */
export function kindWords(kind: string): string {
  return KIND_WORDS[kind] ?? kind;
}

export function unreadRows(rows: readonly ConfigurationNotificationView[]): readonly ConfigurationNotificationView[] {
  return rows.filter((row) => row.read_at === null);
}

/** True when the list is at the server's cap, so older notifications may exist that are not listed. */
export function isCapped(rows: readonly ConfigurationNotificationView[]): boolean {
  return rows.length >= FEED_LIMIT;
}

/** The badge text: hidden (null) at zero, `50+` when every one of the 50 loaded rows is unread, else the count. */
export function badgeLabel(rows: readonly ConfigurationNotificationView[]): string | null {
  const unread = unreadRows(rows).length;
  if (unread === 0) return null;
  return isCapped(rows) && unread === rows.length ? `${FEED_LIMIT}+` : String(unread);
}

/** The age of the evidence, relative to `nowMs`; an unreadable stamp is printed as received. */
export function relativeAge(iso: string, nowMs: number): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const minutes = Math.round((nowMs - then) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

const PATHS_SHOWN = 3;

export interface PathSummary {
  /** What the count counts, in words. */
  readonly count: string;
  readonly shown: readonly string[];
  /** "+N more" when more paths are named than are printed, else null. */
  readonly more: string | null;
}

/** How many override paths a notification names, the first three, then "+N more". */
export function pathSummary(paths: readonly string[]): PathSummary {
  const count = `${paths.length} override ${paths.length === 1 ? "path" : "paths"}`;
  const hidden = paths.length - PATHS_SHOWN;
  return { count, shown: paths.slice(0, PATHS_SHOWN), more: hidden > 0 ? `+${hidden} more` : null };
}

export interface MarkReadAnswer {
  readonly marked: number;
  readonly already_read: number;
  readonly unknown: number;
}

/** What a successful write did, in words. */
export function markedWords(answer: MarkReadAnswer): string {
  const parts = [`Marked ${answer.marked} read`];
  if (answer.already_read > 0) parts.push(`${answer.already_read} already read`);
  if (answer.unknown > 0) parts.push(`${answer.unknown} no longer found`);
  return `${parts.join(", ")}.`;
}

/** A refused or failed write in its own words; nothing was marked in any of these cases. */
export function markFailureWord(error: unknown): string {
  const failure = (error ?? {}) as { status?: unknown; body?: { code?: unknown; error?: unknown } };
  const body = failure.body ?? {};
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : null;
  if (failure.status === 403 || code === "WRONG_ROLE" || code === "ACTION_REFUSED") {
    return "Only an Operation Administrator or a Security Administrator can mark notifications read; nothing was marked.";
  }
  if (failure.status === 401) return "Your session has ended; nothing was marked. Sign in again.";
  return `Marking failed (${code ?? "UNKNOWN"}); nothing was marked.`;
}
