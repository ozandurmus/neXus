import type { RuleUsageLedgerReadinessKnown, RuleUsageLedgerReadinessReason } from "../../modules/policy/api";
import type { RuleUsageLedgerOutcomeWord } from "../../auth/adminApi";
import type { RuleUsageLedgerRemovedRule } from "../../modules/policy/api";
import { plural } from "../../ui-kit/plural";

/**
 * The words of the rule object usage ledger's day intake (ledger amendment section 6, step L5). The service answers in closed words and
 * counts; the screen says them as sentences. A word this table does not know is shown as received, never replaced by a guess.
 */
export const LEDGER_OUTCOME_WORDS: Readonly<Record<RuleUsageLedgerOutcomeWord, { readonly accepted: boolean; readonly sentence: string }>> = {
  ACCEPTED: { accepted: true, sentence: "The day was added to the ledger." },
  SUPERSEDED: { accepted: true, sentence: "The day was already held for these gateways; the new upload replaced it." },
  ALREADY_INGESTED: { accepted: true, sentence: "This exact file was already uploaded for this day; nothing changed." },
  DAY_OVERLAP: { accepted: false, sentence: "Another upload of this day covers some of the same gateways but not all of them. Delete the old upload first (under the day's uploads below), or upload the union of the gateways." },
  DAY_SEALED: { accepted: false, sentence: "This day is older than the 35-day correction window; it is sealed and cannot be uploaded again." },
  DAY_MISMATCH: { accepted: false, sentence: "Every row must start and end on one day of the ledger time zone. At least one row falls on another day, so nothing was stored." },
  LIMIT_EXCEEDED: { accepted: false, sentence: "The file is larger than one daily upload may be (rows, bytes or distinct values). Nothing was stored. Split this day's export by gateway (origin) and upload the parts together." },
  NO_COVERED_GATEWAY: { accepted: false, sentence: "No gateway value of the file has a confirmed alias to a gateway of this policy, so no gateway is covered. Confirm the gateway aliases below and upload again." },
  EMPTY_DAY: { accepted: false, sentence: "No row of the file could be read, so no day could be told. Nothing was stored." },
  UNREADABLE: { accepted: false, sentence: "The file could not be read as a whole. Nothing was stored and no gateway is covered." },
  MAPPING_INCOMPLETE: { accepted: false, sentence: "The rule, gateway and first-time columns must be mapped to columns the file has." },
  VENDOR_NOT_EVALUABLE: { accepted: false, sentence: "This policy's vendor has no stable rule identity the ledger can use yet, so it is not in the ledger." },
  POLICY_NOT_FOUND: { accepted: false, sentence: "The policy is not stored." },
};

const wholeNumber = (n: number) => n.toLocaleString("en-US");

/**
 * What a LIMIT_EXCEEDED refusal says when the service names the limit that stopped the file (ROU-L14) and the number in force: the cause, the
 * value, and what to do next. Rows and bytes are per-file settings, so splitting the day by gateway cures them; the two fixed caps say so.
 * A missing or unknown limit word, or a missing value, returns `null` and the caller keeps the generic sentence.
 */
export function ledgerLimitSentence(outcome: { readonly limit?: string; readonly limitValue?: number }): string | null {
  const { limit, limitValue } = outcome;
  if (typeof limitValue !== "number" || !Number.isFinite(limitValue)) return null;
  const n = wholeNumber(limitValue);
  switch (limit) {
    case "ROWS": return `The file has more than ${n} rows, the most one daily upload may hold. Nothing was stored. Split this day's export by gateway (origin) and upload the parts together.`;
    case "BYTES": return `The file is larger than ${n} bytes after decompression, the most one daily upload may hold. Nothing was stored. Split this day's export by gateway (origin) and upload the parts together.`;
    case "AGGREGATES": return `The file holds more than ${n} distinct rule/value combinations. This cap is per file and fixed. Nothing was stored. Splitting this day's export by gateway (origin) or by time of day gives each part its own count; upload the parts together.`;
    case "GATEWAY_VALUES": return `The file names more than ${n} distinct gateway values, so it is probably not one policy's gateways. This cap is per file and fixed. Nothing was stored. Check the export filter.`;
    default: return null;
  }
}

/** The sentence of one outcome: the limit-specific one for a named limit, otherwise the closed word's own sentence. */
export function ledgerOutcomeSentence(outcome: { readonly outcome: RuleUsageLedgerOutcomeWord; readonly limit?: string; readonly limitValue?: number }): string | undefined {
  if (outcome.outcome === "LIMIT_EXCEEDED") { const specific = ledgerLimitSentence(outcome); if (specific) return specific; }
  return LEDGER_OUTCOME_WORDS[outcome.outcome]?.sentence;
}

/** All limits in force, as one caption: each says what it counts; the two fixed ones say so. A figure the service did not send is left out, never guessed. */
export function ledgerLimitsCaption(limits: { readonly maxRows: number; readonly maxBytes: number; readonly maxCompressedBytes: number; readonly maxAggregates?: number; readonly maxGatewayValues?: number }): string {
  const parts = [`rows ${wholeNumber(limits.maxRows)}`, `bytes ${wholeNumber(limits.maxBytes)} after decompression (${wholeNumber(limits.maxCompressedBytes)} compressed)`];
  if (typeof limits.maxAggregates === "number") parts.push(`distinct rule/value combinations ${wholeNumber(limits.maxAggregates)} (fixed)`);
  if (typeof limits.maxGatewayValues === "number") parts.push(`distinct gateway values ${wholeNumber(limits.maxGatewayValues)} (fixed)`);
  return `Limits for each file: ${parts.join(", ")}.`;
}

/** Why a row was read but not used (`invalidByReason`), as a short phrase that says what it counts. */
export const LEDGER_ROW_REASONS: Readonly<Record<string, string>> = {
  GATEWAY_NOT_CONFIRMED: "rows naming a gateway value with no confirmed alias",
  GATEWAY_NOT_ENROLLED: "rows naming a gateway that is not enrolled for this policy",
  GATEWAY_MISSING: "rows with no gateway value",
  OBJECT_NOT_MATCHABLE: "rows counted for their rule but not for its objects (IPv6, or not TCP or UDP)",
  TIME: "rows with an unreadable time",
  COUNT: "rows with an unreadable count",
  ADDRESS: "rows with an unreadable address",
  PORT: "rows with an unreadable port",
  PROTOCOL: "rows with an unreadable protocol",
  COLUMN_COUNT: "rows with a different number of columns than the header",
  ROW_INVALID: "rows that could not be read",
};
export const ledgerRowReason = (word: string) => LEDGER_ROW_REASONS[word] ?? word;
/** The reasons rows were not used, as the Daily uploads screen says them ("8 rows naming ..."); empty when none. */
export const ledgerReasons = (counts: Record<string, number>) => Object.entries(counts ?? {}).filter(([, n]) => n > 0).map(([word, n]) => `${n} ${ledgerRowReason(word)}`);

/** The columns of the day upload: the first four are the mapping the one-off upload already understands. */
export const LEDGER_FIELDS = ["rule", "device", "time", "lastTime", "source", "destination", "port", "protocol", "count"] as const;
export type LedgerField = typeof LEDGER_FIELDS[number];
export const LEDGER_REQUIRED: readonly LedgerField[] = ["rule", "device", "time", "source", "destination", "port", "protocol"];
export const LEDGER_LABELS: Readonly<Record<LedgerField, string>> = {
  rule: "Rule identity (UID or UUID)", device: "Gateway identity", time: "First time of the row", lastTime: "Last time of the row (optional)",
  source: "Source IP", destination: "Destination IP", port: "Destination port", protocol: "Protocol", count: "Count (optional)",
};
const norm = (header: string) => header.toLowerCase().replace(/[^a-z0-9]/g, "");
const ALIASES: Readonly<Record<LedgerField, readonly string[]>> = {
  rule: ["ruleuuid", "ruleuid", "ruleid", "rule"],
  device: ["gateway", "gatewayname", "gatewayid", "origin", "originname", "firewall", "firewallname", "serialnumber", "serial", "devicename", "hostname"],
  time: ["firsttime", "first", "firstseen", "firstevent", "starttime", "mintime", "time", "timestamp"],
  lastTime: ["lasttime", "last", "lastseen", "lastevent", "endtime", "maxtime"],
  source: ["src", "srcip", "sourceip", "sourceaddress", "source"],
  destination: ["dst", "dstip", "destip", "destinationip", "destinationaddress", "destination", "dest"],
  port: ["dstport", "destport", "destinationport", "dport", "port"],
  protocol: ["proto", "protocol", "ipproto", "ipprotocol", "transport"],
  count: ["count", "eventcount", "flowcount", "logcount", "repeatcount"],
};
/** A suggestion from exact header aliases; a field two headers could take is left unmapped. The operator confirms it. */
export function suggestLedgerMapping(headers: readonly string[]): Partial<Record<LedgerField, string>> {
  const mapping: Partial<Record<LedgerField, string>> = {};
  const taken = new Set<string>();
  for (const field of LEDGER_FIELDS) {
    for (const alias of ALIASES[field]) {
      const matches = headers.filter(h => norm(h) === alias && !taken.has(h));
      if (matches.length === 1) { mapping[field] = matches[0]; taken.add(matches[0]); break; }
      if (matches.length > 1) break;
    }
  }
  return mapping;
}
export const ledgerMappingValid = (mapping: Partial<Record<LedgerField, string>>) => {
  const used = Object.values(mapping).filter(Boolean);
  return LEDGER_REQUIRED.every(f => mapping[f]) && new Set(used).size === used.length;
};

/** The states of one file in the day upload queue. `failed` is a request that gave no outcome word; `stopped` is a file never sent because an earlier one failed. */
export type LedgerQueueState = "waiting" | "reading" | "recorded" | "refused" | "failed" | "stopped";
export const LEDGER_QUEUE_WORDS: Readonly<Record<LedgerQueueState, string>> = {
  waiting: "Waiting", reading: "Reading", recorded: "Recorded", refused: "Refused", failed: "Not completed", stopped: "Not sent",
};
/** Whole seconds as the screen says elapsed time; the server reports no row progress while a file is read, so this is the only progress there is. */
export function elapsedWords(milliseconds: number): string {
  const seconds = Math.max(0, Math.floor(milliseconds / 1000)), minutes = Math.floor(seconds / 60);
  return minutes > 0 ? `${minutes} min ${seconds % 60} s` : `${seconds} s`;
}
/** The gateway values of the previewed rows, exact and in order of first appearance (the ledger reads the exact value); empty when the column is not mapped or not in the preview. */
export function previewGateways(headers: readonly string[], rows: readonly (readonly string[])[], deviceHeader: string | undefined): string[] {
  const at = deviceHeader ? headers.indexOf(deviceHeader) : -1;
  if (at < 0) return [];
  const seen = new Set<string>();
  for (const row of rows) { const value = row[at]; if (value) seen.add(value); }
  return [...seen];
}
export const SUPERSEDE_NOTE = "Files are sent one after another, in this order, never at the same time. When two files carry the same gateway for the same day, the later file follows the ledger's supersede rule: it replaces the earlier upload of that day when both name exactly the same gateways, and it is refused as DAY_OVERLAP when they share some gateways but not all.";
const SHOWN_VALUES = 3, SHOWN_NOTES = 5;
/**
 * Before the queue runs: the later files whose previewed rows name a gateway value an earlier file's previewed rows already named.
 * It is evidence from the first rows only (the screen does not read a whole file), so it says "in the rows previewed" and never claims the files do not overlap.
 */
export function sharedGatewayNotes(files: readonly { name: string; gateways: readonly string[] }[]): string[] {
  const notes: string[] = [];
  files.forEach((later, at) => {
    for (let earlier = 0; earlier < at; earlier++) {
      const held = new Set(files[earlier].gateways), shared = later.gateways.filter(value => held.has(value));
      if (!shared.length) continue;
      const more = shared.length > SHOWN_VALUES ? ` +${shared.length - SHOWN_VALUES} more` : "";
      notes.push(`${later.name} (file ${at + 1}) names ${shared.length === 1 ? "the gateway value" : "gateway values"} ${shared.slice(0, SHOWN_VALUES).join(", ")}${more} that ${files[earlier].name} (file ${earlier + 1}) also names in the rows previewed; if both are for the same day, file ${at + 1} follows the supersede rule.`);
    }
  });
  return notes.length > SHOWN_NOTES ? [...notes.slice(0, SHOWN_NOTES), `+${notes.length - SHOWN_NOTES} more`] : notes;
}

/** What a delete of one uploaded day answered, as a sentence; a status this table does not know is shown as received by the caller. */
export const LEDGER_DELETE_WORDS: Readonly<Record<number, string>> = {
  403: "Administrator permission is required to delete an upload.",
  404: "This upload is no longer held for this policy (it may already have been deleted or replaced). Nothing was changed; the list is refreshed.",
  409: "This day is sealed: it is older than the 35-day correction window and its counts are folded into the ledger, so the upload cannot be deleted.",
};

/** Evidence readiness card: what an UNKNOWN answer says, in words and with no number. */
export const READINESS_UNKNOWN_WORDS: Readonly<Record<RuleUsageLedgerReadinessReason, string>> = {
  SNAPSHOT_UNREADABLE: "The stored policy could not be read, so no rule can be counted.",
  LEDGER_UNREADABLE: "The ledger could not be read, so the readiness of this policy is not known. This is not the same as no evidence.",
  POLICY_TOO_LARGE: "This policy has more rules than the roll-up counts in one pass, so the readiness is not known. No partial count is shown.",
};
export const READINESS_COVERED_DAY_NOTE = (threshold: number) =>
  `A covered day is a day on which every gateway of the rule was uploaded and the rule logs; ${threshold} covered days are needed before a removal is proposed.`;
const count = (n: number) => n.toLocaleString("en-US");
/** One headline sentence that says what each number counts; the buckets are exclusive and sum to the rules of the policy. */
export function readinessHeadline(r: RuleUsageLedgerReadinessKnown): string {
  if (r.rulesInPolicy === 0) return "This policy has no rules.";
  return `Of ${count(r.rulesInPolicy)} ${r.rulesInPolicy === 1 ? "rule" : "rules"} in this policy: ${count(r.ready)} ${r.ready === 1 ? "has" : "have"} ${r.coveredDayThreshold} or more covered days, `
    + `${count(r.underObservation)} ${r.underObservation === 1 ? "is" : "are"} under observation, ${count(r.noCoveredDay)} ${r.noCoveredDay === 1 ? "has" : "have"} days on record but none counted, `
    + `${count(r.noLedgerDays)} ${r.noLedgerDays === 1 ? "has" : "have"} no log day yet, ${count(r.notKeyed)} cannot be tied to the ledger`;
}
const WHY_WORDS: readonly [keyof RuleUsageLedgerReadinessKnown["noCoveredDayByLatestWord"], string][] = [
  ["PARTIAL_GATEWAYS", "a gateway of the rule was not uploaded"], ["NOT_LOGGED", "the rule does not log"], ["LOG_UNKNOWN", "its log setting is unknown"],
  ["RULE_CHANGED", "the rule changed that day"], ["DEGRADED", "too many rows could not be attributed"], ["LOG_COUNTER_MISMATCH", "the logs and the hit counters disagree"],
  ["COUNTER_COVERED", "only hit counters cover the day, which is not log evidence"],
];
const NOT_KEYED_WORDS: readonly [keyof RuleUsageLedgerReadinessKnown["notKeyedReasons"], string][] = [
  ["NO_STABLE_KEY", "no stable rule identity"], ["SHARED_KEY", "an identity shared by two rules"], ["ASA_NOT_KEYED", "Cisco ASA rules are not in the ledger"],
];
/** The "why not counted" line: for the rules with days on record but none counted, the word of their latest day; for the rest, why they have no key. Empty when nothing needs saying. */
export function readinessWhyNot(r: RuleUsageLedgerReadinessKnown): string {
  const parts: string[] = [];
  const latest = WHY_WORDS.filter(([word]) => r.noCoveredDayByLatestWord[word] > 0).map(([word, why]) => `${count(r.noCoveredDayByLatestWord[word])} (${why})`);
  if (latest.length) parts.push(`Days on record but none counted, by the latest day: ${latest.join("; ")}.`);
  const keys = NOT_KEYED_WORDS.filter(([word]) => r.notKeyedReasons[word] > 0).map(([word, why]) => `${count(r.notKeyedReasons[word])} (${why})`);
  if (keys.length) parts.push(`Not tied to the ledger: ${keys.join("; ")}.`);
  return parts.join(" ");
}

/**
 * The words of the "Removed rules" card (amendment 7.4: history kept and read-only, the rule listed with its last seen). A date is a ledger day, never an
 * age; a value the ledger does not hold is UNKNOWN, never 0; a rule the rule history kept no revision of has no name, and none is guessed.
 */
export const REMOVED_RULES_EMPTY = "No rule of this policy has been removed since the ledger started.";
export const REMOVED_RULES_UNREADABLE = "The removed rules could not be read, so it is not known whether any rule of this policy was removed. This is not the same as none.";
export const REMOVED_RULES_NOTE = "A rule the ledger recorded that is no longer in the policy. Its counts stay in the ledger, read-only, until the day shown; a rule created again later is a new rule with an empty history.";
export const NO_RULE_NAME = "Rule name not recorded";
export const removedRuleLabel = (rule: RuleUsageLedgerRemovedRule) => rule.label ?? NO_RULE_NAME;
/** True only when the ledger proves it: no log row for the rule, though it had covered days before its removal. Anything less is UNKNOWN. */
export const removedRuleNeverSeen = (rule: RuleUsageLedgerRemovedRule) => rule.lastSeenInLogs === null && rule.flowCount === null && rule.daysSeen === null && (rule.coveredDays ?? 0) > 0;
export function removedRuleSeen(rule: RuleUsageLedgerRemovedRule): string {
  if (rule.lastSeenInLogs) return `Last seen in logs ${rule.lastSeenInLogs}`;
  if (removedRuleNeverSeen(rule)) return `Never seen in logs (${plural(rule.coveredDays ?? 0, "covered day", "covered days")} before removal)`;
  return "Last seen in logs: UNKNOWN";
}
export const removedRuleDaysSeen = (rule: RuleUsageLedgerRemovedRule) => rule.daysSeen !== null ? plural(rule.daysSeen, "day", "days") : removedRuleNeverSeen(rule) ? "0 days" : "UNKNOWN";
export const removedRuleFlows = (rule: RuleUsageLedgerRemovedRule) => rule.flowCount !== null ? rule.flowCount.toLocaleString("en-US") : removedRuleNeverSeen(rule) ? "none in the ledger" : "UNKNOWN";
export const removedRuleKept = (rule: RuleUsageLedgerRemovedRule) => `History kept until ${rule.keptUntil ?? "UNKNOWN"}`;
