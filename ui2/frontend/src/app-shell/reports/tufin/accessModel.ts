/**
 * The words, parsing and filters of the access check screen. Pure functions: no request is made here.
 */
import type { AccessPair, AccessQuery, AccessRun, AccessValue, AccessVerdict } from "../../../modules/reporting/accessPathApi";
import type { Tone } from "../../../ui-kit/tone";

export const SETTINGS_HREF = "/admin/platform?section=tufin-integration";

const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^(?:${OCTET}\\.){3}${OCTET}$`);

export interface AddressList {
  readonly addresses: readonly string[];
  /** The lines that hold something that is no IPv4 address, each named with the word that failed. */
  readonly bad: readonly { readonly line: number; readonly word: string }[];
}

/** One address per line; commas, spaces and semicolons are accepted too. Duplicates are removed, a bad word is named. */
export function parseAddresses(text: string): AddressList {
  const addresses = new Set<string>();
  const bad: { line: number; word: string }[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    for (const word of line.split(/[\s,;]+/)) {
      if (!word) continue;
      const address = word.endsWith("/32") ? word.slice(0, -3) : word;
      if (IPV4.test(address)) addresses.add(address);
      else bad.push({ line: index + 1, word: word.slice(0, 40) });
    }
  });
  return { addresses: [...addresses], bad };
}

export function badLineText(kind: string, bad: AddressList["bad"]): string {
  const shown = bad.slice(0, 5).map(b => `line ${b.line}: "${b.word}"`).join(", ");
  return `${kind}: not an IPv4 address on ${shown}${bad.length > 5 ? ` +${bad.length - 5} more` : ""}.`;
}

/** `any`, `tcp:443` or `udp:53` from what was typed ("TCP 443", "tcp/443", "any"); null when it is none of them. */
export function parseService(text: string): string | null {
  const value = text.trim().toLowerCase();
  if (value === "" || value === "any") return "any";
  const match = /^(tcp|udp)\s*[:/\s-]\s*(\d{1,5})$/.exec(value);
  if (!match) return null;
  const port = Number(match[2]);
  return port >= 1 && port <= 65535 ? `${match[1]}:${port}` : null;
}

export function serviceWords(service: string): string {
  if (service === "any") return "Any service";
  if (service === "lines") return "Per line";
  const [protocol, port] = service.split(":");
  return port ? `${(protocol ?? "").toUpperCase()} ${port}` : service;
}

/** The pasted-line form of a stored query of lines, so it can be edited or saved under a name. */
export function queryLines(query: AccessQuery): string {
  return query.accesses.map(a => `${a.sourceIp} ${a.destinationIp} ${serviceWords(a.service)}`).join("\n");
}

export type ResultKey = AccessVerdict | "NOT_ASKED" | "FAILED";

export const RESULT_WORDS: Readonly<Record<ResultKey, string>> = {
  BLOCKED: "BLOCKED", OPEN_ROUTE: "OPEN", NO_ROUTE: "NO ROUTE", UNKNOWN: "UNKNOWN", NOT_ASKED: "NOT ASKED", FAILED: "FAILED",
};

export const RESULT_TONES: Readonly<Record<ResultKey, Tone>> = {
  BLOCKED: "bad", OPEN_ROUTE: "ok", NO_ROUTE: "neutral", UNKNOWN: "unknown", NOT_ASKED: "neutral", FAILED: "warn",
};

/** A pair that was not answered is never a verdict: FAILED (the question failed) or NOT ASKED. */
export function resultOf(pair: AccessPair): ResultKey {
  if (pair.state === "FAILED") return "FAILED";
  if (pair.state === "PENDING" || pair.verdict === null) return "NOT_ASKED";
  return pair.verdict;
}

const REASONS: Readonly<Record<string, string>> = {
  NO_COMMON_SERVICE: "No service passes every firewall",
  SERVICE_NOT_RESOLVED: "A service definition is missing",
  NO_RULES: "The firewall came without rules",
  ACTION_NOT_EVALUATED: "A rule action is not evaluated",
  RULE_NOT_READ: "A rule could not be read",
  OBJECT_NOT_READ: "A rule object could not be read",
};

export function reasonWords(code: string): string {
  return REASONS[code] ?? code;
}

const NOTES: Readonly<Record<string, string>> = {
  PERMITS: "Permits", PERMITS_ALL: "Permits everything", BLOCKS_REMAINING: "Blocks the remaining traffic",
  BLOCKS_SERVICES: "Blocks these services", ACTION_NOT_EVALUATED: "Action not evaluated",
};

export function noteWords(code: string | null): string {
  return code ? NOTES[code] ?? code : "";
}

export function valueWords(values: readonly AccessValue[], negated: boolean): string {
  const names = values.map(v => typeof v === "string" ? v : v.name);
  const text = names.length === 0 ? "none listed" : names.join(", ");
  return negated ? `NOT ${text}` : text;
}

export function ruleWords(rule: { readonly ruleNumber: string | null; readonly name: string | null }): string {
  return `rule ${rule.ruleNumber || "?"}${rule.name ? ` ${rule.name}` : ""}`;
}

/** The blocking firewall of a row; a route with no common service has no single blocker. */
export function blockerWords(pair: AccessPair): string {
  if (pair.blockingFirewalls.length > 0) return pair.blockingFirewalls.join(", ");
  return pair.routeReasons.includes("NO_COMMON_SERVICE") ? "No single firewall" : "";
}

export function blockingRuleWords(pair: AccessPair): string {
  return pair.blockingRules.map(r => `${r.firewall} ${ruleWords(r)}`).join("; ");
}

/** The note of a row: what the other firewalls permit, and for an open row the services that pass them all. */
export function noteOf(pair: AccessPair): string {
  const parts: string[] = [];
  const others = pair.permittingRules.filter(r => !pair.blockingFirewalls.includes(r.firewall));
  if (others.length > 0) parts.push(`Permitted on ${others.map(r => `${r.firewall} ${ruleWords(r)}`).join("; ")}`);
  if (pair.verdict === "OPEN_ROUTE") {
    const common = pair.commonServices.join(", ");
    if (common) parts.push(`Passes: ${common}${pair.commonServicesComplete ? "" : " (some definitions not read)"}`);
    else if (!pair.commonServicesComplete) parts.push("Some service definitions were not read");
  }
  for (const reason of pair.routeReasons) parts.push(reasonWords(reason));
  for (const u of pair.unknownReasons) parts.push(`${u.firewall}: ${reasonWords(u.reason)}`);
  if (pair.failureCode) parts.push(`Failed: ${pair.failureCode}`);
  if (pair.pathIncomplete) parts.push("The path is incomplete");
  return parts.join(". ");
}

export interface PairFilter {
  readonly source: string;
  readonly destination: string;
  readonly result: "" | ResultKey;
  readonly firewall: string;
}

export const NO_FILTER: PairFilter = { source: "", destination: "", result: "", firewall: "" };

export function firewallsOf(pair: AccessPair): readonly string[] {
  return [...new Set(pair.routes.flatMap(r => r.firewalls.map(f => f.name)))];
}

export function filterPairs(pairs: readonly AccessPair[], filter: PairFilter): readonly AccessPair[] {
  return pairs.filter(p =>
    (!filter.source || p.sourceIp.includes(filter.source.trim()))
    && (!filter.destination || p.destinationIp.includes(filter.destination.trim()))
    && (!filter.result || resultOf(p) === filter.result)
    && (!filter.firewall || firewallsOf(p).includes(filter.firewall)));
}

export const running = (run: AccessRun): boolean => run.state === "QUEUED" || run.state === "RUNNING";

/** A cancelled or failed run that still has pairs to ask. */
export function resumable(run: AccessRun): boolean {
  return (run.state === "CANCELLED" || run.state === "FAILED") && (run.pairsDone < run.pairsTotal || run.pairsFailed > 0);
}

/** A refusal reads "CODE: reason", so the closed code is never hidden. */
export function accessError(err: unknown): string {
  const e = err as { status?: number; body?: Record<string, unknown> } | undefined;
  const code = typeof e?.body?.error === "string" ? e.body.error : null;
  const reason = typeof e?.body?.message === "string" ? e.body.message : typeof e?.body?.reason === "string" ? e.body.reason : null;
  if (reason) return code && /^[A-Z][A-Z0-9_]+$/.test(code) ? `${code}: ${reason}` : reason;
  if (e?.status === 403) return "This session may not do this.";
  return "The access check service could not be reached.";
}
