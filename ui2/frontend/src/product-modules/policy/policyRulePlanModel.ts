/**
 * The words and the arithmetic of the rule plan (design RULE_DECISIONS_SCREEN_FABLE_2026_12_27.md; decision record
 * 2026-12-26, amendment "2026-12-27, the screen"). Pure: the decisions and their reasons are the server's. A count the server
 * did not give stays unknown (null), never zero; a code this screen does not know is said as UNKNOWN.
 */
import type { PolicyCell, PolicyObject, RuleDecisionRow, RuleDecisionsPage } from "../../modules/policy/api";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { RULE_JOB_MAX_LINES, type RuleJobHandover } from "../../contracts/ruleJobHandover";
import { csvText } from "./offlineCsv";

export type DisableQueue = "unused" | "shadowed";

export interface PlanList {
  readonly id: string;
  readonly title: string;
  /** What the list means and what it does not prove. */
  readonly words: (unused: string, recent: string) => string;
}

const TURN_ON_LOG: PlanList = { id: "TURN_ON_LOG", title: "Turn on logging", words: () => "The rule does not log, so its traffic cannot be checked. Logging says nothing about the past." };
const DISABLE: PlanList = { id: "DISABLE", title: "Disable", words: unused => `No hit in the counter for ${unused} days, or an earlier rule takes this traffic first. Confirm in the traffic log before disabling.` };
const NARROW: PlanList = { id: "NARROW", title: "Narrow", words: () => "The rule is wider than it should be. Width does not show that the traffic is unwanted; narrow it from a traffic log." };
const CHANGE_SERVICE: PlanList = { id: "CHANGE_SERVICE", title: "Change the service", words: () => "The service cell opens more than a rule should. This does not show which ports are in use; check the traffic log." };
const WAIT: PlanList = { id: "WAIT", title: "Come back later", words: (_unused, recent) => `Too early to decide, for example a change in the last ${recent} days or a covering rule that changes first. This does not show that the rule is fine.` };
const CANNOT_TELL: PlanList = { id: "CANNOT_TELL", title: "Needs a person", words: () => "The evidence needed to decide could not be read. These rules are not counted as safe." };
const KEEP_PROTECTED: PlanList = { id: "KEEP_PROTECTED", title: "Protected site", words: () => "The rule serves a protected site, so no change is proposed. This does not prove the rule is needed." };
const KEEP: PlanList = { id: "KEEP", title: "Keep", words: () => "Nothing to change was found in what was read. This does not prove the rule is safe." };

/** The steps in the order of work. `list` null is work done outside the product: text only. */
export const PLAN_STEPS: readonly { readonly number: number; readonly list: PlanList | null; readonly title: string }[] = [
  { number: 1, list: TURN_ON_LOG, title: TURN_ON_LOG.title },
  { number: 2, list: DISABLE, title: DISABLE.title },
  { number: 3, list: NARROW, title: NARROW.title },
  { number: 4, list: CHANGE_SERVICE, title: CHANGE_SERVICE.title },
  { number: 5, list: null, title: "Install and check" },
  { number: 6, list: WAIT, title: WAIT.title },
];
/** The lists that are not work of the plan; shown folded below the steps. */
export const PLAN_REST: readonly PlanList[] = [CANNOT_TELL, KEEP_PROTECTED, KEEP];
const KNOWN_LISTS: readonly PlanList[] = [...PLAN_STEPS.flatMap(step => step.list ? [step.list] : []), ...PLAN_REST];

/** The lists below the steps: the known ones and, as UNKNOWN, every code a newer server sends. */
export function restLists(data: RuleDecisionsPage | null): readonly PlanList[] {
  const extra = (data?.decisions ?? []).filter(item => !KNOWN_LISTS.some(list => list.id === item.id))
    .map(item => ({ id: item.id, title: "UNKNOWN", words: () => "UNKNOWN" }));
  return [...PLAN_REST, ...extra];
}

export const planList = (data: RuleDecisionsPage | null, id: string): PlanList =>
  KNOWN_LISTS.find(list => list.id === id) ?? restLists(data).find(list => list.id === id) ?? { id, title: "UNKNOWN", words: () => "UNKNOWN" };

export function countOf(data: RuleDecisionsPage | null, id: string): number | null {
  const count = data?.decisions?.find(item => item.id === id)?.count;
  return typeof count === "number" ? count : null;
}

/** The sum of several lists; unknown as soon as one of them is. */
export function sumOf(data: RuleDecisionsPage | null, ids: readonly string[]): number | null {
  return ids.reduce<number | null>((total, id) => {
    const count = countOf(data, id);
    return total === null || count === null ? null : total + count;
  }, 0);
}

export const countWords = (count: number | null) => count === null ? "UNKNOWN" : formatCount(count);
export const rulesWords = (count: number | null) => `${countWords(count)} ${count === 1 ? "rule" : "rules"}`;

/** The list opened first: the first step with rules (an unknown count may have rules), else the first other list with rules. */
export function firstList(data: RuleDecisionsPage): string {
  const hasRules = (list: PlanList) => countOf(data, list.id) !== 0;
  const steps = PLAN_STEPS.flatMap(step => step.list ? [step.list] : []);
  return (steps.find(hasRules) ?? restLists(data).find(hasRules) ?? DISABLE).id;
}

export interface BarPart {
  readonly key: "disable" | "smaller" | "log" | "wait" | "person" | "protected" | "keep" | "unknown";
  readonly title: string;
  readonly count: number | null;
  /** The list the part opens. */
  readonly opens: string;
}

/** The parts of the decision bar; together they are the assessed rules. */
export function barParts(data: RuleDecisionsPage): readonly BarPart[] {
  const one = (key: BarPart["key"], list: PlanList): BarPart => ({ key, title: list.title, count: countOf(data, list.id), opens: list.id });
  const parts: BarPart[] = [
    one("disable", DISABLE),
    { key: "smaller", title: "Make smaller", count: sumOf(data, [NARROW.id, CHANGE_SERVICE.id]), opens: countOf(data, NARROW.id) === 0 && countOf(data, CHANGE_SERVICE.id) ? CHANGE_SERVICE.id : NARROW.id },
    one("log", TURN_ON_LOG),
    { ...one("wait", WAIT), title: "Not yet" },
    one("person", CANNOT_TELL),
  ];
  if (countOf(data, KEEP_PROTECTED.id) !== 0) parts.push(one("protected", KEEP_PROTECTED));
  parts.push(one("keep", KEEP));
  for (const list of restLists(data).slice(PLAN_REST.length)) {
    if (countOf(data, list.id) !== 0) parts.push(one("unknown", list));
  }
  return parts;
}

/** The rules of one list whose first reason is one of `ids`; null when the server gives no split. */
export function reasonCount(data: RuleDecisionsPage, list: string, ids: readonly string[]): number | null {
  const reasons = data.decisions?.find(item => item.id === list)?.reasons;
  if (!Array.isArray(reasons)) return null;
  return reasons.filter(item => ids.includes(item.id)).reduce((total, item) => total + item.count, 0);
}

/** The line under a step's name; empty when there is nothing the server said to put there. */
export function stepNote(data: RuleDecisionsPage, number: number): string {
  const unused = typeof data.unusedDays === "number" ? String(data.unusedDays) : "UNKNOWN";
  const split = (list: string, groups: readonly (readonly [readonly string[], (n: number) => string])[]) => {
    const total = countOf(data, list);
    if (total === null || !Array.isArray(data.decisions?.find(item => item.id === list)?.reasons)) return "";
    let said = 0;
    const words = groups.flatMap(([ids, say]) => {
      const n = reasonCount(data, list, ids) ?? 0;
      said += n;
      return n > 0 ? [say(n)] : [];
    });
    if (total > said) words.push(`${formatCount(total - said)} other`);
    return words.join(", ");
  };
  switch (number) {
    case 1: return "Evidence starts the day it is on";
    case 2: return split(DISABLE.id, [
      [["NO_HIT_RECORDED", "LAST_HIT_OLD"], n => `${formatCount(n)} without a hit in ${unused} days`],
      [["COVERED_BY_EARLIER_RULE"], n => `${formatCount(n)} covered`],
    ]);
    case 3: return "Needs a traffic log";
    case 4: return "Dynamic port range";
    case 5: return "Done on the manager";
    default: return split(WAIT.id, [
      [["CHANGED_RECENTLY"], n => `${formatCount(n)} changed recently`],
      [["UNUSED_NOT_PROVEN_YET"], n => `${formatCount(n)} without a hit, not old enough`],
      [["COVERING_RULE_WILL_CHANGE"], n => `${formatCount(n)} ${n === 1 ? "waits" : "wait"} for an earlier step`],
    ]);
  }
}

const REASON_WORDS: Record<string, (unused: string, recent: string) => string> = {
  NO_HIT_RECORDED: () => "No hit is recorded in the counter.",
  LAST_HIT_OLD: unused => `The last hit is older than ${unused} days.`,
  COVERED_BY_EARLIER_RULE: () => "An earlier rule takes all of this traffic first.",
  WIDE_SOURCE: () => "The source is wide.",
  WIDE_DESTINATION: () => "The destination is wide.",
  WIDE_SERVICE: () => "The service is wide.",
  DYNAMIC_PORT_RANGE: () => "The service includes a dynamic port range.",
  NOT_LOGGED: () => "The rule does not log.",
  CHANGED_RECENTLY: (_unused, recent) => `The rule changed in the last ${recent} days.`,
  UNUSED_NOT_PROVEN_YET: () => "No hit, but the rule changed inside the unused window: look again when it is older.",
  COVERING_RULE_WILL_CHANGE: () => "The rule that covers it is due to change first.",
  PROTECTED_SITE: () => "It serves a protected site.",
  FIREWALL_OWN_RULE: () => "It is a rule for the firewall itself.",
  NOTHING_TO_DO: () => "Nothing to change was found.",
  HITS_UNKNOWN: () => "The hit counter is not known.",
  CELL_UNREADABLE: () => "A cell of the rule could not be read.",
};

const CAUTION_WORDS: Record<string, string> = {
  PROTECTED_SIDE_STAYS: "Leave the protected side as it is",
  HIDES_LOWER_RULES: "Hides lower rules",
  USED_NEAR_THRESHOLD: "Last used close to the limit",
  NOT_USED: "Not used",
  CONFIRM_IN_LOGS: "Confirm in the traffic log",
  SOURCE_IS_USER_GROUP: "Source is a user group: its addresses are not known here, so the decision rests on use, destination and service.",
};

export const reasonWords = (code: string, data: RuleDecisionsPage) => REASON_WORDS[code]?.(
  typeof data.unusedDays === "number" ? String(data.unusedDays) : "UNKNOWN",
  typeof data.recentDays === "number" ? String(data.recentDays) : "UNKNOWN") ?? "UNKNOWN";
export const cautionWords = (code: string) => CAUTION_WORDS[code] ?? "UNKNOWN";

export const PROTECTED_WORDS: Record<string, string> = {
  NOT_SET: "No protected site is set, so rules written for a second data center may be listed under Disable.",
  UNREADABLE: "The network list could not be read, so rules of a protected site may be listed under Disable.",
};

/** What is not proven by the decision, said in the opened line. */
export function notProvenWords(row: RuleDecisionRow): string {
  switch (row.ruleDecision) {
    case "DISABLE": return row.decisionReasons.includes("COVERED_BY_EARLIER_RULE")
      ? "That no traffic reaches this rule: the cover is read from the stored policy, not from a log"
      : "That no traffic uses it: no log has been read";
    case "NARROW": return "That the wide part is unwanted";
    case "CHANGE_SERVICE": return "Which ports are in use";
    case "TURN_ON_LOG": return "Anything about past traffic: logging says nothing about the past";
    case "WAIT": return "That the rule is fine";
    case "KEEP_PROTECTED": return "That the rule is needed";
    case "KEEP":
    case "CANNOT_TELL": return "That the rule is safe";
    default: return "UNKNOWN";
  }
}

/** What a related rule is to this one; said only when the reasons and the order support it. */
export function relatedWords(row: RuleDecisionRow, number: number): string {
  if (number < row.number && row.decisionReasons.includes("COVERED_BY_EARLIER_RULE")) return `Rule ${number} takes this traffic first`;
  if (number < row.number && row.decisionReasons.includes("COVERING_RULE_WILL_CHANGE")) return `Rule ${number} covers this one and is due to change`;
  if (number > row.number && row.decisionCautions.includes("HIDES_LOWER_RULES")) return `This rule hides rule ${number}`;
  return `Related: rule ${number}`;
}

export function lastHitWords(row: RuleDecisionRow): string {
  if (row.lastHit) return formatStamp(row.lastHit);
  if (row.hits === 0) return "0 hits reported";
  return typeof row.hits === "number" ? `${formatCount(row.hits)} hits, no date` : "not reported";
}

/** The evidence cell of a line: for a rule to disable, what speaks for it. */
export function evidenceWords(row: RuleDecisionRow): string {
  if (row.ruleDecision !== "DISABLE") return lastHitWords(row);
  if (row.decisionReasons.includes("COVERED_BY_EARLIER_RULE")) {
    const cover = row.relatedRules.find(related => related.number < row.number);
    return cover ? `Covered by rule ${cover.number}` : "Covered by an earlier rule";
  }
  return row.lastHit ? `Last hit ${formatStamp(row.lastHit)}` : lastHitWords(row);
}

export const readOnWords = (row: RuleDecisionRow, data: RuleDecisionsPage) =>
  `${data.collectedAt ? formatStamp(data.collectedAt) : "time not known"}, ${row.logged === true ? "the rule logs" : row.logged === false ? "the rule does not log" : "whether the rule logs is not known"}`;

/** One cell of a rule, resolved to the names the screen shows. */
export interface CellView {
  readonly names: readonly string[];
  readonly negated: boolean;
  /** The cell is Any: said as the word ANY, never by colour alone. */
  readonly any: boolean;
}
export function cellView(cell: PolicyCell | undefined, objects: ReadonlyMap<string, PolicyObject>): CellView {
  const refs = cell?.refs ?? [];
  const any = refs.some(ref => objects.get(ref)?.type === "any");
  return { names: refs.map(ref => objects.get(ref)?.type === "any" ? "ANY" : objects.get(ref)?.name ?? "UNKNOWN"), negated: cell?.negated === true, any };
}
/** The first name and how many more. */
export function cellShort(view: CellView): string {
  if (view.names.length === 0) return "—";
  const more = view.names.length > 1 ? ` +${view.names.length - 1}` : "";
  return `${view.negated ? "not " : ""}${view.names[0]}${more}`;
}
export const cellFull = (view: CellView) => view.names.length === 0 ? "—" : `${view.negated ? "not " : ""}${view.names.join(", ")}`;

export interface RuleCells { readonly source: CellView; readonly destination: CellView; readonly service: CellView; readonly application: CellView }
export const ruleCells = (row: RuleDecisionRow, objects: ReadonlyMap<string, PolicyObject>): RuleCells => ({
  source: cellView(row.source, objects), destination: cellView(row.destination, objects),
  service: cellView(row.service, objects), application: cellView(row.application, objects),
});

/** What the rule opens, as source x destination x service in words. The entries are the cells' objects, not addresses. */
export function openSpaceSentence(row: RuleDecisionRow, cells: RuleCells): string {
  const part = (view: CellView, field: string, one: string, many: string) => {
    if (view.any) return view.negated ? `no ${one}` : `any ${one}`;
    const n = view.names.length, noun = n === 1 ? `${one} entry` : `${many} entries`;
    const wide = row.wideFields.includes(field) ? " (wide)" : "";
    return view.negated ? `every ${one} but ${formatCount(n)} ${noun}${wide}` : `${formatCount(n)} ${noun}${wide}`;
  };
  const words = [part(cells.source, "source", "source", "source"), part(cells.destination, "destination", "destination", "destination"),
    part(cells.service, "service", "service", "service")].join(" × ");
  return row.openSpaceKnown ? words : `${words}; how much that opens is not known`;
}

export const uidFull = (row: RuleDecisionRow) => row.ruleUid || "not given";
export const uidShort = (row: RuleDecisionRow) => {
  const uid = uidFull(row);
  return row.ruleUid && uid.length > 12 ? `${uid.slice(0, 4)}…${uid.slice(-2)}` : uid;
};

/** A rule the operator ticked, kept as it was shown so that another page or step can still be copied. */
export interface PickedRule { readonly row: RuleDecisionRow; readonly cells: RuleCells; readonly why: string }
export interface PlanPicks {
  readonly policy: string;
  /** The collection the ticked rules were read from: a newer one renumbers, so the choice is dropped. */
  readonly collectedAt: string;
  readonly rules: ReadonlyMap<string, PickedRule>;
}
export const NO_PICKS: PlanPicks = { policy: "", collectedAt: "", rules: new Map() };

/** The ticked rules by step, in the order of work and then by rule number. */
export function pickedGroups(data: RuleDecisionsPage | null, rules: ReadonlyMap<string, PickedRule>): { list: PlanList; rules: PickedRule[] }[] {
  const order = [...KNOWN_LISTS.map(list => list.id)];
  for (const picked of rules.values()) if (!order.includes(picked.row.ruleDecision)) order.push(picked.row.ruleDecision);
  return order.map(id => ({
    list: planList(data, id),
    rules: [...rules.values()].filter(picked => picked.row.ruleDecision === id).sort((a, b) => a.row.number - b.row.number),
  })).filter(group => group.rules.length > 0);
}

/** "Copy numbers and UIDs": a heading per step, then one rule per line, number and UID separated by a tab. */
export const copyText = (groups: ReturnType<typeof pickedGroups>) => groups.map(group =>
  [`${group.list.title} (${group.rules.length})`, ...group.rules.map(({ row }) => `${row.number}\t${uidFull(row)}`)].join("\n")).join("\n\n");

export function pickedCsv(groups: ReturnType<typeof pickedGroups>): string {
  const header = ["Step", "Rule number", "UID", "Section", "Rule name", "Source", "Destination", "Service", "Application", "Users",
    "Why", "Cautions", "Hits", "Last hit", "Logged"];
  const lines = groups.flatMap(group => group.rules.map(({ row, cells, why }) => [group.list.title, String(row.number), uidFull(row),
    row.sectionName ?? "", row.name, cellFull(cells.source), cellFull(cells.destination), cellFull(cells.service), cellFull(cells.application),
    row["source-user"].join("; "), why, row.decisionCautions.map(cautionWords).join("; "),
    row.hits === null ? "UNKNOWN" : String(row.hits), row.lastHit ?? "", row.logged === true ? "yes" : row.logged === false ? "no" : "UNKNOWN"]));
  return `\uFEFF${csvText([header, ...lines])}\r\n`;
}

export interface PlanJob {
  readonly label: string;
  /** Why no job can be made; empty when it can. */
  readonly blocked: string;
  readonly handover: RuleJobHandover | null;
}

/** The rule change job of the picked rules: only those of the step Disable go, and never a cut list. */
export function planJob(groups: ReturnType<typeof pickedGroups>, policyId: string, protectedSites: string): PlanJob {
  const rules = groups.find(group => group.list.id === DISABLE.id)?.rules ?? [];
  const others = groups.reduce((total, group) => total + group.rules.length, 0) - rules.length;
  const label = rules.length > 0 && others > 0
    ? `Disable job with ${rulesWords(rules.length)}; ${formatCount(others)} picked ${others === 1 ? "rule" : "rules"} of other steps ${others === 1 ? "stays" : "stay"} here`
    : "Create rule change job";
  const noUid = rules.filter(({ row }) => !row.ruleUid).length;
  const blocked = rules.length === 0 ? "No picked rule is in the step Disable."
    : noUid > 0 ? `${rulesWords(noUid)} of the step Disable ${noUid === 1 ? "has" : "have"} no UID. Untick ${noUid === 1 ? "it" : "them"} to make a job.`
    : rules.length > RULE_JOB_MAX_LINES ? `A job holds at most ${formatCount(RULE_JOB_MAX_LINES)} rules and ${formatCount(rules.length)} of the step Disable are picked. Pick fewer.`
    : "";
  const cautioned = (code: string) => rules.filter(({ row }) => row.decisionCautions.includes(code)).length;
  return {
    label, blocked,
    handover: blocked ? null : {
      policyId, ruleUids: rules.map(({ row }) => row.ruleUid as string),
      confirmInLogs: cautioned("CONFIRM_IN_LOGS"), usedNearThreshold: cautioned("USED_NEAR_THRESHOLD"), protectedSites,
    },
  };
}
