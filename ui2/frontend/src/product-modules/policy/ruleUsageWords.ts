import type { RuleObjectState } from "../../auth/adminApi";
import type { StateRole } from "../../theme/tokens";

/**
 * The words of Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md section 5, ledger amendment section 13). The server
 * answers in closed words and short reason phrases; the screen says them as sentences. Nothing here decides anything:
 * a phrase this table does not know is shown as received, never replaced by a guess.
 */

/** One state of an object, as the screen says it: the pill, and the one line that explains it. */
export const STATE_WORDS: Readonly<Record<RuleObjectState, { readonly tone: StateRole; readonly word: string; readonly explain: string }>> = {
  USED: { tone: "ok", word: "Used", explain: "At least one logged flow of the rule fell inside this object in the uploaded period." },
  NOT_SEEN: { tone: "warn", word: "Not seen", explain: "No logged flow of the rule fell inside this object in the uploaded period. This is not proof that it is unused." },
  NOT_AUDITABLE: { tone: "neutral", word: "Not auditable", explain: "The object cannot be compared with log rows (Any, a negated cell, a type the analysis does not match), so nothing is said about it." },
  UNKNOWN: { tone: "unknown", word: "UNKNOWN", explain: "The object could not be evaluated; the reason is given. It is never counted as not seen." },
};
export const STATE_ORDER: readonly RuleObjectState[] = ["USED", "NOT_SEEN", "NOT_AUDITABLE", "UNKNOWN"];
export const stateWords = (state: string) => STATE_WORDS[state as RuleObjectState] ?? STATE_WORDS.UNKNOWN;

const sentence = (phrase: string) => {
  const text = phrase.trim();
  if (!text) return "";
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;
};

/** Why a flow could not be decided or a row could not be read (`statReason`). */
const FLOW_REASONS: Readonly<Record<string, string>> = {
  "IPv6 unsupported": "IPv6 flows are not analysed.",
  "protocol unsupported": "Protocols other than TCP and UDP are not analysed.",
  "no deciding rule": "The lookup engine found no rule of the stored policy that decides the flow.",
  "multiple ordered layers not evaluated": "The policy has several ordered layers that the lookup engine did not evaluate.",
  "all ordered layers allowed": "Every ordered layer allowed the flow, so no single rule decided it.",
  "earlier rule could match": "An earlier rule could also match the flow and could not be ruled out.",
  "analysis budget": "The analysis budget ran out before the flow was decided.",
  "snapshot collection incomplete": "The stored policy snapshot was not collected completely.",
  "inline layer evaluation unsupported": "The flow reaches an inline layer, which the lookup engine does not evaluate.",
  "zone or target required": "The policy needs a zone or an installation target that the log row does not give.",
  "target context unproven": "The installation target of a rule could not be proven for the flow.",
  "application constraint": "A rule depends on an application, which an address and a port cannot prove.",
  "unsupported rule constraint": "A rule carries a condition the lookup engine does not read.",
  "implicit cleanup action not collected": "No rule matched, and the policy's final cleanup action was not collected.",
  "no rule matched; the end of the layer drops it": "No rule matched, and the layer is set to drop what no rule matches.",
  "no rule matched; the end of the layer accepts it": "No rule matched, and the layer is set to accept what no rule matches.",
  "unresolved object": "A rule uses an object that is not in the stored policy snapshot.",
  "group cycle or depth limit": "A rule uses a group that contains itself or is nested too deeply.",
  "column count mismatch": "The row has a different number of columns than the header.",
  "invalid count": "The count is not a whole number between 1 and 1,000,000,000.",
  "invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)": "The time is not ISO-8601 UTC or epoch seconds or milliseconds.",
  "invalid IP address": "The source or destination is not an IP address.",
  "invalid destination port": "The destination port is not a number between 0 and 65535.",
  "invalid protocol": "The protocol is not a protocol name or number.",
  "invalid zone": "The zone value is too long or holds control characters.",
  "ALLOWED": "Allowed by the stored policy.",
  "DENIED": "Denied by the stored policy.",
  "PARTIAL": "Decided for part of the flow only.",
  "UNKNOWN": "The lookup engine could not decide.",
};
/** A flow or row reason in words; an unlisted phrase is shown as the server wrote it. */
export function flowReasonWords(reason: string | null | undefined): string {
  const text = (reason ?? "").trim();
  if (!text) return "No reason was given by the server.";
  return FLOW_REASONS[text] ?? sentence(text);
}

const RULE_PROBLEM = "rule cannot be evaluated";
/** Why an object is not auditable or unknown (`RuleObjectUsage.reason`). */
const OBJECT_REASONS: Readonly<Record<string, string>> = {
  "any": "The cell is Any: every flow matches it, so its use cannot be told apart.",
  "negated cell": "The cell is negated; the usage of a negated cell is not worked out.",
  "not matchable": "This kind of object cannot be matched against log rows.",
  "unresolved object": "The object is not in the stored policy snapshot, so what it holds is not known.",
  "group cycle or depth limit": "The group contains itself or is nested too deeply to expand.",
  "snapshot collection incomplete": "The stored policy snapshot was not collected completely, so no object of it is called not seen.",
  "work budget exceeded": "The rule is too large to expand within the analysis budget.",
  "object limit": "The rule has more objects than one analysis lists; the rest were not evaluated.",
  "a member is not matchable": "At least one member of this group cannot be matched against log rows, so the group as a whole is not judged.",
  "enclosing group not resolved": "The group this member belongs to could not be resolved, so the member is not called not seen.",
  "object not in snapshot": "The object is referenced by the rule but is not in the stored policy snapshot, so what it holds is not known. This is a collection gap.",
  "member object not in snapshot": "This member of a group is not in the stored policy snapshot, so what it holds is not known. This is a collection gap; the other members are judged on their own.",
  "a member is not resolved": "At least one member of this group could not be worked out (see the member's own reason), so the group as a whole is not judged. The other members are judged on their own.",
  "group with exclusion operands not in snapshot": "This group with exclusion is stored without its include and except operands, so what it matches is not known. This is a collection gap.",
  "excluded by an except operand": "Everything this object holds is inside the except operand of a group with exclusion above it, so it matches nothing of that group.",
  "exclusion operand not resolved": "A group with exclusion above this object has an except operand that could not be worked out, so a flow seen here may be one the group excludes.",
  "dynamic or unsupported object type": "The object is dynamic or of a type the analysis does not read.",
  "empty or dynamic group": "The group is empty, or its members are decided at run time.",
  "missing address values": "The object has no address value in the stored snapshot.",
  "missing service values": "The object has no port or protocol value in the stored snapshot.",
  "the log names this rule for flows that could not be attributed (IPv6 or a protocol other than TCP or UDP)":
    "The log names this rule for flows that could not be analysed (IPv6, or a protocol other than TCP or UDP), so no object of it is called not seen.",
  // PO 2026-11-30: a Check Point gateway or cluster object whose address list is not marked complete (PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE).
  "gateway object address list not marked complete":
    "A Check Point gateway or cluster object named in the rule has no member list, and its address list is not marked complete in the stored snapshot, so what it holds is not known. This is an evidence limit, not a rule fault; a collection that reads the object's full address list clears it. The object is never called not seen because of it.",
  // The phrases below are the texts of PolicyNormalization.normalize and its resolver (PolicyHygiene.REASONS); each one arrives as `rule cannot be evaluated: <why>` or as the reason of one object.
  "unsupported rulebase":
    "The rule belongs to a rulebase, or to a vendor, that the lookup engine does not evaluate as an access policy. This is a shape the engine does not read, not a rule fault. No object of it is called not seen because of it.",
  "negated selector":
    "A source, destination or service cell of the rule is negated in a way the engine does not read here, so what it matches is not known. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "missing selector":
    "A source, destination or service cell of the rule holds no object in the stored snapshot, so what it matches is not known. This is an evidence limit of the collection, not a rule fault. No object is called not seen because of it.",
  "enabled state is unknown":
    "The stored snapshot does not say whether the rule is enabled, so the engine cannot tell whether it can match at all. This is an evidence limit of the collection, not a rule fault. No object is called not seen because of it.",
  "non-terminal or unknown action":
    "The action of the rule is not one the engine reads as a final accept or deny, so it cannot say what the rule decides. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "time or content constraint":
    "The rule carries a time, schedule, VPN or content condition that is not Any, which the engine does not evaluate, so it cannot tell which flows the rule takes. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "user or category constraint":
    "The rule carries a user, group or category condition, which a log row with addresses and a port cannot prove. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "access-role or identity constraint":
    "A cell of the rule names an access-role or identity object, which a log row with addresses and a port cannot prove. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "zone rule type constraint":
    "The rule has a rule type other than universal, which the engine does not read in this analysis, so it cannot tell which flows the rule takes. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "unresolved install-on selector":
    "An install-on target of the rule is not in the stored snapshot or was not resolved, so where the rule applies is not known. This is an evidence limit of the collection, not a rule fault. No object is called not seen because of it.",
  "time evidence not collected":
    "The time column of this Check Point rule was not collected, so the engine cannot tell whether a time condition narrows it. This is an evidence limit of the collection, not a rule fault; a collection that reads it clears it. No object is called not seen because of it.",
  "zone evidence not collected":
    "The from or to zone of the rule was not collected, so where the rule applies is not known. This is an evidence limit of the collection, not a rule fault; a collection that reads it clears it. No object is called not seen because of it.",
  "install-on evidence not collected":
    "The install-on column of this Check Point rule was not collected, so where the rule applies is not known. This is an evidence limit of the collection, not a rule fault; a collection that reads it clears it. No object is called not seen because of it.",
  "zone membership not evaluated":
    "This FortiGate rule is placed on a zone or SD-WAN zone, and the engine does not work out which interfaces belong to a zone. This is a shape the engine does not read, not a rule fault. No object is called not seen because of it.",
  "unsupported address representation":
    "An address value of the object is written in a form the engine cannot read, so what it holds is not known. This is a shape the engine does not read, not a rule fault. The object is never called not seen because of it.",
  "unsupported object members":
    "The object has members although it is not a group the engine expands, so what it holds is not known. This is a shape the engine does not read, not a rule fault. The object is never called not seen because of it.",
  "ambiguous object values":
    "The object stores values that do not name one range, so what it holds is not known. This is a limit of the stored evidence, not a rule fault. The object is never called not seen because of it.",
  "unsupported service constraint":
    "The service object carries a condition the engine does not read (a source port, or a protocol other than TCP or UDP), so what it matches is not known. This is a shape the engine does not read, not a rule fault. The object is never called not seen because of it.",
  "unsupported port expression":
    "The port of the service object is written in a form the engine cannot read, so what it matches is not known. This is a shape the engine does not read, not a rule fault. The object is never called not seen because of it.",
  "invalid port range":
    "The port range stored for the service object is not a valid range, so what it matches is not known. This is a limit of the stored evidence, not a rule fault. The object is never called not seen because of it.",
  [RULE_PROBLEM]: "The lookup engine could not evaluate this rule, so none of its objects is called not seen.",
  "UNKNOWN": "The server gave no reason it could name.",
};
/** ROU-10: the log gives N rows to another rule while the lookup engine decides this rule; the objects those rows could have hit are UNKNOWN. */
const ENGINE_OWN_ROWS = /^the log gives (\d+) rows to another rule while the lookup engine decides this rule$/;
/** An object reason in words; `rule cannot be evaluated: <why>` keeps its why. */
export function objectReasonWords(reason: string | null | undefined): string {
  const text = (reason ?? "").trim();
  if (!text) return "No reason was given by the server.";
  if (OBJECT_REASONS[text]) return OBJECT_REASONS[text];
  const engineOwn = ENGINE_OWN_ROWS.exec(text);
  if (engineOwn) return `The log gives ${countText(Number(engineOwn[1]))} ${Number(engineOwn[1]) === 1 ? "row" : "rows"} to another rule while the lookup engine decides this rule, so an object those rows could have hit is not called not seen.`;
  if (text.startsWith(`${RULE_PROBLEM}: `)) {
    const phrase = text.slice(RULE_PROBLEM.length + 2).trim();
    // The words of a flow reason come first; a why only the object table knows is said by its own entry.
    const why = FLOW_REASONS[phrase] ?? OBJECT_REASONS[phrase] ?? flowReasonWords(phrase);
    return `The lookup engine could not evaluate this rule, so none of its objects is called not seen. ${why}`;
  }
  return sentence(text);
}

/** One unknown-object reason of a rule with its words, as the screen and the exports both read it. */
export interface ObjectReasonLine { readonly reason: string; readonly words: string; readonly count: number }
/**
 * The reasons that hold at least one object, covering every object of the rule and not only the listed ones (ROU-4),
 * in the order the server sent them. The whole-policy screen prints these lines and the rule table CSV joins the same
 * lines, so the two cannot drift.
 */
export function objectReasonLines(stats: readonly { readonly objectReason: string; readonly count: number }[] | null | undefined): ObjectReasonLine[] {
  return (stats ?? []).filter((s) => (s.count ?? 0) > 0).map((s) => ({ reason: s.objectReason, words: objectReasonWords(s.objectReason), count: s.count }));
}
/** The lines as one CSV cell: `reason words: N; reason words: N`, counts as plain numbers; empty when the rule has no unknown object. */
export const objectReasonsCellText = (lines: readonly ObjectReasonLine[]): string => lines.map((l) => `${l.words}: ${l.count}`).join("; ");

/** What became of the rows of an upload bound by rule identity (ledger amendment D17); zero counts are not shown. */
export const BINDING_OUTCOME_WORDS: readonly (readonly [string, string])[] = [
  ["RESOLVED", "Bound to the one stored policy that holds the rule"],
  ["RESOLVED_NEWEST", "Bound to the newest collection of a policy collected twice"],
  ["RESOLVED_BY_DEVICE", "Bound by the firewall's own device-group assignment"],
  ["RULE_NOT_IN_ANY_SNAPSHOT", "The rule is in no stored policy: not attributed"],
  ["AMBIGUOUS", "The rule is in more than one policy and nothing tells which: not attributed"],
  ["RULE_IDENTITY_MISSING", "No rule identity in the row: not attributed"],
  ["ROW_UNREADABLE", "Row could not be read: not attributed"],
];

/** A whole number as the screen writes it; UNKNOWN when the server sent none. */
export const countText = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString("en-US") : "UNKNOWN";

/** `part` of `whole` as a percentage with one decimal; empty when there is nothing to take a share of. */
export function shareText(part: number | null | undefined, whole: number | null | undefined): string {
  if (typeof part !== "number" || typeof whole !== "number" || !Number.isFinite(part) || !Number.isFinite(whole) || whole <= 0 || part < 0) return "";
  if (part === 0) return "0%";
  const percent = (part / whole) * 100;
  if (percent < 0.1) return "under 0.1%";
  if (part < whole && percent > 99.9) return "over 99.9%";
  return `${percent.toFixed(1).replace(/\.0$/, "")}%`;
}

/** `1 flow`, `1,200 flows`: a count with its noun, written with thousands separators. */
export const counted = (n: number | null | undefined, one: string, many = `${one}s`) => `${countText(n)} ${n === 1 ? one : many}`;
