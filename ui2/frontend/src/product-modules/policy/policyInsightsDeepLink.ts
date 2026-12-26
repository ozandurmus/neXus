import type { PolicyInsight } from "../../auth/adminApi";
import { LABEL_PARAM } from "../../shared-domain/labelModel";
import { urlParam } from "../../ui-kit/locationStore";
import { ACTION_QUEUE_ORDER, ruleKeyOf, type ActionQueueSlug, type InsightsViewSlug } from "./policyInsightActions";

/** Labels of the deep links into Policy Insights (design 2026-11-24 section 8): the only words this change adds. */
export const OPEN_IN_INSIGHTS = "Open in Insights";
export const INSIGHTS_FOR_THIS_RULE = "Insights for this rule";
export const NO_INSIGHTS_FOR_RULE = "No insights for this rule in this snapshot";

/** `?queue=` -> a view; an unknown, empty or repeated-garbage value is ignored (the normal "all" view), never an error. */
export function parseInsightsQueue(value: string | null | undefined): InsightsViewSlug {
  if (typeof value !== "string") return "all";
  const slug = value.trim();
  if (slug === "proposals" || slug === "risky") return slug;
  return (ACTION_QUEUE_ORDER as readonly string[]).includes(slug) ? (slug as ActionQueueSlug) : "all";
}

/** The Insights queue that holds a finding class of the old hygiene vocabulary (a rule's detail links to it); an unknown class opens all insights. */
export function insightsQueueForFinding(findingClass: string): InsightsViewSlug {
  switch (findingClass) {
    case "shadowed": case "conflict": return "shadowed";
    case "unused": return "unused";
    case "expired": return "expired";
    case "disabled": return "disabled";
    case "broad": return "broad";
    default: return "all";
  }
}

/** `?insightShow=`: the one narrowed list a link can ask for besides the queue, its not-evaluable rows; anything else is ignored. */
export type InsightsShow = "" | "not_evaluable";
export function parseInsightsShow(value: string | null | undefined): InsightsShow {
  return typeof value === "string" && value.trim() === "not_evaluable" ? "not_evaluable" : "";
}

/** The sub-filter of a queue that lists its not-evaluable rows. */
export function notEvaluableSubFilter(queue: ActionQueueSlug): string {
  return queue === "expired" ? "schedule_unknown" : queue === "unused" ? "hits_missing" : "not_evaluable";
}

/** The Broad scope queue's rule action filter; `?broadAction=` carries it, anything unknown is "all". */
export type BroadActionFilter = "all" | "allow" | "deny" | "other";
export const BROAD_ACTION_FILTERS: readonly { readonly id: BroadActionFilter; readonly label: string }[] = [
  { id: "all", label: "All" }, { id: "allow", label: "Allow" }, { id: "deny", label: "Deny" }, { id: "other", label: "Other" },
];
export function parseBroadAction(value: string | null | undefined): BroadActionFilter {
  const word = typeof value === "string" ? value.trim() : "";
  return BROAD_ACTION_FILTERS.find(f => f.id === word)?.id ?? "all";
}

/** The class the server gave the row's rule; a row without one is Other, never Allow or Deny. */
export function broadActionOf(insight: PolicyInsight): Exclude<BroadActionFilter, "all"> {
  return insight.actionClass === "ALLOW" ? "allow" : insight.actionClass === "DENY" ? "deny" : "other";
}

/** `?insightRule=` -> an opaque rule key, or "" when absent or blank. Never normalised (identifiers are opaque). */
export function parseInsightRuleKey(value: string | null | undefined): string {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : "";
}

/** The address of the Findings tab of one policy (the `tab=insights` form, which the screen reads as Findings): a queue of the package, or one rule of it. A chosen label filter stays in it. */
export function insightsLink(policyId: string, target: { readonly queue?: ActionQueueSlug; readonly ruleKey?: string; readonly show?: InsightsShow }): string {
  const parts = ["screen=policy", "tab=insights", `policy_id=${encodeURIComponent(policyId)}`];
  if (target.queue) { parts.push(`queue=${encodeURIComponent(target.queue)}`); if (target.show) parts.push(`insightShow=${target.show}`); }
  else if (target.ruleKey) parts.push(`insightRule=${encodeURIComponent(target.ruleKey)}`);
  const labels = urlParam(LABEL_PARAM);
  if (labels) parts.push(`${LABEL_PARAM}=${encodeURIComponent(labels)}`);
  return `?${parts.join("&")}`;
}

/** True when the insight is about the rule: its key, or any rule it names, equals the key exactly. */
export function insightIsAboutRule(insight: PolicyInsight, ruleKey: string): boolean {
  if (ruleKey === "") return true;
  return ruleKeyOf(insight) === ruleKey || insight.rules.some(rule => rule.ruleId === ruleKey);
}

/** The loaded insight rows narrowed to one rule; an empty key leaves them as they are. */
export function filterInsightsByRule<T extends PolicyInsight>(insights: readonly T[], ruleKey: string): T[] {
  return ruleKey === "" ? [...insights] : insights.filter(insight => insightIsAboutRule(insight, ruleKey));
}

/** The sentence under an empty rule filter: it says whether the snapshot is complete and never calls the rule healthy. */
export function ruleFilterEmptyWords(complete: boolean | undefined): string {
  const snapshot = complete === true ? "The snapshot is complete."
    : complete === false ? "The snapshot is incomplete, so some checks could not be decided for this rule."
      : "Whether the snapshot is complete is UNKNOWN.";
  return `${NO_INSIGHTS_FOR_RULE}. ${snapshot} This is not a statement that the rule is healthy.`;
}

export interface FleetCountCell { readonly href: string | null; readonly text: string; readonly reason?: string }

/**
 * One count of the fleet hygiene table: a link to the queue of the package when the count is a known number above zero and the
 * container is exactly one package; plain text otherwise (a zero has no rules to open; an unknown count keeps its reason, never a
 * zero and never a link).
 */
export function fleetCountCell(count: number | undefined, queue: ActionQueueSlug, policyId: string | null): FleetCountCell {
  if (typeof count !== "number" || !Number.isFinite(count) || count < 0) return { href: null, text: "UNKNOWN", reason: "Not evaluated: the stored evidence gives no count for this class." };
  if (count === 0) return { href: null, text: "0" };
  if (!policyId) return { href: null, text: String(count), reason: "This container holds several packages; open one to see its queue." };
  return { href: insightsLink(policyId, { queue }), text: String(count) };
}
