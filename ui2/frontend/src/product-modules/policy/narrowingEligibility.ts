import type { PolicyMetadata, PolicyRule, PolicySection } from "../../auth/adminApi";

/** The same closed lists as the service (`RuleTighteningAnalysis`, `PolicySnapshot`): outside them it always answers that the rule cannot be narrowed. */
const VENDORS = new Set(["CP", "PAN"]);
const ALLOWING = new Set(["Accept", "allow", "permit", "accept"]);
const PAN_NOT_SECURITY = new Set(["Pre NAT rules", "Post NAT rules", "Local NAT rules", "Pre default rules", "Post default rules", "Local default rules"]);
const ADVISORY = new Set(["POLICY_HITS_UNAVAILABLE", "POLICY_DB_INVENTORY_WRITE_FAILED", "VENDOR_NAME_NOT_UNIQUE"]);

/** True when a collection failure means that not every rule of the policy was collected. */
export function rulesIncomplete(failures: readonly { reason: string }[] | undefined): boolean {
  return (failures ?? []).some(failure => !ADVISORY.has(failure.reason));
}

/**
 * Whether the rule detail offers narrowing: a rule of an assessed level (High, Medium or Low), or of an unknown level with an excluded (NOT) source or
 * destination, that the service does not refuse from what the screen already knows.
 */
export function offersNarrowing(level: string, rule: Pick<PolicyRule, "enabled" | "action" | "source" | "destination">, section: Pick<PolicySection, "name" | "source">, metadata: Pick<PolicyMetadata, "vendor">): boolean {
  const excludes = level === "Unknown" && (rule.source.negated || rule.destination.negated);
  return (level === "High" || level === "Medium" || level === "Low" || excludes) && rule.enabled === true && ALLOWING.has(rule.action) && VENDORS.has(metadata.vendor)
    && section.source !== "CP NAT rulebase" && !(metadata.vendor === "PAN" && PAN_NOT_SECURITY.has(section.name));
}
