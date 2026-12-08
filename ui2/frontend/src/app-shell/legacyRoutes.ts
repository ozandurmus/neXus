/**
 * Old addresses keep working (UI review 2026-11-05, C2/C3/C4/B6). The information architecture moved screens and tabs
 * (Path and Policy > Lookup became Trace; the Change feed and Policy > Changes met on one Changes screen; Diagnostics moved
 * under Tools; Operations > Scheduled jobs and Platform status became Administration pages; Offline analysis became Rule object usage under Policy and changes; Administration's fourteen pages became four groups; Job Logs became Operations >
 * Jobs), and a bookmark, an audit link or a deep link in an e-mail written before that must land on the new home with its
 * own parameters kept. This is the one place that knows the old shapes: a pure function from a query string to the query
 * string of the new home, or `null` when the address is already current.
 */

export const ADMIN_GROUP_SLUGS = ["registry", "access", "scheduled-jobs", "platform", "platform-status", "audit", "product"] as const;
export type AdminGroupSlug = (typeof ADMIN_GROUP_SLUGS)[number];

export const LEGACY_ADMIN_TABS: Readonly<Record<string, { readonly group: AdminGroupSlug; readonly section: string }>> = {
  "device-management": { group: "registry", section: "device-management" },
  "inventory-exclusions": { group: "registry", section: "inventory-exclusions" },
  credentials: { group: "registry", section: "credentials" },
  "ssh-trust": { group: "registry", section: "ssh-trust" },
  "local-identities": { group: "access", section: "local-identities" },
  sessions: { group: "access", section: "sessions" },
  "roles-permissions": { group: "access", section: "roles-permissions" },
  "ldap-settings": { group: "access", section: "ldap-settings" },
  notifications: { group: "platform", section: "notifications" },
  "system-logs": { group: "platform", section: "system-logs" },
  "delivery-plan": { group: "product", section: "delivery-plan" },
  "audit-logs": { group: "audit", section: "audit-logs" },
};

const RULE_USAGE_LEGACY_MODE = "policy";

/** The new query string (no leading `?`) for an old address, or `null` when `search` needs no rewrite. */
export function rewriteLegacyRoute(search: string): string | null {
  const params = new URLSearchParams(search);
  const before = params.toString();
  const key = params.get("preview") ? "preview" : "screen";
  const screen = params.get(key);
  const tab = params.get("tab");

  if (screen === "path_analysis") {
    params.set(key, "trace");
    if (!params.get("mode")) params.set("mode", "path");
  } else if (screen === "offline_analysis") {
    params.set(key, "rule_usage");
    if (!params.get("mode")) params.set("mode", RULE_USAGE_LEGACY_MODE);
  } else if (screen === "policy" && key === "screen") {
    if (tab === "lookup") {
      params.set("screen", "trace");
      params.set("mode", "lookup");
      params.delete("tab");
    } else if (tab === "offline" || tab === "offline-analysis") {
      params.set("screen", "rule_usage");
      params.delete("tab");
      if (!params.get("mode")) params.set("mode", RULE_USAGE_LEGACY_MODE);
    } else if (tab === "installation") {
      params.set("tab", "rules");
    }
  } else if (screen === "operations" && key === "screen") {
    if (tab === "changes") {
      params.set("screen", "changes");
      params.set("view", "feed");
      params.delete("tab");
    } else if (tab === "diagnostics") {
      params.set("screen", "diagnostics");
      params.delete("tab");
    } else if (tab === "platform-status" || (tab === "health" && params.get("focus") === "platform")) {
      params.set("screen", "administration");
      params.set("tab", "platform-status");
      params.delete("focus");
    } else if (tab === "schedules") {
      params.set("screen", "administration");
      params.set("tab", "scheduled-jobs");
    }
  } else if (screen === "administration" && key === "screen") {
    if (tab === "job-logs" || (!tab && params.get("job"))) {
      params.set("screen", "operations");
      params.set("tab", "jobs");
    } else if (tab === "system" || (tab === "platform" && params.get("section") === "system")) {
      params.set("tab", "platform-status");
      params.delete("section");
    } else if (tab === "platform" && params.get("section") === "scheduled-jobs") {
      params.set("tab", "scheduled-jobs");
      params.delete("section");
    } else if (tab && LEGACY_ADMIN_TABS[tab]) {
      const home = LEGACY_ADMIN_TABS[tab];
      params.set("tab", home.group);
      params.set("section", home.section);
    }
  }
  const after = params.toString();
  return after === before ? null : after;
}

export const lookupInPolicyHref = (policyId: string) => `?screen=trace&mode=lookup&policy_id=${encodeURIComponent(policyId)}`;

export type ChangesView = "feed" | "policy";
export const changesHref = (view: ChangesView) => `?screen=changes&view=${view}`;
