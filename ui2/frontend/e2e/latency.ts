import exceptions from "./latency-allowlist.json" with { type: "json" };

export type LatencyException = { path: string; reason: string; expires: string; budgetMs: number };
// Only these literal templates may reach reports. Unknown routes are withheld,
// including queries, opaque IDs and arbitrary path segments.
const templates = [
  "/api/v2/diagnostics/targets", "/api/v2/diagnostics/ports", "/api/v2/diagnostics/history",
  "/api/v2/diagnostics/preview", "/api/v2/diagnostics/{id}",
  "/api/v2/jobs", "/api/v2/jobs/stats", "/api/v2/jobs/facets", "/api/v2/jobs/export.csv", "/api/v2/jobs/{id}", "/api/v2/jobs/{id}/events",
  "/api/v2/search", "/api/v2/backups/policies", "/api/v2/backups/deviations",
  "/api/v2/overview", "/api/v2/compliance/controls/{id}", "/api/v2/config/notifications",
  "/api/v2/system/pods", "/api/v2/system/storage",
  // Overview attention list reads (2026-11-13): named so a slow read is reported by its route, not as {unmapped}.
  "/api/v2/changes/feed", "/api/v2/lifecycle",
  // The Network map (nightly 2026-12-27: a slow first read was reported as {unmapped}).
  "/api/v2/topology/map",
  // Every other /api read the screens of the route walk make on first view (nightly 2026-12-23: two slow reads were
  // reported as {unmapped}). Literal patterns only: an identifier position is always {id}.
  "/api/v2/targets/summary", "/api/v2/overview/attention-settings", "/api/v2/zone-matrix/summary", "/api/v2/job-window",
  "/api/v2/cp-failover/incidents", "/api/v2/scripts", "/api/v2/event-trigger/status",
  "/api/v2/log-findings/chips", "/api/v2/log-findings/pipeline",
  "/api/v2/reports/catalogue", "/api/v2/reports/runs", "/api/v2/reports/settings",
  "/api/v2/config/scheduled-jobs", "/api/v2/compliance/firewalls", "/api/v2/changes/settings",
  "/api/v2/backups/store-quotas", "/api/v2/backups/deviations/settings", "/api/v2/labels/assignments",
  "/api/v2/policy/sources", "/api/v2/policy/devices", "/api/v2/policy/hygiene-summary", "/api/v2/policy/schedule-settings",
  "/api/v2/policy/policies/{id}", "/api/v2/policy/policies/{id}/rules", "/api/v2/policy/policies/{id}/rule-usage-ledger/rules",
  ...["cp-failover", "pan-failover"].flatMap(vendor => [
    `/api/v2/${vendor}/summary`, `/api/v2/${vendor}/units`, `/api/v2/${vendor}/runs`,
    `/api/v2/${vendor}/runs/{id}`, `/api/v2/${vendor}/approvals`,
  ]),
];
export function pathTemplate(url: string): string {
  const path = new URL(url).pathname;
  return templates.find(t => new RegExp(`^${t.replaceAll(".", "\\.").replaceAll("{id}", "[^/]+")}$`).test(path)) ?? "/api/{unmapped}";
}
export function validateAllowlist(entries: readonly LatencyException[], today = new Date().toISOString().slice(0, 10)) {
  const seen = new Set<string>();
  for (const entry of entries) {
    if (!templates.includes(entry.path) || seen.has(entry.path) || !entry.reason.trim()
      || !/^\d{4}-\d{2}-\d{2}$/.test(entry.expires) || !Number.isFinite(Date.parse(entry.expires))
      || new Date(entry.expires).toISOString().slice(0, 10) !== entry.expires || entry.expires < today
      || !Number.isFinite(entry.budgetMs) || entry.budgetMs <= 3000) {
      throw new Error("Invalid or expired API latency exception (values withheld)");
    }
    seen.add(entry.path);
  }
}
export function latencyViolation(url: string, elapsedMs: number, entries: readonly LatencyException[] = exceptions): string | null {
  const path = pathTemplate(url);
  const budget = entries.find(e => e.path === path)?.budgetMs ?? 3000;
  return elapsedMs > budget ? `API latency budget exceeded: ${path} (${Math.round(elapsedMs)} ms > ${budget} ms)` : null;
}
export function fullMode(): boolean {
  const mode = process.env.NEXUS_E2E_MODE ?? "quick";
  if (mode !== "quick" && mode !== "full") throw new Error("NEXUS_E2E_MODE must be quick or full");
  if (mode === "full") validateAllowlist(exceptions);
  return mode === "full";
}
