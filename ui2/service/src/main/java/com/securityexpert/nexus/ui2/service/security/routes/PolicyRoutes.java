package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The policy module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-policy.golden.txt}.
 */
public final class PolicyRoutes {

    public static final String MODULE = "policy";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Zone matrix, delivery step 1 (ZONE_MATRIX_CONTRACT.md section 3.4, FROZEN 2026-11-13). The blocks view
            // (?blocks=1) and the lookup are checked again in the controller against zone_matrix_zones_read.
            Map.entry("GET /api/v2/zone-matrix/versions", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("GET /api/v2/zone-matrix/versions/*", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("GET /api/v2/zone-matrix/draft", ActionRegistry.ZONE_MATRIX_READ),
            // PO 2026-12-23: the preview of zones proposed from the stored IPAM networks; the unmasked answer carries blocks
            // and is checked again in the controller against zone_matrix_zones_read.
            Map.entry("GET /api/v2/zone-matrix/ipam-proposal", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("POST /api/v2/zone-matrix/lookup", ActionRegistry.ZONE_MATRIX_ZONES_READ),
            Map.entry("POST /api/v2/zone-matrix/draft/zones", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("PUT /api/v2/zone-matrix/draft/zones/*", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/zones/*/delete", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/discard", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/publish", ActionRegistry.ZONE_MATRIX_PUBLISH),
            // Zone matrix, delivery step 2 (sections 3.4, 4 and 6.1): the matrix, the template and reference confirmation.
            Map.entry("GET /api/v2/zone-matrix/template", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("POST /api/v2/zone-matrix/draft/cells", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/cells/clear", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/default", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/service-sets", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/service-sets/delete", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/template-import", ActionRegistry.ZONE_MATRIX_EDIT),
            Map.entry("POST /api/v2/zone-matrix/draft/cells/confirm-reference", ActionRegistry.ZONE_MATRIX_REFERENCE_CONFIRM),
            // Zone matrix, delivery step 3 (sections 3.4, 5 and 10.1): stored-policy catalogue and on-demand evaluation.
            Map.entry("GET /api/v2/zone-matrix/policies", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("POST /api/v2/zone-matrix/evaluate", ActionRegistry.ZONE_MATRIX_EVALUATE),
            // Zone matrix, delivery step 4b-2 (section 5.1): the on-demand durable run, same action as the evaluation.
            Map.entry("POST /api/v2/zone-matrix/runs", ActionRegistry.ZONE_MATRIX_EVALUATE),
            // Zone matrix, delivery step 4b-2b (sections 7.1 and 7.2): the read-only stored summary; names masked in the controller.
            Map.entry("GET /api/v2/zone-matrix/summary", ActionRegistry.ZONE_MATRIX_READ),
            // Zone matrix snapshot staleness threshold setting (section 5.9, 6.2 item 9, Amendment 2026-11-23; PO 2026-12-02):
            // read like the summary; the write is the editors' action and is checked again in the controller for security_admin.
            Map.entry("GET /api/v2/zone-matrix/settings", ActionRegistry.ZONE_MATRIX_READ),
            Map.entry("PUT /api/v2/zone-matrix/settings", ActionRegistry.ZONE_MATRIX_EDIT),
            // Zone matrix, delivery step 4b-2 (sections 3.4, 7.1 and 8.1): the audited witness read of one stored finding;
            // replay_viewer is refused in the controller too, whatever other role it holds.
            Map.entry("GET /api/v2/zone-matrix/findings/*/witness", ActionRegistry.ZONE_MATRIX_ZONES_READ),
            // PO record 2026-11-03 D-8 (path analysis A3): topology read, overrides, rebuild.
            Map.entry("GET /api/v2/topology", ActionRegistry.TOPOLOGY_READ),
            Map.entry("GET /api/v2/topology/exits", ActionRegistry.TOPOLOGY_READ),
            Map.entry("GET /api/v2/topology/map", ActionRegistry.TOPOLOGY_READ),
            Map.entry("GET /api/v2/topology/map/nodes/*/routes", ActionRegistry.TOPOLOGY_READ),
            Map.entry("GET /api/v2/topology/overrides", ActionRegistry.TOPOLOGY_READ),
            Map.entry("POST /api/v2/topology/overrides", ActionRegistry.TOPOLOGY_OVERRIDE_WRITE),
            Map.entry("POST /api/v2/topology/overrides/*/revoke", ActionRegistry.TOPOLOGY_OVERRIDE_WRITE),
            Map.entry("POST /api/v2/topology/rebuild", ActionRegistry.TOPOLOGY_REBUILD),
            // PO record 2026-11-03 D-2/D-3/D-8 (path analysis A5a): the read-only path query.
            Map.entry("POST /api/v2/path-analysis/query", ActionRegistry.PATH_ANALYSIS_READ),
            // A6: validation of a just-computed path against the vendors' own read-only matchers.
            Map.entry("POST /api/v2/path-analysis/validate", ActionRegistry.PATH_ANALYSIS_VALIDATE),
            Map.entry("GET /api/v2/path-analysis/validate/*", ActionRegistry.PATH_ANALYSIS_VALIDATE),
            Map.entry("GET /api/v2/policy/sources", ActionRegistry.POLICY_READ),
            // Policy schedules: the expiring horizon setting (V360); the read is the policy read right, the write security_admin only.
            Map.entry("GET /api/v2/policy/schedule-settings", ActionRegistry.POLICY_READ),
            Map.entry("PUT /api/v2/policy/schedule-settings", ActionRegistry.POLICY_SCHEDULE_SETTINGS_WRITE),
            Map.entry("GET /api/v2/policy/domains/*/objects", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/objects.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/object-usage", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/objects/duplicates", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/installation", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/unused", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/gateways", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/domains/*/hits", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/policies/*/offline-analyses", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/rule-tightening", ActionRegistry.POLICY_OFFLINE_WRITE),
            // Starts a cleanup run from an uploaded log; the controller also needs policy_offline_write.
            Map.entry("POST /api/v2/policy/policies/*/rule-tightening/cleanup-run", ActionRegistry.POLICY_PROPOSAL_WRITE),
            // What writing narrower rules would do; read-only, the answer is not stored.
            Map.entry("POST /api/v2/policy/policies/*/rule-tightening/write-preview", ActionRegistry.POLICY_OFFLINE_WRITE),
            // The job made from that preview: the same upload permission, and the controller also asks for the rule
            // change job permission (security_admin holds both). Nothing is sent to a manager.
            Map.entry("POST /api/v2/policy/policies/*/rule-tightening/write-job", ActionRegistry.POLICY_OFFLINE_WRITE),
            // What writing the merged rule of one I5 insight would do; read-only, with the permission of the write preview.
            Map.entry("POST /api/v2/policy/policies/*/merge-preview", ActionRegistry.POLICY_OFFLINE_WRITE),
            // "Ask Splunk for this rule" (PO 2026-12-27): the upload's own action; the controller refuses aiview again.
            Map.entry("GET /api/v2/policy/policies/*/splunk-log", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/splunk-log", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/splunk-log/cancel", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("GET /api/v2/policy/policies/*/splunk-log.csv", ActionRegistry.POLICY_OFFLINE_WRITE),
            // The traffic of one rule since its last install (RULE_ACTIVITY_CHECKER_2026_12_30): asked like the above.
            Map.entry("GET /api/v2/policy/policies/*/rule-activity", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/rule-activity", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/rule-activity/cancel", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("GET /api/v2/policy/policies/*/rule-activity.csv", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/offline-analyses", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("GET /api/v2/policy/offline-analyses", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/offline-analyses", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/offline-analyses/*", ActionRegistry.POLICY_READ),
            Map.entry("DELETE /api/v2/policy/offline-analyses/*", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/lookup", ActionRegistry.POLICY_READ),
            // PO 2026-12-24: source reach, a read-only computation over stored policies and inventory (masked for the replay viewer).
            Map.entry("POST /api/v2/policy/source-reach", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/cutover/segments", ActionRegistry.CUTOVER_ASSESSMENT_READ),
            Map.entry("POST /api/v2/cutover/segments", ActionRegistry.CUTOVER_ASSESSMENT_WRITE),
            Map.entry("GET /api/v2/cutover/segments/*", ActionRegistry.CUTOVER_ASSESSMENT_READ),
            Map.entry("PUT /api/v2/cutover/segments/*", ActionRegistry.CUTOVER_ASSESSMENT_WRITE),
            Map.entry("DELETE /api/v2/cutover/segments/*", ActionRegistry.CUTOVER_ASSESSMENT_WRITE),
            Map.entry("POST /api/v2/cutover/segments/*/assessments", ActionRegistry.CUTOVER_ASSESSMENT_WRITE),
            Map.entry("GET /api/v2/cutover/assessments/*", ActionRegistry.CUTOVER_ASSESSMENT_READ),
            Map.entry("GET /api/v2/cutover/assessments/*/flows", ActionRegistry.CUTOVER_ASSESSMENT_READ),
            Map.entry("DELETE /api/v2/cutover/assessments/*", ActionRegistry.CUTOVER_ASSESSMENT_WRITE),
            Map.entry("GET /api/v2/cutover/settings", ActionRegistry.CUTOVER_ASSESSMENT_READ),
            Map.entry("PUT /api/v2/cutover/settings", ActionRegistry.CUTOVER_SETTINGS_WRITE),
            Map.entry("GET /api/v2/policy/hygiene-summary", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/ha-pairs", ActionRegistry.POLICY_READ),
            // Rule comments searched over every stored policy; the controller refuses aiview.
            Map.entry("GET /api/v2/policy/rule-activity", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/local-gateways/coverage", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/hygiene", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/hygiene.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/insights", ActionRegistry.POLICY_READ),
            // Policy Insights S4: the stored insight counts of one package (count storage contract section 10, ratified Q13/Q14).
            Map.entry("GET /api/v2/policy/policies/*/insight-counts", ActionRegistry.POLICY_READ),
            // Policy Insights S5: the fleet overview of stored insight counts per package (count storage contract section 10, ratified Q9/Q10/Q14).
            Map.entry("GET /api/v2/policy/insight-fleet", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/insights.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/risky-rules", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/risky-rules.csv", ActionRegistry.POLICY_READ),
            // Reports: monthly risky rules (the stored month tables), the same read right as one policy's risky rules.
            Map.entry("GET /api/v2/policy/risky-months", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/risky-months/rules", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/risky-months.xlsx", ActionRegistry.POLICY_READ),
            // Reports > Rule cleanup (2027-01-01): disabled and deleted rules of a period, read-only.
            Map.entry("GET /api/v2/policy/rule-cleanup", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/rule-cleanup/rules", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/rule-cleanup.xlsx", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-decisions", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-decisions.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/insight", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/proposal", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/policies/*/proposals/preview", ActionRegistry.POLICY_READ),
            // Policy Insights cleanup step 5 (Flow 10, Q32): the read-only pre-change what-if check of a planned rule; reads the stored snapshot, writes nothing.
            Map.entry("POST /api/v2/policy/policies/*/what-if", ActionRegistry.POLICY_READ),
            // Policy Insights cleanup step 6 (Flow 12, Q33): read-only rule-ordering recommendations; reads the stored snapshot, writes nothing.
            Map.entry("GET /api/v2/policy/policies/*/rule-ordering", ActionRegistry.POLICY_READ),
            // Policy Insights Part R lane R-4 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4): the durable proposal
            // records and their approval ledger. A gate route carries one wildcard, so the policy id appears only on the list, the
            // create and the one-click Propose & Approve; every step of one proposal is addressed by its proposal id alone. The
            // controller re-checks the roles, so the root identity and the aiview persona are refused there too.
            // Cleanup runs (cleanup step 7): reads are policy_read; a stage approval is the proposal approval.
            Map.entry("GET /api/v2/policy/policies/*/cleanup-runs", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/policies/*/cleanup-runs", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("GET /api/v2/policy/cleanup-runs/*", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/cleanup-runs/*/approve-stage", ActionRegistry.POLICY_PROPOSAL_APPROVE),
            Map.entry("POST /api/v2/policy/cleanup-runs/*/reports", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/cleanup-runs/*/vendor-script", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/cleanup-runs/*/close", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("GET /api/v2/policy/policies/*/proposals", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/policies/*/proposals", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/proposals/propose-and-approve", ActionRegistry.POLICY_PROPOSAL_APPROVE),
            Map.entry("GET /api/v2/policy/proposals/*", ActionRegistry.POLICY_READ),
            Map.entry("PUT /api/v2/policy/proposals/*", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/proposals/*/submit", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/proposals/*/withdraw", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/proposals/*/clone", ActionRegistry.POLICY_PROPOSAL_WRITE),
            Map.entry("POST /api/v2/policy/proposals/*/approve", ActionRegistry.POLICY_PROPOSAL_APPROVE),
            Map.entry("POST /api/v2/policy/proposals/*/reject", ActionRegistry.POLICY_PROPOSAL_APPROVE),
            // Rule object usage ledger step L6 (amendment 6.4, 6.8): the rule-day coverage words of one rule; read-only, the existing action.
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-coverage", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger/rules", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger/rule-detail", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger/readiness", ActionRegistry.POLICY_READ),
            // Rule object usage ledger, day intake (RULE_OBJECT_USAGE_LEDGER_AMENDMENT section 6, step L5): one day upload, the summary read,
            // the gateway day calendar (section 13) and the gateway alias table (writes are security_admin only, checked again in the controller).
            Map.entry("POST /api/v2/policy/policies/*/rule-usage-ledger/uploads", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/rule-usage-ledger/uploads/remove", ActionRegistry.POLICY_OFFLINE_WRITE),
        Map.entry("POST /api/v2/policy/policies/*/rule-usage-ledger/value-sets/remove", ActionRegistry.POLICY_OFFLINE_WRITE),
            // The ledger's upload limits (rows and decompressed bytes per file; PO 2026-12-02 "configurable, not constant"): a literal
            // global path, never a policy wildcard. The read is the summary's right; the write is the ledger's upload role set and the
            // controller checks security_admin again (the way a gateway alias is confirmed).
            Map.entry("GET /api/v2/policy/rule-usage-ledger-settings", ActionRegistry.POLICY_READ),
            Map.entry("PUT /api/v2/policy/rule-usage-ledger-settings", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger/calendar", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rule-usage-ledger/gateway-aliases", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/policies/*/rule-usage-ledger/gateway-aliases", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("POST /api/v2/policy/policies/*/rule-usage-ledger/gateway-aliases/remove", ActionRegistry.POLICY_OFFLINE_WRITE),
            Map.entry("GET /api/v2/policy/policies/*/rules", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rules.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/rules.xlsx", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/export.zip", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/changes", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/changes.csv", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/changes/actor-candidates", ActionRegistry.POLICY_READ),
            // Policy Change Investigation (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 4.1, FROZEN): own actions,
            // never policy_read; the controller refuses aiview on the CSV and the candidates again and writes the access row.
            Map.entry("GET /api/v2/policy/change-investigation", ActionRegistry.POLICY_CHANGE_INVESTIGATION_READ),
            Map.entry("GET /api/v2/policy/change-investigation.csv", ActionRegistry.POLICY_CHANGE_INVESTIGATION_EXPORT),
            Map.entry("GET /api/v2/policy/change-investigation/actor-candidates", ActionRegistry.POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES),
            // Operations > Change feed: gated like Policy > Changes; the stored-log sources also need system_log_read (checked in the controller).
            Map.entry("GET /api/v2/changes/feed", ActionRegistry.POLICY_READ),
            // The stale-read window of the coverage block: read like the feed, written by security_admin only.
            Map.entry("GET /api/v2/changes/settings", ActionRegistry.POLICY_READ),
            Map.entry("PUT /api/v2/changes/settings", ActionRegistry.CHANGE_FEED_SETTINGS_WRITE),
            // Operations > Policy installation, Phase 1 (OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md): GET-only monitoring.
            Map.entry("GET /api/v2/operations/policy-install/status", ActionRegistry.POLICY_INSTALL_READ),
            Map.entry("GET /api/v2/policy/tree", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/collections/*", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/policy/sources/*/collect", ActionRegistry.POLICY_COLLECT),
            Map.entry("GET /api/v2/policy/devices", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/devices/*", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/policies/*/history", ActionRegistry.POLICY_READ),
            Map.entry("GET /api/v2/policy/objects/*", ActionRegistry.POLICY_READ));

    private PolicyRoutes() {
    }
}
