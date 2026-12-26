package com.securityexpert.nexus.ui2.service.audit;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * The business module a job belongs to (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 2): the shared job
 * routes ({@code /api/v2/jobs*}) show each caller only the job families of its entitled modules.
 *
 * <p>The family comes first from the runtime owner the database already assigns every queued job
 * ({@code ui2_job_module(capability_id)}, V297): policy, backup (recovery), inventory and configuration (inventory),
 * failover, diagnostics, packet analysis and script runner (operations). A job type that function does not know falls
 * back to its name: sanitizer and support-bundle jobs are operations, discovery jobs inventory, zone-matrix, rule-usage
 * and policy jobs policy, backup, snapshot and export jobs recovery. Anything else is {@link #UNCLASSIFIED}, shown only
 * to a caller entitled to every business module (fail closed: an unknown job never reaches a single-module role).</p>
 */
public final class JobFamilies {

    public static final String UNCLASSIFIED = "unclassified";

    /** The family of {@code jobs j} as one SQL expression (no bindings). */
    public static final String SQL = "(case coalesce(ui2_job_module(j.capability_id), '')"
            + " when 'policy' then 'policy'"
            + " when 'backup' then 'recovery'"
            + " when 'inventory' then 'inventory'"
            + " when 'configuration' then 'inventory'"
            + " when 'failover' then 'operations'"
            + " when 'diagnostics' then 'operations'"
            + " when 'packet_analysis' then 'operations'"
            + " when 'script_runner' then 'operations'"
            + " when 'change' then 'operations'"
            + " else case"
            + " when j.job_type like 'data\\_sanitize%' or j.job_type like '%support\\_bundle%' then 'operations'"
            + " when j.job_type like '%discovery%' or j.target_kind = 'discovery_run' then 'inventory'"
            + " when j.job_type like 'zone\\_matrix%' or j.job_type like 'rule\\_usage%' or j.job_type like '%policy%'"
            + " then 'policy'"
            + " when j.job_type like '%backup%' or j.job_type like '%snapshot%' or j.job_type like '%export%' then 'recovery'"
            + " else '" + UNCLASSIFIED + "' end end)";

    private JobFamilies() {
    }

    /**
     * The {@code where} fragment that keeps the families of {@code entitledModules}, or empty when the caller sees every
     * family (entitled to all four business modules). An empty entitlement keeps no row.
     */
    public static Optional<JobLogQueryService.Where> filter(Collection<String> entitledModules, boolean entitledToAll) {
        if (entitledToAll) return Optional.empty();
        if (entitledModules.isEmpty()) return Optional.of(new JobLogQueryService.Where("false", List.of()));
        List<Object> bindings = new ArrayList<>(entitledModules);
        String marks = String.join(", ", java.util.Collections.nCopies(bindings.size(), "?"));
        return Optional.of(new JobLogQueryService.Where(SQL + " in (" + marks + ")", bindings));
    }
}
