package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The tools module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-tools.golden.txt}.
 */
public final class ToolsRoutes {

    public static final String MODULE = "tools";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // PO decision record 2026-10-15 §6: Packet Analysis. One id segment per route (single wildcard).
            Map.entry("GET /api/v2/packet-analysis/cases", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("POST /api/v2/packet-analysis/cases", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("GET /api/v2/packet-analysis/cases/*", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("DELETE /api/v2/packet-analysis/cases/*", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("POST /api/v2/packet-analysis/cases/*/captures", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("POST /api/v2/packet-analysis/cases/*/analyze", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("POST /api/v2/packet-analysis/cases/*/telemetry", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("PUT /api/v2/packet-analysis/telemetry/*", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("DELETE /api/v2/packet-analysis/telemetry/*", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("GET /api/v2/packet-analysis/cases/*/state", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/flows", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/frames", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/diagnosis", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/charts", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/ladder", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/waterfall", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/timeseries", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/topology/overlay", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/topology/inspect", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/findings", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/events", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/dns", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/field-diff", ActionRegistry.PACKET_ANALYSIS_RAW_VIEW),
            Map.entry("GET /api/v2/packet-analysis/cases/*/export/findings", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/export/download", ActionRegistry.PACKET_ANALYSIS_RAW_VIEW),
            Map.entry("GET /api/v2/packet-analysis/cases/*/export/expert-report", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/sessions/evidence", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/reference/template", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("POST /api/v2/packet-analysis/cases/*/compare", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/cases/*/correlation", ActionRegistry.PACKET_ANALYSIS_READ),
            // Device events (mockup 2026-10-17 screen 4): gated like the case read; the
            // stored-log facts also need system_log_read (checked in the controller, NOT_PERMITTED rows otherwise).
            Map.entry("GET /api/v2/packet-analysis/cases/*/device-events", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("PUT /api/v2/packet-analysis/cases/*/topology", ActionRegistry.PACKET_ANALYSIS_RUN),
            Map.entry("GET /api/v2/packet-analysis/runs/*", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/runs/*/report", ActionRegistry.PACKET_ANALYSIS_READ),
            Map.entry("GET /api/v2/packet-analysis/captures/*/download", ActionRegistry.PACKET_ANALYSIS_RAW_VIEW),
            // Data Sanitizer (DATA_SANITIZER_CONTRACT.md §3.1). One id segment per route (single wildcard).
            Map.entry("POST /api/v2/sanitize", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("GET /api/v2/sanitize/jobs", ActionRegistry.DATA_SANITIZE_INFO),
            Map.entry("GET /api/v2/sanitize/jobs/*", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("GET /api/v2/sanitize/jobs/*/download", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("POST /api/v2/sanitize/revert", ActionRegistry.DATA_SANITIZE_REVERT),
            Map.entry("GET /api/v2/sanitize/reverts/*", ActionRegistry.DATA_SANITIZE_REVERT),
            Map.entry("GET /api/v2/sanitize/reverts/*/download", ActionRegistry.DATA_SANITIZE_REVERT),
            // Reports R1 (REPORTS_R1_CONTRACT.md): catalogue, preview and history read; generate and download.
            Map.entry("GET /api/v2/reports/catalogue", ActionRegistry.REPORT_READ),
            Map.entry("POST /api/v2/reports/preview", ActionRegistry.REPORT_READ),
            Map.entry("GET /api/v2/reports/runs", ActionRegistry.REPORT_READ),
            Map.entry("GET /api/v2/reports/runs/*", ActionRegistry.REPORT_READ),
            Map.entry("POST /api/v2/reports/runs", ActionRegistry.REPORT_GENERATE),
            Map.entry("GET /api/v2/reports/runs/*/download", ActionRegistry.REPORT_GENERATE));

    private ToolsRoutes() {
    }
}
