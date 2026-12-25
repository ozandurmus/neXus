package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The closed catalogue (Reports R1 contract "Scope"): RPT-01, RPT-02, RPT-03 and RPT-05, RPT-17 (V270) and the zone
 * matrix evidence report ZM-01 (V277; ZONE_MATRIX_CONTRACT.md 7.3) and the pre-cutover impact assessment export ACI-01 (ACI segmentation
 * design 4.7; PO decision record 2026-11-14) and the administrator accounts report ADM-01 (V287; PO 2026-11-30,
 * docs/design/ADMIN_ACCOUNTS_REPORT_2026_11_30.md) and the standalone firewall licenses and expirations report LIC-01
 * (PO 2026-12-02; a {@code licenseScope} parameter, stored evidence only) and the Policy Insights cleanup and change proposal
 * report POL-01 (V353; Policy Insights Part R lane R-6, PO 2026-12-07: PDF, CSV and XLSX; one stored proposal, or one queue
 * of one policy) and the access path check export ACC-01 (V429; PO 2026-12-23: one stored access path run; PDF, CSV and XLSX)
 * and the Tufin rule query export EXP-01 (V432; PO 2026-12-23: one stored rule query run; PDF, CSV and XLSX) and source reach
 * across firewalls SRC-01 (V441; PO 2026-12-24: pasted source addresses, stored policies and inventory only; PDF, CSV and XLSX).
 * Nothing else is generatable
 * ({@code report_run.template_id} check). Each template names the read action of every underlying domain it uses
 * (contract "Masking and RBAC": generating a report also requires those reads). Module structure step 2
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4): those reads are also the template's source modules -- the
 * catalogue, preview, generation, history and run detail show a caller only the templates whose reads it holds.
 */
public enum ReportTemplate {
    RPT_01("RPT-01", "Executive weekly summary", "Executive",
            "How is the estate doing this week, how much of it is backed by fresh evidence, and what needs attention?",
            List.of(ActionRegistry.DEVICE_READ, ActionRegistry.DEVICE_BACKUP_READ, ActionRegistry.CP_FAILOVER_READ),
            false),
    RPT_02("RPT-02", "Framework compliance and evidence coverage", "Auditor",
            "How do the firewalls comply with CIS and NIST (then PCI-DSS and Financial Baseline), which controls fail where, "
                    + "and how much has no evidence?",
            List.of(ActionRegistry.COMPLIANCE_READ), true),
    RPT_03("RPT-03", "Backup coverage and anomalies", "Operations",
            "Which backup targets have an archive and how old is it, and which backups grew, are fleet-large or carry "
                    + "firewall logs?",
            List.of(ActionRegistry.DEVICE_BACKUP_READ), false),
    RPT_05("RPT-05", "HA and failover readiness", "Operations",
            "Which HA clusters are ready for failover, which are not and why, and which readiness results are too old to "
                    + "rely on?",
            List.of(ActionRegistry.CP_FAILOVER_READ), false),
    RPT_17("RPT-17", "Lifecycle and licensing", "Auditor",
            "Which licences, subscriptions and support contracts are expired or expiring within 30 or 90 days, which "
                    + "devices match exploited or critical/high advisories, what Live Patch and hotfix levels are stored, "
                    + "and which devices have no lifecycle read?",
            List.of(ActionRegistry.DEVICE_READ), false),
    ZM_01("ZM-01", "Zone matrix segmentation evidence", "Compliance / Auditor",
            "Which firewall rules conflict with the published zone matrix in the period, which policies were evaluated and "
                    + "how current they are, and how many referenced matrix cells compliance has confirmed?",
            List.of(ActionRegistry.ZONE_MATRIX_READ), false),
    ACI_01("ACI-01", "Pre-cutover impact assessment", "Network / Change",
            "What would the target firewall's stored policy decide for the logged flows of one stored cutover assessment, "
                    + "which flows would be dropped or are not decided, which rules are missing, and what does the "
                    + "assessment not cover?",
            List.of(ActionRegistry.CUTOVER_ASSESSMENT_READ), false),
    ADM_01("ADM-01", "Administrator accounts", "Security / Auditor",
            "Which administrator accounts do the stored configurations of the firewalls and management servers list, "
                    + "with which role and authentication source, which devices have no account data and why, and which "
                    + "accounts are known to have no second factor?",
            List.of(ActionRegistry.DEVICE_READ), false),
    LIC_01("LIC-01", "Firewall licenses and expirations", "Operations / Auditor",
            "Which licenses, subscriptions and support contracts of the firewalls are expired, and which expire within 30 "
                    + "or 90 days, per device and vendor, and which devices have no stored license evidence?",
            List.of(ActionRegistry.DEVICE_READ), false),
    POL_01("POL-01", "Policy Insights cleanup and change proposal", "Security / Change Board / Auditor",
            "Which rules does one stored Policy Insights proposal (or one Insights queue of one policy) name, with which "
                    + "finding, evidence grade and chosen option, how current is the stored policy snapshot behind it, and "
                    + "what does the report not cover?",
            List.of(ActionRegistry.POLICY_READ), false),
    ACC_01("ACC-01", "Access path check (Tufin)", "Network / Security / Change",
            "Which of the asked source and destination pairs are blocked, by which firewall and rule, which rules do the other "
                    + "firewalls have, and which answers are missing or unreadable?",
            List.of(ActionRegistry.ACCESS_PATH_REPORT_READ), false),
    EXP_01("EXP-01", "Internet exposure and rule queries (Tufin)", "Network / Security / Change",
            "Which rules are open from the internet or to the internet, which are any to any or match the asked addresses, "
                    + "on which firewalls, and which firewalls were NOT READ and which rules were not evaluated?",
            List.of(ActionRegistry.ACCESS_PATH_REPORT_READ), false),
    SRC_01("SRC-01", "Source reach across firewalls", "Network / Security / Change",
            "Which destinations does the policy at the sources' entry permit them to reach, which firewalls does the traffic "
                    + "cross by the routes, what do their rules decide, and which answers are unknown?",
            List.of(ActionRegistry.POLICY_READ), false);

    private final String id;
    private final String title;
    private final String audience;
    private final String question;
    private final List<String> domainReadActions;
    private final boolean frameworkParameter;

    ReportTemplate(String id, String title, String audience, String question, List<String> domainReadActions,
            boolean frameworkParameter) {
        this.id = id;
        this.title = title;
        this.audience = audience;
        this.question = question;
        this.domainReadActions = List.copyOf(domainReadActions);
        this.frameworkParameter = frameworkParameter;
    }

    public String id() {
        return id;
    }

    public String title() {
        return title;
    }

    public String audience() {
        return audience;
    }

    public String question() {
        return question;
    }

    public List<String> domainReadActions() {
        return domainReadActions;
    }

    public boolean frameworkParameter() {
        return frameworkParameter;
    }

    /**
     * The file formats this template generates; the on-screen JSON preview is not a file. ZM-01 is CSV and PDF only
     * (ZONE_MATRIX_CONTRACT.md 7.3); an XLSX request for it is refused with {@code INVALID_FORMAT}. ACI-01 is CSV
     * only in step 1 (PDF and XLSX are refused with {@code INVALID_FORMAT} and the catalogue does not list them). ADM-01
     * is CSV and PDF (PO 2026-11-30); XLSX is refused with {@code INVALID_FORMAT}.
     */
    public Set<ReportFormat> fileFormats() {
        if (this == ZM_01 || this == ADM_01) return Set.of(ReportFormat.PDF, ReportFormat.CSV);
        if (this == ACI_01) return Set.of(ReportFormat.CSV);
        return Set.of(ReportFormat.PDF, ReportFormat.XLSX, ReportFormat.CSV);
    }

    /** {@link #fileFormats()} in the stable {@link ReportFormat} order, for the catalogue and refusal texts. */
    public List<ReportFormat> fileFormatsOrdered() {
        List<ReportFormat> out = new ArrayList<>();
        for (ReportFormat f : ReportFormat.values()) {
            if (fileFormats().contains(f)) out.add(f);
        }
        return List.copyOf(out);
    }

    /** True for the template that takes the zone matrix parameters (policy, outcome, blocks appendix opt-in). */
    public boolean zoneMatrixParameters() {
        return this == ZM_01;
    }

    /** True for the template that takes the closed {@code licenseScope} parameter (LIC-01). */
    public boolean licenseScopeParameter() {
        return this == LIC_01;
    }

    /** True for the template that takes one stored cutover assessment id and no date range or framework. */
    public boolean assessmentParameter() {
        return this == ACI_01;
    }

    /**
     * True for the template that takes one stored proposal id, or one policy id with a finding queue (POL-01), and no date
     * range or framework.
     */
    public boolean policyProposalParameters() {
        return this == POL_01;
    }

    /**
     * True for the templates that take one stored Tufin run id and no date range or framework: an access check run (ACC-01)
     * or a rule query run (EXP-01).
     */
    public boolean accessRunParameter() {
        return this == ACC_01 || this == EXP_01;
    }

    /** True for the template that takes pasted source addresses and an optional entry policy, and no date range (SRC-01). */
    public boolean sourceReachParameters() {
        return this == SRC_01;
    }

    /** Whose approved labels narrow a report: firewalls for device rows, policies for rule rows, or no label filter at all. */
    public enum LabelTargets { NONE, DEVICE, POLICY }

    /**
     * The label filter of this report (PO 2026-12-23). Only reports whose rows are devices or rules of several policies offer
     * it: not the estate verdict (RPT-01), the cluster list (RPT-05, clusters carry no label), the account list (ADM-01), the
     * one-object exports (ACI-01, POL-01), the stored Tufin runs (ACC-01, EXP-01) or source reach (SRC-01).
     */
    public LabelTargets labelTargets() {
        return switch (this) {
            case RPT_02, RPT_03, RPT_17, LIC_01 -> LabelTargets.DEVICE;
            case ZM_01 -> LabelTargets.POLICY;
            case RPT_01, RPT_05, ACI_01, ADM_01, POL_01, ACC_01, EXP_01, SRC_01 -> LabelTargets.NONE;
        };
    }

    /** Fail-closed lookup by the persisted id; an unknown id is empty, never a default template. */
    public static Optional<ReportTemplate> fromId(String id) {
        for (ReportTemplate t : values()) {
            if (t.id.equals(id)) return Optional.of(t);
        }
        return Optional.empty();
    }
}
