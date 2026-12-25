package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleService;

/**
 * What the R1 report builders read: stored evidence only (contract "Data sources": the neXus database and the existing
 * artefact store, no device command, no new collection). Unit tests supply synthetic implementations.
 */
public interface ReportData {

    /** One failover unit's latest stored readiness (a plain cluster, a VSX chassis or one of its virtual systems). */
    record HaUnit(String clusterRef, String vendor, String vsId, boolean vsxChassis, String outcome, Instant observedAt,
            String failedCheck, String stopCode) {
        public boolean base() {
            return vsId == null;
        }
    }

    List<DeviceSummaryRecord> devices();

    /** The label filter this build is narrowed by, or null: a builder whose rows are not devices narrows by it itself. */
    default com.securityexpert.nexus.ui2.service.policy.PolicyLabelFilter.Chosen labelScope() {
        return null;
    }

    List<ComplianceRow> complianceEvaluations();

    Map<String, Instant> newestInventory();

    Map<String, Instant> newestConfiguration();

    List<BackupRow> latestBackups(Instant from, Instant to);

    List<DeviationRow> sizeDeviations(Instant from, Instant to);

    /** Failover units as the Operations screen lists them, read under the requesting actor's own reader check. */
    List<HaUnit> haUnits(String actor);

    /** Stored lifecycle, licensing, Live Patch and advisory snapshot as the Lifecycle screen computes it (RPT-17). */
    default LifecycleService.FleetSnapshot lifecycleSnapshot(LocalDate today, Instant now) {
        return LifecycleService.FleetSnapshot.EMPTY;
    }

    /**
     * The stored zone matrix read models for ZM-01. Without a zone matrix source the build fails closed: an absent
     * source is never printed as "no findings".
     */
    default ZoneMatrixEvidenceReportBuilder.Source zoneMatrixEvidence() {
        throw new IllegalStateException("Zone matrix evidence is unavailable; the evidence report cannot be built");
    }

    /**
     * Every stored administrator account (ADM-01, V287). Without a source the build fails closed: an absent source is never
     * printed as "no accounts".
     */
    default List<StoredAdminAccount> adminAccounts() {
        throw new IllegalStateException("Administrator accounts are unavailable; the accounts report cannot be built");
    }

    /**
     * The stored cutover assessments for ACI-01. Without a source the build fails closed: an absent source is never
     * printed as "no flows".
     */
    default CutoverImpactReportBuilder.Source cutoverImpact() {
        throw new IllegalStateException("Cutover assessments are unavailable; the assessment report cannot be built");
    }

    /**
     * The stored policy proposals and policy snapshot analyses for POL-01. Without a source the build fails closed: an
     * absent source is never printed as "no findings".
     */
    default PolicyProposalReportBuilder.Source policyProposals() {
        throw new IllegalStateException("Policy proposals are unavailable; the proposal report cannot be built");
    }

    /**
     * The stored access path runs for ACC-01. Without a source the build fails closed: an absent source is never printed as
     * "no pairs".
     */
    default AccessPathReportBuilder.Source accessPath() {
        throw new IllegalStateException("The access path report is unavailable; the export cannot be built");
    }

    /**
     * The stored Tufin rule query runs for EXP-01. Without a source the build fails closed: an absent source is never
     * printed as "no rules".
     */
    default ExposureReportBuilder.Source ruleQueries() {
        throw new IllegalStateException("The rule queries are unavailable; the export cannot be built");
    }

    /**
     * The stored policies and inventory for SRC-01. Without a source the build fails closed: an absent source is never
     * printed as "no destinations".
     */
    default SourceReachReportBuilder.Source sourceReach() {
        throw new IllegalStateException("Stored policies or inventory are unavailable; the source reach report cannot be built");
    }
}
