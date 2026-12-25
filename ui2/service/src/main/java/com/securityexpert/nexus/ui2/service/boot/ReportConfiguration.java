package com.securityexpert.nexus.ui2.service.boot;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Logger;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportRunStore;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.failover.CpFailoverService;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleService;
import com.securityexpert.nexus.ui2.service.privacy.ReportProjectionMasker;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.CutoverPathTargets;
import com.securityexpert.nexus.ui2.service.policy.CutoverAssessmentService;
import com.securityexpert.nexus.ui2.service.policy.CutoverFlowRetention;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.report.CutoverImpactReportBuilder;
import com.securityexpert.nexus.ui2.service.accesspath.AccessPathService;
import com.securityexpert.nexus.ui2.service.accesspath.TufinRuleQueryService;
import com.securityexpert.nexus.ui2.service.report.AccessPathReportBuilder;
import com.securityexpert.nexus.ui2.service.report.ExposureReportBuilder;
import com.securityexpert.nexus.ui2.service.report.JooqReportData;
import com.securityexpert.nexus.ui2.service.report.PolicyProposalReportBuilder;
import com.securityexpert.nexus.ui2.service.report.ReportAccess;
import com.securityexpert.nexus.ui2.service.report.ReportDocumentMasker;
import com.securityexpert.nexus.ui2.service.report.ReportExecutor;
import com.securityexpert.nexus.ui2.service.report.ReportService;
import com.securityexpert.nexus.ui2.service.report.ReportSettingsService;
import com.securityexpert.nexus.ui2.service.report.SourceReachReportBuilder;
import com.securityexpert.nexus.ui2.service.report.ZoneMatrixEvidenceReportBuilder;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;

/**
 * Reports R1 composition (docs/design/REPORTS_R1_CONTRACT.md): the bounded executor, the read-only report queries, the
 * one masking pass over the existing pseudonymizer and address masker, and the service's own artefact store (absent
 * when the pod has no store mounted: generation then answers STORE_UNAVAILABLE, the preview still works). ZM-01 reads
 * the stored zone matrix read models through the zone matrix beans; without them a ZM-01 build fails closed. ACI-01
 * reads the stored cutover assessments through the cutover beans, with the same fail-closed rule. POL-01 reads the stored
 * policy proposals and the stored policy snapshot analysis through the policy services, with the same rule. SRC-01 reads
 * the stored policy snapshots and the newest stored inventory of their firewalls, with the same rule.
 */
@Configuration
public class ReportConfiguration {

    private static final Logger LOG = Logger.getLogger(ReportConfiguration.class.getName());

    @Bean(destroyMethod = "close")
    public ReportExecutor reportExecutor() {
        return new ReportExecutor();
    }

    @Bean
    public ReportService reportService(TransactionBoundary transactionBoundary, DeviceRepository deviceRepository,
            ObjectProvider<CpFailoverService> failover, ObjectProvider<LifecycleService> lifecycle,
            ObjectProvider<ZoneMatrixService> zoneMatrix, ObjectProvider<ZoneMatrixRunService> zoneMatrixRuns,
            ObjectProvider<ZoneMatrixRepository> zoneMatrixVersions, ObjectProvider<CutoverAssessmentService> cutover,
            ObjectProvider<CutoverPathTargets> cutoverPaths, ObjectProvider<CutoverFlowRetention> cutoverRetention,
            ObjectProvider<PolicyProposalService> policyProposals, ObjectProvider<PolicyQueryService> policyQueries,
            ObjectProvider<PolicyCleanupRunService> policyCleanupRuns,
            ObjectProvider<AccessPathService> accessPath, ObjectProvider<TufinRuleQueryService> ruleQueries,
            ObjectProvider<com.securityexpert.nexus.ui2.service.policy.PolicyLabelFilter> labelFilter,
            ObjectProvider<DeviceInventoryRepository> inventory,
            TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker addresses,
            DeviceCompositionConfiguration.ArtefactStoreAccess artefactStoreAccess, RbacEvaluator rbac,
            ActionRegistry registry, ReportExecutor executor) {
        ReportService service = new ReportService(
                new JooqReportData(new JooqReportReadRepository(transactionBoundary), deviceRepository,
                        failover.getIfAvailable(), lifecycle.getIfAvailable(),
                        zoneMatrixSource(zoneMatrix.getIfAvailable(), zoneMatrixRuns.getIfAvailable(),
                                zoneMatrixVersions.getIfAvailable()),
                        cutoverSource(cutover.getIfAvailable(), cutoverPaths.getIfAvailable(),
                                cutoverRetention.getIfAvailable(), names, addresses))
                        .withAdminAccounts(new com.securityexpert.nexus.ui2.persistence.device.configuration
                                .JooqDeviceAdminAccountRepository(transactionBoundary))
                        .withPolicyProposals(policyProposalSource(policyProposals.getIfAvailable(), policyQueries.getIfAvailable(),
                                policyCleanupRuns.getIfAvailable()))
                        .withAccessPath(accessPathSource(accessPath.getIfAvailable()))
                        .withRuleQueries(ruleQuerySource(ruleQueries.getIfAvailable()))
                        .withSourceReach(sourceReachSource(policyQueries.getIfAvailable(), inventory.getIfAvailable(), names,
                                addresses)),
                new JooqReportRunStore(transactionBoundary), reportStore(artefactStoreAccess, transactionBoundary),
                new ReportDocumentMasker(new ReportProjectionMasker(names, addresses)), executor,
                new ReportAccess(rbac, registry), Clock.systemUTC(),
                new ReportSettingsService(new JooqReportSettingsRepository(transactionBoundary), Clock.systemUTC()));
        service.withLabelFilter(labelFilter.getIfAvailable());
        try {
            int recovered = service.recoverInterrupted();
            if (recovered > 0) LOG.info("[REPORTS] " + recovered + " run(s) left open by a restart marked FAILED");
        } catch (RuntimeException e) {
            LOG.warning("[REPORTS] could not close runs left open by a restart: " + e.getMessage());
        }
        return service;
    }

    /** The ACC-01 source over the access path service; {@code null} without it (the export then fails closed). */
    static AccessPathReportBuilder.Source accessPathSource(AccessPathService service) {
        if (service == null) return null;
        return new AccessPathReportBuilder.Source() {
            @Override
            public boolean runExists(String runId) {
                return service.runExists(runId);
            }

            @Override
            public Map<String, Object> export(String runId, boolean masked) {
                return service.export(runId, masked);
            }
        };
    }

    /** The EXP-01 source over the rule query service; {@code null} without it (the export then fails closed). */
    static ExposureReportBuilder.Source ruleQuerySource(TufinRuleQueryService service) {
        if (service == null) return null;
        return new ExposureReportBuilder.Source() {
            @Override
            public boolean runExists(String runId) {
                return service.runExists(runId);
            }

            @Override
            public Map<String, Object> export(String runId, boolean masked) {
                return service.export(runId, masked);
            }
        };
    }

    /** The SRC-01 source over the stored policies and inventory; {@code null} without both (the report then fails closed). */
    static SourceReachReportBuilder.Source sourceReachSource(PolicyQueryService policies, DeviceInventoryRepository inventory,
            TopologyNamePseudonymizer names, SubnetPreservingIpMasker addresses) {
        if (policies == null || inventory == null) return null;
        return new SourceReachReportBuilder.Source() {
            @Override
            public List<PolicySnapshot.Metadata> catalog() {
                return policies.catalog();
            }

            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return policies.find(policyId);
            }

            @Override
            public List<InventoryRun> latestInventory(List<String> deviceIds) {
                return deviceIds.isEmpty() ? List.of() : inventory.findLatestRuns(deviceIds);
            }

            @Override
            public SourceReachReportBuilder.Masking masking() {
                return SourceReachReportBuilder.Masking.of(names, addresses);
            }
        };
    }

    /** The ZM-01 source when every zone matrix bean is present; {@code null} otherwise (the build then fails closed). */
    static ZoneMatrixEvidenceReportBuilder.Source zoneMatrixSource(ZoneMatrixService matrix, ZoneMatrixRunService runs,
            ZoneMatrixRepository versions) {
        if (matrix == null || runs == null || versions == null) return null;
        return ZoneMatrixEvidenceReportBuilder.Source.of(matrix, runs, versions);
    }

    /** The POL-01 source when both policy services are present; {@code null} otherwise (the build then fails closed). */
    static PolicyProposalReportBuilder.Source policyProposalSource(PolicyProposalService proposals, PolicyQueryService policies) {
        return policyProposalSource(proposals, policies, null);
    }

    /** As above; without the cleanup run service a proposal report simply carries no cleanup run block. */
    static PolicyProposalReportBuilder.Source policyProposalSource(PolicyProposalService proposals, PolicyQueryService policies,
            PolicyCleanupRunService cleanupRuns) {
        if (proposals == null || policies == null) return null;
        return cleanupRuns == null ? PolicyProposalReportBuilder.Source.of(proposals, policies)
                : PolicyProposalReportBuilder.Source.of(proposals, policies, cleanupRuns::reportBlock);
    }

    /** The ACI-01 source when every cutover bean is present; {@code null} otherwise (the build then fails closed). */
    static CutoverImpactReportBuilder.Source cutoverSource(CutoverAssessmentService service, CutoverPathTargets paths,
            CutoverFlowRetention retention, TopologyNamePseudonymizer names, SubnetPreservingIpMasker addresses) {
        if (service == null || paths == null || retention == null) return null;
        return CutoverImpactReportBuilder.Source.of(service, paths, retention, names, addresses);
    }

    /**
     * Reports R1: report files go through the same encrypted {@code FileArtefactStore} (same key, same envelope) as
     * backups, rooted at {@code UI2_REPORT_STORE_ROOT} -- their own volume, because the service mounts the recovery
     * volume read-only (BK-17). Without that variable (tests, local runs) the artefact store itself is used.
     *
     * <p>Quotas: the report store carries the global byte quota (its own volume, {@code UI2_ARTEFACT_STORE_QUOTA_BYTES}
     * or the default) and the per-store quotas of {@code artefact_store_quota} (the report files are store
     * {@value com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass#REPORT_VENDOR}), read at most every 30 s,
     * and every refused write leaves an {@code artefact_store_refusal} audit row. The service's mount of the recovery
     * volume stays read-only and gets neither: it never writes there.</p>
     */
    static com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore reportStore(
            DeviceCompositionConfiguration.ArtefactStoreAccess artefactStoreAccess, TransactionBoundary transactionBoundary) {
        String root = OverwatchEnv.getOrDefault("UI2_REPORT_STORE_ROOT", "");
        String keyFile = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_KEY_FILE", "");
        if (root.isBlank() || keyFile.isBlank()) {
            var fallback = artefactStoreAccess.storeOrNull();
            return fallback instanceof com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore file
                    ? withQuotaAudit(file, transactionBoundary) : fallback;
        }
        String keyBase64 = com.securityexpert.nexus.ui2.platform.SecretFile.readRequired(
                java.nio.file.Path.of(keyFile), "artefact_store_key");
        return withQuotaAudit(new com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore(java.nio.file.Path.of(root),
                com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher.fromBase64Key(keyBase64)), transactionBoundary);
    }

    /** The per-store quotas and the refusal audit, wired onto the store the report writer writes through. */
    static com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore withQuotaAudit(
            com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore store, TransactionBoundary transactionBoundary) {
        return store
                .withStoreQuotas(new com.securityexpert.nexus.ui2.persistence.artefact.JooqArtefactStoreQuotaRepository(
                        transactionBoundary)::findAll)
                .withRefusalRecorder(new com.securityexpert.nexus.ui2.persistence.artefact.JooqArtefactStoreRefusalRecorder(
                        transactionBoundary, "service_report", REPORT_STORE_ACTOR));
    }

    static final String REPORT_STORE_ACTOR = "system:report_store";
}
