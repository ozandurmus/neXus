package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleService;
import com.securityexpert.nexus.ui2.service.policy.PolicyLabelFilter;

/**
 * One build's {@link ReportData} under a label filter. For a report whose rows are devices the device list and every
 * device-keyed row list are narrowed to the devices that pass, so the builder computes its totals over them alone; maps
 * looked up by device id are left as they are. A report whose rows are policies keeps every read and narrows by
 * {@link #labelScope()} in its builder. One instance serves one build.
 */
final class LabelScopedReportData implements ReportData {

    private final ReportData all;
    private final PolicyLabelFilter.Chosen chosen;
    private final ReportTemplate.LabelTargets targets;
    private List<DeviceSummaryRecord> passing;
    private Set<String> passingIds;
    private int registered;

    LabelScopedReportData(ReportData all, PolicyLabelFilter.Chosen chosen, ReportTemplate.LabelTargets targets) {
        this.all = all;
        this.chosen = chosen;
        this.targets = targets;
    }

    /** {@code document} with the sentence that says what a device report's counts cover; unchanged for the other kind. */
    ReportDocument annotate(ReportDocument document) {
        if (targets != ReportTemplate.LabelTargets.DEVICE) return document;
        int n = devices().size();
        List<String> notices = new ArrayList<>();
        notices.add("Filtered by label: " + chosen.words() + ". " + n + " of " + registered + " registered devices pass it "
                + "(approved labels only). Every count, table and sentence about devices in this report covers those devices only.");
        notices.addAll(document.notices());
        return new ReportDocument(document.templateId(), document.title(), document.audience(), document.question(),
                document.generatedAt(), document.projection(), document.parameters(), document.dataAsOf(), notices,
                document.sections());
    }

    @Override
    public PolicyLabelFilter.Chosen labelScope() {
        return chosen;
    }

    @Override
    public List<DeviceSummaryRecord> devices() {
        if (targets != ReportTemplate.LabelTargets.DEVICE) return all.devices();
        if (passing == null) {
            List<DeviceSummaryRecord> every = all.devices();
            Set<String> matching = chosen.matchingDevices(every.stream().map(DeviceSummaryRecord::deviceId).toList());
            registered = every.size();
            passing = every.stream().filter(d -> matching.contains(d.deviceId())).toList();
            passingIds = passing.stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toSet());
        }
        return passing;
    }

    private boolean passes(String deviceId) {
        if (targets != ReportTemplate.LabelTargets.DEVICE) return true;
        devices();
        return passingIds.contains(deviceId);
    }

    @Override
    public List<ComplianceRow> complianceEvaluations() {
        return all.complianceEvaluations().stream().filter(r -> passes(r.deviceId())).toList();
    }

    @Override
    public Map<String, Instant> newestInventory() {
        return all.newestInventory();
    }

    @Override
    public Map<String, Instant> newestConfiguration() {
        return all.newestConfiguration();
    }

    @Override
    public List<BackupRow> latestBackups(Instant from, Instant to) {
        return all.latestBackups(from, to).stream().filter(r -> passes(r.deviceId())).toList();
    }

    @Override
    public List<DeviationRow> sizeDeviations(Instant from, Instant to) {
        return all.sizeDeviations(from, to).stream().filter(r -> passes(r.deviceId())).toList();
    }

    @Override
    public List<HaUnit> haUnits(String actor) {
        return all.haUnits(actor);
    }

    @Override
    public LifecycleService.FleetSnapshot lifecycleSnapshot(LocalDate today, Instant now) {
        return all.lifecycleSnapshot(today, now);
    }

    @Override
    public ZoneMatrixEvidenceReportBuilder.Source zoneMatrixEvidence() {
        return all.zoneMatrixEvidence();
    }

    @Override
    public List<StoredAdminAccount> adminAccounts() {
        return all.adminAccounts();
    }

    @Override
    public CutoverImpactReportBuilder.Source cutoverImpact() {
        return all.cutoverImpact();
    }

    @Override
    public PolicyProposalReportBuilder.Source policyProposals() {
        return all.policyProposals();
    }

    @Override
    public AccessPathReportBuilder.Source accessPath() {
        return all.accessPath();
    }
}
