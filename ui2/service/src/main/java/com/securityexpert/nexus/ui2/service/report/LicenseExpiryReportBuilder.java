package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * LIC-01 Firewall licenses and expirations (PO 2026-12-02): the stored licences, subscriptions and support contracts of
 * every registered device, narrowed by the closed {@code licenseScope}, with the devices that have no stored licence
 * evidence listed apart so missing evidence is never read as "0 expired". Built from the same {@link LifecycleFacts}
 * as RPT-17 (one classification, no second copy); no device is contacted.
 */
final class LicenseExpiryReportBuilder implements ReportBuilder {

    @Override
    public ReportTemplate template() {
        return ReportTemplate.LIC_01;
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        Instant now = ctx.now();
        LocalDate today = now.atZone(com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE_ID).toLocalDate();
        var devices = data.devices();
        LifecycleFacts facts = new LifecycleFacts(devices, data.lifecycleSnapshot(today, now), data.newestInventory(), now);
        String scope = ctx.parameters().licenseScope() == null ? ReportParameters.DEFAULT_LICENSE_SCOPE
                : ctx.parameters().licenseScope();
        PlaneAsOf lifecycle = LifecycleLicensingBuilder.lifecyclePlane(facts, now);
        List<String> notices = devices.isEmpty()
                ? List.of(ctx.parameters().labels() == null
                        ? "NO EVIDENCE: no device is registered, so licence posture is UNKNOWN."
                        : "NO EVIDENCE: no device passes the label filter, so licence posture of this choice is UNKNOWN.")
                : List.of();
        return ReportBuilder.document(ctx, List.of(lifecycle), notices,
                List.of(licensingSection(facts, lifecycle, scope), coverageSection(facts, lifecycle)));
    }

    /** The states each scope lists; ALL lists every stored item. */
    static Set<String> statesFor(String scope) {
        return switch (scope) {
            case "EXPIRING_30" -> Set.of("EXPIRED", "UNREGISTERED", "OUT_OF_COMPLIANCE", "WITHIN 30 DAYS");
            case "EXPIRING_90" -> Set.of("EXPIRED", "UNREGISTERED", "OUT_OF_COMPLIANCE", "WITHIN 30 DAYS",
                    "WITHIN 90 DAYS");
            default -> Set.of("EXPIRED", "UNREGISTERED", "OUT_OF_COMPLIANCE");
        };
    }

    static String scopeLabel(String scope) {
        return switch (scope) {
            case "EXPIRING_30" -> "Expired and expiring within 30 days";
            case "EXPIRING_90" -> "Expired and expiring within 90 days";
            case "ALL" -> "All stored licences";
            default -> "Expired only";
        };
    }

    private static List<LifecycleFacts.LicenseFinding> select(LifecycleFacts facts, String scope) {
        List<LifecycleFacts.LicenseFinding> out = new ArrayList<>();
        if ("ALL".equals(scope)) {
            out.addAll(facts.licenseFindings);
            out.addAll(facts.nonUrgentLicenseItems);
        } else {
            Set<String> states = statesFor(scope);
            for (LifecycleFacts.LicenseFinding f : facts.licenseFindings) {
                if (states.contains(f.state())) out.add(f);
            }
        }
        out.sort(Comparator.comparingInt((LifecycleFacts.LicenseFinding f) -> LifecycleFacts.licenseRank(f.state()))
                .thenComparing(LifecycleFacts.LicenseFinding::daysRemaining, Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(f -> BackupFacts.sortName(f.device()))
                .thenComparing(LifecycleFacts.LicenseFinding::item));
        return out;
    }

    private static Section licensingSection(LifecycleFacts facts, PlaneAsOf lifecycle, String scope) {
        int total = facts.sortedDevices.size();
        int covered = facts.licenseCoveredDevices;
        int unknownDevices = total - covered;
        boolean partial = covered < total || total == 0;
        List<List<Cell>> rows = new ArrayList<>();
        for (LifecycleFacts.LicenseFinding f : select(facts, scope)) {
            rows.add(List.of(
                    ReportBuilder.device(f.device(), f.device().deviceId()),
                    Cell.text(ReportBuilder.vendorLabel(f.device().vendorHint())),
                    Cell.text(f.category()),
                    Cell.text(f.item()),
                    Cell.status(f.state()),
                    Cell.text(f.expiry() == null ? "UNKNOWN" : f.expiry()),
                    f.daysRemaining() == null ? Cell.text("UNKNOWN") : Cell.number(f.daysRemaining()),
                    Cell.time(f.observedAt())));
        }
        return new Section("licensing", "Licences, subscriptions and support contracts", List.of(lifecycle), List.of(
                new Kpi("Devices with license evidence", covered + " of " + total,
                        total == 0 || covered < total ? "UNKNOWN" : "OK"),
                new Kpi("Expired items", Integer.toString(facts.expiredItems),
                        partial && facts.expiredItems == 0 ? "UNKNOWN" : facts.expiredItems > 0 ? "BAD" : "OK"),
                new Kpi("Expiring within 30 days", Integer.toString(facts.expiringWithin30Days),
                        partial && facts.expiringWithin30Days == 0 ? "UNKNOWN" : facts.expiringWithin30Days > 0 ? "WARN" : "OK"),
                new Kpi("Expiring within 90 days", Integer.toString(facts.expiringWithin90Days),
                        partial && facts.expiringWithin90Days == 0 ? "UNKNOWN" : facts.expiringWithin90Days > 0 ? "WARN" : "OK"),
                new Kpi("Devices with UNKNOWN / no license evidence", Integer.toString(unknownDevices),
                        total == 0 || unknownDevices > 0 ? "UNKNOWN" : "OK")),
                List.of(new Table("license_items", "Licence items (" + scopeLabel(scope) + ")",
                        ReportBuilder.columns("device", "Device", "vendor", "Vendor", "category", "Category",
                                "item", "Item", "state", "State", "expires", "Expires",
                                "days_remaining", "Days remaining", "observed", "Observed"),
                        rows, "ALL".equals(scope)
                                ? "No licence, subscription or support contract is stored."
                                : "No item in this scope in stored evidence; see the coverage section for devices with no licence evidence.")),
                List.of(LifecycleLicensingBuilder.planeNote(lifecycle),
                        "Scope: " + scopeLabel(scope) + ". Expired includes evaluation-expired, unregistered and "
                                + "out-of-compliance items. The Expired, Expiring and Unknown counts above cover the whole "
                                + "estate whatever the scope. Earlier expired support contracts on a device that holds a "
                                + "current contract are historical and omitted. Items with an unrecognised or undated status "
                                + "are listed as UNKNOWN in the All scope only."));
    }

    private static Section coverageSection(LifecycleFacts facts, PlaneAsOf lifecycle) {
        int total = facts.sortedDevices.size();
        List<List<Cell>> rows = new ArrayList<>();
        for (LifecycleFacts.LicenseMissingRow r : facts.licenseMissing) {
            rows.add(List.of(
                    ReportBuilder.device(r.device(), r.device().deviceId()),
                    Cell.text(ReportBuilder.vendorLabel(r.device().vendorHint())),
                    Cell.status("UNKNOWN"),
                    Cell.text(r.licenseStatus()),
                    Cell.text(r.contractStatus())));
        }
        int missing = facts.licenseMissing.size();
        return new Section("coverage", "Devices with no stored license evidence", List.of(lifecycle), List.of(
                new Kpi("Devices with UNKNOWN / no license evidence", Integer.toString(missing),
                        total == 0 || missing > 0 ? "UNKNOWN" : "OK"),
                new Kpi("Devices with license evidence", facts.licenseCoveredDevices + " of " + total,
                        total == 0 || facts.licenseCoveredDevices < total ? "UNKNOWN" : "OK")),
                List.of(new Table("no_license_evidence", "Devices with UNKNOWN / no license evidence",
                        ReportBuilder.columns("device", "Device", "vendor", "Vendor", "state", "State",
                                "license_read", "License read", "contract_read", "Support contract read"),
                        rows, "Every registered device has stored license or support contract evidence.")),
                List.of(LifecycleLicensingBuilder.planeNote(lifecycle),
                        "A device listed here has no collected licence or support contract read; its licence posture is "
                                + "UNKNOWN and is never counted as zero expired items."));
    }
}
