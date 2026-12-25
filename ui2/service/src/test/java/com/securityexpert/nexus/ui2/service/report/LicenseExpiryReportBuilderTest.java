package com.securityexpert.nexus.ui2.service.report;

import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.NOW;
import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.kpis;
import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.rows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.lifecycle.DeviceLifecycleRepository.LicenseItem;
import com.securityexpert.nexus.ui2.persistence.lifecycle.DeviceLifecycleRepository.Read;
import com.securityexpert.nexus.ui2.persistence.lifecycle.LifecycleCatalogRepository.StoredInventory;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleProjection;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleService.FleetSnapshot;

/**
 * LIC-01 Firewall licenses and expirations: scope filtering, coverage and masking (PO 2026-12-02). Masked synthetic names only
 * ({@code FW-TANGO-04}, {@code CLS-ROMEO-01}, {@code 192.0.2.x}).
 */
class LicenseExpiryReportBuilderTest {

    private static final LocalDate TODAY = NOW.atZone(com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE_ID).toLocalDate();
    private static final Instant FRESH_AT = NOW.minus(Duration.ofHours(2));
    private static final String TANGO = "FW-TANGO-04";
    private static final String JULIET = "FW-JULIET-06";
    private static final String BRAVO = "FW-BRAVO-02";

    private static DeviceSummaryRecord dev(String id, String host, String vendor, String role, String version) {
        return new DeviceSummaryRecord(id, role, vendor, DeviceEnrollmentState.ENROLLED, Optional.ofNullable(host),
                Optional.of("Check Point 6600"), Optional.ofNullable(version), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.of("192.0.2.10"), Optional.of("192.0.2.10"), false, false);
    }

    private static LicenseItem item(String kind, String category, String label, String state, LocalDate expires) {
        return new LicenseItem(kind, category, label, state, expires, null, null, "DIRECT_DEVICE", FRESH_AT);
    }

    private static ReportDocument build(String scope, String hostA) {
        var d1 = dev("dev-1", hostA, "check_point", "gateway", "R81.20");
        var d2 = dev("dev-2", JULIET, "palo_alto", "firewall", "11.1.4");
        var d3 = dev("dev-3", BRAVO, "fortinet", "firewall", "7.4.3");
        List<Read> d1Reads = List.of(new Read("dev-1", "cp_cplic_print", "COLLECTED", "OK", 1, FRESH_AT));
        List<LicenseItem> d1Items = List.of(
                item("cp_cplic_print", "SUPPORT_CONTRACT", "CPES-SS-OLD", "VALID", TODAY.minusDays(400)),
                item("cp_cplic_print", "SUPPORT_CONTRACT", "CPES-SS-CURRENT", "VALID", TODAY.plusDays(180)),
                item("cp_cplic_print", "LICENSE", "CPSB-FW", "PERMANENT", null),
                item("cp_cplic_print", "LICENSE", "CPSB-IPS", "EXPIRED", TODAY.minusDays(5)),
                item("cp_cplic_print", "SUBSCRIPTION", "CPSB-URLF", "VALID", TODAY.plusDays(30)),
                item("cp_cplic_print", "SUBSCRIPTION", "CPSB-AV", "VALID", TODAY.plusDays(31)),
                item("cp_cplic_print", "LICENSE", "CPSB-UNPARSED", "UNKNOWN", null));
        List<Read> d2Reads = List.of(new Read("dev-2", "pan_license_info", "COLLECTED", "OK", 1, FRESH_AT));
        List<LicenseItem> d2Items = List.of(
                item("pan_license_info", "SUPPORT_CONTRACT", "PAN-SVC-PREM", "VALID", TODAY.minusDays(10)),
                item("pan_license_info", "SUBSCRIPTION", "Threat Prevention", "VALID", TODAY.plusDays(90)),
                item("pan_license_info", "SUBSCRIPTION", "WildFire", "VALID", TODAY.plusDays(91)));
        var row1 = LifecycleProjection.device(d1, List.of(), new StoredInventory("6600", "R81.20", null), TODAY,
                new LifecycleProjection.Stored(d1Reads, d1Items, List.of(), null));
        var row2 = LifecycleProjection.device(d2, List.of(), new StoredInventory("PA-5220", "11.1.4", null), TODAY,
                new LifecycleProjection.Stored(d2Reads, d2Items, List.of(), null));
        var row3 = LifecycleProjection.device(d3, List.of(), new StoredInventory("FG-200F", "7.4.3", null), TODAY,
                LifecycleProjection.Stored.EMPTY);
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.devices = new ArrayList<>(List.of(d1, d2, d3));
        data.inventory = new LinkedHashMap<>(Map.of("dev-1", FRESH_AT, "dev-2", FRESH_AT));
        data.lifecycle = new FleetSnapshot(List.of(row1, row2, row3), Map.of("dev-1", d1Reads, "dev-2", d2Reads), Map.of());
        ReportParameters p = ReportParameters.parse(ReportTemplate.LIC_01, null, null, null, null, null, null, null, scope, NOW);
        return ReportBuilder.forTemplate(ReportTemplate.LIC_01)
                .build(new ReportBuilder.Context(ReportTemplate.LIC_01, p, NOW, "synthetic-actor"), data);
    }

    private static List<String> items(ReportDocument doc) {
        return rows(doc, "license_items").stream().map(r -> r.get(3)).toList();
    }

    @Test
    void catalogueEntryIsPdfXlsxCsvReadingDevicesAndTakesTheLicenseScope() {
        assertEquals(ReportTemplate.LIC_01, ReportTemplate.fromId("LIC-01").orElseThrow());
        assertEquals(List.of(ReportFormat.PDF, ReportFormat.XLSX, ReportFormat.CSV), ReportTemplate.LIC_01.fileFormatsOrdered());
        assertTrue(ReportTemplate.LIC_01.licenseScopeParameter());
        assertFalse(ReportTemplate.RPT_17.licenseScopeParameter());
        assertTrue(ReportBuilder.forTemplate(ReportTemplate.LIC_01) instanceof LicenseExpiryReportBuilder);
    }

    @Test
    void defaultScopeIsExpiredAndListsExpiredItemsOfEveryVendorMostUrgentFirst() {
        ReportDocument doc = build(null, TANGO);
        assertEquals("EXPIRED", doc.parameters().get("license_scope"));
        assertEquals(List.of("PAN-SVC-PREM", "CPSB-IPS"), items(doc));
        List<List<String>> r = rows(doc, "license_items");
        assertEquals(List.of(JULIET, "Palo Alto", "Support contract", "PAN-SVC-PREM", "EXPIRED",
                TODAY.minusDays(10).toString(), "-10", FRESH_AT.toString()), r.get(0));
        assertEquals(List.of(TANGO, "Check Point", "License", "CPSB-IPS", "EXPIRED",
                TODAY.minusDays(5).toString(), "-5", FRESH_AT.toString()), r.get(1));
    }

    @Test
    void expiring30Expiring90AndAllWidenTheScope() {
        assertEquals(List.of("PAN-SVC-PREM", "CPSB-IPS", "CPSB-URLF"), items(build("EXPIRING_30", TANGO)));
        assertEquals(List.of("PAN-SVC-PREM", "CPSB-IPS", "CPSB-URLF", "CPSB-AV", "Threat Prevention"),
                items(build("EXPIRING_90", TANGO)));
        ReportDocument all = build("ALL", TANGO);
        assertEquals(List.of("PAN-SVC-PREM", "CPSB-IPS", "CPSB-URLF", "CPSB-AV", "Threat Prevention", "CPSB-UNPARSED",
                "WildFire", "CPES-SS-CURRENT", "CPSB-FW"), items(all),
                "valid and permanent items follow the urgent ones; the superseded old contract stays omitted");
        List<String> states = rows(all, "license_items").stream().map(r -> r.get(4)).toList();
        assertEquals(List.of("EXPIRED", "EXPIRED", "WITHIN 30 DAYS", "WITHIN 90 DAYS", "WITHIN 90 DAYS", "UNKNOWN",
                "VALID", "VALID", "PERMANENT"), states);
    }

    @Test
    void kpisCoverTheWholeEstateWhateverTheScopeAndMissingEvidenceIsNeverZeroExpired() {
        for (String scope : List.of("EXPIRED", "ALL")) {
            ReportDocument doc = build(scope, TANGO);
            var k = kpis(doc, "licensing");
            assertEquals("2 of 3", k.get("Devices with license evidence"));
            assertEquals("2", k.get("Expired items"));
            assertEquals("1", k.get("Expiring within 30 days"));
            assertEquals("3", k.get("Expiring within 90 days"));
            assertEquals("1", k.get("Devices with UNKNOWN / no license evidence"));
        }
        ReportDocument doc = build("EXPIRED", TANGO);
        List<List<String>> cov = rows(doc, "no_license_evidence");
        assertEquals(1, cov.size());
        assertEquals(BRAVO, cov.get(0).get(0));
        assertEquals("Fortinet", cov.get(0).get(1));
        assertEquals("UNKNOWN", cov.get(0).get(2));
        assertEquals("1", kpis(doc, "coverage").get("Devices with UNKNOWN / no license evidence"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("NO EVIDENCE")), "the uncovered device is announced");
    }

    @Test
    void licenseScopeIsClosedAndRefusedOnEveryOtherTemplate() {
        assertEquals("EXPIRED", ReportParameters.parse(ReportTemplate.LIC_01, null, null, null, NOW).licenseScope());
        assertEquals("EXPIRED", ReportParameters.parse(ReportTemplate.LIC_01, null, null, null, null, null, null, null, "  ", NOW)
                .licenseScope());
        assertEquals("EXPIRING_90", ReportParameters.parse(ReportTemplate.LIC_01, null, null, null, null, null, null, null,
                "EXPIRING_90", NOW).asMap().get("license_scope"));
        for (String bad : List.of("expired", "EXPIRING_60", "NONE")) {
            assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                    ReportTemplate.LIC_01, null, null, null, null, null, null, null, bad, NOW)).code());
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            if (t == ReportTemplate.LIC_01) continue;
            assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                    t, null, null, null, null, null, null, null, "EXPIRED", NOW)).code(), t.id());
        }
        assertEquals(Set.of("EXPIRED", "EXPIRING_30", "EXPIRING_90", "ALL"), Set.copyOf(ReportParameters.LICENSE_SCOPES));
    }

    @Test
    void maskedProjectionPseudonymisesTheDeviceColumnAndLeaksNoRawName() {
        ReportDocument doc = build("ALL", "synthetic-raw-fw-tango");
        ReportDocument masked = ReportFixtures.masker().project(doc, ProjectionMode.MASKED);
        for (List<String> row : rows(masked, "license_items")) {
            assertFalse(row.get(0).contains("synthetic-raw"), row.get(0));
        }
        assertTrue(rows(masked, "license_items").stream().anyMatch(r -> r.get(0).startsWith("FW-")));
        assertTrue(rows(doc, "license_items").stream().anyMatch(r -> r.get(0).equals("synthetic-raw-fw-tango")));
    }

    @Test
    void migrationV303AdmitsEveryCatalogueTemplateIdExpandSafeWithNoNewTable() throws Exception {
        String sql;
        try (java.io.InputStream in = getClass().getResourceAsStream("/db/migration/V305__report_lic01_firewall_licenses.sql")) {
            assertTrue(in != null, "V305 is on the classpath");
            sql = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            // POL-01 joined the CHECK in V353 (PolicyProposalReportTest), ACC-01 in V429 (AccessPathReportBuilderTest).
            if (t == ReportTemplate.POL_01 || t == ReportTemplate.ACC_01
                    || t == ReportTemplate.EXP_01 || t == ReportTemplate.SRC_01) continue;
            assertTrue(sql.contains("'" + t.id() + "'"), "report_run.template_id admits " + t.id());
        }
        assertTrue(sql.contains("ADD CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains(") NOT VALID;"), "added NOT VALID (expand-safe)");
        assertTrue(sql.contains("VALIDATE CONSTRAINT chk_report_run_template_id"));
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("CREATE TABLE"), "no new table");
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("ADD COLUMN"), "no new column");
    }
}
