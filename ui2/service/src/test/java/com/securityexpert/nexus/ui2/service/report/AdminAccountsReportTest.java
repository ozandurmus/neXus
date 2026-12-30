package com.securityexpert.nexus.ui2.service.report;

import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.ADMIN_ONE;
import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.ADMIN_TWO;
import static com.securityexpert.nexus.ui2.service.report.ReportFixtures.FRESH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;
import com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * ADM-01 Administrator accounts (PO 2026-11-30): the catalogue entry, the rows and the summary over a synthetic estate, the
 * reasons a device has no data, the MASKED projection (account names become keyed USR- tokens, devices FW- pseudonyms, in
 * every file format) and the migration that admits the template. Every name is synthetic.
 */
class AdminAccountsReportTest {

    private static ReportDocument build(ReportFixtures.Data data) {
        return ReportBuilder.forTemplate(ReportTemplate.ADM_01).build(ReportFixtures.context(ReportTemplate.ADM_01), data);
    }

    private static StoredAdminAccount stored(String device, String vendor, String source, String name, String role, String auth,
            String factor, String key, String password) {
        return new StoredAdminAccount(device, vendor, source,
                new DeviceAdminAccount(name, role, auth, factor, key, password, ""), FRESH);
    }

    @Test
    void adm01IsInTheCatalogueAsPdfAndCsvOnlyReadingDevicesAndXlsxIsRefused() {
        assertEquals(ReportTemplate.ADM_01, ReportTemplate.fromId("ADM-01").orElseThrow());
        assertEquals("Administrator accounts", ReportTemplate.ADM_01.title());
        assertEquals(List.of(ActionRegistry.DEVICE_READ), ReportTemplate.ADM_01.domainReadActions());
        assertEquals(List.of(ReportFormat.PDF, ReportFormat.CSV), ReportTemplate.ADM_01.fileFormatsOrdered());
        assertFalse(ReportTemplate.ADM_01.assessmentParameter());
        assertFalse(ReportTemplate.ADM_01.zoneMatrixParameters());
        assertTrue(ReportBuilder.forTemplate(ReportTemplate.ADM_01) instanceof AdminAccountsReportBuilder);
    }

    @Test
    void oneRowPerAccountGroupedByDeviceWithTheDocumentedColumns() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        ReportDocument doc = build(data);
        Section accounts = new Section(doc, "accounts");
        assertEquals(List.of("Device", "Vendor", "Kind", "Account", "Role or profile", "Authentication source", "Second factor",
                "Public key configured", "Password configured", "Detail", "Source configuration collected",
                "Enabled"), accounts.columns());
        List<List<String>> rows = ReportFixtures.rows(doc, "accounts");
        assertEquals(2, rows.size());
        assertEquals(ADMIN_ONE, rows.get(0).get(3));
        assertEquals("adminRole", rows.get(0).get(4));
        assertEquals("LOCAL", rows.get(0).get(5));
        assertEquals("UNKNOWN", rows.get(0).get(6), "a second factor the configuration does not state is UNKNOWN");
        assertEquals("YES", rows.get(0).get(8));
        assertEquals("Firewall", rows.get(0).get(2));
        assertEquals(FRESH.toString(), rows.get(0).get(10));
        assertEquals(rows.get(0).get(0), rows.get(1).get(0), "rows of one device sit together");
        assertEquals("UNKNOWN", rows.get(0).get(11), "a configuration that states no disabling value is not 'enabled'");
    }

    @Test
    void theSummaryNamesDevicesWithoutDataAndWhy() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        // dev-b has a (stale) configuration but no stored account; dev-e is a Check Point management server with no
        // configuration at all; a Fortinet management server has no parser.
        data.devices.add(ReportFixtures.device("dev-g", "synthetic-raw-fmg", "fortinet", "management_server", null, false, null));
        ReportDocument doc = build(data);
        Map<String, String> kpis = ReportFixtures.kpis(doc, "summary");
        assertEquals("4", kpis.get("Devices in scope (firewalls and management servers)"));
        assertEquals("1", kpis.get("Devices with account data"));
        assertEquals("3", kpis.get("Devices without account data"));
        assertEquals("2", kpis.get("Administrator accounts"));
        List<List<String>> gaps = ReportFixtures.rows(doc, "devices_without_data");
        assertEquals(3, gaps.size());
        Map<String, String> reasonByVendorKind = new java.util.LinkedHashMap<>();
        for (List<String> r : gaps) reasonByVendorKind.put(r.get(1) + "/" + r.get(2), r.get(3));
        assertEquals("NOT STORED YET", reasonByVendorKind.get("Check Point/Firewall"));
        assertEquals("NOT COLLECTED", reasonByVendorKind.get("Check Point/Management server"));
        assertEquals("VENDOR NOT PARSED", reasonByVendorKind.get("Fortinet/Management server"));
        String explanations = gaps.stream().map(r -> r.get(4)).reduce("", (a, b) -> a + " " + b);
        assertTrue(explanations.contains("Check Point management administrators are pending the next lane"));
        assertTrue(doc.notices().stream().anyMatch(n -> n.contains("Check Point management administrators")),
                "the pending lane is stated in the report header, not only in a row");
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("NO EVIDENCE: 3 of 4 devices")),
                "devices without data are counted as NO EVIDENCE, never as accounts-free");
    }

    @Test
    void roleLocalRemoteAndSecondFactorCountsKeepUnknownApart() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.devices.add(ReportFixtures.device("dev-f", "synthetic-raw-fgt", "fortinet", "gateway", null, false, null));
        data.adminAccounts.clear();
        data.adminAccounts.addAll(List.of(
                stored("dev-a", "check_point", "GAIA_USER", "synthetic-user-1", "adminRole", "LOCAL", "UNKNOWN", "UNKNOWN", "YES"),
                stored("dev-f", "fortinet", "FORTIOS_SYSTEM_ADMIN", "synthetic-user-2", "super_admin", "LOCAL", "NO", "UNKNOWN", "YES"),
                stored("dev-f", "fortinet", "FORTIOS_SYSTEM_ADMIN", "synthetic-user-3", "super_admin", "REMOTE", "YES", "UNKNOWN", "UNKNOWN"),
                stored("dev-f", "fortinet", "FORTIOS_SYSTEM_ADMIN", "synthetic-user-4", "prof_a", "UNKNOWN", "UNKNOWN", "YES", "UNKNOWN")));
        ReportDocument doc = build(data);
        Map<String, String> kpis = ReportFixtures.kpis(doc, "summary");
        assertEquals("4", kpis.get("Administrator accounts"));
        assertEquals("2", kpis.get("Local accounts"));
        assertEquals("1", kpis.get("Remote-authenticated accounts"));
        assertEquals("1", kpis.get("Accounts with unknown authentication source"));
        assertEquals("1", kpis.get("Accounts known to have no second factor"));
        assertEquals("1", kpis.get("Accounts with a second factor"));
        assertEquals("2", kpis.get("Accounts where the second factor is not reported"));
        List<List<String>> perRole = ReportFixtures.rows(doc, "per_role");
        assertEquals(List.of("Fortinet", "super_admin", "2"), perRole.get(0), "the role with most accounts comes first");
        assertTrue(perRole.contains(List.of("Check Point", "adminRole", "1")));
        assertTrue(perRole.contains(List.of("Fortinet", "prof_a", "1")));
        assertEquals(List.of(List.of("LOCAL", "2"), List.of("REMOTE", "1"), List.of("UNKNOWN", "1")),
                ReportFixtures.rows(doc, "per_auth_source"));
    }

    @Test
    void anEstateWithoutAnyFirewallStatesNoEvidenceNotZeroAccounts() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.devices.clear();
        data.adminAccounts.clear();
        ReportDocument doc = build(data);
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("NO EVIDENCE: no firewall or management server")));
        assertEquals("0", ReportFixtures.kpis(doc, "summary").get("Devices with account data"));
        assertEquals("UNKNOWN", doc.sections().get(0).kpis().get(1).tone(), "no device is not 'all clear'");
    }

    @Test
    void anUnavailableAccountSourceFailsTheBuildClosed() {
        ReportData withoutSource = new ReportData() {
            @Override
            public List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> devices() {
                return List.of();
            }

            @Override
            public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow> complianceEvaluations() {
                return List.of();
            }

            @Override
            public Map<String, java.time.Instant> newestInventory() {
                return Map.of();
            }

            @Override
            public Map<String, java.time.Instant> newestConfiguration() {
                return Map.of();
            }

            @Override
            public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow> latestBackups(
                    java.time.Instant from, java.time.Instant to) {
                return List.of();
            }

            @Override
            public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow> sizeDeviations(
                    java.time.Instant from, java.time.Instant to) {
                return List.of();
            }

            @Override
            public List<HaUnit> haUnits(String actor) {
                return List.of();
            }
        };
        assertThrows(IllegalStateException.class, () -> build0(withoutSource));
    }

    private static void build0(ReportData data) {
        ReportBuilder.forTemplate(ReportTemplate.ADM_01).build(ReportFixtures.context(ReportTemplate.ADM_01), data);
    }

    @Test
    void maskedFilesCarryKeyedUserTokensAndDevicePseudonymsInPdfAndCsvWhileRawKeepsTheNames() throws Exception {
        ReportDocument doc = build(new ReportFixtures.Data());
        ReportDocument masked = ReportFixtures.masker().project(doc, ProjectionMode.MASKED);
        ReportDocument raw = ReportFixtures.masker().project(doc, ProjectionMode.RAW);
        List<List<String>> maskedRows = ReportFixtures.rows(masked, "accounts");
        assertTrue(maskedRows.get(0).get(3).matches("USR-[0-9A-F]{10}"), maskedRows.get(0).get(3));
        assertTrue(maskedRows.get(0).get(0).startsWith("FW-"), maskedRows.get(0).get(0));
        assertFalse(maskedRows.get(0).get(3).equals(maskedRows.get(1).get(3)), "two accounts keep two tokens");
        assertEquals(maskedRows.get(0).get(3), ReportFixtures.rows(ReportFixtures.masker().project(doc, ProjectionMode.MASKED),
                "accounts").get(0).get(3), "a token is stable for the same key and name");
        assertEquals(ADMIN_ONE, ReportFixtures.rows(raw, "accounts").get(0).get(3), "RAW shows the real name");
        for (ReportRenderer renderer : List.of(new CsvReportRenderer(), new PdfReportRenderer())) {
            byte[] bytes = renderer.render(masked);
            String text = renderer.format() == ReportFormat.CSV ? new String(bytes, StandardCharsets.UTF_8)
                    : extract(bytes);
            for (String name : List.of(ADMIN_ONE, ADMIN_TWO, "synthetic-raw")) {
                assertFalse(text.contains(name), renderer.format() + " MASKED leaks " + name);
            }
            assertTrue(text.contains("USR-"), renderer.format().name());
        }
        String rawCsv = new String(new CsvReportRenderer().render(raw), StandardCharsets.UTF_8);
        assertTrue(rawCsv.contains(ADMIN_ONE) && rawCsv.contains(ADMIN_TWO), "the scan is not vacuous");
    }

    @Test
    void objectNamesInTheDetailArePseudonymisedInAMaskedFileButCountsAndFlagsStay() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.adminAccounts.add(new StoredAdminAccount("dev-a", "fortinet", "FORTIOS_SYSTEM_ADMIN", new DeviceAdminAccount(
                "synthetic-raw-remote", "super_admin", "REMOTE", "YES", "UNKNOWN", "UNKNOWN",
                "vdoms=synthetic-raw-vdom; trusthosts=2; remote_group=synthetic-raw-group; wildcard=enable"), FRESH));
        ReportDocument doc = build(data);
        String masked = new String(new CsvReportRenderer().render(ReportFixtures.masker().project(doc, ProjectionMode.MASKED)),
                StandardCharsets.UTF_8);
        assertFalse(masked.contains("synthetic-raw"), "no raw object name in the masked file");
        assertTrue(masked.contains("remote_group=GRP-"), masked);
        assertTrue(masked.contains("vdoms=VS-"), masked);
        assertTrue(masked.contains("trusthosts=2") && masked.contains("wildcard=enable"), "counts and flags stay readable");
        String raw = new String(new CsvReportRenderer().render(ReportFixtures.masker().project(doc, ProjectionMode.RAW)),
                StandardCharsets.UTF_8);
        assertTrue(raw.contains("remote_group=synthetic-raw-group"));
    }

    @Test
    void enabledIsNoOnlyForAGaiaNologinShellAndUnknownEverywhereElse() {
        assertEquals("NO", withDetail("GAIA_USER", "uid=0; shell=/sbin/nologin").enabled());
        for (String detail : List.of("", "uid=0", "shell=/bin/bash", "shell=/etc/cli.sh", "shell=/usr/bin/scponly",
                "shell=/sbin/nologin-custom")) {
            assertEquals("UNKNOWN", withDetail("GAIA_USER", detail).enabled(), detail);
        }
        for (String source : List.of("FORTIOS_SYSTEM_ADMIN", "ASA_USERNAME", "PAN_MGT_CONFIG")) {
            assertEquals("UNKNOWN", withDetail(source, "shell=/sbin/nologin").enabled(), source);
        }
    }

    private static StoredAdminAccount withDetail(String source, String detail) {
        return new StoredAdminAccount("dev-a", "check_point", source,
                new DeviceAdminAccount("synthetic-user-1", "adminRole", "LOCAL", "UNKNOWN", "UNKNOWN", "YES", detail), FRESH);
    }

    private static String extract(byte[] pdf) throws Exception {
        var reader = new com.lowagie.text.pdf.PdfReader(pdf);
        var extractor = new com.lowagie.text.pdf.parser.PdfTextExtractor(reader);
        StringBuilder out = new StringBuilder();
        for (int page = 1; page <= reader.getNumberOfPages(); page++) out.append(extractor.getTextFromPage(page)).append('\n');
        return out.toString();
    }

    @Test
    void anAccountNameThatLooksLikeAFormulaIsGuardedInTheCsv() {
        ReportFixtures.Data data = new ReportFixtures.Data();
        data.adminAccounts.add(stored("dev-a", "check_point", "GAIA_USER", "=cmd|' /C calc'!A0", "adminRole", "LOCAL", "UNKNOWN",
                "UNKNOWN", "YES"));
        ReportDocument raw = ReportFixtures.masker().project(build(data), ProjectionMode.RAW);
        String csv = new String(new CsvReportRenderer().render(raw), StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"'=cmd|"), "a leading = is neutralised");
        assertFalse(csv.contains("\"=cmd|"));
    }

    @Test
    void migrationV287AdmitsAdm01ExpandSafeAndStoresNoSecretColumn() throws Exception {
        String sql;
        try (InputStream in = getClass().getResourceAsStream("/db/migration/V287__device_admin_account_and_adm01.sql")) {
            assertTrue(in != null, "V287 is on the classpath");
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            // LIC-01 and POL-01 joined the CHECK in their own migrations (LicenseExpiryReportBuilderTest, PolicyProposalReportTest)
            if (t == ReportTemplate.LIC_01 || t == ReportTemplate.POL_01 || t == ReportTemplate.ACC_01
                    || t == ReportTemplate.EXP_01 || t == ReportTemplate.SRC_01) continue;
            assertTrue(sql.contains("'" + t.id() + "'"), "report_run.template_id admits " + t.id());
        }
        assertTrue(sql.contains("ADD CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains(") NOT VALID;"), "added NOT VALID (expand-safe)");
        assertTrue(sql.contains("VALIDATE CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains("trg_audit_device_admin_account"));
        // The table can hold no secret: no column is named for a hash, key or secret value.
        String create = sql.substring(sql.indexOf("CREATE TABLE IF NOT EXISTS device_admin_account"), sql.indexOf("CONSTRAINT device_admin_account_key"));
        for (String forbidden : List.of("hash", "secret", "token", "private", "realname", "real_name", "pubkey")) {
            assertFalse(create.toLowerCase(java.util.Locale.ROOT).contains(forbidden), "no " + forbidden + " column");
        }
    }

    /** Column labels of one section's first table. */
    private record Section(ReportDocument doc, String id) {
        List<String> columns() {
            return doc.sections().stream().filter(s -> s.id().equals(id)).findFirst().orElseThrow().tables().get(0).columns()
                    .stream().map(ReportDocument.Column::label).toList();
        }
    }
}
