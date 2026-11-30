package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;
import com.securityexpert.nexus.ui2.persistence.device.configuration.JooqDeviceAdminAccountRepository;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportRunStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;

/**
 * V287 (Administrator accounts, ADM-01) on PostgreSQL: a device's rows of one source are replaced together and rows of another
 * source are left alone; the table refuses an unknown device, an unknown vocabulary value and a repeated key; every change is
 * audited with the account name, role and detail redacted; the module roles hold exactly the grants the migration names; and
 * {@code report_run.template_id} admits {@code ADM-01} and every id it admitted before. Synthetic values only.
 */
class DeviceAdminAccountSchemaTest {

    private static DeviceAdminAccount account(String name, String role, String auth) {
        return new DeviceAdminAccount(name, role, auth, "UNKNOWN", "UNKNOWN", "YES", "uid=0");
    }

    private static String device(Ui2PostgresFixture fixture) throws SQLException {
        try (Connection c = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(c);
            return Ui2Rows.insertDevice(c, credential, "ENROLLED");
        }
    }

    @Test
    void replaceSwapsOneSourceAtomicallyAndLeavesTheOtherSourceAlone() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("admin_accounts_replace")) {
            var repo = new JooqDeviceAdminAccountRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String deviceId = device(fixture);
            Instant first = Instant.parse("2026-11-30T08:00:00Z");
            Instant second = first.plus(Duration.ofHours(1));
            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("GAIA_USER",
                    List.of(account("synthetic-a", "adminRole", "LOCAL"), account("synthetic-b", "monitorRole", "LOCAL"))),
                    first, "worker-synthetic", "job_configuration_admin_accounts_replaced");
            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("CP_MGMT_ADMIN",
                    List.of(account("synthetic-m", "superuser", "LOCAL"))), first, "worker-synthetic", "test_other_source");
            assertEquals(3, repo.listForDevice(deviceId).size());

            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("GAIA_USER",
                    List.of(account("synthetic-b", "auditRole", "LOCAL"), account("synthetic-c", "adminRole", "LOCAL"))),
                    second, "worker-synthetic", "job_configuration_admin_accounts_replaced");
            var stored = repo.listForDevice(deviceId);
            assertEquals(List.of("CP_MGMT_ADMIN/synthetic-m", "GAIA_USER/synthetic-b", "GAIA_USER/synthetic-c"),
                    stored.stream().map(s -> s.source() + "/" + s.account().accountName()).toList(),
                    "synthetic-a is gone, synthetic-b and synthetic-c are the new set, the other source is untouched");
            assertEquals("auditRole", stored.get(1).account().role());
            assertEquals(second, stored.get(1).collectedAt());
            assertEquals(first, stored.get(0).collectedAt(), "the other source keeps its own collection time");

            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("GAIA_USER", List.of()), second, "worker-synthetic",
                    "job_configuration_admin_accounts_replaced");
            assertEquals(1, repo.listForDevice(deviceId).size(), "an empty snapshot is a statement: no account of that source");
            assertEquals(1, repo.listAll().size());
        }
    }

    @Test
    void theTableRefusesAnUnknownDeviceAVocabularyValueAndARepeatedKey() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("admin_accounts_constraints")) {
            var repo = new JooqDeviceAdminAccountRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertThrows(RuntimeException.class, () -> repo.replace("no-such-device", "check_point",
                    new AdminAccountSnapshot("GAIA_USER", List.of(account("synthetic-a", "r", "LOCAL"))), Instant.now(), "w", "a"),
                    "the device must exist");
            String deviceId = device(fixture);
            try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
                st.execute("select set_config('app.actor_fingerprint', 'synthetic', false), set_config('app.action_id', 'synthetic', false)");
                assertThrows(SQLException.class, () -> st.execute(insert(deviceId, "synthetic-1", "auth_source", "'KERBEROS'")));
                assertThrows(SQLException.class, () -> st.execute(insert(deviceId, "synthetic-2", "two_factor", "'MAYBE'")));
                assertThrows(SQLException.class, () -> st.execute(insert(deviceId, "synthetic-3", "password_set", "''")));
                st.execute(insert(deviceId, "synthetic-4", "two_factor", "'NO'"));
                assertThrows(SQLException.class, () -> st.execute(insert(deviceId, "synthetic-4", "two_factor", "'NO'")),
                        "(device, account name, source) is unique");
            }
        }
    }

    private static String insert(String deviceId, String name, String column, String value) {
        return "insert into device_admin_account(account_id, device_id, vendor, source, account_name, " + column
                + ", collected_at) values ('" + UUID.randomUUID() + "', '" + deviceId + "', 'check_point', 'GAIA_USER', '"
                + name + "', " + value + ", now())";
    }

    @Test
    void everyChangeIsAuditedWithNameRoleAndDetailRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("admin_accounts_audit")) {
            var repo = new JooqDeviceAdminAccountRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String deviceId = device(fixture);
            String name = "synthetic-name-" + UUID.randomUUID();
            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("GAIA_USER",
                    List.of(new DeviceAdminAccount(name, "synthetic-role-" + name, "LOCAL", "UNKNOWN", "UNKNOWN", "YES", "synthetic-detail-" + name))),
                    Instant.now(), "worker-synthetic", "job_configuration_admin_accounts_replaced");
            repo.replace(deviceId, "check_point", new AdminAccountSnapshot("GAIA_USER", List.of()), Instant.now(), "worker-synthetic",
                    "job_configuration_admin_accounts_replaced");
            int inserts = 0;
            int deletes = 0;
            try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement();
                    ResultSet rs = st.executeQuery("select operation, action_id, coalesce(after_state::text, '') || coalesce(before_state::text, '') "
                            + "from audit_log where table_name = 'device_admin_account'")) {
                while (rs.next()) {
                    assertEquals("job_configuration_admin_accounts_replaced", rs.getString(2));
                    assertFalse(rs.getString(3).contains(name), "the account name never reaches the audit log in clear");
                    assertTrue(rs.getString(3).contains("account_name"), "the column is listed, its value redacted");
                    if (rs.getString(1).equals("INSERT")) inserts++;
                    if (rs.getString(1).equals("DELETE")) deletes++;
                }
            }
            assertEquals(1, inserts);
            assertEquals(1, deletes);
        }
    }

    @Test
    void moduleRolesHoldExactlyTheGrantsTheMigrationNames() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("admin_accounts_grants")) {
            try (Connection c = fixture.adminDatabaseConnection(); Statement st = c.createStatement()) {
                List<String> wrong = new ArrayList<>();
                for (String role : Ui2PostgresFixture.MODULE_ROLES) {
                    for (String privilege : List.of("SELECT", "INSERT", "UPDATE", "DELETE")) {
                        boolean expected = switch (role) {
                            case "ui2_service" -> privilege.equals("SELECT");
                            case "ui2_configuration", "ui2_worker_general" -> !privilege.equals("UPDATE");
                            default -> false;
                        };
                        try (ResultSet rs = st.executeQuery("select has_table_privilege('" + role + "', 'public.device_admin_account', '"
                                + privilege + "')")) {
                            rs.next();
                            if (rs.getBoolean(1) != expected) wrong.add(role + " " + privilege + " expected " + expected);
                        } catch (SQLException missingRole) {
                            // a harness without that module role has nothing to check for it
                        }
                    }
                }
                assertEquals(List.of(), wrong);
                try (ResultSet rs = st.executeQuery("select count(*) from pg_proc p join pg_trigger t on t.tgfoid = p.oid "
                        + "where t.tgrelid = 'public.device_admin_account'::regclass and not t.tgisinternal "
                        + "and p.proname not in ('fn_audit_capture')")) {
                    rs.next();
                    assertEquals(0, rs.getInt(1), "no trigger function of its own: only the shared audit capture");
                }
            }
        }
    }

    @Test
    void adm01IsAdmittedTheOlderTemplateIdsStillAreAndAnyOtherIdIsRefused() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("reports_adm_template")) {
            var store = new JooqReportRunStore(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (String id : List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17", "ZM-01", "ACI-01", "ADM-01")) {
                RunRow row = queued(id);
                store.insertQueued(row);
                assertEquals(id, store.find(row.runId()).orElseThrow().templateId(), id + " is admitted");
            }
            for (String id : List.of("ADM-02", "ADM-1", "adm-01", "RPT-99", "")) {
                assertThrows(RuntimeException.class, () -> store.insertQueued(queued(id)), "'" + id + "' is refused");
            }
            try (var connection = fixture.adminDatabaseConnection();
                    var statement = connection.createStatement();
                    ResultSet rs = statement.executeQuery("select conname, convalidated, pg_get_constraintdef(oid) as def from pg_constraint "
                            + "where conrelid = 'public.report_run'::regclass and contype = 'c' and pg_get_constraintdef(oid) like '%template_id%'")) {
                List<String> names = new ArrayList<>();
                while (rs.next()) {
                    names.add(rs.getString("conname"));
                    assertTrue(rs.getBoolean("convalidated"), "the replacement CHECK is validated");
                    assertTrue(rs.getString("def").contains("'ADM-01'"));
                }
                assertEquals(List.of("chk_report_run_template_id"), names, "exactly one template CHECK, under its V270 name");
            }
        }
    }

    private static RunRow queued(String templateId) {
        Instant now = Instant.now();
        return new RunRow(UUID.randomUUID(), templateId, "QUEUED", "MASKED", "CSV", "{}", "{}", null, null, null,
                "synthetic-actor", now, null, now.plus(Duration.ofDays(30)));
    }
}
