package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportRunStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;

/**
 * V285 (ACI step 1 CSV export): {@code report_run.template_id} admits {@code ACI-01} and every template id it admitted
 * before (V190, V270, V277), refuses any other id, and the one named CHECK is validated, on PostgreSQL. Synthetic values only.
 */
class ReportsCutoverAssessmentTemplateSchemaTest {

    private static RunRow queued(String templateId) {
        Instant now = Instant.now();
        return new RunRow(UUID.randomUUID(), templateId, "QUEUED", "MASKED", "CSV", "{}", "{}", null, null, null,
                "synthetic-actor", now, null, now.plus(Duration.ofDays(30)));
    }

    @Test
    void aci01IsAdmittedTheOlderTemplateIdsStillAreAndAnyOtherIdIsRefused() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("reports_aci_template")) {
            var store = new JooqReportRunStore(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            for (String id : List.of("RPT-01", "RPT-02", "RPT-03", "RPT-05", "RPT-17", "ZM-01", "ACI-01")) {
                RunRow row = queued(id);
                store.insertQueued(row);
                assertEquals(id, store.find(row.runId()).orElseThrow().templateId(), id + " is admitted");
            }
            for (String id : List.of("ACI-02", "ACI-1", "aci-01", "RPT-99", "")) {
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
                    assertTrue(rs.getString("def").contains("'ACI-01'"));
                }
                assertEquals(List.of("chk_report_run_template_id"), names, "exactly one template CHECK, under its V270 name");
            }
        }
    }
}
