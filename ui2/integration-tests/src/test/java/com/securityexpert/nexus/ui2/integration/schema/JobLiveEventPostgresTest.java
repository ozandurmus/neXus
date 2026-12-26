package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;

/** V461 on real PostgreSQL: lines count 1, 2, 3 per job, are never changed, and leave only through the 30-day prune. */
class JobLiveEventPostgresTest {

    @Test
    void linesAreNumberedPerJobAppendOnlyAndPrunedAfterThirtyDays() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("job_live_event")) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            String device;
            try (var connection = fixture.appConnection()) {
                device = Ui2Rows.insertDevice(connection, Ui2Rows.insertCredentialReference(connection), "ENROLLED");
            }
            var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
            for (String job : List.of("live-1", "live-2")) {
                jobs.insertRequestedIfAbsent(job, job, "cp_inventory_collect", device, "read", "cp_inventory_collect",
                        Ui2Rows.ACTOR, "fixture").orElseThrow();
            }
            var events = new JobLiveEventRepository(tx);
            events.append("live-1", "sent", "show-synthetic", "ref-1", null, null, null, null);
            events.append("live-2", "note", null, null, null, null, null, "other job");
            events.append("live-1", "answer", "show-synthetic", "ref-1", "Completed", 12L, 1500L, null);
            // A refused line leaves no hole in the numbering.
            assertThrows(RuntimeException.class, () -> events.append("live-1", "password", null, null, null, null, null, "x"));
            events.append("live-1", "note", null, null, null, null, null, "done");

            var all = events.after("live-1", 0, 10);
            assertEquals(List.of(1L, 2L, 3L), all.stream().map(JobLiveEventRepository.Line::seq).toList());
            assertEquals(List.of("sent", "answer", "note"), all.stream().map(JobLiveEventRepository.Line::kind).toList());
            assertEquals(12L, all.get(1).bytes());
            assertEquals(List.of(2L, 3L), events.after("live-1", 1, 10).stream().map(JobLiveEventRepository.Line::seq).toList());
            assertEquals(List.of(2L), events.after("live-1", 1, 1).stream().map(JobLiveEventRepository.Line::seq).toList());
            assertEquals(List.of(), events.after("live-1", 3, 10));
            assertEquals("REQUESTED", events.jobState("live-1").orElseThrow());
            assertEquals(true, events.jobState("no-such-job").isEmpty());

            try (Connection admin = fixture.adminDatabaseConnection(); Statement statement = admin.createStatement()) {
                assertThrows(SQLException.class, () -> statement.execute("update job_live_event set detail = 'changed'"));
                statement.execute("insert into job_live_event(job_id, seq, at, kind, detail) "
                        + "values ('live-2', 2, now() - interval '31 days', 'note', 'old')");
                statement.execute("SET ROLE ui2_policy");
                assertEquals("42501", assertThrows(SQLException.class,
                        () -> statement.execute("delete from job_live_event")).getSQLState());
                statement.execute("RESET ROLE");
                statement.execute("SET ROLE ui2_backup");
                statement.execute("select ui2_job_live_event_prune()");
                statement.execute("RESET ROLE");
            }
            assertEquals(List.of("other job"), events.after("live-2", 0, 10).stream().map(JobLiveEventRepository.Line::detail).toList());
            assertEquals(3, events.after("live-1", 0, 10).size());
            assertEquals(0L, events.prune());
        }
    }
}
