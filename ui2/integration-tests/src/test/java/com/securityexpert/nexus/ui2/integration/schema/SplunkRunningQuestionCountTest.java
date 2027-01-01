package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.ResultSet;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.regex.Pattern;

import javax.sql.DataSource;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSettingsStore;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSearchLog.Result;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore.Settings;

/**
 * The deploy's count of running Splunk questions (module_deploy.py {@code LOG_QUESTIONS_SQL}), run on the audit rows the
 * services' log writes. The statement is read from the deploy tool itself, so the two cannot drift apart.
 */
class SplunkRunningQuestionCountTest {

    private static final String DEPLOY = "../../tools/delivery/module_deploy.py";

    @Test
    void aQuestionCountsFromItsStartUntilItEndsNormallyFailsOrIsCancelled() throws Exception {
        String quotes = "\"\"\"";
        var found = Pattern.compile("LOG_QUESTIONS_SQL = " + quotes + "(.*?)" + quotes, Pattern.DOTALL)
                .matcher(Files.readString(Path.of(DEPLOY)));
        assertEquals(true, found.find(), "the deploy tool holds the statement");
        String sql = found.group(1);
        try (var fixture = Ui2PostgresFixture.create("splunk_running")) {
            fixture.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            new JooqSplunkSettingsStore(transactions).save("actor-synthetic", new Settings("splunk.example", 8089, true,
                    "svc-synthetic", "checkpoint", "cp_log", null));
            var log = new JooqSplunkSearchLog(transactions);
            var data = fixture.appDataSource();
            Instant started = Instant.now().minus(1, ChronoUnit.HOURS);
            assertEquals(0, running(data, sql, started));

            for (Result end : new Result[] {Result.DONE, Result.PARTIAL, Result.FAILED, Result.CANCELLED}) {
                log.record("actor-one", Result.STARTED, "7d", 42, null);
                assertEquals(1, running(data, sql, started), end.name());
                log.record("actor-one", end, "7d", 42, null);
                assertEquals(0, running(data, sql, started), end.name());
            }
            for (Result end : new Result[] {Result.DONE, Result.FAILED, Result.CANCELLED}) {
                log.recordRule("actor-one", Result.STARTED, "uid-synthetic", "31d", null);
                assertEquals(1, running(data, sql, started), end.name());
                log.recordRule("actor-one", end, "uid-synthetic", "31d", null);
                assertEquals(0, running(data, sql, started), end.name());
            }
            log.record("actor-one", Result.REFUSED, "7d", 16, null);
            log.recordRule("actor-one", Result.REFUSED, "-", "31d", null);
            assertEquals(0, running(data, sql, started), "a refused question was never sent");

            // Two persons; one person's new question replaced the earlier one, whose end row comes after the new start.
            log.record("actor-two", Result.STARTED, "7d", 42, null);
            log.recordRule("actor-one", Result.STARTED, "uid-synthetic", "31d", null);
            log.recordRule("actor-one", Result.STARTED, "uid-synthetic", "7d", null);
            log.recordRule("actor-one", Result.CANCELLED, "uid-synthetic", "31d", null);
            assertEquals(2, running(data, sql, started));

            // Rows from before the running service started belong to a process that is gone.
            assertEquals(0, running(data, sql, Instant.now().plus(1, ChronoUnit.MINUTES)));
        }
    }

    private static int running(DataSource data, String sql, Instant serviceStarted) throws Exception {
        String asked = sql.replace("{since}", serviceStarted.truncatedTo(ChronoUnit.SECONDS).toString());
        try (var db = data.getConnection(); var statement = db.createStatement();
                ResultSet rs = statement.executeQuery(asked)) {
            rs.next();
            return rs.getInt(1);
        }
    }
}
