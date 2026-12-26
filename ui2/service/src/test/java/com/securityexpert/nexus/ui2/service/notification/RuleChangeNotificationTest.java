package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

/** Contract section 9: the rule change mails carry counts and a link, and a failed mail touches no job. */
class RuleChangeNotificationTest {

    private static DSLContext fixture(List<String> statements, String state, int committed, String announced) {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        return DSL.using(new MockConnection(ctx -> {
            statements.add(ctx.sql());
            Result<Record> result = create.fetchFromStringData(new String[] { "job_id", "state", "typed_count",
                    "batches", "committed", "changed_at", "announced" },
                    new String[] { "job-1", state, "3", "2", String.valueOf(committed), "2026-12-26 22:00:00", announced });
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
    }

    private static NotificationMailRouter.Batch collect(String state, int committed, String announced) throws IOException {
        return NotificationMailRouter.collect(fixture(new ArrayList<>(), state, committed, announced), "rule_change", 0,
                Instant.parse("2026-12-26T05:00:00Z"), NotificationIdentity.raw());
    }

    @Test
    void eachRecordedStepIsAnnouncedOnceWithCountsAndALink() throws Exception {
        var started = collect("RUNNING", 0, null);
        assertEquals(1, started.lines().size());
        assertTrue(started.lines().get(0).endsWith(
                "started  rules: 3  batches committed: 0 of 2  /m/change/rule-jobs/job-1"), started.lines().get(0));
        assertEquals(Map.of("rcj:job-1", "RUNNING|0"), started.state());

        assertTrue(collect("RUNNING", 1, "RUNNING|0").lines().get(0).contains("batch committed"));
        assertTrue(collect("WAITING_FOR_PERSON", 1, "RUNNING|1").lines().get(0).contains("waiting for a person"));
        assertTrue(collect("UNCLEAR", 1, "RUNNING|1").lines().get(0).contains("unclear"));
        assertTrue(collect("STOPPED", 1, "RUNNING|1").lines().get(0).contains("stopped"));
        assertTrue(collect("DONE", 2, "RUNNING|1").lines().get(1).contains("finished"));
        assertTrue(collect("DONE", 2, "DONE|2").lines().isEmpty());
        // A job that started and finished between two passes still reports the start.
        assertEquals(3, collect("DONE", 2, null).lines().size());
    }

    @Test
    void theMailHoldsNothingButEventCountsAndTheLink() throws Exception {
        var mail = NotificationMailTemplate.render("rule_change", collect("DONE", 2, "RUNNING|1"), "Overwatch",
                "https://overwatch.example.test", "test");
        assertTrue(mail.text().contains("/m/change/rule-jobs/job-1"), mail.text());
        assertTrue(mail.subject().contains("Rule changes: 2 event(s)"), mail.subject());
    }

    @Test
    void collectingOnlyReadsSoAFailedMailCannotChangeAJob() throws Exception {
        List<String> statements = new ArrayList<>();
        var batch = NotificationMailRouter.collect(fixture(statements, "DONE", 2, "RUNNING|1"), "rule_change", 0,
                Instant.EPOCH, NotificationIdentity.raw());
        assertFalse(batch.lines().isEmpty());
        // The router stores the announced state only after the relay accepted the mail.
        assertTrue(statements.stream().allMatch(sql -> sql.startsWith("select")), statements.toString());
    }
}
