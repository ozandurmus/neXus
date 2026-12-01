package com.securityexpert.nexus.ui2.persistence.jobrecords;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.BusinessHours;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/**
 * What the claim sends the database for an event-triggered job (PO 2026-11-26 Q6 safeguard 1): outside every window the
 * cheap read sees an exempt job and the claim statement runs, with the 01:45-03:00 Istanbul blackout of the clock's day.
 */
class EventTriggerClaimBindingsTest {

    @Test
    void outsideTheWindowAnExemptJobMakesTheClaimRunWithTheBlackoutOfTheClockDay() {
        // 10:30 Europe/Istanbul (UTC+3) on 2026-10-08: outside every 00/06/12/18 window of 60 minutes.
        var policy = new JobWindowPolicy(Clock.fixed(Instant.parse("2026-10-08T07:30:00Z"), ZoneOffset.UTC), 60,
                new BusinessHours(BusinessHours.DEFAULT_START, BusinessHours.DEFAULT_END));
        List<String> queries = new ArrayList<>();
        List<Object> bindings = new ArrayList<>();
        var db = DSL.using(SQLDialect.POSTGRES);
        var sql = DSL.using(new MockConnection(query -> {
            queries.add(query.sql());
            bindings.addAll(Arrays.asList(query.bindings()));
            return new MockResult[] {new MockResult(0, query.sql().startsWith("select 1 as queued")
                    ? db.fetchFromStringData(new String[] {"queued"}, new String[] {"1"})
                    : db.fetchFromStringData(new String[] {"job_id", "lease_epoch"}))};
        }), SQLDialect.POSTGRES);
        TransactionBoundary database = new TransactionBoundary() {
            @Override public <T> T inTransaction(Function<DSLContext, T> work) { return work.apply(sql); }
        };
        assertTrue(new JooqJobLeaseDao(database, policy).claimNext("general-synthetic", List.of("cp_policy_collect"),
                Duration.ofMinutes(10)).isEmpty());
        assertTrue(queries.get(0).startsWith("select 1 as queued")
                && queries.get(0).contains("window_bypass_role is not null")
                && queries.get(0).contains("trigger_window_exemption is not null"),
                "the read finds an administrator's job and an exempt job");
        assertTrue(queries.stream().anyMatch(q -> q.startsWith("WITH inventory_claim_lock")), "the claim statement ran");
        // jOOQ's PostgreSQL binding converts OffsetDateTime to a JDBC timestamp string.
        assertEquals(1, Collections.frequency(bindings, "2026-10-08 01:45:00+03:00"), "blackout start");
        // 03:00 is also the end of the 02:00 backup window ({5}, three placeholders): three binds plus the blackout end.
        assertEquals(4, Collections.frequency(bindings, "2026-10-08 03:00:00+03:00"), "blackout end");
    }
}
