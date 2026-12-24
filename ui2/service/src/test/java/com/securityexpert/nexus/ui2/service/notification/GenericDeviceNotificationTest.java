package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Map;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

/** The Generic Devices alert: a change of connection state is named once, never a check. */
class GenericDeviceNotificationTest {

    private static NotificationMailRouter.Batch collect(String state, String lastResult, String announced) throws Exception {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        DSLContext fixture = DSL.using(new MockConnection(ctx -> {
            Result<Record> result = ctx.sql().contains("from generic_device_connection")
                    ? create.fetchFromStringData(new String[] { "target_device_id", "connection_state", "last_result",
                            "state_changed_at", "observed_hostname", "device_name", "announced" },
                            new String[] { "dev-1", state, lastResult, "2026-12-24 06:00:00", "SW-TANGO-04", "SW-TANGO-04",
                                    announced })
                    : create.fetchFromStringData(new String[][] { { "empty" } });
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        return NotificationMailRouter.collect(fixture, "generic_device_connection", 10,
                Instant.parse("2026-12-24T05:00:00Z"), NotificationIdentity.raw());
    }

    @Test
    void aDeviceThatTurnedNotReachableIsNamedWithTheReason() throws Exception {
        var batch = collect("NOT_REACHABLE", "CERTIFICATE_CHANGED", null);
        assertEquals(1, batch.lines().size());
        assertTrue(batch.lines().get(0).contains("SW-TANGO-04  not reachable  certificate changed"), batch.lines().get(0));
        assertEquals(Map.of("gdc:dev-1", "unreachable"), batch.state());
    }

    @Test
    void theFirstGoodCheckAfterwardsNamesItOnceAsReachableAgain() throws Exception {
        var batch = collect("REACHABLE", "REACHABLE", "unreachable");
        assertEquals(1, batch.lines().size());
        assertTrue(batch.lines().get(0).contains("reachable again"), batch.lines().get(0));
        assertEquals(Map.of("gdc:dev-1", "reachable"), batch.state());
    }

    @Test
    void nothingIsSentWhileTheAnnouncedStateStillHoldsAlsoAfterARestart() throws Exception {
        // The announced state is in the database: a fresh router reads it and repeats nothing.
        assertTrue(collect("NOT_REACHABLE", "TIMEOUT", "unreachable").lines().isEmpty());
        assertTrue(collect("REACHABLE", "REACHABLE", "reachable").lines().isEmpty());
        assertTrue(collect("REACHABLE", "REACHABLE", null).lines().isEmpty(), "a first good check is no news");
        assertTrue(collect("UNKNOWN", "TIMEOUT", null).lines().isEmpty(), "one failure sends nothing");
    }
}
