package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication;
import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication.Account;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;

/**
 * No listed read starts work (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md section 3.2): every listed route is read with a
 * real-names account, whose reads would start a map rebuild if it counted as a person, and afterwards there is no new job, no
 * map snapshot and no new row in any table but the record of the API itself.
 */
class ReadOnlyApiNoWorkTest {

    /** The record of every request, the first use of a key and its audit row. */
    private static final Set<String> RECORD = Set.of("api_account_usage", "api_account_key_address", "audit_log");

    private static ReadOnlyApiTestApplication app;
    private static final AtomicInteger REFRESH_CHECKS = new AtomicInteger();
    private static Map<String, Long> before;
    private static Map<String, Long> after;
    private static int reads;

    @BeforeAll
    static void readEveryRouteTwice() throws Exception {
        app = new ReadOnlyApiTestApplication("read_api_no_work");
        Account real = app.account("REAL", 6000, 600, 8);
        app.context.getBean(TopologyService.class).attachRefreshTrigger(REFRESH_CHECKS::incrementAndGet);
        // What the start of the application writes in the background is over when two looks are the same.
        before = app.rowsOfEveryTable();
        for (int look = 0; look < 20; look++) {
            Thread.sleep(500);
            Map<String, Long> next = app.rowsOfEveryTable();
            if (next.equals(before)) break;
            before = next;
        }
        for (int round = 0; round < 2; round++) {
            for (String target : app.targets().values()) {
                assertEquals(200, app.get(target, real).statusCode(), target);
                reads++;
            }
        }
        Thread.sleep(2_000);
        after = app.rowsOfEveryTable();
    }

    @AfterAll
    static void close() throws IOException {
        if (app != null) app.close();
    }

    @Test
    void noJobIsMadeAndTheMapIsNotRebuilt() {
        assertEquals(before.get("jobs"), after.get("jobs"));
        assertEquals(before.get("topology_snapshot"), after.get("topology_snapshot"));
        assertEquals(0, REFRESH_CHECKS.get());
        app.context.getBean(TopologyService.class).requestRefreshCheck();
        assertEquals(1, REFRESH_CHECKS.get(), "the look that found nothing would have seen one");
    }

    @Test
    void everyReadIsOneUsageRow() {
        assertTrue(reads > 40);
        assertEquals(before.get("api_account_usage") + reads, after.get("api_account_usage"));
        assertEquals(before.get("api_account_key_address") + 1, after.get("api_account_key_address"));
        assertEquals(before.get("audit_log") + 1, after.get("audit_log"), "only the first use of the key is audited");
    }

    /** The number of a failing test is the place of the table in the alphabet of all tables, from 1. */
    @TestFactory
    List<DynamicTest> noOtherTableGetsARow() {
        assertTrue(after.size() > 100, "the tables were counted");
        List<DynamicTest> tests = new ArrayList<>();
        int number = 0;
        for (String table : new TreeSet<>(after.keySet())) {
            number++;
            if (RECORD.contains(table)) continue;
            tests.add(DynamicTest.dynamicTest("[" + number + "] " + table,
                    () -> assertEquals(before.get(table), after.get(table), table)));
        }
        return tests;
    }
}
