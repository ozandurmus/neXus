package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;

/** The ledger housekeeping job is thin: one fold, one retention pass, on the UTC ledger day, a failure of one never stops the other. */
class RouLedgerMaintenanceTest {
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-30T23:30:00Z"), ZoneOffset.UTC);

    private static RouLedgerRepository stub(List<String> calls, boolean failFold, boolean failRetain) {
        InvocationHandler handler = (proxy, method, args) -> {
            switch (method.getName()) {
                case "fold" -> {
                    calls.add("fold " + args[0] + " " + args[1] + " " + args[2]);
                    if (failFold) throw new IllegalStateException("synthetic");
                    return new RouLedgerRepository.FoldResult(0, 0, 0, 0);
                }
                case "retain" -> {
                    calls.add("retain " + args[0] + " " + args[1] + " " + args[2] + " " + args[3]);
                    if (failRetain) throw new IllegalStateException("synthetic");
                    return new RouLedgerRepository.RetentionResult(0, 0, 0, 0, 0);
                }
                default -> throw new UnsupportedOperationException(method.getName());
            }
        };
        return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
                new Class<?>[] {RouLedgerRepository.class}, handler);
    }

    @Test
    void aPassFoldsThenRetainsOnTheUtcLedgerDayUnderTheSystemActor() {
        List<String> calls = new ArrayList<>();
        assertTrue(new RouLedgerMaintenance(stub(calls, false, false), true, CLOCK).pass());
        assertEquals(List.of("fold " + RouLedgerMaintenance.ACTOR + " " + LocalDate.of(2026, 11, 30) + " null",
                "retain " + RouLedgerMaintenance.ACTOR + " 2026-11-30T23:30:00Z " + LocalDate.of(2026, 11, 30) + " null"), calls);
    }

    @Test
    void aFailedFoldDoesNotStopRetentionAndTheNextTickRetries() {
        List<String> calls = new ArrayList<>();
        assertFalse(new RouLedgerMaintenance(stub(calls, true, false), true, CLOCK).pass());
        assertEquals(2, calls.size());
        calls.clear();
        assertFalse(new RouLedgerMaintenance(stub(calls, false, true), true, CLOCK).pass());
        assertEquals(2, calls.size());
    }

    @Test
    void aDisabledJobDoesNothing() {
        List<String> calls = new ArrayList<>();
        new RouLedgerMaintenance(stub(calls, false, false), false, CLOCK).tick();
        assertTrue(calls.isEmpty());
    }
}
