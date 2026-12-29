package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLeftLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLeftLock.Entry;

/** When an ended job is offered the release of its lock: the ledger alone says so. */
class RuleChangeLeftLockTest {

    private static final Map<Integer, String> GROUPS = Map.of(1, "DG-TANGO", 2, "DG-TANGO", 3, "DG-SIERRA");

    private static Entry add(int batch, String outcome) {
        return new Entry(batch, "LOCK_ADD", outcome);
    }

    private static Entry remove(int batch, String outcome) {
        return new Entry(batch, "LOCK_REMOVE", outcome);
    }

    private static List<Integer> left(Entry... ledger) {
        return RuleChangeLeftLock.batches(GROUPS, List.of(ledger));
    }

    @Test
    void anAcceptedAddWithoutALaterAcceptedRemovalLeavesALockOnRecord() {
        assertEquals(List.of(1), left(add(1, "ACCEPTED")));
        assertEquals(List.of(1), left(add(1, "ACCEPTED"), remove(1, "REFUSED")));
        assertEquals(List.of(1), left(add(1, "ACCEPTED"), remove(1, "UNCLEAR")));
        assertEquals(List.of(1), left(add(1, "ACCEPTED"), remove(1, null)));
        assertEquals(List.of(), left(add(1, "ACCEPTED"), remove(1, "ACCEPTED")));
        assertEquals(List.of(), left(add(1, "REFUSED")));
        assertEquals(List.of(), left(add(1, "UNCLEAR")));
        assertEquals(List.of(), left());
    }

    @Test
    void theLockIsCountedPerDeviceGroup() {
        assertEquals(List.of(), left(add(1, "ACCEPTED"), remove(2, "ACCEPTED")), "one group, one lock");
        assertEquals(List.of(2, 3), left(add(1, "ACCEPTED"), remove(1, "ACCEPTED"), add(2, "ACCEPTED"),
                add(3, "ACCEPTED")));
    }
}
