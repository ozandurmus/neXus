package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** A comparison reads with the used approval for an unclear job and for a settled one only. */
class DatabaseRunRecordsComparableTest {

    @Test
    void onlyAnUnclearOrASettledJobIsCompared() {
        assertTrue(DatabaseRunRecords.comparable("UNCLEAR", "COMMIT_UNCLEAR"));
        assertTrue(DatabaseRunRecords.comparable("STOPPED", "SETTLED"));
        assertFalse(DatabaseRunRecords.comparable("STOPPED", "TAKEN_BACK"));
        assertFalse(DatabaseRunRecords.comparable("STOPPED", null));
        assertFalse(DatabaseRunRecords.comparable("DONE", "SETTLED"));
    }
}
