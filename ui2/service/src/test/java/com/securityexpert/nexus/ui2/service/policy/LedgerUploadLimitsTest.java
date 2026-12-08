package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class LedgerUploadLimitsTest {
    private static final Path SOURCE = Path.of(
            "src/main/java/com/securityexpert/nexus/ui2/service/policy/LedgerUploadLimits.java");

    @Test
    void ledgerLimitsNeverFallBelowTheOneOffLimits() {
        assertTrue(LedgerUploadLimits.MAX_ROWS >= OfflineCsv.MAX_ROWS);
        assertTrue(LedgerUploadLimits.MAX_BYTES >= OfflineCsv.MAX_BYTES);
        assertTrue(LedgerUploadLimits.MAX_COMPRESSED_BYTES >= OfflineCsv.MAX_BYTES);
        assertEquals(100_000_000L, OfflineCsv.MAX_BYTES);
        assertEquals(2_000_000, OfflineCsv.MAX_ROWS);
    }

    @Test
    void theRowLimitFitsTheStatedWallTimeBudgetAtTheLargestMeasuredShape() {
        long secondsPerMillionRowsAt1000Rules = 108;
        assertTrue(LedgerUploadLimits.MAX_ROWS / 1_000_000L * secondsPerMillionRowsAt1000Rules
                <= LedgerUploadLimits.WALL_TIME_BUDGET_SECONDS);
    }

    @Test
    void theDefaultsLieInsideTheSettableBoundsAndAboveTheOneOffLimits() {
        assertTrue(LedgerUploadLimits.MAX_ROWS >= LedgerUploadLimits.MIN_ROWS && LedgerUploadLimits.MAX_ROWS <= LedgerUploadLimits.CEILING_ROWS);
        assertTrue(LedgerUploadLimits.MAX_BYTES >= LedgerUploadLimits.MIN_BYTES && LedgerUploadLimits.MAX_BYTES <= LedgerUploadLimits.CEILING_BYTES);
        assertTrue(LedgerUploadLimits.MIN_ROWS > 0 && LedgerUploadLimits.MIN_BYTES > 0);
        assertTrue(LedgerUploadLimits.MAX_ROWS > OfflineCsv.MAX_ROWS && LedgerUploadLimits.MAX_BYTES > OfflineCsv.MAX_BYTES);
        assertEquals(20_000_000L, LedgerUploadLimits.CEILING_ROWS);
        assertEquals(1_000_000_000L, LedgerUploadLimits.CEILING_BYTES);
        assertEquals(LedgerUploadLimits.MAX_COMPRESSED_BYTES, LedgerUploadLimits.MAX_BYTES / LedgerUploadLimits.COMPRESSED_DIVISOR);
        var defaults = LedgerUploadLimits.defaults();
        assertEquals(new LedgerUploadLimits.Current(10_000_000L, 1_000_000_000L, 250_000_000L, LedgerUploadLimits.Source.DEFAULT), defaults);
        assertEquals(defaults, LedgerUploadLimits.of(10_000_000L, 1_000_000_000L));
    }

    @Test
    void theLimitsCiteTheMeasurementRecord() throws Exception {
        String source = Files.readString(SOURCE);
        assertTrue(source.contains("ROU_MEMORY_MEASUREMENT_2026_11_30.md"), "record citation");
        assertTrue(source.contains("ROU-L14"), "ROU-L14 citation");
        for (String constant : new String[] {"MAX_ROWS", "MAX_BYTES", "MAX_COMPRESSED_BYTES"}) {
            int at = source.indexOf("public static final long " + constant);
            assertTrue(at > 0, constant);
            String before = source.substring(Math.max(0, source.lastIndexOf("/**", at)), at);
            assertTrue(before.contains("record"), constant + " Javadoc cites the record");
        }
    }
}
