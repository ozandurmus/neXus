package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.*;

/** The time cell of an upload: epoch, ISO instant, ISO date-time with a numeric zone offset, a multivalue written twice; never a guessed zone. */
class OfflineTimeValueTest {
    static final Instant UTC_MORNING = Instant.parse("2026-11-30T06:05:44Z");

    @Test void acceptedFormsGiveTheExactInstant() {
        var expected = new LinkedHashMap<String, Instant>();
        expected.put("2026-11-30T06:05:44Z", UTC_MORNING);
        expected.put("2026-11-30T09:05:44+03:00", UTC_MORNING);
        expected.put("2026-11-30T09:05:44+0300", UTC_MORNING);
        expected.put("2026-11-30T09:05:44+03", UTC_MORNING);
        expected.put("2026-11-30T01:05:44-0500", UTC_MORNING);
        expected.put("2026-11-30T01:05:44-05:00", UTC_MORNING);
        expected.put("2026-11-30T01:05:44-05", UTC_MORNING);
        expected.put("2026-11-30T11:35:44+05:30", UTC_MORNING);
        expected.put("2026-11-30T09:05:44.5+0300", UTC_MORNING.plusMillis(500));
        expected.put("2026-11-30T09:05:44.123+0300", UTC_MORNING.plusMillis(123));
        expected.put("2026-11-30T09:05:44.123456789+03:00", UTC_MORNING.plusNanos(123_456_789));
        expected.put("2026-11-30T06:05:44.250Z", UTC_MORNING.plusMillis(250));
        expected.put("1796018744", Instant.ofEpochSecond(1796018744L));
        expected.put("1796018744123", Instant.ofEpochMilli(1796018744123L));
        expected.put("1796018744\n1796018744", Instant.ofEpochSecond(1796018744L));
        expected.put("1796018744\r\n1796018744", Instant.ofEpochSecond(1796018744L));
        expected.put("1796018744\n 1796018744 \n1796018744", Instant.ofEpochSecond(1796018744L));
        expected.put("2026-11-30T09:05:44.000+0300\n2026-11-30T09:05:44.000+0300", UTC_MORNING);
        expected.forEach((text, instant) -> assertEquals(instant, OfflineTimeValue.parse(text), text));
    }
    @Test void everyOtherFormIsRefused() {
        for (String bad : new String[]{"2026-11-30T09:05:44", "2026-11-30T09:05:44.123", "1796018744\n1796018745", "1796018744\n1796018744\n1796018745",
                "1796018744\n1796018745\n1796018744", "", "   ", "\n", "17960187441", "2026-11-30T09:05:44+2500", "2026-11-30T09:05:44+0360",
                "2026-11-30", "2026-11-30T09:05:44Z extra", "2026-11-30T09:05:44+0300 extra", "2026-11-30 09:05:44+0300", "2026-11-30T09:05:44.+0300",
                "2026-11-30T09:05:44.1234567890+0300", "2026-02-30T09:05:44+0300", "2026-11-30T09:05:44+3", "2026-11-30T09:05:44+03:0", "not-a-time",
                "1796018744\n\n1796018744"})
            assertThrows(IllegalArgumentException.class, () -> OfflineTimeValue.parse(bad), bad);
        assertThrows(IllegalArgumentException.class, () -> OfflineTimeValue.parse(null));
    }
}
