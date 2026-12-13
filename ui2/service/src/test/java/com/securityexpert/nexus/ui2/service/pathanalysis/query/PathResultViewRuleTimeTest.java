package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * The time-state projection of one rule row ({@link PathResultView#rule}): the allowlist the aiview and privacy rules rely on. A
 * schedule or object name, a comment or any other free text, in a key or in a value, never reaches the body.
 */
class PathResultViewRuleTimeTest {

    private static final String PLANTED = "ACME-SCHEDULE-FREE-TEXT-NAME";
    private static final Set<String> SCHEDULE_KEYS = Set.of("kind", "start", "end", "windows", "timezone", "timezoneKnown");
    private static final Set<String> WINDOW_KEYS = Set.of("days", "monthDays", "months", "start", "end");
    private static final Set<String> TIME_KEYS = Set.of("time_status", "expiring", "time_status_reason", "schedules");

    @Test
    void theRuleProjectionAllowsOnlyClosedWordsAndDatesNeverAFreeTextKeyOrValue() {
        Map<String, Object> schedule = new LinkedHashMap<>();
        schedule.put("kind", "recurring"); schedule.put("start", "2026-12-01T00:00"); schedule.put("end", "free text end");
        schedule.put("name", PLANTED); schedule.put("comment", PLANTED);
        schedule.put("windows", List.of(new LinkedHashMap<>(Map.of("days", List.of(1, 2), "monthDays", List.of(), "months", List.of(),
                "start", "09:00", "end", "17:00", "label", PLANTED))));
        schedule.put("timezone", "Europe/Istanbul"); schedule.put("timezoneKnown", true);
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("ruleId", "r9"); row.put("number", 9); row.put("name", "RULE-9"); row.put("action", "Accept");
        row.put("timeStatus", "bogus-word"); row.put("expiring", false); row.put("timeStatusReason", PLANTED);
        row.put("schedules", List.of(schedule));
        var out = PathResultView.rule(row, true);
        assertEquals("unknown", out.get("time_status"));
        assertFalse(out.containsKey("time_status_reason"), "only the closed zone word is carried");
        @SuppressWarnings("unchecked")
        var shown = ((List<Map<String, Object>>) out.get("schedules")).get(0);
        assertEquals(SCHEDULE_KEYS, shown.keySet());
        assertNull(shown.get("end"), "a value that is not a date is dropped");
        @SuppressWarnings("unchecked")
        var window = ((List<Map<String, Object>>) shown.get("windows")).get(0);
        assertEquals(WINDOW_KEYS, window.keySet());
        assertThat(out.toString()).doesNotContain(PLANTED);
        // A rule the lookup stamped "always" (or never stamped) gains nothing.
        row.put("timeStatus", "always");
        assertTrue(java.util.Collections.disjoint(PathResultView.rule(row, true).keySet(), TIME_KEYS));
        // A caller without policy_read keeps the state (closed words, no identity).
        row.put("timeStatus", "active");
        var withheld = PathResultView.rule(row, false);
        assertEquals("active", withheld.get("time_status"));
        assertEquals(PathResultView.RULE_WITHHELD, withheld.get("rule_identity"));
    }

}
