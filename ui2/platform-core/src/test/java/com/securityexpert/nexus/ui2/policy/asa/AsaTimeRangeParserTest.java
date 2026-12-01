package com.securityexpert.nexus.ui2.policy.asa;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AsaTimeRangeParserTest {

    private static final String CONFIG = """
            : Saved
            ASA Version 9.18(4)22
            !
            interface GigabitEthernet0/0
             nameif outside
             security-level 0
            !
            time-range TR-TANGO-01
             absolute start 7:59 2 january 2026 end 18:00 31 december 2026
            !
            time-range TR-TANGO-02
             periodic daily 08:00 to 17:00
            !
            time-range TR-TANGO-03
             absolute start 00:00 1 June 2026
            !
            time-range TR-TANGO-04
             absolute start 00:00 1 June 2026
            time-range TR-TANGO-04
             absolute start 00:00 1 July 2026
            !
            access-list ACL-OUTSIDE remark Rule with absolute range
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.10 any time-range TR-TANGO-01
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.11 any time-range TR-TANGO-02
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.12 any time-range TR-TANGO-03
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.13 any time-range TR-TANGO-04
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.14 any time-range TR-TANGO-99
            access-list ACL-OUTSIDE extended permit ip host 192.0.2.15 any
            !
            access-group ACL-OUTSIDE in interface outside
            """;

    private static PolicySchedule scheduleOf(PolicySnapshot snapshot, int ruleIndex) {
        Rule rule = snapshot.sections().get(0).rules().get(ruleIndex);
        String ref = rule.extras().get("schedule").get(0);
        PolicyObject object = snapshot.objects().get(ref);
        assertNotNull(object);
        assertEquals("schedule", object.type());
        return object.schedule();
    }

    @Test
    void absoluteRangeMapsToOneTimeScheduleWithDates() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        PolicySchedule schedule = scheduleOf(snapshot, 0);
        assertEquals("one-time", schedule.kind());
        assertEquals("2026-01-02T07:59", schedule.start());
        assertEquals("2026-12-31T18:00", schedule.end());
        assertTrue(schedule.windows().isEmpty());
    }

    @Test
    void periodicFormIsNotMappedAndReadsUnknown() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        assertEquals("unknown", scheduleOf(snapshot, 1).kind());
    }

    @Test
    void startOnlyAbsoluteRangeHasNoEnd() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        PolicySchedule schedule = scheduleOf(snapshot, 2);
        assertEquals("one-time", schedule.kind());
        assertEquals("2026-06-01T00:00", schedule.start());
        assertNull(schedule.end());
    }

    @Test
    void duplicateDefinitionReadsUnknown() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        assertEquals("unknown", scheduleOf(snapshot, 3).kind());
    }

    @Test
    void missingDefinitionReadsUnknown() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        assertEquals("unknown", scheduleOf(snapshot, 4).kind());
    }

    @Test
    void ruleWithoutTimeRangeHasNoScheduleAndKeepsTimeExtraForRangedRules() {
        PolicySnapshot snapshot = AsaPolicyMapper.map(
                "dev-asa-01", "FW-TANGO-04", "2026-12-01T10:00:00Z", "artefact-01", AsaConfigPolicyParser.parse(CONFIG));
        Rule plain = snapshot.sections().get(0).rules().get(5);
        assertFalse(plain.extras().containsKey("schedule"));
        assertFalse(plain.extras().containsKey("time"));
        Rule ranged = snapshot.sections().get(0).rules().get(0);
        assertEquals("TR-TANGO-01", ranged.extras().get("time").get(0));
    }

    @Test
    void rangeNamesAreNotStoredAsSchedulesWhenUnparsedDefinitionIsDuplicated() {
        AsaPolicyConfig parsed = AsaConfigPolicyParser.parse(CONFIG);
        assertTrue(parsed.duplicateTimeRanges().contains("TR-TANGO-04"));
        assertTrue(parsed.timeRanges().containsKey("TR-TANGO-01"));
    }
}
