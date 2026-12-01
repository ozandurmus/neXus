package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.RuleLogSetting;

/** The closed log-setting table of amendment 6.5 (ROU-L5): only the rows the amendment proves; everything else is UNKNOWN. */
class RouLogSettingTableTest {
    private static final RouLogSettingTable TABLE = new RouLogSettingTable();
    private static final Cell NONE = new Cell(List.of(), false);

    private static Rule rule(String log, Map<String, List<String>> extras) {
        return new Rule("rule-1", "uuid-1", 1, "RULE-ALPHA", true, NONE, NONE, NONE, NONE, "Accept", log, "", extras);
    }

    private static RuleLogSetting classify(String vendor, String log) {
        return TABLE.classify(vendor, rule(log, Map.of()));
    }

    @Test
    void fortiGate() {
        assertEquals(RuleLogSetting.OFF, classify("FGT", "disable"));
        assertEquals(RuleLogSetting.LOGGED, classify("FGT", "all"));
        assertEquals(RuleLogSetting.OFF, classify("FGT", "utm"), "utm logs only sessions with a security event: absence proves nothing");
        assertEquals(RuleLogSetting.UNKNOWN, classify("FGT", ""));
        assertEquals(RuleLogSetting.UNKNOWN, classify("FGT", null));
        assertEquals(RuleLogSetting.UNKNOWN, classify("FGT", "ALL"), "no case fold");
        assertEquals(RuleLogSetting.UNKNOWN, classify("FGT", "all "), "no trim");
    }

    @Test
    void paloAlto() {
        Map<String, List<String>> profile = Map.of("log-setting", List.of("PROFILE-1"));
        assertEquals(RuleLogSetting.OFF, TABLE.classify("PAN", rule("start=no, end=no", Map.of())));
        assertEquals(RuleLogSetting.OFF, TABLE.classify("PAN", rule("start=no, end=no", profile)));
        assertEquals(RuleLogSetting.LOGGED, TABLE.classify("PAN", rule("start=no, end=yes", profile)));
        assertEquals(RuleLogSetting.LOGGED, TABLE.classify("PAN", rule("start=yes, end=yes", profile)));
        assertEquals(RuleLogSetting.UNKNOWN, TABLE.classify("PAN", rule("start=no, end=yes", Map.of())), "no log-setting profile: a firewall-local log need not reach the export");
        assertEquals(RuleLogSetting.UNKNOWN, TABLE.classify("PAN", rule("start=yes, end=no", profile)), "start only is not in the table");
        assertEquals(RuleLogSetting.UNKNOWN, TABLE.classify("PAN", rule("start=UNKNOWN, end=UNKNOWN", profile)));
        assertEquals(RuleLogSetting.UNKNOWN, TABLE.classify("PAN", rule("garbage", profile)));
    }

    @Test
    void checkPointOnlyNoneIsOffAndNoTrackValueIsGuessedAsLogged() {
        assertEquals(RuleLogSetting.OFF, classify("CP", "None"));
        assertTrue(RouLogSettingTable.AMENDMENT.cpLogged().isEmpty(), "the logged set waits for the L2 measurement record");
        for (String track : List.of("Log", "Detailed Log", "Extended Log", "Account", "Alert", "UNKNOWN", "none", "")) {
            assertEquals(RuleLogSetting.UNKNOWN, classify("CP", track), track);
        }
    }

    @Test
    void aSaIsOutOfTheLedgerAndAnUnknownVendorIsUnknown() {
        assertEquals(RuleLogSetting.UNKNOWN, classify("ASA", "log"));
        assertEquals(RuleLogSetting.UNKNOWN, classify("ASA", ""));
        assertEquals(RuleLogSetting.UNKNOWN, classify("OTHER", "all"));
        assertEquals(RuleLogSetting.UNKNOWN, classify(null, "all"));
    }

    @Test
    void anOverrideReplacesTheConstantsForTests() {
        var measured = new RouLogSettingTable(new RouLogSettingTable.Values(Set.of(), Set.of(), Set.of("None"), Set.of("Log"), Set.of(), Set.of()));
        assertEquals(RuleLogSetting.LOGGED, measured.classify("CP", rule("Log", Map.of())));
        assertEquals(RuleLogSetting.UNKNOWN, measured.classify("FGT", rule("all", Map.of())));
        assertEquals(RuleLogSetting.UNKNOWN, TABLE.classify("CP", rule("Log", Map.of())), "the default table is unchanged");
    }
}
