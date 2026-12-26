package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.Arrays;
import java.util.List;

/** The request lines an approval covers (contract section 5), per vendor and action, as their gate ids. */
public final class RuleChangeRequestLines {

    private RuleChangeRequestLines() {
    }

    /**
     * Palo Alto: reads, lock, the one write of the action, commit (the same list the run admits before it starts).
     * Check Point: every line, until its run fixes the list per action.
     */
    public static List<String> gateIds(RuleChangeVendor vendor, String action) {
        if (vendor == RuleChangeVendor.CHECK_POINT) {
            return Arrays.stream(RuleChangeRequestLine.values()).filter(line -> line.vendor() == vendor)
                    .map(RuleChangeRequestLine::gateId).toList();
        }
        RuleChangeRequestLine write = switch (action) {
            case "DISABLE" -> RuleChangeRequestLine.P5;
            case "ENABLE" -> RuleChangeRequestLine.P6;
            case "DELETE" -> RuleChangeRequestLine.P7;
            case "CREATE" -> RuleChangeRequestLine.P8;
            default -> throw new IllegalArgumentException("unknown action");
        };
        return List.of(RuleChangeRequestLine.P1, RuleChangeRequestLine.P2, RuleChangeRequestLine.P3,
                RuleChangeRequestLine.P4, write, RuleChangeRequestLine.P9).stream()
                .map(RuleChangeRequestLine::gateId).toList();
    }
}
