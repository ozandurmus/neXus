package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.List;

/** The request lines an approval covers (contract section 5), per vendor and action, as their gate ids. */
public final class RuleChangeRequestLines {

    private RuleChangeRequestLines() {
    }

    /**
     * The same list the run admits before it starts. Palo Alto: reads, lock, the one write of the action, commit.
     * Check Point: sign-in, reads, the one write of the action, publish or discard.
     */
    public static List<String> gateIds(RuleChangeVendor vendor, String action) {
        boolean pan = vendor == RuleChangeVendor.PALO_ALTO;
        RuleChangeRequestLine write = switch (action) {
            case "DISABLE" -> pan ? RuleChangeRequestLine.P5 : RuleChangeRequestLine.C3;
            case "ENABLE" -> pan ? RuleChangeRequestLine.P6 : RuleChangeRequestLine.C4;
            case "DELETE" -> pan ? RuleChangeRequestLine.P7 : RuleChangeRequestLine.C5;
            case "CREATE" -> pan ? RuleChangeRequestLine.P8 : RuleChangeRequestLine.C6;
            default -> throw new IllegalArgumentException("unknown action");
        };
        List<RuleChangeRequestLine> lines = pan
                ? List.of(RuleChangeRequestLine.P1, RuleChangeRequestLine.P2, RuleChangeRequestLine.P3,
                        RuleChangeRequestLine.P4, write, RuleChangeRequestLine.P9)
                : List.of(RuleChangeRequestLine.C1, RuleChangeRequestLine.C2, write, RuleChangeRequestLine.C7);
        return lines.stream().map(RuleChangeRequestLine::gateId).toList();
    }
}
