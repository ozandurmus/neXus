package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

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

    /** The lines that create an object or a rule, or write the label (RULE_CHANGE_JOBS_CONTRACT_V2 section 3.1). */
    private static final List<String> CHANGES = List.of("W3", "W4", "W5", "W6", "W7", "W8", "W9");

    /**
     * The lines one job that writes new rules can send, no others, as their gate ids: sign-in, reads, publish or discard,
     * the search for an earlier session, the value read, the name read when an object is created and the change lines
     * this job holds. The delete of the take back is another job.
     *
     * @param changes the change lines of the job's label, objects and rules
     */
    public static List<String> write(Collection<String> changes) {
        if (!CHANGES.containsAll(changes)) throw new IllegalArgumentException("unknown change line");
        List<String> lines = new ArrayList<>(List.of("C1", "C2", "C7", "W10", "W2"));
        if (List.of("W3", "W4", "W5", "W6", "W7").stream().anyMatch(changes::contains)) lines.add("W1");
        CHANGES.stream().filter(changes::contains).forEach(lines::add);
        return lines.stream().map(line -> "rule_change_" + line.toLowerCase(Locale.ROOT)).toList();
    }

    /**
     * The lines the take back of a finished write job can send, no others, as their gate ids: sign-in, reads, the
     * delete of a rule, publish or discard, and the comment of the old rule when it is put back
     * (RULE_CHANGE_JOBS_CONTRACT_V2 section 5).
     */
    public static List<String> takeBack(boolean comment) {
        List<String> lines = new ArrayList<>(List.of("C1", "C2", "C5", "C7"));
        if (comment) lines.add("W9");
        return lines.stream().map(line -> "rule_change_" + line.toLowerCase(Locale.ROOT)).toList();
    }
}
