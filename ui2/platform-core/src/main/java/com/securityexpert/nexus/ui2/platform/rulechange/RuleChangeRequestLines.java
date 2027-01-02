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

    /** The Panorama lines that create an object or a rule, or write the label (request list section 4). */
    private static final List<String> PAN_CHANGES = List.of("A1", "A2", "A3", "A4", "A6");

    /**
     * The lines one job that writes new rules on Panorama can send, no others, as their gate ids (request list sections 3
     * to 5): sign-in, the reads, the lock, the change lines this job holds with what takes each of them back and the
     * validation; the partial commit only when it is not a rehearsal. The revert (V1) is never sent
     * ({@code PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP}).
     *
     * @param changes the change lines of the job's label, objects and rules
     */
    public static List<String> panWrite(Collection<String> changes, boolean rehearsal) {
        if (!PAN_CHANGES.containsAll(changes)) throw new IllegalArgumentException("unknown change line");
        List<String> lines = new ArrayList<>(List.of("P1", "P2", "P3", "P4", "Q1", "Q2", "Q3", "Q4", "Q5"));
        List<String> objects = List.of("A1", "A2", "A3").stream().filter(changes::contains).toList();
        lines.addAll(objects);
        if (changes.contains("A4")) lines.addAll(List.of("A4", "A5", "P7"));
        if (changes.contains("A6")) lines.addAll(List.of("A6", "P6"));
        if (!objects.isEmpty()) lines.add("A7");
        lines.add("V2");
        if (!rehearsal) lines.add("P9");
        return lines.stream().map(line -> "rule_change_" + line.toLowerCase(Locale.ROOT)).toList();
    }

    /**
     * The lines of the same Panorama order as a job of the other kind: the real run sends the rehearsal's lines and then
     * the partial commit.
     *
     * @param gateIds the lines of the order as it is stored, of either kind
     */
    public static List<String> panOtherKind(List<String> gateIds, boolean rehearsal) {
        List<String> lines = new ArrayList<>(gateIds);
        lines.remove(RuleChangeRequestLine.P9.gateId());
        if (!rehearsal) lines.add(RuleChangeRequestLine.P9.gateId());
        return List.copyOf(lines);
    }

    /**
     * The lines the take back of a committed Panorama write job can send, no others (request list section 5.3): sign-in,
     * the reads, the lock, the old description when the job wrote one, the delete of a rule and the partial commit.
     */
    public static List<String> panTakeBack(boolean description) {
        return description ? gates("P1", "P2", "P3", "P4", "P6", "P7", "P9") : gates("P1", "P2", "P3", "P4", "P7", "P9");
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

    /**
     * The lines a merge can send, no others, as their gate ids (RULE_MERGE_WRITE_CONTRACT section 7): sign-in, reads,
     * publish or discard, the search for an earlier session, the value read, the merged rule and the disable of the old
     * ones. No object is created or searched by name.
     */
    public static List<String> merge() {
        return gates("C1", "C2", "C7", "W10", "W2", "W8", "C3");
    }

    /** The lines the take back of a merge can send, no others: sign-in, reads, enable, delete, publish or discard. */
    public static List<String> mergeTakeBack() {
        return gates("C1", "C2", "C4", "C5", "C7");
    }

    private static List<String> gates(String... lines) {
        return List.of(lines).stream().map(line -> "rule_change_" + line.toLowerCase(Locale.ROOT)).toList();
    }
}
