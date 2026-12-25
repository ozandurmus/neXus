package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.util.List;

/**
 * For each source: the destinations the entry policy permits it to reach, and what every other policy's rules would decide
 * for the same traffic. Management intent from the rules only, never observed reachability.
 */
public record SourceReachResult(List<SourceAnswer> sources) {

    /** Stated on every cell. */
    public static final String BASIS = "from the rules only";

    /** The limit of the whole answer. */
    public static final String LIMITATION =
            "From the rules only: whether the traffic passes a firewall at all is not part of this answer.";

    public static final String NO_MATCHING_RULE = "no matching rule";
    /** A Check Point layer's implicit cleanup decided: this prefix, then the layer's name. */
    private static final String END_OF_LAYER = "the end of layer ";

    static String endOfLayer(String name) {
        return END_OF_LAYER + name;
    }

    /** A port reason with the layer name it may carry passed through the caller's section-name projection. */
    public static String projectedReason(String reason, java.util.function.UnaryOperator<String> section) {
        if (reason == null || !reason.startsWith(END_OF_LAYER)) return reason;
        int passed = reason.indexOf("; rule ");
        int note = reason.lastIndexOf("; earlier rule ", passed < 0 ? reason.length() : passed);
        int end = note >= 0 ? note : passed >= 0 ? passed : reason.length();
        return END_OF_LAYER + section.apply(reason.substring(END_OF_LAYER.length(), end)) + reason.substring(end);
    }

    public enum RowState {
        /** The row has an entry cell and one cell per other policy. */
        COMPARED,
        ICMP_ONLY,
        MULTICAST,
        SOURCE_SUBNET
    }

    public enum CellValue {
        PASSES, PARTLY, BLOCKED, UNKNOWN
    }

    public enum PortVerdict {
        PASSES, DROPPED, UNKNOWN
    }

    /**
     * @param problem                   why this source has no rows at all ({@code null}: it was evaluated)
     * @param entryRules                permit rules of the entry policy that match the source
     * @param destinationAnyLeftOut     how many of them have destination ANY and are therefore in no row
     * @param rowsLeftOut               rows beyond the row limit, of rules that need no user
     * @param userEntryRules            how many of {@code entryRules} also need a user ({@link Row#needsUser})
     * @param userDestinationAnyLeftOut how many of {@code destinationAnyLeftOut} also need a user
     * @param userRowsLeftOut           rows beyond the row limit, of rules that also need a user
     */
    public record SourceAnswer(String source, String problem, int entryRules, int destinationAnyLeftOut, List<Row> rows,
            int rowsLeftOut, int userEntryRules, int userDestinationAnyLeftOut, int userRowsLeftOut) {
    }

    /** A rule, by the identity its own policy stored. */
    public record RuleRef(String ruleId, String number, String name, String section) {
    }

    /**
     * One destination of one entry rule.
     *
     * @param sourceProven false when the rule's source could not be read well enough to prove it holds the source
     * @param destination  the object name ({@code not ...} for a negated side)
     * @param addresses    what the destination holds; empty when it could not be read
     * @param services     the ports of the rule that are compared
     * @param entry        what the entry policy itself decides, in its own order; {@code null} unless {@code COMPARED}
     * @param others       one cell per other policy; empty unless {@code COMPARED}
     * @param needsUser    the rule also needs a user: the source address alone does not decide it
     */
    public record Row(RuleRef entryRule, boolean sourceProven, String destination, String addresses, List<String> services,
            RowState state, Cell entry, List<Cell> others, boolean needsUser) {

        public Row(RuleRef entryRule, boolean sourceProven, String destination, String addresses, List<String> services,
                RowState state, Cell entry, List<Cell> others) {
            this(entryRule, sourceProven, destination, addresses, services, state, entry, others, false);
        }
    }

    /**
     * @param reasons why something is UNKNOWN; empty otherwise
     * @param ports   each port result with the rule that decided it
     * @param layers  where an ordered layer after the first is why the answer is UNKNOWN: what each layer says; else empty
     */
    public record Cell(String policyId, String policyName, CellValue value, String basis, List<String> reasons,
            List<PortResult> ports, List<Layer> layers) {

        public Cell(String policyId, String policyName, CellValue value, String basis, List<String> reasons,
                List<PortResult> ports) {
            this(policyId, policyName, value, basis, reasons, ports, List.of());
        }
    }

    /**
     * What one ordered layer says of what reached it. No layer without a matching rule is taken as accept or drop beyond
     * what its own rules give.
     *
     * @param number          from 1
     * @param permits         the rules by which it permits, in the order met
     * @param drops           the rules by which it drops
     * @param droppedNoRule   a part is dropped because no rule of the layer matches
     * @param unknown         why a part is not known; empty when the layer is known
     */
    public record Layer(int number, String name, List<RuleRef> permits, List<RuleRef> drops, boolean droppedNoRule,
            List<String> unknown) {
    }

    /**
     * @param addresses the destination addresses this result is for
     * @param rule      the rule that decided or could not be decided; {@code null}: no matching rule, or the policy as a whole
     * @param reason    {@code no matching rule}, or why it is UNKNOWN; {@code null} when a rule decided. A decided result
     *                  also says here when an earlier rule with the same effect might apply too
     */
    public record PortResult(PortVerdict verdict, List<String> ports, String addresses, RuleRef rule, String reason) {
    }
}
