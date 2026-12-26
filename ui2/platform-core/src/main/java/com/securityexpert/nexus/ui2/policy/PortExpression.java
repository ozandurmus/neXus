package com.securityexpert.nexus.ui2.policy;

import java.util.regex.Pattern;

/**
 * The one reading of one port expression of a service, as the manager stores it: {@code N} and {@code N-M} for every
 * vendor, and for a Check Point TCP or UDP destination port also {@code >N} (N+1 to 65535) and {@code <N} (0 to N-1).
 * The two comparison forms are not defined by an official vendor page; they are read so by the Product Owner's decision
 * ({@code docs/design/PO_DECISION_RECORD_2026_12_26_CHECK_POINT_PORT_COMPARISON_FORM.md}). Every other shape is not read.
 * The stored text is never rewritten: screens and exports show it as the manager keeps it.
 */
public final class PortExpression {
    private static final Pattern NUMBERS = Pattern.compile("[0-9]+(?:-[0-9]+)?");
    private static final Pattern COMPARISON = Pattern.compile("[<>][0-9]+");
    private static final int MAX = 65535;

    public record Range(int first, int last) {}

    private PortExpression() {}

    /** Whether the comparison forms are read for a destination port of this vendor and protocol. */
    public static boolean readsComparisons(String vendor, String protocol) {
        return "CP".equals(vendor) && ("tcp".equals(protocol) || "udp".equals(protocol));
    }

    /**
     * One part of a port list. {@code comparisons} is true only for a Check Point TCP or UDP destination port.
     *
     * @return the ports, or {@code null} for a shape that is not read
     * @throws NumberFormatException for a number or range that is empty, reversed or leaves 0..65535
     */
    public static Range read(String part, boolean comparisons) {
        String text = part.strip();
        if (comparisons && COMPARISON.matcher(text).matches()) {
            int bound = Integer.parseInt(text.substring(1));
            if (bound > MAX) throw new NumberFormatException("port out of range");
            return text.charAt(0) == '>' ? range(bound + 1, MAX) : range(0, bound - 1);
        }
        if (!NUMBERS.matcher(text).matches()) return null;
        int dash = text.indexOf('-');
        int first = Integer.parseInt(dash < 0 ? text : text.substring(0, dash));
        return range(first, dash < 0 ? first : Integer.parseInt(text.substring(dash + 1)));
    }

    private static Range range(int first, int last) {
        if (first > last || last > MAX) throw new NumberFormatException("invalid port range");
        return new Range(first, last);
    }
}
