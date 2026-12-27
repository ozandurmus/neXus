package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.OptionalInt;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * The longest text a manager is known to take, with how sure that is. An empty {@code max} means the limit is not known;
 * it does not mean there is none.
 */
public record NameLimit(OptionalInt max, Certainty certainty) {

    /** DOCUMENTED: vendor page. EXCERPT: an excerpt or a page about something close. UNKNOWN: nothing found. */
    public enum Certainty {
        DOCUMENTED, EXCERPT, UNKNOWN
    }

    public enum Subject {
        ADDRESS_NAME, SERVICE_NAME, RULE_NAME, COMMENT
    }

    public NameLimit {
        if (max.isPresent() == (certainty == Certainty.UNKNOWN)) {
            throw new IllegalArgumentException("a limit has a number exactly when it is not UNKNOWN");
        }
    }

    public boolean known() {
        return max.isPresent();
    }

    public static NameLimit unknown() {
        return new NameLimit(OptionalInt.empty(), Certainty.UNKNOWN);
    }

    /** The limits of the vendor facts of 2026-12-27. */
    public static NameLimit of(RuleChangeVendor vendor, Subject subject) {
        return switch (vendor) {
            case PALO_ALTO -> switch (subject) {
                case ADDRESS_NAME, SERVICE_NAME -> at(63, Certainty.DOCUMENTED);
                case RULE_NAME -> at(63, Certainty.EXCERPT);
                case COMMENT -> at(1024, Certainty.EXCERPT);
            };
            case CHECK_POINT -> switch (subject) {
                case ADDRESS_NAME, SERVICE_NAME -> at(100, Certainty.EXCERPT);
                case RULE_NAME, COMMENT -> unknown();
            };
        };
    }

    private static NameLimit at(int max, Certainty certainty) {
        return new NameLimit(OptionalInt.of(max), certainty);
    }
}
