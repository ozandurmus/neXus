package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;

/** The {@code position} of {@code add-access-rule}: directly above or below one rule. */
public record CpPosition(Side side, String neighbourUid) {

    public enum Side {
        ABOVE, BELOW
    }

    public CpPosition {
        Objects.requireNonNull(side, "side");
        Objects.requireNonNull(neighbourUid, "neighbourUid");
    }

    public static CpPosition above(String neighbourUid) {
        return new CpPosition(Side.ABOVE, neighbourUid);
    }

    public static CpPosition below(String neighbourUid) {
        return new CpPosition(Side.BELOW, neighbourUid);
    }
}
