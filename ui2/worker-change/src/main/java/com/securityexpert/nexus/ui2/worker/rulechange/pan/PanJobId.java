package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Objects;
import java.util.regex.Pattern;

/** The number of a commit job, from the manager's answer or from the ledger. */
public record PanJobId(String value) {

    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,18}");

    public PanJobId {
        Objects.requireNonNull(value, "value");
        if (!DIGITS.matcher(value).matches()) {
            throw new IllegalArgumentException("not a job number");
        }
    }
}
