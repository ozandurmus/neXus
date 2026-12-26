package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Objects;

/** One rule by its exact name in one rulebase. */
public record PanRuleRef(PanRulebase rulebase, String name) {

    public PanRuleRef {
        Objects.requireNonNull(rulebase, "rulebase");
        Objects.requireNonNull(name, "name");
        if (name.isEmpty()) {
            throw new IllegalArgumentException("empty rule name");
        }
    }

    @Override
    public String toString() {
        return "PanRuleRef[" + rulebase.position() + "]";
    }
}
