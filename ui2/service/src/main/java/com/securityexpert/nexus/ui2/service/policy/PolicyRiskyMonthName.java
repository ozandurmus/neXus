package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * One object name of a stored monthly rule with its object type, so that the AIView projection gives it the pseudonym the policy screens
 * give it. On the wire it is the name alone, with "not " before the names of a negated cell.
 */
record PolicyRiskyMonthName(String name, String kind, boolean negated) {
    @JsonValue
    String text() { return negated ? "not " + name : name; }

    @Override public String toString() { return text(); }
}
