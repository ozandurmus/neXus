package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.List;

/**
 * What the settings page "Policy editing formats" holds (PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE,
 * amendment "settings page for formats and labels"). Values are kept exactly as typed.
 *
 * @param labelText         the word the engine appends to the comment of a narrowed rule
 * @param passedOver        list (a): the engine passes over such a rule and writes a new one
 * @param notExistingAccess list (b): such a rule does not count as existing access
 */
public record EditFormats(NameFormats names, String labelText, List<LabelEntry> passedOver,
        List<LabelEntry> notExistingAccess) {

    public static final String DEFAULT_LABEL_TEXT = "TO-NARROW";

    /** What applies while nothing is stored. */
    public static final EditFormats DEFAULTS = new EditFormats(NameFormats.DEFAULTS, DEFAULT_LABEL_TEXT, List.of(),
            List.of(new LabelEntry(Kind.WORD, DEFAULT_LABEL_TEXT)));

    /** A word in the comment (whole word, exact case), a pattern of the rule name, or a tag (Palo Alto, read only). */
    public enum Kind {
        WORD, RULE_NAME, TAG
    }

    public record LabelEntry(Kind kind, String text) {
        public LabelEntry {
            Checks.present(kind, "kind");
            Checks.present(text, "text");
        }
    }

    public EditFormats {
        Checks.present(names, "names");
        Checks.present(labelText, "labelText");
        passedOver = List.copyOf(Checks.present(passedOver, "passedOver"));
        notExistingAccess = List.copyOf(Checks.present(notExistingAccess, "notExistingAccess"));
    }
}
