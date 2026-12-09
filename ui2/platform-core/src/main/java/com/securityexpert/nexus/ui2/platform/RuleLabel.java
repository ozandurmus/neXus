package com.securityexpert.nexus.ui2.platform;

/**
 * The one rule label of every report, CSV and CLI line (PI amendment 2026-12-09 section 9 item 1): the rule number, then
 * the rule's name when it is not empty, otherwise its comment when not empty, otherwise the number alone. Whitespace-only
 * text is empty. Text is never shortened here (exports carry the full text) and no placeholder such as an "unnamed"
 * word is ever produced. The caller passes the name and comment it is allowed to show (the masked projection's values
 * for a masked viewer); this class does no masking of its own.
 */
public final class RuleLabel {

    /** Separator between the number and the name or comment. */
    public static final String SEPARATOR = " · ";

    private RuleLabel() {
    }

    /** The name part: the name, else the comment, else the empty string. Trimmed. */
    public static String text(String name, String comment) {
        if (name != null && !name.isBlank()) return name.trim();
        if (comment != null && !comment.isBlank()) return comment.trim();
        return "";
    }

    /** The full label: {@code number · name}, {@code number · comment}, or the number alone; the text alone without a number. */
    public static String of(String number, String name, String comment) {
        String num = number == null ? "" : number.trim();
        String text = text(name, comment);
        if (num.isEmpty()) return text;
        return text.isEmpty() ? num : num + SEPARATOR + text;
    }
}
