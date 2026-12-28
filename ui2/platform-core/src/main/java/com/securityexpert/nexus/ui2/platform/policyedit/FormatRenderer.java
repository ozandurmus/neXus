package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.Arrays;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/** Renders object names, rule names and comments. Nothing is ever cut: what does not fit a limit is refused. */
public final class FormatRenderer {

    /** How much of the anchor's UID a rule name carries. */
    static final int RULE_UID_START = 8;

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([A-Za-z]+)}");
    private static final Pattern BETWEEN_WORDS = Pattern.compile("[^\\p{L}\\p{M}\\p{N}_/.:-]+");
    private static final Pattern SENTENCE_END = Pattern.compile("[.:]+$");

    /** A rendered text and the limit it was held against, which may be unknown. */
    public record Rendered(String text, NameLimit limit) {
    }

    /** {@code changed} is false when the word already stands in the old text: then nothing is to be written. */
    public record Comment(String text, boolean changed, NameLimit limit) {
    }

    private final NameFormats formats;

    public FormatRenderer(NameFormats formats) {
        this.formats = Checks.present(formats, "formats");
    }

    /** The name of the object a term stands for. {@code SAME} stands for no new object. */
    public Rendered objectName(RuleChangeVendor vendor, CellTerm term) {
        return switch (term) {
            case CellTerm.Address address -> name(vendor, NameLimit.Subject.ADDRESS_NAME, formats.host(),
                    Map.of("address", address.address()));
            case CellTerm.Network network -> name(vendor, NameLimit.Subject.ADDRESS_NAME, formats.network(),
                    Map.of("network", network.network(), "mask", Integer.toString(network.prefix())));
            case CellTerm.Range range -> name(vendor, NameLimit.Subject.ADDRESS_NAME, formats.addressRange(),
                    Map.of("address", range.first(), "addressEnd", range.last()));
            case CellTerm.Port port -> name(vendor, NameLimit.Subject.SERVICE_NAME,
                    port.port() == port.portEnd() ? formats.service() : formats.portRange(),
                    Map.of("protocol", port.protocol().name(), "port", Integer.toString(port.port()),
                            "portEnd", Integer.toString(port.portEnd())));
            case CellTerm.Same same -> throw new IllegalArgumentException("SAME has no object name");
        };
    }

    /** The name of the {@code n}th new rule (from 1) above one anchor. */
    public Rendered ruleName(RuleChangeVendor vendor, String anchorUid, int n) {
        Checks.matching(anchorUid, Checks.ID, EditRefusal.BAD_ID, "anchorUid");
        if (n < 1) {
            throw new IllegalArgumentException("n starts at 1");
        }
        String start = anchorUid.substring(0, Math.min(RULE_UID_START, anchorUid.length()));
        return name(vendor, NameLimit.Subject.RULE_NAME, formats.ruleName(),
                Map.of("ruleUidStart", start, "n", Integer.toString(n)));
    }

    /** The comment of a new rule: the request number alone. */
    public Comment newRuleComment(RuleChangeVendor vendor, String requestNumber) {
        Checks.matching(requestNumber, Checks.REQUEST_NUMBER, EditRefusal.BAD_REQUEST_NUMBER, "requestNumber");
        NameLimit limit = NameLimit.of(vendor, NameLimit.Subject.COMMENT);
        return new Comment(fit(requestNumber, limit), true, limit);
    }

    /**
     * The comment of an existing rule: the old text, one space, the request number or label. White space at the end of
     * the old text counts as that space. A word that already stands there is not written again.
     */
    public Comment appendedComment(RuleChangeVendor vendor, String oldText, String word) {
        Checks.matching(word, Checks.LABEL, EditRefusal.BAD_LABEL, "word");
        String old = oldText == null ? "" : oldText;
        NameLimit limit = NameLimit.of(vendor, NameLimit.Subject.COMMENT);
        if (holds(old, word)) {
            return new Comment(old, false, limit);
        }
        String kept = old.stripTrailing();
        return new Comment(fit(kept.isEmpty() ? word : kept + " " + word, limit), true, limit);
    }

    /** Whether the text holds the word as a word of its own, also at the end of a sentence; case is not folded. */
    public static boolean holds(String text, String word) {
        return Arrays.stream(BETWEEN_WORDS.split(text))
                .anyMatch(each -> each.equals(word) || SENTENCE_END.matcher(each).replaceFirst("").equals(word));
    }

    private static Rendered name(RuleChangeVendor vendor, NameLimit.Subject subject, String format,
            Map<String, String> values) {
        Matcher matcher = PLACEHOLDER.matcher(format);
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            String value = values.get(matcher.group(1));
            if (value == null) {
                throw new EditRefusedException(EditRefusal.BAD_FORMAT, format);
            }
            matcher.appendReplacement(out, Matcher.quoteReplacement(value));
        }
        matcher.appendTail(out);
        if (out.isEmpty() || out.indexOf("{") >= 0 || out.indexOf("}") >= 0) {
            throw new EditRefusedException(EditRefusal.BAD_FORMAT, format);
        }
        NameLimit limit = NameLimit.of(vendor, subject);
        return new Rendered(fit(out.toString(), limit), limit);
    }

    private static String fit(String text, NameLimit limit) {
        if (limit.known() && text.codePointCount(0, text.length()) > limit.max().getAsInt()) {
            throw new EditRefusedException(EditRefusal.DOES_NOT_FIT, text);
        }
        return text;
    }
}
