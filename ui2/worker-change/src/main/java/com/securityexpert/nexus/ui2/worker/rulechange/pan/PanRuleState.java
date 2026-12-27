package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;

/**
 * What a rule has to look like after a change, and what a rulebase has to look like around it ({@code
 * RULE_CHANGE_JOBS_CONTRACT} 6.1, steps 5 and 7). Pure comparison of what was read with what was stored.
 */
final class PanRuleState {

    /** Panorama's longest rule description; a longer one is left as it was. */
    static final int DESCRIPTION_LIMIT = 1024;

    private static final Set<String> STATE_FIELDS = Set.of("disabled", "description");

    private PanRuleState() {
    }

    static Optional<PanRule> find(List<PanRule> rules, String name) {
        return rules.stream().filter(rule -> rule.name().equals(name)).findFirst();
    }

    static Optional<String> text(PanRule rule, String field) {
        return PanXml.child(PanXml.parse(rule.xml()), field).map(Element::getTextContent);
    }

    static boolean disabled(PanRule rule) {
        return text(rule, "disabled").map("yes"::equals).orElse(false);
    }

    /** The old description with the job's text added, or empty when there is none to add or it does not fit. */
    static Optional<String> newDescription(Optional<String> jobText, String old) {
        return jobText.map(text -> old == null || old.isEmpty() ? text : old + " " + text)
                .filter(text -> text.length() <= DESCRIPTION_LIMIT);
    }

    static RuleCopies.Seen seen(PanRule rule) {
        try {
            return new RuleCopies.Seen(rule.uuid(), rule.name(), HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(rule.xml().getBytes(StandardCharsets.UTF_8))));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static List<RuleCopies.Seen> seen(List<PanRule> rules) {
        return rules.stream().map(PanRuleState::seen).toList();
    }

    private static Map<String, String> fields(PanRule rule) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (Element child : PanXml.children(PanXml.parse(rule.xml()))) {
            fields.merge(child.getTagName(), PanXml.canonical(child), String::concat);
        }
        return fields;
    }

    /** Whether the forward change, or with {@code takeBack} its reversal, takes the rule out of the rulebase. */
    static boolean removes(ApprovedJobs.Action action, boolean takeBack) {
        return action == (takeBack ? ApprovedJobs.Action.CREATE : ApprovedJobs.Action.DELETE);
    }

    static boolean adds(ApprovedJobs.Action action, boolean takeBack) {
        return action == (takeBack ? ApprovedJobs.Action.DELETE : ApprovedJobs.Action.CREATE);
    }

    /**
     * Whether {@code now} is the wanted state of one rule.
     *
     * @param copy       the copy of the batch: the rule as it was before the change (for a create, the stored rule)
     * @param wantedText the description an enable or disable leaves, {@code null} when the rule then has none
     */
    static boolean done(ApprovedJobs.Action action, boolean takeBack, Optional<PanRule> now, RuleCopies.RuleCopy copy,
            String wantedText) {
        if (removes(action, takeBack)) {
            return now.isEmpty();
        }
        if (now.isEmpty()) {
            return false;
        }
        PanRule rule = now.get();
        PanRule original = PanRule.fromStoredCopy(copy.content(), copy.order());
        if (takeBack) {
            // "disabled no" and no "disabled" say the same, and a set cannot take the element out again.
            Map<String, String> was = fields(original);
            Map<String, String> is = fields(rule);
            if (!disabled(original)) {
                was.remove("disabled");
            }
            if (!disabled(rule)) {
                is.remove("disabled");
            }
            return was.equals(is) && (action == ApprovedJobs.Action.DELETE || rule.uuid().equals(copy.ruleUid()));
        }
        if (action == ApprovedJobs.Action.CREATE) {
            return rule.contentDigest().equals(original.contentDigest());
        }
        Map<String, String> was = fields(original);
        Map<String, String> is = fields(rule);
        was.keySet().removeAll(STATE_FIELDS);
        is.keySet().removeAll(STATE_FIELDS);
        return rule.uuid().equals(copy.ruleUid()) && was.equals(is)
                && disabled(rule) == (action == ApprovedJobs.Action.DISABLE)
                && text(rule, "description").filter(d -> !d.isEmpty()).equals(
                        Optional.ofNullable(wantedText).filter(d -> !d.isEmpty()));
    }

    /**
     * Whether everything the run did not write is byte equal and in the same order as before, and every added rule stands
     * between the neighbours its copy names.
     *
     * @param changed names of the rules of this rulebase the run changed, took out or put in
     */
    static boolean restUnchanged(ApprovedJobs.Action action, boolean takeBack, List<PanRule> now,
            List<RuleCopies.Seen> before, List<RuleCopies.RuleCopy> changed) {
        Set<String> names = changed.stream().map(RuleCopies.RuleCopy::ruleName).collect(Collectors.toSet());
        List<RuleCopies.Seen> others = before.stream().filter(seen -> !names.contains(seen.name())).toList();
        if (!others.equals(seen(now.stream().filter(rule -> !names.contains(rule.name())).toList()))) {
            return false;
        }
        List<String> order = new ArrayList<>(now.stream().map(PanRule::name).toList());
        List<String> was = new ArrayList<>(before.stream().map(RuleCopies.Seen::name).toList());
        if (takeBack) {
            return was.equals(order);
        }
        if (removes(action, false)) {
            was.removeAll(names);
        }
        if (!adds(action, false)) {
            return was.equals(order);
        }
        order.removeAll(names);
        return was.equals(order) && changed.stream().allMatch(copy -> between(now, copy));
    }

    /** Whether the rule stands between the staying neighbours its copy names. */
    static boolean between(List<PanRule> now, RuleCopies.RuleCopy copy) {
        List<String> order = now.stream().map(PanRule::name).toList();
        int at = order.indexOf(copy.ruleName());
        int above = copy.staysAbove() == null ? -1 : order.indexOf(copy.staysAbove());
        int below = copy.staysBelow() == null ? -1 : order.indexOf(copy.staysBelow());
        return at >= 0 && (above < 0 || above < at) && (below < 0 || at < below);
    }
}
