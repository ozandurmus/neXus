package com.securityexpert.nexus.ui2.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The stored policy's side of {@link RuleComparison}: the {@link RuleComparison.Content} of a rule as the collectors stored
 * it, with object references read back to the names the manager writes.
 *
 * <p>What the manager's answer must be read as, to be equal: cells hold names in the rule's order; "any" is {@code any} on
 * Palo Alto and {@code Any} on Check Point (the collectors keep one object named {@code ANY} for both). Palo Alto: action
 * and description are the XML text with outer white space removed, zones are the {@code from}/{@code to} members,
 * application-default stays in the service cell, only source and destination can be negated. Check Point: action is the
 * action object's name ("Apply Layer" for an inline layer caller without one), comment is {@code comments}, negation is
 * {@code <cell>-negate}, application is empty and there are no zones.</p>
 */
public final class StoredRuleContent {

    private StoredRuleContent() {
    }

    /** Empty when the rule cannot be compared: unknown state or action, or a reference without a name. */
    public static Optional<RuleComparison.Content> of(PolicySnapshot snapshot, PolicySnapshot.Rule rule) {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(rule, "rule");
        String vendor = snapshot.metadata().vendor();
        boolean paloAlto = "PAN".equals(vendor);
        if (!paloAlto && !"CP".equals(vendor)) return Optional.empty();
        if (rule.enabled() == null || rule.action() == null || rule.action().isBlank() || "UNKNOWN".equals(rule.action())) {
            return Optional.empty();
        }
        var source = cell(snapshot, rule.source(), paloAlto);
        var destination = cell(snapshot, rule.destination(), paloAlto);
        var service = cell(snapshot, rule.service(), paloAlto);
        var application = paloAlto ? cell(snapshot, rule.application(), true)
                : Optional.of(new RuleComparison.Cell(false, List.of()));
        if (source.isEmpty() || destination.isEmpty() || service.isEmpty() || application.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new RuleComparison.Content(text(rule.uuid()), text(rule.name()), rule.enabled(), rule.action(),
                source.get(), destination.get(), service.get(), application.get(),
                paloAlto ? rule.extras().getOrDefault("from", List.of()) : List.of(),
                paloAlto ? rule.extras().getOrDefault("to", List.of()) : List.of(), text(rule.comment())));
    }

    private static Optional<RuleComparison.Cell> cell(PolicySnapshot snapshot, PolicySnapshot.Cell cell, boolean paloAlto) {
        if (cell == null) return Optional.of(new RuleComparison.Cell(false, List.of()));
        List<String> names = new ArrayList<>(cell.refs().size());
        for (String ref : cell.refs()) {
            var object = snapshot.objects().get(ref);
            if (object == null || object.name() == null || object.name().isEmpty()) return Optional.empty();
            // Check Point: an object the dictionary did not hold is stored under its UID; that is not its name.
            if (!paloAlto && "unresolved".equals(object.type()) && "UNRESOLVED".equals(object.status())) {
                return Optional.empty();
            }
            names.add("any".equals(object.type()) ? paloAlto ? "any" : "Any" : object.name());
        }
        return Optional.of(new RuleComparison.Cell(cell.negated(), names));
    }

    private static String text(String value) {
        return value == null ? "" : value;
    }
}
