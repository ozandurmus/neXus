package com.securityexpert.nexus.ui2.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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
 *
 * <p>Track, where the rule applies and time. Palo Alto: {@link #panLog}, {@link #panAppliesTo} and the schedule name, all
 * read from the entry the same way on both sides ({@link PanoramaPolicyMapper#placementExtras}); a leaf that PAN-OS leaves
 * out of the XML is left out on both. Check Point: {@link #cpLog}, the install-on names and the time names; the manager
 * gives each of them for every rule, so a side without one cannot compare.</p>
 */
public final class StoredRuleContent {

    private StoredRuleContent() {
    }

    /**
     * Empty when the rule cannot be compared: unknown state or action, a reference without a name, or track, install-on or
     * time that the stored policy does not hold.
     */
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
        Optional<List<String>> log = paloAlto ? storedPanLog(rule) : storedCpLog(rule);
        Optional<List<String>> appliesTo = paloAlto ? panAppliesTo(rule.extras())
                : storedNames(snapshot, rule, "install-on");
        Optional<List<String>> time = paloAlto ? optionalNames(snapshot, rule, "schedule")
                : rule.extras().containsKey("time-uncollected") ? Optional.empty() : storedNames(snapshot, rule, "time");
        if (log.isEmpty() || appliesTo.isEmpty() || time.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new RuleComparison.Content(text(rule.uuid()), text(rule.name()), rule.enabled(), rule.action(),
                source.get(), destination.get(), service.get(), application.get(),
                paloAlto ? rule.extras().getOrDefault("from", List.of()) : List.of(),
                paloAlto ? rule.extras().getOrDefault("to", List.of()) : List.of(), text(rule.comment()),
                log.get(), appliesTo.get(), time.get()));
    }

    /** Palo Alto log: {@link PanoramaPolicyMapper#logText} and the log forwarding profile. */
    public static List<String> panLog(String logText, Map<String, List<String>> extras) {
        List<String> log = new ArrayList<>();
        log.add(logText);
        extras.getOrDefault("log-setting", List.of()).forEach(name -> log.add("setting=" + name));
        return List.copyOf(log);
    }

    /** Palo Alto target; empty when it holds a shape nobody parsed, whose content is therefore not known. */
    public static Optional<List<String>> panAppliesTo(Map<String, List<String>> extras) {
        if (extras.containsKey("target-unrecognized")) {
            return Optional.empty();
        }
        List<String> target = new ArrayList<>();
        for (String key : List.of("target/negate", "target-selectors", "target-vsys", "target-tags")) {
            extras.getOrDefault(key, List.of()).forEach(value -> target.add(key + "=" + value));
        }
        return Optional.of(List.copyOf(target));
    }

    /**
     * Check Point track: the type's name, the four settings as the manager writes them, and the firewall session flag when it
     * is on (the stored policy keeps it only then).
     */
    public static List<String> cpLog(String type, String accounting, String alert, String perConnection, String perSession,
            boolean firewallSession) {
        List<String> log = new ArrayList<>(List.of("type=" + type, "accounting=" + accounting, "alert=" + alert,
                "per-connection=" + perConnection, "per-session=" + perSession));
        if (firewallSession) {
            log.add("enable-firewall-session");
        }
        return List.copyOf(log);
    }

    private static Optional<List<String>> storedPanLog(PolicySnapshot.Rule rule) {
        return rule.log() == null || rule.log().isBlank() ? Optional.empty()
                : Optional.of(panLog(rule.log(), rule.extras()));
    }

    private static Optional<List<String>> storedCpLog(PolicySnapshot.Rule rule) {
        String type = rule.log();
        var accounting = single(rule, "track-accounting");
        var alert = single(rule, "track-alert");
        var perConnection = single(rule, "track-per-connection");
        var perSession = single(rule, "track-per-session");
        if (type == null || type.isBlank() || "UNKNOWN".equals(type) || accounting.isEmpty() || alert.isEmpty()
                || perConnection.isEmpty() || perSession.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(cpLog(type, accounting.get(), alert.get(), perConnection.get(), perSession.get(),
                single(rule, "track-enable-firewall-session").map("true"::equals).orElse(false)));
    }

    private static Optional<String> single(PolicySnapshot.Rule rule, String key) {
        List<String> values = rule.extras().getOrDefault(key, List.of());
        return values.size() == 1 && !values.get(0).isEmpty() ? Optional.of(values.get(0)) : Optional.empty();
    }

    /** The names of a reference list every such rule has; empty when the stored policy does not hold it. */
    private static Optional<List<String>> storedNames(PolicySnapshot snapshot, PolicySnapshot.Rule rule, String key) {
        return rule.extras().containsKey(key) ? optionalNames(snapshot, rule, key) : Optional.empty();
    }

    /** The names of a reference list a rule may be without. */
    private static Optional<List<String>> optionalNames(PolicySnapshot snapshot, PolicySnapshot.Rule rule, String key) {
        String vendor = snapshot.metadata().vendor();
        return cell(snapshot, new PolicySnapshot.Cell(rule.extras().getOrDefault(key, List.of()), false), "PAN".equals(vendor))
                .map(RuleComparison.Cell::names);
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
