package com.securityexpert.nexus.ui2.service.change;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Found;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The check of a rule change job (design sections 3 to 5): each pasted line against the stored policies, with a result word
 * and warning classes (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 4). It reads stored policies only. Rules the contract
 * leaves out (section 1: shared, NAT and default rules, the global domain, deleting a rule that opens an inline layer, a
 * rule of an inline layer that is opened from another inline layer) are OUT_OF_SCOPE; every other risk is a warning the person may tick.
 */
final class RuleChangeCheck {

    static final String BLOCKING = "BLOCKING", SHARED = "SHARED", OPENS_INLINE_LAYER = "OPENS_INLINE_LAYER",
            TRAFFIC_SINCE_LIST = "TRAFFIC_SINCE_LIST", STILL_ENABLED = "STILL_ENABLED", STATE_NOT_KNOWN = "STATE_NOT_KNOWN";
    static final List<String> WARNING_CLASSES = List.of(BLOCKING, SHARED, OPENS_INLINE_LAYER, TRAFFIC_SINCE_LIST,
            STILL_ENABLED, STATE_NOT_KNOWN);
    /**
     * The rule touches a protected site ({@link ProtectedSites}). It is not one of {@link #WARNING_CLASSES}: it neither
     * leaves a rule out nor needs a tick; the person leaves such rules out with one action.
     */
    static final String PROTECTED_SITE_NETWORK = "PROTECTED_SITE_NETWORK";

    static final String WILL_CHANGE = "WILL_CHANGE", ALREADY_DISABLED = "ALREADY_DISABLED", NEEDS_A_LOOK = "NEEDS_A_LOOK",
            NOT_FOUND = "NOT_FOUND", FOUND_IN_SEVERAL = "FOUND_IN_SEVERAL", NUMBER_NEEDS_POLICY = "NUMBER_NEEDS_POLICY",
            DUPLICATE_LINE = "DUPLICATE_LINE", OUT_OF_SCOPE = "OUT_OF_SCOPE",
            CANNOT_BE_COMPARED = "CANNOT_BE_COMPARED";
    static final List<String> RESULTS = List.of(WILL_CHANGE, ALREADY_DISABLED, NEEDS_A_LOOK, NOT_FOUND, FOUND_IN_SEVERAL,
            NUMBER_NEEDS_POLICY, DUPLICATE_LINE, OUT_OF_SCOPE, CANNOT_BE_COMPARED);

    static final int NAMES_PER_CELL = 20;
    private static final Set<String> ALLOWING = Set.of("accept", "allow");

    /** One rule column: the number of objects and at most {@link #NAMES_PER_CELL} of their names. */
    record Cell(int count, List<String> names, boolean negated) {
    }

    /** What the stored policy shows about a rule, kept with the item as it was at the check. */
    record Detail(Boolean enabled, String action, Cell source, Cell destination, Cell service, Long hits, String lastHit,
            String hitsCollectedAt, List<String> alsoInPolicies, List<ProtectedSites.Match> protectedSites) {
        static final Detail NONE = new Detail(null, null, null, null, null, null, null, null, List.of(), List.of());

        Detail {
            protectedSites = protectedSites == null ? List.of() : List.copyOf(protectedSites);
        }

        Detail withProtectedSites(List<ProtectedSites.Match> matches) {
            return new Detail(enabled, action, source, destination, service, hits, lastHit, hitsCollectedAt,
                    alsoInPolicies, matches);
        }
    }

    record Part(int partNo, String policyId, String vendor, String managerId, String manager, String target, String policy,
            String collectedAt, boolean complete, String delivery) {
    }

    record Item(int line, String text, String kind, String result, String reason, Integer duplicateOf, Integer partNo,
            String uid, String name, String layerUid, String layer, String rulebase, Integer position, String contentDigest,
            List<String> warnings, Detail detail) {
    }

    record Checked(String chosen, List<Part> parts, List<Item> items, List<RuleChangeJobApi.CandidateView> candidates) {

        /** True while the list still waits for the person to choose a policy, or holds no rule of the job. */
        boolean draft() {
            return chosen == null && items.stream().anyMatch(i -> FOUND_IN_SEVERAL.equals(i.result())
                    || NUMBER_NEEDS_POLICY.equals(i.result()))
                    || items.stream().noneMatch(i -> i.partNo() != null);
        }
    }

    private final PolicyRuleIndexRepository index;
    private final Supplier<Map<String, String>> delivery;
    private final Function<String, Optional<PolicySnapshot>> policies;
    private final Supplier<ProtectedSites> sites;

    /**
     * @param delivery by policy id, whether the manager still delivers it
     * @param policies the stored policy as the policy screens read it
     */
    RuleChangeCheck(PolicyRuleIndexRepository index, Supplier<Map<String, String>> delivery,
            Function<String, Optional<PolicySnapshot>> policies) {
        this(index, delivery, policies, () -> ProtectedSites.NONE);
    }

    /** @param sites the protected networks as they are now, read once for each check */
    RuleChangeCheck(PolicyRuleIndexRepository index, Supplier<Map<String, String>> delivery,
            Function<String, Optional<PolicySnapshot>> policies, Supplier<ProtectedSites> sites) {
        this.sites = Objects.requireNonNull(sites);
        this.index = Objects.requireNonNull(index);
        this.delivery = Objects.requireNonNull(delivery);
        this.policies = Objects.requireNonNull(policies);
    }

    /**
     * @param raw      the pasted list
     * @param chosen   the policy the person chose, or null: then the one policy that holds every name is taken, if there is one
     * @param listMade when the list was made, or null: traffic since the list is then not evaluated
     * @throws RuleListResolver.Refusal for a list that cannot be read or an unknown chosen candidate
     */
    Checked run(String action, List<String> raw, String chosen, Instant listMade) {
        List<RuleListResolver.Line> lines = RuleListResolver.parse(raw);
        Map<String, String> delivered = new HashMap<>(delivery.get());
        Found found = index.search(RuleListResolver.keys(lines), chosen, RuleListResolver.numbers(lines));
        RuleListResolver.Answer answer = RuleListResolver.resolve(lines, chosen, found, delivered);
        if (chosen == null && answer.proposed() != null) {
            chosen = answer.proposed();
            found = index.search(RuleListResolver.keys(lines), chosen, RuleListResolver.numbers(lines));
            answer = RuleListResolver.resolve(lines, chosen, found, delivered);
        }

        Map<String, Optional<PolicySnapshot>> loaded = new HashMap<>();
        // One index per stored policy and one of the shared rules: a list of many thousands is not searched rule by rule.
        Map<String, SnapshotIndex> indexes = new HashMap<>();
        ProtectedSites protectedSites = sites.get();
        Map<String, ProtectedSites.OfPolicy> protectedIn = new HashMap<>();
        Map<String, Set<String>> holders = panHolders(found);
        Map<String, Part> parts = new LinkedHashMap<>();
        Map<String, Integer> ruleLine = new HashMap<>();
        List<Item> items = new ArrayList<>();
        Map<Integer, String> texts = new HashMap<>();
        lines.forEach(line -> texts.put(line.number(), line.text()));
        for (RuleListResolver.LineAnswer line : answer.lines()) {
            String text = texts.get(line.line());
            String kind = line.kind().name();
            if (line.result() != RuleListResolver.Result.FOUND) {
                items.add(unpinned(line.line(), text, kind, line.result().name(), null, line.duplicateOf()));
                continue;
            }
            RuleListResolver.Match match = line.matches().get(0);
            String selected = chosen;
            var inside = match.policies().stream().filter(p -> p.candidateId().equals(selected)).findFirst();
            // A name is never matched by guess: a name the chosen policy does not hold is not a rule of this list.
            if (selected != null && inside.isEmpty() && line.kind() == RuleListResolver.Kind.NAME) {
                items.add(unpinned(line.line(), text, kind, NOT_FOUND, "NOT_IN_CHOSEN_POLICY", null));
                continue;
            }
            RuleListResolver.Place place = inside.orElse(match.policies().get(0));
            String excluded = excluded(match);
            if (excluded == null && place.policyId() == null) excluded = "OWNER_POLICY_NOT_STORED";
            if (excluded != null) {
                items.add(unpinned(line.line(), text, kind, OUT_OF_SCOPE, excluded, null));
                continue;
            }
            // A UID line and a name line may name the same rule: it is changed once.
            String identity = String.join("\u0000", match.vendor(), match.managerId(), match.container(),
                    match.uid().isEmpty() ? "name:" + match.name() : "uid:" + match.uid());
            Integer first = ruleLine.putIfAbsent(identity, line.line());
            if (first != null) {
                items.add(unpinned(line.line(), text, kind, DUPLICATE_LINE, null, first));
                continue;
            }
            PolicySnapshot snapshot = loaded.computeIfAbsent(place.policyId(), policies).orElse(null);
            SnapshotIndex stored = snapshot == null ? null
                    : indexes.computeIfAbsent(place.policyId(), id -> SnapshotIndex.of(snapshot));
            Located located = stored == null ? null : stored.locate(match);
            if (located == null) {
                items.add(unpinned(line.line(), text, kind, NOT_FOUND, "RULE_NOT_IN_STORED_POLICY", null));
                continue;
            }
            PolicySnapshot.Rule rule = located.rule();
            // The run proves a layer by the policy package that lists it; a package does not list its inline layers, so
            // the run proves an inline layer by the one rule of the package's ordered layers that opens it. That proof
            // has one level only: a rule whose inline layer is opened from another inline layer, or whose opening rule
            // the stored policy does not hold, would be approved and then stop. The line says so here instead.
            String inlineRefusal = "CP".equals(match.vendor()) ? stored.inlineRefusal(located.section()) : null;
            if (inlineRefusal != null) {
                items.add(unpinned(line.line(), text, kind, OUT_OF_SCOPE, inlineRefusal, null));
                continue;
            }
            boolean inline = stored.opensInlineLayer(rule);
            if (inline && "DELETE".equals(action)) {
                items.add(unpinned(line.line(), text, kind, OUT_OF_SCOPE, "INLINE_LAYER_CALLER_DELETE", null));
                continue;
            }
            List<String> warnings = warnings(action, rule, inline, shared(match, holders), listMade);
            // The result word does not count the protected site: such a rule stays in the job until it is left out.
            boolean plain = warnings.isEmpty();
            List<ProtectedSites.Match> touched = protectedIn
                    .computeIfAbsent(place.policyId(), id -> protectedSites.new OfPolicy(snapshot)).matches(rule);
            if (!touched.isEmpty()) {
                warnings = new ArrayList<>(warnings);
                warnings.add(PROTECTED_SITE_NETWORK);
                warnings = List.copyOf(warnings);
            }
            // What the run compares with the manager's answer; without it the rule can never be approved.
            String contentDigest = StoredRuleContent.of(snapshot, rule).map(RuleComparison::digest).orElse(null);
            String result = contentDigest == null ? CANNOT_BE_COMPARED
                    : "DISABLE".equals(action) && Boolean.FALSE.equals(rule.enabled()) ? ALREADY_DISABLED
                    : plain ? WILL_CHANGE : NEEDS_A_LOOK;
            Part part = parts.computeIfAbsent(place.policyId(), id -> new Part(parts.size() + 1, id, match.vendor(),
                    match.managerId(), match.manager(), match.container(), place.policy(), place.collectedAt(),
                    Boolean.TRUE.equals(place.complete()), place.delivery()));
            List<String> alsoIn = match.policies().stream().filter(p -> !p.candidateId().equals(place.candidateId()))
                    .map(RuleListResolver.Place::policy).toList();
            String section = located.section().name();
            String layer = "PAN".equals(match.vendor()) ? match.container() : PolicySnapshot.layerName(List.of(located.section()));
            String rulebase = !"PAN".equals(match.vendor()) ? "ACCESS"
                    : section.startsWith("Pre") ? "PRE" : section.startsWith("Post") ? "POST" : "LOCAL";
            var hits = rule.hitCounts();
            items.add(new Item(line.line(), text, kind, result, null, null, part.partNo(), match.uid(), match.name(),
                    stored.layerUids().get(located.section().id()), layer, rulebase, rule.number() > 0 ? rule.number() : null,
                    contentDigest, warnings, new Detail(rule.enabled(), rule.action(),
                            cell(snapshot, rule.source()), cell(snapshot, rule.destination()), cell(snapshot, rule.service()),
                            hits == null ? null : hits.hits(), hits == null ? null : hits.lastHit(),
                            hits == null ? null : hits.collectedAt(), alsoIn, touched)));
        }
        var candidates = answer.candidates().stream().map(c -> new RuleChangeJobApi.CandidateView(c.candidateId(), c.policyId(),
                c.vendor(), c.managerId(), c.manager(), c.container(), c.policy(), c.lineCount(), c.complete(), c.delivery()))
                .toList();
        return new Checked(chosen, List.copyOf(parts.values()), List.copyOf(items), candidates);
    }

    /**
     * The protected networks one stored rule touches now, for a job made from an earlier one; empty (no value) when the
     * stored policy or the rule in it cannot be read.
     */
    Optional<List<ProtectedSites.Match>> protectedSites(ProtectedSites current, PolicySnapshot snapshot, String container,
            String uid, String name) {
        if (snapshot == null) return Optional.empty();
        Located located = SnapshotIndex.of(snapshot).locate(container, uid == null ? "" : uid, name);
        return located == null ? Optional.empty()
                : Optional.of(current.new OfPolicy(snapshot).matches(located.rule()));
    }

    ProtectedSites currentSites() {
        return sites.get();
    }

    private static Item unpinned(int line, String text, String kind, String result, String reason, Integer duplicateOf) {
        return new Item(line, text, kind, result, reason, duplicateOf, null, null, null, null, null, null, null, null,
                List.of(), Detail.NONE);
    }

    private static String excluded(RuleListResolver.Match match) {
        if ("PAN".equals(match.vendor()) && RuleListResolver.PAN_SHARED.equals(match.container())) return "PAN_SHARED_RULE";
        if ("CP".equals(match.vendor()) && "Global".equalsIgnoreCase(match.container())) return "CP_GLOBAL_DOMAIN";
        return "ACCESS".equals(match.rulebase()) ? null : "NAT_OR_DEFAULT_RULE";
    }

    private record Located(PolicySnapshot.Section section, PolicySnapshot.Rule rule) {
    }

    /**
     * @param rules      by section source and UID or name, the first rule of the security evaluation that carries it
     * @param callers    the rules a section names as its parent
     * @param layerUids  by section id, the layer that ends with it
     * @param sectionOf  by rule id, the first section that holds the rule (every section, as a section's parent may be any)
     */
    private record SnapshotIndex(boolean paloAlto, Map<String, Located> rules, Set<String> callers,
            Map<String, String> layerUids, Map<String, PolicySnapshot.Section> sectionOf) {

        static SnapshotIndex of(PolicySnapshot snapshot) {
            boolean paloAlto = snapshot.metadata() != null && "PAN".equals(snapshot.metadata().vendor());
            Map<String, Located> rules = new HashMap<>();
            Set<String> callers = new HashSet<>();
            Map<String, PolicySnapshot.Section> sectionOf = new HashMap<>();
            for (PolicySnapshot.Section section : snapshot.sections()) {
                if (section.parentRuleId() != null) callers.add(section.parentRuleId());
                for (PolicySnapshot.Rule rule : section.rules()) {
                    if (rule.id() != null) sectionOf.putIfAbsent(rule.id(), section);
                }
                if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
                String scope = paloAlto ? section.source() : "";
                for (PolicySnapshot.Rule rule : section.rules()) {
                    Located located = new Located(section, rule);
                    if (rule.uuid() != null) rules.putIfAbsent(key(scope, "uid", rule.uuid()), located);
                    if (rule.name() != null) rules.putIfAbsent(key(scope, "name", rule.name()), located);
                }
            }
            Map<String, String> layerUids = new HashMap<>();
            if (snapshot.metadata() != null) {
                for (PolicySnapshot.LayerEnd end : snapshot.metadata().layerEnds()) {
                    if (end.layerUid() == null) continue;
                    end.sectionIds().forEach(section -> layerUids.putIfAbsent(section, end.layerUid()));
                }
            }
            return new SnapshotIndex(paloAlto, rules, callers, layerUids, sectionOf);
        }

        Located locate(RuleListResolver.Match match) {
            return locate(match.container(), match.uid(), match.name());
        }

        Located locate(String container, String uid, String name) {
            String scope = paloAlto ? container : "";
            return rules.get(uid.isEmpty() ? key(scope, "name", name) : key(scope, "uid", uid));
        }

        /**
         * Null for a rule of an ordered layer or of an inline layer opened from an ordered layer; else why the run could
         * not prove its layer.
         */
        String inlineRefusal(PolicySnapshot.Section section) {
            if (section.parentRuleId() == null) return null;
            PolicySnapshot.Section caller = sectionOf.get(section.parentRuleId());
            if (caller == null) return "CP_INLINE_LAYER_RULE";
            return caller.parentRuleId() == null ? null : "CP_NESTED_INLINE_LAYER_RULE";
        }

        boolean opensInlineLayer(PolicySnapshot.Rule rule) {
            return rule.extras().containsKey("inline-layer") || callers.contains(rule.id());
        }

        private static String key(String scope, String kind, String value) {
            return String.join("\u0000", scope, kind, value);
        }
    }

    /** By manager, device group and UID, the Palo Alto device groups whose stored policy shows the rule. */
    private static Map<String, Set<String>> panHolders(Found found) {
        Map<String, String> managers = new HashMap<>();
        found.policies().forEach(policy -> managers.put(policy.policyId(), policy.sourceId()));
        Map<String, Set<String>> holders = new HashMap<>();
        for (PolicyRuleIndexRepository.Rule rule : found.rules()) {
            String manager = managers.get(rule.policyId());
            if (manager == null || rule.uid().isEmpty()) continue;
            holders.computeIfAbsent(String.join("\u0000", manager, rule.sectionSource(), rule.uid()), k -> new HashSet<>())
                    .add(rule.policyId());
        }
        return holders;
    }

    /** A Check Point rule in several packages, or a Palo Alto rule that other device groups show from the owning group. */
    private static boolean shared(RuleListResolver.Match match, Map<String, Set<String>> holders) {
        if (!"PAN".equals(match.vendor())) return match.policies().size() > 1;
        return !match.uid().isEmpty() && holders
                .getOrDefault(String.join("\u0000", match.managerId(), match.container(), match.uid()), Set.of()).size() > 1;
    }

    private static List<String> warnings(String action, PolicySnapshot.Rule rule, boolean inline, boolean shared,
            Instant listMade) {
        List<String> warnings = new ArrayList<>();
        // An action that is not known to allow is treated as blocking.
        if (!inline && (rule.action() == null || !ALLOWING.contains(rule.action().toLowerCase(Locale.ROOT)))) {
            warnings.add(BLOCKING);
        }
        if (shared) warnings.add(SHARED);
        if (inline) warnings.add(OPENS_INLINE_LAYER);
        Instant lastHit = rule.hitCounts() == null ? null : instant(rule.hitCounts().lastHit());
        if (listMade != null && lastHit != null && !lastHit.isBefore(listMade)) warnings.add(TRAFFIC_SINCE_LIST);
        if ("DELETE".equals(action) && Boolean.TRUE.equals(rule.enabled())) warnings.add(STILL_ENABLED);
        if (rule.enabled() == null) warnings.add(STATE_NOT_KNOWN);
        return List.copyOf(warnings);
    }

    /** A date (start of that day, UTC) or an instant with or without offset; null for anything else. */
    static Instant instant(String text) {
        if (text == null || text.isBlank()) return null;
        String value = text.strip();
        try {
            if (value.length() == 10) return LocalDate.parse(value).atStartOfDay(ZoneOffset.UTC).toInstant();
            return OffsetDateTime.parse(value).toInstant().truncatedTo(ChronoUnit.SECONDS);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    private static Cell cell(PolicySnapshot snapshot, PolicySnapshot.Cell cell) {
        if (cell == null) return null;
        List<String> names = cell.refs().stream().limit(NAMES_PER_CELL).map(ref -> {
            var object = snapshot.objects().get(ref);
            return object == null ? "UNKNOWN" : object.name();
        }).toList();
        return new Cell(cell.refs().size(), names, cell.negated());
    }
}
