package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Found;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Policy;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Finds the policy of a pasted list of rule UIDs or names (docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3).
 * Pure: it works on the indexed rows it is given and contacts nothing.
 *
 * <p>A line is a UID, a name (a line of digits is a name) or {@code #12}, the rule number inside an already chosen policy.
 * Every match is exact. A Palo Alto rule is one rule however many device groups show it, and belongs to the scope that
 * is its source; a Check Point rule of a shared layer is one rule that lists every package holding it. A policy is
 * proposed only when exactly one holds every found name.</p>
 */
final class RuleListResolver {

    /**
     * A technical ceiling, not a policy limit (PO 2026-12-28): a job takes as many rules as the person asks for, and the
     * screen warns above 2,000. It stands at two and a half times the 20,000 rules a job must take. A checked list is held
     * whole in the memory of the service, the browser and the change worker (512 MiB), which is what sets it.
     */
    static final int MAX_LINES = 50_000;
    static final String PAN_SHARED = "Shared";
    static final String NOT_DELIVERED = "NOT_DELIVERED", NOT_KNOWN = "NOT_KNOWN";
    private static final Pattern NUMBER = Pattern.compile("#[0-9]{1,9}");
    private static final Pattern UUID_SHAPE = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    enum Kind { UID, NAME, NUMBER }

    enum Result { FOUND, FOUND_IN_SEVERAL, NOT_FOUND, DUPLICATE_LINE, NUMBER_NEEDS_POLICY }

    /** One non-blank input line; {@code number}: its 1-based position in the pasted list. */
    record Line(int number, String text, Integer ruleNumber) {
    }

    /** One policy that holds a rule, with where the rule stands in it; {@code number} null: not known in this policy. */
    record Place(String candidateId, String policyId, String policy, String section, Integer number, String collectedAt,
            Boolean complete, String delivery) {
    }

    /** One rule. {@code container}: the Check Point domain or the Palo Alto scope that owns the rule. */
    record Match(String vendor, String managerId, String manager, String container, String uid, String name, Boolean enabled,
            String action, String rulebase, List<Place> policies) {
    }

    record LineAnswer(int line, Kind kind, String text, Result result, Integer duplicateOf, List<Match> matches) {
    }

    record Candidate(String candidateId, String policyId, String vendor, String managerId, String manager, String container,
            String policy, int lineCount, Boolean complete, String delivery) {
    }

    /** What was searched, so that "not found" can be read for what it is. */
    record Searched(int policies, long rules, List<Policy> incomplete, int notDelivered, String oldestCollectedAt,
            String newestCollectedAt) {
    }

    record Answer(List<LineAnswer> lines, List<Candidate> candidates, String proposed, String chosen, Searched searched) {
    }

    /** A list that cannot be read at all. */
    static final class Refusal extends RuntimeException {
        private final String code;

        Refusal(String code) {
            super(code);
            this.code = code;
        }

        String code() {
            return code;
        }
    }

    private record RuleKey(String vendor, String manager, String scope, String identity) {
    }

    private record Row(Policy policy, Rule rule) {
    }

    private record Scope(String vendor, String sourceId, String container) {
    }

    private RuleListResolver() {
    }

    static List<Line> parse(List<String> raw) {
        if (raw == null) throw new Refusal("LINES_REQUIRED");
        if (raw.size() > MAX_LINES * 5) throw new Refusal("TOO_MANY_LINES");
        List<Line> lines = new ArrayList<>();
        for (int i = 0; i < raw.size(); i++) {
            String text = raw.get(i) == null ? "" : raw.get(i).strip();
            if (text.isEmpty()) continue;
            Integer number = NUMBER.matcher(text).matches() ? Integer.valueOf(text.substring(1)) : null;
            lines.add(new Line(i + 1, text, number));
        }
        if (lines.isEmpty()) throw new Refusal("LINES_REQUIRED");
        if (lines.size() > MAX_LINES) throw new Refusal("TOO_MANY_LINES");
        return lines;
    }

    /** The texts searched as UID and name; a text the database cannot hold is left out and stays not found. */
    static Set<String> keys(List<Line> lines) {
        Set<String> keys = new LinkedHashSet<>();
        for (Line line : lines) {
            if (line.ruleNumber() == null && line.text().indexOf(0) < 0) keys.add(line.text());
        }
        return keys;
    }

    static Set<Integer> numbers(List<Line> lines) {
        Set<Integer> numbers = new LinkedHashSet<>();
        for (Line line : lines) if (line.ruleNumber() != null) numbers.add(line.ruleNumber());
        return numbers;
    }

    /**
     * @param chosen   the candidate the person chose, or null
     * @param delivery by policy id, whether the manager still delivers it (absent: not known)
     */
    static Answer resolve(List<Line> lines, String chosen, Found found, Map<String, String> delivery) {
        Map<String, Policy> policies = new LinkedHashMap<>();
        for (Policy policy : found.policies()) policies.put(policy.policyId(), policy);
        // The stored policy of each Palo Alto device group: where an owned rule is read and numbered.
        Map<Scope, Policy> owners = new HashMap<>();
        for (Policy policy : found.policies()) {
            if (!"PAN".equals(policy.vendor())) continue;
            owners.merge(new Scope("PAN", policy.sourceId(), policy.containerName()), policy,
                    (a, b) -> a.collectedAt().compareTo(b.collectedAt()) >= 0 ? a : b);
        }

        Map<RuleKey, List<Row>> rows = new LinkedHashMap<>();
        Map<String, Set<RuleKey>> byUid = new HashMap<>(), byName = new HashMap<>();
        Map<Integer, Set<RuleKey>> byNumber = new HashMap<>();
        for (Rule rule : found.rules()) {
            Policy policy = policies.get(rule.policyId());
            if (policy == null) continue;
            RuleKey key = key(policy, rule);
            rows.computeIfAbsent(key, k -> new ArrayList<>()).add(new Row(policy, rule));
            if (!rule.uid().isEmpty()) byUid.computeIfAbsent(rule.uid(), k -> new LinkedHashSet<>()).add(key);
            if (!rule.name().isEmpty()) byName.computeIfAbsent(trimmed(rule.name()), k -> new LinkedHashSet<>()).add(key);
        }
        Map<RuleKey, Match> matches = new HashMap<>();
        rows.forEach((key, views) -> matches.put(key, match(key, views, owners, delivery)));
        // "#12" means a rule the chosen policy holds itself, in its access rulebase.
        if (chosen != null) {
            for (Rule rule : found.rules()) {
                Policy policy = policies.get(rule.policyId());
                if (policy == null || !chosen.equals(policy.policyId())) continue;
                RuleKey key = key(policy, rule);
                Match match = matches.get(key);
                if ("ACCESS".equals(match.rulebase()) && match.policies().stream().anyMatch(p -> chosen.equals(p.candidateId()))) {
                    byNumber.computeIfAbsent(rule.number(), k -> new LinkedHashSet<>()).add(key);
                }
            }
        }

        // Every match of every line, before a choice narrows them: the candidates never depend on the choice.
        List<LineAnswer> all = new ArrayList<>();
        Map<String, Integer> firstLineOf = new HashMap<>();
        for (Line line : lines) {
            Integer first = firstLineOf.putIfAbsent(line.text(), line.number());
            Kind kind;
            Set<RuleKey> keys;
            if (line.ruleNumber() != null) {
                kind = Kind.NUMBER;
                keys = byNumber.getOrDefault(line.ruleNumber(), Set.of());
            } else if (byUid.containsKey(line.text())) {
                kind = Kind.UID;
                keys = byUid.get(line.text());
            } else {
                keys = byName.getOrDefault(line.text(), Set.of());
                kind = keys.isEmpty() && UUID_SHAPE.matcher(line.text()).matches() ? Kind.UID : Kind.NAME;
            }
            if (first != null) {
                all.add(new LineAnswer(line.number(), kind, line.text(), Result.DUPLICATE_LINE, first, List.of()));
                continue;
            }
            List<Match> of = keys.stream().map(matches::get).sorted(ORDER).toList();
            Result result = kind == Kind.NUMBER && chosen == null ? Result.NUMBER_NEEDS_POLICY : result(of);
            all.add(new LineAnswer(line.number(), kind, line.text(), result, null, of));
        }

        // Candidate -> the lines it holds, and the place that describes it.
        Map<String, Set<Integer>> held = new LinkedHashMap<>();
        Map<String, Candidate> described = new HashMap<>();
        for (LineAnswer line : all) {
            for (Match match : line.matches()) {
                for (Place place : match.policies()) {
                    held.computeIfAbsent(place.candidateId(), k -> new LinkedHashSet<>()).add(line.line());
                    described.putIfAbsent(place.candidateId(), new Candidate(place.candidateId(), place.policyId(), match.vendor(),
                            match.managerId(), match.manager(), match.container(), place.policy(), 0, place.complete(),
                            place.delivery()));
                }
            }
        }
        List<Candidate> candidates = held.entrySet().stream().map(e -> {
            Candidate c = described.get(e.getKey());
            return new Candidate(c.candidateId(), c.policyId(), c.vendor(), c.managerId(), c.manager(), c.container(), c.policy(),
                    e.getValue().size(), c.complete(), c.delivery());
        }).sorted(Comparator.comparingInt(Candidate::lineCount).reversed().thenComparing(Candidate::policy)
                .thenComparing(Candidate::candidateId)).toList();

        if (chosen != null && !held.containsKey(chosen) && !policies.containsKey(chosen)) throw new Refusal("UNKNOWN_CANDIDATE");

        List<LineAnswer> answered = chosen == null ? all : all.stream().map(line -> narrow(line, chosen)).toList();
        return new Answer(answered, candidates, proposed(all, candidates, held), chosen, searched(found.policies(), delivery));
    }

    /** A line the chosen policy holds is answered inside it; any other line still shows where its rules are. */
    private static LineAnswer narrow(LineAnswer line, String chosen) {
        List<Match> inside = line.matches().stream()
                .filter(m -> m.policies().stream().anyMatch(p -> chosen.equals(p.candidateId()))).toList();
        if (inside.isEmpty()) return line;
        return new LineAnswer(line.line(), line.kind(), line.text(), result(inside), line.duplicateOf(), inside);
    }

    private static String proposed(List<LineAnswer> lines, List<Candidate> candidates, Map<String, Set<Integer>> held) {
        List<Integer> names = foundLines(lines, Kind.NAME);
        List<Integer> wanted = names.isEmpty() ? foundLines(lines, Kind.UID) : names;
        if (wanted.isEmpty()) return null;
        List<Candidate> holders = candidates.stream().filter(c -> !NOT_DELIVERED.equals(c.delivery()))
                .filter(c -> held.get(c.candidateId()).containsAll(wanted)).toList();
        return holders.size() == 1 ? holders.get(0).candidateId() : null;
    }

    private static List<Integer> foundLines(List<LineAnswer> lines, Kind kind) {
        return lines.stream().filter(l -> l.kind() == kind && !l.matches().isEmpty()).map(LineAnswer::line).toList();
    }

    private static Result result(List<Match> matches) {
        return matches.isEmpty() ? Result.NOT_FOUND : matches.size() == 1 ? Result.FOUND : Result.FOUND_IN_SEVERAL;
    }

    private static RuleKey key(Policy policy, Rule rule) {
        if ("PAN".equals(policy.vendor())) {
            // Without a UUID the same scope, section and name is the identity the rule history uses too.
            String identity = !rule.uid().isEmpty() ? "uid:" + rule.uid()
                    : !rule.name().isEmpty() ? PolicySnapshot.ref("name", rule.sectionName(), rule.name())
                    : PolicySnapshot.ref("row", rule.policyId(), Integer.toString(rule.ordinal()));
            return new RuleKey("PAN", policy.sourceId(), rule.sectionSource(), identity);
        }
        String identity = !rule.uid().isEmpty() ? "uid:" + rule.uid()
                : PolicySnapshot.ref("row", rule.policyId(), Integer.toString(rule.ordinal()));
        return new RuleKey(policy.vendor(), policy.sourceId(), policy.containerId(), identity);
    }

    private static Match match(RuleKey key, List<Row> views, Map<Scope, Policy> owners, Map<String, String> delivery) {
        // A view the manager still delivers before one it does not, then the newest evidence.
        List<Row> ordered = views.stream().sorted(Comparator
                .comparing((Row r) -> NOT_DELIVERED.equals(delivery.get(r.policy().policyId())))
                .thenComparing(r -> r.policy().collectedAt(), Comparator.reverseOrder())
                .thenComparing(r -> r.policy().policyId())
                .thenComparingInt(r -> r.rule().ordinal())).toList();
        Row first = ordered.get(0);
        List<Place> places = new ArrayList<>();
        String container;
        if ("PAN".equals(key.vendor())) {
            container = key.scope();
            Policy owner = owners.get(new Scope("PAN", key.manager(), key.scope()));
            Row own = owner == null ? null : ordered.stream()
                    .filter(r -> r.policy().policyId().equals(owner.policyId())).findFirst().orElse(null);
            if (own != null) first = own;
            String candidate = owner != null ? owner.policyId() : PolicySnapshot.ref("rule-list-owner", key.manager(), container);
            places.add(new Place(candidate, owner == null ? null : owner.policyId(),
                    owner == null ? container : owner.name(), first.rule().sectionName(),
                    // Every device group numbers its own view: without the owner's view the number is not known.
                    own == null ? null : own.rule().number(),
                    own != null ? own.policy().collectedAt() : first.policy().collectedAt(),
                    owner == null ? null : owner.complete(),
                    owner == null ? NOT_KNOWN : delivery.getOrDefault(owner.policyId(), NOT_KNOWN)));
        } else {
            container = first.policy().containerName();
            Set<String> seen = new LinkedHashSet<>();
            for (Row row : ordered) {
                if (!seen.add(row.policy().policyId())) continue;
                places.add(new Place(row.policy().policyId(), row.policy().policyId(), row.policy().name(),
                        row.rule().sectionName(), row.rule().number(), row.policy().collectedAt(), row.policy().complete(),
                        delivery.getOrDefault(row.policy().policyId(), NOT_KNOWN)));
            }
            places.sort(Comparator.comparing((Place p) -> NOT_DELIVERED.equals(p.delivery())).thenComparing(Place::policy)
                    .thenComparing(Place::policyId));
        }
        return new Match(key.vendor(), first.policy().sourceId(), first.policy().sourceName(), container, first.rule().uid(),
                first.rule().name(), first.rule().enabled(), first.rule().action(),
                PolicySnapshot.rulebaseKind(key.vendor(), first.rule().sectionName(), first.rule().sectionSource()).name(),
                List.copyOf(places));
    }

    private static final Comparator<Match> ORDER = Comparator.comparing(Match::vendor).thenComparing(Match::manager)
            .thenComparing(Match::container).thenComparing((Match m) -> m.policies().get(0).policy())
            .thenComparing(m -> m.policies().get(0).section())
            .thenComparing(m -> Objects.requireNonNullElse(m.policies().get(0).number(), 0)).thenComparing(Match::uid);

    private static Searched searched(List<Policy> policies, Map<String, String> delivery) {
        String oldest = null, newest = null;
        long rules = 0;
        int notDelivered = 0;
        List<Policy> incomplete = new ArrayList<>();
        for (Policy policy : policies) {
            rules += policy.ruleCount();
            if (!policy.complete()) incomplete.add(policy);
            if (NOT_DELIVERED.equals(delivery.get(policy.policyId()))) notDelivered++;
            if (oldest == null || policy.collectedAt().compareTo(oldest) < 0) oldest = policy.collectedAt();
            if (newest == null || policy.collectedAt().compareTo(newest) > 0) newest = policy.collectedAt();
        }
        return new Searched(policies.size(), rules, List.copyOf(incomplete), notDelivered, oldest, newest);
    }

    /** The same trim the index query applies to a stored name. */
    private static String trimmed(String name) {
        int start = 0, end = name.length();
        while (start < end && " \t\r\n".indexOf(name.charAt(start)) >= 0) start++;
        while (end > start && " \t\r\n".indexOf(name.charAt(end - 1)) >= 0) end--;
        return name.substring(start, end);
    }
}
