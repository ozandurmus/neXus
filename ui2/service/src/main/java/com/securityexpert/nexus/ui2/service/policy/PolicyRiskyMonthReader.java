package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Capture;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Change;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Delta;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Month;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Names;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.RuleRow;
import java.time.Instant;
import java.time.LocalDate;
import java.time.YearMonth;
import java.util.*;

/**
 * The reads of the monthly risky rules (docs/design/MONTHLY_RISKY_RULES_2027_01_01.md): the two month tables, joined for "why" to the
 * rule history of the same window. No snapshot document is read and nothing is analysed. HIGH_RISK_SERVICE is stored and never answered.
 */
final class PolicyRiskyMonthReader {
    /** The marks that count, in order. */
    static final List<String> MARKS = List.of(PolicyRiskyRules.ANY_SOURCE, PolicyRiskyRules.ANY_DESTINATION, PolicyRiskyRules.ANY_SERVICE,
        PolicyRiskyRules.ANY_ALL, PolicyRiskyRules.BROAD_ACCESS);
    static final String ADDED = "ADDED", REMOVED = "REMOVED", STAYED = "STAYED";
    static final String NOT_READ = "NOT_READ", NO_PREVIOUS = "NO_PREVIOUS", DEFINITION_CHANGED = "DEFINITION_CHANGED";
    static final String NEW_RULE = "NEW_RULE", ENABLED = "ENABLED", WIDENED = "WIDENED", DELETED = "DELETED", DISABLED = "DISABLED",
        NARROWED = "NARROWED", OBJECT_CHANGED = "OBJECT_CHANGED", NOW_EVALUABLE = "NOW_EVALUABLE", NOT_EVALUABLE = "NOT_EVALUABLE",
        UNKNOWN = "UNKNOWN";
    static final Set<String> CHANGES = Set.of(ADDED, REMOVED, STAYED);
    static final Set<String> REASONS = Set.of(NOT_READ, NO_PREVIOUS, DEFINITION_CHANGED);
    static final Set<String> WHYS = Set.of(NEW_RULE, ENABLED, WIDENED, DELETED, DISABLED, NARROWED, OBJECT_CHANGED, NOW_EVALUABLE,
        NOT_EVALUABLE, UNKNOWN);
    private static final Set<String> MATCHING_FIELDS = Set.of("source", "destination", "service", "application", "action");
    private static final List<String> IDENTITY_EXTRAS = List.of("source-user", "user", "security-group");

    private final PolicyRiskyMonthRepository repository;
    private final ObjectMapper json;

    PolicyRiskyMonthReader(PolicyRiskyMonthRepository repository, ObjectMapper json) {
        this.repository = repository;
        this.json = json;
    }

    /** The month a request means: the asked one, else the newest stored one, else null. */
    YearMonth month(YearMonth asked) {
        if (asked != null) return asked;
        var months = repository.months();
        return months.isEmpty() ? null : YearMonth.from(months.get(0));
    }

    /** The answer while no month is stored and none was asked for. */
    static Map<String, Object> nothingStored() {
        Map<String, Object> totals = new LinkedHashMap<>();
        for (String key : List.of("current", "previous", "added", "removed", "evaluableChanged", "comparable", "notComparable")) totals.put(key, 0);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("month", null);
        body.put("previousMonth", null);
        body.put("months", List.of());
        body.put("open", false);
        body.put("marks", MARKS);
        body.put("totals", totals);
        body.put("policies", List.of());
        return body;
    }

    /** Whether the policy is a stored one; only then can it have months. */
    boolean stored(Collection<String> policyIds) {
        return repository.names(policyIds).keySet().containsAll(policyIds);
    }

    private record Pair(Month current, Month previous) {
        String reason() { return PolicyRiskyMonthReader.reason(current, previous); }
    }

    /** Why two months of a policy are not compared, or null. */
    static String reason(Month current, Month previous) {
        return current == null ? NOT_READ : previous == null ? NO_PREVIOUS
            : current.definitionVersion() != previous.definitionVersion() ? DEFINITION_CHANGED : null;
    }

    private Map<String, Pair> pairs(YearMonth month, String policyId) {
        LocalDate now = month.atDay(1), before = month.minusMonths(1).atDay(1);
        Map<String, Month> current = new HashMap<>(), previous = new HashMap<>();
        for (var row : repository.monthRows(now, before, policyId)) (row.month().equals(now) ? current : previous).put(row.policyId(), row);
        Set<String> ids = new HashSet<>(current.keySet());
        ids.addAll(previous.keySet());
        Map<String, Pair> out = new HashMap<>();
        for (String id : ids) out.put(id, new Pair(current.get(id), previous.get(id)));
        return out;
    }

    /** The policy table. {@code chosen} empty means every stored policy; else exactly those. */
    Map<String, Object> overview(YearMonth month, boolean open, Collection<String> chosen) {
        var pairs = pairs(month, null);
        var names = repository.names(chosen.isEmpty() ? null : chosen);
        Map<String, Pair> listed = new HashMap<>();
        for (String id : chosen.isEmpty() ? names.keySet() : chosen) listed.put(id, pairs.getOrDefault(id, new Pair(null, null)));
        pairs = listed;
        var deltas = repository.deltas(month.atDay(1), month.minusMonths(1).atDay(1), MARKS);
        int current = 0, previous = 0, added = 0, removed = 0, comparable = 0, evaluable = 0;
        List<Map<String, Object>> policies = new ArrayList<>(pairs.size());
        for (var id : ordered(pairs.keySet(), names)) {
            var pair = pairs.get(id);
            String reason = pair.reason();
            var delta = deltas.getOrDefault(id, new Delta(0, 0, 0, 0));
            if (reason == null) {
                comparable++;
                current += pair.current().risky();
                previous += pair.previous().risky();
                added += delta.added();
                removed += delta.removed();
                evaluable += delta.evaluableAdded() + delta.evaluableRemoved();
            }
            var name = names.get(id);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("policyId", id);
            m.put("name", name == null ? null : name.name());
            m.put("vendor", name == null ? null : name.vendor());
            m.put("containerName", name == null ? null : name.containerName());
            m.put("current", measure(pair.current()));
            m.put("previous", measure(pair.previous()));
            m.put("added", reason == null ? delta.added() : null);
            m.put("removed", reason == null ? delta.removed() : null);
            m.put("evaluableChanged", reason == null ? delta.evaluableAdded() + delta.evaluableRemoved() : null);
            m.put("comparable", reason == null);
            m.put("reason", reason);
            policies.add(m);
        }
        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put("current", current);
        totals.put("previous", previous);
        totals.put("added", added);
        totals.put("removed", removed);
        totals.put("evaluableChanged", evaluable);
        totals.put("comparable", comparable);
        totals.put("notComparable", policies.size() - comparable);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("month", month.toString());
        body.put("previousMonth", month.minusMonths(1).toString());
        body.put("months", repository.months().stream().map(d -> YearMonth.from(d).toString()).toList());
        body.put("open", open);
        body.put("marks", MARKS);
        body.put("totals", totals);
        body.put("policies", policies);
        return body;
    }

    static List<String> ordered(Collection<String> ids, Map<String, Names> names) {
        return ids.stream().sorted(Comparator.<String, String>comparing(id -> {
            var n = names.get(id);
            return n == null || n.name() == null ? "" : n.name().toLowerCase(Locale.ROOT);
        }).thenComparing(Comparator.naturalOrder())).toList();
    }

    private static Map<String, Object> measure(Month month) {
        if (month == null) return null;
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put(PolicyRiskyRules.ANY_SOURCE, month.anySource());
        counts.put(PolicyRiskyRules.ANY_DESTINATION, month.anyDestination());
        counts.put(PolicyRiskyRules.ANY_SERVICE, month.anyService());
        counts.put(PolicyRiskyRules.ANY_ALL, month.anyAll());
        counts.put(PolicyRiskyRules.BROAD_ACCESS, month.broadAccess());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("collectedAt", month.collectedAt().toString());
        m.put("basis", month.basis());
        m.put("risky", month.risky());
        m.put("counts", counts);
        m.put("assessed", month.assessed());
        m.put("notAssessed", month.notAssessed());
        m.put("notEvaluable", month.notEvaluable());
        return m;
    }

    /** The rules of one stored policy: what came in, went out and stayed. */
    Map<String, Object> rules(YearMonth month, String policyId) {
        var pair = pairs(month, policyId).getOrDefault(policyId, new Pair(null, null));
        String reason = pair.reason();
        var name = repository.names(List.of(policyId)).get(policyId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("month", month.toString());
        body.put("previousMonth", month.minusMonths(1).toString());
        body.put("policyId", policyId);
        body.put("name", name == null ? null : name.name());
        body.put("comparable", reason == null);
        body.put("reason", reason);
        body.put("rules", ruleViews(month, policyId, pair));
        return body;
    }

    private List<Map<String, Object>> ruleViews(YearMonth month, String policyId, Pair pair) {
        // A policy not read this month has no rules to show: the month before is never presented as this one.
        if (pair.current() == null) return List.of();
        var current = repository.rules(policyId, month.atDay(1));
        if (pair.reason() != null) {
            // Nothing to compare with: the month's risky rules as they are, none of them called new.
            return current.stream().filter(r -> !counted(r.marks()).isEmpty())
                .map(r -> view(r, counted(r.marks()), List.of(), STAYED, null, null)).toList();
        }
        var previous = repository.rules(policyId, month.minusMonths(1).atDay(1));
        var compared = compare(previous, current);
        Set<String> keys = new HashSet<>();
        for (var c : compared) if (!c.change().equals(STAYED) && c.evaluability() == null) keys.add(c.row().ruleKey());
        Instant from = pair.previous().collectedAt(), to = pair.current().collectedAt();
        Map<String, List<Change>> changes = new HashMap<>();
        for (var change : repository.changes(policyId, from, to, keys)) changes.computeIfAbsent(change.ruleKey(), k -> new ArrayList<>()).add(change);
        var captures = keys.isEmpty() ? List.<Capture>of() : repository.captures(policyId, from, to);
        List<Map<String, Object>> out = new ArrayList<>(compared.size());
        for (var c : compared) {
            Why why = c.change().equals(STAYED) ? new Why(null, null)
                : c.evaluability() != null ? new Why(c.evaluability(), null)
                : why(c.change(), changes.getOrDefault(c.row().ruleKey(), List.of()),
                    unchangedIsProven(c.row().ruleKey(), captures, from, to), json);
            out.add(view(c.row(), c.marks(), c.previousMarks(), c.change(), why.word(), why.at()));
        }
        return out;
    }

    /** {@code row} is the current month's row, for REMOVED the previous one's. */
    record Compared(RuleRow row, List<String> marks, List<String> previousMarks, String change, String evaluability) {}

    static List<String> counted(List<String> marks) { return MARKS.stream().filter(marks::contains).toList(); }

    /** The risky rules of both months: ADDED and REMOVED first, then STAYED, each by rule number. */
    static List<Compared> compare(List<RuleRow> previous, List<RuleRow> current) {
        Map<String, RuleRow> before = new LinkedHashMap<>(), after = new LinkedHashMap<>();
        previous.forEach(r -> before.put(r.matchKey(), r));
        current.forEach(r -> after.put(r.matchKey(), r));
        List<Compared> out = new ArrayList<>();
        for (var row : current) {
            var marks = counted(row.marks());
            if (marks.isEmpty()) continue;
            var old = before.get(row.matchKey());
            var oldMarks = old == null ? List.<String>of() : counted(old.marks());
            if (!oldMarks.isEmpty()) out.add(new Compared(row, marks, oldMarks, STAYED, null));
            else out.add(new Compared(row, marks, oldMarks, ADDED, old != null && old.unknown().containsAll(marks) ? NOW_EVALUABLE : null));
        }
        for (var row : previous) {
            var oldMarks = counted(row.marks());
            if (oldMarks.isEmpty()) continue;
            var now = after.get(row.matchKey());
            if (now != null && !counted(now.marks()).isEmpty()) continue;
            out.add(new Compared(row, List.of(), oldMarks, REMOVED, now != null && now.unknown().containsAll(oldMarks) ? NOT_EVALUABLE : null));
        }
        out.sort(Comparator.<Compared>comparingInt(c -> c.change().equals(ADDED) ? 0 : c.change().equals(REMOVED) ? 1 : 2)
            .thenComparingInt(c -> c.row().number()));
        return out;
    }

    record Why(String word, Instant at) {}

    /**
     * Why a rule came in or went out, from its history rows of the window (oldest first). With no change of what the rule matches,
     * OBJECT_CHANGED only when the history is proven to be whole for this rule, else UNKNOWN.
     */
    static Why why(String change, List<Change> rows, boolean proven, ObjectMapper json) {
        boolean added = ADDED.equals(change);
        Instant created = null, deleted = null, enabledAt = null, matchedAt = null;
        Boolean enabledBefore = null, enabledAfter = null;
        boolean unreadable = false;
        String last = null;
        for (var row : rows) {
            last = row.changeType();
            if ("added".equals(row.changeType())) { created = row.changedAt(); continue; }
            if ("removed".equals(row.changeType())) { deleted = row.changedAt(); continue; }
            try {
                for (JsonNode field : json.readTree(row.changes())) {
                    String name = field.path("field").asText();
                    if ("enabled".equals(name)) {
                        if (enabledBefore == null) enabledBefore = field.path("before").asBoolean();
                        enabledAfter = field.path("after").asBoolean();
                        enabledAt = row.changedAt();
                    } else if (MATCHING_FIELDS.contains(name) || "extras".equals(name) && identityDiffers(field)) {
                        matchedAt = row.changedAt();
                    }
                }
            } catch (com.fasterxml.jackson.core.JsonProcessingException broken) {
                unreadable = true;
            }
        }
        if (added && created != null) return new Why(NEW_RULE, created);
        if (!added && "removed".equals(last)) return new Why(DELETED, deleted);
        if (enabledBefore != null && !enabledBefore.equals(enabledAfter) && enabledAfter == added) return new Why(added ? ENABLED : DISABLED, enabledAt);
        if (matchedAt != null) return new Why(added ? WIDENED : NARROWED, matchedAt);
        return new Why(proven && !unreadable && created == null && deleted == null && enabledAt == null ? OBJECT_CHANGED : UNKNOWN, null);
    }

    private static boolean identityDiffers(JsonNode field) {
        for (String key : IDENTITY_EXTRAS) if (!field.path("before").path(key).equals(field.path("after").path(key))) return true;
        return false;
    }

    /**
     * Whether "no history row" proves "the rule itself did not change": both collections were compared by the history capture, and no
     * capture between them restarted the history or left this rule's key out as ambiguous.
     */
    static boolean unchangedIsProven(String ruleKey, List<Capture> captures, Instant from, Instant to) {
        boolean start = false, end = false;
        for (var c : captures) {
            boolean compared = !"SKIPPED_FAILURES".equals(c.outcome());
            if (c.collectedAt().equals(from)) { start |= compared; continue; }
            if (!compared) continue;
            if (!"DIFFED".equals(c.outcome())) return false;
            if (ruleKey.startsWith("uuid:") ? c.ambiguousUuidKeys().contains(ruleKey) || c.ambiguousUuidKeys().size() >= 50
                    : c.ambiguousBefore() > 0 || c.ambiguousAfter() > 0) return false;
            end |= c.collectedAt().equals(to);
        }
        return start && end;
    }

    private static Map<String, Object> view(RuleRow r, List<String> marks, List<String> previousMarks, String change, String why, Instant at) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleId", r.ruleId());
        m.put("uid", r.uid());
        m.put("number", r.number());
        m.put("name", r.name());
        m.put("section", r.section());
        m.put("source", named(r.sourceNames(), r.sourceKinds(), r.negated().contains("source")));
        m.put("destination", named(r.destinationNames(), r.destinationKinds(), r.negated().contains("destination")));
        m.put("service", named(r.serviceNames(), r.serviceKinds(), r.negated().contains("service")));
        Map<String, Object> more = new LinkedHashMap<>();
        more.put("source", r.sourceMore());
        more.put("destination", r.destinationMore());
        more.put("service", r.serviceMore());
        m.put("more", more);
        m.put("marks", marks);
        m.put("previousMarks", previousMarks);
        m.put("change", change);
        m.put("why", why);
        m.put("changedAt", at == null ? null : at.toString());
        return m;
    }

    private static List<PolicyRiskyMonthName> named(List<String> names, List<String> kinds, boolean negated) {
        List<PolicyRiskyMonthName> out = new ArrayList<>(names.size());
        for (int i = 0; i < names.size(); i++) out.add(new PolicyRiskyMonthName(names.get(i), i < kinds.size() ? kinds.get(i) : "UNKNOWN", negated));
        return out;
    }
}
