package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Policy Insights cleanup step 3 (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 12.3 Flow 9a,
 * FROZEN, PO 2026-12-18 Q29 + Q30): the read-only risk ranking of the I6 (High permissiveness) rules of one stored package.
 *
 * <p>The ranking is a closed table of reasons with fixed points; there is no percentage and no score the operator can
 * mistake for one. The reasons, in the order of the design, are: the outcome of the latest published Zone Matrix run
 * against exactly this collection ({@code ZM_VIOLATION}, then {@code ZM_VIOLATION_CONDITION_IGNORED} when the finding
 * carries {@code IDENTITY_IGNORED} / {@code TIME_IGNORED}, then {@code ZM_NOT_EVALUABLE}); the {@code Any} source,
 * destination and service cells the I6 evidence already names; the closed five-entry high-risk service table
 * ({@code tcp/21}, {@code tcp/23}, {@code tcp/80}, {@code tcp/8080}, {@code tcp/389}, nothing else); and the hit fact.
 * The points are chosen so that the sum orders rules exactly as the four criteria do in that order. Ties fall back to the
 * rule number. Nothing here reads a device, a clock or a log.</p>
 *
 * <p>Fail-closed: a Zone Matrix run of another collection, no run, or no readable run is shown as such and adds no
 * points; an unresolvable service cell adds no service reason and says so; a missing counter is {@code HITS_UNKNOWN},
 * never zero. "No finding stored" is never worded as compliant.</p>
 */
final class PolicyBroadRisk {
    private PolicyBroadRisk() {}

    /** The closed high-risk service table (PO 2026-12-18 Q30): exactly these five tcp ports. */
    static final List<Integer> RISKY_TCP_PORTS = List.of(21, 23, 80, 389, 8080);
    static final Map<Integer, String> RISKY_SERVICE_WORDS = Map.of(
        21, "tcp/21 FTP", 23, "tcp/23 Telnet", 80, "tcp/80 HTTP", 389, "tcp/389 LDAP", 8080, "tcp/8080 HTTP");

    static final String W_ZM_VIOLATION = "Zone Matrix violation",
        W_ZM_CONDITION_IGNORED = "Zone Matrix violation, identity or time condition ignored", W_ZM_NOT_EVALUABLE = "Zone Matrix not evaluable",
        W_HITS_ACTIVE = "Hits reported", W_HITS_ZERO = "Zero hits reported", W_HITS_UNKNOWN = "No counter returned";
    /** Every fixed word a reason can carry (the AIView projection lets only these through). */
    static final Set<String> REASON_WORDS = Set.of(W_ZM_VIOLATION, W_ZM_CONDITION_IGNORED, W_ZM_NOT_EVALUABLE, W_HITS_ACTIVE, W_HITS_ZERO,
        W_HITS_UNKNOWN, "Any source", "Any destination", "Any service", "tcp/21 FTP", "tcp/23 Telnet", "tcp/80 HTTP", "tcp/389 LDAP", "tcp/8080 HTTP");

    // Points: lexicographic by construction (hits max 1 < risky max 10 + 1 < breadth max 36 + 11 < every ZM tier).
    static final int POINTS_HITS_ACTIVE = 1;
    static final int POINTS_RISKY_SERVICE = 2;
    static final int POINTS_ANY_CELL = 12;
    static final int POINTS_ZM_VIOLATION = 200, POINTS_ZM_CONDITION_IGNORED = 120, POINTS_ZM_NOT_EVALUABLE = 60;

    static final String ZM_VIOLATION = "ZM_VIOLATION", ZM_CONDITION_IGNORED = "ZM_VIOLATION_CONDITION_IGNORED",
        ZM_NOT_EVALUABLE = "ZM_NOT_EVALUABLE", ANY_SOURCE = "ANY_SOURCE", ANY_DESTINATION = "ANY_DESTINATION", ANY_SERVICE = "ANY_SERVICE",
        RISKY_SERVICE = "RISKY_SERVICE", HITS_ACTIVE = "HITS_ACTIVE", HITS_ZERO = "HITS_ZERO", HITS_UNKNOWN = "HITS_UNKNOWN";
    /** Every reason code a ranking row can carry; the AIView projection lets only these words through. */
    static final Set<String> REASON_CODES = Set.of(ZM_VIOLATION, ZM_CONDITION_IGNORED, ZM_NOT_EVALUABLE, ANY_SOURCE, ANY_DESTINATION,
        ANY_SERVICE, RISKY_SERVICE, HITS_ACTIVE, HITS_ZERO, HITS_UNKNOWN);

    /** What the Zone Matrix said about one package (state words of {@link #ZM_STATES}). */
    static final String ZM_CURRENT = "CURRENT", ZM_STALE = "STALE_RUN", ZM_NO_RUN = "NO_RUN", ZM_UNREADABLE = "UNREADABLE";
    static final Set<String> ZM_STATES = Set.of(ZM_CURRENT, ZM_STALE, ZM_NO_RUN, ZM_UNREADABLE);
    /** The per-rule Zone Matrix state words. {@code NO_FINDING_STORED} is not "compliant": the run stores findings only for the three outcomes. */
    static final String RULE_VIOLATION = "VIOLATION", RULE_UNKNOWN = "UNKNOWN", RULE_NOT_EVALUABLE = "NOT_EVALUABLE",
        RULE_NO_FINDING = "NO_FINDING_STORED", RULE_NOT_ASSESSED = "NOT_ASSESSED";
    static final Set<String> RULE_ZM_STATES = Set.of(RULE_VIOLATION, RULE_UNKNOWN, RULE_NOT_EVALUABLE, RULE_NO_FINDING, RULE_NOT_ASSESSED);
    static final String SERVICE_READ = "READ", SERVICE_NOT_READABLE = "NOT_READABLE", SERVICE_ANY = "ANY";
    static final Set<String> SERVICE_STATES = Set.of(SERVICE_READ, SERVICE_NOT_READABLE, SERVICE_ANY);

    /** A Zone Matrix finding of one rule reduced to what the ranking needs. */
    record RuleFinding(String outcome, Set<String> flags) {}

    /**
     * The newest COMPLETE Zone Matrix run of one package, reduced. {@code state} is one of {@link #ZM_STATES};
     * {@code findings} is by rule uid (the stored finding's identity) and only filled for {@link #ZM_CURRENT} and {@link #ZM_STALE}.
     */
    record ZoneEvidence(String state, Integer versionNumber, Instant finishedAt, Instant snapshotCollectedAt,
            Map<String, List<RuleFinding>> findings) {
        ZoneEvidence { findings = findings == null ? Map.of() : Map.copyOf(findings); }
        static ZoneEvidence of(String state) { return new ZoneEvidence(state, null, null, null, Map.of()); }
    }

    /** Source of the stored Zone Matrix evidence; absent in unit tests that set none (every ranking then reads {@link #ZM_NO_RUN}). */
    interface ZoneEvidenceSource { ZoneEvidence latest(PolicySnapshot snapshot); }

    /** The production source: the newest COMPLETE run of the package id and its stored findings (read only). */
    static ZoneEvidenceSource over(ZoneMatrixRunRepository runs) {
        return snapshot -> {
            try {
                Optional<ZoneMatrixRunRepository.Run> run = runs.latestComplete(snapshot.metadata().id());
                if (run.isEmpty()) return ZoneEvidence.of(ZM_NO_RUN);
                Map<String, List<RuleFinding>> byRule = new HashMap<>();
                for (var f : runs.findingsOf(run.get().runId())) {
                    byRule.computeIfAbsent(f.ruleUid(), k -> new ArrayList<>()).add(new RuleFinding(f.outcome(), Set.copyOf(f.flags())));
                }
                Instant ran = run.get().snapshotCollectedAt();
                Instant current = parse(snapshot.metadata().collectedAt());
                boolean same = ran != null && current != null && ran.equals(current);
                return new ZoneEvidence(same ? ZM_CURRENT : ZM_STALE, run.get().versionNumber(), run.get().finishedAt(), ran, byRule);
            } catch (RuntimeException unreadable) {
                return ZoneEvidence.of(ZM_UNREADABLE);
            }
        };
    }

    private static Instant parse(String text) {
        try { return text == null ? null : Instant.parse(text); } catch (RuntimeException invalid) { return null; }
    }

    /** One reason of a ranking row: closed code, closed label words (a risky service names its table entry), points. */
    record Reason(String code, String word, int points) {
        Map<String, Object> view() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", code); m.put("word", word); m.put("points", points);
            return Collections.unmodifiableMap(m);
        }
    }

    /** The ranking of one I6 rule. {@code rank} starts at 1 (highest); equal points keep the rule-number order. */
    record Ranked(String insightId, String ruleId, int rank, int points, List<Reason> reasons, String zoneRuleState, String serviceState) {}

    /** The ranking of one package: rows by insight id, and the shared Zone Matrix context. */
    record Ranking(Map<String, Ranked> byInsight, ZoneEvidence zone, int rankedRules) {}

    /** Ranks the PROVEN I6 insights of {@code report}; {@code zone} is the Zone Matrix context of the same snapshot. */
    static Ranking rank(PolicySnapshot snapshot, List<PolicyInsights.Insight> insights, ZoneEvidence zone) {
        Map<String, Rule> rules = new HashMap<>();
        for (var section : snapshot.sections()) for (Rule rule : section.rules()) rules.putIfAbsent(rule.id(), rule);
        record Scored(PolicyInsights.Insight insight, Rule rule, int number, int points, List<Reason> reasons, String zoneState, String serviceState) {}
        List<Scored> scored = new ArrayList<>();
        for (var insight : insights) {
            if (!"I6".equals(insight.type()) || !PolicyInsights.PROVEN.equals(insight.grade())) continue;
            var ref = insight.rules().stream().filter(r -> "subject".equals(r.insightRole())).findFirst()
                .or(() -> insight.rules().stream().findFirst());
            if (ref.isEmpty()) continue;
            Rule rule = rules.get(ref.get().ruleId());
            var read = read(snapshot, zone, rule, insight.evidence(), insight.counter().get("hits"));
            scored.add(new Scored(insight, rule, ref.get().number(), read.points(), read.reasons(), read.zoneState(), read.serviceState()));
        }
        scored.sort(Comparator.<Scored>comparingInt(s -> -s.points).thenComparingInt(Scored::number).thenComparing(s -> s.insight.id()));
        Map<String, Ranked> out = new LinkedHashMap<>();
        int rank = 0;
        for (Scored s : scored) {
            out.put(s.insight.id(), new Ranked(s.insight.id(), s.rule == null ? null : s.rule.id(), ++rank, s.points, s.reasons, s.zoneState, s.serviceState));
        }
        return new Ranking(Collections.unmodifiableMap(out), zone, out.size());
    }

    private record Read(List<Reason> reasons, String zoneState, String serviceState) {
        int points() { return reasons.stream().mapToInt(Reason::points).sum(); }
    }

    /** The reasons of one High-permissiveness rule; {@code evidence} are its verdict's closed reasons, {@code hits} its reported counter. */
    private static Read read(PolicySnapshot snapshot, ZoneEvidence zone, Rule rule, List<?> evidence, Object hits) {
        List<Reason> reasons = new ArrayList<>();
        String zoneState = zoneReasons(zone, rule, reasons);
        for (String cell : List.of("source", "destination", "service")) {
            if (evidence.contains("Any " + cell))
                reasons.add(new Reason("ANY_" + cell.toUpperCase(java.util.Locale.ROOT), "Any " + cell, POINTS_ANY_CELL));
        }
        String serviceState = SERVICE_NOT_READABLE;
        if (evidence.contains("Any service")) serviceState = SERVICE_ANY;
        else if (rule != null) {
            var ports = riskyPorts(snapshot, rule);
            if (ports != null) {
                serviceState = SERVICE_READ;
                for (int port : ports) reasons.add(new Reason(RISKY_SERVICE, RISKY_SERVICE_WORDS.get(port), POINTS_RISKY_SERVICE));
            }
        }
        if (hits instanceof Number n && n.longValue() > 0) reasons.add(new Reason(HITS_ACTIVE, W_HITS_ACTIVE, POINTS_HITS_ACTIVE));
        else if (hits instanceof Number) reasons.add(new Reason(HITS_ZERO, W_HITS_ZERO, 0));
        else reasons.add(new Reason(HITS_UNKNOWN, W_HITS_UNKNOWN, 0));
        return new Read(List.copyOf(reasons), zoneState, serviceState);
    }

    /** The points {@link #rank} gives a High-permissiveness rule, without the insight analysis around it. */
    static int points(PolicySnapshot snapshot, ZoneEvidence zone, Rule rule, List<?> evidence) {
        return read(snapshot, zone, rule, evidence, rule.hitCounts() == null ? null : rule.hitCounts().hits()).points();
    }

    /** The Zone Matrix reason of one rule (only from a run of exactly this collection), and the rule's state word. */
    private static String zoneReasons(ZoneEvidence zone, Rule rule, List<Reason> reasons) {
        if (rule == null || !ZM_CURRENT.equals(zone.state())) return RULE_NOT_ASSESSED;
        String uid = rule.uuid() != null && !rule.uuid().isBlank() ? rule.uuid() : rule.id();
        var found = zone.findings().get(uid);
        if (found == null || found.isEmpty()) return RULE_NO_FINDING;
        boolean plain = false, flagged = false, notEvaluable = false;
        for (RuleFinding f : found) {
            if ("VIOLATION".equals(f.outcome())) {
                if (f.flags().contains("IDENTITY_IGNORED") || f.flags().contains("TIME_IGNORED")) flagged = true; else plain = true;
            } else if ("NOT_EVALUABLE".equals(f.outcome())) notEvaluable = true;
        }
        if (plain) { reasons.add(new Reason(ZM_VIOLATION, W_ZM_VIOLATION, POINTS_ZM_VIOLATION)); return RULE_VIOLATION; }
        if (flagged) { reasons.add(new Reason(ZM_CONDITION_IGNORED, W_ZM_CONDITION_IGNORED, POINTS_ZM_CONDITION_IGNORED)); return RULE_VIOLATION; }
        if (notEvaluable) { reasons.add(new Reason(ZM_NOT_EVALUABLE, W_ZM_NOT_EVALUABLE, POINTS_ZM_NOT_EVALUABLE)); return RULE_NOT_EVALUABLE; }
        return RULE_UNKNOWN;
    }

    /**
     * The closed-table tcp ports the rule's own explicit service cell proves it permits, ascending; {@code null} when the
     * service cell cannot be read (never an empty answer that reads as "none"). An Any service is the caller's separate breadth fact.
     */
    private static List<Integer> riskyPorts(PolicySnapshot snapshot, Rule rule) {
        try {
            String vendor = snapshot.metadata().vendor();
            var bound = ZoneMatrixPolicyBridge.resolveServiceAndApplication(snapshot, rule.service(), rule.application(), vendor,
                new PolicyNormalization.Budget(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET));
            if (bound.notEvaluableReason() != null || bound.upperAny() || bound.lowerAny() || bound.panApplicationDefault()) return null;
            var tcp = bound.lowerPorts().getOrDefault("tcp", List.of());
            List<Integer> out = new ArrayList<>();
            for (int port : RISKY_TCP_PORTS) if (tcp.stream().anyMatch(r -> r.low() <= port && port <= r.high())) out.add(port);
            return out;
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    /** The wire view of one ranking row; goes into the I6 insight counter as {@code broadRisk}. */
    static Map<String, Object> view(Ranked r, Ranking ranking) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rank", r.rank()); m.put("of", ranking.rankedRules()); m.put("points", r.points());
        m.put("reasons", r.reasons().stream().map(Reason::view).toList());
        m.put("zoneMatrixState", ranking.zone().state());
        m.put("zoneMatrixRuleState", r.zoneRuleState());
        m.put("zoneMatrixVersion", ranking.zone().versionNumber());
        m.put("zoneMatrixRunAt", ranking.zone().finishedAt() == null ? null : ranking.zone().finishedAt().toString());
        m.put("zoneMatrixSnapshotAt", ranking.zone().snapshotCollectedAt() == null ? null : ranking.zone().snapshotCollectedAt().toString());
        m.put("serviceState", r.serviceState());
        return Collections.unmodifiableMap(m);
    }
}
