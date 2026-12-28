package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.fail;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.sha256;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;

/**
 * The narrower rules an operator chose from one uploaded log, as the input of a NARROWING cleanup run
 * (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md section 7). The choice is built from the server's own result, stored as
 * one offline-analysis record and pinned by its digest and the broad rule's hashes. Nothing here contacts a device.
 */
final class PolicyCleanupUploadedLog {
    static final String MODE = "RULE_TIGHTENING_CHOICE", SOURCE_WORD = "UPLOADED_LOG";
    static final String SEVERAL = "SEVERAL", SINGLE = "SINGLE", PARTIAL_COVERAGE = "PARTIAL_COVERAGE";
    /** The plan of a narrowing is one line per rule with every entry; a free-text reason stays at 2000 characters. */
    static final int MAX_PLAN_TEXT = 500_000;
    static final String OBJECTS_NOT_RESOLVED = "OBJECTS_NOT_RESOLVED";
    private static final ObjectMapper JSON = new ObjectMapper();
    /** What the store adds to a record when it is read back; the digest is over the rest. */
    private static final List<String> STORE_KEYS = List.of("id", "createdAt", "fileName", "uploader");

    /** Where the choice is kept: the offline analysis store. */
    interface Store {
        String save(String policyId, String actor, String fileName, Map<String, Object> record);

        Optional<Map<String, Object>> find(String analysisId);

        void delete(String analysisId, String actor);
    }

    /** What the operator asked to send; {@code positions} and {@code reason} are null when not given (a reason is required). */
    record Request(String choice, String positions, String reason) {
    }

    /** Either the record to store or a refusal. */
    record Chosen(Map<String, Object> record, Answer refusal) {
    }

    private record Target(Section section, Rule rule) {
    }

    /** The stored choice and its broad rule as the latest snapshot has it; or why they cannot be used (closed word). */
    record Stored(Map<String, Object> record, Section section, Rule rule, String refusal) {
    }

    private PolicyCleanupUploadedLog() {
    }

    /** {@code result} is what {@link RuleTighteningAnalysis} computed over {@code snapshot}; no rule comes from the client. */
    static Chosen choose(PolicySnapshot snapshot, Map<String, Object> result, Request request) {
        String status = String.valueOf(result.get("status"));
        if (List.of("MANUAL_REVIEW_REQUIRED", "VALIDATION_FAILED", "NOT_ELIGIBLE", "NO_TRAFFIC_OBSERVED").contains(status)) {
            return refused(409, status, "The analysis of this log gives no rules that can be sent.");
        }
        if (!(result.get("proposedRules") instanceof List<?> proposed) || proposed.isEmpty()) {
            return refused(409, "NO_PROPOSED_RULES", "The analysis of this log gives no rules that can be sent.");
        }
        String choice = request.choice();
        if (!SEVERAL.equals(choice) && !SINGLE.equals(choice)) return refused(400, "CHOICE_INVALID", "The choice is SEVERAL or SINGLE.");
        List<String> gaps = result.get("evidenceGaps") instanceof List<?> list ? list.stream().map(String::valueOf).toList() : List.of();
        String reason = request.reason() == null || request.reason().isBlank() ? null : request.reason().strip();
        // Product Owner, 2026-12-25 (Q31): an uploaded log starts a run only with a reason, also when the evidence has no gaps.
        if (reason == null) return refused(400, "REASON_REQUIRED", "Sending rules from an uploaded log needs a reason.");
        if (reason.length() < 10 || reason.length() > 2000) {
            return refused(400, "REASON_INVALID", "A reason has 10 to 2000 characters.");
        }

        long total = longOf(result.get("distinctFlows")), covered = 0;
        List<Map<String, Object>> rules = new ArrayList<>();
        List<Integer> positions = new ArrayList<>();
        if (SINGLE.equals(choice)) {
            if (request.positions() != null) return refused(400, "POSITIONS_INVALID", "Positions belong to the SEVERAL choice.");
            if (!(result.get("singleRule") instanceof Map<?, ?> single) || !Boolean.TRUE.equals(single.get("selectable"))
                    || single.get("source") == null) {
                return refused(409, "SINGLE_RULE_NOT_SELECTABLE",
                        "One rule would open traffic that was not observed, or is too long to write.");
            }
            rules.add(planned(1, single));
            covered = total;
        } else {
            String text = request.positions();
            if (text == null || !text.matches("[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,499}")) {
                return refused(400, "POSITIONS_INVALID", "Name the chosen rules as comma-separated positions.");
            }
            int[] chosen = Arrays.stream(text.split(",")).mapToInt(Integer::parseInt).sorted().toArray();
            if (Arrays.stream(chosen).distinct().count() != chosen.length || chosen[chosen.length - 1] > proposed.size()) {
                return refused(400, "POSITIONS_INVALID", "Every position names one proposed rule, once.");
            }
            for (int position : chosen) {
                Map<?, ?> rule = (Map<?, ?>) proposed.get(position - 1);
                rules.add(planned(position, rule));
                positions.add(position);
                covered += longOf(rule.get("distinctFlows"));
            }
        }
        if (planText(rules).length() > MAX_PLAN_TEXT) {
            return refused(409, "PLAN_TOO_LARGE", "The chosen rules are longer than " + MAX_PLAN_TEXT
                    + " characters as a plan. Tick fewer rules to send them; the CSV export holds all rules while all are ticked.");
        }
        Optional<Target> target = target(snapshot, String.valueOf(result.get("ruleId")));
        if (target.isEmpty()) return refused(409, "BROAD_RULE_GONE", "The broad rule is not in the stored policy.");
        RuleVersion version = RuleVersion.compute(snapshot, target.get().section(), target.get().rule());
        // Two unknown object hashes are equal, so a later change of the objects would pass unnoticed: refuse.
        if (version.objectsHashUnknown()) {
            return refused(409, OBJECTS_NOT_RESOLVED, "The objects of the broad rule cannot be resolved, so a change of them would not be seen.");
        }
        Map<?, ?> evidence = (Map<?, ?>) result.get("evidence");

        Map<String, Object> record = new LinkedHashMap<>();
        record.put("mode", MODE);
        // The four keys the table requires (V146).
        record.put("rowCount", evidence.get("rowCount"));
        record.put("rules", rules);
        record.put("parseStats", Map.of());
        record.put("unknownStats", Map.of());
        record.put("policyId", snapshot.metadata().id());
        record.put("collectedAt", snapshot.metadata().collectedAt());
        record.put("ruleId", target.get().rule().id());
        record.put("ruleHash", version.ruleHash());
        record.put("objectsHash", version.objectsHash());
        record.put("choice", choice);
        record.put("positions", positions);
        record.put("coveredRelations", covered);
        record.put("leftOutRelations", total - covered);
        record.put("warnings", covered < total ? List.of(PARTIAL_COVERAGE) : List.of());
        record.put("status", status);
        record.put("evidence", evidence);
        record.put("evidenceGaps", gaps);
        record.put("reason", reason);
        return new Chosen(record, null);
    }

    private static Chosen refused(int status, String code, String message) {
        return new Chosen(null, fail(status, code, message));
    }

    private static long longOf(Object value) {
        return value instanceof Number n ? n.longValue() : 0;
    }

    private static Map<String, Object> planned(int position, Map<?, ?> rule) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("position", position);
        out.put("source", rule.get("source"));
        out.put("destination", rule.get("destination"));
        out.put("service", rule.get("service"));
        return out;
    }

    /** The readable plan of the chosen rules, one line each. Never truncated: a longer text is refused. */
    static String planText(List<?> rules) {
        StringBuilder text = new StringBuilder();
        for (Object value : rules) {
            Map<?, ?> rule = (Map<?, ?>) value;
            if (!text.isEmpty()) text.append('\n');
            text.append("Rule ").append(rule.get("position"))
                    .append(": source ").append(joined(rule.get("source")))
                    .append("; destination ").append(joined(rule.get("destination")))
                    .append("; service ").append(joined(rule.get("service")));
        }
        return text.toString();
    }

    private static String joined(Object entries) {
        return String.join(", ", ((List<?>) entries).stream().map(String::valueOf).toList());
    }

    private static Optional<Target> target(PolicySnapshot snapshot, String ruleId) {
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) if (ruleId.equals(rule.id())) return Optional.of(new Target(section, rule));
        }
        return Optional.empty();
    }

    /** Null while the broad rule of the record is in {@code latest} as it was analysed, else the closed reason. */
    static String staleReason(PolicySnapshot latest, Map<String, Object> record) {
        Optional<Target> found = target(latest, String.valueOf(record.get("ruleId")));
        if (found.isEmpty()) return "BROAD_RULE_GONE";
        Rule rule = found.get().rule();
        if (Boolean.FALSE.equals(rule.enabled())) return "DISABLED_RULE";
        if (PolicyCleanupRunService.timed(latest, rule)) return "TIMED_RULE";
        RuleVersion version = RuleVersion.compute(latest, found.get().section(), rule);
        if (version.objectsHashUnknown() || RuleVersion.UNKNOWN.equals(record.get("objectsHash"))) return OBJECTS_NOT_RESOLVED;
        return version.ruleHash().equals(record.get("ruleHash")) && version.objectsHash().equals(record.get("objectsHash"))
                ? null : "RULE_CHANGED";
    }

    /** SHA-256 over the record with sorted keys, so a record read back from the database gives the same digest. */
    static String digest(Map<String, Object> record) {
        Map<String, Object> own = new LinkedHashMap<>(record);
        STORE_KEYS.forEach(own::remove);
        return hash(own);
    }

    /** What the operator chooses from: the broad rule as analysed and the offered rules. Positions mean nothing without it. */
    static String resultDigest(PolicySnapshot snapshot, Map<String, Object> result) {
        Map<String, Object> shown = new LinkedHashMap<>();
        shown.put("ruleId", result.get("ruleId"));
        target(snapshot, String.valueOf(result.get("ruleId"))).ifPresent(found -> {
            RuleVersion version = RuleVersion.compute(snapshot, found.section(), found.rule());
            shown.put("ruleHash", version.ruleHash());
            shown.put("objectsHash", version.objectsHash());
        });
        shown.put("proposedRules", result.get("proposedRules"));
        shown.put("singleRule", result.get("singleRule"));
        return hash(shown);
    }

    private static String hash(Map<String, Object> value) {
        try {
            return sha256(JSON.writeValueAsString(sorted(value)));
        } catch (JsonProcessingException unwritable) {
            throw new IllegalStateException("A chosen result cannot be written", unwritable);
        }
    }

    private static Object sorted(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new TreeMap<>();
            map.forEach((k, v) -> out.put(String.valueOf(k), sorted(v)));
            return out;
        }
        return value instanceof List<?> list ? list.stream().map(PolicyCleanupUploadedLog::sorted).toList() : value;
    }

    /** The choice of a run's SCOPE detail, only while it is the one stored then; null with the closed reason otherwise. */
    static Stored storedChoice(Store store, Map<String, Object> scope) {
        String analysisId = String.valueOf(scope.get("analysisId"));
        Map<String, Object> record = store == null ? null : store.find(analysisId).orElse(null);
        String refusal = record == null ? "ANALYSIS_DELETED"
                : !digest(record).equals(scope.get("choiceSha256")) ? "ANALYSIS_CHANGED" : null;
        return new Stored(refusal == null ? record : null, null, null, refusal);
    }

    /** The same, and the broad rule unchanged in {@code latest}. */
    static Stored read(PolicySnapshot latest, Store store, Map<String, Object> scope) {
        Stored stored = storedChoice(store, scope);
        if (stored.refusal() != null) return stored;
        String stale = staleReason(latest, stored.record());
        if (stale != null) return new Stored(null, null, null, stale);
        Target found = target(latest, String.valueOf(stored.record().get("ruleId"))).orElseThrow();
        return new Stored(stored.record(), found.section(), found.rule(), null);
    }

    private static final Pattern PLAN_LINE = Pattern.compile("Rule ([0-9]{1,3}): source (.*); destination (.*); service (.*)");

    /** The planned rules of {@link #planText}, so that the ledger's decision text stays readable without the stored choice. */
    static List<Map<String, Object>> parsePlan(String text) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\n")) {
            Matcher m = PLAN_LINE.matcher(line);
            if (!m.matches()) continue;
            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("position", Integer.parseInt(m.group(1)));
            rule.put("source", List.of(m.group(2).split(", ")));
            rule.put("destination", List.of(m.group(3).split(", ")));
            rule.put("service", List.of(m.group(4).split(", ")));
            out.add(rule);
        }
        return out;
    }

    /** The selection view of an uploaded-log run: the one stored candidate, or none with the closed reason. */
    static void selectionView(PolicySnapshot latest, Store store, Map<String, Object> scope, Map<String, Object> view) {
        Stored stored = read(latest, store, scope);
        String reason = stored.refusal();
        Map<String, Object> record = stored.record();
        List<Object> candidates = new ArrayList<>();
        if (reason == null) {
            Rule rule = stored.rule();
            List<Object> warnings = new ArrayList<>((List<?>) record.get("evidenceGaps"));
            warnings.addAll((List<?>) record.get("warnings"));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", rule.id());
            row.put("number", rule.number());
            row.put("ruleName", rule.name());
            row.put("observedDays", ((Map<?, ?>) record.get("evidence")).get("observedDays"));
            // Both choices are exact over what was observed.
            row.put("mayAllowUnobserved", false);
            // The ledger candidates list changed cells; an uploaded-log candidate has whole planned rules instead.
            row.put("cells", List.of());
            row.put("choice", record.get("choice"));
            row.put("plannedRules", record.get("rules"));
            row.put("coveredRelations", record.get("coveredRelations"));
            row.put("leftOutRelations", record.get("leftOutRelations"));
            row.put("warnings", warnings);
            if (record.get("reason") != null) row.put("operatorReason", record.get("reason"));
            candidates.add(row);
        }
        view.put("narrowingSource", SOURCE_WORD);
        view.put("narrowCandidates", candidates);
        view.put("candidatesTotal", candidates.size());
        view.put("excluded", reason == null ? Map.of() : Map.of(reason, 1));
    }
}
