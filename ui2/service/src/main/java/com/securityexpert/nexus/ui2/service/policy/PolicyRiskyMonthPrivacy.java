package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;

/**
 * The AIView projection of the two monthly risky rules answers ({@link PolicyPrivacy#mask} hands them over by shape): rebuilt field by
 * field from closed words, opaque ids, counts and the pseudonyms of the policy screens. A field not named here is not carried.
 */
final class PolicyRiskyMonthPrivacy {
    private PolicyRiskyMonthPrivacy() {}

    static boolean applies(Map<?, ?> body) {
        return body.containsKey("previousMonth") && (body.containsKey("policies") || body.containsKey("rules"));
    }

    static Map<String, Object> mask(Map<?, ?> body, TopologyNamePseudonymizer names) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("month", month(body.get("month")));
        out.put("previousMonth", month(body.get("previousMonth")));
        if (body.containsKey("policies")) {
            out.put("months", list(body.get("months")).stream().map(PolicyRiskyMonthPrivacy::month).toList());
            out.put("open", Boolean.TRUE.equals(body.get("open")));
            out.put("marks", marks(body.get("marks")));
            out.put("totals", numbers(body.get("totals")));
            out.put("policies", list(body.get("policies")).stream().map(p -> policy((Map<?, ?>) p, names)).toList());
        } else {
            out.put("policyId", body.get("policyId"));
            out.put("name", policyName(body.get("name"), names));
            out.put("comparable", Boolean.TRUE.equals(body.get("comparable")));
            out.put("reason", word(body.get("reason"), PolicyRiskyMonthReader.REASONS));
            out.put("rules", list(body.get("rules")).stream().map(r -> rule((Map<?, ?>) r, names)).toList());
        }
        return out;
    }

    private static Map<String, Object> policy(Map<?, ?> p, TopologyNamePseudonymizer names) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("policyId", p.get("policyId"));
        m.put("name", policyName(p.get("name"), names));
        m.put("vendor", word(p.get("vendor"), PolicyRiskyRules.VENDORS));
        m.put("containerName", p.get("containerName") instanceof String c ? names.maskDomainName(c) : null);
        m.put("current", measure(p.get("current")));
        m.put("previous", measure(p.get("previous")));
        for (String key : List.of("added", "removed", "evaluableChanged")) m.put(key, number(p.get(key)));
        m.put("comparable", Boolean.TRUE.equals(p.get("comparable")));
        m.put("reason", word(p.get("reason"), PolicyRiskyMonthReader.REASONS));
        return m;
    }

    private static Map<String, Object> measure(Object value) {
        if (!(value instanceof Map<?, ?> measure)) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("collectedAt", time(measure.get("collectedAt")));
        m.put("basis", word(measure.get("basis"), Set.of("READ", "REBUILT")));
        m.put("risky", number(measure.get("risky")));
        m.put("counts", numbers(measure.get("counts")));
        for (String key : List.of("assessed", "notAssessed", "notEvaluable")) m.put(key, number(measure.get(key)));
        return m;
    }

    private static Map<String, Object> rule(Map<?, ?> r, TopologyNamePseudonymizer names) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ruleId", r.get("ruleId"));
        m.put("uid", r.get("uid") instanceof String uid && !uid.isEmpty() ? names.maskPolicyName("uuid", uid) : null);
        m.put("number", number(r.get("number")));
        m.put("name", r.get("name") instanceof String name ? PolicyPrivacy.maskedRuleName(name, names) : null);
        m.put("section", r.get("section") instanceof String section ? PolicyPrivacy.maskedSectionName(section, names) : null);
        for (String cell : List.of("source", "destination", "service"))
            m.put(cell, list(r.get(cell)).stream().map(n -> n instanceof PolicyRiskyMonthName name
                ? PolicyPrivacy.maskedObjectName(name, names) : "Withheld in AIView").toList());
        m.put("more", numbers(r.get("more")));
        m.put("marks", marks(r.get("marks")));
        m.put("previousMarks", marks(r.get("previousMarks")));
        m.put("change", word(r.get("change"), PolicyRiskyMonthReader.CHANGES));
        m.put("why", word(r.get("why"), PolicyRiskyMonthReader.WHYS));
        m.put("changedAt", time(r.get("changedAt")));
        return m;
    }

    private static String policyName(Object value, TopologyNamePseudonymizer names) {
        return value instanceof String name ? names.maskPolicyName("policy", name) : null;
    }
    private static List<?> list(Object value) { return value instanceof List<?> list ? list : List.of(); }
    private static List<String> marks(Object value) { return PolicyRiskyMonthReader.MARKS.stream().filter(list(value)::contains).toList(); }
    private static Object number(Object value) { return value instanceof Number ? value : null; }
    private static Map<String, Object> numbers(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (value instanceof Map<?, ?> map) map.forEach((k, v) -> { if (v instanceof Number) out.put(String.valueOf(k), v); });
        return out;
    }
    private static String word(Object value, Set<String> words) {
        return value == null ? null : value instanceof String s && words.contains(s) ? s : "UNKNOWN";
    }
    private static String month(Object value) {
        return value instanceof String s && s.matches("[0-9]{4}-[0-9]{2}") ? s : null;
    }
    private static String time(Object value) {
        if (!(value instanceof String s)) return null;
        try { return Instant.parse(s).toString(); } catch (RuntimeException invalid) { return null; }
    }
}
