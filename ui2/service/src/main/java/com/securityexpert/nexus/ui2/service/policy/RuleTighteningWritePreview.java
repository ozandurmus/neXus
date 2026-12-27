package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.fail;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusedException;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The chosen rules of one rule-tightening result as an {@link EditOrder}
 * (PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2). Only the level, the positions, the request number and an
 * end date come from the browser, all pattern-checked; every rule is taken from the server's own result. Nothing is stored.
 */
final class RuleTighteningWritePreview {

    /** The label the narrowed rule gets. The settings page that will hold the text does not exist yet. */
    static final String LABEL_KEY = "narrowed", LABEL_TEXT = "TO-NARROW";
    static final Map<String, String> LABELS = Map.of(LABEL_KEY, LABEL_TEXT);
    private static final String EXACT = "EXACT", PRACTICAL = "PRACTICAL";
    private static final List<String> LEVELS = List.of(EXACT, RuleTighteningPractical.EXACT_CLEAN, PRACTICAL,
            RuleTighteningPractical.FEWEST);
    /** One comment operation goes with the rules, so one less than the order holds. */
    private static final Pattern POSITIONS = Pattern.compile("[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,498}");
    private static final Pattern REQUEST_NUMBER = Pattern.compile("[A-Za-z0-9_/.:-]{1,40}");
    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");

    /** What the browser chose; {@code endsOn} is null when no end date was given. */
    record Request(String level, int[] positions, String requestNumber, LocalDate endsOn, String resultSha256) {
    }

    /** Exactly one of the two is set. */
    record Read(Request request, PolicyProposalService.Refusal refusal) {
    }

    /** Exactly one of the two is set. */
    record Ordered(EditOrder order, PolicySnapshot.Rule anchor, PolicyProposalService.Refusal refusal) {
    }

    private RuleTighteningWritePreview() {
    }

    /** Takes the preview's own keys out of {@code mapping} and checks them. */
    static Read take(Map<String, String> mapping, LocalDate today) {
        String level = mapping.remove("level"), positions = mapping.remove("positions"),
                requestNumber = mapping.remove("requestNumber"), endsOn = mapping.remove("endsOn"),
                resultSha256 = mapping.remove("resultSha256");
        if (level == null || !LEVELS.contains(level)) {
            return bad("LEVEL_INVALID", "The level is EXACT, EXACT_CLEAN, PRACTICAL or FEWEST.");
        }
        if (positions == null || !POSITIONS.matcher(positions).matches()) {
            return bad("POSITIONS_INVALID", "Name the chosen rules as comma-separated positions.");
        }
        int[] chosen = Arrays.stream(positions.split(",")).mapToInt(Integer::parseInt).sorted().toArray();
        if (Arrays.stream(chosen).distinct().count() != chosen.length) {
            return bad("POSITIONS_INVALID", "Every position names one proposed rule, once.");
        }
        if (requestNumber == null || !REQUEST_NUMBER.matcher(requestNumber).matches()) {
            return bad("REQUEST_NUMBER_INVALID", "A request number has 1 to 40 letters, digits or _ / . : -");
        }
        LocalDate end = null;
        if (endsOn != null && !endsOn.isBlank()) {
            try {
                end = DATE.matcher(endsOn).matches() ? LocalDate.parse(endsOn) : null;
            } catch (DateTimeParseException noSuchDay) {
                end = null;
            }
            if (end == null || !end.isAfter(today)) {
                return bad("END_DATE_INVALID", "The end date is a date after today, as yyyy-mm-dd.");
            }
        }
        return new Read(new Request(level, chosen, requestNumber, end, resultSha256), null);
    }

    private static Read bad(String code, String message) {
        return new Read(null, fail(400, code, message).refusal());
    }

    /** The switched-off findings as sent, in one order; the digest of the levels holds them. */
    static List<String> switchedOff(Map<String, String> mapping) {
        var off = new TreeSet<String>();
        for (String id : mapping.getOrDefault("practicalOff", "").split(",")) {
            if (!id.isBlank()) off.add(id.trim());
        }
        return List.copyOf(off);
    }

    /** One digest over the exact result, every level's rules and the switched-off findings. */
    static String levelsDigest(PolicySnapshot snapshot, Map<String, Object> result, List<String> switchedOff) {
        Map<String, Object> shown = new LinkedHashMap<>();
        shown.put("result", PolicyCleanupUploadedLog.resultDigest(snapshot, result));
        for (String level : LEVELS) {
            shown.put(level, rules(result, level).stream()
                    .map(rule -> List.of(rule.get("position"), rule.get("source"), rule.get("destination"), rule.get("service")))
                    .toList());
        }
        shown.put("switchedOff", switchedOff);
        return PolicyCleanupUploadedLog.digest(shown);
    }

    /** The rules of one level; empty when the result has none for it. */
    private static List<Map<?, ?>> rules(Map<String, Object> result, String level) {
        Object found = null;
        if (EXACT.equals(level)) {
            found = result.get("proposedRules");
        } else if (result.get("practical") instanceof Map<?, ?> practical) {
            if (PRACTICAL.equals(level)) {
                found = practical.get("rules");
            } else if (practical.get("levels") instanceof List<?> levels) {
                for (Object each : levels) {
                    if (each instanceof Map<?, ?> view && level.equals(view.get("id"))) found = view.get("rules");
                }
            }
        }
        List<Map<?, ?>> out = new ArrayList<>();
        if (found instanceof List<?> list) list.forEach(rule -> out.add((Map<?, ?>) rule));
        return out;
    }

    static Ordered order(PolicySnapshot snapshot, Map<String, Object> result, Request request) {
        String status = String.valueOf(result.get("status"));
        List<Map<?, ?>> rules = rules(result, request.level());
        if (List.of("VALIDATION_FAILED", "NOT_ELIGIBLE", "NO_TRAFFIC_OBSERVED").contains(status) || rules.isEmpty()) {
            return refused(409, "NO_PROPOSED_RULES", "The analysis of this log gives no rules at this level.");
        }
        int[] chosen = request.positions();
        if (chosen[chosen.length - 1] > rules.size()) {
            return refused(400, "POSITIONS_INVALID", "Every position names one proposed rule, once.");
        }
        PolicySnapshot.Rule anchor = rule(snapshot, String.valueOf(result.get("ruleId"))).orElse(null);
        if (anchor == null || anchor.uuid() == null) {
            return refused(409, "BROAD_RULE_GONE", "The broad rule is not in the stored policy.");
        }
        // A rule that cannot be read whole is refused by the planner before the digest is compared.
        String digest = StoredRuleContent.of(snapshot, anchor).map(RuleComparison::digest).orElse("unreadable");
        var metadata = snapshot.metadata();
        try {
            List<EditOperation> operations = new ArrayList<>();
            for (int position : chosen) {
                Map<?, ?> rule = rules.get(position - 1);
                operations.add(new EditOperation.AddRule(new Place(anchor.uuid(), digest),
                        terms(rule.get("source"), false), terms(rule.get("destination"), false),
                        terms(rule.get("service"), true), Optional.ofNullable(request.endsOn())));
            }
            operations.add(new EditOperation.SetComment(anchor.uuid(), digest, EditOperation.CommentKind.LABEL, LABEL_KEY));
            return new Ordered(new EditOrder(metadata.sourceId(), metadata.containerId(), EditOrder.Basis.NARROWING,
                    new EditOrder.Origin("preview", request.requestNumber(), "preview", Optional.empty()), operations),
                    anchor, null);
        } catch (EditRefusedException refusal) {
            return refused(409, "ORDER_NOT_POSSIBLE",
                    "These rules cannot be put into an order: " + refusal.reason().name() + " (" + refusal.refused() + ").");
        }
    }

    private static Ordered refused(int status, String code, String message) {
        return new Ordered(null, null, fail(status, code, message).refusal());
    }

    /** The entries the narrowing writes: an address, a range {@code a-b}, a network {@code a/p}, {@code tcp/80} or {@code tcp/80-90}. */
    private static List<CellTerm> terms(Object entries, boolean service) {
        List<CellTerm> out = new ArrayList<>();
        for (Object value : (List<?>) entries) {
            String entry = String.valueOf(value);
            int slash = entry.indexOf('/'), dash = entry.indexOf('-');
            if (service) {
                String ports = entry.substring(slash + 1);
                int to = ports.indexOf('-');
                int first = Integer.parseInt(to < 0 ? ports : ports.substring(0, to));
                out.add(new CellTerm.Port(CellTerm.Protocol.of(entry.substring(0, slash).toUpperCase(java.util.Locale.ROOT)),
                        first, to < 0 ? first : Integer.parseInt(ports.substring(to + 1))));
            } else if (slash >= 0) {
                out.add(new CellTerm.Network(entry.substring(0, slash), Integer.parseInt(entry.substring(slash + 1))));
            } else if (dash >= 0) {
                out.add(new CellTerm.Range(entry.substring(0, dash), entry.substring(dash + 1)));
            } else {
                out.add(new CellTerm.Address(entry));
            }
        }
        return out;
    }

    private static Optional<PolicySnapshot.Rule> rule(PolicySnapshot snapshot, String ruleId) {
        for (PolicySnapshot.Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (PolicySnapshot.Rule rule : section.rules()) if (ruleId.equals(rule.id())) return Optional.of(rule);
        }
        return Optional.empty();
    }
}
