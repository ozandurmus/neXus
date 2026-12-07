package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reads {@code policy_rule_history} (V120/V150) and {@code policy_change_actor_link} (V208) for the disabled security
 * rules ({@code I8}) of one {@link PolicySnapshot} ({@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.2 row 2,
 * §4.1 row R-1).
 *
 * <ul>
 *   <li><b>Observed disabled since ({@link PolicyInsights#DISABLED_OBSERVED}):</b> the rule's newest
 *       {@code enabled}-establishing history revision has {@code enabled.after == false} and
 *       {@code initial_capture == false} (either {@code enabled} transitioned to {@code false} or a new rule was added
 *       disabled after a complete baseline already existed). Age in days is measured strictly against
 *       {@code snapshot.metadata().collectedAt()} (the age of the evidence, never wall-clock click time).</li>
 *   <li><b>First-collection marker ({@link PolicyInsights#DISABLED_FIRST_COLLECTION}):</b> the rule was already
 *       disabled at the policy's initial baseline capture ({@code initial_capture == true}) and never enabled since.
 *       Emits {@code "Disabled at first collection <YYYY-MM-DD>"} with {@code observedDisabledSince = null} and
 *       {@code observedDisabledDays = null} — never an invented duration.</li>
 *   <li><b>{@link PolicyInsights#DISABLED_UNKNOWN}:</b> no history row establishes the current disabled state (e.g.
 *       pre-V120 baseline, uncaptured transition during a snapshot with failures, ambiguous duplicate {@code rule_key}
 *       in the snapshot, or unreadable history). {@code UNKNOWN} stays {@code UNKNOWN}.</li>
 *   <li><b>Actor attribution (V208):</b> projects {@code VENDOR_STAMPED}, {@code MATCHED}, {@code AMBIGUOUS}, or
 *       {@code UNKNOWN} (with closed {@link PolicyChangesService#ACTOR_REASONS} reason) from the rule's latest history
 *       revision and its {@code policy_change_actor_link} join, falling back on Check Point to the snapshot rule's own
 *       vendor-stamped {@code last-modifier} when no history row exists. Candidate names are never projected for
 *       {@code AMBIGUOUS}.</li>
 * </ul>
 */
final class PolicyDisabledRuleFacts {

    private static final Logger LOG = LoggerFactory.getLogger(PolicyDisabledRuleFacts.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String FIRST_COLLECTION_PREFIX = "Disabled at first collection ";

    private PolicyDisabledRuleFacts() {}

    record HistoryObservation(String disabledCollectedAt, boolean disabledInitialCapture, String disabledChangeType,
            String enabledAfter, boolean hasRevision, String changedBy, String linkState, String linkReason,
            String linkAdmin) {}

    /**
     * Reads disabled-rule history and V208 actor attribution for every disabled security rule in {@code snapshot} in a
     * single indexed query; executes zero SQL statements when the snapshot has no disabled security rules or
     * {@code transactions} is {@code null}.
     */
    static Map<String, PolicyInsights.DisabledFact> read(TransactionBoundary transactions, PolicySnapshot snapshot) {
        if (snapshot == null || snapshot.metadata() == null || !PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) {
            return Map.of();
        }
        String vendor = snapshot.metadata().vendor();
        String policyId = snapshot.metadata().id();
        String snapshotCollectedAt = snapshot.metadata().collectedAt();

        // V120/V150 fn_capture_policy_rule_history skips any rule_key occurring more than once across the snapshot.
        Map<String, Integer> keyOccurrences = new HashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                keyOccurrences.merge(historyRuleKey(section, rule), 1, Integer::sum);
            }
        }

        record DisabledTarget(Rule rule, String key, boolean uniqueKey, Map<String, String> sqlItem) {}
        List<DisabledTarget> targets = new ArrayList<>();
        List<Map<String, String>> sqlItems = new ArrayList<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) {
                continue;
            }
            for (Rule rule : section.rules()) {
                if (!Boolean.FALSE.equals(rule.enabled())) {
                    continue;
                }
                String key = historyRuleKey(section, rule);
                boolean unique = keyOccurrences.getOrDefault(key, 0) == 1 && rule.id() != null && !rule.id().isEmpty();
                Map<String, String> item = null;
                if (unique) {
                    item = new LinkedHashMap<>();
                    item.put("id", rule.id());
                    item.put("uuid", rule.uuid() == null ? "" : rule.uuid());
                    item.put("source", section.source());
                    item.put("section", section.name());
                    item.put("name", rule.name());
                    sqlItems.add(item);
                }
                targets.add(new DisabledTarget(rule, key, unique, item));
            }
        }
        if (targets.isEmpty()) {
            return Map.of();
        }

        Map<String, HistoryObservation> observations = Map.of();
        if (transactions != null && policyId != null && !policyId.isBlank() && !sqlItems.isEmpty()) {
            observations = queryObservations(transactions, policyId, sqlItems);
        }

        Map<String, PolicyInsights.DisabledFact> out = new LinkedHashMap<>();
        for (DisabledTarget target : targets) {
            HistoryObservation obs = target.uniqueKey() ? observations.get(target.rule().id()) : null;
            out.put(target.rule().id(), deriveFact(vendor, snapshotCollectedAt, target.rule(), obs));
        }
        return Map.copyOf(out);
    }

    private static Map<String, HistoryObservation> queryObservations(TransactionBoundary transactions, String policyId,
            List<Map<String, String>> sqlItems) {
        String itemsJson;
        try {
            itemsJson = JSON.writeValueAsString(sqlItems);
        } catch (JsonProcessingException impossible) {
            return Map.of();
        }
        String sql = "with req as ("
                + "select item->>'id' as rule_id, "
                + "case when coalesce(item->>'uuid', '') <> '' then 'uuid:' || (item->>'uuid') "
                + "else 'name:' || jsonb_build_array(item->>'source', item->>'section', item->>'name')::text end as rule_key "
                + "from jsonb_array_elements({1}::jsonb) item"
                + ") "
                + "select req.rule_id, "
                + "dis.collected_at as dis_collected_at, "
                + "dis.initial_capture as dis_initial_capture, "
                + "dis.change_type as dis_change_type, "
                + "dis.enabled_after as dis_enabled_after, "
                + "(act.revision_id is not null) as has_revision, "
                + "act.changed_by as act_changed_by, "
                + "act.link_state as act_link_state, "
                + "act.link_reason as act_link_reason, "
                + "act.link_admin as act_link_admin "
                + "from req "
                + "left join lateral ("
                + "select to_char(h.collected_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') as collected_at, "
                + "h.initial_capture, h.change_type, "
                + "(select (c->'after')::text from jsonb_array_elements(h.changes) c where c->>'field' = 'enabled' limit 1) as enabled_after "
                + "from policy_rule_history h "
                + "where h.policy_id = {0} and h.rule_key = req.rule_key "
                + "and (h.change_type in ('added', 'removed') or h.changes @> '[{\"field\":\"enabled\"}]'::jsonb) "
                + "order by h.collected_at desc, h.revision_id desc limit 1"
                + ") dis on true "
                + "left join lateral ("
                + "select h.revision_id, h.changed_by, l.state as link_state, l.reason as link_reason, "
                + "case when l.state = 'MATCHED' then l.candidate_names->>0 end as link_admin "
                + "from policy_rule_history h "
                + "left join policy_change_actor_link l on l.revision_id = h.revision_id "
                + "where h.policy_id = {0} and h.rule_key = req.rule_key "
                + "order by h.collected_at desc, h.revision_id desc limit 1"
                + ") act on true";
        try {
            Map<String, HistoryObservation> fetched = transactions.inTransaction(db -> {
                Map<String, HistoryObservation> map = new LinkedHashMap<>();
                for (var r : db.fetch(sql, policyId, itemsJson)) {
                    String ruleId = r.get("rule_id", String.class);
                    if (ruleId == null) {
                        continue;
                    }
                    map.put(ruleId, new HistoryObservation(
                            r.get("dis_collected_at", String.class),
                            Boolean.TRUE.equals(r.get("dis_initial_capture", Boolean.class)),
                            r.get("dis_change_type", String.class),
                            r.get("dis_enabled_after", String.class),
                            Boolean.TRUE.equals(r.get("has_revision", Boolean.class)),
                            r.get("act_changed_by", String.class),
                            r.get("act_link_state", String.class),
                            r.get("act_link_reason", String.class),
                            r.get("act_link_admin", String.class)));
                }
                return map;
            });
            return fetched == null ? Map.of() : fetched;
        } catch (RuntimeException unavailable) {
            LOG.warn("Policy rule history could not be read for I8 insights; disabled-since stays UNKNOWN ({})",
                    unavailable.getClass().getSimpleName());
            return Map.of();
        }
    }

    static PolicyInsights.DisabledFact deriveFact(String vendor, String snapshotCollectedAt, Rule rule,
            HistoryObservation obs) {
        String disabledState = PolicyInsights.DISABLED_UNKNOWN;
        String observedSince = null;
        Long observedDays = null;
        String firstCollectionAt = null;
        String marker = null;

        if (obs != null && obs.disabledCollectedAt() != null
                && !"removed".equals(obs.disabledChangeType()) && "false".equals(obs.enabledAfter())) {
            Instant parsedAt = parseInstant(obs.disabledCollectedAt());
            if (parsedAt != null) {
                String iso = parsedAt.toString();
                if (obs.disabledInitialCapture()) {
                    disabledState = PolicyInsights.DISABLED_FIRST_COLLECTION;
                    firstCollectionAt = iso;
                    marker = FIRST_COLLECTION_PREFIX + parsedAt.atOffset(ZoneOffset.UTC).toLocalDate();
                } else {
                    disabledState = PolicyInsights.DISABLED_OBSERVED;
                    observedSince = iso;
                    Instant snapAt = parseInstant(snapshotCollectedAt);
                    // PostgreSQL timestamptz rounds nanosecond Java Instants to the nearest microsecond (up to +500 ns).
                    if (snapAt != null && !parsedAt.isAfter(snapAt.plusNanos(1_000_000))) {
                        observedDays = Math.max(0L, Duration.between(parsedAt, snapAt).toDays());
                    }
                }
            }
        }

        // Actor attribution (V208 + Check Point vendor-stamped last-modifier).
        String attributionState;
        String actorName = null;
        String actorReason = null;

        String historyVendorActor = obs == null ? null : nonBlank(obs.changedBy());
        String snapshotVendorActor = "CP".equals(vendor) ? firstNonBlank(rule.extras().get("last-modifier")) : null;

        if (historyVendorActor != null) {
            attributionState = "VENDOR_STAMPED";
            actorName = historyVendorActor;
        } else if (obs != null && obs.linkState() != null) {
            switch (obs.linkState()) {
                case "MATCHED" -> {
                    String admin = nonBlank(obs.linkAdmin());
                    if (admin != null) {
                        attributionState = "MATCHED";
                        actorName = admin;
                    } else {
                        attributionState = "UNKNOWN";
                        actorReason = "UNCLASSIFIED";
                    }
                }
                case "AMBIGUOUS" -> attributionState = "AMBIGUOUS";
                default -> {
                    attributionState = "UNKNOWN";
                    actorReason = normalizeActorReason(obs.linkReason());
                }
            }
        } else if (obs != null && obs.hasRevision()) {
            attributionState = "UNKNOWN";
            actorReason = "NO_LINK_RECORDED";
        } else if (snapshotVendorActor != null) {
            attributionState = "VENDOR_STAMPED";
            actorName = snapshotVendorActor;
        } else {
            attributionState = "UNKNOWN";
            actorReason = "NO_LINK_RECORDED";
        }

        return new PolicyInsights.DisabledFact(
                disabledState, observedSince, observedDays, firstCollectionAt, marker,
                attributionState, actorName, actorReason);
    }

    /** Java twin of V120 {@code fn_policy_history_rules} rule_key, used to detect duplicate keys in one snapshot. */
    static String historyRuleKey(Section section, Rule rule) {
        if (rule.uuid() != null && !rule.uuid().isEmpty()) {
            return "uuid:" + rule.uuid();
        }
        try {
            return "name:["
                    + JSON.writeValueAsString(section.source()) + ", "
                    + JSON.writeValueAsString(section.name()) + ", "
                    + JSON.writeValueAsString(rule.name()) + "]";
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static boolean validFirstCollectionMarker(String text) {
        if (text == null || !text.startsWith(FIRST_COLLECTION_PREFIX)) {
            return false;
        }
        String datePart = text.substring(FIRST_COLLECTION_PREFIX.length());
        if (!datePart.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) {
            return false;
        }
        try {
            java.time.LocalDate.parse(datePart);
            return true;
        } catch (RuntimeException invalid) {
            return false;
        }
    }

    private static String normalizeActorReason(String reason) {
        return reason != null && PolicyChangesService.ACTOR_REASONS.contains(reason) ? reason : "UNCLASSIFIED";
    }

    private static Instant parseInstant(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(text);
        } catch (RuntimeException invalid) {
            return null;
        }
    }

    private static String firstNonBlank(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        return nonBlank(values.get(0));
    }

    private static String nonBlank(String value) {
        if (value == null) {
            return null;
        }
        String stripped = value.strip();
        return stripped.isEmpty() ? null : value;
    }
}
