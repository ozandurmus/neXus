package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * A suppression whose rule key is a scenario card id ({@code card.memory.dimm}, {@code card.disk}) taken to the derived cards
 * (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3, note of 2026-12-13). Nothing is stored and no card is removed: the card
 * is derived as before, still counted, and reads {@code review_state = SUPPRESSED} carrying the suppression that holds it
 * ({@code suppression_id}, {@code reason}, {@code expires_at}, {@code acknowledged}: the object a suppressed finding carries).
 *
 * <p>The date and scope rules are those of {@link LogSuppressionRules} (active now, devices listed or cohort of vendor and
 * source). A card whose raise rests on a finding of severity weight 1.0 ({@code hw.edac.ue}, {@code fs.readonly}) is never
 * suppressed by rule: it keeps the review state of its findings and carries {@code suppression_not_applied}. A cohort whose
 * vendor of the device cannot be read names nothing (the card stays visible).</p>
 */
public final class LogCardSuppressions {
    /** The plain sentence shown when a suppression names a card that a weight-1.0 marker raised. */
    public static final String NOT_APPLIED_NOTE =
            "A suppression exists for this card, but a marker with severity weight 1.0 raised it; it can be acknowledged, not suppressed.";

    private LogCardSuppressions() {
    }

    /** The suppressions that can name a card: active at {@code now} and with a card id as rule key. */
    public static List<SuppressionRow> cardRules(List<SuppressionRow> all, Instant now) {
        List<SuppressionRow> out = new ArrayList<>();
        for (SuppressionRow s : all) {
            if (LogSuppressionRules.isCardKey(s.ruleKey()) && "ACTIVE".equals(s.state(now))) out.add(s);
        }
        return out;
    }

    /**
     * {@code cards} with every RAISED card read as the suppressions of {@code all} hold it. {@code rows} are the stored findings
     * the cards were derived from (a card names its findings by id); {@code vendorOf} gives the stored vendor word of a device or
     * null, and may throw (a failed read names nothing). A NOT_EVALUATED card is never changed.
     */
    public static List<LogScenarioCards.Card> apply(List<LogScenarioCards.Card> cards, List<FindingRow> rows, List<SuppressionRow> all,
            Function<String, String> vendorOf, Instant now) {
        List<SuppressionRow> rules = cardRules(all, now);
        if (rules.isEmpty() || cards.isEmpty()) return cards;
        Map<String, FindingRow> byId = new HashMap<>();
        for (FindingRow r : rows) byId.put(r.findingId(), r);
        Map<String, String> vendors = new HashMap<>();
        List<LogScenarioCards.Card> out = new ArrayList<>(cards.size());
        for (LogScenarioCards.Card card : cards) {
            if (!LogScenarioCards.RAISED.equals(card.state())) {
                out.add(card);
                continue;
            }
            List<FindingRow> raisedBy = new ArrayList<>();
            for (String id : card.raisedBy()) {
                FindingRow r = byId.get(id);
                if (r != null) raisedBy.add(r);
            }
            List<SuppressionRow> holding = new ArrayList<>();
            for (SuppressionRow s : rules) {
                if (!s.ruleKey().equals(card.cardId())) continue;
                String vendor = s.isCohort() ? vendors.computeIfAbsent(card.deviceId(), d -> vendor(vendorOf, d)) : null;
                if (LogSuppressionRules.holdsCard(s, card.cardId(), card.deviceId(), raisedBy, vendor, now)) holding.add(s);
            }
            if (holding.isEmpty()) {
                out.add(card);
            } else if (LogSuppressionRules.restsOnWeightOne(raisedBy)) {
                out.add(card.withSuppressionNotApplied());
            } else {
                // The same pick as the finding read: the latest expiry, then the id.
                Comparator<SuppressionRow> byExpiry = Comparator.comparing(SuppressionRow::expiresAt);
                SuppressionRow s = holding.stream().min(byExpiry.reversed().thenComparing(SuppressionRow::suppressionId)).orElseThrow();
                out.add(card.suppressedBy(reference(s, "ACKNOWLEDGED".equals(card.reviewState()))));
            }
        }
        return out;
    }

    private static String vendor(Function<String, String> vendorOf, String deviceId) {
        try {
            String v = vendorOf.apply(deviceId);
            return v == null || v.isBlank() ? "" : v;
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static Map<String, Object> reference(SuppressionRow s, boolean acknowledged) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("suppression_id", s.suppressionId());
        m.put("reason", s.reason());
        m.put("expires_at", s.expiresAt().toString());
        m.put("acknowledged", acknowledged);
        return m;
    }
}
