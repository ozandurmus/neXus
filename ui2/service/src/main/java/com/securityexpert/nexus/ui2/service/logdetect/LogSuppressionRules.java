package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * The pure decisions of a finding suppression (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3): which rule key names
 * which finding, when a suppression is active, and which finding can never be held. The SQL of
 * {@code JooqLogSuppressionRepository} states the same decision for the database reads; the PostgreSQL integration test holds
 * the two together.
 */
public final class LogSuppressionRules {
    public static final int MAX_DAYS = 90;
    public static final int MAX_DEVICES = 20;
    public static final int MAX_REASON = 500;
    /** A layer-B template id (closed form; a provisional template starts with {@code p}). */
    private static final Pattern TEMPLATE_KEY = Pattern.compile("[tp][0-9a-f]{31}");
    private static final Pattern MARKER_KEY = Pattern.compile("[a-z][a-z0-9_.]{1,47}");
    /** A vendor word of the devices table and a log source key (closed words; the migration checks the same forms). */
    private static final Pattern VENDOR_WORD = Pattern.compile("[a-z][a-z0-9_]{1,47}");
    private static final Pattern SOURCE_WORD = Pattern.compile("[a-z][a-z0-9_]{1,39}");

    private LogSuppressionRules() {
    }

    /** {@code TEMPLATE} for a template id, {@code MARKER} for a marker id, null for anything else. */
    public static String ruleKind(String ruleKey) {
        if (ruleKey == null) return null;
        if (TEMPLATE_KEY.matcher(ruleKey).matches()) return LogSuppressionRepository.RULE_KIND_TEMPLATE;
        if (MARKER_KEY.matcher(ruleKey).matches()) return LogSuppressionRepository.RULE_KIND_MARKER;
        return null;
    }

    /** The prefix of a scenario card id (design section 5): a rule key that starts with it names a card, never a marker. */
    public static final String CARD_PREFIX = "card.";

    /** Whether the rule key has the form of a scenario card id (it may still name a card that is not derived). */
    public static boolean isCardKey(String ruleKey) {
        return ruleKey != null && ruleKey.startsWith(CARD_PREFIX);
    }

    /** Whether the rule key is the id of a card {@link LogScenarioCards#derive} produces today (the closed list of suppressible cards). */
    public static boolean derivedCard(String ruleKey) {
        return ruleKey != null && LogScenarioCards.derivedCardIds().contains(ruleKey);
    }

    /**
     * Whether the rule key can be suppressed. A marker of the closed hardware list with S = 1.0 cannot (design section 7.3);
     * every other well-formed marker id (vendor severity markers, markers added by a later list) and every template id can.
     */
    public static boolean suppressible(String ruleKey) {
        if (ruleKind(ruleKey) == null) return false;
        if (isCardKey(ruleKey)) return derivedCard(ruleKey);
        return HardwareMarkers.byId(ruleKey).map(HardwareMarkers.Marker::suppressible).orElse(true);
    }

    public static boolean validVendor(String vendor) {
        return vendor != null && VENDOR_WORD.matcher(vendor).matches();
    }

    public static boolean validSourceKey(String sourceKey) {
        return sourceKey != null && SOURCE_WORD.matcher(sourceKey).matches();
    }

    private static final java.util.Map<String, String> VENDOR_WORDS = java.util.Map.of(
            "check_point", "Check Point", "palo_alto", "Palo Alto", "infoblox", "Infoblox", "radware", "Radware",
            "bluecoat", "Blue Coat", "cisco_asa", "Cisco ASA", "fortinet", "Fortinet", "pulse_secure", "Pulse Secure");

    /** The words of a vendor word, for a sentence: {@code check_point} reads "Check Point"; an unknown word has its underscores spaced. */
    public static String vendorWords(String vendor) {
        return VENDOR_WORDS.getOrDefault(vendor, vendor.replace('_', ' '));
    }

    /** The words of a log source key, for a sentence: {@code cp_messages} reads "cp messages" (the key, spaced). */
    public static String sourceWords(String sourceKey) {
        return sourceKey.replace('_', ' ');
    }

    /** "Cohort: Check Point, source cp messages": the one-line reading of a cohort scope (design 6.4: same vendor and same source). */
    public static String cohortLabel(String vendor, String sourceKey) {
        return "Cohort: " + vendorWords(vendor) + ", source " + sourceWords(sourceKey);
    }

    /** {@link #matches(SuppressionRow, FindingRow, String)} with no stored vendor: a cohort suppression names nothing. */
    public static boolean matches(SuppressionRow s, FindingRow f) {
        return matches(s, f, null);
    }

    /**
     * Whether the rule and scope of {@code s} name {@code f}, whatever the dates: a layer-A finding by its marker id, a
     * layer-B finding by its template id. A layer-A finding of severity weight 1.0 (an S = 1.0 marker) is never named: it can
     * be acknowledged, never suppressed, even if a row for it were forced in. Scope {@code DEVICES} names the listed devices;
     * scope {@code COHORT} names a finding whose device has the stored vendor {@code deviceVendor} equal to the cohort's
     * vendor and whose source key is the cohort's source (design 6.4). A device with no stored vendor ({@code deviceVendor}
     * null) is never named by a cohort: the finding stays visible (fail closed).
     */
    public static boolean matches(SuppressionRow s, FindingRow f, String deviceVendor) {
        if (s.isCohort()) {
            if (deviceVendor == null || s.cohortVendor() == null || s.cohortSourceKey() == null) return false;
            if (!deviceVendor.equals(s.cohortVendor()) || !s.cohortSourceKey().equals(f.sourceKey())) return false;
        } else if (!LogSuppressionRepository.SCOPE_DEVICES.equals(s.scope()) || !s.deviceIds().contains(f.deviceId())) {
            return false;
        }
        boolean layerA = f.layerB() == null;
        if (layerA && f.severityWeight() >= 1.0) return false;
        if (LogSuppressionRepository.RULE_KIND_MARKER.equals(s.ruleKind())) return layerA && s.ruleKey().equals(f.markerId());
        if (LogSuppressionRepository.RULE_KIND_TEMPLATE.equals(s.ruleKind())) {
            return !layerA && s.ruleKey().equals(f.layerB().templateId());
        }
        return false;
    }

    /** Active and naming the finding: the finding reads as {@code SUPPRESSED}. */
    public static boolean holds(SuppressionRow s, FindingRow f, Instant now) {
        return holds(s, f, null, now);
    }

    /** As {@link #holds(SuppressionRow, FindingRow, Instant)} with the stored vendor word of the finding's device (null: none stored). */
    public static boolean holds(SuppressionRow s, FindingRow f, String deviceVendor, Instant now) {
        return "ACTIVE".equals(s.state(now)) && matches(s, f, deviceVendor);
    }

    /**
     * Whether the rule and scope of {@code s} name the scenario card {@code cardId} of {@code deviceId}, whatever the dates and
     * whatever raised the card. {@code raisedBy} are the stored findings the card rests on. Scope {@code DEVICES} names the card
     * of a listed device; scope {@code COHORT} names it when the device has the stored vendor of the cohort and every finding
     * the card rests on has the cohort's source key (a card raised from another source too is not named: fail closed, design
     * 6.4). A device with no stored vendor ({@code deviceVendor} null) is never named by a cohort.
     */
    public static boolean namesCard(SuppressionRow s, String cardId, String deviceId, java.util.Collection<FindingRow> raisedBy,
            String deviceVendor) {
        if (cardId == null || !derivedCard(cardId) || !LogSuppressionRepository.RULE_KIND_MARKER.equals(s.ruleKind())
                || !cardId.equals(s.ruleKey())) {
            return false;
        }
        if (s.isCohort()) {
            if (deviceVendor == null || s.cohortVendor() == null || s.cohortSourceKey() == null) return false;
            if (!deviceVendor.equals(s.cohortVendor()) || raisedBy.isEmpty()) return false;
            return raisedBy.stream().allMatch(f -> s.cohortSourceKey().equals(f.sourceKey()));
        }
        return LogSuppressionRepository.SCOPE_DEVICES.equals(s.scope()) && s.deviceIds().contains(deviceId);
    }

    /** Active and naming the card: see {@link #namesCard}. The severity-weight-1.0 rule is {@link #restsOnWeightOne}. */
    public static boolean holdsCard(SuppressionRow s, String cardId, String deviceId, java.util.Collection<FindingRow> raisedBy,
            String deviceVendor, Instant now) {
        return "ACTIVE".equals(s.state(now)) && namesCard(s, cardId, deviceId, raisedBy, deviceVendor);
    }

    /**
     * Whether a layer-A finding of severity weight 1.0 (an S = 1.0 marker) is among the findings a card rests on: such a card
     * can be acknowledged but never suppressed by rule (design section 7.3), the same weight test as {@link #matches}.
     */
    public static boolean restsOnWeightOne(java.util.Collection<FindingRow> raisedBy) {
        return raisedBy.stream().anyMatch(f -> f.layerB() == null && f.severityWeight() >= 1.0);
    }
}
