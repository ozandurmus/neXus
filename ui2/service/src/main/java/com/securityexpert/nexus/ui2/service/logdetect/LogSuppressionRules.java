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

    private LogSuppressionRules() {
    }

    /** {@code TEMPLATE} for a template id, {@code MARKER} for a marker id, null for anything else. */
    public static String ruleKind(String ruleKey) {
        if (ruleKey == null) return null;
        if (TEMPLATE_KEY.matcher(ruleKey).matches()) return LogSuppressionRepository.RULE_KIND_TEMPLATE;
        if (MARKER_KEY.matcher(ruleKey).matches()) return LogSuppressionRepository.RULE_KIND_MARKER;
        return null;
    }

    /**
     * Whether the rule key can be suppressed. A marker of the closed hardware list with S = 1.0 cannot (design section 7.3);
     * every other well-formed marker id (vendor severity markers, markers added by a later list) and every template id can.
     */
    public static boolean suppressible(String ruleKey) {
        if (ruleKind(ruleKey) == null) return false;
        return HardwareMarkers.byId(ruleKey).map(HardwareMarkers.Marker::suppressible).orElse(true);
    }

    /**
     * Whether the rule and device list of {@code s} name {@code f}, whatever the dates: a layer-A finding by its marker id, a
     * layer-B finding by its template id. A layer-A finding of severity weight 1.0 (an S = 1.0 marker) is never named: it can
     * be acknowledged, never suppressed, even if a row for it were forced in.
     */
    public static boolean matches(SuppressionRow s, FindingRow f) {
        if (!s.deviceIds().contains(f.deviceId())) return false;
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
        return "ACTIVE".equals(s.state(now)) && matches(s, f);
    }
}
