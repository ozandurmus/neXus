package com.securityexpert.nexus.ui2.service.policy;

import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayCoverage.RuleLogSetting;

/**
 * The closed per-vendor log-setting table of amendment section 6.5 (FROZEN), as constants with an injectable override for
 * tests. A stored rule log value is classified {@link RuleLogSetting#LOGGED}, {@link RuleLogSetting#OFF} (word NOT_LOGGED)
 * or {@link RuleLogSetting#UNKNOWN} (word LOG_UNKNOWN). Anything the table does not list is UNKNOWN: an unlisted value is
 * never read as "logged" or as "off" (UNKNOWN / fail-closed law). Matching is exact equality on the stored text, no trim and
 * no case fold (the values are collected enumerations, but nothing proves a normalization).
 *
 * <p>Rows proven by the amendment only:</p>
 * <ul>
 *   <li>FortiGate ({@code FGT}), stored {@code logtraffic}: {@code disable} is off; {@code all} is logged; {@code utm} is off
 *       for usage (only sessions with a security event are logged, so absence proves nothing); empty is unknown.</li>
 *   <li>Palo Alto ({@code PAN}), stored {@code start=<..>, end=<..>} and the {@code log-setting} extra: start and end both
 *       {@code no} is off; end {@code yes} is logged only when a log-setting profile is stored (a firewall-local log need
 *       not reach the export); end {@code yes} without a profile is unknown; every other combination is unknown.</li>
 *   <li>Check Point ({@code CP}), stored resolved track type: {@code None} is off. The set of track values that log is
 *       <b>not yet recorded</b> (amendment 6.5 "Open"): {@link Values#cpLogged()} stays empty until the L2 measurement
 *       record lists the closed set, so every other track value is unknown. It is never guessed.</li>
 *   <li>Cisco ASA ({@code ASA}): out of the ledger in phase 1 (D10, Q3a); always unknown.</li>
 * </ul>
 */
public final class RouLogSettingTable {
    /** The constants of one table. {@code panOn} and {@code panOff} are the stored words of a Palo Alto log-start/log-end flag. */
    public record Values(Set<String> fgtOff, Set<String> fgtLogged, Set<String> cpOff, Set<String> cpLogged,
            Set<String> panOn, Set<String> panOff) {
        public Values {
            fgtOff = Set.copyOf(fgtOff);
            fgtLogged = Set.copyOf(fgtLogged);
            cpOff = Set.copyOf(cpOff);
            cpLogged = Set.copyOf(cpLogged);
            panOn = Set.copyOf(panOn);
            panOff = Set.copyOf(panOff);
        }
    }

    /**
     * The table of the frozen amendment. {@code cpLogged} is deliberately empty: step L2 (the vendor measurement record of the
     * stored Check Point track values) has not listed the closed set yet, and no value is guessed here.
     */
    public static final Values AMENDMENT = new Values(
        Set.of("disable", "utm"), Set.of("all"),
        Set.of("None"), Set.of(),
        Set.of("yes"), Set.of("no"));

    public static final String CP = "CP", PAN = "PAN", FGT = "FGT", ASA = "ASA";
    private static final String PAN_PROFILE_EXTRA = "log-setting";

    private final Values values;

    public RouLogSettingTable() {
        this(AMENDMENT);
    }

    /** The injectable override: tests (and a later measured table) supply their own constants. */
    public RouLogSettingTable(Values values) {
        this.values = java.util.Objects.requireNonNull(values, "values");
    }

    /** The log setting of one stored rule of a policy of {@code vendor} (the snapshot's vendor word). */
    public RuleLogSetting classify(String vendor, Rule rule) {
        if (vendor == null || rule == null) return RuleLogSetting.UNKNOWN;
        String log = rule.log();
        if (log == null || log.isEmpty()) return RuleLogSetting.UNKNOWN;
        return switch (vendor) {
            case FGT -> classifyFortiGate(log);
            case PAN -> classifyPaloAlto(log, rule.extras());
            case CP -> classifyCheckPoint(log);
            default -> RuleLogSetting.UNKNOWN; // ASA (D10) and any vendor the table does not know
        };
    }

    private RuleLogSetting classifyFortiGate(String log) {
        if (values.fgtOff().contains(log)) return RuleLogSetting.OFF;
        if (values.fgtLogged().contains(log)) return RuleLogSetting.LOGGED;
        return RuleLogSetting.UNKNOWN;
    }

    private RuleLogSetting classifyCheckPoint(String log) {
        if (values.cpOff().contains(log)) return RuleLogSetting.OFF;
        if (values.cpLogged().contains(log)) return RuleLogSetting.LOGGED;
        return RuleLogSetting.UNKNOWN;
    }

    private RuleLogSetting classifyPaloAlto(String log, Map<String, List<String>> extras) {
        String start = flag(log, "start"), end = flag(log, "end");
        if (start == null || end == null) return RuleLogSetting.UNKNOWN;
        if (values.panOff().contains(start) && values.panOff().contains(end)) return RuleLogSetting.OFF;
        if (values.panOn().contains(end)) {
            boolean profile = extras != null && !extras.getOrDefault(PAN_PROFILE_EXTRA, List.of()).isEmpty();
            return profile ? RuleLogSetting.LOGGED : RuleLogSetting.UNKNOWN;
        }
        return RuleLogSetting.UNKNOWN;
    }

    /** The value of {@code name=<value>} in the stored {@code start=<..>, end=<..>} text; null when the text is not of that exact form. */
    private static String flag(String log, String name) {
        for (String part : log.split(", ", -1)) {
            if (part.startsWith(name + "=")) return part.substring(name.length() + 1);
        }
        return null;
    }
}
