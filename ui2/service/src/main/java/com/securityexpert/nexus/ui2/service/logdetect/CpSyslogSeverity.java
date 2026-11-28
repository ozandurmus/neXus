package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.Locale;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The syslog severity of a masked {@code cp_messages} (Gaia {@code /var/log/messages}) line, where the stored line carries
 * one (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.1, row {@code cp_messages}, and the 2026-11-28 amendment of
 * that row). Two forms only, both positional; a level word anywhere else in the text is ignored:
 *
 * <ol>
 *   <li>a leading syslog {@code <PRI>} (RFC 3164 / RFC 5424, 0 to 191): the severity is {@code PRI mod 8};</li>
 *   <li>a level word in the <b>fixed position</b> right after the {@code <prog>[<pid>]: } tag, written {@code WORD:},
 *       {@code [WORD]} or {@code <WORD>}, with WORD in the closed list EMERG, ALERT, CRIT, ERR, ERROR, WARN, WARNING,
 *       NOTICE, INFO, DEBUG (any case) -- the rule design section 3.1 gives the {@code *.elg} families, applied to the
 *       syslog tag position.</li>
 * </ol>
 *
 * <p>The measured Gaia form {@code <Mon> <DD> <HH:MM:SS> <YYYY> <host> <prog>[<pid>]: <text>} has no PRI (design 3.1:
 * all 1,060 sampled lines), so form 1 is expected to count zero on the current pool; form 2 is what a daemon that
 * writes its own level word produces. Both are {@link LogProvenance#PROVISIONAL}: an S = 1.0 value is capped to ATTENTION
 * ({@link LogSeverity#decide}).</p>
 *
 * <p>The evidence key is the syslog program tag when it is in the closed list {@link #PLAIN_PROGRAMS} (fixed Gaia/Linux
 * daemon names), otherwise a keyed opaque token: a program tag is device text and the key token is shown to aiview.</p>
 */
public final class CpSyslogSeverity {
    /** Marker id prefix of a syslog severity on {@code cp_messages}, e.g. {@code sev.cp.err}. */
    public static final String MARKER_PREFIX = "sev.cp.";

    /** Program tags kept as plain key tokens: fixed daemon names of Gaia and Linux, no identity. */
    static final Set<String> PLAIN_PROGRAMS = Set.of("kernel", "sshd", "xpand", "confd", "clishd", "clish", "cpd", "fwd", "fwk",
            "cpwd", "cpm", "routed", "snmpd", "crond", "syslogd", "rsyslogd", "httpd", "httpd2", "monitord", "smartd", "mdadm",
            "ntpd", "chronyd", "dhcpd", "sudo", "su", "login", "systemd", "udevd", "auditd", "dbus", "cp_monitor", "cpview");

    private static final String LEVEL_WORDS = "emerg|alert|crit|err|error|warn|warning|notice|info|debug";
    private static final Pattern PRI = Pattern.compile("^<(\\d{1,3})>");
    private static final Pattern TAGGED = Pattern.compile("^(?:<\\d{1,3}>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+"
            + "\\d{1,2} \\d{2}:\\d{2}:\\d{2} \\d{4} \\S{1,128} ([A-Za-z0-9_./-]{1,48})(?:\\[\\d{1,10}\\])?: "
            + "(?:\\[(?i:(" + LEVEL_WORDS + "))\\]|<(?i:(" + LEVEL_WORDS + "))>|(?i:(" + LEVEL_WORDS + ")):)(?=\\s|$)");
    private static final Pattern PROGRAM = Pattern.compile("^(?:<\\d{1,3}>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+"
            + "\\d{1,2} \\d{2}:\\d{2}:\\d{2} \\d{4} \\S{1,128} ([A-Za-z0-9_./-]{1,48})(?:\\[\\d{1,10}\\])?: ");
    private static final String[] PRI_LEVELS = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};

    /** A severity read from a line: its canonical level ({@code emerg alert crit err warning notice info debug}), S and key. */
    public record Hit(String level, double weight, String keyToken) {
        public String markerId() {
            return MARKER_PREFIX + level;
        }
    }

    private final Function<String, String> opaqueToken;

    /** @param opaqueToken keyed one-way token of a program tag outside {@link #PLAIN_PROGRAMS}; null collapses it to OTHER */
    public CpSyslogSeverity(Function<String, String> opaqueToken) {
        this.opaqueToken = opaqueToken;
    }

    /** The severity of a masked {@code cp_messages} line, or empty when the line carries none in either position. */
    public Optional<Hit> read(String maskedLine) {
        if (maskedLine == null || maskedLine.isEmpty()) return Optional.empty();
        String level = null;
        Matcher pri = PRI.matcher(maskedLine);
        if (pri.find()) {
            int value = Integer.parseInt(pri.group(1));
            if (value <= 191) level = PRI_LEVELS[value % 8];
        }
        String program = null;
        Matcher tagged = TAGGED.matcher(maskedLine);
        if (tagged.find()) {
            program = tagged.group(1);
            if (level == null) {
                String word = tagged.group(2) != null ? tagged.group(2) : tagged.group(3) != null ? tagged.group(3) : tagged.group(4);
                level = canonical(word);
            }
        }
        if (level == null) return Optional.empty();
        if (program == null) {
            Matcher p = PROGRAM.matcher(maskedLine);
            if (p.find()) program = p.group(1);
        }
        OptionalDouble weight = LogSeverity.syslogWeight(level);
        if (weight.isEmpty()) return Optional.empty();
        return Optional.of(new Hit(level, weight.getAsDouble(), key(program)));
    }

    /** S of the line's syslog severity, if it carries one (for the layer B line weight). */
    public static OptionalDouble weight(String maskedLine) {
        return new CpSyslogSeverity(null).read(maskedLine).map(h -> OptionalDouble.of(h.weight())).orElse(OptionalDouble.empty());
    }

    static String canonical(String word) {
        return switch (word.toLowerCase(Locale.ROOT)) {
            case "error" -> "err";
            case "warn" -> "warning";
            default -> word.toLowerCase(Locale.ROOT);
        };
    }

    private String key(String program) {
        if (program == null) return "";
        String lower = program.toLowerCase(Locale.ROOT);
        if (PLAIN_PROGRAMS.contains(lower)) return lower;
        return opaqueToken == null ? "OTHER" : opaqueToken.apply(program);
    }
}
