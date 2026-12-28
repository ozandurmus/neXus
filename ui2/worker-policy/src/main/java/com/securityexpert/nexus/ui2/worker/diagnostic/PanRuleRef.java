package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;

/**
 * The reference of one Palo Alto rule as the Panorama config log and the policy history both can name it (design
 * {@code PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md} section 4.3; PO decision record 2026-11-12).
 *
 * <p>The log entry names a rule by its configuration {@code path}; the policy history names it by the snapshot section
 * ({@code Pre rules}, {@code Post NAT rules}, ...), the scope that owns the section (Shared or a device group) and the
 * rule name. Both are reduced to the same canonical string and only a keyed hash of it is ever stored, so no device-group
 * or rule name reaches the evidence table.</p>
 *
 * <p><b>Two path forms (design section 15, root cause of 2026-12-17).</b> A config-log entry carries the changed path in
 * two fields: {@code full-path}, the XPath form ({@code /config/devices/entry[@name='localhost.localdomain']/device-group/
 * entry[@name='DG']/pre-rulebase/security/rules/entry[@name='R']}), and {@code path}, the space-separated CLI form
 * ({@code device-group  DG pre-rulebase security rules  R}). The first builds read {@code path} only and understood the
 * XPath form only, so no entry ever gave a reference. Both forms are read now; {@link #fromEntry} prefers {@code full-path}.
 * A path may continue below the rule entry (a field of the rule); it still names that rule (design section 4.3).</p>
 *
 * <p><b>UNKNOWN (design section 8):</b> whether the CLI form quotes a name that contains white space is not measured. A
 * quoted name is read whole; an unquoted name is one token, and a CLI path that continues after it is read as a field only
 * when the next token is shaped like a lower-case keyword, so {@code rules Web Servers} (a name with a space, unquoted) is
 * no reference rather than the rule {@code Web}. A path that does not match is simply not a reference (empty), never a
 * guess.</p>
 */
public final class PanRuleRef {
    /** Reserved value for the Shared scope; a device group is {@code dg:<name>}. */
    static final String SHARED = "shared";
    private static final String DOMAIN = "policy-change-rule-v1";
    private static final String QUOTED = "(?:'([^'\\r\\n]{1,255})'|\"([^\"\\r\\n]{1,255})\")";
    /**
     * The rule entry and, optionally, what lies below it: a Panorama config-log entry for an edit usually names the changed
     * <i>field</i> of the rule ({@code .../rules/entry[@name='R']/source}), not the rule entry itself. Design section 4.3:
     * "A path deeper than the rule still resolves to the rule entry". The last group is that tail (empty or absent for the
     * rule entry itself).
     */
    private static final String RULEBASE = "/(pre|post)-rulebase/(security|nat)/rules/entry\\[@name=" + QUOTED + "\\](/.*)?";
    private static final Pattern DEVICE_GROUP_RULE = Pattern.compile(
            "^/config/devices/entry\\[@name='localhost\\.localdomain'\\]/device-group/entry\\[@name=" + QUOTED + "\\]" + RULEBASE);
    /** The vendor's one Panorama device entry; its XPath step as the rendering below writes it. */
    private static final String PANORAMA_DEVICE = "/config/devices/entry[@name='localhost.localdomain']";
    /** A token of the CLI form that may follow an unquoted rule name as the first step of a field (see the class comment). */
    private static final Pattern CLI_KEYWORD = Pattern.compile("[a-z][a-z0-9-]*");
    private static final Pattern CLI_RULEBASE = Pattern.compile("(pre|post)-rulebase");
    private static final Pattern SHARED_RULE = Pattern.compile("^/config/shared" + RULEBASE);
    /** Any path inside one device group's entry: the group's own entry, or anything below it. */
    private static final Pattern DEVICE_GROUP_TREE = Pattern.compile(
            "^/config/devices/entry\\[@name='localhost\\.localdomain'\\]/device-group/entry\\[@name=" + QUOTED + "\\](?:/.*)?");
    private static final Pattern SHARED_TREE = Pattern.compile("^/config/shared(?:/.*)?");
    private static final Pattern TEMPLATE_TREE = Pattern.compile(
            "^/config/devices/entry\\[@name='localhost\\.localdomain'\\]/template(?:-stack)?(?:/.*)?");
    /** Marker {@code PanLogRedactor} writes in place of a redacted value; a reference built from one would be a guess. */
    private static final String REDACTED = PanLogRedactor.REDACTED;

    /** @param scope {@code shared} or {@code dg:<name>}; @param phase pre, post or local; @param kind security or nat */
    public record Parts(String scope, String phase, String kind, String rule) {
        /** Canonical text the keyed hash is computed over; fields are separated by NUL, which no name can carry. */
        String canonical() { return scope + "\u0000" + phase + "\u0000" + kind + "\u0000" + rule; }
    }

    /** Path kinds for counts-only telemetry ({@link PanConfigLogShapes}); fixed words, never a name. */
    static final String RULE_PATH = "RULE_PATH", SHARED_RULE_PATH = "SHARED_RULE_PATH", RULE_FIELD_PATH = "RULE_FIELD_PATH",
            OTHER_OBJECT = "OTHER_OBJECT", UNMATCHED = "UNMATCHED";

    private PanRuleRef() {}

    /** Why a change entry names no single device group; a closed list of fixed words. */
    enum Unnamed { NO_PATH, OTHER_FORM, SHARED, TEMPLATE }

    /** The device group a change lies in, or why none is named: exactly one of the two is set. */
    record DeviceGroup(String name, Unnamed unnamed) {
        static DeviceGroup named(String name) { return new DeviceGroup(name, null); }
        static DeviceGroup unnamed(Unnamed reason) { return new DeviceGroup(null, reason); }
    }

    /**
     * The device group of a config-log entry's {@code full-path}, read only in the XPath form the records show (design
     * section 15): under the Panorama device entry, {@code device-group/entry[@name=...]}, complete up to the closing
     * bracket. The CLI form in {@code path} is not read here. Anything else names no group; a path cut inside the name, a
     * redacted name or any other root is {@code OTHER_FORM}, never a guess.
     */
    static DeviceGroup deviceGroup(String fullPath) {
        if (fullPath == null || fullPath.isEmpty()) return DeviceGroup.unnamed(Unnamed.NO_PATH);
        Matcher group = DEVICE_GROUP_TREE.matcher(fullPath);
        if (group.matches()) {
            String name = group.group(1) != null ? group.group(1) : group.group(2);
            return name.contains(REDACTED) ? DeviceGroup.unnamed(Unnamed.OTHER_FORM) : DeviceGroup.named(name);
        }
        if (SHARED_TREE.matcher(fullPath).matches()) return DeviceGroup.unnamed(Unnamed.SHARED);
        if (TEMPLATE_TREE.matcher(fullPath).matches()) return DeviceGroup.unnamed(Unnamed.TEMPLATE);
        return DeviceGroup.unnamed(Unnamed.OTHER_FORM);
    }

    /**
     * What kind of path a change entry carries: a device-group rule entry, a shared rule entry, something below a rule entry
     * (a field of a rule), any other configuration path (an object, a rulebase container, a setting), or no usable path.
     * The kind only; nothing of the path is kept.
     */
    static String shape(String path) {
        if (path == null || path.isEmpty()) return UNMATCHED;
        Optional<Matched> rule = match(path);
        if (rule.isPresent()) {
            if (rule.get().field()) return RULE_FIELD_PATH;
            return SHARED.equals(rule.get().parts().scope()) ? SHARED_RULE_PATH : RULE_PATH;
        }
        if (path.startsWith("/config/")) return OTHER_OBJECT;
        List<Token> tokens = tokens(path);
        return tokens != null && !tokens.isEmpty() && !tokens.get(0).quoted() && CLI_ROOTS.contains(tokens.get(0).text())
                ? OTHER_OBJECT : UNMATCHED;
    }

    /** The kind of the entry's path as {@link #fromEntry} reads it: {@code full-path} when it names a rule, else {@code path}. */
    static String shape(String fullPath, String path) {
        if (fullPath != null && !fullPath.isEmpty() && match(fullPath).isPresent()) return shape(fullPath);
        if (path != null && !path.isEmpty()) return shape(path);
        return shape(fullPath);
    }

    /** First tokens of a CLI-form configuration path that names something other than a rule (telemetry only). */
    private static final java.util.Set<String> CLI_ROOTS = java.util.Set.of("device-group", "shared", "devices", "template",
            "template-stack", "vsys", "deviceconfig", "mgt-config", "network", "panorama");

    /** The rule a configuration path (XPath or CLI form) names, or empty when the path names no rule of a Panorama rulebase. */
    public static Optional<Parts> fromPath(String path) {
        return match(path).map(Matched::parts);
    }

    /**
     * The rule a config-log entry names: its {@code full-path} (XPath form) when that names a rule, else its {@code path}
     * (CLI form on the vendor's entries; the XPath form is read there too). Either may be absent.
     */
    public static Optional<Parts> fromEntry(String fullPath, String path) {
        Optional<Parts> full = fromPath(fullPath);
        return full.isPresent() ? full : fromPath(path);
    }

    /**
     * The exact texts of the rule's own entry path (no field below it) in the forms {@link #fromPath} reads: the XPath form
     * and the CLI form with one or two spaces before a name, the name quoted when it holds white space. Used to recognise a
     * stored keyed path hash ({@code path_hmac}) of an entry stored before its rule reference could be derived: an equal hash
     * means the stored path was exactly one of these texts. Every text returned reads back as {@code parts}; nothing else is.
     */
    static List<String> entryPaths(Parts parts) {
        String phase = parts.phase() + "-rulebase";
        boolean shared = SHARED.equals(parts.scope());
        String group = shared ? null : parts.scope().substring(3);
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        String xRule = xpathName(parts.rule());
        String xGroup = shared ? "" : xpathName(group);
        if (xRule != null && xGroup != null)
            out.add((shared ? "/config/shared" : PANORAMA_DEVICE + "/device-group/entry[@name=" + xGroup + "]")
                    + "/" + phase + "/" + parts.kind() + "/rules/entry[@name=" + xRule + "]");
        String cRule = cliName(parts.rule());
        String cGroup = shared ? "" : cliName(group);
        if (cRule != null && cGroup != null)
            for (String gap : new String[] {"  ", " "})
                for (String device : shared ? new String[] {""} : new String[] {"", "devices" + gap + "localhost.localdomain "})
                    out.add((shared ? "shared" : device + "device-group" + gap + cGroup) + " " + phase + " " + parts.kind() + " rules" + gap + cRule);
        List<String> readable = new ArrayList<>();
        for (String text : out) if (fromPath(text).filter(parts::equals).isPresent() && !match(text).orElseThrow().field()) readable.add(text);
        return readable;
    }

    private static String xpathName(String name) {
        if (!name.contains("'")) return "'" + name + "'";
        return name.contains("\"") ? null : "\"" + name + "\"";
    }

    private static String cliName(String name) {
        if (name.chars().noneMatch(c -> Character.isWhitespace(c) || c == '"' || c == '\'')) return name;
        return name.contains("\"") ? null : "\"" + name + "\"";
    }

    /** @param field true when the path continues below the rule entry (a field of the rule) */
    private record Matched(Parts parts, boolean field) {}

    private static Optional<Matched> match(String path) {
        if (path == null || path.isEmpty()) return Optional.empty();
        Matcher dg = DEVICE_GROUP_RULE.matcher(path);
        if (dg.matches()) return build("dg:" + (dg.group(1) != null ? dg.group(1) : dg.group(2)), dg.group(3), dg.group(4),
                dg.group(5) != null ? dg.group(5) : dg.group(6)).map(parts -> new Matched(parts, tail(dg.group(7))));
        Matcher shared = SHARED_RULE.matcher(path);
        if (shared.matches()) return build(SHARED, shared.group(1), shared.group(2),
                shared.group(3) != null ? shared.group(3) : shared.group(4)).map(parts -> new Matched(parts, tail(shared.group(5))));
        return path.startsWith("/") ? Optional.empty() : matchCli(path);
    }

    /** One token of the CLI form; {@code quoted} when it was written in quotes (then it may hold white space). */
    private record Token(String text, boolean quoted) {}

    /**
     * The CLI form: {@code device-group <group> (pre|post)-rulebase (security|nat) rules <rule> [field ...]} or
     * {@code shared (pre|post)-rulebase (security|nat) rules <rule> [field ...]}, the first optionally led by
     * {@code devices localhost.localdomain}. Keywords are unquoted; a name is one token
     * or a quoted string. Anything else (another root, a missing step, an unterminated quote) is no reference.
     */
    private static Optional<Matched> matchCli(String path) {
        List<Token> t = tokens(path);
        if (t == null) return Optional.empty();
        // The vendor's one Panorama device entry may lead the device-group form, as it leads the XPath form.
        int i = keyword(t, 0, "devices") && keyword(t, 1, "localhost.localdomain") && keyword(t, 2, "device-group") ? 2 : 0;
        String scope;
        if (keyword(t, i, "device-group") && t.size() > i + 1) { scope = "dg:" + t.get(i + 1).text(); i += 2; }
        else if (keyword(t, i, "shared")) { scope = SHARED; i += 1; }
        else return Optional.empty();
        if (t.size() < i + 4 || t.get(i).quoted() || t.get(i + 1).quoted()) return Optional.empty();
        Matcher phase = CLI_RULEBASE.matcher(t.get(i).text());
        String kind = t.get(i + 1).text();
        if (!phase.matches() || !(kind.equals("security") || kind.equals("nat")) || !keyword(t, i + 2, "rules")) return Optional.empty();
        Token rule = t.get(i + 3);
        boolean field = t.size() > i + 4;
        if (field && !rule.quoted() && (t.get(i + 4).quoted() || !CLI_KEYWORD.matcher(t.get(i + 4).text()).matches())) return Optional.empty();
        return build(scope, phase.group(1), kind, rule.text()).map(parts -> new Matched(parts, field));
    }

    private static boolean keyword(List<Token> t, int i, String word) {
        return t.size() > i && !t.get(i).quoted() && t.get(i).text().equals(word);
    }

    /** White-space separated tokens; a token that starts with a quote runs to the same quote. Null when a quote is not closed. */
    private static List<Token> tokens(String path) {
        List<Token> out = new ArrayList<>();
        int i = 0, n = path.length();
        while (i < n) {
            char c = path.charAt(i);
            if (Character.isWhitespace(c)) { i++; continue; }
            if (c == '"' || c == '\'') {
                int end = path.indexOf(c, i + 1);
                if (end < 0) return null;
                String text = path.substring(i + 1, end);
                if (text.isEmpty() || text.length() > 255) return null;
                out.add(new Token(text, true));
                i = end + 1;
                if (i < n && !Character.isWhitespace(path.charAt(i))) return null;
            } else {
                int end = i;
                while (end < n && !Character.isWhitespace(path.charAt(end))) end++;
                String text = path.substring(i, end);
                if (text.indexOf('"') >= 0 || text.indexOf('\'') >= 0) return null;
                out.add(new Token(text, false));
                i = end;
            }
        }
        return out;
    }

    private static boolean tail(String below) { return below != null && below.length() > 1; }

    /**
     * The rule a policy-history rule names. {@code scopeName} is the snapshot section's source ({@code Shared} or a device
     * group name), {@code sectionName} the section's name.
     */
    public static Optional<Parts> fromSnapshot(String scopeName, String sectionName, String ruleName) {
        if (scopeName == null || scopeName.isEmpty() || sectionName == null) return Optional.empty();
        String phase;
        String kind;
        switch (sectionName) {
            case "Pre rules" -> { phase = "pre"; kind = "security"; }
            case "Post rules" -> { phase = "post"; kind = "security"; }
            case "Pre NAT rules" -> { phase = "pre"; kind = "nat"; }
            case "Post NAT rules" -> { phase = "post"; kind = "nat"; }
            default -> { return Optional.empty(); } // local and default sections have no Panorama rulebase path
        }
        return build("Shared".equals(scopeName) ? SHARED : "dg:" + scopeName, phase, kind, ruleName);
    }

    private static Optional<Parts> build(String scope, String phase, String kind, String rule) {
        if (rule == null || rule.isEmpty() || scope.contains(REDACTED) || rule.contains(REDACTED)) return Optional.empty();
        return Optional.of(new Parts(scope, phase, kind, rule));
    }

    /** The keyed hash stored as {@code rule_ref_hmac}. */
    public static String hmac(HostnameFingerprint fingerprint, Parts parts) {
        byte[] bytes = parts.canonical().getBytes(StandardCharsets.UTF_8);
        return fingerprint.ofContent(DOMAIN, bytes, 0, bytes.length);
    }
}
