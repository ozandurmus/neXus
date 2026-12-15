package com.securityexpert.nexus.ui2.service.script;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.script.ScriptCredentialKinds;
import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;

/**
 * The one place that decides whether a script's text carries a user name or a password in clear text (PO 2026-12-15,
 * Mythos M-01). Four pattern kinds, each stored on the script version as a finding (line number and kind, never the
 * matched value; {@code script_version.secret_findings}):
 * <ul>
 *   <li>{@link #KIND_ASSIGNMENT}: an assignment or key whose name ends in password, passwd, pwd, secret, token, user,
 *       username (or user_name / user-name) given a literal value ({@code name=value}, {@code name: "value"},
 *       {@code "name": "value"});</li>
 *   <li>{@link #KIND_FLAG}: a long option of that name with a literal value ({@code --password value},
 *       {@code --user=name}), a {@code -u user:password} pair, and a glued {@code -pPASSWORD} on a database client;</li>
 *   <li>{@link #KIND_SSHPASS}: {@code sshpass -p <password>};</li>
 *   <li>{@link #KIND_URL_USERINFO}: a URL with {@code user:password@} in front of the host.</li>
 * </ul>
 * A value that is a reference rather than a literal is not a match: anything with a {@code $} (a shell, PowerShell or
 * template variable or command substitution), a {@code %VAR%}, a placeholder in angle or curly brackets, a call or an
 * index ({@code getpass()}, {@code os.environ[...]}), an empty value, and the words none, null, nil, true, false,
 * undefined, string, str, int, and the placeholder words {@link ScriptSecretScanner} already treats as safe (redacted,
 * example, test, changeme, ...). The pattern list is advisory (a warning, never a refusal): it favours the shapes a
 * person types, not every way a secret can be spelled.
 *
 * <p>Every pattern is linear in the line length (no leading wildcard, no nested quantifier), so a 10 MiB line cannot
 * stall a save.</p>
 */
public final class ScriptCredentialPatterns {

    public static final String KIND_ASSIGNMENT = ScriptCredentialKinds.ASSIGNMENT;
    public static final String KIND_FLAG = ScriptCredentialKinds.FLAG;
    public static final String KIND_SSHPASS = ScriptCredentialKinds.SSHPASS;
    public static final String KIND_URL_USERINFO = ScriptCredentialKinds.URL_USERINFO;

    /** The closed list of kinds this class produces, in the order they are reported. */
    public static final List<String> KINDS = ScriptCredentialKinds.ALL;

    /** The warning the editor and the script's warning list show (PO wording 2026-12-15). */
    public static final String WARNING = ScriptCredentialKinds.WARNING;

    private static final String NAME_WORDS = "password|passwd|pwd|secret|token|user[_-]?name|user";

    /**
     * A literal value: double quoted, single quoted or bare. A double-quoted or bare value holds no {@code $} and no
     * backtick; a bare value starts with no bracket, percent or dash, and is not followed by a call or an index
     * (possessive, so it can never backtrack to a shorter value that happens to pass).
     */
    private static final String VALUE = "(?:\"([^\"$`]+)\"|'([^']+)'|([^\\s\"'$`;|&)(<>{}\\[\\]%-][^\\s\"'$`;|&)(<>{}\\[\\]]*+)(?![(\\[]))";

    private static final Pattern ASSIGNMENT = Pattern.compile(
            "(?i)(?:" + NAME_WORDS + ")[\"']?\\s*(?:=>|[:=](?![=~]))\\s*" + VALUE);

    private static final Pattern LONG_FLAG = Pattern.compile(
            "(?i)(?<![\\w-])--(?:password|passwd|pwd|pass|secret|token|username|user)(?:=|\\s+)" + VALUE);

    /** curl style {@code -u user:password}. */
    private static final Pattern USER_PASSWORD_FLAG = Pattern.compile(
            "(?<![\\w-])-u\\s+(?!\\d+:\\d+(?!\\w))(?:\"[^\":$`]+:[^\"$`]+\"|'[^':]+:[^']+'|[^\\s:\"'$`]+:[^\\s\"'$`]+)");

    /** A database client's glued {@code -pPASSWORD} (a bare {@code -p} would also match ports and compiler flags). */
    private static final Pattern DB_GLUED_PASSWORD = Pattern.compile(
            "(?i)\\b(?:mysql|mysqldump|mysqladmin|mariadb)\\b[^\\n]*?\\s-p[^\\s\"'$`;|&<>-][^\\s\"'$`;|&<>]*");

    private static final Pattern SSHPASS = Pattern.compile(
            "(?i)\\bsshpass\\s+(?:-v\\s+)*-p\\s*" + VALUE);

    private static final Pattern URL_USERINFO = Pattern.compile(
            "(?i)\\b[a-z][a-z0-9+.-]*://[^\\s/:@\"'$`<>{}]+:[^\\s/@\"'$`<>{}]+@");

    private static final Pattern ATTRIBUTE_ACCESS = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+");

    /**
     * Words that stand for "no value" or "a placeholder". The second line is the safe-literal list of
     * {@link ScriptSecretScanner} (the repository privacy gate's {@code _SAFE_LITERAL_VALUES}), so a line that scanner
     * already treats as not a secret ({@code password = "redacted"}) is not reported here either.
     */
    private static final Set<String> NOT_A_LITERAL = Set.of("none", "null", "nil", "true", "false", "undefined", "string",
            "str", "int",
            "redacted", "[redacted]", "[auth_secret:redacted]", "synthetic-secret", "synthetic-password", "example", "test",
            "changeme");

    private ScriptCredentialPatterns() {
    }

    /** The pattern kinds that match one line; empty when none. Never the matched text. */
    public static Set<String> kindsOnLine(String line) {
        Set<String> kinds = new LinkedHashSet<>();
        if (line == null || line.isEmpty()) {
            return kinds;
        }
        if (hasLiteral(ASSIGNMENT, line)) {
            kinds.add(KIND_ASSIGNMENT);
        }
        if (hasLiteral(LONG_FLAG, line) || USER_PASSWORD_FLAG.matcher(line).find()
                || DB_GLUED_PASSWORD.matcher(line).find()) {
            kinds.add(KIND_FLAG);
        }
        if (hasLiteral(SSHPASS, line)) {
            kinds.add(KIND_SSHPASS);
        }
        if (URL_USERINFO.matcher(line).find()) {
            kinds.add(KIND_URL_USERINFO);
        }
        return kinds;
    }

    /** The findings (line number and kind) of a whole text, in line order. */
    public static List<ScriptSecretFinding> scanLines(String[] lines) {
        List<ScriptSecretFinding> out = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            for (String kind : kindsOnLine(lines[i])) {
                out.add(new ScriptSecretFinding(i + 1, kind));
            }
        }
        return out;
    }

    /** True when any finding is one of this class's kinds (an older finding class does not count). */
    public static boolean containsCredentials(List<ScriptSecretFinding> findings) {
        return findings != null && findings.stream().anyMatch(f -> KINDS.contains(f.patternClass()));
    }

    /** The kinds present among the findings, in {@link #KINDS} order. */
    public static List<String> kindsOf(List<ScriptSecretFinding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        Set<String> present = new LinkedHashSet<>();
        for (ScriptSecretFinding f : findings) {
            present.add(f.patternClass());
        }
        return KINDS.stream().filter(present::contains).toList();
    }

    /** Groups 1 and 2 of a {@code VALUE} pattern are the quoted forms, group 3 the bare word. */
    private static boolean hasLiteral(Pattern pattern, String line) {
        Matcher m = pattern.matcher(line);
        while (m.find()) {
            for (int group = 1; group <= m.groupCount(); group++) {
                String value = m.group(group);
                if (value != null && isLiteral(value, group == 3)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isLiteral(String value, boolean bare) {
        String stripped = value.strip();
        if (stripped.isEmpty() || stripped.startsWith("[") || NOT_A_LITERAL.contains(stripped.toLowerCase(Locale.ROOT))) {
            return false;
        }
        // A bare dotted identifier (args.password, config.token) is an attribute access in code, not a typed secret.
        return !(bare && ATTRIBUTE_ACCESS.matcher(stripped).matches());
    }
}
