package com.securityexpert.nexus.ui2.worker.scriptrunner;

import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.platform.ScriptCredentialAliases;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Seeded hostile-value oracle for the execution pod builder {@link ScriptRunPodSpec}
 * ({@code docs/design/SCRIPT_EXECUTION_CONTRACT.md} FROZEN, Amendment 2026-11-18 (b) items 2 and 3, and the PO decision of
 * 2026-11-18: secrets in a script are a warning, never a refusal). The existing point tests
 * ({@code ScriptRunnerContractPinsTest}, {@code ScriptRunBrokerTest#credentialsEnvIsShellQuotedAndCredentialsJsonEscaped})
 * choose a few values; this class generates the hostile ones. Fixed seeds, no wall clock; every failure prints the seed
 * and the offending input. A secret-shaped value is built at run time by the generator and is only ever printed as its
 * length plus first character (the repository is scanned for secrets).
 *
 * <p>The seven checks (the method name starts with the check number): (1) object names are valid DNS-1123 labels or
 * fail with the documented {@link IllegalArgumentException}, and the epoch suffix survives truncation; (2) a credentials
 * file sourced by {@code bash} (the way the launcher sources it) round-trips every value byte for byte, defines no
 * other variable and executes nothing, and {@link ScriptCredentialAliases} always yields a valid variable name with
 * unique, ordered aliases and one warning per collision; (3) the JSON files parse back to exactly the input and the
 * secret never leaves the seed Secret; (4) the seed Secrets chunk the body exactly; (5) the Job tree is hardened for
 * every generated bundle; (6) the real launcher text tags every line and keeps the exit code; (7) the generators are
 * non-vacuous (floors).</p>
 *
 * <p>Observations (printed, not defects, each is a PO question listed in the lane report):</p>
 * <ul>
 *   <li>a negative lease epoch is clamped to 0, so epochs -1 and 0 give the same name;</li>
 *   <li>two different non-UUID job ids can give one name (every character outside {@code [a-z0-9-]} becomes a dash,
 *       a long id is cut, an id that is only dashes collapses to the bare prefix); UUID job ids cannot;</li>
 *   <li>an alias has no length bound;</li>
 *   <li>a lone UTF-16 surrogate in a credential is written by {@code String.getBytes(UTF_8)} as {@code ?} into both
 *       credential files (see {@link #observedLoneSurrogateBecomesQuestionMark()}); the service cannot produce one from
 *       stored text.</li>
 * </ul>
 *
 * <p>Check 6 runs the launcher with GNU {@code sed} forms ({@code sed -u}, {@code $a\}); on a host without GNU sed (a
 * stock macOS) it is skipped by an assumption and the plan floors still run.</p>
 */
class ScriptRunPodSpecHostileValueOracleTest {

    private static final int[] SEEDS = {0x5eed0a11, 20261129};
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String IMAGE = "registry.example.test/nexus/ui2-script-run:test";
    private static final String SERVICE_URL = "http://ui2-service.example.test:8080";
    private static final Pattern DNS_LABEL = Pattern.compile("[a-z0-9]([-a-z0-9]*[a-z0-9])?");
    private static final Pattern LABEL_VALUE = Pattern.compile("(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?");
    private static final Pattern SECRET_KEY = Pattern.compile("[-._a-zA-Z0-9]+");
    private static final Pattern ALIAS = Pattern.compile("[A-Z0-9_]+");
    private static final Pattern UUID_SHAPE =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final long MIB = 1024L * 1024L;
    private static final long[] EPOCHS = {0L, 1L, 2L, 99L, Integer.MAX_VALUE, Long.MAX_VALUE, 1_000_003L};
    private static final List<String> KINDS =
            List.of("sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "ps1", "bin", ".SH", " Bash ", "PS1", ".bin");
    private static final String ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    // ------------------------------------------------------------------------------------------------------------
    // Seeded generator (mulberry32) and failure-message helpers.
    // ------------------------------------------------------------------------------------------------------------

    private static final class Mulberry32 {
        private int state;

        Mulberry32(int seed) {
            this.state = seed;
        }

        int next() {
            state += 0x6D2B79F5;
            int t = state;
            t = (t ^ (t >>> 15)) * (t | 1);
            t ^= t + (t ^ (t >>> 7)) * (t | 61);
            return t ^ (t >>> 14);
        }

        long nextU32() {
            return next() & 0xffffffffL;
        }

        int below(int bound) {
            return (int) ((nextU32() * bound) >>> 32);
        }

        boolean percent(int p) {
            return below(100) < p;
        }

        <T> T pick(List<T> values) {
            return values.get(below(values.size()));
        }

        String alnum(int length) {
            StringBuilder sb = new StringBuilder(length);
            for (int i = 0; i < length; i++) {
                sb.append(ALNUM.charAt(below(ALNUM.length())));
            }
            return sb.toString();
        }

        String hex(int length) {
            StringBuilder sb = new StringBuilder(length);
            for (int i = 0; i < length; i++) {
                sb.append("0123456789abcdef".charAt(below(16)));
            }
            return sb.toString();
        }
    }

    private static String seedTag(int seed) {
        return "seed=0x" + Integer.toHexString(seed);
    }

    /** A secret-shaped value is never printed: length plus first code point only. */
    private static String mask(String value) {
        if (value == null) {
            return "null";
        }
        return "len=" + value.length() + (value.isEmpty() ? "" : " first=U+" + String.format("%04X", value.codePointAt(0)));
    }

    private static String mask(byte[] value) {
        if (value == null) {
            return "null";
        }
        return "len=" + value.length + (value.length == 0 ? "" : " first=0x" + String.format("%02x", value[0] & 0xff));
    }

    /** A non-secret input (job id, display name) printed escaped and capped. */
    private static String show(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        int shown = 0;
        for (int i = 0; i < value.length() && shown < 90; i++, shown++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        if (value.length() > 90) {
            sb.append("...(len=").append(value.length()).append(')');
        }
        return sb.append('"').toString();
    }

    private static void observation(String text) {
        System.out.println("OBSERVATION: " + text);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Generators.
    // ------------------------------------------------------------------------------------------------------------

    private static final String[] ID_PIECES = {"a", "b", "7", "0", "Z", "Q", "-", "-", "--", "...", ".", "_", "é", "ß", "İ",
        "日", "😀", " ", "/", "__", "e1", "-e1", "-s1", "script-run-", "\t", "\u0000"};

    private static String uuid(Mulberry32 r) {
        return r.hex(8) + "-" + r.hex(4) + "-" + r.hex(4) + "-" + r.hex(4) + "-" + r.hex(12);
    }

    /** Job ids: UUID shapes, upper case, very long, dots, underscores, unicode, empty segments, a trailing dash. */
    private static String jobId(Mulberry32 r) {
        switch (r.below(14)) {
            case 0, 1, 2, 3:
                return uuid(r);
            case 4:
                return uuid(r).toUpperCase(Locale.ROOT);
            case 5:
                return uuid(r) + "-";
            case 6: {
                StringBuilder sb = new StringBuilder(uuid(r));
                int more = 1 + r.below(4);
                for (int i = 0; i < more; i++) {
                    sb.append('-').append(uuid(r));
                }
                return sb.toString();
            }
            case 7:
                return "a".repeat(r.below(130));
            case 8, 9, 10: {
                StringBuilder sb = new StringBuilder();
                int n = 1 + r.below(40);
                for (int i = 0; i < n; i++) {
                    sb.append(ID_PIECES[r.below(ID_PIECES.length)]);
                }
                return sb.toString();
            }
            case 11:
                return uuid(r).replace('-', r.percent(50) ? '.' : '_');
            case 12:
                return r.pick(List.of("", "-", "---", ".", "..", "a--b", "-a", "a-", "_", " "));
            default: {
                // lengths around the truncation point, with a dash at a random position
                int len = 30 + r.below(31);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < len; i++) {
                    sb.append(r.percent(20) ? '-' : "abcdef0123456789".charAt(r.below(16)));
                }
                return sb.toString();
            }
        }
    }

    private static List<String> jobIds(Mulberry32 r, int n) {
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            ids.add(jobId(r));
        }
        return ids;
    }

    /** True when the sanitised {@code script-run-<id>} is longer than what is left of 55 characters after the epoch suffix. */
    private static boolean needsTruncation(String jobId, long epoch) {
        int suffix = 2 + Long.toString(Math.max(0L, epoch)).length();
        int sanitized = jobId.toLowerCase(Locale.ROOT).codePointCount(0, jobId.toLowerCase(Locale.ROOT).length());
        return 11 + sanitized > 55 - suffix;
    }

    private static final List<String> VALUE_TOKENS = List.of("'", "\"", "\\", "$", "`", "$(", ";", " ", "\t", "\n", "\r", "#",
            "!", "é", "日本", "😀", "-", "--x", "$HOME", "${IFS}", "$'a'", "\\'", "''", "*", "?", "~", "&", "|",
            "<", ">", "(", ")", "{", "}", "[", "]", " ", " ", "\u0001", "\u007f", "%s", "\\n", "=", "\r\n");

    /** A hostile credential value; the canary commands plant the marker path so an execution is detectable. */
    private static String hostileValue(Mulberry32 r, String marker, int maxTokens) {
        if (r.percent(4)) {
            return "";
        }
        if (r.percent(3)) {
            StringBuilder sb = new StringBuilder();
            while (sb.length() < 5000) {
                sb.append(r.percent(40) ? r.pick(VALUE_TOKENS) : r.alnum(1 + r.below(12)));
            }
            return sb.toString();
        }
        StringBuilder sb = new StringBuilder();
        int n = 1 + r.below(maxTokens);
        for (int i = 0; i < n; i++) {
            switch (r.below(8)) {
                case 0 -> sb.append("$(touch '").append(marker).append("')");
                case 1 -> sb.append('`').append("touch ").append(marker).append('`');
                case 2 -> sb.append("'; touch ").append(marker).append("; '");
                case 3 -> sb.append("\"; touch ").append(marker).append("; \"");
                case 4, 5 -> sb.append(r.alnum(1 + r.below(10)));
                default -> sb.append(r.pick(VALUE_TOKENS));
            }
        }
        return sb.toString();
    }

    private static List<String> fixedValues(String marker) {
        return List.of("", "'", "\"", "\\", "$", "`", "$(touch '" + marker + "')", "`touch " + marker + "`", ";", " ", "\t", "\n",
                "\r", "\r\n", "#", "!", "é", "日本語", "😀", "-lead", "--option", "'; touch " + marker + "; '",
                "\"; touch " + marker + "; \"", "a\nb", "trailing\\", "\\'", "x'y'z", "${IFS}", "$HOME", "$'\\n'", " ",
                "\u0001\u001f", "\u007f", "ab'".repeat(1700), "$(" + "x".repeat(4998));
    }

    private record Cred(String refId, String displayName, String username, String secret) {
    }

    private static String displayName(Mulberry32 r) {
        switch (r.below(10)) {
            case 0:
                return "";
            case 1:
                return " \t\n ";
            case 2:
                return r.pick(List.of("vault", "Vault", "VAULT", "vault-", "-vault", "vault 2", "vault_2", "a.b", "a b", "ab"));
            case 3:
                return "x".repeat(1 + r.below(30)) + "'; touch x; '";
            case 4:
                return r.pick(List.of("ß", "ı", "İ", "ǰ", "ǅ", "ſ", "日本語", "😀", "é", "Åland", "ΑΒΓ"));
            case 5:
                return r.pick(List.of("1", "007", "9vault", "0-a", "42 answer"));
            case 6:
                return "$(x)`y`;|&<>\"'\\!#";
            default: {
                StringBuilder sb = new StringBuilder();
                int n = 1 + r.below(12);
                for (int i = 0; i < n; i++) {
                    sb.append(r.pick(List.of("a", "B", "7", "-", " ", "é", "_", ".", " ", "'", "\n", "\t", "名", "ǅ", "ß",
                            "ı", "İ", "\u0000", "😀", "z", "Q9")));
                }
                return sb.toString();
            }
        }
    }

    private static List<Cred> credentials(Mulberry32 r, int n, String marker) {
        List<Cred> out = new ArrayList<>();
        List<String> fixed = fixedValues(marker);
        for (int i = 0; i < n; i++) {
            String secret = i < fixed.size() ? fixed.get(i) : hostileValue(r, marker, 9);
            String username = i < fixed.size() ? fixed.get((i + 7) % fixed.size()) : hostileValue(r, marker, 4);
            if (username.length() > 600) {
                username = username.substring(0, 600);
            }
            out.add(new Cred("ref-" + i + "-" + r.alnum(4), displayName(r), username, secret));
        }
        return out;
    }

    private static final List<String> JSON_PIECES = new ArrayList<>();

    static {
        for (int c = 0; c < 0x20; c++) {
            JSON_PIECES.add(String.valueOf((char) c));
        }
        JSON_PIECES.addAll(List.of("\u007f", "\u0085", " ", " ", "﻿", "\"", "\\", "/", "</script>", "\\u0041", "\\n",
                "'", "$(x)", "é", "日本", "😀", "\\\"", "{", "}", "[", "]", ":", ",", "null"));
    }

    private static String jsonHostile(Mulberry32 r) {
        StringBuilder sb = new StringBuilder();
        int n = r.below(10);
        for (int i = 0; i < n; i++) {
            sb.append(r.percent(30) ? r.alnum(1 + r.below(6)) : r.pick(JSON_PIECES));
        }
        return sb.toString();
    }

    private static ScriptRunnerServiceClient.RunBundle bundle(String jobId, String scriptId, String kind, int timeout,
            byte[] body, List<ScriptRunnerServiceClient.Credential> credentials, String cookie, String csrf) {
        return new ScriptRunnerServiceClient.RunBundle(jobId, scriptId, 3, kind, timeout, List.of(), body, credentials, cookie,
                csrf, List.of());
    }

    private static String validJobName(String jobId) {
        try {
            return ScriptRunPodSpec.jobName(jobId, 1L);
        } catch (IllegalArgumentException e) {
            return "script-run-fallback-e1";
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 1: names.
    // ------------------------------------------------------------------------------------------------------------

    private static void assertValidName(String name, String context) {
        assertNotNull(name, context);
        assertTrue(name.length() <= 63, context + " name longer than 63: len=" + name.length());
        assertTrue(DNS_LABEL.matcher(name).matches(), context + " not a DNS-1123 label: " + show(name));
        assertTrue(name.startsWith(ScriptRunKubernetes.PREFIX), context + " lost the script-run prefix: " + show(name));
    }

    @Test
    void check1NamesAreValidDeterministicAndKeepTheEpochSuffix() {
        int jobNameCases = 0;
        int secretNameCases = 0;
        int truncated = 0;
        int refused = 0;
        int secretRefused = 0;
        int negativeEqualsZero = 0;
        Map<String, Set<String>> idsByName = new HashMap<>();
        Set<String> uuidNamesSeen = new HashSet<>();
        int uuidIds = 0;
        List<String> validNames = new ArrayList<>();
        List<String> refusedExamples = new ArrayList<>();
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            List<String> ids = jobIds(r, 1000);
            for (String id : ids) {
                String ctx = seedTag(seed) + " jobId=" + show(id);
                Map<Long, String> names = new LinkedHashMap<>();
                for (long epoch : EPOCHS) {
                    String name;
                    try {
                        name = ScriptRunPodSpec.jobName(id, epoch);
                    } catch (IllegalArgumentException e) {
                        refused++;
                        assertTrue(e.getMessage().startsWith("refused:"), ctx + " undocumented message: " + e.getMessage());
                        if (refusedExamples.size() < 6) {
                            refusedExamples.add("jobId=" + show(id) + " epoch=" + epoch);
                        }
                        continue;
                    }
                    jobNameCases++;
                    String c2 = ctx + " epoch=" + epoch;
                    assertValidName(name, c2);
                    assertTrue(name.endsWith("-e" + epoch), c2 + " epoch suffix cut off: " + show(name));
                    assertEquals(name, ScriptRunPodSpec.jobName(id, epoch), c2 + " not deterministic");
                    if (needsTruncation(id, epoch)) {
                        truncated++;
                    }
                    names.put(epoch, name);
                    if (epoch == 1L) {
                        idsByName.computeIfAbsent(name, k -> new LinkedHashSet<>()).add(id);
                        assertEquals(name, ScriptRunPodSpec.jobName(id), c2 + " one-argument form differs from epoch 1");
                        if (names.size() > 0 && validNames.size() < 120) {
                            validNames.add(name);
                        }
                    }
                }
                assertEquals(names.size(), new HashSet<>(names.values()).size(),
                        ctx + " two different epochs gave one name: " + names);
                // negative epoch: clamped to 0 (observation), still a valid name
                try {
                    String negative = ScriptRunPodSpec.jobName(id, -1L);
                    assertValidName(negative, ctx + " epoch=-1");
                    jobNameCases++;
                    if (negative.equals(names.get(0L))) {
                        negativeEqualsZero++;
                    }
                } catch (IllegalArgumentException e) {
                    refused++;
                }
                if (UUID_SHAPE.matcher(id).matches()) {
                    uuidIds++;
                    for (long epoch : EPOCHS) {
                        String name = names.get(epoch);
                        if (name != null) {
                            assertTrue(uuidNamesSeen.add(epoch + "|" + name),
                                    ctx + " UUID job id collided at epoch " + epoch + ": " + name);
                        }
                    }
                }
            }
        }
        for (String jobName : validNames) {
            Set<String> secretNames = new HashSet<>();
            for (int i = 0; i <= 200; i++) {
                String ctx = "jobName=" + show(jobName) + " index=" + i;
                String secretName;
                try {
                    secretName = ScriptRunPodSpec.secretName(jobName, i);
                } catch (IllegalArgumentException e) {
                    secretRefused++;
                    continue;
                }
                secretNameCases++;
                assertValidName(secretName, ctx);
                assertTrue(secretName.startsWith(jobName + "-s"), ctx + " does not extend the job name: " + show(secretName));
                assertTrue(secretName.endsWith("-s" + i), ctx + " index suffix cut off: " + show(secretName));
                assertEquals(secretName, ScriptRunPodSpec.secretName(jobName, i), ctx + " not deterministic");
                assertTrue(secretNames.add(secretName), ctx + " two indexes gave one Secret name");
                assertFalse(validNames.contains(secretName), ctx + " a Secret name equals a Job name");
            }
        }
        // pins (OBSERVED, see the class comment): an id whose sanitised form starts with a dash is refused, because the name
        // pattern needs a letter or digit right after the prefix; an empty or all-dash id collapses to the bare prefix
        for (String leading : List.of("-a", ".a", "_a", " a", "éa")) {
            try {
                ScriptRunPodSpec.jobName(leading, 1L);
                fail("job id " + show(leading) + " was not refused");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().startsWith("refused:"), show(leading));
            }
        }
        assertEquals("script-run-a-e1", ScriptRunPodSpec.jobName("a-", 1L));
        assertEquals("script-run-e1", ScriptRunPodSpec.jobName("", 1L));
        assertEquals("script-run-e1", ScriptRunPodSpec.jobName("---", 1L));
        long collidingNames = idsByName.values().stream().filter(s -> s.size() > 1).count();
        assertTrue(jobNameCases >= 12000, "jobName cases: " + jobNameCases);
        assertTrue(secretNameCases >= 10000, "secretName cases: " + secretNameCases);
        assertTrue(truncated >= 500, "job ids that needed truncation: " + truncated);
        assertTrue(uuidIds >= 500, "UUID job ids: " + uuidIds);
        observation("job names: " + jobNameCases + " cases, " + refused + " refused with the documented exception, " + truncated
                + " needed truncation; Secret names: " + secretNameCases + " cases, " + secretRefused + " refused");
        observation("refused examples: " + refusedExamples);
        observation("negative lease epoch -1 gives the epoch-0 name in " + negativeEqualsZero + " of the generated ids (clamped by"
                + " Math.max(0, epoch))");
        observation(collidingNames + " job names at epoch 1 are shared by two different non-UUID job ids (characters outside"
                + " [a-z0-9-] become dashes, long ids are cut, an all-dash id collapses to the prefix); UUID job ids: none");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 2: aliases and the credentials file sourced by bash.
    // ------------------------------------------------------------------------------------------------------------

    /** The alias rule written again from the javadoc: runs of [A-Z0-9] of the upper-cased stripped name joined by an underscore. */
    private static String modelAlias(String raw) {
        if (raw == null || raw.isBlank()) {
            return "DEFAULT";
        }
        String upper = raw.strip().toUpperCase(Locale.ROOT);
        List<String> runs = new ArrayList<>();
        StringBuilder run = new StringBuilder();
        for (int i = 0; i < upper.length(); i++) {
            char c = upper.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                run.append(c);
            } else if (run.length() > 0) {
                runs.add(run.toString());
                run.setLength(0);
            }
        }
        if (run.length() > 0) {
            runs.add(run.toString());
        }
        if (runs.isEmpty()) {
            return "DEFAULT";
        }
        String joined = String.join("_", runs);
        return Character.isDigit(joined.charAt(0)) ? "CRED_" + joined : joined;
    }

    @Test
    void check2AliasesAreAlwaysValidVariableNamesAndAssignedUniquelyInDeclarationOrder() {
        int aliasCases = 0;
        int assignCases = 0;
        int collisions = 0;
        int digitLead = 0;
        int blank = 0;
        int longest = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int i = 0; i < 1000; i++) {
                String name = i == 0 ? null : i == 1 ? "x".repeat(5000) : displayName(r);
                String ctx = seedTag(seed) + " displayName=" + show(name);
                String alias = ScriptCredentialAliases.toEnvAlias(name);
                aliasCases++;
                assertTrue(ALIAS.matcher(alias).matches(), ctx + " alias is not [A-Z0-9_]+: " + show(alias));
                assertFalse(Character.isDigit(alias.charAt(0)), ctx + " alias starts with a digit: " + show(alias));
                assertEquals(modelAlias(name), alias, ctx + " alias differs from the rule in the class comment");
                assertEquals(alias, ScriptCredentialAliases.toEnvAlias(name), ctx + " not deterministic");
                if (name == null || name.isBlank()) {
                    assertEquals("DEFAULT", alias, ctx);
                    blank++;
                }
                if (firstAlnumIsDigit(name)) {
                    digitLead++;
                    assertTrue(alias.startsWith("CRED_"), ctx + " leading digit not prefixed");
                }
                longest = Math.max(longest, alias.length());
            }
            for (int round = 0; round < 60; round++) {
                int n = 1 + r.below(14);
                List<ScriptCredentialAliases.DeclaredRef> refs = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    String display = r.percent(60)
                            ? r.pick(List.of("vault", "Vault", "VAULT", "vault_2", "vault 2", "a", "A", "a-", "a_2", "A 2", "1", "", " "))
                            : displayName(r);
                    refs.add(new ScriptCredentialAliases.DeclaredRef("ref-" + i, display));
                }
                String ctx = seedTag(seed) + " round=" + round + " refs=" + refs.stream()
                        .map(x -> show(x.displayName())).toList();
                ScriptCredentialAliases.Assignment assignment = ScriptCredentialAliases.assign(refs);
                assignCases++;
                assertEquals(n, assignment.aliasByRef().size(), ctx + " a reference was dropped");
                assertEquals(refs.stream().map(ScriptCredentialAliases.DeclaredRef::refId).toList(),
                        new ArrayList<>(assignment.aliasByRef().keySet()), ctx + " not in declaration order");
                Set<String> taken = new HashSet<>();
                int expectedWarnings = 0;
                for (ScriptCredentialAliases.DeclaredRef ref : refs) {
                    String base = modelAlias(ref.displayName().isBlank() ? ref.refId() : ref.displayName());
                    String expected = base;
                    int k = 2;
                    while (taken.contains(expected)) {
                        expected = base + "_" + k++;
                    }
                    taken.add(expected);
                    if (!expected.equals(base)) {
                        expectedWarnings++;
                    }
                    assertEquals(expected, assignment.aliasByRef().get(ref.refId()), ctx + " ref=" + ref.refId());
                    assertTrue(ALIAS.matcher(expected).matches(), ctx);
                }
                assertEquals(n, new HashSet<>(assignment.aliasByRef().values()).size(), ctx + " aliases not unique");
                assertEquals(expectedWarnings, assignment.warnings().size(), ctx + " one warning per collision");
                collisions += expectedWarnings;
                for (String warning : assignment.warnings()) {
                    assertTrue(warning.contains("NEXUS_CRED_"), ctx + " warning does not name the variable");
                }
            }
        }
        assertTrue(aliasCases >= 2000, "alias cases: " + aliasCases);
        assertTrue(collisions >= 100, "collisions: " + collisions);
        assertTrue(digitLead >= 20, "leading digit cases: " + digitLead);
        assertTrue(blank >= 100, "blank cases: " + blank);
        observation("alias length has no bound: the longest generated alias has " + longest + " characters (a 5000 character display"
                + " name gives a 5000 character variable name)");
    }

    private static boolean firstAlnumIsDigit(String name) {
        if (name == null) {
            return false;
        }
        String upper = name.strip().toUpperCase(Locale.ROOT);
        for (int i = 0; i < upper.length(); i++) {
            char c = upper.charAt(i);
            if (c >= '0' && c <= '9') {
                return true;
            }
            if (c >= 'A' && c <= 'Z') {
                return false;
            }
        }
        return false;
    }

    private static final class EnvResult {
        final Map<String, byte[]> vars = new LinkedHashMap<>();
        String stderr = "";
        int exit;
    }

    private static boolean bashAvailable() {
        try {
            Process p = new ProcessBuilder("bash", "-c", "env -0").redirectErrorStream(true).start();
            byte[] out = p.getInputStream().readAllBytes();
            return p.waitFor(20, TimeUnit.SECONDS) && p.exitValue() == 0 && out.length > 0;
        } catch (IOException | InterruptedException e) {
            return false;
        }
    }

    private static Map<String, byte[]> parseEnvZ(byte[] raw) {
        Map<String, byte[]> vars = new LinkedHashMap<>();
        int start = 0;
        for (int i = 0; i <= raw.length; i++) {
            if (i == raw.length || raw[i] == 0) {
                if (i > start) {
                    int eq = start;
                    while (eq < i && raw[eq] != '=') {
                        eq++;
                    }
                    String name = new String(raw, start, eq - start, StandardCharsets.ISO_8859_1);
                    vars.put(name, eq < i ? Arrays.copyOfRange(raw, eq + 1, i) : new byte[0]);
                }
                start = i + 1;
            }
        }
        return vars;
    }

    /** Sources {@code envFile} the way the launcher does and returns the exported environment (NUL separated). */
    private static EnvResult sourceWithBash(Path workDir, Path envFile) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("bash", "-c", "set -u; set -a; . \"$1\"; set +a; env -0", "bash",
                envFile.toString());
        pb.directory(workDir.toFile());
        pb.environment().clear();
        pb.environment().put("PATH", "/usr/bin:/bin");
        pb.environment().put("LC_ALL", "C");
        Path err = Files.createTempFile(envFile.getParent(), "stderr", ".txt");
        pb.redirectError(err.toFile());
        Process p = pb.start();
        p.getOutputStream().close();
        byte[] out = p.getInputStream().readAllBytes();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "bash did not finish");
        EnvResult res = new EnvResult();
        res.exit = p.exitValue();
        res.vars.putAll(parseEnvZ(out));
        res.stderr = Files.readString(err, StandardCharsets.UTF_8);
        Files.delete(err);
        return res;
    }

    /** One count per special class of a hostile credential value (the floors and the report). */
    private static Map<String, Integer> valueClasses(List<Cred> creds) {
        Map<String, Integer> counts = new TreeMap<>();
        for (Cred c : creds) {
            for (String v : List.of(c.username(), c.secret())) {
                tally(counts, "single-quote", v.indexOf('\'') >= 0);
                tally(counts, "double-quote", v.indexOf('"') >= 0);
                tally(counts, "backslash", v.indexOf('\\') >= 0);
                tally(counts, "dollar", v.indexOf('$') >= 0);
                tally(counts, "backtick", v.indexOf('`') >= 0);
                tally(counts, "command-substitution", v.contains("$("));
                tally(counts, "semicolon", v.indexOf(';') >= 0);
                tally(counts, "space", v.indexOf(' ') >= 0);
                tally(counts, "tab", v.indexOf('\t') >= 0);
                tally(counts, "newline", v.indexOf('\n') >= 0);
                tally(counts, "carriage-return", v.indexOf('\r') >= 0);
                tally(counts, "hash", v.indexOf('#') >= 0);
                tally(counts, "bang", v.indexOf('!') >= 0);
                tally(counts, "non-ascii", v.chars().anyMatch(ch -> ch > 0x7f));
                tally(counts, "leading-dash", v.startsWith("-"));
                tally(counts, "empty", v.isEmpty());
                tally(counts, "length>=5000", v.length() >= 5000);
            }
        }
        return counts;
    }

    private static void tally(Map<String, Integer> counts, String key, boolean hit) {
        counts.merge(key, hit ? 1 : 0, Integer::sum);
    }

    @Test
    void check2CredentialsFileSourcedByBashRoundTripsEveryValueAndExecutesNothing(@TempDir Path tmp) throws Exception {
        Assumptions.assumeTrue(bashAvailable(), "no bash with env -0 on this host");
        // every run starts in the same (empty) directory, so PWD is the same in the baseline and in every run
        Path work = Files.createDirectory(tmp.resolve("work"));
        Path runs0 = Files.createDirectory(tmp.resolve("files"));
        Path emptyEnv = runs0.resolve("empty.env");
        Files.writeString(emptyEnv, "");
        EnvResult baseline = sourceWithBash(work, emptyEnv);
        assertEquals(0, baseline.exit);
        assertEquals("", baseline.stderr);
        int checked = 0;
        int variables = 0;
        int runs = 0;
        List<Cred> all = new ArrayList<>();
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            Path marker = tmp.resolve("canary-marker-" + Integer.toHexString(seed));
            List<Cred> creds = credentials(r, 250, marker.toString());
            all.addAll(creds);
            for (int from = 0; from < creds.size(); from += 10) {
                List<Cred> batch = creds.subList(from, Math.min(creds.size(), from + 10));
                List<ScriptCredentialAliases.DeclaredRef> refs = new ArrayList<>();
                for (Cred c : batch) {
                    refs.add(new ScriptCredentialAliases.DeclaredRef(c.refId(), c.displayName()));
                }
                Map<String, String> aliases = ScriptCredentialAliases.assign(refs).aliasByRef();
                List<ScriptRunnerServiceClient.Credential> creds2 = new ArrayList<>();
                Map<String, String> expected = new LinkedHashMap<>();
                Map<String, byte[]> expectedBytes = new LinkedHashMap<>();
                for (Cred c : batch) {
                    String alias = aliases.get(c.refId());
                    creds2.add(new ScriptRunnerServiceClient.Credential(c.refId(), alias, c.username(), c.secret()));
                    expectedBytes.put("NEXUS_CRED_" + alias + "_USERNAME", c.username().getBytes(StandardCharsets.UTF_8));
                    expectedBytes.put("NEXUS_CRED_" + alias + "_SECRET", c.secret().getBytes(StandardCharsets.UTF_8));
                    expected.put("NEXUS_CRED_" + alias + "_USERNAME", mask(c.username()));
                    expected.put("NEXUS_CRED_" + alias + "_SECRET", mask(c.secret()));
                }
                assertEquals(batch.size() * 2, expectedBytes.size(), seedTag(seed) + " variable names not unique");
                Path envFile = runs0.resolve("cred-" + Integer.toHexString(seed) + "-" + from + ".env");
                Files.write(envFile, ScriptRunPodSpec.credentialsEnv(creds2).getBytes(StandardCharsets.UTF_8));
                EnvResult res = sourceWithBash(work, envFile);
                runs++;
                String ctx = seedTag(seed) + " batch=" + from;
                assertEquals(0, res.exit, ctx + " bash exit; stderr=" + mask(res.stderr));
                assertEquals("", res.stderr, ctx + " bash wrote to stderr: " + mask(res.stderr));
                assertFalse(Files.exists(marker), ctx + " a canary command planted in a value was executed");
                try (var files = Files.list(work)) {
                    assertEquals(List.of(), files.map(p -> p.getFileName().toString()).sorted().toList(),
                            ctx + " sourcing the file created a file (a planted command ran)");
                }
                for (Map.Entry<String, byte[]> e : expectedBytes.entrySet()) {
                    byte[] got = res.vars.get(e.getKey());
                    assertNotNull(got, ctx + " variable missing: " + e.getKey() + " expected " + expected.get(e.getKey()));
                    assertArrayEquals(e.getValue(), got, ctx + " variable differs: " + e.getKey() + " expected "
                            + expected.get(e.getKey()) + " got " + mask(got));
                    variables++;
                }
                for (Map.Entry<String, byte[]> e : res.vars.entrySet()) {
                    if (expectedBytes.containsKey(e.getKey())) {
                        continue;
                    }
                    byte[] base = baseline.vars.get(e.getKey());
                    assertNotNull(base, ctx + " an unexpected variable appeared: " + e.getKey());
                    assertArrayEquals(base, e.getValue(), ctx + " a baseline variable changed: " + e.getKey());
                }
                for (String name : baseline.vars.keySet()) {
                    assertTrue(res.vars.containsKey(name), ctx + " a baseline variable vanished: " + name);
                }
                checked += batch.size();
            }
        }
        Map<String, Integer> classes = valueClasses(all);
        for (Map.Entry<String, Integer> e : classes.entrySet()) {
            assertTrue(e.getValue() >= 10, "special class " + e.getKey() + " occurs only " + e.getValue() + " times");
        }
        assertTrue(checked >= 500, "credentials sourced: " + checked);
        observation("bash round trip: " + checked + " credentials in " + runs + " sourced files, " + variables
                + " variables compared; special classes " + classes + "; bash is " + System.getProperty("os.name")
                + "'s own (the pod runs the image's bash)");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 3: JSON files and secret confinement.
    // ------------------------------------------------------------------------------------------------------------

    private static String text(JsonNode node, String field, String ctx) {
        JsonNode value = node.get(field);
        assertNotNull(value, ctx + " missing field " + field);
        assertTrue(value.isTextual(), ctx + " field " + field + " is not a string");
        return value.textValue();
    }

    private static Set<String> fieldNames(JsonNode node) {
        Set<String> names = new TreeSet<>();
        for (Iterator<String> it = node.fieldNames(); it.hasNext();) {
            names.add(it.next());
        }
        return names;
    }

    @Test
    void check3JsonFilesParseBackToExactlyTheInput() throws Exception {
        int credentialCases = 0;
        int sessionCases = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int round = 0; round < 150; round++) {
                int n = r.below(7);
                List<ScriptRunnerServiceClient.Credential> creds = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    creds.add(new ScriptRunnerServiceClient.Credential("ref" + i + jsonHostile(r), jsonHostile(r), jsonHostile(r),
                            jsonHostile(r)));
                }
                String ctx = seedTag(seed) + " round=" + round + " refs=" + creds.stream().map(c -> show(c.refId())).toList();
                String json = ScriptRunPodSpec.credentialsJson(creds);
                JsonNode root = JSON.readTree(json);
                assertEquals(Set.of("credentials"), fieldNames(root), ctx + " top-level keys");
                JsonNode map = root.get("credentials");
                assertEquals(n, map.size(), ctx + " credential count");
                for (ScriptRunnerServiceClient.Credential c : creds) {
                    JsonNode entry = map.get(c.refId());
                    assertNotNull(entry, ctx + " credential missing by reference id " + show(c.refId()));
                    assertEquals(Set.of("alias", "id", "secret", "username"), fieldNames(entry), ctx + " entry keys");
                    assertEquals(c.refId(), text(entry, "id", ctx), ctx + " id");
                    assertEquals(c.alias(), text(entry, "alias", ctx), ctx + " alias " + show(c.alias()));
                    assertEquals(c.username(), text(entry, "username", ctx), ctx + " username " + show(c.username()));
                    assertEquals(c.secret(), text(entry, "secret", ctx), ctx + " secret " + mask(c.secret()));
                    credentialCases++;
                }
                String url = "http://h" + jsonHostile(r);
                String cookie = jsonHostile(r);
                String csrf = jsonHostile(r);
                JsonNode session = JSON.readTree(ScriptRunPodSpec.sessionJson(url, cookie, csrf));
                assertEquals(Set.of("base_url", "cookie", "csrf"), fieldNames(session), ctx + " session keys");
                assertEquals(url, text(session, "base_url", ctx), ctx + " base_url " + show(url));
                assertEquals(cookie, text(session, "cookie", ctx), ctx + " cookie " + mask(cookie));
                assertEquals(csrf, text(session, "csrf", ctx), ctx + " csrf " + mask(csrf));
                sessionCases++;
            }
        }
        assertTrue(credentialCases >= 300, "credential cases: " + credentialCases);
        assertTrue(sessionCases >= 300, "session cases: " + sessionCases);
    }

    @Test
    void observedLoneSurrogateBecomesQuestionMark() throws Exception {
        // OBSERVED, not a requirement: a lone UTF-16 surrogate has no UTF-8 form. jsonEscape leaves it as it is, and
        // String.getBytes(UTF_8) in secrets() writes '?' for it, into credentials.json and credentials.env alike. The
        // service cannot hand such text over (it comes from stored UTF-8), so this is a pin and a PO question.
        String lone = "a\uD800b";
        ScriptRunnerServiceClient.Credential credential = new ScriptRunnerServiceClient.Credential("r1", "VAULT", lone, lone);
        ScriptRunnerServiceClient.RunBundle bundle = bundle("0a1b2c3d-0000-4000-8000-000000000001", "script-1", "sh", 60,
                new byte[] {1, 2, 3}, List.of(credential), "cookie-value", "csrf-value");
        Map<String, Object> data = dataOf(ScriptRunPodSpec.secrets("script-run-x-e1", bundle, SERVICE_URL).get(0));
        JsonNode json = JSON.readTree(decode(data, "credentials.json"));
        assertEquals("a?b", json.get("credentials").get("r1").get("secret").textValue());
        String env = new String(decode(data, "credentials.env"), StandardCharsets.UTF_8);
        assertTrue(env.contains("NEXUS_CRED_VAULT_SECRET='a?b'"), "credentials.env lone surrogate: " + mask(env));
    }

    @Test
    void check3ASecretNeverLeavesTheSeedSecret() throws Exception {
        int cases = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int round = 0; round < 40; round++) {
                int n = 1 + r.below(4);
                List<ScriptRunnerServiceClient.Credential> creds = new ArrayList<>();
                List<String> secretValues = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    String secret = "S" + r.alnum(24 + r.below(20));
                    secretValues.add(secret);
                    creds.add(new ScriptRunnerServiceClient.Credential("ref" + i, "ALIAS" + i, "U" + r.alnum(12), secret));
                }
                String cookie = "C" + r.alnum(40);
                String csrf = "T" + r.alnum(32);
                String bodyMarker = "B" + r.alnum(30);
                String jobId = uuid(r);
                String jobName = ScriptRunPodSpec.jobName(jobId, 1L);
                ScriptRunnerServiceClient.RunBundle bundle = bundle(jobId, "script-" + r.alnum(6), r.pick(KINDS), 1 + r.below(86400),
                        bodyMarker.getBytes(StandardCharsets.UTF_8), creds, cookie, csrf);
                List<Map<String, Object>> secrets = ScriptRunPodSpec.secrets(jobName, bundle, SERVICE_URL);
                Map<String, Object> job = ScriptRunPodSpec.job(jobName, bundle, IMAGE, secrets.size());
                Map<String, Object> policy = ScriptRunPodSpec.networkPolicy(jobName, List.of(new ScriptRunPodSpec.ResolvedEgress(
                        "host-a.example.test", 443, List.of("198.51.100.7/32"))));
                List<String> confined = new ArrayList<>(secretValues);
                confined.add(cookie);
                confined.add(csrf);
                for (ScriptRunnerServiceClient.Credential c : creds) {
                    confined.add(c.username());
                }
                String ctx = seedTag(seed) + " round=" + round;
                List<String> outside = new ArrayList<>();
                outside.add(JSON.writeValueAsString(job));
                outside.add(JSON.writeValueAsString(policy));
                for (Map<String, Object> secret : secrets) {
                    outside.add(JSON.writeValueAsString(secret.get("metadata")));
                }
                outside.add(bundle.toString());
                for (ScriptRunnerServiceClient.Credential c : creds) {
                    outside.add(c.toString());
                }
                for (String text : outside) {
                    for (String value : confined) {
                        assertFalse(text.contains(value), ctx + " a secret-shaped value (" + mask(value) + ") appears outside the"
                                + " seed Secret data: " + show(text.substring(0, Math.min(60, text.length()))));
                    }
                    assertFalse(text.contains(bodyMarker), ctx + " the body appears outside the seed Secret data");
                }
                // positive control: the same values are in the seed Secret data (decoded), so the assertion can fail
                String decoded = new String(decode(dataOf(secrets.get(0)), "credentials.env"), StandardCharsets.UTF_8)
                        + new String(decode(dataOf(secrets.get(0)), "credentials.json"), StandardCharsets.UTF_8);
                for (String value : secretValues) {
                    assertTrue(decoded.contains(value), ctx + " control: the secret is missing from the seed Secret");
                }
                cases++;
            }
        }
        assertTrue(cases >= 80, "cases: " + cases);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 4: seed Secrets.
    // ------------------------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static Map<String, Object> dataOf(Map<String, Object> secret) {
        return (Map<String, Object>) secret.get("data");
    }

    private static byte[] decode(Map<String, Object> data, String key) {
        Object value = data.get(key);
        assertNotNull(value, "missing key " + key);
        return Base64.getDecoder().decode((String) value);
    }

    private static List<Integer> bodySizes(Mulberry32 r) {
        int c = ScriptRunPodSpec.BODY_CHUNK_BYTES;
        List<Integer> sizes = new ArrayList<>(List.of(0, 1, c - 1, c, c + 1, 2 * c, 2 * c + 1));
        sizes.add(2 * c - 1);
        for (int i = 0; i < 3; i++) {
            sizes.add(2 + r.below(3 * c));
        }
        return sizes;
    }

    private static byte[] randomBytes(Mulberry32 r, int n) {
        byte[] out = new byte[n];
        int i = 0;
        while (i < n) {
            int v = r.next();
            for (int k = 0; k < 4 && i < n; k++, i++) {
                out[i] = (byte) (v >>> (8 * k));
            }
        }
        return out;
    }

    @Test
    void check4SeedSecretsChunkTheBodyExactly() throws Exception {
        int c = ScriptRunPodSpec.BODY_CHUNK_BYTES;
        int sizesChecked = 0;
        int secretsChecked = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int size : bodySizes(r)) {
                byte[] body = randomBytes(r, size);
                List<ScriptRunnerServiceClient.Credential> creds = new ArrayList<>();
                String marker = "m" + r.alnum(6);
                for (Cred cred : credentials(r, 3, "/nonexistent/" + marker)) {
                    creds.add(new ScriptRunnerServiceClient.Credential(cred.refId(), "A" + r.alnum(5), cred.username(), cred.secret()));
                }
                String jobId = uuid(r);
                String jobName = ScriptRunPodSpec.jobName(jobId, 1L);
                ScriptRunnerServiceClient.RunBundle bundle = bundle(jobId, "script-1", "bin", 30, body, creds,
                        "C" + r.alnum(40), "T" + r.alnum(32));
                String ctx = seedTag(seed) + " bodyBytes=" + size;
                List<Map<String, Object>> secrets = ScriptRunPodSpec.secrets(jobName, bundle, SERVICE_URL);
                int expectedCount = Math.max(1, (int) Math.ceil(size / (double) c));
                assertEquals(expectedCount, secrets.size(), ctx + " Secret count");
                ByteArrayOutputStream joined = new ByteArrayOutputStream();
                Map<String, byte[]> bodyParts = new TreeMap<>();
                for (int i = 0; i < secrets.size(); i++) {
                    Map<String, Object> secret = secrets.get(i);
                    String c2 = ctx + " index=" + i;
                    assertEquals("v1", secret.get("apiVersion"), c2);
                    assertEquals("Secret", secret.get("kind"), c2);
                    assertEquals("Opaque", secret.get("type"), c2);
                    assertEquals(Boolean.TRUE, secret.get("immutable"), c2 + " not immutable");
                    @SuppressWarnings("unchecked")
                    Map<String, Object> meta = (Map<String, Object>) secret.get("metadata");
                    assertEquals(ScriptRunPodSpec.secretName(jobName, i), meta.get("name"), c2 + " name");
                    assertValidName((String) meta.get("name"), c2);
                    assertEquals("ui2", meta.get("namespace"), c2);
                    @SuppressWarnings("unchecked")
                    Map<String, Object> labels = (Map<String, Object>) meta.get("labels");
                    assertEquals(jobName, labels.get(ScriptRunPodSpec.RUN_LABEL), c2 + " labels do not name the job");
                    assertEquals(ScriptRunKubernetes.COMPONENT, labels.get("app.kubernetes.io/component"), c2);
                    for (Object value : labels.values()) {
                        assertTrue(((String) value).length() <= 63 && LABEL_VALUE.matcher((String) value).matches(),
                                c2 + " invalid label value " + show((String) value));
                    }
                    Map<String, Object> data = dataOf(secret);
                    Set<String> keys = new TreeSet<>(data.keySet());
                    Set<String> expectedKeys = new TreeSet<>(Set.of(String.format("body.%03d", i)));
                    if (i == 0) {
                        expectedKeys.addAll(Set.of("run.sh", "credentials.json", "credentials.env", "session.json"));
                    }
                    assertEquals(expectedKeys, keys, c2 + " data keys (only index 0 carries the launcher and the credentials)");
                    long dataBytes = 0;
                    for (String key : keys) {
                        assertTrue(SECRET_KEY.matcher(key).matches(), c2 + " invalid data key " + key);
                        dataBytes += key.length() + decode(data, key).length;
                    }
                    assertTrue(dataBytes < MIB, c2 + " decoded data size " + dataBytes + " reaches 1 MiB");
                    int serialized = JSON.writeValueAsBytes(secret).length;
                    assertTrue(serialized < MIB, c2 + " serialized size " + serialized + " reaches 1 MiB");
                    byte[] part = decode(data, String.format("body.%03d", i));
                    if (i < secrets.size() - 1) {
                        assertEquals(c, part.length, c2 + " a non-final chunk is not full");
                    } else {
                        assertTrue(part.length <= c, c2 + " final chunk too long");
                    }
                    bodyParts.put(String.format("body.%03d", i), part);
                    secretsChecked++;
                    if (i == 0) {
                        assertArrayEquals(ScriptRunPodSpec.LAUNCHER.getBytes(StandardCharsets.UTF_8), decode(data, "run.sh"), c2);
                        assertArrayEquals(ScriptRunPodSpec.credentialsJson(creds).getBytes(StandardCharsets.UTF_8),
                                decode(data, "credentials.json"), c2);
                        assertArrayEquals(ScriptRunPodSpec.credentialsEnv(creds).getBytes(StandardCharsets.UTF_8),
                                decode(data, "credentials.env"), c2);
                    }
                }
                for (byte[] part : bodyParts.values()) {
                    joined.write(part);
                }
                assertArrayEquals(body, joined.toByteArray(), ctx + " the chunks do not concatenate to the body; got "
                        + mask(joined.toByteArray()) + " expected " + mask(body));
                sizesChecked++;
            }
        }
        assertTrue(sizesChecked >= 20, "body sizes: " + sizesChecked);
        observation("seed Secrets: " + sizesChecked + " body sizes, " + secretsChecked + " Secrets checked");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 5: pod hardening over the whole Job tree.
    // ------------------------------------------------------------------------------------------------------------

    private static final Set<String> FORBIDDEN_KEYS = Set.of("hostPath", "envFrom", "valueFrom", "serviceAccountToken",
            "persistentVolumeClaim", "configMap", "downwardAPI", "hostPort", "procMount", "sysctls", "volumeDevices", "nfs", "csi",
            "ephemeral", "hostPorts");

    private static void walk(Object node, String path, List<String> problems) {
        if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String key = String.valueOf(e.getKey());
                Object value = e.getValue();
                String at = path + "/" + key;
                if (FORBIDDEN_KEYS.contains(key)) {
                    problems.add(at + " is present");
                }
                switch (key) {
                    case "hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace" -> {
                        if (Boolean.TRUE.equals(value)) {
                            problems.add(at + "=true");
                        }
                    }
                    case "privileged", "allowPrivilegeEscalation", "automountServiceAccountToken" -> {
                        if (!Boolean.FALSE.equals(value)) {
                            problems.add(at + "=" + value);
                        }
                    }
                    case "runAsNonRoot", "readOnlyRootFilesystem" -> {
                        if (!Boolean.TRUE.equals(value)) {
                            problems.add(at + "=" + value);
                        }
                    }
                    case "runAsUser", "runAsGroup", "fsGroup" -> {
                        if (!(value instanceof Number n) || n.longValue() != ScriptRunPodSpec.RUN_UID) {
                            problems.add(at + "=" + value);
                        }
                    }
                    case "capabilities" -> {
                        if (!Map.of("drop", List.of("ALL")).equals(value)) {
                            problems.add(at + "=" + value);
                        }
                    }
                    case "seccompProfile" -> {
                        if (!Map.of("type", "RuntimeDefault").equals(value)) {
                            problems.add(at + "=" + value);
                        }
                    }
                    case "secret" -> {
                        if (!path.matches(".*/volumes\\[\\d+\\]/projected/sources\\[\\d+\\]")) {
                            problems.add(at + " is a secret reference outside the projected seed volume");
                        }
                    }
                    default -> {
                    }
                }
                walk(value, at, problems);
            }
        } else if (node instanceof List<?> list) {
            for (int i = 0; i < list.size(); i++) {
                walk(list.get(i), path + "[" + i + "]", problems);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object o) {
        return (List<Object>) o;
    }

    private static String normalisedKind(String kind) {
        String lower = kind.strip().toLowerCase(Locale.ROOT);
        return lower.startsWith(".") ? lower.substring(1) : lower;
    }

    private static String hostileScriptId(Mulberry32 r, String sentinel) {
        List<String> prefixes = List.of("", "'", "\"", "$(touch x)", "`id`", "a b", "\n", "\\", "é日", "😀", "; rm -rf /",
                "${IFS}", "-", "../", "\t", "%s", " ", "x".repeat(300));
        return r.pick(prefixes) + sentinel + r.pick(prefixes);
    }

    private static final Set<String> FIXED_COMMAND_WORDS = Set.of("/bin/bash", "/scratch/run.sh", "bash", ScriptInterpreter.PY_INTERPRETER,
            "-B", "java", "-jar", "node", "perl", "ruby", "pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File");

    @Test
    void check5PodHardeningHoldsForEveryGeneratedBundle() throws Exception {
        int bundles = 0;
        int withAliases = 0;
        int zeroSecrets = 0;
        int timeoutLow = 0;
        int timeoutHigh = 0;
        Set<String> kindsSeen = new TreeSet<>();
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int i = 0; i < 300; i++) {
                String scriptSentinel = "Zq" + r.alnum(14);
                String jobSentinel = "Zj" + r.alnum(14);
                String scriptId = hostileScriptId(r, scriptSentinel);
                String jobId = (r.percent(50) ? uuid(r) : jobId(r)) + jobSentinel;
                String kind = r.pick(KINDS);
                int timeout = i == 0 ? 1 : i == 1 ? 86400 : 1 + r.below(86400);
                int secretCount = r.below(6);
                Map<String, List<String>> aliases = Map.of();
                if (r.percent(50)) {
                    aliases = new LinkedHashMap<>();
                    aliases.put("ui2-service.ui2.svc.cluster.local", List.of("192.0.2." + (1 + r.below(250)), " "));
                    aliases.put("", List.of("198.51.100.4"));
                    withAliases++;
                }
                String jobName = validJobName(jobId);
                ScriptRunnerServiceClient.RunBundle bundle = bundle(jobId, scriptId, kind, timeout, new byte[] {7}, List.of(),
                        "C" + r.alnum(20), "T" + r.alnum(20));
                String ctx = seedTag(seed) + " case=" + i + " kind=" + show(kind) + " scriptId=" + show(scriptId)
                        + " jobId=" + show(jobId) + " timeout=" + timeout + " secrets=" + secretCount;
                Map<String, Object> job = ScriptRunPodSpec.job(jobName, bundle, IMAGE, secretCount, aliases);
                bundles++;
                if (secretCount == 0) {
                    zeroSecrets++;
                }
                if (timeout <= 10) {
                    timeoutLow++;
                }
                if (timeout >= 86000) {
                    timeoutHigh++;
                }
                kindsSeen.add(normalisedKind(kind));

                List<String> problems = new ArrayList<>();
                walk(job, "", problems);
                assertTrue(problems.isEmpty(), ctx + " unsafe values in the Job tree: " + problems);

                assertEquals("batch/v1", job.get("apiVersion"), ctx);
                assertEquals("Job", job.get("kind"), ctx);
                Map<String, Object> spec = map(job.get("spec"));
                assertEquals(0, ((Number) spec.get("backoffLimit")).intValue(), ctx + " backoffLimit");
                assertEquals(timeout, ((Number) spec.get("activeDeadlineSeconds")).intValue(), ctx + " Job activeDeadlineSeconds");
                Map<String, Object> pod = map(map(spec.get("template")).get("spec"));
                assertEquals(timeout, ((Number) pod.get("activeDeadlineSeconds")).intValue(), ctx + " pod activeDeadlineSeconds");
                assertEquals("Never", pod.get("restartPolicy"), ctx);
                assertEquals(Boolean.FALSE, pod.get("automountServiceAccountToken"), ctx);
                assertEquals(Boolean.FALSE, pod.get("enableServiceLinks"), ctx);
                assertEquals(ScriptRunPodSpec.SERVICE_ACCOUNT, pod.get("serviceAccountName"), ctx);
                Map<String, Object> podSecurity = map(pod.get("securityContext"));
                assertEquals(Set.of("runAsNonRoot", "runAsUser", "runAsGroup", "fsGroup", "seccompProfile"), podSecurity.keySet(), ctx);
                if (aliases.isEmpty()) {
                    assertFalse(pod.containsKey("hostAliases"), ctx);
                } else {
                    for (Object alias : list(pod.get("hostAliases"))) {
                        assertEquals(Set.of("ip", "hostnames"), map(alias).keySet(), ctx + " hostAliases entry keys");
                    }
                }

                // volumes: two emptyDir and one projected seed volume, nothing else
                Map<String, Map<String, Object>> volumes = new LinkedHashMap<>();
                for (Object v : list(pod.get("volumes"))) {
                    Map<String, Object> volume = map(v);
                    assertEquals(2, volume.size(), ctx + " volume keys " + volume.keySet());
                    volumes.put((String) volume.get("name"), volume);
                }
                assertEquals(Set.of("scratch", "jvm-tmp", "seed"), volumes.keySet(), ctx + " volumes");
                assertEquals(Set.of("name", "emptyDir"), volumes.get("scratch").keySet(), ctx);
                assertEquals(Set.of("name", "emptyDir"), volumes.get("jvm-tmp").keySet(), ctx);
                Map<String, Object> projected = map(volumes.get("seed").get("projected"));
                assertTrue((((Number) projected.get("defaultMode")).intValue() & 07) == 0, ctx + " seed files readable by others");
                List<Object> sources = list(projected.get("sources"));
                assertEquals(secretCount, sources.size(), ctx + " seed sources");
                for (int s = 0; s < sources.size(); s++) {
                    assertEquals(Map.of("secret", Map.of("name", ScriptRunPodSpec.secretName(jobName, s))), sources.get(s), ctx);
                }

                // containers
                List<Object> inits = list(pod.get("initContainers"));
                List<Object> mains = list(pod.get("containers"));
                assertEquals(1, inits.size(), ctx);
                assertEquals(1, mains.size(), ctx);
                Set<String> allowedMounts = Set.of("/seed", "/scratch", "/app/tmp");
                for (Object cObj : concat(inits, mains)) {
                    Map<String, Object> container = map(cObj);
                    String cname = (String) container.get("name");
                    String c2 = ctx + " container=" + cname;
                    assertEquals(IMAGE, container.get("image"), c2);
                    Map<String, Object> sc = map(container.get("securityContext"));
                    assertEquals(Boolean.TRUE, sc.get("readOnlyRootFilesystem"), c2);
                    assertEquals(Boolean.FALSE, sc.get("allowPrivilegeEscalation"), c2);
                    assertEquals(Map.of("drop", List.of("ALL")), sc.get("capabilities"), c2);
                    assertEquals(Map.of("type", "RuntimeDefault"), sc.get("seccompProfile"), c2);
                    assertEquals(ScriptRunPodSpec.RUN_UID, ((Number) sc.get("runAsUser")).longValue(), c2);
                    Map<String, Object> resources = map(container.get("resources"));
                    for (String bound : List.of("requests", "limits")) {
                        Map<String, Object> amounts = map(resources.get(bound));
                        assertTrue(amounts.containsKey("cpu") && amounts.containsKey("memory"), c2 + " " + bound);
                    }
                    boolean mountsSeed = false;
                    for (Object m : list(container.get("volumeMounts"))) {
                        Map<String, Object> mount = map(m);
                        assertTrue(volumes.containsKey(mount.get("name")), c2 + " mount of an undefined volume");
                        assertTrue(allowedMounts.contains(mount.get("mountPath")), c2 + " mount path " + mount.get("mountPath"));
                        if ("seed".equals(mount.get("name"))) {
                            mountsSeed = true;
                            assertEquals(Boolean.TRUE, mount.get("readOnly"), c2 + " seed mount not read-only");
                        }
                    }
                    assertEquals(isSeedContainer(cname), mountsSeed, c2 + " who mounts the seed volume");
                }
                Map<String, Object> seedContainer = map(inits.get(0));
                Map<String, Object> script = map(mains.get(0));
                assertEquals(ScriptRunPodSpec.SEED_CONTAINER, seedContainer.get("name"), ctx);
                assertEquals(ScriptRunPodSpec.SCRIPT_CONTAINER, script.get("name"), ctx);

                // env: allow-listed names, no source reference, generated values verbatim
                Map<String, String> env = new LinkedHashMap<>();
                for (Object e : list(script.get("env"))) {
                    Map<String, Object> entry = map(e);
                    assertEquals(Set.of("name", "value"), entry.keySet(), ctx + " env entry keys");
                    assertTrue(entry.get("value") instanceof String, ctx + " env value is not one plain string");
                    assertTrue(env.put((String) entry.get("name"), (String) entry.get("value")) == null, ctx + " duplicate env name");
                }
                assertTrue(ScriptRunPodSpec.ALLOWED_ENV.containsAll(env.keySet()), ctx + " env names outside ALLOWED_ENV: " + env.keySet());
                assertEquals(scriptId, env.get("NEXUS_SCRIPT_ID"), ctx + " NEXUS_SCRIPT_ID not verbatim");
                assertEquals(jobId, env.get("NEXUS_RUN_ID"), ctx + " NEXUS_RUN_ID not verbatim");
                String path = env.get("PATH");
                assertTrue(path.equals(ScriptRunPodSpec.MINIMAL_PATH) || path.equals("/scratch/work:" + ScriptRunPodSpec.MINIMAL_PATH),
                        ctx + " PATH " + show(path));

                // no shell involvement: fixed launcher plus interpreter words, a fixed script path, no generated string anywhere else
                String norm = normalisedKind(kind);
                String file = "/scratch/work/script." + norm;
                List<Object> command = list(script.get("command"));
                assertEquals("/bin/bash", command.get(0), ctx);
                assertEquals("/scratch/run.sh", command.get(1), ctx);
                for (Object word : command) {
                    assertTrue(FIXED_COMMAND_WORDS.contains(word) || file.equals(word), ctx + " unexpected command word " + show((String) word));
                }
                assertEquals(file, command.get(command.size() - 1), ctx + " the script path");
                String seedText = (String) list(seedContainer.get("command")).get(2);
                assertEquals(List.of("/bin/bash", "-c"), list(seedContainer.get("command")).subList(0, 2), ctx);
                assertEquals(ScriptRunPodSpec.seedScript("script." + norm, "bin".equals(norm)), seedText, ctx + " seed script");
                assertTrue(seedText.contains("umask 077\n"), ctx);
                assertTrue(seedText.contains("chmod " + ("bin".equals(norm) ? "0500" : "0400") + " /scratch/work/script." + norm + "\n"),
                        ctx + " body mode");
                assertTrue(seedText.contains("chmod 0500 /scratch/run.sh\n"), ctx);
                assertEquals(1, seedText.split("0500", -1).length - 1 - ("bin".equals(norm) ? 1 : 0), ctx + " 0500 files");
                for (String generated : List.of(scriptSentinel, jobSentinel, jobSentinel.toLowerCase(Locale.ROOT))) {
                    assertFalse(seedText.contains(generated), ctx + " a generated string reached the seed script");
                    assertFalse(String.valueOf(command).contains(generated), ctx + " a generated string reached a command");
                    for (Map.Entry<String, String> e : env.entrySet()) {
                        if (!e.getKey().equals("NEXUS_SCRIPT_ID") && !e.getKey().equals("NEXUS_RUN_ID")) {
                            assertFalse(e.getValue().contains(generated), ctx + " a generated string reached env " + e.getKey());
                        }
                    }
                }
                String serialized = JSON.writeValueAsString(job);
                assertEquals(1, countOccurrences(serialized, scriptSentinel), ctx + " the script id appears more than once in the Job");
            }
        }
        assertTrue(bundles >= 600, "bundles: " + bundles);
        assertTrue(withAliases >= 100 && zeroSecrets >= 30 && timeoutLow >= 1 && timeoutHigh >= 1,
                "floors: aliases " + withAliases + " zeroSecrets " + zeroSecrets);
        assertEquals(new TreeSet<>(List.of("sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "ps1", "bin")), kindsSeen);
        observation("pod hardening: " + bundles + " generated bundles, whole Job tree walked, kinds " + kindsSeen);
    }

    private static boolean isSeedContainer(String containerName) {
        return ScriptRunPodSpec.SEED_CONTAINER.equals(containerName);
    }

    private static List<Object> concat(List<Object> a, List<Object> b) {
        List<Object> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
    }

    private static int countOccurrences(String text, String needle) {
        int count = 0;
        int from = 0;
        while ((from = text.indexOf(needle, from)) >= 0) {
            count++;
            from += needle.length();
        }
        return count;
    }

    @Test
    void check5UnsupportedKindFailsBeforeAnyObjectIsBuilt() {
        for (String kind : new String[] {"exe", "", " ", "py2", "sh;id", null}) {
            ScriptRunnerServiceClient.RunBundle b = bundle("0a1b2c3d-0000-4000-8000-000000000002", "script-1", kind, 10, new byte[0],
                    List.of(), "c", "t");
            try {
                ScriptRunPodSpec.job("script-run-x-e1", b, IMAGE, 1);
                fail("kind " + show(kind) + " produced a Job");
            } catch (IllegalArgumentException expected) {
                // fail-closed, before any Kubernetes call
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 6: the launcher.
    // ------------------------------------------------------------------------------------------------------------

    private record Action(boolean stderr, String text, boolean newline) {
        byte[] bytes() {
            return (text + (newline ? "\n" : "")).getBytes(StandardCharsets.UTF_8);
        }
    }

    private record Plan(int seed, int index, List<Action> actions, int exitCode) {
        List<String> expectedLines(boolean stderr) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            for (Action a : actions) {
                if (a.stderr() == stderr) {
                    all.writeBytes(a.bytes());
                }
            }
            String s = new String(all.toByteArray(), StandardCharsets.ISO_8859_1);
            List<String> lines = new ArrayList<>();
            int start = 0;
            while (start < s.length()) {
                int nl = s.indexOf('\n', start);
                if (nl < 0) {
                    lines.add(s.substring(start));
                    break;
                }
                lines.add(s.substring(start, nl));
                start = nl + 1;
            }
            return lines;
        }

        boolean hasLine(java.util.function.Predicate<String> p) {
            return actions.stream().anyMatch(a -> p.test(a.text()));
        }
    }

    private static String launcherLine(Mulberry32 r) {
        if (r.percent(4)) {
            return "x".repeat(20000 + r.below(100000));
        }
        switch (r.below(13)) {
            case 0:
                return "";
            case 1:
                return "E|" + r.alnum(r.below(12));
            case 2:
                return "O|" + r.alnum(r.below(12));
            case 3:
                return "E|O|E|" + r.alnum(3);
            case 4:
                return "   ";
            case 5:
                return r.alnum(3) + "\r";
            case 6:
                return "tab\there\\n %s \\ $HOME `x` é日";
            case 7:
                return "-n";
            default:
                return r.alnum(1 + r.below(40));
        }
    }

    private static List<Plan> launcherPlans(Mulberry32 r, int seed, int n) {
        List<Plan> plans = new ArrayList<>();
        int[] exits = {0, 1, 2, 42, 126, 127, 128, 130, 255};
        for (int p = 0; p < n; p++) {
            List<Action> actions = new ArrayList<>();
            int count = p % 7 == 0 ? 0 : 1 + r.below(14);
            for (int a = 0; a < count; a++) {
                actions.add(new Action(r.percent(45), launcherLine(r), true));
            }
            if (p % 5 == 1 && count > 0) {
                // the very first plans each carry one forged tag per stream
                actions.add(new Action(false, "E|forged", true));
                actions.add(new Action(true, "O|forged", true));
            }
            // a final line without a newline, on one stream or both, as the last action of that stream
            if (p % 3 == 0) {
                actions.add(new Action(false, "partial-out" + r.alnum(3), false));
            }
            if (p % 4 == 0) {
                actions.add(new Action(true, p % 8 == 0 ? "E|partial-err" : "partial-err", false));
            }
            plans.add(new Plan(seed, p, actions, p < exits.length ? exits[p] : r.below(256)));
        }
        return plans;
    }

    private static boolean isForged(String line) {
        return line.startsWith("E|") || line.startsWith("O|");
    }

    private static boolean gnuSed(String executable) {
        try {
            Process p = new ProcessBuilder(executable, "--version").redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return p.waitFor(20, TimeUnit.SECONDS) && p.exitValue() == 0 && out.contains("GNU sed");
        } catch (IOException | InterruptedException e) {
            return false;
        }
    }

    @Test
    @ScaledTimeout(180)
    void check6LauncherTagsEveryLineAndKeepsTheExitCode(@TempDir Path tmp) throws Exception {
        List<Plan> plans = new ArrayList<>();
        for (int seed : SEEDS) {
            plans.addAll(launcherPlans(new Mulberry32(seed), seed, 12));
        }
        long forged = plans.stream().filter(p -> p.hasLine(ScriptRunPodSpecHostileValueOracleTest::isForged)).count();
        assertTrue(forged >= 10, "launcher plans with a forged-tag line: " + forged);

        Assumptions.assumeTrue(bashAvailable(), "no bash on this host");
        String sedName = gnuSed("sed") ? "sed" : gnuSed("gsed") ? "gsed" : null;
        Assumptions.assumeTrue(sedName != null, "GNU sed ('sed --version' or 'gsed --version') is required for sed -u and $a\\");
        Path bin = Files.createDirectory(tmp.resolve("bin"));
        if (!"sed".equals(sedName)) {
            Process which = new ProcessBuilder("sh", "-c", "command -v gsed").start();
            String gsed = new String(which.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            which.waitFor();
            Files.createSymbolicLink(bin.resolve("sed"), Path.of(gsed));
        }
        Path run = tmp.resolve("run.sh");
        Files.writeString(run, ScriptRunPodSpec.LAUNCHER, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(run, PosixFilePermissions.fromString("rwx------"));

        int runs = 0;
        int lines = 0;
        for (Plan plan : plans) {
            Path dir = Files.createDirectory(tmp.resolve("plan-" + Integer.toHexString(plan.seed()) + "-" + plan.index()));
            StringBuilder script = new StringBuilder("#!/bin/bash\n");
            int k = 0;
            for (Action a : plan.actions()) {
                Path data = dir.resolve("d" + k++);
                Files.write(data, a.bytes());
                boolean longLine = a.text().length() > 2000;
                if (longLine) {
                    script.append("sleep 0.5\n"); // settle margin: a long line is written in several chunks; keep it clear of the other stream under host load
                }
                script.append("cat '").append(data).append("'").append(a.stderr() ? " >&2" : "").append('\n');
                if (longLine) {
                    script.append("sleep 0.5\n"); // settle margin: a long line is written in several chunks; keep it clear of the other stream under host load
                }
            }
            script.append("exit ").append(plan.exitCode()).append('\n');
            Path cmd = dir.resolve("cmd.sh");
            Files.writeString(cmd, script.toString(), StandardCharsets.UTF_8);

            ProcessBuilder pb = new ProcessBuilder("bash", run.toString(), "bash", cmd.toString());
            pb.directory(dir.toFile());
            pb.environment().clear();
            pb.environment().put("PATH", bin + ":" + System.getenv("PATH"));
            pb.environment().put("LC_ALL", "C");
            Path err = dir.resolve("launcher.stderr");
            pb.redirectError(err.toFile());
            Process p = pb.start();
            p.getOutputStream().close();
            byte[] out = p.getInputStream().readAllBytes();
            assertTrue(p.waitFor(60, TimeUnit.SECONDS), "launcher did not finish");

            String ctx = seedTag(plan.seed()) + " plan=" + plan.index() + " actions=" + plan.actions().size() + " exit=" + plan.exitCode();
            assertEquals(plan.exitCode(), p.exitValue(), ctx + " exit code");
            assertEquals("", Files.readString(err, StandardCharsets.UTF_8), ctx + " the launcher wrote to its own stderr");

            String text = new String(out, StandardCharsets.ISO_8859_1);
            assertTrue(text.isEmpty() || text.endsWith("\n"), ctx + " output not newline terminated: tail=" + mask(
                    text.isEmpty() ? "" : text.substring(text.length() - 1)));
            List<String> gotOut = new ArrayList<>();
            List<String> gotErr = new ArrayList<>();
            int start = 0;
            while (start < text.length()) {
                int nl = text.indexOf('\n', start);
                String line = text.substring(start, nl);
                start = nl + 1;
                lines++;
                if (line.startsWith("O|")) {
                    gotOut.add(line.substring(2));
                } else if (line.startsWith("E|")) {
                    gotErr.add(line.substring(2));
                } else {
                    fail(ctx + " an untagged output line: " + mask(line));
                }
            }
            assertEquals(plan.expectedLines(false), gotOut, ctx + " stdout lines (each must come out as O| plus the line)");
            assertEquals(plan.expectedLines(true), gotErr, ctx + " stderr lines (each must come out as E| plus the line)");
            runs++;
        }
        assertTrue(runs >= 24, "launcher runs: " + runs);
        observation("launcher: RAN on this host with sed '" + sedName + "', " + runs + " runs, " + lines + " tagged lines, " + forged
                + " plans with a forged-tag line");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Check 7: non-vacuity floors (independent of the process-spawning checks, so they run on every host).
    // ------------------------------------------------------------------------------------------------------------

    @Test
    void check7GeneratorsAreNonVacuous() {
        List<Cred> allCreds = new ArrayList<>();
        int truncated = 0;
        int onBoundary = 0;
        int forgedPlans = 0;
        int emptyLinePlans = 0;
        int partialPlans = 0;
        int longLinePlans = 0;
        Set<Integer> exits = new TreeSet<>();
        int c = ScriptRunPodSpec.BODY_CHUNK_BYTES;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (String id : jobIds(r, 1000)) {
                for (long epoch : EPOCHS) {
                    if (needsTruncation(id, epoch)) {
                        truncated++;
                    }
                }
            }
            allCreds.addAll(credentials(new Mulberry32(seed), 250, "/nonexistent/marker"));
            for (int size : bodySizes(new Mulberry32(seed))) {
                if (size % c == 0 || size % c == 1 || size % c == c - 1) {
                    onBoundary++;
                }
            }
            for (Plan p : launcherPlans(new Mulberry32(seed), seed, 12)) {
                if (p.hasLine(ScriptRunPodSpecHostileValueOracleTest::isForged)) {
                    forgedPlans++;
                }
                if (p.hasLine(String::isEmpty)) {
                    emptyLinePlans++;
                }
                if (p.actions().stream().anyMatch(a -> !a.newline())) {
                    partialPlans++;
                }
                if (p.hasLine(l -> l.length() > 2000)) {
                    longLinePlans++;
                }
                exits.add(p.exitCode());
            }
        }
        Map<String, Integer> classes = valueClasses(allCreds);
        for (Map.Entry<String, Integer> e : classes.entrySet()) {
            assertTrue(e.getValue() >= 10, "special class " + e.getKey() + " occurs only " + e.getValue() + " times");
        }
        assertTrue(truncated >= 500, "job ids that needed truncation: " + truncated);
        assertTrue(onBoundary >= 14, "body sizes on a chunk boundary: " + onBoundary);
        assertTrue(forgedPlans >= 10, "launcher plans with a forged-tag line: " + forgedPlans);
        assertTrue(emptyLinePlans >= 10, "launcher plans with an empty line: " + emptyLinePlans);
        assertTrue(partialPlans >= 10, "launcher plans with a final line without a newline: " + partialPlans);
        assertTrue(longLinePlans >= 3, "launcher plans with a very long line: " + longLinePlans);
        assertTrue(exits.size() >= 8, "distinct exit codes: " + exits);
        observation("floors: value classes " + classes + ", truncated names " + truncated + ", chunk-boundary body sizes " + onBoundary
                + ", launcher plans: forged " + forgedPlans + " empty " + emptyLinePlans + " partial " + partialPlans + " long "
                + longLinePlans + " exits " + exits);
        assertNotEquals(0, classes.size());
    }
}
