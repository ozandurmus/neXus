package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * AGENTS.md masking law: every extra a vendor policy mapper writes into a stored rule has a decided masking rule in
 * {@link PolicyPrivacy}. The keys are read from the mappers' source, so a new extra fails here until it is classified. A way of
 * writing an extra that this test cannot read fails too.
 */
class PolicyExtraClassificationTest {
    private static final Pattern LOOP = Pattern.compile("for\\s*\\(\\s*String\\s+(\\w+)\\s*:\\s*List\\.of\\(((?:\\s*\"[^\"]*\"\\s*,?)+)\\)\\s*\\)");
    private static final Pattern WRITE = Pattern.compile("(?:\\bextras\\.(?:put|putIfAbsent|merge|compute\\w*)\\(|\\b(?:putText|putRefs)\\(\\s*extras\\s*,)\\s*([^,]+?)\\s*,");
    /** A string or character literal (group 1, kept), or a comment (removed): a quote inside a comment is not a string. */
    private static final Pattern LITERAL_OR_COMMENT = Pattern.compile(
            "(\"(?:\\\\.|[^\"\\\\\\n])*+\"|'(?:\\\\.|[^'\\\\\\n])*+')|(?s:/\\*.*?\\*/)|//[^\\n]*+");
    private static final Pattern LITERAL = Pattern.compile("\"([^\"]*)\"");
    private static final Pattern MAP_DECLARATION = Pattern.compile("Map<String,\\s*List<String>>\\s+(\\w+)");
    /** The other string-list maps the mappers declare today; none of them is a rule's extras. */
    private static final Set<String> NOT_EXTRAS = Set.of("layerSections", "catalogue", "PREDEFINED_SERVICES", "placementExtras");

    @Test void everyExtraAPolicyMapperWritesHasAMaskingRule() {
        Map<String, Set<String>> keys = keysByMapper();
        Set<String> unclassified = new TreeSet<>();
        keys.forEach((mapper, written) -> written.stream().filter(key -> !PolicyPrivacy.classifiedExtras().contains(key))
                .forEach(key -> unclassified.add(mapper + ": " + key)));
        assertEquals(Set.of(), unclassified,
                "a rule extra with no masking rule; give it one in PolicyPrivacy (a customer name never passes the masked view)");
    }

    /** The reading is not empty: each vendor mapper yields the keys its name-bearing and reference extras are written under. */
    @Test void theKeysOfTheFourMappersAreRead() {
        Map<String, Set<String>> keys = keysByMapper();
        assertTrue(keys.get("CheckPointPolicyMapper.java").containsAll(List.of("install-on", "vpn", "time", "inline-layer",
                "translated-service", "track-accounting", "layer-name", "last-modifier", "auto-generated")), keys.toString());
        assertTrue(keys.get("PanoramaPolicyMapper.java").containsAll(List.of("from", "schedule", "profile-setting/group",
                "target-selectors", "translated-source", "translated-destination-dynamic", "rule-type",
                "source-translation-interface-ip", "destination-dynamic-distribution")), keys.toString());
        assertTrue(keys.get("AsaPolicyMapper.java").containsAll(List.of("from", "asa-acl", "time", "schedule", "user",
                "security-group", "asa-acl-use", "asa-nat-interfaces", "translated-service")), keys.toString());
        assertTrue(keys.get("FortiGatePolicyMapper.java").containsAll(List.of("from", "vpn", "time", "time-schedule", "user",
                "fgt-application", "fgt-vip", "fgt-internet-service", "translated-destination-port", "fgt-not-evaluated-reason")), keys.toString());
    }

    private static Map<String, Set<String>> keysByMapper() {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        for (Path mapper : mappers()) out.put(mapper.getFileName().toString() + (mapper.toString().contains("discovery") ? " (discovery)" : ""),
                keys(mapper.getFileName().toString(), code(mapper)));
        return out;
    }

    private static List<Path> mappers() {
        Path ui2 = Path.of(System.getProperty("user.dir")).getParent();
        List<Path> out = new ArrayList<>();
        try (Stream<Path> modules = Files.list(ui2)) {
            for (Path module : modules.sorted().toList()) {
                Path main = module.resolve("src/main/java");
                if (!Files.isDirectory(main)) continue;
                try (Stream<Path> files = Files.walk(main)) {
                    files.filter(f -> f.getFileName().toString().endsWith("PolicyMapper.java")).sorted().forEach(out::add);
                }
            }
        } catch (IOException e) { throw new UncheckedIOException(e); }
        return out;
    }

    private static String code(Path file) {
        try {
            return LITERAL_OR_COMMENT.matcher(Files.readString(file))
                    .replaceAll(found -> found.group(1) == null ? " " : Matcher.quoteReplacement(found.group(1)));
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    private static Set<String> keys(String file, String code) {
        Matcher declared = MAP_DECLARATION.matcher(code);
        while (declared.find())
            if (!declared.group(1).equals("extras") && !NOT_EXTRAS.contains(declared.group(1)))
                fail(file + ": a string-list map named " + declared.group(1) + " that this test does not follow; name a rule's extras \"extras\"");
        Set<String> keys = new TreeSet<>();
        Matcher write = WRITE.matcher(code);
        while (write.find()) keys.addAll(written(file, write.group(1), code.substring(0, write.start())));
        for (List<String> arguments : constructions(code)) {
            // Rule(id, uuid, number, name, enabled, four cells, action, log, comment, extras[, hitCounts])
            if (arguments.size() < 13) fail(file + ": a rule construction this test cannot read");
            String extras = arguments.get(12);
            if (extras.equals("extras")) continue;
            if (!extras.startsWith("Map.of(")) fail(file + ": a rule whose extras this test cannot read: " + extras);
            List<String> entries = topLevel(extras, extras.indexOf('(')).orElseThrow();
            for (int i = 0; i < entries.size(); i += 2) keys.addAll(written(file, entries.get(i), ""));
        }
        return keys;
    }

    /** A literal, a loop variable over literals, or a literal prefix joined to one; {@code before} is the code above the write. */
    private static Set<String> written(String file, String expression, String before) {
        if (expression.matches("\"[^\"]*\"")) return Set.of(expression.substring(1, expression.length() - 1));
        Matcher joined = Pattern.compile("(?:\"([^\"]*)\"\\s*\\+\\s*)?(\\w+)").matcher(expression);
        if (joined.matches()) {
            // The nearest loop above that declares the variable: two loops may use one name.
            Matcher loop = LOOP.matcher(before);
            List<String> values = null;
            while (loop.find()) if (loop.group(1).equals(joined.group(2))) values = literals(loop.group(2));
            if (values != null) {
                String prefix = joined.group(1) == null ? "" : joined.group(1);
                Set<String> out = new LinkedHashSet<>();
                for (String value : values) out.add(prefix + value);
                return out;
            }
        }
        fail(file + ": an extra key this test cannot read: " + expression);
        return Set.of();
    }

    private static List<String> literals(String text) {
        List<String> out = new ArrayList<>();
        Matcher literal = LITERAL.matcher(text);
        while (literal.find()) out.add(literal.group(1));
        return out;
    }

    /** The argument lists of every construction of a stored rule. */
    private static List<List<String>> constructions(String code) {
        List<List<String>> out = new ArrayList<>();
        Matcher rule = Pattern.compile("new\\s+Rule\\(").matcher(code);
        while (rule.find()) topLevel(code, rule.end() - 1).ifPresent(out::add);
        return out;
    }

    /** The comma-separated parts between the parenthesis at {@code open} and its partner, commas inside brackets and strings kept. */
    private static java.util.Optional<List<String>> topLevel(String code, int open) {
        List<String> parts = new ArrayList<>();
        int depth = 0, from = open + 1;
        for (int i = open; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '"') {
                for (i++; i < code.length() && code.charAt(i) != '"'; i++) if (code.charAt(i) == '\\') i++;
            } else if (c == '(' || c == '{' || c == '[') depth++;
            else if (c == ')' || c == '}' || c == ']') {
                if (--depth == 0) {
                    parts.add(code.substring(from, i).strip());
                    return java.util.Optional.of(parts);
                }
            } else if (c == ',' && depth == 1) {
                parts.add(code.substring(from, i).strip());
                from = i + 1;
            }
        }
        return java.util.Optional.empty();
    }
}
