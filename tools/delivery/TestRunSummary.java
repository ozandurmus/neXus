import java.nio.file.*;
import java.util.*;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

/**
 * Sanitized summary of one ui2-test run (tools/delivery/test_runner_pod.sh; docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md,
 * DRAFT). Runs only in the test pod. Reads the JUnit XML reports of each phase and prints exactly one line:
 *
 *   TESTRUN_SUMMARY {"status":...,"reason":...,"phases":[{"name","status","reason","exit_code","duration_s","tests",
 *                    "failures","errors","skipped","failed":[...]}]}
 *
 * Arguments: one per phase, {@code <name>=<exit code>:<seconds>:<reason>:<report path>[,<report path>...]}; a path is
 * a directory of TEST-*.xml files or one XML file. Failure messages, display names and parameters never leave the pod:
 * a failed test is reported as Class.method (Java; Class.parameterized[_index] when the case name is no identifier), file > test title (vitest) or module > test function (pytest and
 * governance, parameters dropped) in a closed character set. The tsc phase has no JUnit report: its one path is the raw
 * compiler log, read only for diagnostic lines ({@code file(line,col): error TSnnnn: ...}); a failed name is
 * "file > TSnnnn", never the message. A clean run is one check (tests=1); N diagnostics are N failures. A non-zero exit
 * without a single diagnostic line (a crash, an out-of-memory kill) is an ERROR, never a pass and never a test failure. A Java
 * failure also carries the simple name of its exception class, "Class.method (AssertionFailedError)": a code identifier,
 * never a message, so a run can tell a timeout, a bind error or a missing file from a failed assertion (2026-11-25).
 * The integration phase also carries where its time went (docs/design/TEST_SPEED_2026_12_02.md, 2026-12-26):
 * {@code "classes":{"<qualified test class>":<whole seconds>}} (nested classes counted with their outer class, from the
 * report file names), {@code "window_s"} (first class start to last class end, so phase time minus window is Gradle's
 * start and compile) and {@code "db_s"} (seconds the fixture spent creating and migrating databases, summed over forks,
 * from its {@code ui2-fixture db_ms=N} lines). Class names are code identifiers; no test output leaves the pod.
 * The build phase (class 53) is the frontend production build: one check, its path the raw build log (never read here);
 * a failed build is named "npm run build". The time_shift phase is vitest's JUnit report of the lane's changed test files
 * run with the clock shifted, its failed names in the vitest form. Exit 0 PASS, 1 FAIL, 2 ERROR.
 *
 * Single re-run of a flaky Java phase (PO 2026-12-03): {@code --failed-classes <results dir>...} lists the failed test
 * classes of the java phase when it is eligible for ONE re-run -- one or two failed test cases in all, no class
 * security-relevant -- as {@code class<TAB><results dir><TAB><class>} lines and {@code case<TAB><Class.method (Type)>}
 * lines, exit 0; it prints nothing and exits 1 otherwise. {@code --flaky=<file>} (first argument, optional) names a
 * file with one such case name per line: the pod puts it there only when every re-run passed. The names ride on the java
 * phase as {@code "flaky":[...]} (the key is absent otherwise); the phase itself is judged on its reports and exit code.
 */
class TestRunSummary {
    static final Set<String> NAMES = Set.of("java", "integration", "vitest", "tsc", "pytest", "governance", "build", "time_shift");
    static final Set<String> REASONS = Set.of("none", "compile", "offline_miss");
    static final int MAX_FAILED = 40;
    static final String IDENT = "[A-Za-z_$][A-Za-z0-9_$]*";
    static final java.util.regex.Pattern TEST_CLASS =
            java.util.regex.Pattern.compile("com\\.securityexpert\\.(?:[A-Za-z0-9_]+\\.)*[A-Z][A-Za-z0-9_]*");
    static final java.util.regex.Pattern FIXTURE_MS = java.util.regex.Pattern.compile("ui2-fixture db_ms=(\\d{1,8})\\b");
    static final int MAX_CLASSES = 2000;

    static final java.util.regex.Pattern INVOCATION = java.util.regex.Pattern.compile("^\\[(\\d{1,6})\\]");
    static final int MAX_RERUN_CASES = 2;
    static final java.util.regex.Pattern SECURITY_NAME = java.util.regex.Pattern.compile(
            "security|authz|authori[sz]|authenticat|credential|redact|sanitiz|transport|lease|admission|privacy|secret"
            + "|encrypt|crypto|password|session|csrf|rbac|tls|leak|masking|permission|token",
            java.util.regex.Pattern.CASE_INSENSITIVE);
    static final java.util.regex.Pattern CLASS_NAME = java.util.regex.Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*");

    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("--failed-classes")) System.exit(failedClasses(Arrays.copyOfRange(args, 1, args.length)));
        List<String> flaky = List.of();
        if (args.length > 0 && args[0].startsWith("--flaky=")) {
            flaky = flakyNames(args[0].substring("--flaky=".length()));
            args = Arrays.copyOfRange(args, 1, args.length);
        }
        var phases = new ArrayList<String>();
        int worst = 0;
        try {
            if (args.length == 0 || args.length > NAMES.size()) throw new IllegalArgumentException();
            var seen = new HashSet<String>();
            for (String arg : args) {
                var phase = phase(arg, flaky);
                if (!seen.add(phase.name)) throw new IllegalArgumentException();
                worst = Math.max(worst, rank(phase.status));
                phases.add(phase.json());
            }
        } catch (Exception invalid) {
            System.out.println("TESTRUN_SUMMARY {\"status\":\"ERROR\",\"reason\":\"invalid_summary_input\",\"phases\":[]}");
            System.exit(2);
        }
        String status = worst == 2 ? "ERROR" : worst == 1 ? "FAIL" : "PASS";
        System.out.println("TESTRUN_SUMMARY {\"status\":\"" + status + "\",\"reason\":\"none\",\"phases\":["
                + String.join(",", phases) + "]}");
        System.exit(worst);
    }

    static int rank(String status) {
        return switch (status) { case "PASS" -> 0; case "FAIL" -> 1; default -> 2; };
    }

    record Phase(String name, String status, String reason, int exitCode, long seconds, long tests, long failures,
                 long errors, long skipped, List<String> failed, List<String> flaky, Timing timing) {
        Phase(String name, String status, String reason, int exitCode, long seconds, long tests, long failures,
              long errors, long skipped, List<String> failed, List<String> flaky) {
            this(name, status, reason, exitCode, seconds, tests, failures, errors, skipped, failed, flaky, null);
        }

        String json() {
            var names = new StringJoiner(",", "[", "]");
            failed.forEach(f -> names.add("\"" + f + "\""));
            var passedOnRerun = new StringJoiner(",", ",\"flaky\":[", "]");
            flaky.forEach(f -> passedOnRerun.add("\"" + f + "\""));
            return "{\"name\":\"" + name + "\",\"status\":\"" + status + "\",\"reason\":\"" + reason
                    + "\",\"exit_code\":" + exitCode + ",\"duration_s\":" + seconds + ",\"tests\":" + tests
                    + ",\"failures\":" + failures + ",\"errors\":" + errors + ",\"skipped\":" + skipped
                    + ",\"failed\":" + names + (flaky.isEmpty() ? "" : passedOnRerun.toString())
                    + (timing == null ? "" : timing.json()) + "}";
        }
    }

    /** Where the integration phase's time went (class comment); nothing is written when no report named a test class. */
    static final class Timing {
        final SortedMap<String, Double> classes = new TreeMap<>();
        double from = Double.MAX_VALUE, to;
        long databaseMillis;

        void report(Path file, Document document) {
            String name = file.getFileName().toString();
            String cls = name.substring("TEST-".length(), name.length() - ".xml".length()).replaceFirst("\\$.*$", "");
            var suites = document.getElementsByTagName("testsuite");
            for (int i = 0; i < suites.getLength(); i++) {
                var suite = (Element) suites.item(i);
                double seconds = seconds(suite.getAttribute("time"));
                if (TEST_CLASS.matcher(cls).matches() && (classes.size() < MAX_CLASSES || classes.containsKey(cls))) {
                    classes.merge(cls, seconds, Double::sum);
                }
                double start = epoch(suite.getAttribute("timestamp"));
                if (start > 0) {
                    from = Math.min(from, start);
                    to = Math.max(to, start + seconds);
                }
            }
            var errors = document.getElementsByTagName("system-err");
            for (int i = 0; i < errors.getLength(); i++) {
                var found = FIXTURE_MS.matcher(errors.item(i).getTextContent());
                while (found.find()) databaseMillis += Long.parseLong(found.group(1));
            }
        }

        static double seconds(String value) {
            try {
                double parsed = Double.parseDouble(value);
                return parsed >= 0 && parsed < 100_000 ? parsed : 0;
            } catch (NumberFormatException absent) {
                return 0;
            }
        }

        static double epoch(String value) {
            try {
                return value.endsWith("Z") ? java.time.Instant.parse(value).toEpochMilli() / 1000.0
                        : java.time.LocalDateTime.parse(value).toInstant(java.time.ZoneOffset.UTC).toEpochMilli() / 1000.0;
            } catch (java.time.format.DateTimeParseException absent) {
                return 0;
            }
        }

        String json() {
            if (classes.isEmpty()) return "";
            var entries = new StringJoiner(",", ",\"classes\":{", "}");
            classes.forEach((cls, seconds) -> entries.add("\"" + cls + "\":" + (long) Math.ceil(seconds)));
            return entries + ",\"window_s\":" + (to > from ? (long) Math.ceil(to - from) : 0)
                    + ",\"db_s\":" + databaseMillis / 1000;
        }
    }

    static Phase phase(String arg, List<String> flaky) throws Exception {
        int eq = arg.indexOf('=');
        String name = arg.substring(0, eq);
        String[] parts = arg.substring(eq + 1).split(":", 4);
        if (!NAMES.contains(name) || parts.length != 4) throw new IllegalArgumentException();
        int exitCode = Integer.parseInt(parts[0]);
        long seconds = Long.parseLong(parts[1]);
        String reason = parts[2];
        if (exitCode < 0 || exitCode > 255 || seconds < 0 || !REASONS.contains(reason)) throw new IllegalArgumentException();
        if (name.equals("tsc")) return tscPhase(exitCode, seconds, reason, parts[3]);
        if (name.equals("build")) return buildPhase(exitCode, seconds, reason);
        boolean javaPhase = name.equals("java");
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        long tests = 0, failures = 0, errors = 0, skipped = 0;
        var failed = new TreeSet<String>();
        int reports = 0;
        boolean invalid = false;
        var timing = name.equals("integration") ? new Timing() : null;
        for (String location : parts[3].isEmpty() ? new String[0] : parts[3].split(",")) {
            var path = Path.of(location);
            var files = new ArrayList<Path>();
            if (Files.isDirectory(path)) {
                try (var listing = Files.newDirectoryStream(path, "TEST-*.xml")) { listing.forEach(files::add); }
            } else if (Files.isRegularFile(path)) {
                files.add(path);
            }
            for (var file : files) {
                try {
                    var document = factory.newDocumentBuilder().parse(file.toFile());
                    reports++;
                    if (timing != null) timing.report(file, document);
                    var suites = document.getElementsByTagName("testsuite");
                    for (int i = 0; i < suites.getLength(); i++) {
                        var suite = (Element) suites.item(i);
                        tests += count(suite, "tests");
                        failures += count(suite, "failures");
                        errors += count(suite, "errors");
                        skipped += count(suite, "skipped");
                    }
                    var cases = document.getElementsByTagName("testcase");
                    for (int i = 0; i < cases.getLength(); i++) {
                        var c = (Element) cases.item(i);
                        if (c.getElementsByTagName("failure").getLength() + c.getElementsByTagName("error").getLength() == 0) continue;
                        failed.add(name.equals("vitest") || name.equals("time_shift") ? vitestName(c)
                                : name.equals("pytest") || name.equals("governance") ? pytestName(c) : javaName(c));
                    }
                } catch (Exception unreadable) {
                    invalid = true;
                }
            }
        }
        String status;
        if (invalid) {
            status = "ERROR";
        } else if (reports == 0 || tests == 0) {
            status = exitCode != 0 && reason.equals("compile") ? "FAIL" : "ERROR";
        } else if (exitCode != 0 && reason.equals("offline_miss")) {
            status = "ERROR";
        } else if (failures + errors > 0 || exitCode != 0) {
            status = "FAIL";
        } else if (name.equals("integration") && skipped > 0) {
            // A skipped integration test means the database carrier was not seen (assumeTrue): never a pass.
            status = "FAIL";
        } else {
            status = "PASS";
        }
        return new Phase(name, status, invalid ? "invalid_report" : reason, exitCode, seconds, tests, failures, errors,
                skipped, failed.stream().limit(MAX_FAILED).toList(), status.equals("PASS") && javaPhase ? flaky : List.of(),
                timing);
    }

    static final java.util.regex.Pattern TSC_DIAGNOSTIC =
            java.util.regex.Pattern.compile("^(.{1,300}?)\\(\\d+,\\d+\\): error (TS\\d{1,6}):");

    /** The compiler log of one `tsc --noEmit` run: diagnostics become failures named "file > TSnnnn" (no message). */
    static Phase tscPhase(int exitCode, long seconds, String reason, String log) throws Exception {
        var path = Path.of(log);
        var failed = new TreeSet<String>();
        long errors = 0;
        boolean readable = !log.isEmpty() && Files.isRegularFile(path) && Files.size(path) <= (64L << 20);
        if (readable) {
            for (String line : Files.readAllLines(path, java.nio.charset.StandardCharsets.UTF_8)) {
                var m = TSC_DIAGNOSTIC.matcher(line);
                if (!m.find()) continue;
                errors++;
                String file = m.group(1).replace('\\', '/');
                if (!file.matches("[A-Za-z0-9_./-]{1,120}") || file.contains("..")) file = "<file>";
                failed.add(file + " > " + m.group(2));
            }
        }
        String status = !readable ? "ERROR" : errors > 0 ? "FAIL" : exitCode != 0 ? "ERROR" : "PASS";
        return new Phase("tsc", status, readable ? reason : "invalid_report", exitCode, seconds,
                Math.max(1, errors), errors, 0, 0, failed.stream().limit(MAX_FAILED).toList(), List.of());
    }

    /**
     * The frontend production build (class 53): one check. Exit 0 is a pass; a kill (137, 143) is an ERROR, never a
     * failure of the candidate; any other exit is a FAIL named "npm run build" (the compiler output stays in the pod).
     */
    static Phase buildPhase(int exitCode, long seconds, String reason) {
        boolean killed = exitCode == 137 || exitCode == 143;
        String status = exitCode == 0 ? "PASS" : killed ? "ERROR" : "FAIL";
        return new Phase("build", status, reason, exitCode, seconds, 1, status.equals("FAIL") ? 1 : 0, 0, 0,
                status.equals("FAIL") ? List.of("npm run build") : List.of(), List.of());
    }

    /** module > test function for a pytest case: the dotted classname as a path-like token, parameters dropped. */
    static String pytestName(Element c) {
        String module = c.getAttribute("classname").replaceAll("[^A-Za-z0-9_.]", "_");
        String test = c.getAttribute("name").replaceFirst("\\[.*$", "").strip();
        if (!module.matches("[A-Za-z0-9_.]{1,150}")) module = "<module>";
        if (!test.matches("[A-Za-z0-9_]{1,120}")) test = "<unnamed>";
        return module + " > " + test;
    }

    /** The case names in a flaky file, kept only when they have the shape of a Java failed name; unreadable means none. */
    static List<String> flakyNames(String file) {
        var names = new TreeSet<String>();
        try {
            for (String line : Files.readAllLines(Path.of(file), java.nio.charset.StandardCharsets.UTF_8)) {
                String name = line.strip();
                if (name.matches(IDENT + "\\." + IDENT + "( \\(" + IDENT + "\\))?")) names.add(name);
            }
        } catch (Exception unreadable) {
            return List.of();
        }
        return names.stream().limit(MAX_RERUN_CASES).toList();
    }

    /** See the class comment: the failed classes of a java phase that may be re-run once, or nothing (exit 1). */
    static int failedClasses(String[] dirs) {
        try {
            var factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            var classes = new TreeSet<String>();
            var cases = new TreeSet<String>();
            int failedCases = 0;
            for (String dir : dirs) {
                if (!Files.isDirectory(Path.of(dir))) continue;
                var files = new ArrayList<Path>();
                try (var listing = Files.newDirectoryStream(Path.of(dir), "TEST-*.xml")) { listing.forEach(files::add); }
                for (var file : files) {
                    var document = factory.newDocumentBuilder().parse(file.toFile());
                    var found = document.getElementsByTagName("testcase");
                    for (int i = 0; i < found.getLength(); i++) {
                        var c = (Element) found.item(i);
                        if (c.getElementsByTagName("failure").getLength() + c.getElementsByTagName("error").getLength() == 0) continue;
                        String cls = c.getAttribute("classname");
                        if (!CLASS_NAME.matcher(cls).matches() || SECURITY_NAME.matcher(cls).find()) return 1;
                        failedCases++;
                        if (failedCases > MAX_RERUN_CASES) return 1;
                        classes.add(dir + "\t" + cls);
                        cases.add(javaName(c));
                    }
                }
            }
            if (failedCases == 0) return 1;
            classes.forEach(c -> System.out.println("class\t" + c));
            cases.forEach(c -> System.out.println("case\t" + c));
            return 0;
        } catch (Exception unreadable) {
            return 1;
        }
    }

    static String javaName(Element c) {
        String cls = c.getAttribute("classname").replaceFirst("^.*\\.", "");
        String display = c.getAttribute("name");
        String method = display.replaceFirst("[(\\[].*$", "").strip();
        if (!method.matches(IDENT)) {
            // A parameterized or dynamic case: its display text can carry data, so only the invocation index is kept.
            var index = INVOCATION.matcher(display);
            method = index.find() ? "parameterized_" + index.group(1) : "parameterized";
        }
        String name = cls.matches(IDENT) ? cls + "." + method : "<unnamed>";
        String type = failureType(c);
        return type == null ? name : name + " (" + type + ")";
    }

    /** Simple class name from the type attribute of the first failure/error child; null unless it is a plain identifier. */
    static String failureType(Element c) {
        for (String tag : new String[] {"failure", "error"}) {
            var found = c.getElementsByTagName(tag);
            if (found.getLength() == 0) continue;
            String simple = ((Element) found.item(0)).getAttribute("type").replaceFirst("^.*[.]", "");
            return simple.length() <= 60 && simple.matches(IDENT) ? simple : null;
        }
        return null;
    }

    static String vitestName(Element c) {
        String file = c.getAttribute("classname");
        String title = c.getAttribute("name").replaceAll("[^A-Za-z0-9 _.,:/>()#+-]", " ").replaceAll("\\s+", " ").strip();
        if (!file.matches("[A-Za-z0-9_./-]{1,120}") || file.contains("..")) file = "<file>";
        String joined = file + " > " + (title.isEmpty() ? "<unnamed>" : title);
        return joined.length() > 200 ? joined.substring(0, 200).strip() : joined;
    }

    static long count(Element e, String attribute) {
        String value = e.getAttribute(attribute);
        if (value.isEmpty()) return 0;
        long n = Long.parseLong(value);
        if (n < 0) throw new IllegalArgumentException();
        return n;
    }
}
