package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs the scripts of the Script Execution real-environment checklist
 * ({@code docs/design/SCRIPT_EXECUTION_REAL_ENV_VALIDATION_CHECKLIST_2026_11_23.md}, DRAFT) offline, so a script bug
 * or a verdict line the K09 loop would count zero times is found here and not in the Product Owner's session.
 *
 * <p>Every script the checklist builds is extracted from the document itself (the heredocs and the one {@code printf}
 * form), syntax-checked, and {@code ok.sh} is run in a sandbox directory against a stub CLI; the K09 loop of the
 * checklist is then run over the captured output. {@code slow.sh} (sleeps) and {@code egress.sh} (a network attempt)
 * are never run; they are checked statically.</p>
 *
 * <p>Automated validation only: it proves the scripts are well formed and that the document's own expectations
 * agree with them on this machine. It proves nothing about the pod, the NetworkPolicy or the launcher.</p>
 */
class ScriptChecklistScriptsOfflineTest {

    private static final String CHECKLIST = "docs/design/SCRIPT_EXECUTION_REAL_ENV_VALIDATION_CHECKLIST_2026_11_23.md";
    private static final List<String> HEREDOC_SCRIPTS = List.of("ok.sh", "egress.sh", "mask.sh", "second.py");
    private static final List<String> ALLOWLIST = List.of(
            "NEXUS_SCRIPT_ID", "NEXUS_RUN_ID", "NEXUS_CLI", "NEXUS_CLI_HOME", "NEXUS_CREDENTIALS_FILE");
    /** The two K09 lines whose value depends on the pod and not on this machine. */
    private static final List<String> POD_DEPENDENT = List.of("home_in_scratch=true", "root_fs_writable=false");

    private static final Pattern HEREDOC = Pattern.compile(
            "(?s)cat > \"\\$WORK/([A-Za-z0-9_.-]+)\" <<'EOF'\\n(.*?)\\nEOF\\n");
    private static final Pattern PRINTF_BUILDER = Pattern.compile(
            "(?m)^printf .* > \"\\$WORK/(slow\\.sh|warn\\.sh)\"$");

    record Outcome(int exit, String out) {
    }

    // ---- extraction ------------------------------------------------------------------------------------------

    @Test
    void everyScriptTheChecklistBuildsIsExtractedExactlyOnce(@TempDir Path dir) throws Exception {
        String doc = readChecklist();
        Map<String, Integer> seen = new LinkedHashMap<>();
        Matcher m = HEREDOC.matcher(doc);
        while (m.find()) {
            seen.merge(m.group(1), 1, Integer::sum);
        }
        for (String name : HEREDOC_SCRIPTS) {
            assertEquals(1, seen.getOrDefault(name, 0), "the checklist must build " + name + " exactly once");
        }
        assertEquals(HEREDOC_SCRIPTS.size(), seen.size(),
                "the checklist builds a heredoc script this test does not know: " + seen.keySet());
        assertEquals(1, printfBuilders(doc, "slow.sh").size(), "slow.sh must be built by exactly one printf line");
        assertEquals(1, printfBuilders(doc, "warn.sh").size(), "warn.sh must be built by exactly one printf line");
        for (String name : HEREDOC_SCRIPTS) {
            assertFalse(heredoc(doc, name).isBlank(), name + " is empty");
        }
    }

    // ---- syntax and shape ------------------------------------------------------------------------------------

    @Test
    void shellScriptsPassBashSyntaxCheckAndStartWithTheShebang(@TempDir Path dir) throws Exception {
        assumeBash();
        String doc = readChecklist();
        Map<String, Path> shellScripts = new LinkedHashMap<>();
        for (String name : HEREDOC_SCRIPTS) {
            if (name.endsWith(".sh")) {
                shellScripts.put(name, write(dir, name, heredoc(doc, name)));
            }
        }
        shellScripts.put("slow.sh", build(doc, dir, "slow.sh"));
        shellScripts.put("warn.sh", build(doc, dir, "warn.sh"));
        assertEquals(5, shellScripts.size());
        for (Map.Entry<String, Path> e : shellScripts.entrySet()) {
            String text = Files.readString(e.getValue(), StandardCharsets.UTF_8);
            assertTrue(text.startsWith("#!/bin/bash\n"), e.getKey() + " must start with #!/bin/bash");
            Outcome syntax = run(List.of("bash", "-n", e.getValue().toString()), null, dir);
            assertEquals(0, syntax.exit(), e.getKey() + " fails bash -n: " + syntax.out());
        }
    }

    @Test
    void secondScriptIsNonEmptyAndNamesTheTwoImports() throws Exception {
        String body = heredoc(readChecklist(), "second.py");
        assertFalse(body.isBlank());
        assertTrue(Pattern.compile("(?m)^import requests, yaml\\b").matcher(body).find(),
                "second.py must import the two image libraries the checklist names (requests, yaml)");
    }

    // ---- ok.sh behaviour -------------------------------------------------------------------------------------

    @Test
    void okScriptRunsOfflineAndPrintsTheVerdictLinesTheK09LoopCounts(@TempDir Path dir) throws Exception {
        assumeBash();
        String doc = readChecklist();
        Path script = write(dir, "ok.sh", heredoc(doc, "ok.sh"));
        Path cli = stubCli(dir);

        Outcome base = runOk(script, dir, cli, Map.of());
        assertEquals(0, base.exit(), "ok.sh must exit 0: " + base.out());
        List<String> lines = base.out().lines().toList();
        for (String expected : List.of("nexus_env_name_count=5", "nexus_env_names_outside_allowlist=0",
                "scratch_roundtrip=true", "cli_read_exit=0", "cli_admin_write_exit=3",
                "validation_marker_line=present")) {
            assertEquals(1, count(lines, expected), expected + " must appear exactly once in: " + base.out());
        }
        assertBooleanLine(lines, "home_in_scratch");
        assertBooleanLine(lines, "root_fs_writable");

        Outcome leak = runOk(script, dir, cli, Map.of("NEXUS_EXTRA_PROBE", "x"));
        assertEquals(0, leak.exit(), "ok.sh must exit 0 with a sixth name: " + leak.out());
        List<String> leakLines = leak.out().lines().toList();
        assertEquals(1, count(leakLines, "nexus_env_name_count=6"), leak.out());
        assertEquals(1, count(leakLines, "nexus_env_names_outside_allowlist=1"), leak.out());
    }

    // ---- K09 -------------------------------------------------------------------------------------------------

    @Test
    void k09LoopOverTheCapturedOutputCountsEveryMachineIndependentLineOnce(@TempDir Path dir) throws Exception {
        assumeBash();
        String doc = readChecklist();
        List<String> k09 = k09Lines(doc);
        assertEquals(expectedOutputLines(doc), k09,
                "the K09 list and the 'Expected output lines' paragraph must name the same lines");
        assertEquals(8, k09.size());
        for (String podLine : POD_DEPENDENT) {
            assertTrue(k09.contains(podLine), "K09 must check the pod-dependent line " + podLine);
        }

        Path script = write(dir, "ok.sh", heredoc(doc, "ok.sh"));
        Outcome ok = runOk(script, dir, stubCli(dir), Map.of());
        assertEquals(0, ok.exit(), ok.out());
        Files.writeString(dir.resolve("ok.out"), ok.out(), StandardCharsets.UTF_8);

        // the checklist's own loop, run as written
        Matcher loop = Pattern.compile("(?s)for l in .*?; done").matcher(doc);
        assertTrue(loop.find(), "K09 loop not found");
        Outcome verdict = run(List.of("bash", "-c", loop.group()), Map.of("WORK", dir.toString(), "PATH", path()), dir);
        assertEquals(0, verdict.exit(), verdict.out());
        Map<String, String> counts = new LinkedHashMap<>();
        for (String line : verdict.out().lines().toList()) {
            String[] parts = line.split(" -> ");
            assertEquals(2, parts.length, "unexpected K09 output line: " + line);
            counts.put(parts[0], parts[1].trim());
        }
        assertEquals(k09.size(), counts.size(), "the loop must print one line per expected line: " + verdict.out());
        for (String l : k09) {
            String name = l.substring(0, l.indexOf('='));
            String count = counts.get(name);
            if (POD_DEPENDENT.contains(l)) {
                assertTrue("0".equals(count) || "1".equals(count), name + " count is " + count);
            } else {
                assertEquals("1", count, "K09 would count " + l + " " + count + " times");
            }
        }
    }

    @Test
    void warnScriptBuilderMakesAnAssignmentWithAProbeValueAndNoLiteralExistsInTheChecklist(@TempDir Path dir)
            throws Exception {
        assumeBash();
        String doc = readChecklist();
        String name = "api" + "_key";
        for (String line : doc.lines().toList()) {
            assertFalse(line.contains(name + "=") || line.contains(name + "=\""),
                    "a secret-shaped literal must not exist in the checklist: " + line.replace(name, "<name>"));
        }
        Path warn = build(doc, dir, "warn.sh");
        List<String> lines = Files.readAllLines(warn, StandardCharsets.UTF_8);
        assertTrue(lines.size() >= 3, "warn.sh must have a shebang, an assignment and a command");
        assertTrue(Pattern.compile("^" + name + "=\"probe-\\d+\"$").matcher(lines.get(1)).matches(),
                "line 2 of warn.sh must assign a probe- value to the concatenated name");
    }

    // ---- scripts that are never run --------------------------------------------------------------------------

    @Test
    void egressScriptIsStaticallyBoundedToTheDocumentationAddress() throws Exception {
        String body = heredoc(readChecklist(), "egress.sh");
        Matcher ips = Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b").matcher(body);
        int found = 0;
        while (ips.find()) {
            found++;
            assertEquals("192.0.2.1", ips.group(), "egress.sh may name only the RFC 5737 address");
        }
        assertTrue(found >= 1, "egress.sh names no address");
        Matcher targets = Pattern.compile("/dev/tcp/([^/\\s'\"]+)/").matcher(body);
        int tcp = 0;
        while (targets.find()) {
            tcp++;
            assertEquals("192.0.2.1", targets.group(1));
        }
        assertEquals(1, tcp, "egress.sh must make exactly one TCP attempt");
        assertTrue(body.contains("timeout 5 "), "the attempt must be bounded by timeout 5");
        assertTrue(body.contains("egress_probe=CONNECTED"));
        assertTrue(body.contains("egress_probe=NOT_CONNECTED"));
    }

    @Test
    void slowScriptSleepsTenTimesTheTimeoutTheChecklistRegistersItWith() throws Exception {
        String doc = readChecklist();
        String builder = printfBuilders(doc, "slow.sh").get(0);
        Matcher sleep = Pattern.compile("sleep (\\d+)").matcher(builder);
        assertTrue(sleep.find(), "slow.sh must sleep");
        int sleepSeconds = Integer.parseInt(sleep.group(1));
        assertFalse(sleep.find(), "slow.sh must sleep exactly once");
        Matcher timeout = Pattern.compile("script-add \"\\$WORK/slow\\.sh\"[^\\n|]*?--timeout (\\d+)").matcher(doc);
        assertTrue(timeout.find(), "the checklist must register slow.sh with --timeout");
        int timeoutSeconds = Integer.parseInt(timeout.group(1));
        assertFalse(timeout.find(), "slow.sh must be registered once");
        assertEquals(timeoutSeconds * 10, sleepSeconds, "the sleep must be ten times the registered timeout");
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    private static Outcome runOk(Path script, Path dir, Path cli, Map<String, String> extra) throws Exception {
        Path home = dir.resolve("home");
        Map<String, String> env = new LinkedHashMap<>();
        env.put("PATH", path());
        env.put("HOME", home.toString());
        env.put("NEXUS_SCRIPT_ID", "11111111-2222-4333-8444-555555555555");
        env.put("NEXUS_RUN_ID", "run-0001");
        env.put("NEXUS_CLI", cli.toString());
        env.put("NEXUS_CLI_HOME", dir.resolve("cli-home").toString());
        env.put("NEXUS_CREDENTIALS_FILE", dir.resolve("credentials").toString());
        env.putAll(extra);
        assertTrue(env.keySet().stream().filter(k -> k.startsWith("NEXUS_")).toList().containsAll(ALLOWLIST));
        return run(List.of("bash", script.toString()), env, dir);
    }

    private static Path stubCli(Path dir) throws IOException {
        Path cli = dir.resolve("stub-cli.sh");
        Files.writeString(cli, "#!/bin/bash\ncase \"${1:-}\" in\n  session) exit 0;;\n  script-disable) exit 3;;\n"
                + "  *) exit 1;;\nesac\n", StandardCharsets.UTF_8);
        assertTrue(cli.toFile().setExecutable(true), "stub CLI must be executable");
        return cli;
    }

    /** Runs with a cleaned environment (the {@code env -i} form) holding exactly {@code env}; null keeps PATH only. */
    private static Outcome run(List<String> command, Map<String, String> env, Path workDir) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(command).directory(workDir.toFile()).redirectErrorStream(true);
        pb.environment().clear();
        pb.environment().put("PATH", path());
        if (env != null) {
            pb.environment().putAll(env);
        }
        Process p = pb.start();
        p.getOutputStream().close();
        byte[] out = p.getInputStream().readAllBytes();
        if (!p.waitFor(60, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            fail("timed out: " + command);
        }
        return new Outcome(p.exitValue(), new String(out, StandardCharsets.UTF_8));
    }

    private static String path() {
        String path = System.getenv("PATH");
        return path == null || path.isBlank() ? "/usr/bin:/bin" : path;
    }

    private static void assumeBash() {
        boolean available;
        try {
            available = run(List.of("bash", "-c", "exit 0"), null, Path.of("").toAbsolutePath()).exit() == 0;
        } catch (Exception e) {
            available = false;
        }
        assumeTrue(available, "bash is not on the PATH");
    }

    private static void assertBooleanLine(List<String> lines, String name) {
        int t = count(lines, name + "=true");
        int f = count(lines, name + "=false");
        assertEquals(1, t + f, name + " must print exactly one true/false line, got " + lines);
    }

    private static int count(List<String> lines, String exact) {
        return (int) lines.stream().filter(exact::equals).count();
    }

    private static Path write(Path dir, String name, String body) throws IOException {
        Path file = dir.resolve(name);
        Files.writeString(file, body + "\n", StandardCharsets.UTF_8);
        return file;
    }

    /** Runs the checklist's own printf builder line with WORK set to dir and returns the file it produced. */
    private static Path build(String doc, Path dir, String name) throws Exception {
        String line = printfBuilders(doc, name).get(0);
        Outcome built = run(List.of("bash", "-c", line), Map.of("WORK", dir.toString(), "PATH", path()), dir);
        assertEquals(0, built.exit(), "builder for " + name + " failed: " + built.out());
        Path file = dir.resolve(name);
        assertTrue(Files.isRegularFile(file), "builder for " + name + " produced no file");
        return file;
    }

    private static List<String> printfBuilders(String doc, String name) {
        List<String> found = new ArrayList<>();
        Matcher m = PRINTF_BUILDER.matcher(doc);
        while (m.find()) {
            if (m.group(1).equals(name)) {
                found.add(m.group());
            }
        }
        return found;
    }

    private static String heredoc(String doc, String name) {
        Matcher m = HEREDOC.matcher(doc);
        while (m.find()) {
            if (m.group(1).equals(name)) {
                return m.group(2);
            }
        }
        fail("the checklist does not build " + name);
        return null;
    }

    /** The quoted lines of the K09 {@code for l in ...; do} header. */
    private static List<String> k09Lines(String doc) {
        Matcher header = Pattern.compile("(?s)for l in (.*?); do\\n").matcher(doc);
        assertTrue(header.find(), "K09 loop header not found");
        String list = header.group(1).replace("\\\n", " ");
        List<String> lines = new ArrayList<>();
        Matcher q = Pattern.compile("'([^']*)'").matcher(list);
        while (q.find()) {
            lines.add(q.group(1));
        }
        return lines;
    }

    /** The {@code name=value} spans of the "Expected output lines:" paragraph of script (a). */
    private static List<String> expectedOutputLines(String doc) {
        int from = doc.indexOf("Expected output lines:");
        assertTrue(from >= 0, "'Expected output lines' paragraph not found");
        int to = doc.indexOf("\n\n", from);
        assertTrue(to > from);
        List<String> lines = new ArrayList<>();
        Matcher m = Pattern.compile("`([A-Za-z_]+=[^`]+)`").matcher(doc.substring(from, to));
        while (m.find()) {
            lines.add(m.group(1));
        }
        return lines;
    }

    private static String readChecklist() throws Exception {
        return Files.readString(locate(CHECKLIST), StandardCharsets.UTF_8);
    }

    private static Path locate(String repoRelative) {
        Path dir = Path.of("").toAbsolutePath();
        for (Path p = dir; p != null; p = p.getParent()) {
            Path candidate = p.resolve(repoRelative);
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        fail(repoRelative + " was not found in any parent of " + dir
                + ": the document moved or was renamed; this test must follow it, not silently pass");
        return null;
    }
}
