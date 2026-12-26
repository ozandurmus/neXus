package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * The Cisco router command trial is started by hand only (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md): the only
 * production code that names the job is its definition, its admission, its claim and execution, the diagnostics route and the
 * product CLI. No schedule, trigger or other job is among them, and only the diagnostics route calls its admission.
 */
class RouterTrialStartedByHandFenceTest {
    private static final Path UI2 = Path.of(System.getProperty("user.dir")).getParent();
    private static final Pattern NAMES_THE_JOB = Pattern.compile(
            "RouterCommandTrial\\.CAPABILITY|\"router_command_trial\"|\\bRouterTrialService\\b");

    private static List<String> filesMatching(Pattern pattern) throws IOException {
        List<String> found = new ArrayList<>();
        try (Stream<Path> modules = Files.list(UI2)) {
            for (Path module : modules.filter(path -> Files.isDirectory(path.resolve("src/main/java"))).toList()) {
                try (Stream<Path> files = Files.walk(module.resolve("src/main/java"))) {
                    for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                        if (pattern.matcher(Files.readString(file)).find()) found.add(file.getFileName().toString());
                    }
                }
            }
        }
        return found.stream().sorted().toList();
    }

    @Test
    void onlyTheHandStartedPathNamesTheJob() throws IOException {
        // CiscoRouterRead only counts the trial's login among the router logins a refusal holds.
        assertEquals(List.of("CiscoRouterRead.java", "DeviceCompositionConfiguration.java", "DeviceReadsCli.java", "DiagnosticController.java",
                "RouterCommandTrial.java", "RouterCommandTrialJobExecutor.java", "RouterTrialJobs.java",
                "RouterTrialService.java", "TopologyMeasurementTargets.java", "WorkerClaimLoop.java"),
                filesMatching(NAMES_THE_JOB));
    }

    @Test
    void onlyTheDiagnosticsRouteStartsIt() throws IOException {
        assertEquals(List.of("DiagnosticController.java", "RouterTrialService.java"),
                filesMatching(Pattern.compile("\\bRouterTrialService\\b")));
    }
}
