package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;

/**
 * Vertical fences per module pair in {@code service} (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md step 6).
 *
 * <p>{@code ui2/MODULE_MAP.yaml} gives each module its service packages (the {@code gradle: service} rules). This test
 * reads those rules, so the map stays the one owner, and holds three things over the compiled classes:</p>
 * <ol>
 *   <li><b>Pair fence.</b> A class in the service packages of module A depends on a class in the service packages of
 *       module B only along an edge listed in {@link #KNOWN_EDGES}. Every other ordered pair is closed. A new edge
 *       fails the test; so does a listed edge that no longer exists (the list only shrinks).</li>
 *   <li><b>Controllers live in their module.</b> {@code service.api} holds only the platform-shared controllers
 *       named in {@link #PLATFORM_API}; a controller of a module belongs in that module's package. A new class in
 *       {@code service.api} fails until it is either moved or added to the list on purpose.</li>
 *   <li><b>No module package depends on {@code service.api}.</b> The platform controllers sit above the modules.</li>
 * </ol>
 *
 * <p>Platform packages (everything the map gives to platform-shared: security, privacy, boot, api, ...) are not a
 * module here; modules may use them and they may use any module.</p>
 */
class ServiceModuleVerticalFenceTest {

    private static final String SERVICE = "com.securityexpert.nexus.ui2.service.";
    private static final String API = SERVICE + "api";
    private static final Path MAP = Paths.get(System.getProperty("user.dir")).getParent().resolve("MODULE_MAP.yaml");
    private static final Pattern SERVICE_RULE = Pattern.compile(
            "^\\s*-\\s*\\{gradle:\\s*service,\\s*package:\\s*service/([\\w/]+)/,\\s*module:\\s*([\\w-]+)[,}]");

    /**
     * Ordered module pairs that depend on each other today, with the reason. Each is a coupling to remove, not a
     * design to extend; removing the last use of one makes the stale-edge check fail until the line is deleted.
     */
    private static final Map<String, String> KNOWN_EDGES = knownEdges();

    private static Map<String, String> knownEdges() {
        Map<String, String> edges = new TreeMap<>();
        edges.put("backup -> configuration", "BackupDeviationController reads the major-deviation services and the ASA config-relation view that live in service.device.configuration");
        edges.put("compliance -> configuration", "ComplianceService reads the configuration query service and its device list entries");
        edges.put("configuration -> devices", "ConfigurationController and ClusterMemberDiffController use the device workspace affordance evaluator and ClusterMemberDiffService (service.device)");
        edges.put("configuration -> reporting", "ConfigurationController renders its CSV export with the report CsvReportRenderer");
        edges.put("devices -> configuration", "OnboardingFlowService starts the first configuration collection through ConfigurationCollectService");
        edges.put("operations -> backup", "ScriptScheduler uses the backup schedule-due calculation");
        edges.put("operations -> devices", "ScriptExecutionController uses the device workspace affordance evaluator");
        edges.put("operations -> policy", "PathValidationPlanner plans from the path analysis result shapes (service.pathanalysis, policy)");
        edges.put("policy -> operations", "PathValidationController (the validate route) uses the validation service (service.pathanalysis.validation)");
        edges.put("policy -> reporting", "the zone matrix evidence appendix builds report sections and tables (service.report)");
        edges.put("reporting -> configuration", "AdminAccountsReportBuilder reads the configuration query service");
        edges.put("reporting -> devices", "the lifecycle and licensing report reads the fleet snapshot and the lifecycle service");
        edges.put("reporting -> operations", "JooqReportData reads the failover units summary (CpFailoverService)");
        edges.put("tools -> policy", "Packet Analysis correlates device events with the change feed and reads the policy query service (service.changes, service.policy)");
        edges.put("reporting -> policy", "report builders read the cutover, zone matrix and policy summaries; reports are the cross-module consumer by design");
        return edges;
    }

    /** Controllers and web advice that belong to the shared platform and stay in {@code service.api}. */
    private static final Set<String> PLATFORM_API = Set.of(
            "AuditLogController",
            "DatabaseBusyAdvice",
            "DirectorySettingsController",
            "EstateAsOfController",
            "GlobalSearchController",
            "HeapExhaustedAdvice",
            "JobCancellationController",
            "JobLiveController",
            "JobLiveResponse",
            "JobLogController",
            "JobReconciliationController",
            "JobTranscriptController",
            "JobTranscriptReader",
            "JobWindowAdvice",
            "JobWindowController",
            "LocalAuthModeController",
            "LocalIdentityAdministrationController",
            "LocalPasswordPolicyController",
            "LoginController",
            "LoginResolveController",
            "MachineSessionController",
            "NotificationController",
            "NotificationSettingsController",
            "OverviewController",
            "PasswordChangeController",
            "ProjectPlanController",
            "RbacRoleController",
            "RoleBindingAdminController",
            "SamlLoginController",
            "SamlSettingsController",
            "ScheduledJobsController",
            "SecurityScanSummaryController",
            "SessionAdminController",
            "SessionCookieWriter",
            "SessionLogoutController",
            "SessionStatusController",
            "SystemStatusController",
            "TargetSummaryController",
            // A devices controller by route (credentials). It stays only because the path of its test is pinned by the
            // secret-scan baseline (security/baseline.yaml) and the gitleaks allowlist; moving the pair needs a
            // security-owned change. Delete this line when the pair moves to service.device.
            "CredentialAdministrationController");

    private static JavaClasses classes;
    private static Map<String, String> packageToModule;

    @BeforeAll
    static void importClasses() throws IOException {
        classes = Ui2ArchitectureTest.productionClasses();
        assertFalse(classes.isEmpty());
        packageToModule = servicePackagesByModule();
    }

    static Map<String, String> servicePackagesByModule() throws IOException {
        Map<String, String> out = new TreeMap<>();
        for (String line : Files.readAllLines(MAP)) {
            Matcher m = SERVICE_RULE.matcher(line);
            if (m.find()) out.put(SERVICE + m.group(1).replace('/', '.'), m.group(2));
        }
        return out;
    }

    /** The module owning a service class by the longest matching mapped package, or null for platform code. */
    private static String moduleOf(JavaClass c) {
        String pkg = c.getPackageName();
        String best = null;
        for (String candidate : packageToModule.keySet()) {
            if ((pkg.equals(candidate) || pkg.startsWith(candidate + "."))
                    && (best == null || candidate.length() > best.length())) {
                best = candidate;
            }
        }
        return best == null ? null : packageToModule.get(best);
    }

    private static boolean inService(JavaClass c) {
        return c.getPackageName().startsWith(SERVICE);
    }

    @Test
    void theMapGivesEveryModuleItsServicePackagesAndTheyExist() {
        Set<String> modules = new TreeSet<>(packageToModule.values());
        // Module structure step 2: sanitizer and reporting left tools (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 9 row 2).
        assertEquals(Set.of("policy", "backup", "devices", "configuration", "compliance", "operations", "tools", "sanitizer",
                "reporting", "change"),
                modules, "every module of the map owns at least one service package");
        for (String pkg : packageToModule.keySet()) {
            assertTrue(classes.stream().anyMatch(c -> c.getPackageName().equals(pkg)
                    || c.getPackageName().startsWith(pkg + ".")), "MODULE_MAP.yaml maps " + pkg + " but it holds no class");
        }
    }

    @Test
    void noModulePairDependsOnAnotherExceptAlongAKnownEdge() {
        Map<String, List<String>> found = new TreeMap<>();
        for (JavaClass from : classes) {
            if (!inService(from)) continue;
            String a = moduleOf(from);
            if (a == null) continue;
            for (Dependency d : from.getDirectDependenciesFromSelf()) {
                JavaClass to = d.getTargetClass();
                if (!inService(to)) continue;
                String b = moduleOf(to);
                if (b == null || b.equals(a)) continue;
                found.computeIfAbsent(a + " -> " + b, k -> new ArrayList<>())
                        .add(from.getSimpleName() + " uses " + to.getSimpleName());
            }
        }
        List<String> problems = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : found.entrySet()) {
            if (!KNOWN_EDGES.containsKey(e.getKey())) {
                List<String> sample = new ArrayList<>(new TreeSet<>(e.getValue()));
                problems.add("NEW EDGE " + e.getKey() + " (" + sample.size() + " uses), e.g. "
                        + sample.subList(0, Math.min(8, sample.size())));
            }
        }
        for (String edge : KNOWN_EDGES.keySet()) {
            if (!found.containsKey(edge)) problems.add("STALE EDGE " + edge + " no longer exists: delete it from KNOWN_EDGES");
        }
        assertTrue(problems.isEmpty(), String.join("\n", problems));
    }

    @Test
    void serviceApiHoldsOnlyThePlatformControllers() {
        Set<String> present = new TreeSet<>();
        for (JavaClass c : classes) {
            if (c.getPackageName().equals(API) && !c.isNestedClass() && !c.isAnonymousClass()) present.add(c.getSimpleName());
        }
        Set<String> unexpected = new TreeSet<>(present);
        unexpected.removeAll(PLATFORM_API);
        assertTrue(unexpected.isEmpty(), "service.api holds only platform-shared classes; move these into the package of"
                + " their module (MODULE_MAP.yaml gradle: service rules) or add them to PLATFORM_API on purpose: " + unexpected);
        Set<String> gone = new TreeSet<>(PLATFORM_API);
        gone.removeAll(present);
        assertTrue(gone.isEmpty(), "PLATFORM_API names classes that no longer exist in service.api: " + gone);
    }

    @Test
    void noModulePackageDependsOnTheServiceApiPackage() {
        List<String> uses = new ArrayList<>();
        for (JavaClass from : classes) {
            if (!inService(from) || moduleOf(from) == null) continue;
            for (Dependency d : from.getDirectDependenciesFromSelf()) {
                if (d.getTargetClass().getPackageName().equals(API)) {
                    uses.add(from.getSimpleName() + " uses " + d.getTargetClass().getSimpleName());
                }
            }
        }
        assertTrue(uses.isEmpty(), "a module package depends on the platform controllers in service.api: "
                + new TreeSet<>(uses));
    }
}
