package com.securityexpert.nexus.ui2.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.tngtech.archunit.core.domain.JavaCall;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.properties.HasName;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead;
import com.securityexpert.nexus.ui2.jobs.pathvalidation.HopPlan;
import com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation;
import com.securityexpert.nexus.ui2.worker.confirm.WorkerClaimLoop;

/**
 * Path analysis stage A6 (PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md rows 2-5; AGENTS.md "No Browser -> device path"): the
 * browser can never supply command text. The API and the service planner only produce a plan of values; the approved
 * literal is assembled from a plan in the worker alone, and only by {@link PathValidation}'s validating builders.
 */
class PathValidationFenceTest {

    private static final String VALIDATION = "com.securityexpert.nexus.ui2.service.pathanalysis.validation..";
    private static final String CONTROLLER = "com.securityexpert.nexus.ui2.service.pathanalysis.PathValidationController";
    private static final String WORKER = "com.securityexpert.nexus.ui2.worker.pathvalidation..";
    private static final String BUILDERS = "cpRouteGet|panFibLookup|panSecurityPolicyMatch|panNatPolicyMatch";

    private static final JavaClasses classes = Ui2ArchitectureTest.productionClasses();

    @Test
    void onlyTheWorkerAssemblesAnApprovedLiteralAndTheApiNeverReachesATransport() {
        assertTrue(classes.stream().anyMatch(c -> c.getName().equals(CONTROLLER)), "vacuous: no controller imported");
        assertTrue(classes.stream().anyMatch(c -> c.getPackageName().startsWith(WORKER.replace("..", ""))),
                "vacuous: no worker class imported");
        noClasses().that().resideOutsideOfPackages(WORKER, "com.securityexpert.nexus.ui2.jobs.pathvalidation..")
                .should().callMethodWhere(JavaCall.Predicates.target(HasName.Predicates.nameMatching(BUILDERS))
                        .and(JavaCall.Predicates.target(com.tngtech.archunit.core.domain.properties.HasOwner.Predicates
                                .With.owner(com.tngtech.archunit.base.DescribedPredicate.describe("PathValidation",
                                        owner -> owner.getName().equals(PathValidation.class.getName()))))))
                .because("command text exists only in the worker, built from a validated plan, never in the API")
                .check(classes);
        noClasses().that().resideInAPackage(VALIDATION).or().haveFullyQualifiedName(CONTROLLER)
                .should().dependOnClassesThat().resideInAnyPackage("..ui2.worker..", "..jobs.transport..",
                        "..jobs.diagnostic..")
                .because("the API admits typed jobs; it never contacts a device or uses the diagnostic_read catalog")
                .check(classes);
    }

    @Test
    void aPlanCarriesValuesNeverACommandGateOrFreeTextField() {
        Set<String> components = Arrays.stream(HopPlan.class.getRecordComponents()).map(c -> c.getName())
                .collect(java.util.stream.Collectors.toSet());
        Set<String> expect = Arrays.stream(HopPlan.Expect.class.getRecordComponents()).map(c -> c.getName())
                .collect(java.util.stream.Collectors.toSet());
        for (String name : components) {
            assertFalse(name.toLowerCase().matches(".*(command|cmd|gate|literal|template|argv|script|note|free|raw).*"), name);
        }
        for (String name : expect) {
            assertFalse(name.toLowerCase().matches(".*(command|cmd|gate|literal|template|argv|script|note|free|raw).*"), name);
        }
    }

    @Test
    void theControllerAcceptsOnlyTheQueryFieldsAndABranchId() throws Exception {
        String source = Files.readString(ui2Root().resolve(
                "service/src/main/java/com/securityexpert/nexus/ui2/service/pathanalysis/PathValidationController.java"));
        Matcher removed = Pattern.compile("rest\\.remove\\(\"([a-z_]+)\"\\)").matcher(source);
        List<String> own = removed.results().map(m -> m.group(1)).toList();
        assertEquals(List.of("branch_id"), own, "the one field beyond the A5a query");
        assertTrue(source.contains("PathAnalysisController.parse(rest)"), "the rest goes through the A5a strict parser");
        String query = Files.readString(ui2Root().resolve(
                "service/src/main/java/com/securityexpert/nexus/ui2/service/pathanalysis/PathAnalysisController.java"));
        assertTrue(query.contains("private static final Set<String> FIELDS = Set.of(\"src\", \"dst\", \"protocol\", \"port\", "
                + "\"ingress_node_id\",\n            \"ingress_interface_name\", \"edge_mode\");"), "the A5a field set is unchanged");
    }

    @Test
    void theGatesAreNeverInTheDiagnosticReadCatalogAndThePlatformClaimsTheJob() {
        var rows = GateRegistryFixtureLoader.loadFromStream(getClass().getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        GateRegistryPort gates = key -> rows.stream().filter(r -> r.key().equals(key)).toList();
        for (String vendor : List.of("check_point", "palo_alto")) {
            for (String model : new String[] {null, "", "synthetic-model"}) {
                assertTrue(DiagnosticRead.commands(vendor, "gateway", model, gates).stream()
                        .noneMatch(c -> PathValidation.GATE_IDS.contains(c.gateId())), vendor);
                for (String gate : PathValidation.GATE_IDS)
                    assertTrue(DiagnosticRead.resolve(vendor, "gateway", model, gate, "203.0.113.10", gates).isEmpty(), gate);
            }
        }
        assertTrue(WorkerClaimLoop.claimCapabilities("general", false).contains(PathValidation.CAPABILITY));
        assertFalse(WorkerClaimLoop.claimCapabilities("policy", false).contains(PathValidation.CAPABILITY));
        assertEquals("DIAGNOSTIC", WorkerClaimLoop.purposeOf(PathValidation.CAPABILITY));
    }

    @Test
    void v188KeepsEveryV178ModuleMappingAndAddsPathValidationToDiagnosticsOnly() throws Exception {
        Path migrations = ui2Root().resolve("service/src/main/resources/db/migration");
        String before = caseBody(Files.readString(migrations.resolve("V178__pan_config_sync_remediation.sql")));
        String after = caseBody(Files.readString(migrations.resolve("V188__path_analysis_validation.sql")));
        assertEquals(before.replace("'cp_spike_layout_review') THEN 'diagnostics'",
                "'cp_spike_layout_review','path_validation') THEN 'diagnostics'"), after);
        // V207 (credential canary, PO 2026-11-11) is V188's mapping plus one backup capability and nothing else.
        String v207 = caseBody(Files.readString(migrations.resolve("V207__credential_failure_alert.sql")));
        assertEquals(after.replace("'fgt_config_backup') THEN 'backup'", "'fgt_config_backup','credential_canary') THEN 'backup'"), v207);
        // V212 (Cisco ASA failover readiness) is V207's mapping plus one failover capability and nothing else.
        String v212 = caseBody(Files.readString(migrations.resolve("V212__asa_failover_readiness.sql")));
        assertEquals(v207.replace("'pan_failover_config_sync') THEN 'failover'", "'pan_failover_config_sync','asa_cluster_failover') THEN 'failover'"), v212);
        // V247 (FortiGate failover readiness) is V212's mapping plus one failover capability and nothing else.
        String v247 = caseBody(Files.readString(migrations.resolve("V247__fgt_failover_readiness.sql")));
        assertEquals(v212.replace("'asa_cluster_failover') THEN 'failover'", "'asa_cluster_failover','fgt_failover_readiness') THEN 'failover'"), v247);
        // V252 (static route R0 preview) is V247's mapping plus one diagnostics capability and nothing else.
        String v252 = caseBody(Files.readString(migrations.resolve("V252__static_route_r0_preview.sql")));
        assertEquals(v247.replace("'path_validation') THEN 'diagnostics'", "'path_validation','static_route_preview') THEN 'diagnostics'"), v252);
        // V258 (Script Execution slice 2) is route R0's V252 mapping plus script_run -> script_runner and nothing else.
        String v258 = caseBody(Files.readString(migrations.resolve("V258__script_execution_slice2.sql")));
        assertEquals(v252.replace("WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'",
                "WHEN capability = 'packet_analysis_run' THEN 'packet_analysis' WHEN capability = 'script_run' THEN 'script_runner'"),
                v258);
        // V297 (FortiGate failover execution, PO 2026-12-02) is V258's mapping plus one failover capability and nothing else.
        String v297 = caseBody(Files.readString(migrations.resolve("V297__fgt_failover_execution.sql")));
        assertEquals(v258.replace("'fgt_failover_readiness') THEN 'failover'", "'fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'"), v297);
        // V363 (module independence phase 2 step 5, C-3) is V297's mapping plus the four support bundle capabilities in the
        // diagnostics branch (they returned NULL, so the claim fence refused them) and nothing else.
        String refresh;
        try (var found = Files.list(migrations)) {
            // Found by name: the ship may renumber a lane's migration.
            refresh = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__module_role_grants_since_v253_and_support_bundle_module.sql")).findFirst().orElseThrow();
        }
        String v363 = caseBody(Files.readString(migrations.resolve(refresh)));
        assertEquals(v297.replace("'static_route_preview') THEN 'diagnostics'",
                "'static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle') THEN 'diagnostics'"),
                v363);
        // V396 (Cisco Nexus command measurement, PO 2026-12-16) is V363's mapping plus one diagnostics capability and nothing else.
        String nexus;
        try (var found = Files.list(migrations)) {
            nexus = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__nexus_command_measurement.sql")).findFirst().orElseThrow();
        }
        String nexusBody = caseBody(Files.readString(migrations.resolve(nexus)));
        assertEquals(v363.replace("'fgt_support_bundle') THEN 'diagnostics'",
                "'fgt_support_bundle','nexus_command_measurement') THEN 'diagnostics'"),
                nexusBody);
        // V404 (Check Point hit-count retention measurement, PO 2026-12-16) is V396's mapping plus one diagnostics capability and nothing else.
        String retention;
        try (var found = Files.list(migrations)) {
            retention = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__cp_hitcount_retention_measurement.sql")).findFirst().orElseThrow();
        }
        String retentionBody = caseBody(Files.readString(migrations.resolve(retention)));
        assertEquals(nexusBody.replace("'nexus_command_measurement') THEN 'diagnostics'",
                "'nexus_command_measurement','cp_hitcount_retention_measurement') THEN 'diagnostics'"),
                retentionBody);
        // V408 (F5 BIG-IP command measurement, PO 2026-12-17) is V404's mapping plus one diagnostics capability and nothing else.
        String f5;
        try (var found = Files.list(migrations)) {
            f5 = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__f5_bigip_command_measurement.sql")).findFirst().orElseThrow();
        }
        String f5Body = caseBody(Files.readString(migrations.resolve(f5)));
        assertEquals(retentionBody.replace("'cp_hitcount_retention_measurement') THEN 'diagnostics'",
                "'cp_hitcount_retention_measurement','f5_bigip_command_measurement') THEN 'diagnostics'"),
                f5Body);
        // V410 (Cisco ACI APIC command measurement, PO 2026-12-17) is V408's mapping plus one diagnostics capability and nothing else.
        String apic;
        try (var found = Files.list(migrations)) {
            apic = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__apic_command_measurement.sql")).findFirst().orElseThrow();
        }
        assertEquals(f5Body.replace("'f5_bigip_command_measurement') THEN 'diagnostics'",
                "'f5_bigip_command_measurement','apic_command_measurement') THEN 'diagnostics'"),
                caseBody(Files.readString(migrations.resolve(apic))));
        // V421 (Citrix ADC command measurement, PO 2026-12-23) is V410's mapping plus one diagnostics capability and nothing else.
        String citrix;
        try (var found = Files.list(migrations)) {
            citrix = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__citrix_adc_command_measurement.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(apic))).replace("'apic_command_measurement') THEN 'diagnostics'",
                "'apic_command_measurement','citrix_adc_command_measurement') THEN 'diagnostics'"),
                caseBody(Files.readString(migrations.resolve(citrix))));
        // V437 (F5 BIG-IP measurement over SSH, PO 2026-12-24) is V421's mapping plus one diagnostics capability and nothing else.
        String f5Ssh;
        try (var found = Files.list(migrations)) {
            f5Ssh = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__f5_bigip_ssh_measurement.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(citrix))).replace("'citrix_adc_command_measurement') THEN 'diagnostics'",
                "'citrix_adc_command_measurement','f5_bigip_ssh_measurement') THEN 'diagnostics'"),
                caseBody(Files.readString(migrations.resolve(f5Ssh))));
        // V442 (Cisco Nexus switch regular read, PO 2026-12-24) is V437's mapping plus the two switch capabilities in the
        // inventory branch and nothing else.
        String nxosSwitch;
        try (var found = Files.list(migrations)) {
            nxosSwitch = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__nxos_switch_regular_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(f5Ssh))).replace("'device_confirm_fortigate',",
                "'device_confirm_fortigate','device_confirm_cisco_nxos','nxos_inventory_read',"),
                caseBody(Files.readString(migrations.resolve(nxosSwitch))));
        // V443 (Cisco ACI APIC confirm and regular read, PO 2026-12-24) is V442's mapping plus the confirm in the inventory
        // branch and the read in the diagnostics branch, and nothing else.
        String apicRead;
        try (var found = Files.list(migrations)) {
            apicRead = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__apic_topology_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(nxosSwitch)))
                .replace("'device_confirm_fortigate',", "'device_confirm_fortigate','device_confirm_cisco_apic',")
                .replace("'apic_command_measurement',", "'apic_command_measurement','apic_topology_read',"),
                caseBody(Files.readString(migrations.resolve(apicRead))));
        // V445 (Cisco Nexus configuration text read, PO 2026-12-24) is V443's mapping plus that one capability in the
        // configuration branch, and nothing else.
        String nxosConfig;
        try (var found = Files.list(migrations)) {
            nxosConfig = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__nxos_configuration_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(apicRead))).replace("'proxysg_configuration_collect') THEN",
                "'proxysg_configuration_collect','nxos_configuration_read') THEN"),
                caseBody(Files.readString(migrations.resolve(nxosConfig))));
        // V446 (NetScaler confirm and regular read, PO 2026-12-24) is V445's mapping plus the confirm in the inventory branch and
        // the read in the diagnostics branch, and nothing else.
        String netscalerRead;
        try (var found = Files.list(migrations)) {
            netscalerRead = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__netscaler_topology_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(nxosConfig)))
                .replace("'device_confirm_cisco_apic',", "'device_confirm_cisco_apic','device_confirm_citrix_adc',")
                .replace("'citrix_adc_command_measurement',", "'citrix_adc_command_measurement','netscaler_topology_read',"),
                caseBody(Files.readString(migrations.resolve(netscalerRead))));
        // V453 (F5 BIG-IP enrolment confirm, PO 2026-12-25) is V446's mapping plus the confirm in the inventory branch, and
        // nothing else.
        String f5Confirm;
        try (var found = Files.list(migrations)) {
            f5Confirm = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__f5_bigip_confirm.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(netscalerRead)))
                .replace("'device_confirm_citrix_adc',", "'device_confirm_citrix_adc','device_confirm_f5_bigip',"),
                caseBody(Files.readString(migrations.resolve(f5Confirm))));
        // V455 (F5 BIG-IP regular read, PO 2026-12-25) is V453's mapping plus the read in the diagnostics branch, and nothing
        // else.
        String f5Read;
        try (var found = Files.list(migrations)) {
            f5Read = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__f5_bigip_topology_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(f5Confirm)))
                .replace("'f5_bigip_ssh_measurement'", "'f5_bigip_ssh_measurement','f5_bigip_topology_read'"),
                caseBody(Files.readString(migrations.resolve(f5Read))));
        // V456 (Cisco router command trial, PO 2026-12-26) is V455's mapping plus one diagnostics capability and nothing else.
        String routerTrial;
        try (var found = Files.list(migrations)) {
            routerTrial = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__router_command_trial.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(f5Read)))
                .replace("'f5_bigip_topology_read'",
                        "'f5_bigip_topology_read','router_command_trial'"),
                caseBody(Files.readString(migrations.resolve(routerTrial))));
        // V459 (Cisco router regular read, PO 2026-12-26) is V456's mapping plus the router confirm and read in the inventory
        // branch and nothing else.
        String routerRead;
        try (var found = Files.list(migrations)) {
            routerRead = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__cisco_router_regular_read.sql")).findFirst().orElseThrow();
        }
        assertEquals(caseBody(Files.readString(migrations.resolve(routerTrial)))
                .replace("'nxos_inventory_read',",
                        "'nxos_inventory_read','device_confirm_cisco_router','cisco_router_inventory_read',"),
                caseBody(Files.readString(migrations.resolve(routerRead))));
        // V462 (rule change program, D183) is V459's mapping plus the two rule change job types in their own module, and
        // nothing else.
        String ruleChange;
        try (var found = Files.list(migrations)) {
            ruleChange = found.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("__rule_change_program_and_switches.sql")).findFirst().orElseThrow();
        }
        String routerMapping = caseBody(Files.readString(migrations.resolve(routerRead)));
        String ruleChangeMapping = caseBody(Files.readString(migrations.resolve(ruleChange)));
        assertEquals(routerMapping, ruleChangeMapping.replace(" WHEN capability IN ('rule_change_pan','rule_change_cp') THEN 'change'", ""));
        assertTrue(ruleChangeMapping.contains("WHEN capability IN ('rule_change_pan','rule_change_cp') THEN 'change'"));
        try (var files = Files.list(migrations)) {
            assertEquals(List.of("V178__pan_config_sync_remediation.sql", "V188__path_analysis_validation.sql",
                    "V207__credential_failure_alert.sql", "V212__asa_failover_readiness.sql",
                    "V247__fgt_failover_readiness.sql", "V252__static_route_r0_preview.sql",
                    "V258__script_execution_slice2.sql", "V297__fgt_failover_execution.sql", refresh, nexus, retention, f5, apic, citrix, f5Ssh, nxosSwitch,
                    apicRead, nxosConfig, netscalerRead, f5Confirm, f5Read, routerTrial, routerRead, ruleChange),
                    files.map(p -> p.getFileName().toString()).filter(n -> {
                        try {
                            return Files.readString(migrations.resolve(n)).contains("CREATE OR REPLACE FUNCTION ui2_job_module")
                                    && Integer.parseInt(n.substring(1, n.indexOf("__"))) >= 178;
                        } catch (java.io.IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                    }).sorted().toList(), "no other mapping since V178");
        }
    }

    private static String caseBody(String sql) {
        Matcher matcher = Pattern.compile("FUNCTION ui2_job_module\\(capability TEXT\\).*?SELECT CASE(.*?)\\$\\$", Pattern.DOTALL)
                .matcher(sql);
        assertTrue(matcher.find(), "ui2_job_module definition not found");
        return matcher.group(1).replaceAll("\\s+", " ").strip();
    }

    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }
}
