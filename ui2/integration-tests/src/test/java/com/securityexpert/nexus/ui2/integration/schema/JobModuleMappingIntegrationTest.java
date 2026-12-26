package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfigurationCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.DiscoveryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.InventoryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.PanSyslogMeasure;
import com.securityexpert.nexus.ui2.jobs.diagnostic.PanSystemLogCollect;
import com.securityexpert.nexus.ui2.jobs.pathvalidation.PathValidation;
import com.securityexpert.nexus.ui2.jobs.staticroute.StaticRoutePreview;
import com.securityexpert.nexus.ui2.jobs.supportbundle.AsaSupportBundle;
import com.securityexpert.nexus.ui2.jobs.supportbundle.CpSupportBundle;
import com.securityexpert.nexus.ui2.jobs.supportbundle.FgtSupportBundle;
import com.securityexpert.nexus.ui2.jobs.supportbundle.PanSupportBundle;
import com.securityexpert.nexus.ui2.jobs.systemlog.CpSpikeLayoutReview;
import com.securityexpert.nexus.ui2.jobs.systemlog.CpSystemLogCollect;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.failover.JooqPanConfigSyncRepository;
import com.securityexpert.nexus.ui2.platform.PacketAnalysisJob;
import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;

/**
 * Every job type the system can create maps to a module (module independence phase 2 step 5, C-3). The claim statement joins on
 * {@code ui2_job_module(capability_id)} and the claim fence trigger (V128) refuses a claim when it finds no module, so a type that maps to NULL
 * is a job nobody can ever claim: the four support bundle types were exactly that until V363. The registry here is the one the workers claim
 * from, {@code WorkerClaimLoop.allCapabilityIds()} (its text is mirrored below with the same constants) plus the two types of the self-owned
 * pods; {@code JobTypeModuleMappingTest} in the app module pins the real list against the newest mapping without a database, so a type added
 * to the claim list and not to the mapping fails there first.
 */
class JobModuleMappingIntegrationTest {

    /** Each job type with the module the contract gives it (MODULE_POD_RUNTIME_CONTRACT section 1, Q2 of phase 2: diagnostics 8 + 4 support bundles). */
    private static final Map<String, List<String>> REGISTRY = Map.of(
            "policy", List.of("cp_policy_collect", "pan_policy_collect"),
            "backup", List.of(BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL, BackupCapabilityIds.CP_SPARK_SFTP_BACKUP,
                    BackupCapabilityIds.CP_GAIA_SNAPSHOT, BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP, BackupCapabilityIds.CP_MDS_EXPORT,
                    BackupCapabilityIds.HTTPS_VENDOR_BACKUP, BackupCapabilityIds.RDW_CC_CONFIG_BACKUP, BackupCapabilityIds.ASA_CONFIG_BACKUP,
                    BackupCapabilityIds.FGT_CONFIG_BACKUP, BackupCapabilityIds.CREDENTIAL_CANARY),
            "inventory", List.of(ConfirmCapabilityIds.DEVICE_CONFIRM_CHECK_POINT, ConfirmCapabilityIds.DEVICE_CONFIRM_PALO_ALTO,
                    ConfirmCapabilityIds.DEVICE_CONFIRM_HTTPS, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ASA,
                    ConfirmCapabilityIds.DEVICE_CONFIRM_FORTIGATE, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS,
                    ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC, ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC,
                    ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP,
                    com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.CAPABILITY,
                    ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_ROUTER,
                    com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead.CAPABILITY,
                    InventoryCapabilityIds.CP_INVENTORY_COLLECT,
                    InventoryCapabilityIds.PAN_INVENTORY_COLLECT, InventoryCapabilityIds.HTTPS_INVENTORY_COLLECT,
                    InventoryCapabilityIds.ASA_INVENTORY_COLLECT, InventoryCapabilityIds.FGT_INVENTORY_COLLECT,
                    DiscoveryCapabilityIds.CP_DISCOVERY_ENUMERATE, DiscoveryCapabilityIds.PAN_DISCOVERY_ENUMERATE,
                    DiscoveryCapabilityIds.RDW_DISCOVERY_ENUMERATE, DiscoveryCapabilityIds.FMG_DISCOVERY_ENUMERATE,
                    DiscoveryCapabilityIds.BCMC_DISCOVERY_ENUMERATE),
            "failover", List.of("cp_failover_readiness", "pan_failover_readiness", "cp_cluster_failover", "pan_cluster_failover",
                    JooqPanConfigSyncRepository.JOB_TYPE, "asa_cluster_failover", "fgt_failover_readiness",
                    JooqCpFailoverRepository.FGT_FAILOVER_JOB),
            "diagnostics", List.of(DiagnosticRead.CAPABILITY, JobAdmissionService.FMG_INTERFACE_DETAIL, PanSyslogMeasure.CAPABILITY,
                    CpSystemLogCollect.CAPABILITY, PanSystemLogCollect.CAPABILITY, CpSpikeLayoutReview.CAPABILITY,
                    PathValidation.CAPABILITY, StaticRoutePreview.CAPABILITY, CpSupportBundle.CAPABILITY, PanSupportBundle.CAPABILITY,
                    AsaSupportBundle.CAPABILITY, FgtSupportBundle.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead.CAPABILITY,
                    com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY),
            "configuration", List.of(ConfigurationCapabilityIds.CP_CONFIGURATION_COLLECT, ConfigurationCapabilityIds.PAN_CONFIGURATION_COLLECT,
                    ConfigurationCapabilityIds.FGT_CONFIGURATION_COLLECT, ConfigurationCapabilityIds.ASA_CONFIGURATION_COLLECT,
                    ConfigurationCapabilityIds.PROXYSG_CONFIGURATION_COLLECT,
                    com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead.CAPABILITY),
            "packet_analysis", List.of(PacketAnalysisJob.CAPABILITY),
            "script_runner", List.of(ScriptExecutionJob.CAPABILITY),
            "change", com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeJob.CAPABILITIES);

    private static Ui2PostgresFixture fixture;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("job_module_mapping");
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    @Test
    void everyJobTypeOfTheRegistryMapsToItsModule() throws SQLException {
        List<String> wrong = new ArrayList<>();
        Set<String> registered = new HashSet<>();
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            for (Map.Entry<String, List<String>> module : REGISTRY.entrySet()) {
                for (String type : module.getValue()) {
                    registered.add(type);
                    String actual = module(statement, type);
                    if (actual == null) {
                        wrong.add(type + " maps to NULL (no module can claim it); expected " + module.getKey());
                    } else if (!actual.equals(module.getKey())) {
                        wrong.add(type + " maps to " + actual + "; expected " + module.getKey());
                    }
                }
            }
        }
        assertEquals(List.of(), wrong);
        assertEquals(Set.of("policy", "backup", "inventory", "failover", "diagnostics", "configuration", "packet_analysis", "script_runner", "change"),
                REGISTRY.keySet(), "every module of the contract has its types in the registry");
        assertTrue(registered.containsAll(List.of(CpSupportBundle.CAPABILITY, PanSupportBundle.CAPABILITY, AsaSupportBundle.CAPABILITY,
                FgtSupportBundle.CAPABILITY, PacketAnalysisJob.CAPABILITY, ScriptExecutionJob.CAPABILITY)), "the types that had no module are registered");
    }

    @Test
    void theFourSupportBundleTypesBelongToDiagnosticsAndAgreeWithTheOwnerFunction() throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            for (String type : List.of(CpSupportBundle.CAPABILITY, PanSupportBundle.CAPABILITY, AsaSupportBundle.CAPABILITY,
                    FgtSupportBundle.CAPABILITY)) {
                assertEquals("diagnostics", module(statement, type), type);
                assertEquals("diagnostics", scalar(statement, "SELECT ui2_capability_owner_module('" + type + "')"), type);
            }
            // The mapping stays closed: a type nobody registered still maps to NULL (fail closed, never a guessed module).
            assertEquals(null, module(statement, "pan_syslog_collect"));
            assertEquals(null, module(statement, "not_a_job_type"));
        }
    }

    @Test
    void theOwnerFunctionNeverDisagreesWithTheJobModuleFunctionForARegisteredType() throws SQLException {
        List<String> disagree = new ArrayList<>();
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            for (List<String> types : REGISTRY.values()) {
                for (String type : types) {
                    String jobModule = module(statement, type);
                    String owner = scalar(statement, "SELECT ui2_capability_owner_module('" + type + "')");
                    assertNotNull(owner, type);
                    if (!owner.equals(jobModule)) {
                        disagree.add(type + ": ui2_job_module " + jobModule + ", ui2_capability_owner_module " + owner);
                    }
                }
            }
        }
        assertEquals(List.of(), disagree);
    }

    @Test
    void theRefreshMigrationIsRepeatableInsideARolledBackTransaction() throws Exception {
        java.nio.file.Path migration;
        try (var files = java.nio.file.Files.list(Ui2PostgresFixture.migrationDirectory())) {
            // Found by name: the ship may renumber a lane's migration.
            migration = files.filter(p -> p.getFileName().toString().endsWith("__module_role_grants_since_v253_and_support_bundle_module.sql"))
                    .findFirst().orElseThrow();
        }
        String sql = java.nio.file.Files.readString(migration);
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            statement.execute(sql);
            statement.execute(sql);
            assertEquals("diagnostics", module(statement, "fgt_support_bundle"));
            db.rollback();
            db.setAutoCommit(true);
            assertEquals("diagnostics", module(statement, "fgt_support_bundle"), "the committed migration is untouched by the dry run");
        }
    }

    private static String module(Statement statement, String type) throws SQLException {
        return scalar(statement, "SELECT ui2_job_module('" + type + "')");
    }

    private static String scalar(Statement statement, String sql) throws SQLException {
        try (ResultSet row = statement.executeQuery(sql)) {
            assertTrue(row.next());
            return row.getString(1);
        }
    }
}
