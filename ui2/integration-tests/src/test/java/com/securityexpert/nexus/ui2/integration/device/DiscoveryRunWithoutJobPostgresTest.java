package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistryLoader;
import com.securityexpert.nexus.ui2.capability.CapabilitySpec;
import com.securityexpert.nexus.ui2.capability.CapabilityStep;
import com.securityexpert.nexus.ui2.capability.MaturityState;
import com.securityexpert.nexus.ui2.capability.StepKind;
import com.securityexpert.nexus.ui2.capability.TransportKind;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.jobs.admission.DiscoveryCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.admission.PersistenceJobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.discovery.PersistenceDiscoveryRunReadPort;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.JooqCredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceDiscoveryMatchRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.ManagerReadPauseRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.JooqDiscoveryRunRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.service.device.DeviceAddSingleService;
import com.securityexpert.nexus.ui2.service.device.DeviceRegistrationService;
import com.securityexpert.nexus.ui2.service.discovery.DiscoveryRunService;
import com.securityexpert.nexus.ui2.service.management.DiscoveryRefreshScheduler;
import com.securityexpert.nexus.ui2.service.schedule.FamilySwitch;

/**
 * A discovery run with no job on real PostgreSQL. The run row commits before the job is admitted, so a refused start has
 * to close it, and the scheduled refresh has to close one left behind: an unfinished run keeps its manager out of every
 * later window, and with it the automatic policy collection.
 */
class DiscoveryRunWithoutJobPostgresTest {

    @Test
    void neitherARefusedStartNorAnOldRunWithoutAJobStaysOpen() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("discovery_run_without_job")) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var audited = new AuditedTransactionBoundary(tx);
            String credential;
            String manager;
            try (var connection = fixture.appConnection()) {
                credential = Ui2Rows.insertCredentialReference(connection);
                manager = Ui2Rows.insertDevice(connection, credential, "ENROLLED");
            }
            audited.inTransaction(Ui2Rows.ACTOR, "fixture.manager", db -> {
                db.execute("update devices set vendor_hint = 'check_point', role = 'management_server' where device_id = {0}",
                        manager);
                return db.execute("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) "
                        + "values ('ep-manager', {0}, 'ssh_exec', '192.0.2.10')", manager);
            });
            var runs = new JooqDiscoveryRunRepository(tx);
            var devices = new JooqDeviceRepository(tx);
            var credentials = new JooqCredentialReferenceRepository(tx);
            var admission = new JobAdmissionService(registry(), id -> Optional.empty(), new PersistenceDiscoveryRunReadPort(runs),
                    new PersistenceJobAdmissionRepository(new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE)));
            var service = new DiscoveryRunService(tx, runs, admission, credentials,
                    new DeviceAddSingleService(tx, new DeviceRegistrationService(devices, credentials), admission),
                    new JooqDeviceDiscoveryMatchRepository(tx));

            new ManagerReadPauseRepository(tx).pause(manager, "policy clone", Ui2Rows.ACTOR);
            assertInstanceOf(DiscoveryRunService.StartOutcome.AdmissionRefused.class,
                    service.start(Ui2Rows.ACTOR, "192.0.2.10", "check_point", credential));
            assertEquals(List.of("FAILED"), states(tx), "a refused start leaves no open run");

            // A run an earlier build left behind, and one that is only just being admitted.
            audited.inTransaction(Ui2Rows.ACTOR, "fixture.orphan", db -> db.execute(
                    "insert into discovery_run(run_id, vendor, management_address, credential_reference_id, "
                            + "requested_by_actor_fingerprint, state, created_at) values "
                            + "('run-old', 'check_point', '192.0.2.10', {0}, {1}, 'REQUESTED', now() - interval '3 days'), "
                            + "('run-new', 'check_point', '192.0.2.11', {0}, {1}, 'REQUESTED', now())",
                    credential, Ui2Rows.ACTOR));
            new DiscoveryRefreshScheduler(tx, service, FamilySwitch.ALWAYS_ON).refreshAll();

            assertEquals("FAILED", state(tx, "run-old"));
            assertEquals("REQUESTED", state(tx, "run-new"));
        }
    }

    private static List<String> states(JooqTransactionBoundary tx) {
        return tx.inTransaction(db -> db.fetch("select state from discovery_run order by created_at")
                .map(row -> row.get("state", String.class)));
    }

    private static String state(JooqTransactionBoundary tx, String runId) {
        return tx.inTransaction(db -> db.fetchOne("select state from discovery_run where run_id = {0}", runId)
                .get("state", String.class));
    }

    private static CapabilityRegistry registry() {
        var connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(),
                Optional.empty());
        var disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false, Optional.empty(),
                Optional.empty(), Optional.empty());
        var spec = new CapabilitySpec(DiscoveryCapabilityIds.CP_DISCOVERY_ENUMERATE, "check_point", "role",
                TransportKind.SSH_EXEC, MaturityState.CAP_OFFLINE, List.of(connect), List.of(disconnect), "UNKNOWN", List.of(),
                false);
        return CapabilityRegistry.of(List.of(new CapabilityRegistryLoader(key -> List.of()).load(spec)));
    }
}
