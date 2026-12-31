package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.JooqDevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.persistence.policy.JooqEstateNameRepository;

/** V503 (GI-1) on a real database: the per-virtual-system reads beside the device's own, and the gate row. */
class VirtualSystemPolicyInstallPostgresTest {

    private static final Instant AT = Instant.parse("2026-12-30T10:00:00Z");

    @Test
    void virtualSystemReadsAreStoredBesideTheDevicesOwnReadAndNeverStandInForIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("vs_policy_install")) {
            try (Connection db = fixture.adminDatabaseConnection(); Statement st = db.createStatement()) {
                st.execute("set session_replication_role = replica");
                st.execute("insert into devices(device_id, vendor_hint, registration_source, is_test_target, enrollment_state, "
                        + "disabled, credential_reference_id, role, identity_mismatch_state, peer_follow_outcome) values "
                        + "('dev-vsx', 'check_point', 'manual', true, 'ENROLLED', false, 'cred-x', 'gateway', 'NONE', 'NONE')");
            }
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repository = new JooqDevicePolicyInstallRepository(tx);

            repository.recordVirtualSystems("dev-vsx", List.of(
                    new VirtualSystemPolicyInstall("2", Optional.of("PKG-TANGO"), Optional.of("as reported"), Optional.of(AT),
                            Optional.empty(), Optional.empty()),
                    new VirtualSystemPolicyInstall("5", Optional.empty(), Optional.empty(), Optional.empty(),
                            Optional.of("the read timed out"), Optional.empty())));
            assertEquals(Optional.empty(), repository.find("dev-vsx"), "no own read: the row says nothing about the device");
            assertTrue(repository.findAll().isEmpty());
            var stored = repository.findAllVirtualSystems().get("dev-vsx");
            assertEquals(List.of("2", "5"), stored.stream().map(VirtualSystemPolicyInstall::context).toList());
            assertEquals(Optional.of(AT), stored.get(0).installedAt());
            assertEquals(Optional.of("PKG-TANGO"), stored.get(0).policyName());
            assertTrue(stored.get(0).observedAt().isPresent());
            assertEquals(Optional.of("the read timed out"), stored.get(1).unknownReason());
            assertEquals(Optional.empty(), stored.get(1).policyName());

            repository.record(new DevicePolicyInstall("dev-vsx", Optional.of("PKG-VSZERO"), Optional.of("t"), Optional.of(AT),
                    "cp_cpstat_policy", Optional.empty()));
            assertEquals(Optional.of("PKG-VSZERO"), repository.find("dev-vsx").orElseThrow().policyName());
            assertEquals(2, repository.findAllVirtualSystems().get("dev-vsx").size(), "the own read leaves them as they are");

            repository.recordVirtualSystems("dev-vsx", List.of(new VirtualSystemPolicyInstall("2", Optional.of("PKG-BRAVO"),
                    Optional.empty(), Optional.empty(), Optional.of("no time"), Optional.empty())));
            assertEquals(1, repository.findAllVirtualSystems().get("dev-vsx").size(), "a run replaces the earlier reads");
            assertEquals(Optional.of("PKG-VSZERO"), repository.find("dev-vsx").orElseThrow().policyName());

            var names = new JooqEstateNameRepository(tx).flatNames().stream().map(n -> n.category().name() + "|" + n.value()).toList();
            assertTrue(names.contains("POLICY|PKG-BRAVO"), "a virtual system's policy name is masked like any other");

            repository.recordVirtualSystems("dev-vsx", List.of(new VirtualSystemPolicyInstall("2", Optional.empty(),
                    Optional.of("as reported"), Optional.of(AT), Optional.of("cut"), Optional.empty(),
                    Optional.of("PKG-LONG-TAN"))));
            var cut = repository.findAllVirtualSystems().get("dev-vsx").get(0);
            assertEquals(Optional.of("PKG-LONG-TAN"), cut.cutPolicyName());
            assertEquals(Optional.empty(), cut.policyName());
            assertEquals(Optional.of(AT), cut.installedAt());

            tx.inTransaction(dsl -> dsl.execute("update device_policy_install set virtual_system_policies = "
                    + "'[{\"context\":\"2\",\"policy_name\":\"PKG-TANGO\"}]'::jsonb where device_id = 'dev-vsx'"));
            var old = repository.findAllVirtualSystems().get("dev-vsx").get(0);
            assertEquals(Optional.of("PKG-TANGO"), old.policyName(), "a row written before the cut name still reads");
            assertEquals(Optional.empty(), old.cutPolicyName());

            String key = tx.inTransaction(dsl -> dsl.fetchOne("select canonical_command_key from gate_registry "
                    + "where gate_id = 'cp_policy_install_cpstat_vsid_inventory'").get(0, String.class));
            assertEquals(". /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv <VSID> >/dev/null "
                    + "&& cpstat -f policy fw", key);
        }
    }
}
