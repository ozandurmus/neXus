package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;

import org.flywaydb.core.Flyway;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Target;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfKey;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;
import com.securityexpert.nexus.ui2.persistence.ipam.JooqDcNetworkRepository;

/**
 * The data center network table (V436) and the mapping (V444) on PostgreSQL: a replace removes the earlier rows, the mapping
 * is added, changed and removed by exact VRF and tenant, a mapping stored before V444 is carried over without a tenant, and no
 * network or name reaches the audit log. Synthetic values only.
 */
class DcNetworkRepositoryTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Instant AT = Instant.parse("2026-12-24T10:00:00Z");

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void aReplaceAndTheMappingAreStoredAndAuditedWithoutValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_dc")) {
            fixture.runFlyway();
            var repository = new JooqDcNetworkRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var full = new Row("100", "synthetic-app", "192.0.2.0/24", "VRF-ALPHA", "group-a", "tenant-a", "198.51.100.0/24");
            var bare = new Row(null, null, "203.0.113.0/24", null, null, null, null);

            repository.replace(ACTOR, AT, List.of(bare, full));
            assertEquals(List.of(full, bare), repository.rows().stream().map(s -> s.row()).toList(), "ordered by network");
            assertEquals(AT, repository.rows().get(0).importedAt());
            repository.replace(ACTOR, AT.plusSeconds(60), List.of(bare));
            assertEquals(List.of(bare), repository.rows().stream().map(s -> s.row()).toList());

            repository.saveMappings(ACTOR, List.of(
                    new VrfMapping("VRF-ALPHA", "tenant-a", Target.POLICY, "policy-1", Target.POLICY, "policy-2"),
                    new VrfMapping("VRF-ALPHA", null, Target.SWITCH, null, null, null),
                    new VrfMapping("vrf-alpha", null, Target.SWITCH, null, null, null)), List.of());
            repository.saveMappings(ACTOR,
                    List.of(new VrfMapping("VRF-ALPHA", null, Target.POLICY, "policy-1", Target.SWITCH, null)),
                    List.of(new VrfKey("vrf-alpha", null)));
            assertEquals(List.of(new VrfMapping("VRF-ALPHA", null, Target.POLICY, "policy-1", Target.SWITCH, null),
                    new VrfMapping("VRF-ALPHA", "tenant-a", Target.POLICY, "policy-1", Target.POLICY, "policy-2")),
                    repository.mappings(), "the same VRF without a tenant is one key: changed, not added");
            repository.saveMappings(ACTOR, List.of(), List.of(new VrfKey("VRF-ALPHA", "tenant-a")));
            assertEquals(1, repository.mappings().size());

            try (var db = fixture.migrateConnection()) {
                assertEquals(3, count(db, "select count(*) from audit_log where table_name = 'ipam_dc_network'"),
                        "insert, then delete and insert: one row per statement");
                assertEquals(6, count(db, "select count(*) from audit_log where table_name = 'ipam_vrf_tenant_mapping'"),
                        "three added, one changed, two removed");
                assertEquals(0, count(db, "select count(*) from audit_log where table_name like 'ipam_%' and "
                        + "(coalesce(before_state::text, '') || coalesce(after_state::text, '')) ~ "
                        + "'192\\.0\\.2\\.|203\\.0\\.113\\.|synthetic-app|tenant-a|VRF-|vrf-|policy-[12]'"));
            }
        }
    }

    @Test
    void aMappingStoredBeforeTheTenantIsCarriedOverWithoutOne() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_dc_upgrade")) {
            Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("442").load().migrate();
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), "
                        + "set_config('app.action_id', 'ipam_vrf_mapping_write', true)");
                st.execute("insert into ipam_vrf_mapping (mapping_id, vrf, target, policy_id, updated_by) values "
                        + "('00000000-0000-0000-0000-000000000001', 'VRF-ALPHA', 'POLICY', 'policy-1', 'actor-synthetic')");
                db.commit();
            }
            fixture.runFlyway();
            var repository = new JooqDcNetworkRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertEquals(List.of(new VrfMapping("VRF-ALPHA", null, Target.POLICY, "policy-1", null, null)),
                    repository.mappings());
        }
    }
}
