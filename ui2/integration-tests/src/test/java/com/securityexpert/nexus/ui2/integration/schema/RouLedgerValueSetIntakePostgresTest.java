package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.ObservedValueSetSealerSource;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The observed value sets of the day intake (amendment step L9, D15) on PostgreSQL 16 through the real repository and the real
 * {@code rou_ledger_value_set} table and its CHECKs: an accepted day keeps one sealed set per rule and cell, a set over the cap is stored
 * as "too diverse" with no ciphertext (the table's check wants entry count 0), a superseding upload replaces the sets, and no plain
 * entry is in the stored bytes. Synthetic values only (192.0.2.0/24, 198.51.100.0/24); the master key is built at run time.
 */
class RouLedgerValueSetIntakePostgresTest {
    private static final String ACTOR = "actor-synthetic-valueset";
    private static final String POLICY = "policy-synthetic-valueset";
    private static final String RULE_1 = "11111111-1111-4111-8111-111111111111";
    private static final String HEADER = "src,dst,port,proto,rule,gw,n,first,last\n";
    private static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "rule", "rule",
        "device", "gw", "count", "n", "time", "first", "lastTime", "last");
    private static final LocalDate DAY = LocalDate.now(ZoneOffset.UTC).minusDays(3);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;
    private static RouLedgerDayIntake intake;
    private static ObservedValueSetSealer sealer;

    @BeforeAll
    static void migrate() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_ledger_value_set");
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repo = new JooqRouLedgerRepository(tx);
        var snapshots = new PolicySnapshotRepository(tx);
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("port", new PolicyObject("port", "OBJ-port", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        var rule = new Rule("r1", RULE_1, 1, "RULE-SYNTH-1", true, new PolicySnapshot.Cell(List.of("any"), false), new PolicySnapshot.Cell(List.of("any"), false),
            new PolicySnapshot.Cell(List.of("port"), false), new PolicySnapshot.Cell(List.of("any"), false), "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any")));
        var meta = new Metadata(POLICY, "src-1", "MGR-SYNTH", "PAN", "container-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-20T00:00:00Z", "a1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        var snapshot = new PolicySnapshot(meta, List.of(new Section("sec-1", "Pre rules", "Shared", null, List.of(rule))), objects);
        snapshots.save(new PolicySnapshotRepository.Stored(POLICY, "2026-11-20T00:00:00Z", MAPPER.writeValueAsString(snapshot.metadata()), MAPPER.writeValueAsString(snapshot)),
            ACTOR, "policy_collect");
        repo.putAlias(ACTOR, new GatewayAlias("alias-valueset-1", POLICY, "GW-LOG-1", "device-1", ACTOR, null));
        var policies = new PolicyQueryService(tx, MAPPER, new TopologyNamePseudonymizer("synthetic-valueset-key-32-bytes".getBytes(StandardCharsets.UTF_8)));
        intake = new RouLedgerDayIntake(policies, tx, "UTC");
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 5);
        sealer = new ObservedValueSetSealer(ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
        intake.setValueSetSealer(ObservedValueSetSealerSource.fixed(sealer));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static String row(String src, int count) {
        return src + ",198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1," + count + "," + DAY + "T01:00:00Z," + DAY + "T02:00:00Z\n";
    }

    private static RouLedgerDayIntake.Result ingest(String rows) throws Exception {
        return intake.ingest(ACTOR, POLICY, new ByteArrayInputStream((HEADER + rows).getBytes(StandardCharsets.UTF_8)), MAPPING);
    }

    private static long count(String sql) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private String key() {
        // The rule key is the vendor identity the intake wrote the daily rows with; read it back from the stored usage.
        return repo.usage(POLICY, null).stream().filter(u -> u.dimension() == com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension.RULE)
            .findFirst().orElseThrow().ruleKey();
    }

    @Test
    void anAcceptedDayKeepsSealedSetsTheTableAcceptsAndASupersedingDayReplacesThem() throws Exception {
        var first = ingest(row("192.0.2.8", 5) + row("192.0.2.10", 3));
        assertEquals(Outcome.ACCEPTED, first.outcome());
        assertTrue(first.valueSetsStored());
        var stored = repo.valueSets(POLICY, key());
        // Sort by name: Cell.sorted() would order by enum ordinal (SOURCE, DESTINATION, SERVICE), not alphabetically.
        assertEquals(List.of(Cell.DESTINATION, Cell.SERVICE, Cell.SOURCE), stored.stream().map(s -> s.cell()).sorted(java.util.Comparator.comparing(Cell::name)).toList());
        var source = stored.stream().filter(s -> s.cell() == Cell.SOURCE).findFirst().orElseThrow();
        assertFalse(source.tooDiverse());
        assertEquals(2, source.entryCount());
        String plain = new String(sealer.open(source.sealed()), StandardCharsets.UTF_8);
        assertEquals("v1\n192.0.2.8/32\n192.0.2.10/32", plain);
        // No plain entry is in any stored byte (payload or wrapped key).
        assertEquals(0, count("select count(*) from rou_ledger_value_set where position('192.0.2'::bytea in sealed_payload) > 0 "
            + "or position('198.51.100'::bytea in sealed_payload) > 0 or position('tcp/'::bytea in sealed_payload) > 0 or position('192.0.2'::bytea in wrapped_data_key) > 0"));
        assertEquals(3, count("select count(*) from rou_ledger_value_set where scope = '" + POLICY + "' and not too_diverse and key_id is not null"));

        // A changed file of the same gateways supersedes the upload; its value sets go with it and the new ones come.
        var second = ingest(row("192.0.2.9", 4));
        assertEquals(Outcome.SUPERSEDED, second.outcome());
        var replaced = repo.valueSets(POLICY, key());
        assertEquals(3, replaced.size());
        assertTrue(replaced.stream().allMatch(s -> s.uploadId().equals(second.uploadId())));
        var newSource = replaced.stream().filter(s -> s.cell() == Cell.SOURCE).findFirst().orElseThrow();
        assertEquals("v1\n192.0.2.9/32", new String(sealer.open(newSource.sealed()), StandardCharsets.UTF_8));
    }

    @Test
    void aSetOverTheCapAndAnIncompleteDayAreStoredAsTooDiverseWithNoCiphertext() throws Exception {
        // Another day of the same policy so the first test's day is untouched.
        LocalDate other = DAY.minusDays(1);
        StringBuilder rows = new StringBuilder();
        for (String block : List.of("192.0.2.", "198.51.100.")) {
            for (int i = 0; i < 128; i++) {
                rows.append(block + (2 * i) + ",198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,1," + other + "T01:00:00Z," + other + "T01:00:01Z\n");
            }
        }
        var result = ingest(rows.toString());
        assertEquals(Outcome.ACCEPTED, result.outcome());
        var sets = repo.valueSets(POLICY, key()).stream().filter(s -> s.uploadId().equals(result.uploadId())).toList();
        var source = sets.stream().filter(s -> s.cell() == Cell.SOURCE).findFirst().orElseThrow();
        assertTrue(source.tooDiverse());
        assertEquals(null, source.sealed());
        assertEquals(0, source.entryCount());
        assertFalse(sets.stream().filter(s -> s.cell() == Cell.DESTINATION).findFirst().orElseThrow().tooDiverse());

        // A day with a flow no set can hold (IPv6) keeps every cell of the rule as "too diverse", never a partial set.
        LocalDate v6 = DAY.minusDays(2);
        var incomplete = ingest("192.0.2.8,198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,1," + v6 + "T01:00:00Z," + v6 + "T01:00:01Z\n"
            + "2001:db8::8,198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,1," + v6 + "T02:00:00Z," + v6 + "T02:00:01Z\n");
        assertEquals(Outcome.ACCEPTED, incomplete.outcome());
        var mine = repo.valueSets(POLICY, key()).stream().filter(s -> s.uploadId().equals(incomplete.uploadId())).toList();
        assertEquals(3, mine.size());
        assertTrue(mine.stream().allMatch(s -> s.tooDiverse() && s.sealed() == null && s.entryCount() == 0));
    }

    @Test
    void withoutTheArtefactKeyNothingIsStoredAndTheDayIsStoredAllTheSame() throws Exception {
        intake.setValueSetSealer(new ObservedValueSetSealerSource());
        try {
            LocalDate third = DAY.minusDays(3);
            var result = intake.ingest(ACTOR, POLICY, new ByteArrayInputStream((HEADER + "192.0.2.8,198.51.100.8,443,tcp," + RULE_1 + ",GW-LOG-1,2,"
                + third + "T01:00:00Z," + third + "T01:00:01Z\n").getBytes(StandardCharsets.UTF_8)), MAPPING);
            assertEquals(Outcome.ACCEPTED, result.outcome());
            assertFalse(result.valueSetsStored(), "the pod of this test has no artefact key file");
            assertEquals(0, repo.valueSets(POLICY, key()).stream().filter(s -> s.uploadId().equals(result.uploadId())).count());
            assertTrue(result.identityFactsRecorded());
        } finally {
            intake.setValueSetSealer(ObservedValueSetSealerSource.fixed(sealer));
        }
    }
}
