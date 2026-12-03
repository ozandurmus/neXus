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
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerAdmin;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The ledger day intake (amendment step L5) on PostgreSQL 16 through the real repository and the real V286 tables: a synthetic day goes in
 * through the service, a repeat is ALREADY_INGESTED with no change, a changed file of the same gateways supersedes in one transaction, a
 * day on another date or older than the correction window writes nothing, the identity facts land in the rule and member rows, the summary
 * reads back counts only, and the audit trail records the writes. Synthetic values only.
 */
class RouLedgerDayIntakePostgresTest {
    private static final String ACTOR = "actor-synthetic-intake";
    private static final String POLICY = "policy-synthetic-intake";
    private static final String POLICY_2 = "policy-synthetic-intake-members";
    private static final String RULE_1 = "11111111-1111-4111-8111-111111111111";
    private static final String HEADER = "src,dst,port,proto,rule,gw,n,first,last\n";
    private static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "rule", "rule",
        "device", "gw", "count", "n", "time", "first", "lastTime", "last");

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;
    private static RouLedgerDayIntake intake;
    private static RouLedgerAdmin admin;
    private static PolicySnapshotRepository snapshots;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final LocalDate DAY = LocalDate.now(ZoneOffset.UTC).minusDays(3);

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_ledger_intake");
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repo = new JooqRouLedgerRepository(tx);
        snapshots = new PolicySnapshotRepository(tx);
        var policies = new PolicyQueryService(tx, MAPPER, new TopologyNamePseudonymizer("synthetic-intake-key-32-bytes!!".getBytes(StandardCharsets.UTF_8)));
        intake = new RouLedgerDayIntake(policies, tx, "UTC");
        admin = new RouLedgerAdmin(tx);
        store(POLICY, "2026-11-20T00:00:00Z", true);
        store(POLICY_2, "2026-11-20T00:00:00Z", true);
        repo.putAlias(ACTOR, new GatewayAlias("alias-intake-1", POLICY, "GW-LOG-1", "device-1", ACTOR, null));
        repo.putAlias(ACTOR, new GatewayAlias("alias-intake-2", POLICY_2, "GW-LOG-1", "device-1", ACTOR, null));
    }

    /** Stores one collection of the synthetic policy (a later collectedAt replaces the earlier one) through the real snapshot repository. */
    private static void store(String policy, String collectedAt, boolean withHostB) {
        PolicySnapshot snapshot = snapshot(policy, collectedAt, withHostB);
        try {
            snapshots.save(new PolicySnapshotRepository.Stored(policy, collectedAt, MAPPER.writeValueAsString(snapshot.metadata()), MAPPER.writeValueAsString(snapshot)),
                ACTOR, "policy_collect");
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static PolicySnapshot snapshot(String policy, String collectedAt, boolean withHostB) {
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", new PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("hostA", new PolicyObject("hostA", "OBJ-hostA", "address", List.of(), List.of("ipv4-address: 192.0.2.8"), "RESOLVED"));
        objects.put("hostB", new PolicyObject("hostB", "OBJ-hostB", "address", List.of(), List.of("ipv4-address: 192.0.2.10"), "RESOLVED"));
        objects.put("pair", new PolicyObject("pair", "OBJ-pair", "group", withHostB ? List.of("hostA", "hostB") : List.of("hostA"), List.of(), "RESOLVED"));
        objects.put("port", new PolicyObject("port", "OBJ-port", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        var rule = new Rule("r1", RULE_1, 1, "RULE-SYNTH-1", true, new Cell(List.of("pair"), false), new Cell(List.of("any"), false),
            new Cell(List.of("port"), false), new Cell(List.of("any"), false), "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any")));
        var meta = new Metadata(policy, "src-1", "MGR-SYNTH", "PAN", "container-" + policy, "DOM-TANGO-01", "POL-" + policy, collectedAt, "a1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("sec-1", "Pre rules", "Shared", null, List.of(rule))), objects);
    }

    private static String row(String src, String gateway, int count, LocalDate day, String first, String last) {
        return src + ",198.51.100.8,443,tcp," + RULE_1 + "," + gateway + "," + count + "," + day + "T" + first + "Z," + day + "T" + last + "Z\n";
    }

    private static String file(LocalDate day, int a, int b) {
        return HEADER + row("192.0.2.8", "GW-LOG-1", a, day, "01:00:00", "02:00:00") + row("192.0.2.10", "GW-LOG-1", b, day, "03:00:00", "04:00:00");
    }

    private static RouLedgerDayIntake.Result ingest(String text) throws Exception {
        return ingest(POLICY, text);
    }

    private static RouLedgerDayIntake.Result ingest(String policy, String text) throws Exception {
        return intake.ingest(ACTOR, policy, new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), MAPPING);
    }

    private static long count(String sql) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static long dailyFlows(String dimension, String objectId) {
        return count("select coalesce(sum(d.flow_count), 0) from rou_ledger_daily d join rou_ledger_upload u on u.upload_id = d.upload_id "
            + "where u.scope = '" + POLICY + "' and d.dimension = '" + dimension + "' and d.object_id = '" + objectId + "'");
    }

    private static long uploads() {
        return count("select count(*) from rou_ledger_upload where scope = '" + POLICY + "'");
    }

    @Test
    void aSyntheticDayIsStoredRepeatedSupersededAndRefusedWithTheRepositorysOwnRules() throws Exception {
        long auditBefore = count("select count(*) from audit_log where table_name = 'rou_ledger_upload'");
        // ROU-L1/L2: the day goes in as ledger facts only.
        var first = ingest(file(DAY, 5, 3));
        assertEquals(Outcome.ACCEPTED, first.outcome());
        assertEquals(DAY, first.day());
        assertEquals(2, first.attributedRows());
        assertEquals(1, uploads());
        assertEquals(8, dailyFlows("RULE", ""));
        assertEquals(8, dailyFlows("SOURCE", "pair"));
        assertEquals(5, dailyFlows("SOURCE", "hostA"));
        assertEquals(3, dailyFlows("SOURCE", "hostB"));
        assertEquals(8, dailyFlows("SERVICE", "port"));
        assertEquals(0, count("select count(*) from rou_ledger_daily d join rou_ledger_upload u on u.upload_id = d.upload_id where u.scope = '" + POLICY
            + "' and (d.object_id like '%192.0.2%' or d.rule_key like '%GW-LOG%')"));
        // The identity facts: the rule is recorded and every member of its cells has a memberSince.
        assertEquals(1, count("select count(*) from rou_ledger_rule where scope = '" + POLICY + "' and removed_on is null and added_on = date '" + DAY + "'"));
        assertEquals(5, count("select count(*) from rou_ledger_cumulative where scope = '" + POLICY + "' and member_since = date '" + DAY + "' and state = 'ACTIVE'"));
        assertTrue(first.identityFactsRecorded());

        // ROU-L2: the same day again is ALREADY_INGESTED and changes nothing.
        long membersBefore = count("select count(*) from rou_ledger_cumulative where scope = '" + POLICY + "'");
        var again = ingest(file(DAY, 5, 3));
        assertEquals(Outcome.ALREADY_INGESTED, again.outcome());
        assertEquals(first.uploadId(), again.uploadId());
        assertEquals(1, uploads()); assertEquals(8, dailyFlows("RULE", ""));
        assertEquals(membersBefore, count("select count(*) from rou_ledger_cumulative where scope = '" + POLICY + "'"));

        // A changed file for the same gateways replaces the daily rows in one transaction: nothing is added to the earlier total.
        var superseding = ingest(file(DAY, 20, 10));
        assertEquals(Outcome.SUPERSEDED, superseding.outcome());
        assertEquals(1, uploads());
        assertEquals(30, dailyFlows("RULE", "")); assertEquals(20, dailyFlows("SOURCE", "hostA"));

        // ROU-L3: a row on another day refuses the whole file; nothing changes.
        var mismatch = ingest(file(DAY, 1, 1) + row("192.0.2.8", "GW-LOG-1", 1, DAY.plusDays(1), "00:00:01", "00:00:02"));
        assertEquals(Outcome.DAY_MISMATCH, mismatch.outcome());
        assertEquals(30, dailyFlows("RULE", "")); assertEquals(1, uploads());

        // A day past the correction window is sealed and writes nothing.
        var sealed = ingest(file(LocalDate.now(ZoneOffset.UTC).minusDays(40), 5, 3));
        assertEquals(Outcome.DAY_SEALED, sealed.outcome());
        assertEquals(1, uploads());

        // A gateway value with no confirmed alias covers nothing: nothing is stored.
        var unconfirmed = ingest(HEADER + row("192.0.2.8", "GW-LOG-9", 7, DAY.minusDays(1), "01:00:00", "02:00:00"));
        assertEquals(Outcome.NO_COVERED_GATEWAY, unconfirmed.outcome());
        assertEquals(1, uploads());

        // The summary is counts, dates and closed words.
        var summary = admin.summary(POLICY);
        assertEquals(1, summary.get("daysHeld")); assertEquals("UNKNOWN", summary.get("coverage"));
        @SuppressWarnings("unchecked") var days = (List<Map<String, Object>>) summary.get("days");
        assertEquals(DAY.toString(), days.get(0).get("day")); assertEquals("LIVE", days.get(0).get("status"));
        assertEquals(2L, days.get(0).get("rows")); assertEquals(1, days.get(0).get("gatewayCount"));
        assertFalse(summary.toString().contains("GW-LOG")); assertFalse(summary.toString().contains("device-1"));

        // The writes are audited (the registry insert, the supersede delete and insert).
        assertTrue(count("select count(*) from audit_log where table_name = 'rou_ledger_upload'") - auditBefore >= 3);
    }

    @Test
    void aRemovedMemberKeepsItsHistoryAndAReAddedMemberRestartsMemberSince() throws Exception {
        LocalDate d1 = DAY.minusDays(2), d2 = DAY.minusDays(1);
        assertEquals(Outcome.ACCEPTED, ingest(POLICY_2, file(d1, 5, 3)).outcome());
        // hostB leaves the group (a newer collection of the policy).
        store(POLICY_2, "2026-11-21T00:00:00Z", false);
        assertEquals(Outcome.ACCEPTED, ingest(POLICY_2, HEADER + row("192.0.2.8", "GW-LOG-1", 2, d2, "01:00:00", "01:10:00")).outcome());
        var usage = repo.usage(POLICY_2, null).stream().filter(u -> u.dimension() == Dimension.SOURCE && u.objectId().equals("hostB")).findFirst().orElseThrow();
        assertTrue(usage.memberRemoved()); assertEquals(d2, usage.removedOn());
        assertEquals(3, usage.flowCount()); assertEquals(java.time.Instant.parse(d1 + "T04:00:00Z"), usage.lastSeen());
        // hostB returns.
        store(POLICY_2, "2026-11-22T00:00:00Z", true);
        assertEquals(Outcome.ACCEPTED, ingest(POLICY_2, HEADER + row("192.0.2.8", "GW-LOG-1", 2, DAY, "01:00:00", "01:10:00")).outcome());
        var back = repo.usage(POLICY_2, null).stream().filter(u -> u.dimension() == Dimension.SOURCE && u.objectId().equals("hostB")).findFirst().orElseThrow();
        assertFalse(back.memberRemoved()); assertEquals(DAY, back.memberSince());
        assertEquals(java.time.Instant.parse(d1 + "T04:00:00Z"), back.lastSeen());
        assertEquals(3, back.flowCount());
    }
}
