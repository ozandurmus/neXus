package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.jooq.*;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;

class PolicyCollectionRepositoryTest {
    @Test void automaticAdmissionUsesDurableSixHourBoundaryAndManualStillRecordsAttempt() {
        List<String> sql = new ArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(calls.getAndIncrement() == 1 ? 0 : 1, null) };
        }), SQLDialect.POSTGRES)));
        assertTrue(repository.beginDomain("mds-1", "domain-01", true));
        assertFalse(repository.beginDomain("mds-1", "domain-01", true));
        assertTrue(repository.beginDomain("mds-1", "domain-01", false));
        assertTrue(sql.get(0).contains("attempted_at <= now() - interval '6 hours'"));
        assertFalse(sql.get(2).contains("where policy_collection_domain"));
        assertTrue(sql.stream().allMatch(s -> s.contains("on conflict (source_id, domain_ref) do update")));
    }
    @Test void automaticFullBypassesThrottleButChangedOnlyRetainsIt() {
        List<String> sql = new ArrayList<>();
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(1, null) };
        }), SQLDialect.POSTGRES)));
        for (var mode : PolicyCollectionRepository.Mode.values()) {
            var request = new PolicyCollectionRepository.Request("source-1", "", true, mode, "", 0);
            assertTrue(repository.beginDomain(request, "domain-01"));
            assertEquals(mode == PolicyCollectionRepository.Mode.CHANGED_ONLY,
                sql.get(sql.size() - 1).contains("attempted_at <= now() - interval '6 hours'"));
        }
    }
    @Test void scheduledRefreshChangedOnlyBypassesTheThrottleAndIsDerivedFromTheJobsDiscoveryRun() {
        List<String> sql = new ArrayList<>();
        List<Object[]> bindings = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.add(context.bindings());
            if (context.sql().contains("from policy_collection_request")) {
                var fields = new Field<?>[]{DSL.field("source_id", String.class), DSL.field("domain_ref", String.class),
                    DSL.field("automatic", Boolean.class), DSL.field("mode", String.class), DSL.field("scheduled", Boolean.class),
                    DSL.field("policy_id", String.class), DSL.field("event_triggered", Boolean.class)};
                var rows = create.newResult(fields);
                var row = create.newRecord(fields);
                row.set(DSL.field("source_id", String.class), "source-1"); row.set(DSL.field("domain_ref", String.class), "");
                row.set(DSL.field("automatic", Boolean.class), true); row.set(DSL.field("mode", String.class), "CHANGED_ONLY");
                row.set(DSL.field("scheduled", Boolean.class), true);
                row.set(DSL.field("policy_id", String.class), "");
                row.set(DSL.field("event_triggered", Boolean.class), false);
                rows.add(row);
                return new MockResult[] { new MockResult(1, rows) };
            }
            return new MockResult[] { new MockResult(1, null) };
        }), SQLDialect.POSTGRES)));
        var request = repository.request("job-1").orElseThrow();
        assertTrue(request.scheduled()); assertTrue(request.automatic());
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, request.mode());
        assertTrue(sql.get(0).contains("join discovery_run r on r.run_id = j.target_ref"), sql.get(0));
        assertTrue(sql.get(0).contains("j.target_kind = 'discovery_run'"));
        assertTrue(Arrays.asList(bindings.get(0)).contains(PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR));
        assertTrue(repository.beginDomain(request, "domain-01"));
        assertFalse(sql.get(sql.size() - 1).contains("interval '6 hours'"), "one scheduled run per window is not throttled");
        assertTrue(repository.beginDomain(new PolicyCollectionRepository.Request("source-1", "", true,
            PolicyCollectionRepository.Mode.CHANGED_ONLY, "", 0), "domain-01"));
        assertTrue(sql.get(sql.size() - 1).contains("interval '6 hours'"), "other automatic changed-only requests keep the allowance");
        assertFalse(new PolicyCollectionRepository.Request("source-1", "", true, PolicyCollectionRepository.Mode.CHANGED_ONLY, "", 0,
            false, "", true).throttledAutomatic(), "a read started by a policy change has its own caps");
    }
    @Test void expiredLeaseCannotPublishEvenAnOtherwiseCompleteSnapshot() {
        List<String> sql = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(0, context.sql().startsWith("select job_id")
                ? create.fetchFromStringData(new String[] { "job_id" }) : null) };
        }), SQLDialect.POSTGRES)));
        var snapshot = new PolicySnapshotRepository.Stored("policy-1", "2026-10-01T12:00:00Z", "{}", "{}");
        assertFalse(repository.publish("job-1", 7, List.of(snapshot), "synthetic-actor"));
        assertFalse(repository.checkpoint("job-1", 7, snapshot, "synthetic-actor"));
        assertFalse(repository.saveUnit(new PolicyCollectionRepository.Request("source-1", "", false,
            PolicyCollectionRepository.Mode.FULL, "job-1", 7), "unit-1", "version-1", "{}"));
        assertFalse(repository.publishWithWarnings("job-1", 7, List.of(snapshot), "synthetic-actor", "PARTIAL_SNAPSHOT layer-1: TIMEOUT"));
        assertTrue(sql.stream().anyMatch(s -> s.contains("lease_epoch = ?") && s.contains("lease_expires_at > now()")
            && s.contains("ui2_job_owner_valid(job_id,lease_epoch)") && s.contains("for update")));
        assertFalse(sql.stream().anyMatch(s -> s.startsWith("insert into policy_snapshot")
            || s.startsWith("insert into policy_unit_checkpoint") || s.startsWith("insert into cp_policy_json_chunk")));
    }    @Test void unmatchedPanMemberUsesOpaqueReferenceAndExactDiscoveryIdentity() {
        List<String> sql = new ArrayList<>();
        List<Object> bindings = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.addAll(Arrays.asList(context.bindings()));
            return new MockResult[] { new MockResult(0, create.fetchFromStringData(new String[] { "device_id", "display_name" })) };
        }), SQLDialect.POSTGRES)));
        var target = repository.panTargets("run-1", "manager-1", "synthetic-0001", "vsys1", "UNKNOWN").get(0);
        assertEquals(com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref("manager-1", "member", "synthetic-0001"), target.deviceId());
        assertNotEquals(com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref("manager-1", "member", "synthetic-1"), target.deviceId());
        assertTrue(bindings.contains("synthetic-0001"));
        assertTrue(sql.get(0).contains("d.discovery_match_key = 'palo_alto|' || c.stable_identifier"));
        assertFalse(sql.get(0).contains("lower("));
        assertEquals("UNKNOWN", target.syncStatus());
    }

    @Test void partialPublicationStoresSnapshotsUnderTheLeaseLockAndPreservesCpOutcome() {
        for (boolean completedWithWarnings : List.of(false, true)) {
            List<String> sql = new ArrayList<>(); List<Object> bindings = new ArrayList<>();
            var create = DSL.using(SQLDialect.POSTGRES);
            var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
                sql.add(context.sql()); bindings.addAll(Arrays.asList(context.bindings()));
                return new MockResult[] { new MockResult(1, context.sql().startsWith("select job_id")
                    ? create.fetchFromStringData(new String[] { "job_id" }, new String[] { "job-1" }) : null) };
            }), SQLDialect.POSTGRES)));
            var snapshots = List.of(new PolicySnapshotRepository.Stored("policy-1", "2026-10-01T12:00:00Z", "{}", "{}"));
            String warning = "PARTIAL_SNAPSHOT layer-1: TIMEOUT";
            assertTrue(completedWithWarnings ? repository.publishWithWarnings("job-1", 7, snapshots, "synthetic-actor", warning)
                    : repository.publish("job-1", 7, snapshots, "synthetic-actor", warning));
            int locked = -1, saved = -1, completed = -1;
            for (int i = 0; i < sql.size(); i++) {
                if (sql.get(i).contains("for update")) locked = i;
                if (sql.get(i).startsWith("insert into policy_snapshot")) saved = i;
                if (sql.get(i).startsWith("update jobs set state")) completed = i;
            }
            assertTrue(locked >= 0 && saved > locked && completed > saved);
            assertTrue(bindings.contains(completedWithWarnings ? "COMPLETED" : "FAILED"));
            assertTrue(bindings.contains("PARTIAL_SNAPSHOT layer-1: TIMEOUT"));
        }
    }

    @Test void warningPublicationRequiresAtLeastOneSnapshot() {
        var repository = new PolicyCollectionRepository(null);
        assertThrows(IllegalArgumentException.class, () -> repository.publishWithWarnings("job-1", 7, List.of(),
                "synthetic-actor", "PARTIAL_SNAPSHOT layer-1: TIMEOUT"));
    }

    @Test void checkpointValidatesLeaseWithoutRowLockOrTerminalTransition() {
        for (boolean live : List.of(true, false)) {
            List<String> sql = new ArrayList<>();
            var create = DSL.using(SQLDialect.POSTGRES);
            var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
                sql.add(context.sql());
                return new MockResult[] { new MockResult(live ? 1 : 0, context.sql().startsWith("select job_id")
                    ? live ? create.fetchFromStringData(new String[] { "job_id" }, new String[] { "job-1" })
                           : create.fetchFromStringData(new String[] { "job_id" }) : null) };
            }), SQLDialect.POSTGRES)));
            assertEquals(live, repository.checkpoint("job-1", 7,
                new PolicySnapshotRepository.Stored("policy-1", "2026-10-02T03:39:00Z", "{}", "{}"), "synthetic-actor"));
            assertTrue(sql.stream().anyMatch(q -> q.contains("lease_expires_at > now()")));
            assertFalse(sql.stream().anyMatch(q -> q.contains("for update")));
            assertEquals(live, sql.stream().anyMatch(q -> q.startsWith("insert into policy_snapshot")));
            assertFalse(sql.stream().anyMatch(q -> q.startsWith("update jobs")));
        }
    }
    @Test void checkpointReadTransactionEndsBeforeSnapshotWriteTransactionStarts() {
        var transactions = new AtomicInteger();
        var create = DSL.using(SQLDialect.POSTGRES);
        var db = DSL.using(new MockConnection(context -> {
            if (context.sql().startsWith("select job_id")) assertEquals(1, transactions.get());
            if (context.sql().startsWith("insert into policy_snapshot")) assertEquals(2, transactions.get());
            return new MockResult[] { new MockResult(1, context.sql().startsWith("select job_id")
                ? create.fetchFromStringData(new String[] { "job_id" }, new String[] { "job-1" }) : null) };
        }), SQLDialect.POSTGRES);
        var delegate = new JooqTransactionBoundary(db);
        var tx = new com.securityexpert.nexus.ui2.persistence.TransactionBoundary() {
            @Override public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) {
                transactions.incrementAndGet(); return delegate.inTransaction(work);
            }
        };
        assertTrue(new PolicyCollectionRepository(tx).checkpoint("job-1", 7,
            new PolicySnapshotRepository.Stored("policy-1", "2026-10-02T00:00:00Z", "{}", "{}"), "synthetic-actor"));
        assertEquals(2, transactions.get());
    }

    @Test void statusReadsLatestLayerCountersInCurrentLeaseEpoch() {
        List<String> sql = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(1, create.fetchFromStringData(
                new String[] { "state", "cancel_requested", "reason", "step", "total", "layer", "layers", "rules", "packages_done", "packages_total", "domains_done", "domains_total", "read_timeout_seconds", "started_at", "last_activity_at", "failure_codes" },
                new String[] { "EXECUTING", "true", "", "12", "0", "2", "5", "4000", "14", "43", "3", "3", "60", "2026-10-05T06:00:00Z", "2026-10-05T06:22:48Z", "READ_TIMEOUT,COLLECTION_FAILED,READ_TIMEOUT" })) };
        }), SQLDialect.POSTGRES)));
        var status = repository.status("job-1").orElseThrow();
        assertEquals(true, status.get("cancelRequested"));
        assertEquals(12, status.get("step"));
        assertEquals(0, status.get("total"));
        assertEquals(2, status.get("layer"));
        assertEquals(5, status.get("layers"));
        assertEquals(4000, status.get("rulesFetched"));
        assertEquals(14, status.get("packagesDone"));
        assertEquals(43, status.get("packagesTotal"));
        assertEquals(60L, status.get("readTimeoutSeconds"));
        assertEquals("2026-10-05T06:00:00Z", status.get("startedAt"));
        assertEquals("2026-10-05T06:22:48Z", status.get("lastActivityAt"));
        assertEquals(List.of("READ_TIMEOUT", "COLLECTION_FAILED", "READ_TIMEOUT"), status.get("unitFailureCodes"));
        assertEquals(3, status.get("gapUnits"));
        assertTrue(sql.get(0).contains("array_to_string(array(select"));
        assertTrue(sql.get(0).contains("nullif(split_part(l.step_kind, '_', 6), '')"));
        assertTrue(sql.get(0).contains("^POLICY_PROGRESS_[0-9]+$"));
        assertTrue(sql.get(0).contains("POLICY_PROGRESS_GAP_"));
        assertTrue(sql.get(0).contains("order by step_index desc limit 1"));
        assertTrue(sql.get(0).contains("lease_epoch = j.lease_epoch"));
        assertTrue(sql.get(0).contains("select step_index, step_kind"));
        assertFalse(sql.get(0).contains("max(")); // An earlier total must not replace the latest progress total.
    }

    @Test void latestStatusUsesSubmittedTimeAndOnlyTheSelectedJob() {
        List<String> sql = new ArrayList<>(); List<Object> bindings = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.addAll(Arrays.asList(context.bindings()));
            return new MockResult[] { new MockResult(1, context.sql().startsWith("select p.job_id")
                ? create.fetchFromStringData(new String[]{"job_id"}, new String[]{"job-latest"})
                : create.fetchFromStringData(new String[]{"state", "cancel_requested", "reason", "step", "total", "layer", "layers", "rules", "packages_done", "packages_total", "domains_done", "domains_total", "read_timeout_seconds", "started_at", "last_activity_at", "failure_codes"},
                    new String[]{"COMPLETED", "false", "", "4", "0", "0", "0", "0", null, null, null, null, "0", null, null, null})) };
        }), SQLDialect.POSTGRES)));
        var status = repository.latestStatus("source-1").orElseThrow();
        assertEquals("job-latest", status.get("jobId"));
        assertFalse(status.containsKey("packagesTotal")); // Legacy rows cannot prove package totals.
        assertEquals("COMPLETED", status.get("state"));
        assertEquals(false, status.get("cancelRequested"));
        assertEquals(0, status.get("total"));
        assertEquals(List.of(), status.get("unitFailureCodes"));
        assertEquals(0, status.get("gapUnits"));
        assertTrue(sql.get(0).contains("order by j.submitted_at desc limit 1"));
        assertEquals(List.of("source-1", "job-latest"), bindings);
    }

    @Test void statusWithoutGapsReturnsEmptyFailureCodes() {
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context ->
            new MockResult[] { new MockResult(1, create.fetchFromStringData(
                new String[] { "state", "cancel_requested", "reason", "step", "total", "layer", "layers", "rules", "packages_done", "packages_total", "domains_done", "domains_total", "read_timeout_seconds", "started_at", "last_activity_at", "failure_codes" },
                new String[] { "COMPLETED", "false", "", "0", "0", "0", "0", "0", "0", null, "0", "0", "0", null, null, "" })) }
        ), SQLDialect.POSTGRES)));
        var status = repository.status("job-1").orElseThrow();
        assertEquals(List.of(), status.get("unitFailureCodes"));
        assertEquals(0, status.get("gapUnits"));
    }

    @Test void inventoryReuseQueriesExactDomainTypeAndConfiguredCutoffWithoutChangingSnapshot() {
        var sql = new ArrayList<String>(); var bindings = new ArrayList<Object>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var calls = new AtomicInteger();
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.addAll(Arrays.asList(context.bindings()));
            var rows = calls.getAndIncrement() == 0 ? create.fetchFromStringData(new String[] { "present" }, new String[] { "1" })
                : create.fetchFromStringData(new String[] { "present" });
            return new MockResult[] { new MockResult(rows.size(), rows) };
        }), SQLDialect.POSTGRES)));
        var cutoff = java.time.Instant.parse("2026-10-04T10:00:00Z");
        assertTrue(repository.inventoryFresh("source-1", "domain-1", "hosts", cutoff));
        assertFalse(repository.inventoryFresh("source-1", "domain-2", "hosts", cutoff));
        assertTrue(sql.stream().allMatch(query -> query.startsWith("select 1 from cp_policy_object_inventory")
            && query.contains("source_id = ?") && query.contains("domain_ref = ?") && query.contains("object_type = ?")
            && query.contains("collected_at > ?::timestamptz") && query.contains("snapshot->>'status' <> 'UNSUPPORTED'")));
        assertTrue(bindings.contains(cutoff.toString())); assertTrue(bindings.contains("domain-2"));
    }

    @Test void previousDomainUsesLatestAttemptWithoutFilteringOutGaps() {
        List<String> sql = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(1, create.fetchFromStringData(new String[] { "complete", "signal", "snapshots" },
                new String[] { "false", "{}", "[]" })) };
        }), SQLDialect.POSTGRES)));
        assertFalse(repository.previousDomain("source-1", "domain-1").orElseThrow().complete());
        assertTrue(sql.get(0).contains("order by attempted_at desc limit 1"));
        assertFalse(sql.get(0).contains("and complete"));
    }
    @Test void lostLeaseCannotWriteADomainReuseMarker() {
        List<String> sql = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql());
            return new MockResult[] { new MockResult(0, context.sql().startsWith("select job_id")
                ? create.fetchFromStringData(new String[] { "job_id" }) : null) };
        }), SQLDialect.POSTGRES)));
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 7);
        assertFalse(repository.saveDomain(request, "domain-1", "REUSED", true, "{}", "[]", 0, null, "synthetic-actor"));
        assertTrue(sql.stream().noneMatch(q -> q.startsWith("insert into cp_policy_domain_run")));
    }

    /** V185 (path analysis A2 / G7): bindings are written as a difference inside an audited transaction. */
    @Test void targetBindingsAreWrittenAsADifferenceUnderAnAuditedActor() {
        List<String> sql = new ArrayList<>();
        List<Object[]> bindings = new ArrayList<>();
        var create = DSL.using(SQLDialect.POSTGRES);
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.add(context.bindings());
            if (context.sql().startsWith("select binding_id")) {
                var fields = new Field<?>[]{DSL.field("binding_id", Long.class), DSL.field("device_id", String.class),
                    DSL.field("context", String.class), DSL.field("install_on_ref", String.class)};
                var rows = create.newResult(fields);
                for (Object[] stored : new Object[][]{{1L, "device-1", "", "ref-a"}, {2L, "device-9", "", "ref-a"}}) {
                    var row = create.newRecord(fields);
                    row.set(DSL.field("binding_id", Long.class), (Long) stored[0]); row.set(DSL.field("device_id", String.class), (String) stored[1]);
                    row.set(DSL.field("context", String.class), (String) stored[2]); row.set(DSL.field("install_on_ref", String.class), (String) stored[3]);
                    rows.add(row);
                }
                return new MockResult[] { new MockResult(rows.size(), rows) };
            }
            return new MockResult[] { new MockResult(1, null) };
        }), SQLDialect.POSTGRES)));
        repository.saveTargetBindings("policy-1", List.of(new PolicyCollectionRepository.TargetBinding("device-1", "", "policy-1", "ref-a"),
            new PolicyCollectionRepository.TargetBinding("device-2", "vs-02", "policy-1", "ref-a")), "system:worker");
        assertTrue(sql.get(0).startsWith("SET LOCAL app.actor_fingerprint") && sql.get(1).contains("policy_collect_target_binding"), sql.toString());
        assertEquals(1, sql.stream().filter(q -> q.startsWith("delete from policy_target_binding")).count(), "only the vanished row is deleted");
        int delete = sql.indexOf(sql.stream().filter(q -> q.startsWith("delete from policy_target_binding")).findFirst().orElseThrow());
        assertEquals(2L, ((Number) bindings.get(delete)[0]).longValue());
        var inserts = new ArrayList<Object[]>();
        for (int i = 0; i < sql.size(); i++) if (sql.get(i).startsWith("insert into policy_target_binding")) inserts.add(bindings.get(i));
        assertEquals(1, inserts.size(), "the unchanged row is not rewritten (no audit row)");
        assertEquals(List.of("device-2", "vs-02", "policy-1", "ref-a"), Arrays.asList(inserts.get(0)).subList(0, 4));
        assertThrows(IllegalArgumentException.class, () -> repository.saveTargetBindings("policy-1",
            List.of(new PolicyCollectionRepository.TargetBinding("device-1", "", "policy-2", "ref-a")), "system:worker"));
    }
    @Test void domainServerPlacementIsReplacedAsOneSetInOneTransaction() {
        List<String> sql = new ArrayList<>();
        List<Object[]> bindings = new ArrayList<>();
        var repository = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            sql.add(context.sql()); bindings.add(context.bindings());
            return new MockResult[] { new MockResult(1, null) };
        }), SQLDialect.POSTGRES)));
        repository.replaceDomainServerPlacement("mds-1", List.of(
            new PolicyCollectionRepository.DomainServerPlacement("uid-1", "DOM-SYNTH-01", "DMS-SYNTH-01a", "MDS-SYNTH-01", true),
            new PolicyCollectionRepository.DomainServerPlacement("uid-1", "DOM-SYNTH-01", "DMS-SYNTH-01b", "MDS-SYNTH-02", false)));
        assertEquals(3, sql.size());
        assertTrue(sql.get(0).contains("delete from cp_domain_server_placement where source_id"));
        assertTrue(sql.get(1).contains("insert into cp_domain_server_placement"));
        assertEquals("MDS-SYNTH-02", bindings.get(2)[4]); assertEquals(false, bindings.get(2)[5]);
    }
}
