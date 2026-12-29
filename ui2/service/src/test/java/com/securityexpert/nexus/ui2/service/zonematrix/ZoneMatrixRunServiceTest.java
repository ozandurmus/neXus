package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.FailureReason;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.boot.ZoneMatrixConfiguration;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.*;
import com.sun.management.ThreadMXBean;
import java.lang.management.ManagementFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.LongUnaryOperator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;

/**
 * Zone matrix delivery step 4b-1 & 4b-2a: durable runs on the own bounded pool (docs/design/ZONE_MATRIX_CONTRACT.md
 * sections 5.1, 8.1, 8.2 and 9; acceptance criteria ZM-10 and the parts of ZM-39 this step owns: the separate pool,
 * the time limit ends a run FAILED, a pod kill or a failed write never leaves partial findings visible). Synthetic zone
 * names and RFC 5737 documentation blocks only.
 */
class ZoneMatrixRunServiceTest {
    private static final Instant NOW = Instant.parse("2026-11-23T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final PolicyObject OBJ_ANY = new PolicyObject("obj-any", "ANY", "any", List.of(), List.of("any"), "RESOLVED");
    private static final PolicySnapshot.Cell ANY_CELL = new PolicySnapshot.Cell(List.of("obj-any"), false);
    private static final String POLICY = "pol-" + "0042-Ab";

    private final List<ZoneMatrixRunService> services = new ArrayList<>();

    @AfterEach void closeServices() { services.forEach(ZoneMatrixRunService::close); }

    // ------------------------------------------------------------------ fixture

    /** A published version: ZONE-ALPHA 192.0.2.0/25, ZONE-BRAVO 198.51.100.0/24; ALPHA -> BRAVO allows tcp/443 only. */
    private static final class Matrix {
        final ZoneMatrixServiceTest.Memory versions = new ZoneMatrixServiceTest.Memory();
        final Map<String, PolicySnapshot> snapshots = new ConcurrentHashMap<>();
        final String versionId;
        final int versionNumber;
        final String contentSha256;

        Matrix() {
            var service = new ZoneMatrixService(versions, new Principals() {
                @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
                @Override public boolean isRoot(String actor) { return false; }
            }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC));
            String alpha = (String) service.createZone("security-1", null,
                    new ZoneInput("ZONE-ALPHA", "", "USER", List.of("192.0.2.0/25"))).get("zone_id");
            long rev = versions.draft().orElseThrow().revision();
            String bravo = (String) service.createZone("security-1", rev,
                    new ZoneInput("ZONE-BRAVO", "", "APPLICATION", List.of("198.51.100.0/24"))).get("zone_id");
            rev = versions.draft().orElseThrow().revision();
            service.setCell("security-1", rev,
                    new CellInput(alpha, bravo, "ALLOW_LISTED", List.of("tcp/443"), "HIGH", "web tier", ""));
            var draft = versions.draft().orElseThrow();
            var published = service.publish("compliance-1", false,
                    new PublishRequest(draft.revision(), draft.contentSha256(), null));
            versionId = (String) published.get("version_id");
            versionNumber = ((Number) published.get("number")).intValue();
            contentSha256 = versions.active().orElseThrow().contentSha256();
        }

        PolicyCatalog catalog() {
            return new PolicyCatalog() {
                @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
                @Override public Optional<PolicySnapshot> find(String policyId) {
                    return Optional.ofNullable(snapshots.get(policyId));
                }
            };
        }
    }

    private static PolicyObject addr(String id, String name, String cidr) {
        return new PolicyObject(id, name, "address", List.of(), List.of("ip-netmask: " + cidr), "RESOLVED");
    }

    private static PolicyObject svc(String id, String name, String proto, String port) {
        return new PolicyObject(id, name, "service", List.of(), List.of("protocol/" + proto + "/port: " + port), "RESOLVED");
    }

    private static Rule rule(String id, int number, String name, Boolean enabled, String src, String dst, String service) {
        return new Rule(id, "uid-" + id, number, name, enabled, new PolicySnapshot.Cell(List.of(src), false),
                new PolicySnapshot.Cell(List.of(dst), false), new PolicySnapshot.Cell(List.of(service), false), ANY_CELL,
                "allow", "Log", "", Map.of());
    }

    /**
     * Four rules: COMPLIANT (alpha -> bravo tcp/443), VIOLATION (alpha -> bravo tcp/22), NOT_EVALUABLE (source object
     * not collected), and a disabled rule (NOT_APPLICABLE). Rule and object names are planted markers for ZM-10.
     */
    private static PolicySnapshot snapshot(String policyId) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("obj-any", OBJ_ANY);
        objects.put("src", addr("src", "PLANTED-SRC-OBJECT", "192.0.2.16/28"));
        objects.put("dst", addr("dst", "PLANTED-DST-OBJECT", "198.51.100.77/32"));
        objects.put("https", svc("https", "HTTPS", "tcp", "443"));
        objects.put("ssh", svc("ssh", "SSH", "tcp", "22"));
        List<Rule> rules = List.of(
                rule("r1", 1, "PLANTED-RULE-COMPLIANT", true, "src", "dst", "https"),
                rule("r2", 2, "PLANTED-RULE-VIOLATION", true, "src", "dst", "ssh"),
                rule("r3", 3, "PLANTED-RULE-UNRESOLVED", true, "missing-object", "dst", "https"),
                rule("r4", 4, "PLANTED-RULE-DISABLED", false, "src", "dst", "ssh"));
        return new PolicySnapshot(
                new Metadata(policyId, "src-1", "FW-TANGO-04", "PAN", "dom-1", "DOM-BRAVO-02", "PLANTED-POLICY-NAME",
                        "2026-11-23T08:00:00Z", "art-1", List.of(new Target("gw-1", "FW-JULIET-06", "vsys1", "IN_SYNC"))),
                List.of(new Section(PolicySnapshot.ref(policyId, "PAN device-group", "pre-rulebase"), "Pre rules",
                        "PAN device-group", null, rules)),
                objects);
    }

    private ZoneMatrixRunService service(Matrix m, FakeRuns runs, PolicyCatalog catalog, Duration limit,
            ExecutorService pool, ScheduledExecutorService watchdog) {
        var s = new ZoneMatrixRunService(runs, m.versions, catalog, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC), limit,
                pool, watchdog);
        services.add(s);
        return s;
    }

    private ZoneMatrixRunService direct(Matrix m, FakeRuns runs) {
        return service(m, runs, m.catalog(), Duration.ofMinutes(5), new DirectExecutor(),
                ZoneMatrixRunService.newWatchdog());
    }

    private ZoneMatrixRunService serviceWithHeap(Matrix m, FakeRuns runs, PolicyCatalog catalog, Duration limit,
            long heapCeilingBytes, LongUnaryOperator threadAllocatedBytes, ExecutorService pool,
            ScheduledExecutorService watchdog) {
        var s = new ZoneMatrixRunService(runs, m.versions, catalog, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC), limit,
                heapCeilingBytes, threadAllocatedBytes, pool, watchdog);
        services.add(s);
        return s;
    }

    // ------------------------------------------------------------------ tests

    @Test
    void zm39_failureMidWriteLeavesNoVisibleFindings() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        var service = direct(m, runs);

        var first = service.submit(POLICY, null);
        var before = runs.latestComplete(POLICY).orElseThrow();
        assertEquals(first.runId(), before.runId());
        List<ZoneMatrixRunRepository.Finding> visible = runs.findingsOf(first.runId());
        assertEquals(2, visible.size());

        runs.failNextComplete = true;
        var second = service.submit(POLICY, null);
        assertFalse(second.alreadyRunning());
        FakeRuns.Row failed = runs.rows.get(second.runId());
        assertEquals("FAILED", failed.state);
        assertEquals("STORE_ERROR", failed.failureReason);
        assertEquals(List.of(), runs.findingsOf(second.runId()), "a failed run never shows findings");
        assertEquals(0, runs.findings.getOrDefault(second.runId(), List.of()).size(), "nothing of the rolled-back write stays");
        assertEquals(before, runs.latestComplete(POLICY).orElseThrow(), "the last COMPLETE run is unchanged");
        assertEquals(visible, runs.findingsOf(first.runId()));
    }

    @Test
    void zm39_timeLimitEndsRunFailedWithoutFindings() throws Exception {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        PolicyCatalog slow = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                try {
                    Thread.sleep(2_000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt(); // the watchdog interrupted the run
                }
                return Optional.ofNullable(m.snapshots.get(policyId));
            }
        };
        var service = service(m, runs, slow, Duration.ofMillis(100), ZoneMatrixRunService.newPool(),
                ZoneMatrixRunService.newWatchdog());

        long t0 = System.nanoTime();
        var submission = service.submit(POLICY, null);
        service.close(); // waits for the run to end; the watchdog keeps running meanwhile
        assertTrue(System.nanoTime() - t0 < 1_500_000_000L, "the watchdog interrupts the run at its limit");
        FakeRuns.Row row = runs.rows.get(submission.runId());
        assertEquals("FAILED", row.state);
        assertEquals("TIME_LIMIT", row.failureReason);
        assertEquals(0, runs.completeCalls.get(), "a run over its limit never reaches the findings write");
        assertTrue(runs.findings.isEmpty());
        assertTrue(runs.latestComplete(POLICY).isEmpty());
    }

    @Test
    void zm39_evaluationThatOutlivesItsWatchdogWritesNothing() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        var service = direct(m, runs);
        String runId = service.submit(POLICY, null).runId();
        // A run failed by the time limit (or by startup recovery) refuses the late completion: nothing is written.
        assertFalse(runs.complete(runId, NOW, 1L, new ZoneMatrixRunRepository.Counts(0, 0, 0, 0, 0, 0),
                new ZoneMatrixRunRepository.Coverage("COMPLETE", List.of(), 0, true, "PAN", null, 0), List.of()));
    }

    @Test
    void secondSubmitForRunningPolicyReturnsSameRun() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        var held = new HoldingExecutor();
        var service = service(m, runs, m.catalog(), Duration.ofMinutes(5), held, ZoneMatrixRunService.newWatchdog());

        var first = service.submit(POLICY, null);
        var second = service.submit(" " + POLICY + " ", null);
        assertFalse(first.alreadyRunning());
        assertTrue(second.alreadyRunning());
        assertEquals(first.runId(), second.runId());
        assertEquals(1, runs.rows.size(), "never a parallel run");
        assertEquals(1, held.tasks.size());

        // A run another pod holds (RUNNING in the database) is returned too.
        String other = "pol-" + "0042-ab"; // differs by case only: a different opaque id (identity law)
        runs.rows.put("00000000-0000-4000-8000-000000000099", FakeRuns.Row.running(
                "00000000-0000-4000-8000-000000000099", other, m.versionId));
        var third = service.submit(other, null);
        assertTrue(third.alreadyRunning());
        assertEquals("00000000-0000-4000-8000-000000000099", third.runId());

        held.runAll();
        assertEquals("COMPLETE", runs.rows.get(first.runId()).state);
        assertFalse(service.submit(POLICY, null).alreadyRunning(), "a finished run frees the policy");
    }

    @Test
    void atMostTwoRunsInFlight() throws Exception {
        assertEquals(2, ZoneMatrixRunService.THREADS);
        var m = new Matrix();
        var runs = new FakeRuns();
        AtomicInteger active = new AtomicInteger();
        AtomicInteger peak = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch twoEntered = new CountDownLatch(2);
        PolicyCatalog gated = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                peak.accumulateAndGet(active.incrementAndGet(), Math::max);
                twoEntered.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    active.decrementAndGet();
                }
                return Optional.of(snapshot(policyId));
            }
        };
        var service = service(m, runs, gated, Duration.ofMinutes(5), ZoneMatrixRunService.newPool(),
                ZoneMatrixRunService.newWatchdog());
        List<String> ids = new ArrayList<>();
        for (int i = 1; i <= 5; i++) ids.add(service.submit("pol-" + i, null).runId());
        assertTrue(twoEntered.await(10, TimeUnit.SECONDS));
        Thread.sleep(200);
        assertEquals(2, peak.get(), "the own pool runs at most two evaluations at once");
        release.countDown();
        service.close();
        assertEquals(2, peak.get());
        for (String id : ids) assertEquals("COMPLETE", runs.rows.get(id).state);
    }

    @Test
    void zm39_startupMarksRunningAsInterrupted() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        var service = direct(m, runs);
        String complete = service.submit(POLICY, null).runId();
        runs.rows.put("00000000-0000-4000-8000-000000000001",
                FakeRuns.Row.running("00000000-0000-4000-8000-000000000001", "pol-a", m.versionId));
        runs.rows.put("00000000-0000-4000-8000-000000000002",
                FakeRuns.Row.running("00000000-0000-4000-8000-000000000002", "pol-b", m.versionId));

        assertEquals(2, service.recoverInterrupted());
        for (String id : List.of("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002")) {
            assertEquals("FAILED", runs.rows.get(id).state);
            assertEquals("INTERRUPTED_AT_STARTUP", runs.rows.get(id).failureReason);
            assertEquals(List.of(), runs.findingsOf(id));
        }
        assertEquals("COMPLETE", runs.rows.get(complete).state);
        assertTrue(runs.latestComplete("pol-a").isEmpty(), "an interrupted run is never read");
        assertEquals(0, service.recoverInterrupted());
    }

    @Test
    void onlyNonCompliantOutcomesStoredCountsForAll() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        var service = direct(m, runs);

        String runId = service.submit(POLICY, null).runId();
        var run = runs.latestComplete(POLICY).orElseThrow();
        assertEquals(runId, run.runId());
        assertEquals(m.versionId, run.versionId());
        assertEquals(m.versionNumber, run.versionNumber());
        assertEquals(m.contentSha256, run.contentSha256());
        assertEquals(ZoneMatrixEvaluator.ENGINE_VERSION, run.engineVersion());
        assertEquals(new ZoneMatrixRunRepository.Counts(1, 1, 1, 0, 1, 2), run.counts());
        assertEquals(Instant.parse("2026-11-23T08:00:00Z"), run.snapshotCollectedAt());
        assertEquals(4, run.snapshotRuleCount());

        List<ZoneMatrixRunRepository.Finding> findings = runs.findingsOf(runId);
        assertEquals(List.of("VIOLATION", "NOT_EVALUABLE"), findings.stream().map(ZoneMatrixRunRepository.Finding::outcome).toList());
        var violation = findings.get(0);
        assertEquals(POLICY, violation.policySourceId(), "the opaque policy id is kept byte-exact");
        assertEquals("uid-r2", violation.ruleUid());
        assertEquals(1, violation.violatedCells().size());
        assertEquals(List.of("tcp/22"), violation.violatedCells().get(0).notAllowedServices());
        assertNotNull(violation.violatedCells().get(0).witness(), "the witness tuple is stored as the engine returns it");
        assertEquals(1, violation.violatedPairs().size());
        assertEquals(NOW, violation.firstObservedAt());
        assertEquals(NOW, violation.firstObservedAnyVersion());
        assertEquals(NOW, violation.lastObservedAt());
        assertNull(violation.resolvedAt());
        assertNull(violation.resolutionReason());

        var undecided = findings.get(1);
        assertEquals(NOW, undecided.firstObservedAt());
        assertNull(undecided.firstObservedAnyVersion());
        assertEquals(NOW, undecided.lastObservedAt());
        assertNull(undecided.resolvedAt());
        assertNull(undecided.resolutionReason());
        assertNotNull(undecided.reason());
    }

    /** A resolved finding of rule number {@code n} resolved at {@code at} for {@code reason} (synthetic, no witness). */
    private static ZoneMatrixRunRepository.Finding resolvedFinding(int n, Instant at, String reason) {
        return new ZoneMatrixRunRepository.Finding(POLICY, "uid-" + n, List.of(), List.of("zone-a->zone-b"), "rid-" + n, n,
                "rule-fw-tango-04-" + n, "s", "Pre rules", List.of(), "VIOLATION", "statement DENY_ALL", "HIGH", List.of(),
                null, List.of(), List.of(), null, at.minus(Duration.ofDays(20)), at.minus(Duration.ofDays(20)),
                at.minus(Duration.ofDays(1)), at, reason);
    }

    @Test
    void resolvedWithinWindowListsEveryReasonInsideTheOperatorWindowAndNothingOlder() {
        var runs = new FakeRuns();
        var row = FakeRuns.Row.running("run-resolved-1", POLICY, "version-1");
        row.state = ZoneMatrixRunRepository.STATE_COMPLETE;
        row.finishedAt = NOW;
        runs.rows.put(row.runId, row);
        record Seed(int n, Duration age, String reason) {}
        for (var seed : List.of(
                new Seed(1, Duration.ofHours(1), "RULE_CHANGED"),
                new Seed(2, Duration.ofDays(2), "RULE_REMOVED_OR_DISABLED"),
                new Seed(3, Duration.ofDays(6), "MATRIX_VERSION_CHANGED"),
                new Seed(4, Duration.ofDays(8), "RULE_CHANGED"))) {
            runs.storedRows.add(new FakeRuns.StoredRow(runs.nextFindingId.incrementAndGet(), row.runId,
                    resolvedFinding(seed.n(), NOW.minus(seed.age()), seed.reason())));
        }
        var service = direct(new Matrix(), runs);

        var inDefaultWindow = service.resolvedWithinWindow();
        assertEquals(7, inDefaultWindow.windowDays(), "no settings source: the default seven days");
        assertEquals(NOW, inDefaultWindow.evaluatedAt(), "the window ends at the injected clock, not the wall clock");
        assertEquals(List.of("RULE_CHANGED", "RULE_REMOVED_OR_DISABLED", "MATRIX_VERSION_CHANGED"),
                inDefaultWindow.findings().stream().map(r -> r.finding().resolutionReason()).toList(),
                "the three in-window findings, newest resolution first; the eight-day-old one is outside");

        service.setResolvedWindowDays(() -> 30);
        var inThirty = service.resolvedWithinWindow();
        assertEquals(30, inThirty.windowDays());
        assertEquals(4, inThirty.findings().size(), "the operator setting is the window");

        service.setResolvedWindowDays(() -> 0);
        assertEquals(7, service.resolvedWithinWindow().windowDays(), "a value outside 1..90 is the default, never a guess");
        service.setResolvedWindowDays(() -> { throw new IllegalStateException("settings unreadable"); });
        assertEquals(7, service.resolvedWithinWindow().windowDays(), "a failing settings read is the default window");
    }

    @Test
    void refusesWithoutPublishedVersionOrPolicy() {
        var runs = new FakeRuns();
        var empty = new ZoneMatrixServiceTest.Memory();
        var service = new ZoneMatrixRunService(runs, empty, null, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC),
                Duration.ofSeconds(30), new DirectExecutor(), ZoneMatrixRunService.newWatchdog());
        services.add(service);
        assertEquals("INVALID_POLICY", assertThrows(Refused.class, () -> service.submit(" ", null)).code);
        assertEquals("NO_ACTIVE_VERSION", assertThrows(Refused.class, () -> service.submit(POLICY, null)).code);
        assertEquals("NOT_FOUND", assertThrows(Refused.class, () -> service.submit(POLICY, "no-such-version")).code);
        assertTrue(runs.rows.isEmpty());

        var m = new Matrix();
        var missing = direct(m, runs);
        String runId = missing.submit("pol-not-stored", null).runId();
        assertEquals("FAILED", runs.rows.get(runId).state);
        assertEquals("SNAPSHOT_MISSING", runs.rows.get(runId).failureReason);
    }

    @Test
    void fullQueueEndsTheNewRunFailedPoolSaturated() {
        var m = new Matrix();
        var runs = new FakeRuns();
        ExecutorService refusing = new DirectExecutor() {
            @Override public void execute(Runnable command) { throw new RejectedExecutionException("full"); }
        };
        var service = service(m, runs, m.catalog(), Duration.ofSeconds(30), refusing, ZoneMatrixRunService.newWatchdog());
        var submission = service.submit(POLICY, null);
        assertEquals("FAILED", submission.state());
        assertEquals("POOL_SATURATED", runs.rows.get(submission.runId()).failureReason);
        assertFalse(service.submit(POLICY, null).alreadyRunning(), "a refused run does not hold the policy");
    }

    @Test
    void zm10_logsCarryIdsAndCountsOnly() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        Logger logger = (Logger) LoggerFactory.getLogger(ZoneMatrixRunService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            var service = direct(m, runs);
            String ok = service.submit(POLICY, null).runId();
            runs.failNextComplete = true;
            service.submit(POLICY, null);
            service.submit("pol-not-stored", null);
            runs.rows.put("00000000-0000-4000-8000-000000000003",
                    FakeRuns.Row.running("00000000-0000-4000-8000-000000000003", "pol-c", m.versionId));
            service.recoverInterrupted();

            List<String> lines = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(lines.stream().anyMatch(l -> l.startsWith("zone_matrix_run_finished") && l.contains("run_id=" + ok)
                    && l.contains("version_number=" + m.versionNumber) && l.contains("content_sha256=" + m.contentSha256)
                    && l.contains("violation=1") && l.contains("findings=2")), lines.toString());
            assertTrue(lines.stream().anyMatch(l -> l.contains("failure_reason=STORE_ERROR")), lines.toString());
            assertTrue(lines.stream().anyMatch(l -> l.contains("failure_reason=SNAPSHOT_MISSING")), lines.toString());
            assertTrue(lines.stream().anyMatch(l -> l.equals("zone_matrix_runs_interrupted_at_startup count=1")), lines.toString());
            for (String line : lines) {
                for (String planted : List.of("ZONE-ALPHA", "ZONE-BRAVO", "192.0.2.", "198.51.100.", "PLANTED-",
                        "FW-TANGO-04", "FW-JULIET-06", "DOM-BRAVO-02", "tcp/22", "web tier", "injected")) {
                    assertFalse(line.contains(planted), "log line carries " + planted + ": " + line);
                }
            }
            for (ILoggingEvent event : appender.list) assertNull(event.getThrowableProxy(), "no stack trace or message");
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void zoneDefinitionGapsArePersistedOnCompleteAggregatedOnActiveVersionAndNeverLogged() {
        var m = new Matrix();
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("obj-any", OBJ_ANY);
        objects.put("rfc1918", addr("rfc1918", "PLANTED-PRIVATE-NET", "10.77.0.0/16"));
        objects.put("dst", addr("dst", "PLANTED-DST-OBJECT", "198.51.100.77/32"));
        objects.put("https", svc("https", "HTTPS", "tcp", "443"));
        List<Rule> rules = List.of(
                rule("r-gap", 5, "PLANTED-GAP-RULE-NAME", true, "rfc1918", "dst", "https"));
        PolicySnapshot snap = new PolicySnapshot(
                new Metadata(POLICY, "src-1", "FW-TANGO-04", "PAN", "dom-1", "DOM-BRAVO-02", "PLANTED-POLICY-NAME",
                        "2026-11-23T08:00:00Z", "art-1", List.of()),
                List.of(new Section(PolicySnapshot.ref(POLICY, "PAN device-group", "pre-rulebase"), "PLANTED-CUSTOM-SECTION",
                        "PAN device-group", null, rules)),
                objects);
        m.snapshots.put(POLICY, snap);
        PolicyCatalog catalogWithView = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", POLICY);
                row.put("vendor", "PAN");
                row.put("name", "PLANTED-POLICY-NAME");
                row.put("sourceId", "src-1");
                row.put("sourceName", "FW-TANGO-04");
                row.put("collectedAt", "2026-11-23T08:00:00Z");
                row.put("ruleCount", 1);
                return List.of(row);
            }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                return Optional.ofNullable(m.snapshots.get(policyId));
            }
        };

        var runs = new FakeRuns();
        Logger logger = (Logger) LoggerFactory.getLogger(ZoneMatrixRunService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            var service = service(m, runs, catalogWithView, Duration.ofMinutes(5), new DirectExecutor(),
                    ZoneMatrixRunService.newWatchdog());
            String runId = service.submit(POLICY, null).runId();

            var storedRun = runs.latestComplete(POLICY).orElseThrow();
            assertEquals(1, storedRun.zoneDefinitionGaps().size());
            var gap = storedRun.zoneDefinitionGaps().get(0);
            assertEquals("r-gap", gap.ruleId());
            assertEquals(5, gap.ruleNumber());
            assertEquals("PLANTED-GAP-RULE-NAME", gap.ruleName());
            assertEquals("PLANTED-CUSTOM-SECTION", gap.sectionName());
            assertEquals(List.of("10.77.0.0-10.77.255.255"), gap.unassignedPrivateRanges());

            var summary = service.storedSummary();
            assertEquals(1, summary.zoneDefinitionGaps().size());
            assertEquals(POLICY, summary.zoneDefinitionGaps().get(0).policySourceId());
            assertEquals(runId, summary.zoneDefinitionGaps().get(0).runId());
            assertEquals(gap, summary.zoneDefinitionGaps().get(0).gap());

            List<String> lines = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(lines.stream().anyMatch(l -> l.startsWith("zone_matrix_run_finished") && l.contains("gaps=1")),
                    lines.toString());
            for (String line : lines) {
                for (String forbidden : List.of("10.77.0.0", "PLANTED-GAP-RULE-NAME", "PLANTED-CUSTOM-SECTION", "PLANTED-PRIVATE-NET")) {
                    assertFalse(line.contains(forbidden), "log line leaked " + forbidden + ": " + line);
                }
            }
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void theStoredSummaryCountsNoPolicyAsStaleForAgeWhenACompletedCollectionConfirmedIt() {
        var m = new Matrix();
        Map<String, Instant> confirmed = new LinkedHashMap<>();
        var catalog = new ZoneMatrixService.InventoryPolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() {
                return List.of(Map.of("id", POLICY, "vendor", "CP", "name", "policy-synthetic",
                        "collectedAt", NOW.minus(Duration.ofHours(72)).toString()));
            }
            @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.empty(); }
            @Override public Map<String, com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds.Bound> memberBounds(
                    PolicySnapshot snapshot) {
                return Map.of();
            }
            @Override public Map<String, Instant> confirmedUnchanged() { return confirmed; }
        };
        var service = service(m, new FakeRuns(), catalog, Duration.ofMinutes(5), new DirectExecutor(),
                ZoneMatrixRunService.newWatchdog());
        var age = ZoneMatrixStaleness.Reason.SNAPSHOT_OLDER_THAN_THRESHOLD;

        assertTrue(service.storedSummary().policies().get(0).staleness().reasons().contains(age));
        confirmed.put(POLICY, NOW.minus(Duration.ofHours(1)));
        assertFalse(service.storedSummary().policies().get(0).staleness().reasons().contains(age));
    }

    @Test
    void zm39_heapCeilingExceededDuringEvaluationEndsRunFailedWithoutFindings() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        long baseline = 100L * 1024L * 1024L;
        long ceiling = 16L * 1024L * 1024L;
        AtomicLong allocatedBytes = new AtomicLong(baseline);
        PolicyCatalog spiking = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                allocatedBytes.set(baseline + ceiling + 1L);
                try {
                    Thread.sleep(2_000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt(); // the heap watchdog interrupted the run
                }
                return Optional.ofNullable(m.snapshots.get(policyId));
            }
        };
        var service = serviceWithHeap(m, runs, spiking, Duration.ofMinutes(5), ceiling, threadId -> allocatedBytes.get(),
                ZoneMatrixRunService.newPool(), ZoneMatrixRunService.newWatchdog());

        long t0 = System.nanoTime();
        var submission = service.submit(POLICY, null);
        service.close();
        assertTrue(System.nanoTime() - t0 < 1_500_000_000L, "the heap watchdog interrupts the run once over ceiling");
        FakeRuns.Row row = runs.rows.get(submission.runId());
        assertEquals("FAILED", row.state);
        assertEquals("HEAP_LIMIT", row.failureReason);
        assertEquals(0, runs.completeCalls.get(), "a run over its heap ceiling never reaches the findings write");
        assertTrue(runs.findings.isEmpty());
        assertTrue(runs.latestComplete(POLICY).isEmpty());
        assertTrue(runs.runningRunOf(POLICY).isEmpty());
    }

    @Test
    void zm39_heapCeilingExceededAfterEvaluationEndsRunFailedWithoutFindings() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        long baseline = 50L * 1024L * 1024L;
        long ceiling = 8L * 1024L * 1024L;
        AtomicInteger samples = new AtomicInteger();
        // Sample 1 = baseline at run start; sample 2 = post-find (within ceiling); sample 3 = post-compile (within);
        // sample 4 = post-evaluate (exceeds ceiling by 1 byte -> must fail HEAP_LIMIT before runs.complete).
        LongUnaryOperator heap = threadId -> Thread.currentThread().threadId() == threadId
                && samples.incrementAndGet() >= 4 ? baseline + ceiling + 1L : baseline;
        var service = serviceWithHeap(m, runs, m.catalog(), Duration.ofMinutes(5), ceiling, heap,
                new DirectExecutor(), ZoneMatrixRunService.newWatchdog());

        var submission = service.submit(POLICY, null);
        FakeRuns.Row row = runs.rows.get(submission.runId());
        assertEquals("FAILED", row.state);
        assertEquals("HEAP_LIMIT", row.failureReason);
        assertEquals(0, runs.completeCalls.get(), "post-evaluate heap check blocks complete()");
        assertTrue(runs.findings.isEmpty());
        assertTrue(runs.latestComplete(POLICY).isEmpty());
    }

    @Test
    void zm39_runWithinHeapCeilingCompletes() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        long baseline = 64L * 1024L * 1024L;
        long ceiling = 16L * 1024L * 1024L;
        AtomicInteger samples = new AtomicInteger();
        // Baseline on first read, exactly at ceiling (not exceeding) thereafter.
        LongUnaryOperator heap = threadId -> samples.getAndIncrement() == 0 ? baseline : baseline + ceiling;
        var service = serviceWithHeap(m, runs, m.catalog(), Duration.ofMinutes(5), ceiling, heap,
                new DirectExecutor(), ZoneMatrixRunService.newWatchdog());

        var submission = service.submit(POLICY, null);
        FakeRuns.Row row = runs.rows.get(submission.runId());
        assertEquals("COMPLETE", row.state);
        assertNull(row.failureReason);
        assertEquals(2, runs.findingsOf(submission.runId()).size());
        assertEquals(submission.runId(), runs.latestComplete(POLICY).orElseThrow().runId());
    }

    @Test
    void zm39_realThreadAllocationsTripOnlyTheAllocatingRun() throws InterruptedException {
        assumeTrue(ManagementFactory.getThreadMXBean() instanceof ThreadMXBean bean
                && bean.isThreadAllocatedMemorySupported() && bean.isThreadAllocatedMemoryEnabled(),
                "requires JVM thread allocation accounting");
        var m = new Matrix();
        var runs = new FakeRuns();
        String allocatingPolicy = "pol-allocating";
        m.snapshots.put(POLICY, snapshot(POLICY));
        m.snapshots.put(allocatingPolicy, snapshot(allocatingPolicy));
        int ceiling = 8 * 1024 * 1024;
        int allocationBytes = 2 * ceiling;
        // Keep the allocation live across both runs' checks, and make it escape so it cannot be optimized away.
        var allocation = new AtomicReference<byte[]>();
        var quietEntered = new CountDownLatch(1);
        var allocatingInterrupted = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        PolicyCatalog catalog = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                boolean allocating = allocatingPolicy.equals(policyId);
                if (allocating) allocation.set(new byte[allocationBytes]);
                else quietEntered.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    if (allocating) allocatingInterrupted.countDown();
                }
                return Optional.of(m.snapshots.get(policyId));
            }
        };
        var service = new ZoneMatrixRunService(runs, m.versions, catalog, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC),
                Duration.ofMinutes(5), ceiling);
        services.add(service);

        String quietRun = service.submit(POLICY, null).runId();
        String allocatingRun;
        try {
            assertTrue(quietEntered.await(5, TimeUnit.SECONDS), "the quiet run takes its baseline first");
            allocatingRun = service.submit(allocatingPolicy, null).runId();
            assertTrue(allocatingInterrupted.await(5, TimeUnit.SECONDS), "the watchdog sees the worker's allocation");
            assertEquals(Optional.of(quietRun), runs.runningRunOf(POLICY));
        } finally {
            release.countDown();
        }
        service.close();
        assertEquals("FAILED", runs.rows.get(allocatingRun).state);
        assertEquals("HEAP_LIMIT", runs.rows.get(allocatingRun).failureReason);
        assertTrue(runs.findingsOf(allocatingRun).isEmpty());
        assertEquals("COMPLETE", runs.rows.get(quietRun).state);
        assertEquals(2, runs.findingsOf(quietRun).size());
        assertEquals(allocationBytes, allocation.get().length);
    }

    @Test
    void zm39_unavailableAllocationBaselineDoesNotFabricateHeapLimit() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        AtomicInteger samples = new AtomicInteger();
        // If a counter becomes available mid-run, its lifetime total cannot substitute for a missing baseline.
        LongUnaryOperator heap = threadId -> samples.getAndIncrement() == 0 ? -1L : Long.MAX_VALUE;
        var service = serviceWithHeap(m, runs, m.catalog(), Duration.ofMinutes(5),
                ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, heap,
                new DirectExecutor(), ZoneMatrixRunService.newWatchdog());

        String runId = service.submit(POLICY, null).runId();
        assertEquals("COMPLETE", runs.rows.get(runId).state);
        assertNull(runs.rows.get(runId).failureReason);
        assertEquals(2, runs.findingsOf(runId).size());
    }

    @Test
    void zm39_outOfMemoryErrorEndsRunFailedHeapLimitWithoutFindings() {
        var m = new Matrix();
        var runs = new FakeRuns();
        PolicyCatalog oomCatalog = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.of(); }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                throw new OutOfMemoryError("PLANTED-OOM-192.0.2.99");
            }
        };
        var service = serviceWithHeap(m, runs, oomCatalog, Duration.ofMinutes(5),
                ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, threadId -> -1L,
                new DirectExecutor(), ZoneMatrixRunService.newWatchdog());

        var submission = service.submit(POLICY, null);
        FakeRuns.Row row = runs.rows.get(submission.runId());
        assertEquals("FAILED", row.state);
        assertEquals("HEAP_LIMIT", row.failureReason);
        assertEquals(0, runs.completeCalls.get());
        assertTrue(runs.findings.isEmpty());
    }

    @Test
    void zm10_heapLimitFailureLogsCarryIdsAndFailureCodeOnly() {
        var m = new Matrix();
        m.snapshots.put(POLICY, snapshot(POLICY));
        var runs = new FakeRuns();
        long baseline = 32L * 1024L * 1024L;
        long ceiling = 4L * 1024L * 1024L;
        AtomicInteger samples = new AtomicInteger();
        LongUnaryOperator heap = threadId -> samples.getAndIncrement() == 0 ? baseline : baseline + ceiling + 1024L;
        Logger logger = (Logger) LoggerFactory.getLogger(ZoneMatrixRunService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            var service = serviceWithHeap(m, runs, m.catalog(), Duration.ofMinutes(5), ceiling, heap,
                    new DirectExecutor(), ZoneMatrixRunService.newWatchdog());
            String runId = service.submit(POLICY, null).runId();

            List<String> lines = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(lines.stream().anyMatch(l -> l.startsWith("zone_matrix_run_failed")
                    && l.contains("run_id=" + runId)
                    && l.contains("policy_id=" + POLICY)
                    && l.contains("version_id=" + m.versionId)
                    && l.contains("version_number=" + m.versionNumber)
                    && l.contains("content_sha256=" + m.contentSha256)
                    && l.contains("state=FAILED")
                    && l.contains("failure_reason=HEAP_LIMIT")
                    && l.contains("findings=0")
                    && l.contains("duration_ms=")), lines.toString());
            for (String line : lines) {
                for (String planted : List.of("ZONE-ALPHA", "ZONE-BRAVO", "192.0.2.", "198.51.100.", "PLANTED-",
                        "FW-TANGO-04", "FW-JULIET-06", "DOM-BRAVO-02", "tcp/22", "web tier")) {
                    assertFalse(line.contains(planted), "log line carries " + planted + ": " + line);
                }
            }
            for (ILoggingEvent event : appender.list) assertNull(event.getThrowableProxy(), "no stack trace or message");
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void configurationValidatesAndWiresHeapCeilingMb() {
        var m = new Matrix();
        var runs = new FakeRuns();
        var config = new ZoneMatrixConfiguration();
        ObjectProvider<PolicyQueryService> emptyPolicies = new ObjectProvider<>() {
            @Override public PolicyQueryService getObject() { return null; }
            @Override public PolicyQueryService getObject(Object... args) { return null; }
            @Override public PolicyQueryService getIfAvailable() { return null; }
            @Override public PolicyQueryService getIfUnique() { return null; }
        };
        var settings = new ZoneMatrixSettingsService(new FakeZoneMatrixSettingsRepository(java.time.Clock.systemUTC()),
                java.time.Clock.systemUTC());
        assertThrows(IllegalArgumentException.class,
                () -> config.zoneMatrixRunService(runs, m.versions, emptyPolicies, settings, 30L, 0L));
        assertThrows(IllegalArgumentException.class,
                () -> config.zoneMatrixRunService(runs, m.versions, emptyPolicies, settings, 30L, -5L));
        ZoneMatrixRunService wired = config.zoneMatrixRunService(runs, m.versions, emptyPolicies, settings, 30L, 512L);
        services.add(wired);
        assertEquals(ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, wired.heapCeilingBytes());
    }

    // ------------------------------------------------------------------ fakes

    /** Runs every task on the calling thread. */
    static class DirectExecutor extends AbstractExecutorService {
        private volatile boolean shutdown;
        @Override public void execute(Runnable command) { command.run(); }
        @Override public void shutdown() { shutdown = true; }
        @Override public List<Runnable> shutdownNow() { shutdown = true; return List.of(); }
        @Override public boolean isShutdown() { return shutdown; }
        @Override public boolean isTerminated() { return shutdown; }
        @Override public boolean awaitTermination(long timeout, TimeUnit unit) { return true; }
    }

    /** Holds tasks until {@link #runAll()}. */
    static final class HoldingExecutor extends DirectExecutor {
        final List<Runnable> tasks = new ArrayList<>();
        @Override public void execute(Runnable command) { tasks.add(command); }
        void runAll() {
            List<Runnable> batch = new ArrayList<>(tasks);
            tasks.clear();
            batch.forEach(Runnable::run);
        }
    }

    /** In-memory runs with V267's guarantees: one RUNNING per policy, atomic lifecycle completion and column updates. */
    static final class FakeRuns implements ZoneMatrixRunRepository {
        static final class StoredRow {
            final long findingId;
            final String runId;
            Finding finding;

            StoredRow(long findingId, String runId, Finding finding) {
                this.findingId = findingId;
                this.runId = runId;
                this.finding = finding;
            }
        }

        static final class Row {
            String runId, policy, versionId, contentSha256, engineVersion, state, failureReason;
            int versionNumber;
            Instant startedAt, finishedAt, snapshotCollectedAt;
            Counts counts;
            Coverage coverage;
            long duration;
            List<ZoneDefinitionGap> zoneDefinitionGaps;

            static Row running(String runId, String policy, String versionId) {
                Row r = new Row();
                r.runId = runId; r.policy = policy; r.versionId = versionId; r.versionNumber = 1;
                r.contentSha256 = "0".repeat(64); r.engineVersion = "test"; r.state = STATE_RUNNING; r.startedAt = NOW;
                return r;
            }

            Run toRun() {
                Instant snapAt = coverage != null && coverage.snapshotCollectedAt() != null
                        ? coverage.snapshotCollectedAt()
                        : snapshotCollectedAt;
                return new Run(runId, versionId, versionNumber, contentSha256, policy, engineVersion, state, failureReason,
                        startedAt, finishedAt, snapAt,
                        coverage == null ? null : coverage.snapshotRuleCount(), coverage == null ? null : coverage.vendor(),
                        coverage == null ? null : coverage.evaluated(), coverage == null ? null : coverage.coverage(),
                        coverage == null ? List.of() : coverage.itemCodes(),
                        coverage == null ? null : coverage.collectionFailures(), counts, duration, zoneDefinitionGaps);
            }
        }

        final Map<String, Row> rows = new LinkedHashMap<>();
        final Map<String, List<Finding>> findings = new LinkedHashMap<>();
        final List<StoredRow> storedRows = new ArrayList<>();
        final AtomicLong nextFindingId = new AtomicLong();
        final AtomicInteger completeCalls = new AtomicInteger();
        volatile boolean failNextComplete;

        @Override public synchronized void start(NewRun run) {
            Optional<String> running = runningRunOf(run.policySourceId());
            if (running.isPresent()) throw new RunningRunExists(running.get());
            Row r = new Row();
            r.runId = run.runId(); r.policy = run.policySourceId(); r.versionId = run.versionId();
            r.versionNumber = run.versionNumber(); r.contentSha256 = run.contentSha256();
            r.engineVersion = run.engineVersion(); r.state = STATE_RUNNING; r.startedAt = run.startedAt();
            r.snapshotCollectedAt = run.snapshotCollectedAt();
            rows.put(r.runId, r);
        }

        @Override public synchronized Optional<String> runningRunOf(String policySourceId) {
            return rows.values().stream().filter(r -> r.policy.equals(policySourceId) && STATE_RUNNING.equals(r.state))
                    .map(r -> r.runId).findFirst();
        }

        @Override public synchronized boolean complete(String runId, Instant finishedAt, long durationMillis,
                Counts counts, Coverage coverage, List<Finding> list) {
            return complete(runId, finishedAt, durationMillis, counts, coverage, list, List.of());
        }

        @Override public synchronized boolean complete(String runId, Instant finishedAt, long durationMillis,
                Counts counts, Coverage coverage, List<Finding> list, List<ZoneDefinitionGap> gaps) {
            return complete(runId, finishedAt, durationMillis, coverage,
                    ignored -> new CompletionPlan(counts, list, List.of(), gaps));
        }

        @Override public synchronized boolean complete(String runId, Instant finishedAt, long durationMillis,
                Coverage coverage, Function<PriorHistory, CompletionPlan> planner) {
            completeCalls.incrementAndGet();
            Row r = rows.get(runId);
            if (r == null || !STATE_RUNNING.equals(r.state)) return false;

            String latestCompleteId = latestComplete(r.policy).map(Run::runId).orElse(null);
            List<PriorFinding> priors = new ArrayList<>();
            for (StoredRow sr : storedRows) {
                Row owner = rows.get(sr.runId);
                if (owner == null || !STATE_COMPLETE.equals(owner.state) || !owner.policy.equals(r.policy)) continue;
                boolean completeScope = owner.coverage != null
                        && owner.coverage.evaluated()
                        && "COMPLETE".equals(owner.coverage.coverage())
                        && owner.coverage.collectionFailures() == 0;
                priors.add(new PriorFinding(sr.findingId, sr.runId, owner.versionId, owner.versionNumber,
                        owner.finishedAt, completeScope, sr.finding));
            }

            CompletionPlan plan = planner.apply(new PriorHistory(latestCompleteId, priors));

            List<Finding> staged = new ArrayList<>();
            for (Finding f : plan.findingsToInsert()) {
                staged.add(f);
                if (failNextComplete && staged.size() == 1) {
                    failNextComplete = false;
                    throw new IllegalStateException("injected write failure");
                }
            }
            if (failNextComplete) {
                failNextComplete = false;
                throw new IllegalStateException("injected write failure");
            }

            for (ResolutionUpdate res : plan.resolutions()) {
                Set<String> pairs = Set.copyOf(res.violatedPairs());
                for (StoredRow sr : storedRows) {
                    Row owner = rows.get(sr.runId);
                    if (owner == null || !STATE_COMPLETE.equals(owner.state) || !owner.policy.equals(r.policy)) continue;
                    Finding f = sr.finding;
                    if (f.resolvedAt() == null
                            && f.policySourceId().equals(r.policy)
                            && f.ruleUid().equals(res.ruleUid())
                            && f.inlineParentPath().equals(res.inlineParentPath())
                            && Set.copyOf(f.violatedPairs()).equals(pairs)) {
                        sr.finding = new Finding(f.policySourceId(), f.ruleUid(), f.inlineParentPath(),
                                f.violatedPairs(), f.ruleId(), f.ruleNumber(), f.ruleName(), f.sectionId(),
                                f.sectionName(), f.targetDeviceIds(), f.outcome(), f.reason(), f.highestSeverity(),
                                f.flags(), f.coveringRuleId(), f.violatedCells(), f.undecidedParts(), f.natView(),
                                f.firstObservedAt(), f.firstObservedAnyVersion(), f.lastObservedAt(),
                                res.resolvedAt(), res.resolutionReason());
                    }
                }
                syncFindingsView();
            }

            for (Finding f : staged) {
                storedRows.add(new StoredRow(nextFindingId.incrementAndGet(), runId, f));
            }
            r.state = STATE_COMPLETE;
            r.finishedAt = finishedAt;
            r.counts = plan.counts();
            r.coverage = coverage;
            if (coverage.snapshotCollectedAt() != null) r.snapshotCollectedAt = coverage.snapshotCollectedAt();
            r.duration = durationMillis;
            r.zoneDefinitionGaps = plan.zoneDefinitionGaps();
            syncFindingsView();
            return true;
        }

        private void syncFindingsView() {
            findings.clear();
            for (StoredRow sr : storedRows) {
                findings.computeIfAbsent(sr.runId, k -> new ArrayList<>()).add(sr.finding);
            }
            findings.replaceAll((k, v) -> List.copyOf(v));
        }

        @Override public synchronized boolean fail(String runId, FailureReason reason, Instant finishedAt) {
            return fail(runId, reason, finishedAt, null);
        }

        @Override public synchronized boolean fail(String runId, FailureReason reason, Instant finishedAt,
                Instant snapshotCollectedAt) {
            Row r = rows.get(runId);
            if (r == null || !STATE_RUNNING.equals(r.state)) return false;
            r.state = STATE_FAILED;
            r.failureReason = reason.name();
            r.finishedAt = finishedAt;
            if (snapshotCollectedAt != null) r.snapshotCollectedAt = snapshotCollectedAt;
            return true;
        }

        @Override public synchronized int failInterrupted(Instant finishedAt) {
            int n = 0;
            for (Row r : rows.values()) {
                if (STATE_RUNNING.equals(r.state)) {
                    r.state = STATE_FAILED; r.failureReason = FailureReason.INTERRUPTED_AT_STARTUP.name();
                    r.finishedAt = finishedAt;
                    n++;
                }
            }
            return n;
        }

        @Override public synchronized Optional<Run> latestComplete(String policySourceId) {
            Row latest = null;
            for (Row r : rows.values()) {
                if (r.policy.equals(policySourceId) && STATE_COMPLETE.equals(r.state)) {
                    if (latest == null || !r.finishedAt.isBefore(latest.finishedAt)) latest = r;
                }
            }
            return Optional.ofNullable(latest).map(Row::toRun);
        }

        @Override public synchronized Optional<Run> latestRun(String policySourceId) {
            Row latest = null;
            for (Row r : rows.values()) {
                if (r.policy.equals(policySourceId)) {
                    Instant rTime = r.finishedAt != null ? r.finishedAt : r.startedAt;
                    Instant lTime = latest == null ? null : (latest.finishedAt != null ? latest.finishedAt : latest.startedAt);
                    if (latest == null || !rTime.isBefore(lTime)) latest = r;
                }
            }
            return Optional.ofNullable(latest).map(Row::toRun);
        }

        @Override public synchronized Optional<Run> latestFinishedForVersion(String policySourceId, String versionId) {
            Row latest = null;
            for (Row r : rows.values()) {
                if (r.policy.equals(policySourceId) && r.versionId.equals(versionId)
                        && (STATE_COMPLETE.equals(r.state) || STATE_FAILED.equals(r.state))) {
                    if (latest == null || !r.finishedAt.isBefore(latest.finishedAt)) latest = r;
                }
            }
            return Optional.ofNullable(latest).map(Row::toRun);
        }

        @Override public synchronized int finishedRunCount(String policySourceId, String versionId,
                Instant snapshotCollectedAt) {
            int n = 0;
            for (Row r : rows.values()) {
                if (r.policy.equals(policySourceId) && r.versionId.equals(versionId)
                        && (STATE_COMPLETE.equals(r.state) || STATE_FAILED.equals(r.state))
                        && java.util.Objects.equals(snapshotCollectedAt, r.toRun().snapshotCollectedAt())) {
                    n++;
                }
            }
            return n;
        }

        @Override public synchronized List<Finding> findingsOf(String completeRunId) {
            Row r = rows.get(completeRunId);
            if (r == null || !STATE_COMPLETE.equals(r.state)) return List.of();
            return findings.getOrDefault(completeRunId, List.of());
        }

        @Override public synchronized List<ResolvedByVersionFinding> resolvedByVersionChange(Instant since) {
            record DedupKey(String policy, String uid, List<String> path, Set<String> pairs,
                    Instant firstAt, Instant resolvedAt) {}
            List<StoredRow> matching = new ArrayList<>();
            for (StoredRow sr : storedRows) {
                Row owner = rows.get(sr.runId);
                Finding f = sr.finding;
                if (owner == null || !STATE_COMPLETE.equals(owner.state)) continue;
                if (!"MATRIX_VERSION_CHANGED".equals(f.resolutionReason()) || f.resolvedAt() == null) continue;
                if (since != null && f.resolvedAt().isBefore(since)) continue;
                matching.add(sr);
            }
            matching.sort(Comparator.comparing((StoredRow sr) -> sr.finding.resolvedAt()).reversed()
                    .thenComparing(Comparator.comparingLong((StoredRow sr) -> sr.findingId).reversed()));

            Map<DedupKey, ResolvedByVersionFinding> out = new LinkedHashMap<>();
            for (StoredRow sr : matching) {
                Finding f = sr.finding;
                Row fromRun = rows.get(sr.runId);
                Row resRun = null;
                for (Row cand : rows.values()) {
                    if (!cand.policy.equals(f.policySourceId()) || !STATE_COMPLETE.equals(cand.state)) continue;
                    if (cand.runId.equals(sr.runId) || !f.resolvedAt().equals(cand.finishedAt)) continue;
                    if (resRun == null || (!cand.versionId.equals(fromRun.versionId)
                            && resRun.versionId.equals(fromRun.versionId))) {
                        resRun = cand;
                    }
                }
                DedupKey key = new DedupKey(f.policySourceId(), f.ruleUid(), f.inlineParentPath(),
                        Set.copyOf(f.violatedPairs()), f.firstObservedAt(), f.resolvedAt());
                ResolvedByVersionFinding existing = out.get(key);
                if (existing == null) {
                    out.put(key, new ResolvedByVersionFinding(
                            fromRun.versionId, fromRun.versionNumber,
                            resRun == null ? null : resRun.versionId,
                            resRun == null ? null : resRun.versionNumber,
                            f.resolvedAt(), f));
                } else if (resRun != null && !fromRun.versionId.equals(resRun.versionId)
                        && existing.resolvedFromVersionId().equals(existing.resolvedInVersionId())) {
                    out.put(key, new ResolvedByVersionFinding(
                            fromRun.versionId, fromRun.versionNumber,
                            existing.resolvedInVersionId(), existing.resolvedInVersionNumber(),
                            existing.resolvedAt(), existing.finding()));
                }
            }
            return List.copyOf(out.values());
        }

        @Override public synchronized List<ResolvedFinding> resolvedInPeriod(Instant from, Instant to) {
            List<StoredRow> matching = new ArrayList<>();
            for (StoredRow sr : storedRows) {
                Row owner = rows.get(sr.runId);
                Instant at = sr.finding.resolvedAt();
                if (owner == null || !STATE_COMPLETE.equals(owner.state) || at == null) continue;
                if ((from != null && at.isBefore(from)) || (to != null && !at.isBefore(to))) continue;
                matching.add(sr);
            }
            matching.sort(Comparator.comparing((StoredRow sr) -> sr.finding.resolvedAt()).reversed()
                    .thenComparing(Comparator.comparingLong((StoredRow sr) -> sr.findingId).reversed()));
            List<ResolvedFinding> out = new ArrayList<>();
            for (StoredRow sr : matching) {
                Row owner = rows.get(sr.runId);
                out.add(new ResolvedFinding(owner.versionId, owner.versionNumber, sr.finding.resolvedAt(), sr.finding));
            }
            return List.copyOf(out);
        }

        @Override public synchronized List<Run> runs(int limit) {
            List<Row> copy = new ArrayList<>(rows.values());
            Collections.reverse(copy);
            return copy.stream().map(Row::toRun).limit(Math.max(0, limit)).toList();
        }
    }
}
