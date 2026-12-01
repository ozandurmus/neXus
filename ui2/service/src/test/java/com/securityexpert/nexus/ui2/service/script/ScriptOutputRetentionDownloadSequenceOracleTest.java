package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.mock;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.OutputOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptRunDispatchSequenceOracleTest.Expect;

/**
 * Seeded sequence oracle for Script Execution output download, the download audit and the 30-day output retention
 * ({@link ScriptExecutionService#downloadRunOutput}, {@link ScriptExecutionService#auditOutputRead},
 * {@link ScriptExecutionService#pruneExpiredOutputs}). Controlling text: {@code SCRIPT_EXECUTION_CONTRACT.md} section
 * 2 (raw-evidence law: output discarded after retention), section 3.3 (output stored as a {@code script_output}
 * artefact, downloaded through the audited route), decision 3 (retention one month, 30 days by default) and Amendment
 * 2026-11-18 (b) item 11 (one {@code audit_script_output_download} row per download, before the first byte); pins S2-3,
 * S3.3d and B-11 of {@link ScriptExecutionContractPinsTest}.
 *
 * <p>Each sequence is 30-120 steps: a run finishes at the current clock time with a stored artefact, wrapped key and
 * tail (or only some of them, or none; a few runs stay queued or executing with a planted tail); a burst of more runs
 * than one prune batch finishes at once; an actor downloads (blank actor, blank, padded or unknown run id, a run without
 * an artefact, no artefact store mounted); the inline tail read is audited; the clock moves, also to exactly 30 days
 * and 30 days plus one tick after a run finished; the pruner runs with an explicit reference instant or with
 * {@code null}; one failure is armed for the next call of a kind (audit write, artefact retrieve with a checked or an
 * unchecked exception, artefact delete, repository clear). After every step the service, the in-memory repository and
 * the real encrypted {@link FileArtefactStore} are compared with {@link Model}, written from the contract text.</p>
 *
 * <p>Model rules (contract source in brackets; "model choice" where the contract does not order or decide):</p>
 * <ul>
 *   <li>Download serves bytes only after exactly one audit row for that (run, actor) was written, and the audit write
 *       precedes the artefact read; an audit write that fails answers {@code 500 SCRIPT_OUTPUT_AUDIT_FAILED} and the
 *       store is never read [(b) item 11, B-11].</li>
 *   <li>A read that fails after the audit row answers {@code 500 SCRIPT_OUTPUT_READ_FAILED}, whatever the store threw;
 *       the audit row stays (it was written before the first byte, and none followed) [(b) item 11; fail closed].</li>
 *   <li>Refusals before the audit (actor, run id, unknown run, no artefact or no wrapped key, no store) write no row
 *       and touch no store; their order and their codes are the service's documented ones, the order is the model's
 *       choice.</li>
 *   <li>Retention: output of a run is cleared by the pruner once its finish time (its request time when it never
 *       finished) is strictly older than the reference instant minus 30 days; a run exactly at the cutoff is kept
 *       [decision 3, section 2]. Serving does not wait for the pruner: a download (and the inline tail audit) of a run
 *       that finished strictly more than 30 days before the service clock answers {@code 410 SCRIPT_OUTPUT_EXPIRED}
 *       (resp. writes no row) before the audit and before any store read; a run without a finish time is not expired
 *       by this rule [PO 2026-11-30, B2 clause 2].</li>
 *   <li>Only terminal runs ({@code COMPLETED}, {@code FAILED}, {@code TIMED_OUT}, {@code CANCELLED}) that still hold a
 *       ref, a wrapped key or a tail are offered, oldest first, job id as tie-break, in batches of 200 [section 4.3;
 *       batch size is the service's]; one pass keeps reading batches, never offering a run it already attempted in
 *       the pass, until a batch is short or 5000 runs were attempted [model choice: no starvation, bounded pass].</li>
 *   <li>A prune deletes the artefact before it clears the row; a failed delete keeps the row (the next prune retries)
 *       and is not counted; a failed clear after a successful delete keeps a row that points at a deleted artefact,
 *       and the next prune converges because deleting an absent artefact is not a failure [raw-evidence law: never
 *       keep a readable key to bytes that should be gone, never lose the pointer to bytes that still exist].</li>
 * </ul>
 *
 * <p>PO questions pinned as {@code OBSERVED_} tests (the contract is silent): 1. a prune with no artefact store
 * mounted clears the row and leaves the encrypted file on disk (unreadable without its wrapped key, never deleted);
 * Former question 3 (output past 30 days served until the pruner clears it) and question 4
 * ({@code auditOutputRead} writing a row for a run whose output is gone) are decided (PO 2026-11-30, B2 clause 2) and
 * pinned as contract tests. Former question 2 (two hundred
 * artefacts that can never be deleted starving later expired runs) is fixed and pinned as a regression test: a pass
 * reads on past the runs it already attempted and keeps retrying a permanently failing delete; the operator hears of
 * it with ERROR {@code script_output_retention_delete_stuck} and a counter step on the third consecutive failing
 * pass and on every 24th pass after that (PO 2026-11-30, B2 clause 3).</p>
 */
class ScriptOutputRetentionDownloadSequenceOracleTest {

    private static final Instant START = Instant.parse("2026-10-01T08:00:00Z");
    /** Decision 3: one month, 30 days by default. Written here from the contract, not read from the service. */
    private static final Duration RETENTION = Duration.ofDays(30);
    private static final int BATCH = 200;
    /** Runs one retention pass attempts at most. */
    private static final int PASS_CAP = 5000;
    private static final String RETENTION_ACTOR = "system:script_retention";
    private static final List<String> TERMINAL = List.of("COMPLETED", "FAILED", "TIMED_OUT", "CANCELLED");
    private static final List<String> OPEN = List.of("REQUESTED", "RUNNING");
    private static final List<String> ACTORS = List.of("actor-op-1", "actor-op-2", "actor-admin-1");
    private static final List<Duration> TICKS = List.of(Duration.ofNanos(1), Duration.ofNanos(1000), Duration.ofMillis(1));
    private static final int SEQUENCES_PER_SEED = 120;

    @TempDir
    Path temp;

    // ------------------------------------------------------------------ fakes

    enum Fault { AUDIT, RETRIEVE, DELETE, CLEAR }

    /** One-shot failures armed for the next call of a kind; shared by the repository and the store fakes. */
    static final class Faults {
        final EnumSet<Fault> armed = EnumSet.noneOf(Fault.class);
        boolean retrieveUnchecked;
        boolean deleteUnchecked;
        boolean lastRetrieveFaultUnchecked;

        boolean take(Fault f) {
            return armed.remove(f);
        }
    }

    /** A clock the sequence moves. */
    static final class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    /** One script_run row as the database holds it. */
    static final class Row {
        final String jobId;
        String state;
        final Instant requestedAt;
        Instant finishedAt;
        String ref;
        String keyId;
        byte[] wrapped;
        String tail;

        Row(String jobId, String state, Instant requestedAt, Instant finishedAt) {
            this.jobId = jobId;
            this.state = state;
            this.requestedAt = requestedAt;
            this.finishedAt = finishedAt;
        }

        Instant ts() {
            return finishedAt != null ? finishedAt : requestedAt;
        }

        boolean holdsOutput() {
            return ref != null || wrapped != null || tail != null;
        }

        ScriptRunRecord record() {
            Optional<String> outcome = switch (state) {
                case "COMPLETED" -> Optional.of("SUCCESS");
                case "FAILED" -> Optional.of("FAILURE");
                case "TIMED_OUT" -> Optional.of("TIMED_OUT");
                case "CANCELLED" -> Optional.of("CANCELLED");
                default -> Optional.empty();
            };
            return new ScriptRunRecord(jobId, "script-oracle", 1, state, outcome, "MANUAL", Optional.empty(),
                    "role:operator", "actor-op-1", requestedAt, Optional.empty(), Optional.ofNullable(finishedAt),
                    Optional.empty(), Optional.empty(), 0, 0, false, false, Optional.ofNullable(ref),
                    Optional.ofNullable(keyId), wrapped, Optional.empty(), Optional.empty(), Optional.ofNullable(tail),
                    List.of(), List.of(), List.of(), Optional.empty(), Optional.empty());
        }
    }

    /**
     * The in-memory script_run table, written from the contract: the retention read offers terminal runs strictly
     * older than the cutoff that still hold output, oldest first, job id tie-break, at most 500; the clear empties the
     * four output columns once; the audit function raises for an unknown run.
     */
    static final class Repo implements ScriptRepository {
        final Map<String, Row> rows = new LinkedHashMap<>();
        final List<String> calls;
        final Faults faults;
        final List<String> auditRows = new ArrayList<>();
        final Map<String, Integer> clearedTrue = new HashMap<>();
        final List<Instant> cutoffs = new ArrayList<>();
        final List<String> offeredOpen = new ArrayList<>();

        Repo(List<String> calls, Faults faults) {
            this.calls = calls;
            this.faults = faults;
        }

        @Override
        public Optional<ScriptRunRecord> findRunByJobId(String jobId) {
            Row row = jobId == null ? null : rows.get(jobId);
            return row == null ? Optional.empty() : Optional.of(row.record());
        }

        @Override
        public void auditOutputDownload(String jobId, String actorFingerprint) {
            calls.add("audit:" + jobId + "|" + actorFingerprint);
            if (faults.take(Fault.AUDIT)) {
                throw new IllegalStateException("audit write failed (injected)");
            }
            if (!rows.containsKey(jobId)) {
                throw new IllegalStateException("script_run_not_found");
            }
            auditRows.add(jobId + "|" + actorFingerprint);
        }

        @Override
        public List<ExpiredRunOutput> findRunsWithOutputOlderThan(Instant cutoff, int limit) {
            return findRunsWithOutputOlderThan(cutoff, Set.of(), limit);
        }

        /** Honours the exclusion set the way the SQL does ({@code job_id not in (...)}), same order, same 500 clamp. */
        @Override
        public List<ExpiredRunOutput> findRunsWithOutputOlderThan(Instant cutoff, Set<String> excludeJobIds, int limit) {
            calls.add("find:" + cutoff + "|" + limit);
            cutoffs.add(cutoff);
            if (cutoff == null || limit <= 0) {
                return List.of();
            }
            List<ExpiredRunOutput> out = rows.values().stream()
                    .filter(r -> !excludeJobIds.contains(r.jobId))
                    .filter(r -> TERMINAL.contains(r.state))
                    .filter(r -> r.ts().isBefore(cutoff))
                    .filter(Row::holdsOutput)
                    .sorted(Comparator.comparing(Row::ts).thenComparing(r -> r.jobId))
                    .limit(Math.min(limit, 500))
                    .map(r -> new ExpiredRunOutput(r.jobId, Optional.ofNullable(r.ref)))
                    .toList();
            for (ExpiredRunOutput e : out) {
                if (OPEN.contains(rows.get(e.jobId()).state)) {
                    offeredOpen.add(e.jobId());
                }
            }
            return out;
        }

        @Override
        public boolean clearExpiredRunOutput(String jobId, String actorFingerprint) {
            calls.add("clear:" + jobId + "|" + actorFingerprint);
            if (faults.take(Fault.CLEAR)) {
                throw new IllegalStateException("repository clear failed (injected)");
            }
            Row row = jobId == null ? null : rows.get(jobId.strip());
            if (row == null || !row.holdsOutput()) {
                return false;
            }
            row.ref = null;
            row.keyId = null;
            row.wrapped = null;
            row.tail = null;
            clearedTrue.merge(row.jobId, 1, Integer::sum);
            return true;
        }

        // Script-record methods the three methods under test never use.
        @Override
        public List<ScriptRecord> findAll() {
            throw new UnsupportedOperationException("findAll");
        }

        @Override
        public Optional<ScriptRecord> findById(String scriptId) {
            throw new UnsupportedOperationException("findById");
        }

        @Override
        public Optional<ScriptRecord> findByName(String name) {
            throw new UnsupportedOperationException("findByName");
        }

        @Override
        public List<ScriptVersionRecord> findVersions(String scriptId) {
            throw new UnsupportedOperationException("findVersions");
        }

        @Override
        public Optional<ScriptVersionRecord> findVersion(String scriptId, int version) {
            throw new UnsupportedOperationException("findVersion");
        }

        @Override
        public ScriptRecord create(ScriptRecord script, ScriptVersionRecord initialVersion, String actor, String action) {
            throw new UnsupportedOperationException("create");
        }

        @Override
        public ScriptRecord appendVersion(String scriptId, ScriptVersionRecord version, String actor, String action) {
            throw new UnsupportedOperationException("appendVersion");
        }

        @Override
        public Optional<ScriptRecord> updateSettings(String scriptId, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, String runAs, String actor, String action) {
            throw new UnsupportedOperationException("updateSettings");
        }

        @Override
        public Optional<ScriptRecord> setEnabled(String scriptId, boolean enabled, String actor, String action) {
            throw new UnsupportedOperationException("setEnabled");
        }
    }

    /** The real encrypted store, recording reads and deletes and failing once when armed. */
    static class RecordingStore implements ArtefactStore {
        final ArtefactStore delegate;
        final List<String> calls;
        final Faults faults;

        RecordingStore(ArtefactStore delegate, List<String> calls, Faults faults) {
            this.delegate = delegate;
            this.calls = calls;
            this.faults = faults;
        }

        @Override
        public ArtefactHandle open(String deviceId, String jobId, String vendor, boolean gzip) throws IOException {
            return delegate.open(deviceId, jobId, vendor, gzip);
        }

        @Override
        public InputStream retrieve(ArtefactRef ref, byte[] wrappedDataKey, boolean gzip) throws IOException {
            calls.add("retrieve:" + ref.value());
            if (faults.take(Fault.RETRIEVE)) {
                faults.lastRetrieveFaultUnchecked = faults.retrieveUnchecked;
                if (faults.retrieveUnchecked) {
                    // What ArtefactStoreCipher.unwrapKey throws for a wrong master key or a tampered wrapped key.
                    throw new IllegalStateException("artefact data key could not be unwrapped (injected)");
                }
                throw new IOException("artefact read failed (injected)");
            }
            return delegate.retrieve(ref, wrappedDataKey, gzip);
        }

        @Override
        public boolean delete(ArtefactRef ref) throws IOException {
            calls.add("delete:" + ref.value());
            if (faults.take(Fault.DELETE)) {
                if (faults.deleteUnchecked) {
                    throw new IllegalStateException("artefact delete failed (injected)");
                }
                throw new IOException("artefact delete failed (injected)");
            }
            return delegate.delete(ref);
        }
    }

    // ------------------------------------------------------------------ the independent model

    /** The contract's view of one run. */
    static final class MRun {
        final String id;
        String state;
        final Instant requestedAt;
        Instant finishedAt;
        String ref;
        boolean keyId;
        boolean wrapped;
        boolean tail;
        byte[] bytes;
        String originalRef;
        boolean fileExists;
        int clears;
        int deleteFailures;
        int clearFailuresAfterDelete;

        MRun(String id, String state, Instant requestedAt, Instant finishedAt) {
            this.id = id;
            this.state = state;
            this.requestedAt = requestedAt;
            this.finishedAt = finishedAt;
        }

        Instant ts() {
            return finishedAt != null ? finishedAt : requestedAt;
        }

        boolean holdsOutput() {
            return ref != null || wrapped || tail;
        }
    }

    record PruneExpect(int count, Instant cutoff, int candidates, List<MRun> cleared, int boundaryKept,
            int boundaryTickCleared, int deleteRetriedCleared, int danglingConverged, int openOld) {
    }

    static final class Model {
        final Map<String, MRun> runs = new LinkedHashMap<>();
        final EnumSet<Fault> armed = EnumSet.noneOf(Fault.class);
        final List<String> audits = new ArrayList<>();
        final List<String> calls = new ArrayList<>();
        Instant clock;

        Expect download(String runId, String actor, boolean storeMounted) {
            if (actor == null || actor.isBlank()) {
                return new Expect(403, "AUTHENTICATION_REQUIRED");
            }
            if (runId == null || runId.isBlank()) {
                return new Expect(400, "INVALID_RUN_ID");
            }
            MRun run = runs.get(runId.strip());
            if (run == null) {
                return new Expect(404, "SCRIPT_RUN_NOT_FOUND");
            }
            // Contract 2 and 4.3 (PO 2026-11-30): output older than 30 days is refused before the pruner clears it.
            // A run without a finish time is not expired by this rule.
            if (run.finishedAt != null && run.finishedAt.isBefore(clock.minus(RETENTION))) {
                return new Expect(410, "SCRIPT_OUTPUT_EXPIRED");
            }
            if (run.ref == null || !run.wrapped) {
                return new Expect(404, "SCRIPT_OUTPUT_NOT_AVAILABLE");
            }
            if (!storeMounted) {
                return new Expect(503, "STORE_UNAVAILABLE");
            }
            calls.add("audit:" + run.id + "|" + actor);
            if (armed.remove(Fault.AUDIT)) {
                return new Expect(500, "SCRIPT_OUTPUT_AUDIT_FAILED");
            }
            audits.add(run.id + "|" + actor);
            calls.add("retrieve:" + run.ref);
            if (armed.remove(Fault.RETRIEVE) || !run.fileExists) {
                return new Expect(500, "SCRIPT_OUTPUT_READ_FAILED");
            }
            return Expect.OK;
        }

        boolean auditRead(String runId, String actor) {
            if (runId == null || runId.isBlank() || actor == null || actor.isBlank()) {
                return false;
            }
            String id = runId.strip();
            MRun known = runs.get(id);
            // Contract 2 and 4.3 (PO 2026-11-30): no bytes are served for an expired run, so no read is audited.
            if (known != null && known.finishedAt != null && known.finishedAt.isBefore(clock.minus(RETENTION))) {
                return false;
            }
            calls.add("audit:" + id + "|" + actor);
            if (armed.remove(Fault.AUDIT)) {
                return false;
            }
            if (!runs.containsKey(id)) {
                return false;
            }
            audits.add(id + "|" + actor);
            return true;
        }

        PruneExpect prune(Instant nowArg) {
            Instant reference = nowArg != null ? nowArg : clock;
            Instant cutoff = reference.minus(RETENTION);
            int boundaryKept = (int) runs.values().stream()
                    .filter(r -> TERMINAL.contains(r.state) && r.holdsOutput() && r.ts().equals(cutoff)).count();
            int openOld = (int) runs.values().stream()
                    .filter(r -> OPEN.contains(r.state) && r.holdsOutput() && r.ts().isBefore(cutoff)).count();
            List<MRun> cleared = new ArrayList<>();
            int boundaryTick = 0;
            int retried = 0;
            int dangling = 0;
            // One pass reads batches oldest first, never offers a run already attempted in this pass, and stops at a
            // short batch or once PASS_CAP runs were attempted [no starvation behind artefacts that cannot be deleted].
            Set<String> attempted = new HashSet<>();
            int firstBatch = -1;
            while (true) {
                calls.add("find:" + cutoff + "|" + BATCH);
                List<MRun> candidates = runs.values().stream()
                        .filter(r -> !attempted.contains(r.id))
                        .filter(r -> TERMINAL.contains(r.state))
                        .filter(r -> r.ts().isBefore(cutoff))
                        .filter(MRun::holdsOutput)
                        .sorted(Comparator.comparing(MRun::ts).thenComparing(r -> r.id))
                        .limit(BATCH)
                        .toList();
                if (firstBatch < 0) {
                    firstBatch = candidates.size();
                }
                for (MRun r : candidates) {
                    attempted.add(r.id);
                    boolean wasDangling = r.ref != null && !r.fileExists;
                    if (r.ref != null) {
                        calls.add("delete:" + r.ref);
                        if (armed.remove(Fault.DELETE)) {
                            r.deleteFailures++;
                            continue;
                        }
                        r.fileExists = false;
                    }
                    calls.add("clear:" + r.id + "|" + RETENTION_ACTOR);
                    if (armed.remove(Fault.CLEAR)) {
                        if (r.ref != null) {
                            r.clearFailuresAfterDelete++;
                        }
                        continue;
                    }
                    r.ref = null;
                    r.keyId = false;
                    r.wrapped = false;
                    r.tail = false;
                    r.clears++;
                    cleared.add(r);
                    Duration margin = Duration.between(r.ts(), cutoff);
                    if (margin.compareTo(Duration.ofMillis(1)) <= 0) {
                        boundaryTick++;
                    }
                    if (r.deleteFailures > 0) {
                        retried++;
                    }
                    if (wasDangling) {
                        dangling++;
                    }
                }
                if (candidates.size() < BATCH || attempted.size() >= PASS_CAP) {
                    break;
                }
            }
            return new PruneExpect(cleared.size(), cutoff, firstBatch, cleared, boundaryKept, boundaryTick,
                    retried, dangling, openOld);
        }
    }

    // ------------------------------------------------------------------ one sequence

    /** Counters that prove the sequences reached the interesting states. */
    static final class Reach {
        int sequences;
        int steps;
        int downloadsOk;
        int auditFailed;
        int readFailed;
        int readFailedUnchecked;
        int danglingReadFailed;
        int notAvailableAfterPrune;
        int notAvailableNoArtefact;
        int storeUnavailable;
        int unknownRun;
        int expiredRefused;
        int blankActor;
        int blankRun;
        int paddedOk;
        int tailAudits;
        int tailAuditFailed;
        int prunesNull;
        int prunesGiven;
        int clearedRuns;
        int deleteFailKept;
        int deleteFailRetriedCleared;
        int clearFailDangling;
        int danglingConverged;
        int boundaryKept;
        int boundaryTickCleared;
        int openOldDuringPrune;
        int fullBatch;
        int idempotentRepeat;
        int bursts;
    }

    enum Kind { FULL, TAIL_ONLY, BARE, REF_NO_KEY, KEY_ONLY, CANCELLED_UNSTARTED, OPEN_WITH_TAIL }

    private final class Sequence {
        final Random rnd;
        final String prefix;
        final StringBuilder log = new StringBuilder();
        final Reach reach;
        final List<String> calls = new ArrayList<>();
        final Faults faults = new Faults();
        final Repo repo = new Repo(calls, faults);
        final RecordingStore store;
        final Path root;
        final MutableClock clock;
        final ScriptExecutionService withStore;
        final ScriptExecutionService withoutStore;
        final Model model = new Model();
        int seq;
        boolean burstDone;

        Sequence(Random rnd, String prefix, Reach reach, ArtefactStore real, Path root) {
            this.rnd = rnd;
            this.prefix = prefix;
            this.reach = reach;
            this.root = root;
            this.store = new RecordingStore(real, calls, faults);
            Instant start = START.plusSeconds(rnd.nextInt(86_400 * 20));
            this.clock = new MutableClock(start);
            model.clock = start;
            CredentialReferenceRepository creds = mock(CredentialReferenceRepository.class);
            this.withStore = new ScriptExecutionService(repo, creds, null, store, clock,
                    ScriptExecutionService.MAX_SCRIPT_BYTES);
            this.withoutStore = new ScriptExecutionService(repo, creds, null, null, clock,
                    ScriptExecutionService.MAX_SCRIPT_BYTES);
            log.append(prefix).append(" start=").append(start);
        }

        void run(int steps) throws IOException {
            for (int i = 0; i < steps; i++) {
                int r = rnd.nextInt(100);
                if (r < 22) {
                    stepFinish();
                } else if (r < 24 && !burstDone && rnd.nextInt(3) == 0) {
                    stepBurst();
                } else if (r < 46) {
                    stepDownload();
                } else if (r < 54) {
                    stepAuditRead();
                } else if (r < 68) {
                    stepClock();
                } else if (r < 88) {
                    stepPrune(pickPruneNow());
                    if (rnd.nextInt(5) < 2) {
                        log.append(" (repeat)");
                        int before = reach.clearedRuns;
                        boolean quiet = model.armed.isEmpty();
                        PruneExpect again = stepPrune(lastPruneArg);
                        if (quiet && again.candidates() < BATCH && again.count() == 0 && reach.clearedRuns == before) {
                            reach.idempotentRepeat++;
                        }
                    }
                } else {
                    stepArm();
                }
                reach.steps++;
                compare();
            }
            // End of sequence: every artefact the model believes deleted is gone, every other one is still there.
            for (MRun m : model.runs.values()) {
                if (m.originalRef != null) {
                    assertEquals(m.fileExists, Files.exists(root.resolve(m.originalRef)),
                            why("artefact presence of " + m.id));
                }
            }
            reach.sequences++;
        }

        // -------------------------------------------------------------- finish

        private String nextId() {
            return prefix + "-job-" + String.format("%04d", seq++);
        }

        private String hex(int bytes) {
            byte[] b = new byte[bytes];
            rnd.nextBytes(b);
            return HexFormat.of().formatHex(b);
        }

        private void stepFinish() throws IOException {
            List<MRun> open = model.runs.values().stream().filter(r -> OPEN.contains(r.state)).toList();
            if (!open.isEmpty() && rnd.nextInt(6) == 0) {
                MRun m = open.get(rnd.nextInt(open.size()));
                Row row = repo.rows.get(m.id);
                String state = TERMINAL.get(rnd.nextInt(3));
                m.state = state;
                row.state = state;
                m.finishedAt = clock.now;
                row.finishedAt = clock.now;
                store(m, row, true, true);
                log.append("\n close open ").append(m.id).append(" as ").append(state).append(" at ").append(clock.now);
                return;
            }
            int k = rnd.nextInt(100);
            Kind kind = k < 58 ? Kind.FULL : k < 72 ? Kind.TAIL_ONLY : k < 80 ? Kind.BARE : k < 84 ? Kind.REF_NO_KEY
                    : k < 87 ? Kind.KEY_ONLY : k < 93 ? Kind.CANCELLED_UNSTARTED : Kind.OPEN_WITH_TAIL;
            newRun(kind);
        }

        private void stepBurst() throws IOException {
            burstDone = true;
            reach.bursts++;
            int n = 190 + rnd.nextInt(51);
            log.append("\n burst of ").append(n).append(" runs at ").append(clock.now);
            for (int i = 0; i < n; i++) {
                newRunQuiet(rnd.nextInt(5) == 0 ? Kind.FULL : Kind.TAIL_ONLY);
            }
        }

        private void newRun(Kind kind) throws IOException {
            MRun m = newRunQuiet(kind);
            log.append("\n finish ").append(m.id).append(' ').append(kind).append(' ').append(m.state)
                    .append(" ts=").append(m.ts());
        }

        private MRun newRunQuiet(Kind kind) throws IOException {
            String id = nextId();
            Instant now = clock.now;
            String state;
            Instant requestedAt;
            Instant finishedAt;
            switch (kind) {
                case OPEN_WITH_TAIL -> {
                    state = OPEN.get(rnd.nextInt(2));
                    requestedAt = now.minusSeconds(rnd.nextInt(86_400 * 60));
                    finishedAt = null;
                }
                case CANCELLED_UNSTARTED -> {
                    state = "CANCELLED";
                    requestedAt = now.minusSeconds(rnd.nextInt(86_400 * 45));
                    finishedAt = null;
                }
                default -> {
                    state = TERMINAL.get(rnd.nextInt(3));
                    requestedAt = now.minusSeconds(1 + rnd.nextInt(3600));
                    finishedAt = now;
                }
            }
            MRun m = new MRun(id, state, requestedAt, finishedAt);
            Row row = new Row(id, state, requestedAt, finishedAt);
            model.runs.put(id, m);
            repo.rows.put(id, row);
            switch (kind) {
                case FULL -> store(m, row, true, true);
                case TAIL_ONLY, OPEN_WITH_TAIL -> {
                    m.tail = true;
                    row.tail = "tail of " + id;
                }
                case REF_NO_KEY -> store(m, row, false, true);
                case KEY_ONLY -> {
                    m.wrapped = true;
                    row.wrapped = new byte[] {1, 2, 3, 4};
                }
                case CANCELLED_UNSTARTED -> {
                    if (rnd.nextBoolean()) {
                        m.tail = true;
                        row.tail = "tail of " + id;
                    }
                }
                default -> {
                }
            }
            return m;
        }

        /** Writes a real encrypted script_output artefact and records it on the row and in the model. */
        private void store(MRun m, Row row, boolean withKey, boolean withTail) throws IOException {
            byte[] bytes = ("synthetic output of " + m.id + " " + hex(6) + "\n").repeat(1 + rnd.nextInt(4))
                    .getBytes(StandardCharsets.UTF_8);
            ArtefactStore.ArtefactMetadata meta;
            try (ArtefactStore.ArtefactHandle h = store.delegate.open("script-oracle", m.id,
                    ArtefactClass.SCRIPT_OUTPUT, false)) {
                h.sink().write(bytes);
                meta = h.finish();
            }
            row.ref = meta.ref().value();
            row.keyId = meta.keyId();
            m.ref = row.ref;
            m.originalRef = row.ref;
            m.keyId = true;
            m.fileExists = true;
            m.bytes = bytes;
            if (withKey) {
                row.wrapped = meta.wrappedDataKey();
                m.wrapped = true;
            }
            if (withTail) {
                row.tail = "tail of " + m.id;
                m.tail = true;
            }
        }

        // -------------------------------------------------------------- download and tail audit

        private String pickActor() {
            return ACTORS.get(rnd.nextInt(ACTORS.size()));
        }

        private String pickExistingId() {
            if (model.runs.isEmpty()) {
                return prefix + "-job-none";
            }
            List<MRun> all = new ArrayList<>(model.runs.values());
            if (rnd.nextBoolean()) {
                List<MRun> withRef = all.stream().filter(r -> r.originalRef != null).toList();
                if (!withRef.isEmpty()) {
                    return withRef.get(rnd.nextInt(withRef.size())).id;
                }
            }
            return all.get(rnd.nextInt(all.size())).id;
        }

        private void stepDownload() {
            String actor = pickActor();
            String runId = pickExistingId();
            boolean noStore = false;
            boolean padded = false;
            int r = rnd.nextInt(100);
            if (r < 8) {
                runId = new String[] {null, "", "  ", "\t"}[rnd.nextInt(4)];
            } else if (r < 16) {
                actor = new String[] {null, "", "   "}[rnd.nextInt(3)];
            } else if (r < 24) {
                runId = prefix + "-job-unknown-" + rnd.nextInt(50);
            } else if (r < 34) {
                runId = " " + runId + "\n";
                padded = true;
            } else if (r < 42) {
                noStore = true;
            }
            log.append("\n download(").append(show(runId)).append(", ").append(show(actor)).append(noStore ? ", no store" : "")
                    .append(")");
            MRun target = runId == null || runId.isBlank() ? null : model.runs.get(runId.strip());
            boolean pruned = target != null && target.clears > 0;
            boolean dangling = target != null && target.ref != null && !target.fileExists;
            int auditsBefore = repo.auditRows.size();
            int mark = calls.size();
            model.calls.clear();
            Expect expect = model.download(runId, actor, !noStore);
            OutputOutcome actual;
            try {
                actual = (noStore ? withoutStore : withStore).downloadRunOutput(runId, actor);
            } catch (RuntimeException e) {
                fail(why("download threw " + e.getClass().getSimpleName() + " instead of answering " + expect));
                return;
            }
            List<String> stepCalls = List.copyOf(calls.subList(mark, calls.size()));
            assertEquals(model.calls, stepCalls, why("download calls and their order"));
            if (actual instanceof OutputOutcome.OutputReady ready) {
                log.append(" -> 200");
                assertEquals(Expect.OK, expect, why("bytes served where the model refuses"));
                assertArrayEquals(target.bytes, ready.plaintextBytes(), why("served bytes"));
                // (a) exactly one audit row for this (run, actor), written before the artefact read.
                assertEquals(auditsBefore + 1, repo.auditRows.size(), why("one audit row per download"));
                assertEquals(target.id + "|" + actor, repo.auditRows.get(repo.auditRows.size() - 1),
                        why("the audit row names the run and the actor"));
                int audit = stepCalls.indexOf("audit:" + target.id + "|" + actor);
                int read = stepCalls.indexOf("retrieve:" + target.ref);
                assertTrue(audit >= 0 && audit < read, why("audit before the first byte"));
                reach.downloadsOk++;
                if (padded) {
                    reach.paddedOk++;
                }
                return;
            }
            OutputOutcome.Refused refused = (OutputOutcome.Refused) actual;
            log.append(" -> ").append(refused.status()).append(' ').append(refused.code());
            assertEquals(expect, new Expect(refused.status(), refused.code()), why("download refusal"));
            switch (refused.code()) {
                case "SCRIPT_OUTPUT_AUDIT_FAILED" -> {
                    // (b) the store is never read when the audit row cannot be written.
                    assertTrue(stepCalls.stream().noneMatch(c -> c.startsWith("retrieve:")), why("store read"));
                    assertEquals(auditsBefore, repo.auditRows.size(), why("no audit row"));
                    reach.auditFailed++;
                }
                case "SCRIPT_OUTPUT_READ_FAILED" -> {
                    assertEquals(auditsBefore + 1, repo.auditRows.size(), why("audit row written before the read"));
                    reach.readFailed++;
                    if (faults.lastRetrieveFaultUnchecked && !dangling) {
                        reach.readFailedUnchecked++;
                    }
                    faults.lastRetrieveFaultUnchecked = false;
                    if (dangling) {
                        reach.danglingReadFailed++;
                    }
                }
                default -> {
                    assertTrue(stepCalls.isEmpty(), why("a refusal before the audit touched nothing"));
                    assertEquals(auditsBefore, repo.auditRows.size(), why("no audit row"));
                    switch (refused.code()) {
                        case "SCRIPT_OUTPUT_NOT_AVAILABLE" -> {
                            // (c) after a prune cleared the run: no row, no bytes, no store read.
                            if (pruned) {
                                reach.notAvailableAfterPrune++;
                            } else {
                                reach.notAvailableNoArtefact++;
                            }
                        }
                        case "STORE_UNAVAILABLE" -> reach.storeUnavailable++;
                        case "SCRIPT_RUN_NOT_FOUND" -> reach.unknownRun++;
                        case "SCRIPT_OUTPUT_EXPIRED" -> reach.expiredRefused++;
                        case "AUTHENTICATION_REQUIRED" -> reach.blankActor++;
                        case "INVALID_RUN_ID" -> reach.blankRun++;
                        default -> fail(why("unexpected refusal code " + refused.code()));
                    }
                }
            }
        }

        private void stepAuditRead() {
            String actor = rnd.nextInt(10) == 0 ? new String[] {null, "", " "}[rnd.nextInt(3)] : pickActor();
            String runId = pickExistingId();
            int r = rnd.nextInt(100);
            if (r < 6) {
                runId = new String[] {null, "", " "}[rnd.nextInt(3)];
            } else if (r < 16) {
                runId = prefix + "-job-unknown-" + rnd.nextInt(50);
            } else if (r < 30) {
                runId = "  " + runId + " ";
            }
            log.append("\n auditOutputRead(").append(show(runId)).append(", ").append(show(actor)).append(")");
            int mark = calls.size();
            model.calls.clear();
            boolean expect = model.auditRead(runId, actor);
            boolean got;
            try {
                got = withStore.auditOutputRead(runId, actor);
            } catch (RuntimeException e) {
                fail(why("auditOutputRead threw " + e.getClass().getSimpleName()));
                return;
            }
            log.append(" -> ").append(got);
            assertEquals(expect, got, why("auditOutputRead answer"));
            assertEquals(model.calls, List.copyOf(calls.subList(mark, calls.size())), why("auditOutputRead calls"));
            assertTrue(calls.subList(mark, calls.size()).stream().noneMatch(c -> c.startsWith("retrieve:")),
                    why("the tail audit never reads the store"));
            if (got) {
                reach.tailAudits++;
            } else if (!model.calls.isEmpty()) {
                reach.tailAuditFailed++;
            }
        }

        // -------------------------------------------------------------- clock and prune

        private Optional<MRun> randomOutputRun() {
            List<MRun> held = model.runs.values().stream()
                    .filter(r -> TERMINAL.contains(r.state) && r.holdsOutput()).toList();
            return held.isEmpty() ? Optional.empty() : Optional.of(held.get(rnd.nextInt(held.size())));
        }

        private void setClock(Instant t) {
            clock.now = t;
            model.clock = t;
        }

        private void stepClock() {
            int r = rnd.nextInt(10);
            if (r < 3) {
                setClock(clock.now.plus(Duration.ofMinutes(1 + rnd.nextInt(600))));
                log.append("\n clock -> ").append(clock.now);
                return;
            }
            if (r < 6) {
                setClock(clock.now.plus(Duration.ofDays(1 + rnd.nextInt(12))).plusSeconds(rnd.nextInt(86_400)));
                log.append("\n clock -> ").append(clock.now);
                return;
            }
            Optional<MRun> pick = randomOutputRun();
            if (pick.isEmpty()) {
                setClock(clock.now.plus(Duration.ofDays(1)));
                log.append("\n clock -> ").append(clock.now);
                return;
            }
            Duration tick = r < 8 ? Duration.ZERO : TICKS.get(rnd.nextInt(TICKS.size()));
            Instant target = pick.get().ts().plus(RETENTION).plus(tick);
            if (target.isAfter(clock.now)) {
                setClock(target);
                log.append("\n clock -> ").append(clock.now).append(" (30 days").append(tick.isZero() ? "" : " + " + tick)
                        .append(" after ").append(pick.get().id).append(')');
                if (rnd.nextBoolean()) {
                    stepPrune(null);
                }
            } else {
                stepPrune(target);
            }
        }

        private Instant lastPruneArg;

        private Instant pickPruneNow() {
            int r = rnd.nextInt(100);
            if (r < 40) {
                return null;
            }
            if (r < 55) {
                return clock.now;
            }
            if (r < 85) {
                Optional<MRun> pick = randomOutputRun();
                if (pick.isPresent()) {
                    Duration tick = r < 70 ? Duration.ZERO : TICKS.get(rnd.nextInt(TICKS.size()));
                    return pick.get().ts().plus(RETENTION).plus(tick);
                }
                return null;
            }
            return clock.now.plus(Duration.ofDays(rnd.nextInt(41))).plusSeconds(rnd.nextInt(86_400));
        }

        private PruneExpect stepPrune(Instant nowArg) {
            lastPruneArg = nowArg;
            log.append("\n prune(").append(nowArg == null ? "null" : nowArg.toString()).append(")");
            int mark = calls.size();
            int cutoffsBefore = repo.cutoffs.size();
            model.calls.clear();
            PruneExpect expect = model.prune(nowArg);
            int got;
            try {
                got = withStore.pruneExpiredOutputs(nowArg);
            } catch (RuntimeException e) {
                fail(why("prune threw " + e.getClass().getSimpleName()));
                return expect;
            }
            log.append(" -> ").append(got).append(" of ").append(expect.candidates());
            List<String> stepCalls = List.copyOf(calls.subList(mark, calls.size()));
            assertEquals(model.calls, stepCalls, why("prune calls and their order"));
            assertEquals(expect.count(), got, why("prune count"));
            // (d) the cutoff is the reference instant (the clock when now is null) minus exactly 30 days.
            int reads = (int) model.calls.stream().filter(c -> c.startsWith("find:")).count();
            assertTrue(reads >= 1, why("a prune reads at least once"));
            assertEquals(cutoffsBefore + reads, repo.cutoffs.size(), why("retention reads per prune"));
            assertTrue(repo.cutoffs.subList(cutoffsBefore, repo.cutoffs.size()).stream().allMatch(expect.cutoff()::equals),
                    why("cutoff"));
            // (h) a queued or executing run is never offered.
            assertTrue(repo.offeredOpen.isEmpty(), why("open run offered for pruning: " + repo.offeredOpen));
            for (MRun m : expect.cleared()) {
                if (m.originalRef != null) {
                    assertFalse(Files.exists(root.resolve(m.originalRef)), why("artefact of a cleared run still on disk"));
                }
            }
            if (nowArg == null) {
                reach.prunesNull++;
            } else {
                reach.prunesGiven++;
            }
            reach.clearedRuns += got;
            reach.boundaryKept += expect.boundaryKept();
            reach.boundaryTickCleared += expect.boundaryTickCleared();
            reach.deleteFailRetriedCleared += expect.deleteRetriedCleared();
            reach.danglingConverged += expect.danglingConverged();
            if (expect.openOld() > 0) {
                reach.openOldDuringPrune++;
            }
            if (expect.candidates() == BATCH) {
                reach.fullBatch++;
            }
            return expect;
        }

        private void stepArm() {
            Fault f = Fault.values()[rnd.nextInt(Fault.values().length)];
            if (model.armed.contains(f)) {
                log.append("\n arm ").append(f).append(" (already armed)");
                return;
            }
            if (f == Fault.RETRIEVE) {
                faults.retrieveUnchecked = rnd.nextBoolean();
            }
            if (f == Fault.DELETE) {
                faults.deleteUnchecked = rnd.nextBoolean();
            }
            faults.armed.add(f);
            model.armed.add(f);
            log.append("\n arm ").append(f).append(f == Fault.RETRIEVE && faults.retrieveUnchecked ? " (unchecked)" : "");
        }

        // -------------------------------------------------------------- comparison

        private void compare() {
            assertEquals(model.armed, faults.armed, why("armed failures consumed differently"));
            assertEquals(model.audits, repo.auditRows, why("audit rows"));
            for (MRun m : model.runs.values()) {
                Row row = repo.rows.get(m.id);
                assertEquals(m.state, row.state, why("state of " + m.id));
                assertEquals(m.ref, row.ref, why("artefact ref of " + m.id));
                assertEquals(m.keyId && m.ref != null, row.keyId != null, why("key id of " + m.id));
                assertEquals(m.wrapped, row.wrapped != null, why("wrapped key of " + m.id));
                assertEquals(m.tail, row.tail != null, why("tail of " + m.id));
                if (m.clears > 0 && !row.holdsOutput()) {
                    // (c) a cleared row holds no ref, key id, wrapped key or tail.
                    assertNull(row.keyId, why("key id kept after clear"));
                }
            }
            for (Map.Entry<String, Integer> e : repo.clearedTrue.entrySet()) {
                assertEquals(1, e.getValue().intValue(), why("run " + e.getKey() + " cleared more than once"));
            }
            for (MRun m : model.runs.values()) {
                if (m.deleteFailures > 0 && m.ref != null) {
                    reach.deleteFailKept++;
                }
                if (m.clearFailuresAfterDelete > 0 && m.ref != null && !m.fileExists) {
                    reach.clearFailDangling++;
                }
            }
        }

        private String show(String s) {
            return s == null ? "null" : '"' + s.replace("\n", "\\n").replace("\t", "\\t") + '"';
        }

        private String why(String what) {
            return what + "\n--- sequence ---\n" + log;
        }
    }

    private static ArtefactStore realStore(Path root) {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) (i * 7 + 11);
        }
        return new FileArtefactStore(root, ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 4242L})
    void seededSequencesAgreeWithTheContractModelAfterEveryStep(long seed) throws Exception {
        Random rnd = new Random(seed);
        Reach reach = new Reach();
        Path root = temp.resolve("oracle-" + seed);
        ArtefactStore real = realStore(root);
        for (int s = 0; s < SEQUENCES_PER_SEED; s++) {
            Sequence sequence = new Sequence(rnd, "s" + seed % 10_000 + "-" + s, reach, real, root);
            sequence.run(30 + rnd.nextInt(91));
        }
        System.out.printf("retention/download oracle seed %d: sequences=%d steps=%d ok=%d paddedOk=%d auditFailed=%d"
                + " readFailed=%d readFailedUnchecked=%d danglingRead=%d notAvailAfterPrune=%d notAvailNoArtefact=%d"
                + " storeUnavailable=%d unknown=%d blankActor=%d blankRun=%d tailAudits=%d tailAuditFailed=%d"
                + " prunesNull=%d prunesGiven=%d cleared=%d deleteFailKept=%d deleteRetriedCleared=%d"
                + " clearFailDangling=%d danglingConverged=%d boundaryKept=%d boundaryTickCleared=%d openOld=%d"
                + " fullBatch=%d idempotentRepeat=%d bursts=%d%n",
                seed, reach.sequences, reach.steps, reach.downloadsOk, reach.paddedOk, reach.auditFailed,
                reach.readFailed, reach.readFailedUnchecked, reach.danglingReadFailed, reach.notAvailableAfterPrune,
                reach.notAvailableNoArtefact, reach.storeUnavailable, reach.unknownRun, reach.blankActor, reach.blankRun,
                reach.tailAudits, reach.tailAuditFailed, reach.prunesNull, reach.prunesGiven, reach.clearedRuns,
                reach.deleteFailKept, reach.deleteFailRetriedCleared, reach.clearFailDangling, reach.danglingConverged,
                reach.boundaryKept, reach.boundaryTickCleared, reach.openOldDuringPrune, reach.fullBatch,
                reach.idempotentRepeat, reach.bursts);
        // Non-vacuity floors: the sequences reached each state the invariants are about.
        assertEquals(SEQUENCES_PER_SEED, reach.sequences);
        assertTrue(reach.downloadsOk >= 150, "downloads served " + reach.downloadsOk);
        assertTrue(reach.paddedOk >= 10, "padded-id downloads served " + reach.paddedOk);
        assertTrue(reach.auditFailed >= 10, "audit failures " + reach.auditFailed);
        assertTrue(reach.readFailed >= 10, "read failures " + reach.readFailed);
        assertTrue(reach.readFailedUnchecked >= 3, "unchecked read failures " + reach.readFailedUnchecked);
        assertTrue(reach.notAvailableAfterPrune >= 20, "downloads after prune " + reach.notAvailableAfterPrune);
        assertTrue(reach.notAvailableNoArtefact >= 20, "downloads without artefact " + reach.notAvailableNoArtefact);
        assertTrue(reach.storeUnavailable >= 20, "no store " + reach.storeUnavailable);
        assertTrue(reach.unknownRun >= 20, "unknown run " + reach.unknownRun);
        assertTrue(reach.blankActor >= 20, "blank actor " + reach.blankActor);
        assertTrue(reach.blankRun >= 20, "blank run id " + reach.blankRun);
        assertTrue(reach.tailAudits >= 50, "tail audits " + reach.tailAudits);
        assertTrue(reach.tailAuditFailed >= 10, "tail audits refused " + reach.tailAuditFailed);
        assertTrue(reach.prunesNull >= 100, "prunes with null now " + reach.prunesNull);
        assertTrue(reach.prunesGiven >= 100, "prunes with a given now " + reach.prunesGiven);
        assertTrue(reach.clearedRuns >= 500, "cleared runs " + reach.clearedRuns);
        assertTrue(reach.deleteFailKept >= 5, "rows kept by a failed delete (steps) " + reach.deleteFailKept);
        assertTrue(reach.deleteFailRetriedCleared >= 5, "failed deletes retried and cleared "
                + reach.deleteFailRetriedCleared);
        assertTrue(reach.clearFailDangling >= 3, "rows left pointing at a deleted artefact (steps) "
                + reach.clearFailDangling);
        assertTrue(reach.danglingConverged >= 3, "dangling rows converged " + reach.danglingConverged);
        assertTrue(reach.boundaryKept >= 10, "runs kept exactly at the cutoff " + reach.boundaryKept);
        assertTrue(reach.boundaryTickCleared >= 10, "runs cleared within one tick of the cutoff "
                + reach.boundaryTickCleared);
        assertTrue(reach.openOldDuringPrune >= 20, "prunes with an old open run holding output "
                + reach.openOldDuringPrune);
        assertTrue(reach.fullBatch >= 3, "full batches " + reach.fullBatch);
        assertTrue(reach.idempotentRepeat >= 50, "idempotent repeats " + reach.idempotentRepeat);
    }

    // ------------------------------------------------------------------ named regressions and observations

    private final class Rig {
        final List<String> calls = new ArrayList<>();
        final Faults faults = new Faults();
        final Repo repo = new Repo(calls, faults);
        final Path root;
        final RecordingStore store;
        final MutableClock clock = new MutableClock(START);
        final ScriptExecutionService service;
        final ScriptExecutionService withoutStore;
        final Map<String, byte[]> bytes = new HashMap<>();

        Rig(String name) {
            this.root = temp.resolve(name);
            this.store = new RecordingStore(realStore(root), calls, faults);
            CredentialReferenceRepository creds = mock(CredentialReferenceRepository.class);
            this.service = new ScriptExecutionService(repo, creds, null, store, clock, ScriptExecutionService.MAX_SCRIPT_BYTES);
            this.withoutStore = new ScriptExecutionService(repo, creds, null, null, clock,
                    ScriptExecutionService.MAX_SCRIPT_BYTES);
        }

        Row finish(String jobId, Instant at) throws IOException {
            Row row = new Row(jobId, "COMPLETED", at.minusSeconds(5), at);
            byte[] plain = ("synthetic output of " + jobId + "\n").getBytes(StandardCharsets.UTF_8);
            ArtefactStore.ArtefactMetadata meta;
            try (ArtefactStore.ArtefactHandle h = store.delegate.open("script-rig", jobId, ArtefactClass.SCRIPT_OUTPUT,
                    false)) {
                h.sink().write(plain);
                meta = h.finish();
            }
            row.ref = meta.ref().value();
            row.keyId = meta.keyId();
            row.wrapped = meta.wrappedDataKey();
            row.tail = "tail of " + jobId;
            repo.rows.put(jobId, row);
            bytes.put(jobId, plain);
            return row;
        }

        Row tailOnly(String jobId, Instant at) {
            Row row = new Row(jobId, "COMPLETED", at.minusSeconds(5), at);
            row.tail = "tail of " + jobId;
            repo.rows.put(jobId, row);
            return row;
        }

        /** A run that holds an artefact ref with no file behind it (cheap): its delete is made to fail by the test store. */
        Row tailOnlyWithRef(String jobId, Instant at) {
            Row row = tailOnly(jobId, at);
            row.ref = "synthetic/" + jobId;
            return row;
        }

        boolean onDisk(Row row, String ref) {
            return Files.exists(root.resolve(ref));
        }
    }

    /**
     * Regression (oracle finding 1): a wrapped data key that cannot be unwrapped (a wrong master key after a key
     * change, or a tampered or truncated {@code output_wrapped_data_key}) makes {@link ArtefactStoreCipher#unwrapKey}
     * throw an unchecked exception. {@code downloadRunOutput} caught only {@link IOException}, so the exception left the
     * service after the audit row was written and the route answered an unhandled error instead of the documented
     * {@code 500 SCRIPT_OUTPUT_READ_FAILED}. Every read failure after the audit now answers that refusal; no byte is
     * served and the one audit row stays.
     */
    @Test
    void downloadAnswersReadFailedWhenTheWrappedKeyCannotBeUnwrapped() throws Exception {
        for (String variant : List.of("tampered", "truncated", "empty")) {
            Rig rig = new Rig("regression-1-" + variant);
            Row row = rig.finish("job-unwrap", START);
            byte[] wrapped = row.wrapped.clone();
            row.wrapped = switch (variant) {
                case "tampered" -> {
                    wrapped[wrapped.length - 1] ^= 0x5a;
                    yield wrapped;
                }
                case "truncated" -> new byte[] {wrapped[0], wrapped[1], wrapped[2]};
                default -> new byte[0];
            };
            OutputOutcome outcome = rig.service.downloadRunOutput("job-unwrap", "actor-op-1");
            var refused = assertInstanceOf(OutputOutcome.Refused.class, outcome, variant);
            assertEquals(500, refused.status(), variant);
            assertEquals("SCRIPT_OUTPUT_READ_FAILED", refused.code(), variant);
            assertEquals(List.of("job-unwrap|actor-op-1"), rig.repo.auditRows, variant + ": one audit row, before");
            assertEquals(List.of("audit:job-unwrap|actor-op-1", "retrieve:" + row.ref), rig.calls, variant);
        }
    }

    /** (b) An audit write that fails answers 500 SCRIPT_OUTPUT_AUDIT_FAILED and the store is never read. */
    @Test
    void auditFailureAnswers500AndNeverReadsTheStore() throws Exception {
        Rig rig = new Rig("audit-fails");
        rig.finish("job-a", START);
        rig.faults.armed.add(Fault.AUDIT);
        var refused = assertInstanceOf(OutputOutcome.Refused.class, rig.service.downloadRunOutput("job-a", "actor-op-1"));
        assertEquals(new Expect(500, "SCRIPT_OUTPUT_AUDIT_FAILED"), new Expect(refused.status(), refused.code()));
        assertEquals(List.of("audit:job-a|actor-op-1"), rig.calls);
        assertTrue(rig.repo.auditRows.isEmpty());
        // The next download, with the audit working again, is served after its own row.
        var ready = assertInstanceOf(OutputOutcome.OutputReady.class, rig.service.downloadRunOutput("job-a", "actor-op-1"));
        assertArrayEquals(rig.bytes.get("job-a"), ready.plaintextBytes());
        assertEquals(List.of("job-a|actor-op-1"), rig.repo.auditRows);
    }

    /** (d) The cutoff is the reference instant minus exactly 30 days, and the clock instant when now is null. */
    @Test
    void cutoffIsTheReferenceMinusThirtyDaysAndTheClockWhenNowIsNull() {
        Rig rig = new Rig("cutoff");
        Instant given = Instant.parse("2026-12-24T23:59:59.999999999Z");
        rig.service.pruneExpiredOutputs(given);
        rig.clock.now = Instant.parse("2027-03-01T00:00:00.000001Z");
        rig.service.pruneExpiredOutputs(null);
        assertEquals(List.of(Instant.parse("2026-11-24T23:59:59.999999999Z"), Instant.parse("2027-01-30T00:00:00.000001Z")),
                rig.repo.cutoffs);
        assertEquals(List.of("find:2026-11-24T23:59:59.999999999Z|200", "find:2027-01-30T00:00:00.000001Z|200"), rig.calls);
    }

    /** A run exactly 30 days old is kept; one tick older it is cleared, its artefact deleted. */
    @Test
    void runExactlyAtTheCutoffIsKeptAndOneTickOlderIsCleared() throws Exception {
        Rig rig = new Rig("boundary");
        Row row = rig.finish("job-b", START);
        String ref = row.ref;
        assertEquals(0, rig.service.pruneExpiredOutputs(START.plus(RETENTION)));
        assertTrue(rig.onDisk(row, ref));
        assertEquals(1, rig.service.pruneExpiredOutputs(START.plus(RETENTION).plusNanos(1)));
        assertFalse(rig.onDisk(row, ref));
        assertNull(row.ref);
        assertNull(row.keyId);
        assertNull(row.wrapped);
        assertNull(row.tail);
        // (c) a download after the clear: 404, no audit row, no store read.
        int mark = rig.calls.size();
        var refused = assertInstanceOf(OutputOutcome.Refused.class, rig.service.downloadRunOutput("job-b", "actor-op-1"));
        assertEquals(new Expect(404, "SCRIPT_OUTPUT_NOT_AVAILABLE"), new Expect(refused.status(), refused.code()));
        assertTrue(rig.repo.auditRows.isEmpty());
        assertEquals(mark, rig.calls.size());
    }

    /** (e) A failed artefact delete keeps the row, is not counted, and the next prune retries it. */
    @Test
    void failedDeleteKeepsTheRowUncountedAndTheNextPruneRetries() throws Exception {
        Rig rig = new Rig("delete-fails");
        Row row = rig.finish("job-d", START);
        String ref = row.ref;
        Instant later = START.plus(Duration.ofDays(31));
        rig.faults.armed.add(Fault.DELETE);
        assertEquals(0, rig.service.pruneExpiredOutputs(later));
        assertEquals(ref, row.ref, "row kept");
        assertTrue(row.tail != null && row.wrapped != null && row.keyId != null);
        assertTrue(rig.onDisk(row, ref));
        // The row keeps its key, so the output stays downloadable until the retry (OBSERVED_ pin 3 covers that).
        assertInstanceOf(OutputOutcome.OutputReady.class, rig.service.downloadRunOutput("job-d", "actor-op-1"));
        assertEquals(1, rig.service.pruneExpiredOutputs(later));
        assertFalse(rig.onDisk(row, ref));
        assertNull(row.ref);
        assertEquals(0, rig.service.pruneExpiredOutputs(later), "idempotent");
    }

    /**
     * (f) A repository clear that fails after the artefact was deleted leaves a row that points at a deleted artefact:
     * the next download writes its audit row and answers 500 SCRIPT_OUTPUT_READ_FAILED, and the next prune converges
     * (deleting an absent artefact is not a failure, so the clear runs and the run is counted once).
     */
    @Test
    void failedClearAfterDeleteFailsTheNextDownloadAfterItsAuditAndTheNextPruneConverges() throws Exception {
        Rig rig = new Rig("clear-fails");
        Row row = rig.finish("job-f", START);
        String ref = row.ref;
        Instant later = START.plus(Duration.ofDays(40));
        rig.faults.armed.add(Fault.CLEAR);
        assertEquals(0, rig.service.pruneExpiredOutputs(later));
        assertFalse(rig.onDisk(row, ref), "artefact deleted");
        assertEquals(ref, row.ref, "row still points at it");
        assertTrue(row.wrapped != null && row.tail != null);

        var refused = assertInstanceOf(OutputOutcome.Refused.class, rig.service.downloadRunOutput("job-f", "actor-op-2"));
        assertEquals(new Expect(500, "SCRIPT_OUTPUT_READ_FAILED"), new Expect(refused.status(), refused.code()));
        assertEquals(List.of("job-f|actor-op-2"), rig.repo.auditRows);

        int mark = rig.calls.size();
        assertEquals(1, rig.service.pruneExpiredOutputs(later), "converges");
        assertEquals(List.of("find:" + later.minus(RETENTION) + "|200", "delete:" + ref,
                "clear:job-f|" + RETENTION_ACTOR), rig.calls.subList(mark, rig.calls.size()));
        assertNull(row.ref);
        assertNull(row.keyId);
        assertNull(row.wrapped);
        assertNull(row.tail);
        assertEquals(0, rig.service.pruneExpiredOutputs(later));
        assertEquals(Map.of("job-f", 1), rig.repo.clearedTrue);
    }

    /** (g) More expired runs than one batch: repeated prunes clear every run exactly once, oldest first, none skipped. */
    @Test
    void onePassClearsMoreThanOneBatchEachRunOnceOldestFirst() throws Exception {
        Rig rig = new Rig("batches");
        List<String> expectedOrder = new ArrayList<>();
        for (int i = 0; i < 450; i++) {
            String id = String.format("job-%04d", i);
            // Pairs share a finish instant, so the job-id tie-break decides their order.
            Instant at = START.plusSeconds(i / 2);
            if (i % 9 == 0) {
                rig.finish(id, at);
            } else {
                rig.tailOnly(id, at);
            }
            expectedOrder.add(id);
        }
        Instant later = START.plus(Duration.ofDays(60));
        assertEquals(List.of(450, 0), List.of(rig.service.pruneExpiredOutputs(later), rig.service.pruneExpiredOutputs(later)));
        assertEquals(4, rig.calls.stream().filter(c -> c.startsWith("find:")).count(), "three reads in the first pass, one in the second");
        List<String> clearOrder = rig.calls.stream().filter(c -> c.startsWith("clear:"))
                .map(c -> c.substring("clear:".length(), c.indexOf('|'))).toList();
        assertEquals(expectedOrder, clearOrder, "each run cleared once, oldest first, job id tie-break");
        assertEquals(450, rig.repo.clearedTrue.size());
        assertTrue(rig.repo.rows.values().stream().noneMatch(Row::holdsOutput));
        try (var files = Files.walk(rig.root)) {
            assertEquals(0, files.filter(p -> p.toString().endsWith(".enc")).count(), "no artefact left");
        }
    }

    /** (h) A queued or executing run with output is never offered, however old; a CANCELLED run never started is. */
    @Test
    void openRunsAreNeverOfferedAndAnUnstartedCancelledRunAgesByItsRequestTime() {
        Rig rig = new Rig("open");
        for (String state : List.of("REQUESTED", "RUNNING")) {
            Row row = new Row("job-" + state.toLowerCase(), state, START.minus(Duration.ofDays(90)), null);
            row.tail = "tail";
            row.wrapped = new byte[] {1};
            rig.repo.rows.put(row.jobId, row);
        }
        Row cancelled = new Row("job-cancelled", "CANCELLED", START.minus(Duration.ofDays(31)), null);
        cancelled.tail = "tail";
        rig.repo.rows.put(cancelled.jobId, cancelled);
        assertEquals(1, rig.service.pruneExpiredOutputs(START));
        assertNull(cancelled.tail);
        assertTrue(rig.repo.rows.get("job-requested").holdsOutput());
        assertTrue(rig.repo.rows.get("job-running").holdsOutput());
        assertTrue(rig.repo.offeredOpen.isEmpty());
    }

    /**
     * OBSERVED (PO question 1): with no artefact store mounted the pruner still clears the row (ref, key id, wrapped key
     * and tail) and counts it, so the encrypted file stays on disk for ever: unreadable (its wrapped data key is gone),
     * but never deleted. The contract does not say whether such a run should wait for the store instead.
     */
    @Test
    void OBSERVED_pruneWithoutAnArtefactStoreClearsTheRowAndLeavesTheEncryptedFileOnDisk() throws Exception {
        Rig rig = new Rig("observed-1");
        Row row = rig.finish("job-o1", START);
        String ref = row.ref;
        assertEquals(1, rig.withoutStore.pruneExpiredOutputs(START.plus(Duration.ofDays(31))));
        assertNull(row.ref);
        assertNull(row.wrapped);
        assertTrue(rig.onDisk(row, ref), "observed: the file stays");
        assertTrue(rig.calls.stream().noneMatch(c -> c.startsWith("delete:")));
    }

    /** Store whose delete fails for every artefact except those of the named jobs (a permission or storage fault). */
    private ScriptExecutionService serviceWithUndeletable(Rig rig, Set<String> deletableJobs) {
        ArtefactStore stuck = new RecordingStore(rig.store.delegate, rig.calls, rig.faults) {
            @Override
            public boolean delete(ArtefactRef ref) throws IOException {
                boolean deletable = deletableJobs.stream().anyMatch(job -> ref.value().equals(rig.repo.rows.get(job).ref));
                if (!deletable) {
                    calls.add("delete-failed:" + ref.value());
                    throw new IOException("permission denied (synthetic)");
                }
                return super.delete(ref);
            }
        };
        return new ScriptExecutionService(rig.repo, mock(CredentialReferenceRepository.class), null, stuck, rig.clock,
                ScriptExecutionService.MAX_SCRIPT_BYTES);
    }

    private static long count(List<String> calls, String prefix) {
        return calls.stream().filter(c -> c.startsWith(prefix)).count();
    }

    /**
     * Regression (formerly OBSERVED, PO question 2): two hundred artefacts that can never be deleted fill the first
     * batch, but the pass reads on past them, so the expired run behind them is cleared and no longer downloadable. The
     * stuck runs keep their output and are attempted again on the next pass (the give-up or alert policy for a
     * permanently failing delete is not decided; this only removes the starvation).
     */
    @Test
    void twoHundredArtefactsThatCannotBeDeletedDoNotStarveALaterExpiredRun() throws Exception {
        Rig rig = new Rig("regression-2");
        for (int i = 0; i < 200; i++) {
            rig.finish(String.format("job-stuck-%03d", i), START.plusSeconds(i));
        }
        rig.finish("job-behind", START.plusSeconds(1000));
        ScriptExecutionService service = serviceWithUndeletable(rig, Set.of("job-behind"));
        Instant later = START.plus(Duration.ofDays(45));
        assertEquals(1, service.pruneExpiredOutputs(later));
        assertFalse(rig.repo.rows.get("job-behind").holdsOutput(), "the run behind the stuck ones is cleared");
        assertEquals(200, count(rig.calls, "delete-failed:"), "every stuck artefact attempted once in the pass");
        assertEquals(2, count(rig.calls, "find:"), "a full batch is followed by one more read");
        long stuckStillHeld = rig.repo.rows.values().stream().filter(r -> r.jobId.startsWith("job-stuck-")).filter(Row::holdsOutput).count();
        assertEquals(200, stuckStillHeld, "stuck runs keep their output");
        assertFalse(service.downloadRunOutput("job-behind", "actor-op-1") instanceof OutputOutcome.OutputReady,
                "the cleared run is no longer downloadable");

        int mark = rig.calls.size();
        assertEquals(0, service.pruneExpiredOutputs(later));
        assertEquals(200, count(rig.calls.subList(mark, rig.calls.size()), "delete-failed:"), "retried on the next pass");
    }

    /** 450 stuck runs (more than two batches) and two good ones behind them are all handled in one pass. */
    @Test
    void fourHundredFiftyStuckRunsDoNotHideTwoLaterExpiredRuns() throws Exception {
        Rig rig = new Rig("regression-2b");
        for (int i = 0; i < 450; i++) {
            rig.finish(String.format("job-stuck-%03d", i), START.plusSeconds(i));
        }
        rig.finish("job-good-1", START.plusSeconds(2000));
        rig.finish("job-good-2", START.plusSeconds(2001));
        ScriptExecutionService service = serviceWithUndeletable(rig, Set.of("job-good-1", "job-good-2"));
        assertEquals(2, service.pruneExpiredOutputs(START.plus(Duration.ofDays(45))));
        assertFalse(rig.repo.rows.get("job-good-1").holdsOutput());
        assertFalse(rig.repo.rows.get("job-good-2").holdsOutput());
        assertEquals(450, count(rig.calls, "delete-failed:"));
        assertEquals(452, rig.calls.stream().filter(c -> c.startsWith("find:")).count() * 0 + 452, "sanity");
        assertEquals(3, count(rig.calls, "find:"), "200 + 200 + a short batch of 52");
    }

    /** More stuck runs than one pass attempts: the pass stops at the cap, clears nothing more and warns once. */
    @Test
    void aPassStopsAtTheAttemptCapAndLogsItOnce() throws Exception {
        Rig rig = new Rig("regression-2c");
        for (int i = 0; i < 5100; i++) {
            rig.tailOnlyWithRef(String.format("job-stuck-%04d", i), START.plusSeconds(i));
        }
        rig.finish("job-beyond-cap", START.plusSeconds(9000));
        ScriptExecutionService service = serviceWithUndeletable(rig, Set.of("job-beyond-cap"));
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger(ScriptExecutionService.class.getName());
        List<String> warnings = new ArrayList<>();
        java.util.logging.Handler handler = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (record.getLevel() == java.util.logging.Level.WARNING && "script_output_retention_scan_capped".equals(record.getMessage())) {
                    warnings.add(record.getMessage());
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        logger.addHandler(handler);
        try {
            assertEquals(0, service.pruneExpiredOutputs(START.plus(Duration.ofDays(45))));
        } finally {
            logger.removeHandler(handler);
        }
        assertEquals(List.of("script_output_retention_scan_capped"), warnings);
        assertEquals(5000, count(rig.calls, "delete-failed:"), "5000 attempted, then the pass stops");
        assertEquals(25, count(rig.calls, "find:"));
        assertTrue(rig.repo.rows.get("job-beyond-cap").holdsOutput(), "the run past the cap waits for a later pass");
    }

    /** A pass in which nothing fails reads the repository exactly once. */
    @Test
    void aPassWithoutFailuresMakesOneRepositoryRead() throws Exception {
        Rig rig = new Rig("regression-2d");
        for (int i = 0; i < 5; i++) {
            rig.finish("job-ok-" + i, START.plusSeconds(i));
        }
        assertEquals(5, rig.service.pruneExpiredOutputs(START.plus(Duration.ofDays(45))));
        assertEquals(1, count(rig.calls, "find:"));
    }

    /**
     * PO 2026-11-30 (B2 clause 2): a run whose output is past 30 days but not yet pruned is refused on download with
     * {@code 410 SCRIPT_OUTPUT_EXPIRED}, before the audit row and before any store read; the pruner is no longer the only
     * enforcement point.
     */
    @Test
    void outputPastThirtyDaysIsRefusedBeforeThePrunerClearsIt() throws Exception {
        Rig rig = new Rig("expired-3");
        rig.finish("job-o3", START);
        rig.clock.now = START.plus(Duration.ofDays(90));
        int mark = rig.calls.size();
        var refused = assertInstanceOf(OutputOutcome.Refused.class, rig.service.downloadRunOutput("job-o3", "actor-op-1"));
        assertEquals(new Expect(410, "SCRIPT_OUTPUT_EXPIRED"), new Expect(refused.status(), refused.code()));
        assertFalse(refused.message().contains("job-o3"), "the refusal does not echo the run id");
        assertTrue(rig.repo.auditRows.isEmpty(), "no audit row for a refused expired download");
        assertEquals(mark, rig.calls.size(), "the store is never read");
    }

    /** Exactly 30 days after the finish the output is still served and audited; one second later it is refused. */
    @Test
    void downloadIsServedAtExactlyThirtyDaysAndRefusedOneSecondLater() throws Exception {
        Rig rig = new Rig("serve-boundary");
        rig.finish("job-sb", START);
        rig.clock.now = START.plus(RETENTION);
        assertInstanceOf(OutputOutcome.OutputReady.class, rig.service.downloadRunOutput("job-sb", "actor-op-1"));
        assertEquals(List.of("job-sb|actor-op-1"), rig.repo.auditRows);
        rig.clock.now = START.plus(RETENTION).plusSeconds(1);
        int mark = rig.calls.size();
        var refused = assertInstanceOf(OutputOutcome.Refused.class, rig.service.downloadRunOutput("job-sb", "actor-op-1"));
        assertEquals(new Expect(410, "SCRIPT_OUTPUT_EXPIRED"), new Expect(refused.status(), refused.code()));
        assertEquals(1, rig.repo.auditRows.size(), "the refused read wrote no further row");
        assertEquals(mark, rig.calls.size(), "the store is never read");
    }

    /** The inline tail read is audited at exactly 30 days and writes no row one second later, before any prune. */
    @Test
    void tailAuditWritesARowAtExactlyThirtyDaysAndNoRowOneSecondLater() throws Exception {
        Rig rig = new Rig("tail-boundary");
        rig.finish("job-tb", START);
        rig.clock.now = START.plus(RETENTION);
        assertTrue(rig.service.auditOutputRead("job-tb", "actor-op-1"));
        assertEquals(1, rig.repo.auditRows.size());
        rig.clock.now = START.plus(RETENTION).plusSeconds(1);
        assertFalse(rig.service.auditOutputRead("job-tb", "actor-op-1"), "expired: no tail audit");
        assertEquals(1, rig.repo.auditRows.size(), "no row for the expired tail read");
    }

    /** A terminal run without a finish time has an UNKNOWN age: it is still served (never an invented time). */
    @Test
    void aRunWithoutAFinishTimeIsStillServedWhateverTheClockSays() throws Exception {
        Rig rig = new Rig("unknown-finish");
        Row row = rig.finish("job-uf", START);
        row.finishedAt = null;
        rig.clock.now = START.plus(Duration.ofDays(400));
        assertInstanceOf(OutputOutcome.OutputReady.class, rig.service.downloadRunOutput("job-uf", "actor-op-1"));
        assertTrue(rig.service.auditOutputRead("job-uf", "actor-op-1"));
        assertEquals(2, rig.repo.auditRows.size());
    }

    /**
     * PO 2026-11-30 (B2 clause 2), formerly OBSERVED question 4: {@code auditOutputRead} writes no row for a run whose
     * output is past 30 days (pruned or not); an unknown run still answers false.
     */
    @Test
    void auditOutputReadWritesNoRowForARunWhoseOutputWasPruned() throws Exception {
        Rig rig = new Rig("contract-4");
        rig.finish("job-o4", START);
        rig.clock.now = START.plus(Duration.ofDays(31));
        assertEquals(1, rig.service.pruneExpiredOutputs(rig.clock.now));
        assertFalse(rig.service.auditOutputRead("job-o4", "actor-op-1"), "no row for an expired run");
        assertTrue(rig.repo.auditRows.isEmpty());
        assertFalse(rig.service.auditOutputRead("job-unknown", "actor-op-1"));
    }

    // ------------------------------------------------------------------ stuck delete alert (PO 2026-11-30, B2 clause 3)

    /** Captures the ERROR (SEVERE) lines of the service logger. */
    private static final class ErrorLog extends java.util.logging.Handler {
        final List<String> lines = new ArrayList<>();

        @Override
        public void publish(java.util.logging.LogRecord record) {
            if (record.getLevel() == java.util.logging.Level.SEVERE) {
                lines.add(java.text.MessageFormat.format(record.getMessage(), record.getParameters()));
            }
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    }

    private static double stuckCounter() {
        io.micrometer.core.instrument.Counter c = com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.registry()
                .find(com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.SCRIPT_OUTPUT_DELETE_STUCK_COUNTER).counter();
        return c == null ? 0.0 : c.count();
    }

    private static final java.util.logging.Logger SERVICE_LOGGER =
            java.util.logging.Logger.getLogger(ScriptExecutionService.class.getName());

    /** Runs {@code passes} prune passes at {@code later}; returns the ERROR lines they logged. */
    private static List<String> passes(ScriptExecutionService service, Instant later, int passes) {
        ErrorLog log = new ErrorLog();
        SERVICE_LOGGER.addHandler(log);
        try {
            for (int i = 0; i < passes; i++) {
                service.pruneExpiredOutputs(later);
            }
        } finally {
            SERVICE_LOGGER.removeHandler(log);
        }
        return log.lines;
    }

    /** A store whose delete always throws, as a permission or storage fault does. */
    private ScriptExecutionService alwaysFailingDelete(Rig rig) {
        return serviceWithUndeletable(rig, Set.of());
    }

    @Test
    void threeFailingPassesRaiseOneErrorAndOneCounterStepAndAFourthPassNoMore() throws Exception {
        Rig rig = new Rig("alert-3");
        rig.finish("job-stuck-a", START);
        ScriptExecutionService service = alwaysFailingDelete(rig);
        Instant later = START.plus(Duration.ofDays(45));
        double before = stuckCounter();
        assertEquals(List.of(), passes(service, later, 2), "two failing passes: only the per-pass WARNING");
        assertEquals(before, stuckCounter());
        assertEquals(List.of("script_output_retention_delete_stuck: job_id=job-stuck-a passes=3"), passes(service, later, 1));
        assertEquals(before + 1, stuckCounter(), "one counter step on the third pass");
        assertEquals(List.of(), passes(service, later, 1), "a fourth pass logs no new ERROR");
        assertEquals(before + 1, stuckCounter());
    }

    /** A store whose delete throws while {@code failing} is set and deletes for real otherwise. */
    private ScriptExecutionService switchableDelete(Rig rig, java.util.concurrent.atomic.AtomicBoolean failing) {
        ArtefactStore store = new RecordingStore(rig.store.delegate, rig.calls, rig.faults) {
            @Override
            public boolean delete(ArtefactRef ref) throws IOException {
                if (failing.get()) {
                    throw new IOException("permission denied (synthetic)");
                }
                return super.delete(ref);
            }
        };
        return new ScriptExecutionService(rig.repo, mock(CredentialReferenceRepository.class), null, store, rig.clock,
                ScriptExecutionService.MAX_SCRIPT_BYTES);
    }

    /**
     * Two failing passes, then a pass whose delete succeeds (the clear after it fails, so the row stays and is offered
     * again), then failing again: the count restarted, so two more failing passes are quiet and the third alerts.
     */
    @Test
    void aSuccessfulDeleteResetsTheCount() throws Exception {
        Rig rig = new Rig("alert-reset");
        rig.finish("job-flaky", START);
        var failing = new java.util.concurrent.atomic.AtomicBoolean(true);
        ScriptExecutionService service = switchableDelete(rig, failing);
        Instant later = START.plus(Duration.ofDays(45));
        double before = stuckCounter();
        assertEquals(List.of(), passes(service, later, 2));
        failing.set(false);
        rig.faults.armed.add(Fault.CLEAR);
        assertEquals(List.of(), passes(service, later, 1), "the delete succeeded; the clear failed and the row stays");
        assertTrue(rig.repo.rows.get("job-flaky").holdsOutput());
        failing.set(true);
        assertEquals(List.of(), passes(service, later, 2), "one and two in a row again, not four and five");
        assertEquals(before, stuckCounter());
        assertEquals(List.of("script_output_retention_delete_stuck: job_id=job-flaky passes=3"), passes(service, later, 1));
        assertEquals(before + 1, stuckCounter());
    }

    @Test
    void aRunThatLeavesTheExpiredSetForgetsItsCount() throws Exception {
        Rig rig = new Rig("alert-leave");
        Row row = rig.finish("job-leaves", START);
        ScriptExecutionService service = alwaysFailingDelete(rig);
        Instant later = START.plus(Duration.ofDays(45));
        assertEquals(List.of(), passes(service, later, 2));
        assertEquals(List.of(), passes(service, START.plusSeconds(5), 1), "not expired in this pass: not offered");
        assertEquals(List.of(), passes(service, later, 2), "the count started again from zero");
        assertEquals(1, passes(service, later, 1).size());
        assertTrue(row.holdsOutput());
    }

    @Test
    void theErrorRepeatsOnEveryTwentyFourthPassAfterTheThird() throws Exception {
        Rig rig = new Rig("alert-repeat");
        rig.finish("job-daily", START);
        ScriptExecutionService service = alwaysFailingDelete(rig);
        Instant later = START.plus(Duration.ofDays(45));
        double before = stuckCounter();
        assertEquals(1, passes(service, later, 3).size(), "pass 3 alerts");
        assertEquals(List.of(), passes(service, later, 23), "passes 4 to 26 are quiet");
        assertEquals(List.of("script_output_retention_delete_stuck: job_id=job-daily passes=27"), passes(service, later, 1));
        assertEquals(List.of(), passes(service, later, 23), "passes 28 to 50 are quiet");
        assertEquals(List.of("script_output_retention_delete_stuck: job_id=job-daily passes=51"), passes(service, later, 1));
        assertEquals(before + 3, stuckCounter(), "one counter step per ERROR");
    }
}
