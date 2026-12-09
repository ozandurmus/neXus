package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.identity.SessionEndReason;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.script.ScriptRunDispatchService.FinishReport;
import com.securityexpert.nexus.ui2.service.script.ScriptRunDispatchService.Refusal;
import com.securityexpert.nexus.ui2.service.script.ScriptRunDispatchService.StartOutcome;
import com.securityexpert.nexus.ui2.service.security.SessionHasher;

/**
 * Seeded sequence oracle for the run dispatch lease fence ({@code SCRIPT_EXECUTION_CONTRACT.md} Amendment 2026-11-18
 * (b) items 4 and 7; traceability rows S3.3e, S5-5, S5-6, B-4, B-7 of {@link ScriptExecutionContractPinsTest}).
 *
 * <p>Each history is 3-12 steps of {@code start}, {@code finish} (every outcome plus invalid strings), {@code abort}
 * and environment changes made through the in-memory {@link ScriptRunDispatchServiceTest.Repo}: the lease moves to a
 * new epoch, the job leaves {@code EXECUTING}, the worker id loses the broker prefix, the run closes outside the
 * service, the output store fails or is absent, a declared credential stops resolving, the run-as value becomes
 * disallowed, a concurrent dispatch wins the race. After every step the service is compared with {@link Model}, a small
 * state model written from the contract text, never from the service code.</p>
 *
 * <p>Model rules (contract source in brackets):</p>
 * <ul>
 *   <li>Fence for {@code start} and {@code finish}: the job is {@code EXECUTING} under a {@code script_runner-} lease of
 *       exactly that epoch, else {@code SCRIPT_RUN_LEASE_MISMATCH}; the run is open, else
 *       {@code SCRIPT_RUN_ALREADY_CLOSED} [(b) item 4, B-4].</li>
 *   <li>{@code start} releases body, the version's credentials and a session once per epoch, never for an epoch at or
 *       below the dispatch epoch ({@code SCRIPT_RUN_ALREADY_DISPATCHED}) [(b) item 4]. A start that holds the current
 *       lease at an epoch newer than the dispatch epoch ends the earlier epoch's session whatever happens next: that
 *       epoch lost its lease [(b) item 7, S5-5].</li>
 *   <li>{@code finish} by the current lease holder closes the run, also when its own start was refused after an
 *       earlier epoch dispatched (the broker reports {@code START_REFUSED} that way); the run end revokes the run's
 *       session [(b) item 4 "closes the run", item 7 "not reported as complete under a lease it no longer holds",
 *       S5-5 "revoked at end"].</li>
 *   <li>{@code abort} revokes the session of the dispatch epoch only, needs no current lease (it follows a lost lease)
 *       and never changes the run [(b) item 7, B-7].</li>
 *   <li>Refusal precedence among several simultaneous faults is the model's choice (fence, closed, dispatched, run-as,
 *       store absent, store failing, credential, lost race); the contract does not order them.</li>
 * </ul>
 *
 * <p>Out of scope: real concurrency and thread interleaving. The oracle is a sequential state machine; the lost race
 * is simulated by the repository fake. Interleaving stays with the PostgreSQL integration tests.</p>
 */
class ScriptRunDispatchSequenceOracleTest {

    private static final Instant NOW = ScriptRunDispatchServiceTest.NOW;
    private static final String JOB = ScriptRunDispatchServiceTest.JOB;
    private static final List<String> REFS = List.of("ref-a", "ref-b", "ref-c");
    private static final List<String> VALID_OUTCOMES = List.of("SUCCESS", "FAILURE", "TIMED_OUT");
    private static final List<String> INVALID_OUTCOMES = List.of("", "CANCELLED", "success", "SUCCESS ", "TIMEOUT");
    private static final List<String> RUN_AS = List.of(RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER);
    private static final int HISTORIES_PER_SEED = 500;

    @TempDir
    Path temp;

    // ------------------------------------------------------------------ fakes

    /** Session table: which sessions exist, at which epoch each was minted, which are live. */
    static final class Sessions implements SessionRepository {
        final Map<String, Long> epochOf = new LinkedHashMap<>();
        final Set<String> live = new LinkedHashSet<>();
        final Set<String> machine = new HashSet<>();
        final List<String> violations = new ArrayList<>();
        long mintingEpoch = -1L;

        private void mint(String sid, boolean isMachine) {
            if (epochOf.containsKey(sid)) {
                violations.add("session id minted twice");
            }
            if (!live.isEmpty()) {
                violations.add("a session was minted at epoch " + mintingEpoch + " while sessions of epochs "
                        + liveEpochs() + " were live");
            }
            epochOf.put(sid, mintingEpoch);
            live.add(sid);
            if (isMachine) {
                machine.add(sid);
            }
        }

        List<Long> liveEpochs() {
            return live.stream().map(epochOf::get).sorted().toList();
        }

        @Override
        public SessionRecord createActive(String sessionId, String actorFingerprint, String csrfSecret, Instant now,
                Duration idleTimeout, Duration absoluteLifetime, String actionId) {
            mint(sessionId, false);
            return null;
        }

        @Override
        public SessionRecord createMachineActive(String sessionId, String actorFingerprint, String csrfSecret,
                Instant now, Duration idleTimeout, Duration absoluteLifetime) {
            mint(sessionId, true);
            return null;
        }

        @Override
        public void revoke(String sessionId, String endedByActorFingerprint, String actionId) {
            live.remove(sessionId);
        }

        @Override
        public Optional<SessionRecord> findActiveByActor(String actorFingerprint) {
            return Optional.empty();
        }

        @Override
        public Optional<SessionRecord> findBySessionId(String sessionId) {
            return Optional.empty();
        }

        @Override
        public List<SessionRecord> findActivePastDeadline(Instant asOf) {
            return List.of();
        }

        @Override
        public SessionRecord takeover(String priorSessionId, String newSessionId, String actorFingerprint,
                String csrfSecret, Instant now, Duration idleTimeout, Duration absoluteLifetime, String actionId) {
            throw new UnsupportedOperationException("takeover");
        }

        @Override
        public void heartbeat(String sessionId, Instant now, Duration idleTimeout) {
        }

        @Override
        public void expire(String sessionId, SessionEndReason reason, String actionId) {
            throw new UnsupportedOperationException("expire");
        }

        @Override
        public void revokeAccessGroupLost(String sessionId, String actionId) {
            throw new UnsupportedOperationException("revokeAccessGroupLost");
        }
    }

    /** A real store that can be told to fail, either at open or only when the write is finished. */
    static final class FlakyStore implements ArtefactStore {
        final ArtefactStore delegate;
        boolean failing;
        boolean failLate;

        FlakyStore(ArtefactStore delegate) {
            this.delegate = delegate;
        }

        @Override
        public ArtefactHandle open(String deviceId, String jobId, String vendor, boolean gzip) throws IOException {
            if (failing && !failLate) {
                throw new IOException("store down");
            }
            ArtefactHandle handle = delegate.open(deviceId, jobId, vendor, gzip);
            if (!failing) {
                return handle;
            }
            return new ArtefactHandle() {
                @Override
                public OutputStream sink() {
                    return handle.sink();
                }

                @Override
                public ArtefactMetadata finish() throws IOException {
                    throw new IOException("store down at finish");
                }

                @Override
                public void close() throws IOException {
                    handle.close();
                }
            };
        }

        @Override
        public InputStream retrieve(ArtefactRef ref, byte[] wrappedDataKey, boolean gzip) throws IOException {
            if (failing) {
                throw new IOException("store down");
            }
            return delegate.retrieve(ref, wrappedDataKey, gzip);
        }
    }

    /** The values one history's credential store holds, and which declared refs stop resolving. */
    static final class Creds implements ScriptCredentialSource {
        final Map<String, Resolved> values = new LinkedHashMap<>();
        final Set<String> unresolvable = new HashSet<>();

        @Override
        public Optional<String> displayName(String refId) {
            return resolve(refId).map(Resolved::displayName);
        }

        @Override
        public Optional<Resolved> resolve(String refId) {
            return unresolvable.contains(refId) ? Optional.empty() : Optional.ofNullable(values.get(refId));
        }
    }

    // ------------------------------------------------------------------ the independent model

    /** What one call is expected to answer: status 200 with no code, or a fixed refusal. */
    record Expect(int status, String code) {
        static final Expect OK = new Expect(200, null);
    }

    /** The contract's view of one run; see the class comment for the rules. */
    static final class Model {
        boolean executing = true;
        long leaseEpoch;
        boolean brokerPrefix = true;
        boolean runOpen = true;
        String runState = "REQUESTED";
        Optional<Long> dispatchEpoch = Optional.empty();
        final List<Long> live = new ArrayList<>();
        int closes;
        boolean runAsAllowed = true;
        boolean storeAbsent;
        boolean storeFailing;
        boolean loseRace;
        List<String> declared = List.of();
        final Set<String> unresolvable = new HashSet<>();

        private Optional<Expect> fence(String job, long epoch) {
            if (!JOB.equals(job)) {
                return Optional.of(new Expect(404, "SCRIPT_RUN_NOT_FOUND"));
            }
            if (!executing || leaseEpoch != epoch || !brokerPrefix) {
                return Optional.of(new Expect(409, "SCRIPT_RUN_LEASE_MISMATCH"));
            }
            if (!runOpen) {
                return Optional.of(new Expect(409, "SCRIPT_RUN_ALREADY_CLOSED"));
            }
            return Optional.empty();
        }

        Expect start(String job, long epoch) {
            Optional<Expect> fenced = fence(job, epoch);
            if (fenced.isPresent()) {
                return fenced.get();
            }
            if (dispatchEpoch.isPresent() && dispatchEpoch.get() >= epoch) {
                return new Expect(409, "SCRIPT_RUN_ALREADY_DISPATCHED");
            }
            // The caller holds the current lease at a newer epoch: an earlier epoch's session has lost its lease.
            live.removeIf(e -> e < epoch);
            if (!runAsAllowed) {
                return new Expect(409, "SCRIPT_RUN_AS_NOT_ALLOWED");
            }
            if (storeAbsent) {
                return new Expect(503, "STORE_UNAVAILABLE");
            }
            if (storeFailing) {
                return new Expect(500, "SCRIPT_BODY_UNAVAILABLE");
            }
            if (declared.stream().anyMatch(unresolvable::contains)) {
                return new Expect(409, "SCRIPT_CREDENTIAL_UNRESOLVED");
            }
            if (loseRace) {
                loseRace = false;
                return new Expect(409, "SCRIPT_RUN_ALREADY_DISPATCHED");
            }
            dispatchEpoch = Optional.of(epoch);
            runState = "RUNNING";
            live.add(epoch);
            return Expect.OK;
        }

        Expect finish(String job, long epoch, String outcome) {
            Optional<Expect> fenced = fence(job, epoch);
            if (fenced.isPresent()) {
                return fenced.get();
            }
            if (!VALID_OUTCOMES.contains(outcome)) {
                return new Expect(400, "SCRIPT_RUN_OUTCOME_INVALID");
            }
            runOpen = false;
            runState = switch (outcome) {
                case "SUCCESS" -> "COMPLETED";
                case "FAILURE" -> "FAILED";
                default -> "TIMED_OUT";
            };
            closes++;
            live.clear();
            return Expect.OK;
        }

        Expect abort(String job, long epoch) {
            if (!JOB.equals(job)) {
                return new Expect(404, "SCRIPT_RUN_NOT_FOUND");
            }
            if (dispatchEpoch.isEmpty() || dispatchEpoch.get() != epoch) {
                return new Expect(409, "SCRIPT_RUN_LEASE_MISMATCH");
            }
            live.remove(Long.valueOf(epoch));
            return Expect.OK;
        }
    }

    // ------------------------------------------------------------------ one history

    /** Counters that prove the generated histories reached the interesting states. */
    static final class Reach {
        int histories;
        int steps;
        int liveSession;
        int closedByFinish;
        int staleEpochRefusal;
        int storeFailureClose;
        int lostRace;
        int credentialRefusal;
        int runAsRefusal;
        int bodyRefusal;
        int storeAbsentRefusal;
        int alreadyDispatched;
        int alreadyClosed;
        int outcomeInvalid;
        int notFound;
        int abortRevoked;
        int finishAfterEarlierEpochDispatch;
        int refusedStartRevokedStaleSession;
        int substringMaskingChecked;
        int startAfterClose;
        int negativeDuration;
        int outputWithheld;
    }

    private final class History {
        final Random rnd;
        final String label;
        final StringBuilder log = new StringBuilder();
        final Reach reach;
        final FlakyStore store;
        final ScriptRunDispatchServiceTest.Repo repo;
        final Sessions sessions = new Sessions();
        final Creds creds = new Creds();
        final ScriptRunDispatchService withStore;
        final ScriptRunDispatchService withoutStore;
        final Model model = new Model();
        final String runAs;
        final Map<Long, Integer> releases = new HashMap<>();
        final boolean substringValues;
        Integer sessionsAtClose;

        History(Random rnd, String label, Reach reach, ArtefactStore realStore) throws Exception {
            this.rnd = rnd;
            this.label = label;
            this.reach = reach;
            this.store = new FlakyStore(realStore);
            this.runAs = RUN_AS.get(rnd.nextInt(RUN_AS.size()));
            List<String> declared = new ArrayList<>();
            for (String ref : REFS) {
                if (rnd.nextInt(3) != 0) {
                    declared.add(ref);
                }
            }
            this.substringValues = declared.size() >= 2 && rnd.nextBoolean();
            fillCredentials(declared);
            this.repo = ScriptRunDispatchServiceTest.repo(realStore, List.copyOf(declared), List.copyOf(REFS), runAs);
            long epoch = 1L + rnd.nextInt(6);
            repo.leaseEpoch = epoch;
            repo.leaseWorker = "script_runner-w" + epoch;
            model.leaseEpoch = epoch;
            model.declared = List.copyOf(declared);
            Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
            this.withStore = new ScriptRunDispatchService(repo, creds, sessions, store, clock);
            this.withoutStore = new ScriptRunDispatchService(repo, creds, sessions, null, clock);
            log.append(label).append(" run_as=").append(runAs).append(" declared=").append(declared)
                    .append(" substring_values=").append(substringValues).append(" epoch=").append(epoch);
        }

        private void fillCredentials(List<String> declared) {
            String first = null;
            for (String ref : REFS) {
                String secret = "Kq" + hex(8) + "-z";
                String user = "svc_" + hex(4);
                if (substringValues && first != null && ref.equals(declared.get(1))) {
                    // A value that contains another declared value, and a username inside a secret.
                    secret = first + "Tail" + hex(2);
                    user = first.substring(2, 10);
                }
                if (first == null && declared.contains(ref)) {
                    first = secret;
                }
                creds.values.put(ref, new ScriptCredentialSource.Resolved(ref, "Reader " + ref, user, secret));
            }
        }

        private String hex(int bytes) {
            byte[] b = new byte[bytes];
            rnd.nextBytes(b);
            return HexFormat.of().formatHex(b);
        }

        private ScriptRunDispatchService service() {
            return model.storeAbsent ? withoutStore : withStore;
        }

        private long pickEpoch() {
            int r = rnd.nextInt(100);
            if (r < 55) {
                return model.leaseEpoch;
            }
            if (r < 70) {
                return model.dispatchEpoch.orElse(model.leaseEpoch);
            }
            if (r < 85) {
                return model.leaseEpoch - 1;
            }
            if (r < 95) {
                return model.leaseEpoch + 1;
            }
            return 0L;
        }

        private String pickJob() {
            return rnd.nextInt(25) == 0 ? "job-9999-ffff" : JOB;
        }

        void run(int steps) throws Exception {
            for (int i = 0; i < steps; i++) {
                int r = rnd.nextInt(100);
                if (r < 25) {
                    stepStart(pickJob(), pickEpoch());
                } else if (r < 45) {
                    stepFinish(pickJob(), pickEpoch());
                } else if (r < 57) {
                    stepAbort(pickJob(), pickEpoch());
                } else {
                    stepEnvironment();
                }
                reach.steps++;
                compare();
            }
            reach.histories++;
        }

        private void stepStart(String job, long epoch) throws IOException {
            log.append("\n start(").append(job).append(", ").append(epoch).append(")");
            boolean staleSessionLive = !model.live.isEmpty() && model.live.get(0) < epoch;
            boolean raceArmed = model.loseRace;
            int mintedBefore = sessions.epochOf.size();
            Expect expect = model.start(job, epoch);
            sessions.mintingEpoch = epoch;
            StartOutcome actual = service().start(job, epoch);
            if (actual instanceof StartOutcome.Started started) {
                assertEquals(Expect.OK, expect, why("start released a bundle the model refuses"));
                releases.merge(epoch, 1, Integer::sum);
                assertEquals(1, releases.get(epoch), why("body and credentials released twice for one epoch"));
                ScriptRunDispatchService.RunBundle bundle = started.bundle();
                String sid = SessionHasher.hash(bundle.sessionCookie());
                assertEquals(Optional.of(sid), repo.sessionId, why("the dispatched session is not the one released"));
                assertEquals(epoch, sessions.epochOf.get(sid), why("session minted under another epoch"));
                assertEquals(RoleToken.REPLAY_VIEWER.equals(runAs), sessions.machine.contains(sid),
                        why("replay_viewer needs a machine session, other roles a normal one"));
                assertArrayEquals("echo body\n".getBytes(StandardCharsets.UTF_8), bundle.body(), why("body"));
                assertEquals(model.declared, bundle.credentials().stream().map(c -> c.refId()).toList(),
                        why("exactly the version's declared refs"));
                log.append(" -> STARTED");
            } else {
                StartOutcome.Refused refused = (StartOutcome.Refused) actual;
                log.append(" -> ").append(refused.status()).append(' ').append(refused.code());
                assertEquals(expect, new Expect(refused.status(), refused.code()), why("start refusal"));
                count(refused.code(), epoch);
                if (raceArmed && !model.loseRace) {
                    reach.lostRace++;
                    assertEquals(mintedBefore + 1, sessions.epochOf.size(), why("lost race mints then revokes"));
                }
                if (staleSessionLive && model.live.isEmpty()) {
                    reach.refusedStartRevokedStaleSession++;
                }
            }
            if (sessionsAtClose != null) {
                reach.startAfterClose++;
            }
        }

        private void stepFinish(String job, long epoch) throws IOException {
            boolean invalid = rnd.nextInt(6) == 0;
            String outcome = invalid ? INVALID_OUTCOMES.get(rnd.nextInt(INVALID_OUTCOMES.size()))
                    : VALID_OUTCOMES.get(rnd.nextInt(VALID_OUTCOMES.size()));
            long duration = rnd.nextInt(5) == 0 ? -1L - rnd.nextInt(5000) : rnd.nextInt(100_000);
            List<String> allValues = declaredValues(false);
            StringBuilder stdout = new StringBuilder("run output ").append(hex(3)).append('\n');
            for (String v : allValues) {
                // A broker that failed to mask: the second layer is what is tested here.
                stdout.append("leaked ").append(v).append(" here\n");
            }
            String stderr = allValues.isEmpty() ? "" : "b64 "
                    + Base64.getEncoder().encodeToString(allValues.get(0).getBytes(StandardCharsets.UTF_8)) + "\n";
            int f = rnd.nextInt(3);
            String failure = f == 0 ? null : f == 1 ? "EXIT_NONZERO"
                    : "boom " + (allValues.isEmpty() ? "none" : allValues.get(allValues.size() - 1));
            FinishReport report = new FinishReport(outcome, rnd.nextInt(3), duration, stdout.toString(), stderr,
                    rnd.nextBoolean(), false, failure);
            log.append("\n finish(").append(job).append(", ").append(epoch).append(", ").append('"').append(outcome)
                    .append('"').append(", duration=").append(duration).append(")");

            boolean storeBroken = model.storeAbsent || model.storeFailing;
            boolean withheld = model.declared.stream().anyMatch(creds.unresolvable::contains);
            boolean earlierEpochDispatched = model.dispatchEpoch.filter(d -> d < epoch).isPresent();
            int completedBefore = repo.completed.size();
            Expect expect = model.finish(job, epoch, outcome);
            Optional<Refusal> actual = service().finish(job, epoch, report);
            Expect got = actual.map(r -> new Expect(r.status(), r.code())).orElse(Expect.OK);
            log.append(" -> ").append(got.status()).append(' ').append(got.code() == null ? "" : got.code());
            assertEquals(expect, got, why("finish answer"));
            if (actual.isPresent()) {
                count(actual.get().code(), epoch);
                assertEquals(completedBefore, repo.completed.size(), why("a refused finish changed the run"));
                return;
            }
            reach.closedByFinish++;
            if (earlierEpochDispatched) {
                reach.finishAfterEarlierEpochDispatch++;
            }
            if (duration < 0) {
                reach.negativeDuration++;
            }
            String expectedPair = switch (outcome) {
                case "SUCCESS" -> "COMPLETED/SUCCESS/";
                case "FAILURE" -> "FAILED/FAILURE/";
                default -> "TIMED_OUT/TIMED_OUT/";
            };
            assertEquals(completedBefore + 1, repo.completed.size(), why("finish closes the run once"));
            assertTrue(repo.completed.get(repo.completed.size() - 1).startsWith(expectedPair),
                    why("state/outcome pair " + expectedPair));
            assertEquals(Math.max(0L, duration), repo.lastDurationMs, why("duration never negative"));
            if (withheld) {
                // A declared reference no longer resolves: nothing of the output is stored or carried (S-10, Q6 A).
                reach.outputWithheld++;
                assertTrue(repo.storedRef.isEmpty(), why("withheld run stored an output ref"));
                assertEquals(Optional.of(ScriptRunDispatchService.OUTPUT_WITHHELD_TAIL), repo.lastTail, why("withheld tail"));
                assertEquals(Optional.of(ScriptRunDispatchService.OUTPUT_WITHHELD_REASON), repo.lastFailure,
                        why("withheld reason is the single token"));
                assertEquals(0, repo.lastStdoutBytes + repo.lastStderrBytes, why("withheld byte counts"));
                assertFalse(repo.lastStdoutTruncated || repo.lastStderrTruncated, why("withheld truncated flags"));
                return;
            }
            if (storeBroken) {
                reach.storeFailureClose++;
                assertTrue(repo.storedRef.isEmpty(), why("no output ref when the store failed"));
                assertTrue(repo.lastFailure.orElse("").contains("OUTPUT_NOT_STORED"),
                        why("a store failure is never hidden"));
            } else {
                assertTrue(repo.storedRef.isPresent(), why("output stored"));
                assertEquals(failure != null, repo.lastFailure.isPresent(), why("failure reason presence"));
                assertFalse(repo.lastFailure.orElse("").contains("OUTPUT_NOT_STORED"), why("store did not fail"));
            }
            // Second masking layer: no value the service can still resolve survives in output, tail or reason.
            List<String> resolvable = declaredValues(true);
            String stored = "";
            if (repo.storedRef.isPresent()) {
                try (InputStream in = store.delegate.retrieve(
                        new ArtefactRef(repo.storedRef.get()), repo.storedKey, false)) {
                    stored = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
            for (String v : resolvable) {
                assertFalse(stored.contains(v), why("stored output holds a declared value"));
                assertFalse(repo.lastTail.orElse("").contains(v), why("inline tail holds a declared value"));
                assertFalse(repo.lastFailure.orElse("").contains(v), why("failure reason holds a declared value"));
            }
            if (substringValues && resolvable.size() >= 4) {
                reach.substringMaskingChecked++;
            }
        }

        private void stepAbort(String job, long epoch) {
            log.append("\n abort(").append(job).append(", ").append(epoch).append(")");
            int liveBefore = model.live.size();
            int completedBefore = repo.completed.size();
            String stateBefore = repo.runState;
            Expect expect = model.abort(job, epoch);
            Optional<Refusal> actual = service().abort(job, epoch);
            Expect got = actual.map(r -> new Expect(r.status(), r.code())).orElse(Expect.OK);
            log.append(" -> ").append(got.status()).append(' ').append(got.code() == null ? "" : got.code());
            assertEquals(expect, got, why("abort answer"));
            assertEquals(completedBefore, repo.completed.size(), why("abort never closes the run"));
            assertEquals(stateBefore, repo.runState, why("abort never changes the run"));
            actual.ifPresent(r -> count(r.code(), epoch));
            if (actual.isEmpty() && model.live.size() < liveBefore) {
                reach.abortRevoked++;
            }
        }

        private void stepEnvironment() {
            int r = rnd.nextInt(9);
            switch (r) {
                case 0, 1 -> {
                    long next = model.leaseEpoch + 1 + rnd.nextInt(2);
                    model.leaseEpoch = next;
                    model.executing = true;
                    model.brokerPrefix = true;
                    repo.leaseEpoch = next;
                    repo.jobState = "EXECUTING";
                    repo.leaseWorker = "script_runner-w" + next;
                    log.append("\n env: lease moves to epoch ").append(next);
                    if (rnd.nextInt(3) == 0) {
                        // The new epoch's first dispatch races another request and loses.
                        repo.loseNextDispatchRace = true;
                        model.loseRace = true;
                        log.append(", next dispatch loses a race");
                    }
                }
                case 2 -> {
                    String state = List.of("CLAIMED", "QUEUED", "COMPLETED", "FAILED").get(rnd.nextInt(4));
                    model.executing = false;
                    repo.jobState = state;
                    log.append("\n env: job state ").append(state);
                }
                case 3 -> {
                    String worker = new String[] {"worker-general-1", "script_runner", "xscript_runner-1",
                        "SCRIPT_RUNNER-1", null}[rnd.nextInt(5)];
                    model.brokerPrefix = false;
                    repo.leaseWorker = worker;
                    log.append("\n env: worker id ").append(worker);
                }
                case 4 -> {
                    if (rnd.nextInt(3) == 0) {
                        String state = rnd.nextBoolean() ? "CANCELLED" : "FAILED";
                        if (model.runOpen) {
                            sessionsAtClose = sessions.epochOf.size();
                        }
                        model.runOpen = false;
                        model.runState = state;
                        repo.runState = state;
                        log.append("\n env: run closed outside the service as ").append(state);
                    } else {
                        repo.loseNextDispatchRace = true;
                        model.loseRace = true;
                        log.append("\n env: next dispatch loses a race");
                    }
                }
                case 5 -> {
                    store.failing = !store.failing;
                    store.failLate = rnd.nextBoolean();
                    model.storeFailing = store.failing;
                    log.append("\n env: store failing=").append(store.failing).append(" late=").append(store.failLate);
                }
                case 6 -> {
                    model.storeAbsent = !model.storeAbsent;
                    log.append("\n env: store absent=").append(model.storeAbsent);
                }
                case 7 -> {
                    if (model.declared.isEmpty()) {
                        log.append("\n env: no declared credential to break");
                        return;
                    }
                    String ref = model.declared.get(rnd.nextInt(model.declared.size()));
                    if (!creds.unresolvable.remove(ref)) {
                        creds.unresolvable.add(ref);
                    }
                    model.unresolvable.clear();
                    model.unresolvable.addAll(creds.unresolvable);
                    log.append("\n env: unresolvable=").append(creds.unresolvable);
                }
                default -> {
                    model.runAsAllowed = !model.runAsAllowed;
                    String value = model.runAsAllowed ? runAs
                            : new String[] {"some-user", "role:" + "security_admin", " " + RoleToken.OPERATOR}[rnd.nextInt(3)];
                    repo.run = ScriptRunDispatchServiceTest.run(value);
                    log.append("\n env: run_as=").append(value);
                }
            }
        }

        private List<String> declaredValues(boolean resolvableOnly) {
            List<String> out = new ArrayList<>();
            for (String ref : model.declared) {
                if (resolvableOnly && creds.unresolvable.contains(ref)) {
                    continue;
                }
                ScriptCredentialSource.Resolved v = creds.values.get(ref);
                out.add(v.secret());
                out.add(v.username());
            }
            return out;
        }

        private void count(String code, long epoch) {
            switch (code) {
                case "SCRIPT_RUN_LEASE_MISMATCH" -> {
                    if (epoch != model.leaseEpoch || model.dispatchEpoch.filter(d -> d == epoch).isEmpty()) {
                        reach.staleEpochRefusal++;
                    }
                }
                case "SCRIPT_CREDENTIAL_UNRESOLVED" -> reach.credentialRefusal++;
                case "SCRIPT_RUN_AS_NOT_ALLOWED" -> reach.runAsRefusal++;
                case "SCRIPT_BODY_UNAVAILABLE" -> reach.bodyRefusal++;
                case "STORE_UNAVAILABLE" -> reach.storeAbsentRefusal++;
                case "SCRIPT_RUN_ALREADY_DISPATCHED" -> reach.alreadyDispatched++;
                case "SCRIPT_RUN_ALREADY_CLOSED" -> reach.alreadyClosed++;
                case "SCRIPT_RUN_OUTCOME_INVALID" -> reach.outcomeInvalid++;
                case "SCRIPT_RUN_NOT_FOUND" -> reach.notFound++;
                default -> fail(why("unexpected refusal code " + code));
            }
        }

        /** After every step: sessions, dispatch epoch, run state and closures agree with the model. */
        private void compare() {
            assertTrue(sessions.violations.isEmpty(), why("session fence: " + sessions.violations));
            assertTrue(sessions.live.size() <= 1, why("more than one live session"));
            assertEquals(model.live.stream().sorted().toList(), sessions.liveEpochs(), why("live sessions by epoch"));
            assertEquals(model.dispatchEpoch, repo.dispatchEpoch, why("dispatch epoch"));
            assertEquals(model.runState, repo.runState, why("run state"));
            assertEquals(model.closes, repo.completed.size(), why("closures"));
            assertTrue(model.closes <= 1, why("a run closed more than once"));
            if (model.closes == 1 && sessionsAtClose == null) {
                sessionsAtClose = sessions.epochOf.size();
            }
            if (sessionsAtClose != null) {
                assertEquals(sessionsAtClose.intValue(), sessions.epochOf.size(), why("a session minted after close"));
            }
            if (!sessions.live.isEmpty()) {
                reach.liveSession++;
            }
        }

        private String why(String what) {
            return what + "\n--- history ---\n" + log;
        }
    }

    private ArtefactStore realStore(String name) {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) (i * 5 + 3);
        }
        return new FileArtefactStore(temp.resolve(name),
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 7L})
    void seededHistoriesAgreeWithTheContractModelAfterEveryStep(long seed) throws Exception {
        Random rnd = new Random(seed);
        Reach reach = new Reach();
        ArtefactStore real = realStore("oracle-" + seed);
        for (int h = 0; h < HISTORIES_PER_SEED; h++) {
            History history = new History(rnd, "seed=" + seed + " history=" + h, reach, real);
            history.run(3 + rnd.nextInt(10));
        }
        System.out.printf("dispatch oracle seed %d: steps=%d live=%d closed=%d stale=%d storeFail=%d lostRace=%d cred=%d"
                + " runAs=%d body=%d storeAbsent=%d dispatched=%d closedRefusal=%d invalid=%d notFound=%d abortRevoked=%d"
                + " finishAfterEarlier=%d refusedStartRevoked=%d substring=%d startAfterClose=%d negDuration=%d%n",
                seed, reach.steps, reach.liveSession, reach.closedByFinish, reach.staleEpochRefusal,
                reach.storeFailureClose, reach.lostRace, reach.credentialRefusal, reach.runAsRefusal, reach.bodyRefusal,
                reach.storeAbsentRefusal, reach.alreadyDispatched, reach.alreadyClosed, reach.outcomeInvalid,
                reach.notFound, reach.abortRevoked, reach.finishAfterEarlierEpochDispatch,
                reach.refusedStartRevokedStaleSession, reach.substringMaskingChecked, reach.startAfterClose,
                reach.negativeDuration);
        // Non-vacuity floors: the histories reached each state the invariants are about.
        assertEquals(HISTORIES_PER_SEED, reach.histories);
        assertTrue(reach.liveSession >= 100, "live session steps " + reach.liveSession);
        assertTrue(reach.closedByFinish >= 40, "closed by finish " + reach.closedByFinish);
        assertTrue(reach.staleEpochRefusal >= 60, "stale-epoch refusals " + reach.staleEpochRefusal);
        assertTrue(reach.storeFailureClose >= 8, "store-failure closes " + reach.storeFailureClose);
        assertTrue(reach.lostRace >= 3, "lost races " + reach.lostRace);
        assertTrue(reach.credentialRefusal >= 5, "credential refusals " + reach.credentialRefusal);
        assertTrue(reach.runAsRefusal >= 5, "run-as refusals " + reach.runAsRefusal);
        assertTrue(reach.bodyRefusal >= 3, "body refusals " + reach.bodyRefusal);
        assertTrue(reach.storeAbsentRefusal >= 3, "store-absent refusals " + reach.storeAbsentRefusal);
        assertTrue(reach.alreadyDispatched >= 10, "already dispatched " + reach.alreadyDispatched);
        assertTrue(reach.alreadyClosed >= 10, "already closed " + reach.alreadyClosed);
        assertTrue(reach.outcomeInvalid >= 5, "invalid outcomes " + reach.outcomeInvalid);
        assertTrue(reach.notFound >= 5, "not found " + reach.notFound);
        assertTrue(reach.abortRevoked >= 5, "aborts that revoked " + reach.abortRevoked);
        assertTrue(reach.finishAfterEarlierEpochDispatch >= 3,
                "finish closing a run an earlier epoch dispatched " + reach.finishAfterEarlierEpochDispatch);
        assertTrue(reach.refusedStartRevokedStaleSession >= 3,
                "refused starts that ended a stale session " + reach.refusedStartRevokedStaleSession);
        assertTrue(reach.substringMaskingChecked >= 3, "substring masking checks " + reach.substringMaskingChecked);
        assertTrue(reach.startAfterClose >= 5, "starts after close " + reach.startAfterClose);
        assertTrue(reach.negativeDuration >= 3, "negative durations " + reach.negativeDuration);
        assertTrue(reach.outputWithheld >= 1, "withheld outputs " + reach.outputWithheld);
    }

    // ------------------------------------------------------------------ named regressions and observations

    private record Rig(ScriptRunDispatchServiceTest.Repo repo, Sessions sessions, Creds creds, FlakyStore store,
            ScriptRunDispatchService dispatch) {
    }

    private Rig rig(String name, List<String> refs) throws Exception {
        ArtefactStore real = realStore(name);
        ScriptRunDispatchServiceTest.Repo repo = ScriptRunDispatchServiceTest.repo(real, refs, refs, RoleToken.OPERATOR);
        Sessions sessions = new Sessions();
        Creds creds = new Creds();
        for (String ref : refs) {
            creds.values.put(ref, new ScriptCredentialSource.Resolved(ref, "Reader " + ref, "svc_" + ref.charAt(4) + "user",
                    "Kq" + Integer.toHexString(0x5eed00 + ref.charAt(4)) + "-z"));
        }
        FlakyStore store = new FlakyStore(real);
        return new Rig(repo, sessions, creds, store,
                new ScriptRunDispatchService(repo, creds, sessions, store, Clock.fixed(NOW, ZoneOffset.UTC)));
    }

    private static void moveLease(ScriptRunDispatchServiceTest.Repo repo, long epoch) {
        repo.leaseEpoch = epoch;
        repo.jobState = "EXECUTING";
        repo.leaseWorker = "script_runner-w" + epoch;
    }

    /**
     * Regression (oracle finding 1): epoch 5 dispatched and its broker died; epoch 6 holds the lease, its start is
     * refused (here the body store is down) and the broker reports {@code FAILURE START_REFUSED} through finish. The
     * service answered {@code SCRIPT_RUN_LEASE_MISMATCH}, so the run stayed {@code RUNNING} behind a {@code FAILED} job
     * forever and epoch 5's session was never revoked by a run end. The current lease holder closes the run.
     */
    @Test
    void finishByTheCurrentLeaseHolderClosesARunAnEarlierEpochDispatchedWhenItsOwnStartWasRefused() throws Exception {
        Rig rig = rig("regression-1", List.of("ref-a"));
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        moveLease(rig.repo, 6L);
        rig.store.failing = true;
        var refused = assertInstanceOf(StartOutcome.Refused.class, rig.dispatch.start(JOB, 6L));
        assertEquals("SCRIPT_BODY_UNAVAILABLE", refused.code());

        Optional<Refusal> finish = rig.dispatch.finish(JOB, 6L,
                new FinishReport("FAILURE", null, 10L, "", "", false, false, "START_REFUSED:SCRIPT_BODY_UNAVAILABLE"));
        assertTrue(finish.isEmpty(), "the lease holder of epoch 6 closes the run: " + finish);
        assertEquals("FAILED", rig.repo.runState);
        assertTrue(rig.repo.lastFailure.orElseThrow().contains("START_REFUSED:SCRIPT_BODY_UNAVAILABLE"));
        assertTrue(rig.repo.lastFailure.orElseThrow().contains("OUTPUT_NOT_STORED"));
        assertTrue(rig.sessions.live.isEmpty(), "no session outlives the run");
        // The stale epoch is still fenced out.
        assertEquals("SCRIPT_RUN_LEASE_MISMATCH", rig.dispatch.finish(JOB, 5L,
                new FinishReport("SUCCESS", 0, 1L, "", "", false, false, null)).orElseThrow().code());
    }

    /**
     * Regression (oracle finding 2): a start at a newer epoch that passes the lease fence ended epoch 5's session only
     * when its refusal came late (body or credential); a run-as or store-absent refusal left the lost epoch's session
     * live. Every start that holds a newer lease now ends it before any other check.
     */
    @Test
    void refusedStartAtANewerEpochEndsTheStaleEpochSessionWhateverTheRefusal() throws Exception {
        for (String refusal : List.of("RUN_AS", "STORE_ABSENT", "BODY", "CREDENTIAL")) {
            Rig rig = rig("regression-2-" + refusal, List.of("ref-a"));
            rig.sessions.mintingEpoch = 5L;
            assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
            assertEquals(List.of(5L), rig.sessions.liveEpochs());
            moveLease(rig.repo, 6L);
            ScriptRunDispatchService dispatch = rig.dispatch;
            String code = switch (refusal) {
                case "RUN_AS" -> {
                    rig.repo.run = ScriptRunDispatchServiceTest.run("some-user");
                    yield "SCRIPT_RUN_AS_NOT_ALLOWED";
                }
                case "STORE_ABSENT" -> {
                    dispatch = new ScriptRunDispatchService(rig.repo, rig.creds, rig.sessions, null,
                            Clock.fixed(NOW, ZoneOffset.UTC));
                    yield "STORE_UNAVAILABLE";
                }
                case "BODY" -> {
                    rig.store.failing = true;
                    yield "SCRIPT_BODY_UNAVAILABLE";
                }
                default -> {
                    rig.creds.unresolvable.add("ref-a");
                    yield "SCRIPT_CREDENTIAL_UNRESOLVED";
                }
            };
            rig.sessions.mintingEpoch = 6L;
            var refused = assertInstanceOf(StartOutcome.Refused.class, dispatch.start(JOB, 6L));
            assertEquals(code, refused.code(), refusal);
            assertTrue(rig.sessions.live.isEmpty(), refusal + ": epoch 5 lost its lease, its session ends");
            assertEquals(1, rig.sessions.epochOf.size(), refusal + ": a refused start mints nothing that stays");
        }
    }

    /** The same epoch asking twice never ends the session it is running with. */
    @Test
    void aSecondStartOfTheDispatchedEpochKeepsItsSession() throws Exception {
        Rig rig = rig("same-epoch", List.of());
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        assertEquals("SCRIPT_RUN_ALREADY_DISPATCHED",
                assertInstanceOf(StartOutcome.Refused.class, rig.dispatch.start(JOB, 5L)).code());
        assertEquals(List.of(5L), rig.sessions.liveEpochs());
    }

    /**
     * OBSERVED (PO question 1): {@code abort} at the dispatch epoch after the run closed answers 200 and changes
     * nothing (the session is already revoked). The contract does not say whether this is 200 or 409.
     */
    @Test
    void OBSERVED_abortAfterCloseAtTheDispatchEpochAnswersOkAndChangesNothing() throws Exception {
        Rig rig = rig("observed-1", List.of());
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        assertTrue(rig.dispatch.finish(JOB, 5L, new FinishReport("SUCCESS", 0, 1L, "", "", false, false, null)).isEmpty());
        assertTrue(rig.dispatch.abort(JOB, 5L).isEmpty(), "observed: 200 after close");
        assertEquals("COMPLETED", rig.repo.runState);
        assertEquals(1, rig.repo.completed.size());
        assertTrue(rig.sessions.live.isEmpty());
    }

    /**
     * Proven (S-10, Q6 A; contract amendment 2026-12-09): the second masking layer re-resolves the declared credentials
     * at finish. A credential deleted or rotated between start and finish cannot be masked there, so the output is
     * withheld: no artefact, a fixed sentence as tail, zero counts, one fixed failure token, and the run still closes
     * with the broker's outcome.
     */
    @Test
    void outputIsWithheldWhenADeclaredCredentialStoppedResolvingBeforeFinish() throws Exception {
        Rig rig = rig("withheld-1", List.of("ref-a", "ref-b"));
        String secret = rig.creds.values.get("ref-a").secret();
        String user = rig.creds.values.get("ref-a").username();
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        rig.creds.unresolvable.add("ref-a");
        assertTrue(rig.dispatch.finish(JOB, 5L, new FinishReport("FAILURE", 3, 1234L, "leaked " + secret + "\n",
                "err " + user + "\n", true, true, "boom " + secret)).isEmpty());
        assertTrue(rig.repo.storedRef.isEmpty(), "no output artefact");
        assertNull(rig.repo.storedKey);
        assertEquals(ScriptRunDispatchService.OUTPUT_WITHHELD_TAIL, rig.repo.lastTail.orElseThrow());
        assertEquals("Output withheld: a credential this script declares could not be resolved when the run ended.",
                rig.repo.lastTail.orElseThrow());
        assertFalse(rig.repo.lastTail.orElseThrow().contains(secret));
        assertEquals(0, rig.repo.lastStdoutBytes);
        assertEquals(0, rig.repo.lastStderrBytes);
        assertFalse(rig.repo.lastStdoutTruncated);
        assertFalse(rig.repo.lastStderrTruncated);
        assertEquals(Optional.of("OUTPUT_WITHHELD_CREDENTIAL_UNRESOLVED"), rig.repo.lastFailure,
                "the broker's own failure text is dropped too");
        assertEquals("FAILED", rig.repo.runState);
        assertTrue(rig.repo.completed.get(0).startsWith("FAILED/FAILURE/3/"), rig.repo.completed.get(0));
        assertEquals(1234L, rig.repo.lastDurationMs);
        assertTrue(rig.sessions.live.isEmpty(), "the session is revoked as for any finished run");
    }

    /** All declared references still resolve: the masked output is stored exactly as before. */
    @Test
    void outputIsStoredMaskedWhenEveryDeclaredCredentialStillResolves() throws Exception {
        Rig rig = rig("withheld-2", List.of("ref-a"));
        String secret = rig.creds.values.get("ref-a").secret();
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        assertTrue(rig.dispatch.finish(JOB, 5L, new FinishReport("SUCCESS", 0, 1L, "leaked " + secret + "\n", "",
                false, false, null)).isEmpty());
        assertTrue(rig.repo.storedRef.isPresent());
        assertFalse(rig.repo.lastTail.orElseThrow().contains(secret));
        assertTrue(rig.repo.lastTail.orElseThrow().contains("leaked"));
        assertNotEquals(ScriptRunDispatchService.OUTPUT_WITHHELD_TAIL, rig.repo.lastTail.orElseThrow());
        assertTrue(rig.repo.lastStdoutBytes > 0);
        assertTrue(rig.repo.lastFailure.isEmpty());
    }

    /** A run that declares no credential reference is never withheld. */
    @Test
    void outputIsStoredForARunThatDeclaresNoCredentialReference() throws Exception {
        Rig rig = rig("withheld-3", List.of());
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        assertTrue(rig.dispatch.finish(JOB, 5L, new FinishReport("SUCCESS", 0, 1L, "plain output\n", "", false, false,
                null)).isEmpty());
        assertTrue(rig.repo.storedRef.isPresent());
        assertTrue(rig.repo.lastTail.orElseThrow().contains("plain output"));
        assertTrue(rig.repo.lastFailure.isEmpty());
    }

    /**
     * OBSERVED (PO question 3): a run closed outside the service (no product path does this today) keeps its live
     * session: {@code finish} answers {@code SCRIPT_RUN_ALREADY_CLOSED} without revoking it; only {@code abort} at the
     * dispatch epoch or the session lifetime ends it.
     */
    @Test
    void OBSERVED_runClosedOutsideTheServiceKeepsItsSessionUntilAbortOrExpiry() throws Exception {
        Rig rig = rig("observed-3", List.of());
        rig.sessions.mintingEpoch = 5L;
        assertInstanceOf(StartOutcome.Started.class, rig.dispatch.start(JOB, 5L));
        rig.repo.runState = "CANCELLED";
        assertEquals("SCRIPT_RUN_ALREADY_CLOSED", rig.dispatch.finish(JOB, 5L,
                new FinishReport("SUCCESS", 0, 1L, "", "", false, false, null)).orElseThrow().code());
        assertEquals(List.of(5L), rig.sessions.liveEpochs(), "observed: still live");
        assertTrue(rig.dispatch.abort(JOB, 5L).isEmpty());
        assertTrue(rig.sessions.live.isEmpty());
    }
}
