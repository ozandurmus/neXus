package com.securityexpert.nexus.ui2.worker.policy;

import java.time.Duration;
import java.util.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.policy.PanPolicyGates;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;
import com.securityexpert.nexus.ui2.platform.WorkerActor;

public final class PolicyCollectionJobExecutor {
    private static final String ACTOR = WorkerActor.RESERVED_ACTOR_FINGERPRINT;
    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DiscoveryRunRepository runs;
    private final PolicyCollectionRepository repository;
    private final CheckPointPolicyCollector collector;
    private final GateRegistryPort gates;
    private PanoramaPolicyCollector panorama;
    public PolicyCollectionJobExecutor withPanorama(PanoramaPolicyCollector collector) { this.panorama = collector; return this; }
    private PolicyCompletenessCoordinator completeness;
    /** Writes the per-container revision rows and runs the approved, off-by-default change readers (PO approval 2026-10-18). */
    public PolicyCollectionJobExecutor withCompleteness(PolicyCompletenessCoordinator coordinator) { this.completeness = coordinator; return this; }
    private com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore transcriptStore;
    private com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao transcriptJobs;
    public PolicyCollectionJobExecutor withTranscript(com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore store,
            com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao jobs) {
        transcriptStore = store; transcriptJobs = jobs; return this;
    }
    private java.util.function.Function<String, com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Sink> liveEvents;
    /** The live view of a running collection: per job id, where its lines are stored. */
    public PolicyCollectionJobExecutor withLiveEvents(
            java.util.function.Function<String, com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Sink> sinks) {
        liveEvents = sinks; return this;
    }
    private java.util.function.BooleanSupplier releaseStop =
        com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime::stoppedByRelease;
    /** Tests only: whether a wait met by the running read comes from a release. */
    PolicyCollectionJobExecutor withReleaseStop(java.util.function.BooleanSupplier stop) { releaseStop = stop; return this; }
    private final ObjectMapper json = new ObjectMapper();

    public PolicyCollectionJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DiscoveryRunRepository runs, PolicyCollectionRepository repository, CheckPointPolicyCollector collector, GateRegistryPort gates) {
        this.leases = leases; this.attempts = attempts; this.runs = runs; this.repository = repository;
        this.collector = collector; this.gates = gates;
    }

    /**
     * Mode of the automatic job queued after a finished discovery. The scheduled refresh reads Palo Alto fully every
     * window. For Check Point it reads fully in the 00:00 window (the only run that issues show-hits, refreshing hit counts
     * once a day) and changed-only without show-hits at 06/12/18; which domains may then be reused is the collector's
     * changed-only setting. Any other discovery queues
     * the throttled CHANGED_ONLY request, as before.
     */
    static PolicyCollectionRepository.Mode automaticMode(DiscoveryRun run, java.time.Instant now) {
        return PolicyCollectionRepository.automaticMode(
            PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR.equals(run.requestedByActorFingerprint()), run.vendor(),
            run.startedAt().orElse(now), com.securityexpert.nexus.ui2.platform.JobWindowPolicy.SYSTEM);
    }

    /** Discovery has already closed its session; this only queues a separate ledgered job. */
    public void afterDiscovery(DiscoveryRun run) {
        if (!Set.of("check_point", "palo_alto").contains(run.vendor())) return;
        try {
            if ("palo_alto".equals(run.vendor())) PanPolicyGates.requireAll(gates);
            else CpPolicyGates.requireAll(gates);
            for (var source : repository.sources()) if (source.runId().equals(run.runId())) {
                try {
                    repository.enqueue(source.sourceId(), "", true, ACTOR, automaticMode(run, java.time.Instant.now()));
                } catch (com.securityexpert.nexus.ui2.platform.ManagerReadsPaused paused) {
                    System.getLogger(getClass().getName()).log(System.Logger.Level.INFO,
                            "POLICY_AUTOMATIC_SKIPPED " + com.securityexpert.nexus.ui2.platform.ManagerReadsPaused.CODE);
                }
            }
        } catch (RuntimeException unavailable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unavailable);
            System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "POLICY_AUTOMATIC_ADMISSION_FAILED");
        }
    }

    public JobOutcome execute(String jobId, long epoch, String runId) {
        var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
        var pending = new java.util.concurrent.ConcurrentHashMap<Long, String>();
        var live = liveEvents == null ? null
            : new com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder(liveEvents.apply(jobId));
        try (var liveScope = com.securityexpert.nexus.ui2.worker.transcript.JobLiveScope.open(live);
             var jobLog = com.securityexpert.nexus.ui2.platform.logging.JobLogContext.open(jobId, "policy_collect");
             var cancellation = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(
                () -> leases.cancellationRequested(jobId, epoch));
             var scope = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript);
             var trace = new PolicyCollectionTrace(runId, (step, total) -> {
                 if (pending.containsKey(Thread.currentThread().getId())) {
                     if (!attempts.writeOutcome(pending.get(Thread.currentThread().getId()), epoch, "MATCHED", null, true, null, null, null))
                         throw PolicyCollectionTrace.failure("LEASE_LOST");
                     pending.remove(Thread.currentThread().getId());
                 }
                 String id = attempts.insertPreContact(jobId, epoch, step, "POLICY_PROGRESS_" + total, "read", 1);
                 if (id == null) throw PolicyCollectionTrace.failure("LEASE_LOST");
                 pending.put(Thread.currentThread().getId(), id);
             }, measurement -> {
                 if (!pending.containsKey(Thread.currentThread().getId())) return;
                 boolean completed = measurement.outcome().equals("Completed");
                 if (!attempts.writeOutcome(pending.get(Thread.currentThread().getId()), epoch, completed ? "MATCHED" : "EXPECTATION_UNMET", null,
                         completed, measurement.bytes() < 0 ? null : measurement.bytes(), null, null))
                     throw PolicyCollectionTrace.failure("LEASE_LOST");
                 pending.remove(Thread.currentThread().getId());
             }, progress -> {
                 String id = attempts.insertPreContact(jobId, epoch, progress.step(),
                     "POLICY_LAYER_" + progress.layer() + "_" + progress.layers() + "_" + progress.rules()
                         + "_" + progress.packagesDone() + "_" + progress.packagesTotal()
                         + "_" + progress.readTimeoutSeconds() + "_" + progress.lastActivity()
                         + "_" + progress.domainsDone() + "_" + progress.domainsTotal(), "read", 1);
                 if (id == null || !attempts.writeOutcome(id, epoch, "MATCHED", null, true, null, null, null))
                     throw PolicyCollectionTrace.failure("LEASE_LOST");
             })) {
            if (live != null) live.note("policy collection started");
            JobOutcome outcome = executeScoped(jobId, epoch, runId);
            if (live != null) closeLive(live, outcome);
            for (String id : pending.values()) attempts.writeOutcome(id, epoch,
                outcome instanceof JobOutcome.Completed ? "MATCHED" : "EXPECTATION_UNMET", null,
                outcome instanceof JobOutcome.Completed, null, null, null);
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "verdict",
                outcome instanceof JobOutcome.Failed failed ? failed.terminalReason() : outcome instanceof JobOutcome.Rejected rejected ? rejected.reason() : outcome.getClass().getSimpleName());
            return outcome;
        } finally {
            if (transcriptStore != null && transcriptJobs != null) {
                try (var handle = transcriptStore.open(runId, jobId, "transcript", true)) {
                    transcript.writeTo(handle.sink());
                    var stored = handle.finish();
                    if (!transcriptJobs.writeBackupTranscript(jobId, epoch, stored.ref().value(), stored.wrappedDataKey()))
                        throw new IllegalStateException("TRANSCRIPT_REFERENCE_NOT_RECORDED");
                } catch (Exception error) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(error);
                    System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "POLICY_TRANSCRIPT_NOT_STORED: " + error.getClass().getSimpleName());
                }
            }
        }
    }

    private static void closeLive(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder live, JobOutcome outcome) {
        if (outcome instanceof JobOutcome.Completed)
            live.closing(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Kind.NOTE, "policy collection finished");
        else if (outcome instanceof JobOutcome.Failed failed)
            live.closing(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Kind.ERROR, "policy collection failed: " + failed.terminalReason());
        else if (outcome instanceof JobOutcome.Rejected rejected)
            live.closing(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Kind.ERROR, "policy collection refused: " + rejected.reason());
        else if (outcome instanceof JobOutcome.Cancelled)
            live.closing(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Kind.WARNING, "policy collection cancelled");
        else live.closing(com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder.Kind.WARNING, "this worker stopped; the job may be continued by another worker");
    }

    private JobOutcome executeScoped(String jobId, long epoch, String runId) {
        var request = repository.request(jobId);
        var run = runs.findRun(runId);
        if (request.isEmpty() || run.isEmpty() || run.get().state() != DiscoveryRunState.FINISHED
                || !Set.of("check_point", "palo_alto").contains(run.get().vendor())
                || ("palo_alto".equals(run.get().vendor()) && panorama == null)
                || !repository.eligible(request.get().sourceId(), runId)) {
            String reason = "preflight target=" + (request.isPresent() ? request.get().sourceId() : runId) + ": "
                + (request.isEmpty() ? "POLICY_REQUEST_NOT_FOUND" : run.isEmpty() ? "DISCOVERY_RUN_NOT_FOUND"
                    : "palo_alto".equals(run.get().vendor()) && panorama == null ? "PANORAMA_COLLECTOR_NOT_WIRED" : "POLICY_SOURCE_NOT_ELIGIBLE");
            leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "policy_collect_rejected", reason);
            return new JobOutcome.Rejected(reason);
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "policy_collect_running"))
            return new JobOutcome.ZombieStopped();
        String attempt = attempts.insertPreContact(jobId, epoch, 0, "palo_alto".equals(run.get().vendor()) ? "PAN_POLICY_READ" : "CP_POLICY_READ", "read", 1);
        if (attempt == null) return new JobOutcome.ZombieStopped();
        long runStarted = System.nanoTime();
        var observations = new PolicyObservations();
        java.time.Instant jobStart = completeness == null ? java.time.Instant.now() : completeness.now();
        java.util.function.BooleanSupplier lease = () -> leases.heartbeat(jobId, epoch, Duration.ofMinutes(10));
        if (request.get().mode() == PolicyCollectionRepository.Mode.CONFIG_LOG_BACKFILL) {
            // The one-time config-log backfill (PO 2026-12-16): not a collection, no snapshot, no revision rows.
            try {
                String reason = !"palo_alto".equals(run.get().vendor()) ? "CONFIG_LOG_BACKFILL_NOT_PALO_ALTO"
                    : panorama.backfillConfigLog(run.get(), request.get().withLease(epoch), lease);
                return finish(jobId, epoch, attempt, null, reason, !reason.isEmpty());
            } catch (Exception incomplete) {
                boolean stoppedAgain = stoppedByASecondRelease(jobId, epoch, incomplete);
                if (!stoppedAgain) com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(incomplete);
                String reason = stoppedAgain ? secondReleaseReason() : PolicyCollectionTrace.reason(incomplete);
                if (reason.endsWith(": LEASE_LOST")) return new JobOutcome.ZombieStopped();
                return finish(jobId, epoch, attempt, null, reason, true);
            }
        }
        if (request.get().mode() == PolicyCollectionRepository.Mode.OBJECTS)
            return objectLists(jobId, epoch, attempt, run.get(), request.get().withLease(epoch), lease);
        PolicySnapshotRepository.Stored[] latest = {null};
        // Rule-complete snapshots that dropped sharply against the stored one wait for the run's change evidence.
        Map<String, Held> held = new LinkedHashMap<>();
        PanoramaPolicyCollector.LinkedPublish publish = (snapshot, links) -> {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.checkPublication();
            var stored = stored(snapshot, links);
            if (snapshot.ruleComplete()) {
                var before = repository.ruleFacts(snapshot.metadata().id());
                int after = snapshot.ruleCount();
                if (before.isPresent() && before.get().ruleComplete() && sharpDrop(before.get().rules(), after)) {
                    held.put(snapshot.metadata().id(), new Held(stored, snapshot.metadata().containerId(), before.get().rules(), after));
                    return;
                }
                held.remove(snapshot.metadata().id());
            }
            if (!repository.checkpoint(jobId, epoch, stored, ACTOR)) throw PolicyCollectionTrace.failure("LEASE_LOST");
            latest[0] = stored;
        };
        try {
            List<com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure> failures;
            if ("palo_alto".equals(run.get().vendor())) {
                failures = panorama.collect(run.get(), request.get().withLease(epoch), lease, publish, observations);
            } else {
                failures = new java.util.ArrayList<>();
                var snapshots = collector.collect(run.get(), request.get().withLease(epoch), lease, publish, failures::add, observations);
                failures.addAll(snapshots.stream().flatMap(snapshot -> snapshot.failures().stream()).toList());
            }
            if (completeness != null) completeness.afterCollection(run.get(), request.get().withLease(epoch), observations, jobStart, lease, true);
            var gaps = new java.util.ArrayList<>(failures);
            gaps.addAll(observations.layerSettingGaps());
            recordGaps(jobId, epoch, gaps);
            recordRun(jobId, epoch, request.get(), run.get().vendor(), runStarted);
            String reason = failures.stream().map(f -> f.layerRef() + ": " + f.reason()).findFirst().orElse("");
            java.util.function.Predicate<String> changed = request.get().onePolicy() ? observations::wasPublishedSinceDomainRead
                : container -> completeness != null && repository.revisionState(jobId, container).filter("CHANGED"::equals).isPresent();
            String drop = resolveHeld(jobId, epoch, held, latest, changed);
            if (!drop.isEmpty()) return finish(jobId, epoch, attempt, latest[0], reason.isEmpty() ? drop : drop + "; " + reason, true);
            return finish(jobId, epoch, attempt, latest[0], reason, false);
        } catch (Exception incomplete) {
            // A wait leaves here and the claim loop puts the job back; a second release ends it instead.
            boolean stoppedAgain = stoppedByASecondRelease(jobId, epoch, incomplete);
            if (!stoppedAgain) com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(incomplete);
            String reason = stoppedAgain ? secondReleaseReason() : PolicyCollectionTrace.reason(incomplete);
            if (reason.endsWith(": LEASE_LOST")) return new JobOutcome.ZombieStopped();
            try { recordRun(jobId, epoch, request.get(), run.get().vendor(), runStarted); }
            catch (RuntimeException unrecorded) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unrecorded);
                System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "POLICY_RUN_RECORD_NOT_WRITTEN");
            }
            // Revision rows for what was observed before the failure; no device read after a failed collection.
            if (completeness != null && !reason.endsWith(": CANCELLED")) {
                try { completeness.afterCollection(run.get(), request.get().withLease(epoch), observations, jobStart, lease, false); }
                catch (RuntimeException ignored) { com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(ignored); }
            }
            if (!held.isEmpty()) com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                "POLICY_RULE_DROP_HELD_NOT_PUBLISHED packages=" + held.size());
            return finish(jobId, epoch, attempt, latest[0], reason, stoppedAgain || PolicyCollectionTrace.fatal(incomplete));
        }
    }

    /**
     * The object lists of one Check Point domain (PO 2026-12-28): not a policy read, so no snapshot, revision row, change
     * signal or run record. The job's reason says how many types were read and how many were not; it fails only when none
     * was read.
     */
    private JobOutcome objectLists(String jobId, long epoch, String attempt, DiscoveryRun run,
            PolicyCollectionRepository.Request request, java.util.function.BooleanSupplier lease) {
        try {
            if (!"check_point".equals(run.vendor()))
                return finish(jobId, epoch, attempt, null, "OBJECT_LISTS_NOT_CHECK_POINT", true);
            var result = collector.readObjectLists(run, request, lease);
            recordGaps(jobId, epoch, result.unread());
            boolean whole = result.unread().isEmpty(), failed = !whole && result.read() == 0;
            String summary = (whole ? "OBJECT_LISTS_READ" : failed ? "OBJECT_LISTS_NOT_READ" : "OBJECT_LISTS_PARTIAL")
                + " typesRead=" + result.read() + " typesUnread=" + result.unread().size();
            if (!attempts.writeOutcome(attempt, epoch, whole ? "MATCHED" : "EXPECTATION_UNMET", null, whole, null, null, null))
                return new JobOutcome.ZombieStopped();
            if (leases.cancellationRequested(jobId, epoch)) return cancelled(jobId, epoch);
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", summary);
            if (!repository.finishWithResult(jobId, epoch, ACTOR, summary, failed)) return new JobOutcome.ZombieStopped();
            return failed ? new JobOutcome.Failed(summary) : new JobOutcome.Completed();
        } catch (Exception incomplete) {
            boolean stoppedAgain = stoppedByASecondRelease(jobId, epoch, incomplete);
            if (!stoppedAgain) com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(incomplete);
            String reason = stoppedAgain ? secondReleaseReason() : PolicyCollectionTrace.reason(incomplete);
            if (reason.endsWith(": LEASE_LOST")) return new JobOutcome.ZombieStopped();
            return finish(jobId, epoch, attempt, null, reason, true);
        }
    }

    private JobOutcome cancelled(String jobId, long epoch) {
        if (!leases.transitionState(jobId, epoch, JobState.EXECUTING, JobState.CANCELLED, ACTOR, "job_cancel_finish", "CANCELLED"))
            return new JobOutcome.ZombieStopped();
        return new JobOutcome.Cancelled();
    }

    /** A rule-complete snapshot held back by the rule-drop guard: the container whose change evidence decides it. */
    record Held(PolicySnapshotRepository.Stored stored, String container, int before, int after) {}

    /**
     * Sharp drop: more than 10 % and at least {@link #DROP_MIN_RULES} rules fewer than the stored rule-complete snapshot
     * (PO 2026-11-13). The absolute floor keeps small policies' ordinary edits out of the guard.
     */
    static boolean sharpDrop(int before, int after) {
        return before - after >= DROP_MIN_RULES && after * 10L < before * 9L;
    }
    static final int DROP_MIN_RULES = 20;

    /**
     * The drop guard's verdict for a snapshot a resumed attempt would take over from its own checkpoint: the collector
     * stores a checkpoint also for a snapshot the guard held back, and a held snapshot was never stored completely, so
     * it is read again. A published one compares equal to the stored snapshot and is taken over.
     */
    static boolean heldByDropGuard(PolicyCollectionRepository repository, com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot) {
        return snapshot.ruleComplete() && repository.ruleFacts(snapshot.metadata().id())
            .filter(before -> before.ruleComplete() && sharpDrop(before.rules(), snapshot.ruleCount())).isPresent();
    }

    /**
     * Publishes each held snapshot whose container this job recorded as CHANGED (a new CP published session or PAN
     * content version: the drop may be a real deletion), or, for a one-policy read, whose published session moved since the
     * domain's newest run; refuses the rest, so the last rule-complete snapshot stays
     * current. Returns the job failure reason for refused snapshots (counts only), or empty. A failed job reaches the
     * job-failure syslog and mail routes.
     */
    private String resolveHeld(String jobId, long epoch, Map<String, Held> held, PolicySnapshotRepository.Stored[] latest,
            java.util.function.Predicate<String> publicationProven) {
        List<Held> refused = new ArrayList<>();
        for (Held h : held.values()) {
            if (!publicationProven.test(h.container())) { refused.add(h); continue; }
            if (!repository.checkpoint(jobId, epoch, h.stored(), ACTOR)) throw PolicyCollectionTrace.failure("LEASE_LOST");
            latest[0] = h.stored();
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note",
                "POLICY_RULE_DROP_CONFIRMED rules=" + h.before() + "->" + h.after());
        }
        if (refused.isEmpty()) return "";
        Held worst = refused.stream().max(Comparator.comparingInt(h -> h.before() - h.after())).orElseThrow();
        return "POLICY_RULE_DROP_UNCONFIRMED packages=" + refused.size() + " rules=" + worst.before() + "->" + worst.after();
    }

    static final int RUN_RECORD_STEP = -10_000;
    static final int REJECT_RECORD_STEP = -20_000;
    static final int RELEASE_REQUEUE_STEP = -30_000;

    /**
     * A release puts a running read back into the queue once: the first stop writes a ledgered step row and answers false,
     * a later stop of the same job (any lease epoch) answers true. A wait for a busy endpoint is not a release.
     */
    private boolean stoppedByASecondRelease(String jobId, long epoch, Throwable error) {
        while (error != null && !(error instanceof com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.AdmissionWait))
            error = error.getCause();
        if (error == null || !releaseStop.getAsBoolean()) return false;
        if (!attempts.findByJobAndStep(jobId, RELEASE_REQUEUE_STEP).isEmpty()) return true;
        step(jobId, epoch, RELEASE_REQUEUE_STEP, "POLICY_RELEASE_REQUEUE", null);
        return false;
    }

    /** An existing closed reason code (INTERRUPTED), so the screens and the masked view keep their words. */
    private static String secondReleaseReason() {
        String reason = PolicyCollectionTrace.formatFailure(null, null, "stopped-by-a-second-release", "INTERRUPTED");
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", reason);
        return reason;
    }

    /**
     * Durable per-run record for judging the changed-only trial, as ledgered step rows (no schema change):
     * POLICY_RUN_<mode>_<origin>_<domainsReused>_<domainsRead>_<packagesReused>_<packagesRead>_<seconds> with the run's
     * total response bytes in output_bytes, one POLICY_DOMAIN_<domainRef>_<decision>_<packagesReused>_<packagesRead>
     * row per domain, and one POLICY_CP_REJECT_<check>_EXIT_<exit>_EOF_<TRUE|FALSE>_SIZE_<bucket>_COUNT_<n> row per
     * sanitized rulebase rejection tuple observed during the run. Only opaque references, fixed words and counts.
     */
    private void recordRun(String jobId, long epoch, PolicyCollectionRepository.Request request, String vendor, long started) {
        if (!"check_point".equals(vendor)) return;
        var trace = PolicyCollectionTrace.current();
        if (trace == null) return;
        var decisions = trace.decisions();
        int domainsReused = 0, domainsRead = 0, packagesReused = 0, packagesRead = 0, index = RUN_RECORD_STEP - 1;
        for (var entry : decisions.entrySet()) {
            var decision = entry.getValue();
            if (decision.decision().equals("REUSED")) domainsReused++; else domainsRead++;
            packagesReused += decision.packagesReused(); packagesRead += decision.packagesRead();
            String domain = entry.getKey().matches("[A-Za-z0-9-]{1,64}") ? entry.getKey() : "UNKNOWN";
            step(jobId, epoch, index--, "POLICY_DOMAIN_" + domain + "_" + decision.decision() + "_" + decision.packagesReused()
                + "_" + decision.packagesRead(), null);
        }
        int rejectIndex = REJECT_RECORD_STEP;
        for (var entry : trace.rejects().entrySet()) {
            var reject = entry.getKey();
            step(jobId, epoch, rejectIndex--, "POLICY_CP_REJECT_" + reject.check()
                + "_EXIT_" + reject.exitToken()
                + "_EOF_" + (reject.jsonEof() ? "TRUE" : "FALSE")
                + "_SIZE_" + reject.sizeBucket()
                + "_COUNT_" + entry.getValue(), null);
        }
        // A one-policy read reads no whole domain: its record must not count as a manual changed-only run.
        String origin = request.onePolicy() ? "ONEPOLICY" : request.scheduled() ? "SCHEDULED" : request.automatic() ? "AUTOMATIC" : "MANUAL";
        long seconds = (System.nanoTime() - started) / 1_000_000_000L;
        String summary = "POLICY_RUN_" + request.mode() + "_" + origin + "_" + domainsReused + "_" + domainsRead
            + "_" + packagesReused + "_" + packagesRead + "_" + seconds;
        step(jobId, epoch, RUN_RECORD_STEP, summary, trace.responseBytes());
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", "[CP_POLICY_RUN] mode=" + request.mode()
            + " origin=" + origin + " domainsReused=" + domainsReused + " domainsRead=" + domainsRead + " packagesReused=" + packagesReused
            + " packagesRead=" + packagesRead + " bytes=" + trace.responseBytes() + " seconds=" + seconds);
    }

    private void step(String jobId, long epoch, int index, String kind, Long bytes) {
        String id = attempts.insertPreContact(jobId, epoch, index, kind, "read", 1);
        if (id == null || !attempts.writeOutcome(id, epoch, "MATCHED", null, true, bytes, null, null))
            throw PolicyCollectionTrace.failure("LEASE_LOST");
    }

    private void recordGaps(String jobId, long epoch,
            List<com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure> failures) {
        var units = new LinkedHashMap<String, String>();
        failures.forEach(f -> units.putIfAbsent(f.layerRef(), f.reason()));
        int index = -1;
        for (String reason : units.values()) {
            String code = reason.contains(": ") ? reason.substring(reason.lastIndexOf(": ") + 2) : reason;
            if (!code.matches("[A-Za-z][A-Za-z0-9_]{0,79}")) code = "COLLECTION_FAILED";
            String id = attempts.insertPreContact(jobId, epoch, index--, "POLICY_PROGRESS_GAP_" + code, "read", 1);
            if (id == null || !attempts.writeOutcome(id, epoch, "MATCHED", null, true, null, null, null))
                throw PolicyCollectionTrace.failure("LEASE_LOST");
        }
    }

    private JobOutcome finish(String jobId, long epoch, String attempt, PolicySnapshotRepository.Stored latest,
            String reason, boolean fatal) {
        if (!attempts.writeOutcome(attempt, epoch, reason.isEmpty() ? "MATCHED" : "EXPECTATION_UNMET", null,
                reason.isEmpty(), null, null, null)) return new JobOutcome.ZombieStopped();
        if (leases.cancellationRequested(jobId, epoch)) return cancelled(jobId, epoch);
        if (!reason.isEmpty() && latest != null && !reason.startsWith("POLICY_RULE_DROP_")) reason = "PARTIAL_SNAPSHOT " + reason;
        if (!reason.isEmpty() && (fatal || latest == null)) {
            if (!repository.publish(jobId, epoch, List.of(), ACTOR, reason)) return new JobOutcome.ZombieStopped();
            return new JobOutcome.Failed(reason);
        }
        // All earlier units are already durable; retain only the latest snapshot in memory.
        if (!reason.isEmpty()) {
            if (!repository.publishWithWarnings(jobId, epoch, List.of(latest), ACTOR, reason)) return new JobOutcome.ZombieStopped();
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("job", "note", reason);
        } else if (!repository.publish(jobId, epoch, List.of(), ACTOR)) return new JobOutcome.ZombieStopped();
        return new JobOutcome.Completed();
    }

    private PolicySnapshotRepository.Stored stored(com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot,
            List<com.securityexpert.nexus.ui2.policy.PanScopeLink> links) {
        try {
            return new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
                json.writeValueAsString(snapshot.metadata()), json.writeValueAsString(snapshot), links);
        } catch (com.fasterxml.jackson.core.JsonProcessingException invalid) {
            throw PolicyCollectionTrace.failure("INVALID_OR_INCOMPLETE_RESPONSE");
        }
    }
}
