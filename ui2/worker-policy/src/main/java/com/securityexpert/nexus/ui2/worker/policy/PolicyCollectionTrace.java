package com.securityexpert.nexus.ui2.worker.policy;

import java.util.function.BiConsumer;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveScope;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

/** Only controlled steps, opaque references and measurements enter job diagnostics. */
final class PolicyCollectionTrace implements AutoCloseable {
    private static final ThreadLocal<PolicyCollectionTrace> ACTIVE = new ThreadLocal<>();
    record Measurement(long bytes, String outcome) {}
    record LayerProgress(int step, int layer, int layers, int rules, int packagesDone, int packagesTotal,
            long readTimeoutSeconds, long lastActivity, int domainsDone, int domainsTotal) {}
    /** One domain's changed-only outcome in this run: decision vocabulary from CpDomainReuse, package counts only. */
    record DomainDecision(String decision, int packagesReused, int packagesRead) {}
    /** Closed byte-size buckets for persisted page-rejection telemetry; never raw output text or exact byte lengths. */
    static final java.util.Set<String> SIZE_BUCKETS = java.util.Set.of(
        "NONE", "0B", "1B_256B", "257B_4K", "4K_64K", "64K_256K", "256K_1M", "GT_1M");
    static final int MAX_REJECT_KINDS = 32;
    static String sizeBucket(long bytes) {
        if (bytes < 0) return "NONE";
        if (bytes == 0) return "0B";
        if (bytes <= 256) return "1B_256B";
        if (bytes <= 4_096) return "257B_4K";
        if (bytes <= 65_536) return "4K_64K";
        if (bytes <= 262_144) return "64K_256K";
        if (bytes <= 1_048_576) return "256K_1M";
        return "GT_1M";
    }
    static String sanitizeCheck(String check) {
        return check != null && check.matches("[A-Z][A-Z0-9_]{0,39}") ? check : "SCHEMA_OR_MAPPING";
    }
    static String sanitizeExit(int exitCode) {
        return exitCode < 0 ? "NEG" : exitCode > 255 ? "GT255" : Integer.toString(exitCode);
    }
    /** Sanitized Check Point rulebase page-rejection key persisted per job in job_step_attempt. */
    record RulebaseReject(String check, String exitToken, boolean jsonEof, String sizeBucket) {
        RulebaseReject {
            check = sanitizeCheck(check);
            exitToken = exitToken != null && exitToken.matches("(?:[0-9]{1,3}|NEG|GT255)") ? exitToken : "UNKNOWN";
            sizeBucket = SIZE_BUCKETS.contains(sizeBucket) ? sizeBucket : "NONE";
        }
    }
    private static final class Counters {
        final java.util.Map<String, DomainDecision> decisions = new java.util.LinkedHashMap<>();
        final java.util.Map<RulebaseReject, Integer> rejects = new java.util.LinkedHashMap<>();
        final java.util.concurrent.atomic.AtomicLong bytes = new java.util.concurrent.atomic.AtomicLong();
        final java.util.Map<String, Integer> rules = new java.util.HashMap<>();
        final java.util.Set<String> completed = new java.util.HashSet<>();
        int packagesTotal, domainsDone, domainsTotal, layer, layers;
        long timeout, lastActivity;
    }
    private final Counters counters;
    private String unit = "policy";
    private java.util.function.Consumer<LayerProgress> layerProgress = progress -> {};
    private final BiConsumer<Integer, Integer> progress;
    private final java.util.function.Consumer<Measurement> measured;
    private String step = "preflight", target;
    private Position stepped;
    /** The step and target a failure message of this thread names. */
    record Position(String step, String target) {}
    private int lastCompletedBytes = -1;
    private final java.util.concurrent.atomic.AtomicInteger count;
    private int total;
    PolicyCollectionTrace(String target, BiConsumer<Integer, Integer> progress) {
        this(target, progress, measurement -> {});
    }
    PolicyCollectionTrace(String target, BiConsumer<Integer, Integer> progress, java.util.function.Consumer<Measurement> measured) {
        this.target = target; this.progress = progress; this.measured = measured;
        this.count = new java.util.concurrent.atomic.AtomicInteger(); counters = new Counters(); ACTIVE.set(this);
    }
    PolicyCollectionTrace(String target, BiConsumer<Integer, Integer> progress, java.util.function.Consumer<Measurement> measured,
            java.util.function.Consumer<LayerProgress> layers) {
        this(target, progress, measured); this.layerProgress = layers;
    }
    private PolicyCollectionTrace(PolicyCollectionTrace parent) {
        target = parent.target; progress = parent.progress; measured = parent.measured;
        layerProgress = parent.layerProgress; count = parent.count; total = parent.total; counters = parent.counters; ACTIVE.set(this);
    }
    static <T> java.util.concurrent.Callable<T> worker(java.util.concurrent.Callable<T> operation) {
        var parent = ACTIVE.get();
        var endpointScope = com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.current();
        var transcript = JobTranscriptScope.current();
        var cancelled = com.securityexpert.nexus.ui2.worker.JobCancellationScope.requested();
        var live = JobLiveScope.current();
        return () -> {
            try (var endpoint = com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.attach(endpointScope);
                 var cancellation = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(cancelled);
                 var scope = transcript == null ? null : JobTranscriptScope.open(transcript);
                 var liveScope = live == null ? null : JobLiveScope.open(live);
                 var trace = parent == null ? null : new PolicyCollectionTrace(parent)) {
                return operation.call();
            }
        };
    }
    static void elapsed(long nanos) {
        JobTranscriptScope.add("job", "note", "policy totalSeconds=" + nanos / 1_000_000_000.0);
    }
    static void objects(String type, int pages, int objects, long nanos) {
        String counters = "policy objects type=" + type + " pages=" + pages + " objects=" + objects
            + " seconds=" + nanos / 1_000_000_000.0;
        JobTranscriptScope.add("job", "note", counters);
        JobLiveScope.record(live -> live.note(counters));
        System.getLogger(PolicyCollectionTrace.class.getName()).log(System.Logger.Level.INFO, counters);
    }
    /** Key names and counts of the gateway listing (CpGatewayFieldPresence); log only, never a value. */
    static void gatewayFields(java.util.List<String> lines) {
        for (String line : lines)
            System.getLogger(PolicyCollectionTrace.class.getName()).log(System.Logger.Level.INFO, "[CP_GATEWAY_FIELDS] " + line);
    }
    static void concurrency(int previous, int current, String reason) {
        sessionCounts("policy concurrency=" + current + " previous=" + previous + " reason=" + reason);
    }
    /** Counts and durations only: numbers of sessions and pages, median page times. */
    static void sessionCounts(String counts) {
        JobTranscriptScope.add("job", "note", counts);
        JobLiveScope.record(live -> live.note(counts));
        System.getLogger(PolicyCollectionTrace.class.getName()).log(System.Logger.Level.INFO, counts);
    }
    /** Called at the moment the current step's request leaves for the manager. */
    static void sent() {
        var trace = ACTIVE.get();
        if (trace != null) JobLiveScope.record(live -> live.sent(trace.step, trace.target));
    }
    /** The answer to a connect request: no bytes, and nothing is ledgered. */
    static void connected(long started, String outcome) {
        var trace = ACTIVE.get();
        long durationMs = (System.nanoTime() - started) / 1_000_000;
        if (trace != null) JobLiveScope.record(live -> live.answer(trace.step, trace.target, outcome, -1, durationMs));
    }
    private void emit() {
        JobLiveScope.record(live -> live.progress("packages " + counters.completed.size() + "/" + counters.packagesTotal
            + " · domains " + counters.domainsDone + "/" + counters.domainsTotal
            + " · rules " + counters.rules.values().stream().mapToInt(Integer::intValue).sum()));
        layerProgress.accept(new LayerProgress(count.incrementAndGet(), counters.layer, counters.layers,
            counters.rules.values().stream().mapToInt(Integer::intValue).sum(), counters.completed.size(),
            counters.packagesTotal, counters.timeout, counters.lastActivity, counters.domainsDone, counters.domainsTotal));
    }
    static void timeout(java.time.Duration timeout) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) { trace.counters.timeout = timeout.toSeconds(); trace.emit(); }
    }
    static void domains(int total) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) { trace.counters.domainsTotal = total; trace.emit(); }
    }
    static void packages(int total) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) {
            trace.counters.packagesTotal += total;
            if (trace.counters.domainsTotal > 0) trace.counters.domainsDone++;
            trace.emit();
        }
    }
    static PolicyCollectionTrace current() { return ACTIVE.get(); }
    static void unit(String unit) { var trace = ACTIVE.get(); if (trace != null) trace.unit = unit; }
    static void done(String unit) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) { if (trace.counters.completed.add(unit)) trace.emit(); }
    }
    static void layer(int layer, int layers, int rules) {
        var trace = ACTIVE.get();
        if (trace != null) layer(trace.unit, layer, layers, rules);
    }
    static void layer(String unit, int layer, int layers, int rules) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) {
            trace.counters.layer = layer; trace.counters.layers = layers;
            trace.counters.rules.merge(unit, rules, Math::max); trace.emit();
        }
    }
    static void rules(String counter, int rules) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) {
            trace.counters.rules.merge(trace.unit + ":" + counter, rules, Math::max); trace.emit();
        }
    }
    static void plan(int total) { var trace = ACTIVE.get(); if (trace != null) trace.total = total; }
    static void step(String step, String target) {
        var trace = ACTIVE.get();
        if (trace != null) {
            trace.step = step; trace.target = target; trace.stepped = new Position(step, target);
            trace.progress.accept(trace.count.incrementAndGet(), trace.total);
        }
        String request = step + " target=" + target;
        JobTranscriptScope.add("job", "request", request);
        System.getLogger(PolicyCollectionTrace.class.getName()).log(System.Logger.Level.INFO, request);
    }
    static Position position() {
        var trace = ACTIVE.get();
        return trace == null ? null : new Position(trace.step, trace.target);
    }
    /** The last step this thread made itself since the previous call, or null: a reader hands it back to its job thread. */
    static Position takeStep() {
        var trace = ACTIVE.get();
        if (trace == null) return null;
        var made = trace.stepped;
        trace.stepped = null;
        return made;
    }
    static void resume(Position position) {
        var trace = ACTIVE.get();
        if (trace != null && position != null) { trace.step = position.step(); trace.target = position.target(); }
    }
    static void domainDecision(String container, String decision, int packagesReused, int packagesRead) {
        var trace = ACTIVE.get();
        if (trace != null) synchronized (trace.counters) {
            trace.counters.decisions.put(container, new DomainDecision(decision, packagesReused, packagesRead));
        }
        String note = "[CP_DOMAIN_DECISION] decision=" + decision + " packagesReused=" + packagesReused
            + " packagesRead=" + packagesRead;
        JobTranscriptScope.add("job", "note", note);
        JobLiveScope.record(live -> live.note(note));
    }
    /** Decisions recorded so far, in domain order. */
    java.util.Map<String, DomainDecision> decisions() {
        synchronized (counters) { return new java.util.LinkedHashMap<>(counters.decisions); }
    }
    /** Rulebase page rejections recorded so far across all worker threads, bounded to MAX_REJECT_KINDS keys. */
    static void rulebaseReject(String check, int exitCode, boolean jsonEof, long bytes) {
        var trace = ACTIVE.get();
        if (trace == null) return;
        var key = new RulebaseReject(sanitizeCheck(check), sanitizeExit(exitCode), jsonEof, sizeBucket(bytes));
        synchronized (trace.counters) {
            if (trace.counters.rejects.containsKey(key) || trace.counters.rejects.size() < MAX_REJECT_KINDS)
                trace.counters.rejects.merge(key, 1, Integer::sum);
            else trace.counters.rejects.merge(new RulebaseReject("OVERFLOW", "0", false, "NONE"), 1, Integer::sum);
        }
    }
    java.util.Map<RulebaseReject, Integer> rejects() {
        synchronized (counters) { return new java.util.LinkedHashMap<>(counters.rejects); }
    }
    static int lastCompletedBytes() {
        var trace = ACTIVE.get();
        return trace == null ? -1 : trace.lastCompletedBytes;
    }
    /** Response bytes of every completed read in this run (all worker threads). */
    long responseBytes() { return counters.bytes.get(); }
    static void result(long started, long bytes, String outcome) {
        var trace = ACTIVE.get();
        long durationMs = (System.nanoTime() - started) / 1_000_000;
        if (trace != null) {
            JobLiveScope.record(live -> live.answer(trace.step, trace.target, outcome, bytes, durationMs));
            trace.lastCompletedBytes = outcome.equals("Completed") && bytes >= 0 ? (int) Math.min(Integer.MAX_VALUE, bytes) : -1;
            if (bytes > 0) trace.counters.bytes.addAndGet(bytes);
            trace.measured.accept(new Measurement(bytes, outcome));
            if (outcome.equals("Completed")) synchronized (trace.counters) {
                trace.counters.lastActivity = System.currentTimeMillis(); trace.emit();
            }
        }
        JobTranscriptScope.add("job", "response", "bytes=" + (bytes < 0 ? "UNKNOWN" : bytes) + " durationMs=" + (System.nanoTime() - started) / 1_000_000 + " outcome=" + outcome);
    }
    static String formatFailure(String stepOverride, String targetOverride, String annotation, String reason) {
        var trace = ACTIVE.get();
        String extra = annotation == null || annotation.isEmpty() ? "" : " " + annotation;
        if (stepOverride != null)
            return stepOverride + extra + (targetOverride == null || targetOverride.isEmpty() ? "" : " target=" + targetOverride) + ": " + reason;
        return (trace == null ? "policy" + extra : trace.step + extra + " target=" + trace.target) + ": " + reason;
    }
    static Failure failure(String reason) {
        String message = formatFailure(null, null, null, reason);
        JobTranscriptScope.add("job", "note", message);
        JobLiveScope.record(live -> live.warning(message));
        return new Failure(message);
    }
    static String reason(Exception error) {
        return error instanceof com.securityexpert.nexus.ui2.worker.JobCancellationScope.Cancelled ? failure("CANCELLED").getMessage()
            : error instanceof Failure ? error.getMessage() : failure(error instanceof IllegalStateException && "POLICY_GATE_UNAVAILABLE".equals(error.getMessage())
                ? "POLICY_GATE_UNAVAILABLE" : "FAILED_" + error.getClass().getSimpleName()).getMessage();
    }
    static boolean fatal(Exception error) {
        String reason = reason(error);
        return java.util.Set.of("CANCELLED", "LEASE_LOST", "JOB_DEADLINE", "POLICY_GATE_UNAVAILABLE", "INTERRUPTED",
                "SESSION_CLEANUP_FAILED", "SESSION_CLEANUP_TIMEOUT", "AUTHENTICATION_FAILURE", "AuthenticationFailed",
                "HostKeyRejected", "HTTP_401", "HTTP_403", "API_ERROR_16", "API_ERROR_403")
            .stream().anyMatch(code -> reason.endsWith(": " + code));
    }
    static class Failure extends IllegalStateException { Failure(String reason) { super(reason); } }
    @Override public void close() { ACTIVE.remove(); }
}
