package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation;
import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.accesspath.SourceTypes;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialResolver;

/**
 * The background job of the access path report in the general ui2-worker: one run at a time across all workers, up to
 * {@link #PARALLEL} pairs at a time within it. The first pair is asked alone, so a refused login reaches the server once.
 * Progress is the answered pairs, a cancel is read before every pair, and a run a stopped worker left is taken up again with
 * its answered pairs kept. It takes no report permit and no endpoint lock, and contacts no network device.
 */
public final class AccessPathRunner implements AutoCloseable {

    static final Duration LEASE = Duration.ofMinutes(10);
    /** Pairs asked at the same time (PO 2026-12-24); {@code NEXUS_ACCESS_PATH_PARALLEL} lowers it, 1 is one at a time. */
    static final int PARALLEL = 4;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AccessPathStore store;
    private final Function<AccessPathStore.Settings, AccessPathEngine> engines;
    private final Supplier<SourceTypes> types;
    private final Clock clock;
    private final int parallel;
    private volatile boolean stopping;
    private ScheduledExecutorService executor;

    AccessPathRunner(AccessPathStore store, Function<AccessPathStore.Settings, AccessPathEngine> engines,
            Supplier<SourceTypes> types, Clock clock, int parallel) {
        this.store = store;
        this.engines = engines;
        this.types = types;
        this.clock = clock;
        this.parallel = parallel;
    }

    static int parallel(String configured) {
        try {
            return configured == null ? PARALLEL : Math.max(1, Math.min(PARALLEL, Integer.parseInt(configured.trim())));
        } catch (NumberFormatException unreadable) {
            return PARALLEL;
        }
    }

    /** The production runner: Tufin on the pinned certificate of the configured endpoint, the credential by reference. */
    public static AccessPathRunner tufin(AccessPathStore store, HttpsCertificateTrustRepository trust,
            PanCredentialResolver credentials, Supplier<SourceTypes> types) {
        Function<AccessPathStore.Settings, TufinPathClient> clients = pinnedClients(trust, credentials);
        return new AccessPathRunner(store, clients::apply, types, Clock.systemUTC(),
                parallel(System.getenv("NEXUS_ACCESS_PATH_PARALLEL")));
    }

    /** One client per run for the configured endpoint; the rule queries ask through the same. */
    static Function<AccessPathStore.Settings, TufinPathClient> pinnedClients(HttpsCertificateTrustRepository trust,
            PanCredentialResolver credentials) {
        // Nothing is pinned on first contact: the password goes only to the certificate a Security Admin accepted.
        PinnedManagementGet https = new PinnedManagementGet((target, certificate) ->
                trust.observeForAcceptance(target.host(), target.port(), certificate, "system:worker")
                        == HttpsCertificateTrustRepository.Acceptance.ACCEPTED
                        ? HttpsCertificateTrustRepository.Decision.MATCH : HttpsCertificateTrustRepository.Decision.REFUSE);
        return settings -> {
            // Resolved once here so that an unusable reference fails the run before any request.
            java.util.Arrays.fill(credentials.resolve(settings.credentialReferenceId()).password(), '\0');
            return new TufinPathClient(
                    (path, headers, timeout, maxBytes) -> https.get(settings.host(), settings.port(), path, headers, timeout, maxBytes),
                    () -> credentials.resolve(settings.credentialReferenceId()));
        };
    }

    public synchronized void start() {
        if (executor != null) return;
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "access-path-report");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(() -> {
            try {
                runOnce();
            } catch (RuntimeException failed) {
                // The run stays claimed until its lease passes and is then taken up again.
                System.getLogger(AccessPathRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "access_path_run_error error_class=" + failed.getClass().getSimpleName());
            }
        }, 5, 5, TimeUnit.SECONDS);
    }

    /** Takes no further pair; the pair being asked ends first. */
    @Override
    public synchronized void close() {
        stopping = true;
        if (executor != null) executor.shutdown();
    }

    void runOnce() {
        if (stopping) return;
        store.claim(LEASE).ifPresent(this::execute);
    }

    private void execute(AccessPathStore.Claim claim) {
        var settings = store.settings().orElse(null);
        if (settings == null || settings.credentialReferenceId() == null) {
            store.finish(claim, "FAILED", "TUFIN_NOT_CONFIGURED");
            return;
        }
        if (!settings.enabled()) {
            store.finish(claim, "FAILED", "TUFIN_DISABLED");
            return;
        }
        AccessPathEngine engine;
        try {
            engine = engines.apply(settings);
        } catch (RuntimeException unusable) {
            store.finish(claim, "FAILED", "CREDENTIAL_UNAVAILABLE");
            return;
        }
        SourceTypes objectTypes = types.get();
        // The detail of one pair can take longer than the lease; it is renewed while the pair is asked.
        try (ScheduledExecutorService beat = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "access-path-lease");
            thread.setDaemon(true);
            return thread;
        })) {
            beat.scheduleWithFixedDelay(() -> {
                try {
                    store.proceed(claim, LEASE);
                } catch (RuntimeException failed) {
                    System.getLogger(AccessPathRunner.class.getName()).log(System.Logger.Level.WARNING,
                            "access_path_lease_error error_class=" + failed.getClass().getSimpleName());
                }
            }, LEASE.toSeconds() / 5, LEASE.toSeconds() / 5, TimeUnit.SECONDS);
            ask(claim, engine, objectTypes);
        }
    }

    /** How a run ended early; {@code LOST}: another worker holds it, so nothing more is written. */
    private record End(String state, String failureCode) {
        private static final End LOST = new End("LOST", null);
        private static final End RELEASED = new End("RELEASED", null);
        private static final End CANCELLED = new End("CANCELLED", null);
    }

    private void ask(AccessPathStore.Claim claim, AccessPathEngine engine, SourceTypes objectTypes) {
        List<AccessPathStore.PendingPair> pairs = store.pendingPairs(claim.runId());
        AtomicReference<End> end = new AtomicReference<>();
        if (!pairs.isEmpty()) askOne(claim, engine, objectTypes, pairs.get(0), end);
        if (end.get() == null && pairs.size() > 1) {
            AtomicInteger next = new AtomicInteger(1);
            Runnable asker = () -> {
                try {
                    for (int i = next.getAndIncrement(); i < pairs.size() && end.get() == null; i = next.getAndIncrement()) {
                        askOne(claim, engine, objectTypes, pairs.get(i), end);
                    }
                } catch (RuntimeException storeFailed) {
                    // The run keeps its claim until the lease passes and is then taken up again.
                    end.compareAndSet(null, End.LOST);
                    throw storeFailed;
                }
            };
            RuntimeException failed = null;
            // Leaving the block waits for the pairs being asked, so nothing is written after the run ended.
            try (ExecutorService pool = Executors.newFixedThreadPool(Math.min(parallel, pairs.size() - 1))) {
                List<Future<?>> askers = new ArrayList<>();
                for (int i = 0; i < Math.min(parallel, pairs.size() - 1); i++) askers.add(pool.submit(asker));
                for (Future<?> one : askers) {
                    try {
                        one.get();
                    } catch (ExecutionException broken) {
                        failed = broken.getCause() instanceof RuntimeException e ? e : new IllegalStateException("ACCESS_PATH_ASK_FAILED");
                    } catch (InterruptedException interrupted) {
                        end.compareAndSet(null, End.RELEASED);
                        pool.shutdownNow();
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            if (failed != null) throw failed;
        }
        End early = end.get();
        if (early == null) store.finish(claim, "DONE", null);
        else if (early == End.RELEASED) store.release(claim);
        else if (early != End.LOST) store.finish(claim, early.state(), early.failureCode());
    }

    /** One pair, answered or failed and stored; {@code end} is set when no further pair may be asked. */
    private void askOne(AccessPathStore.Claim claim, AccessPathEngine engine, SourceTypes objectTypes,
            AccessPathStore.PendingPair pair, AtomicReference<End> end) {
        if (stopping) {
            end.compareAndSet(null, End.RELEASED);
            return;
        }
        if (!store.proceed(claim, LEASE)) {
            // Cancelled, or taken over by another worker (then the finish matches nothing).
            end.compareAndSet(null, End.CANCELLED);
            return;
        }
        long start = System.nanoTime();
        long path = start;
        AccessPathStore.Pair result;
        End after = null;
        try {
            var answer = engine.path(pair.sourceIp(), pair.destinationIp(), pair.service());
            path = System.nanoTime();
            var details = engine.details(answer);
            result = answered(pair, AccessPathEvaluator.evaluate(answer, objectTypes, details, pair.service()));
        } catch (AccessPathEngine.Failure failure) {
            result = failed(pair, failure.code());
            if (failure.stopsRun()) after = new End("FAILED", failure.code());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            end.compareAndSet(null, End.RELEASED);
            return;
        } catch (RuntimeException unexpected) {
            result = failed(pair, "EVALUATION_FAILED");
        }
        // Times only: whether the server answers as fast as when it is asked one pair at a time.
        System.getLogger(AccessPathRunner.class.getName()).log(System.Logger.Level.INFO, "access_path_pair_time path_ms="
                + (path - start) / 1_000_000 + " detail_ms=" + (System.nanoTime() - path) / 1_000_000 + " parallel=" + parallel);
        if (!store.savePair(claim, result)) after = End.LOST;
        if (after != null) end.compareAndSet(null, after);
    }

    private AccessPathStore.Pair failed(AccessPathStore.PendingPair pair, String code) {
        return new AccessPathStore.Pair(pair.pairNo(), pair.sourceIp(), pair.destinationIp(), pair.service(), "FAILED", code, "UNKNOWN",
                clock.instant(), null, 0, 0, 0, List.of());
    }

    private AccessPathStore.Pair answered(AccessPathStore.PendingPair pair, PairEvaluation e) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("routes", e.routes());
        detail.put("blockingFirewalls", e.blockingFirewalls());
        detail.put("pathIncomplete", e.pathIncomplete());
        List<AccessPathStore.RuleRow> rows = e.rules().stream().map(r -> new AccessPathStore.RuleRow(r.firewall(), r.vendor(),
                r.role().name(), r.ruleNumber(), r.name(), r.uid(), json(r.sources()), r.sourceNegated(), json(r.destinations()),
                r.destinationNegated(), json(r.services()), r.serviceNegated(), json(r.applications()),
                r.action() == null ? "" : r.action(), r.listName(), r.note().name(), r.sourceTypeNotVerified(),
                r.detail() == null ? null : r.detail().tufinRuleId(),
                r.detail() == null || r.detail().unreadable() == null ? null : r.detail().unreadable().name(),
                members(r.detail()))).toList();
        return new AccessPathStore.Pair(pair.pairNo(), pair.sourceIp(), pair.destinationIp(), pair.service(), "DONE", null,
                e.verdict().name(),
                clock.instant(), json(detail), e.excludedUserRules(), e.ciscoListsIgnored(), e.unverifiedSourceRules(), rows);
    }

    /** {@code null} when the rule was not read: no member list is not an empty one. */
    private static String members(RuleDetails.Detail detail) {
        if (detail == null || detail.unreadable() == RuleDetails.Unreadable.RULE_NOT_READ) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sources", detail.sources());
        out.put("destinations", detail.destinations());
        out.put("services", detail.services());
        return json(out);
    }

    private static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("ACCESS_PATH_RESULT_NOT_WRITABLE");
        }
    }
}
