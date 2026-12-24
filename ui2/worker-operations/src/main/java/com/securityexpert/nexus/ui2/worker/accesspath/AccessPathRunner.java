package com.securityexpert.nexus.ui2.worker.accesspath;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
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
 * The background job of the access path report in the general ui2-worker: one run at a time across all workers, one request at
 * a time within it. Progress is the answered pairs, a cancel is read before every pair, and a run a stopped worker left is taken
 * up again with its answered pairs kept. It takes no report permit and no endpoint lock, and contacts no network device.
 */
public final class AccessPathRunner implements AutoCloseable {

    static final Duration LEASE = Duration.ofMinutes(10);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AccessPathStore store;
    private final Function<AccessPathStore.Settings, AccessPathEngine> engines;
    private final Supplier<SourceTypes> types;
    private final Clock clock;
    private volatile boolean stopping;
    private ScheduledExecutorService executor;

    AccessPathRunner(AccessPathStore store, Function<AccessPathStore.Settings, AccessPathEngine> engines,
            Supplier<SourceTypes> types, Clock clock) {
        this.store = store;
        this.engines = engines;
        this.types = types;
        this.clock = clock;
    }

    /** The production runner: Tufin on the pinned certificate of the configured endpoint, the credential by reference. */
    public static AccessPathRunner tufin(AccessPathStore store, HttpsCertificateTrustRepository trust,
            PanCredentialResolver credentials, Supplier<SourceTypes> types) {
        Function<AccessPathStore.Settings, TufinPathClient> clients = pinnedClients(trust, credentials);
        return new AccessPathRunner(store, clients::apply, types, Clock.systemUTC());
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

    private void ask(AccessPathStore.Claim claim, AccessPathEngine engine, SourceTypes objectTypes) {
        for (AccessPathStore.PendingPair pair : store.pendingPairs(claim.runId())) {
            if (stopping) {
                store.release(claim);
                return;
            }
            if (!store.proceed(claim, LEASE)) {
                // Cancelled, or taken over by another worker (then this write matches nothing).
                store.finish(claim, "CANCELLED", null);
                return;
            }
            try {
                var answer = engine.path(pair.sourceIp(), pair.destinationIp(), pair.service());
                var details = engine.details(answer);
                var evaluation = AccessPathEvaluator.evaluate(answer, objectTypes, details, pair.service());
                if (!store.savePair(claim, answered(pair, evaluation))) return;
            } catch (AccessPathEngine.Failure failure) {
                if (!store.savePair(claim, failed(pair, failure.code()))) return;
                if (failure.stopsRun()) {
                    store.finish(claim, "FAILED", failure.code());
                    return;
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                store.release(claim);
                return;
            } catch (RuntimeException unexpected) {
                if (!store.savePair(claim, failed(pair, "EVALUATION_FAILED"))) return;
            }
        }
        store.finish(claim, "DONE", null);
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
