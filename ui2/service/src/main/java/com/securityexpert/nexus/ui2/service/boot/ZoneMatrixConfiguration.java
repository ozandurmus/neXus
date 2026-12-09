package com.securityexpert.nexus.ui2.service.boot;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.JooqZoneMatrixRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.JooqZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.JooqZoneMatrixSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixSettingsRepository;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRequestSizeFilter;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.policy.HaPolicyPairService;
import com.securityexpert.nexus.ui2.service.policy.HaPolicyPairing;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixSettingsService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Zone matrix wiring (docs/design/ZONE_MATRIX_CONTRACT.md, FROZEN 2026-11-13): steps 1-3, step 4b-1's durable runs
 * (run repository, the run service on its own bounded pool, shut down with the context, and startup recovery), and
 * step 4b-2a's post-publish and completed-collection triggers.
 */
@Configuration
public class ZoneMatrixConfiguration {
    private static final Logger LOG = LoggerFactory.getLogger(ZoneMatrixConfiguration.class);
    /** The Spring Security filter chain is registered at order -100 (NexusSecurityFilterChainConfiguration); one after it. */
    private static final int AFTER_SECURITY_FILTER_CHAIN = -99;

    @Bean
    public ZoneMatrixRepository zoneMatrixRepository(TransactionBoundary transactionBoundary) {
        return new JooqZoneMatrixRepository(transactionBoundary);
    }

    @Bean
    public ZoneMatrixService zoneMatrixService(
            ZoneMatrixRepository repository,
            RbacEvaluator rbac,
            ObjectProvider<PolicyQueryService> policies,
            ObjectProvider<DeviceRepository> devices,
            ObjectProvider<TopologyNamePseudonymizer> nameMasker,
            ObjectProvider<SubnetPreservingIpMasker> ipMasker,
            ObjectProvider<ZoneMatrixRunService> runService) {
        ZoneMatrixRunService runs = runService.getIfAvailable();
        Consumer<String> onPublished = runs == null ? null : runs::submitPublishedVersion;
        return new ZoneMatrixService(
                repository,
                principals(rbac),
                new ObjectMapper(),
                Clock.systemUTC(),
                policies.getIfAvailable(),
                devices.getIfAvailable(),
                nameMasker.getIfAvailable(() -> new TopologyNamePseudonymizer(new byte[32])),
                ipMasker.getIfAvailable(() -> new SubnetPreservingIpMasker(new byte[32])),
                onPublished);
    }

    @Bean
    public ZoneMatrixRunRepository zoneMatrixRunRepository(TransactionBoundary transactionBoundary) {
        return new JooqZoneMatrixRunRepository(transactionBoundary);
    }

    @Bean
    public ZoneMatrixSettingsRepository zoneMatrixSettingsRepository(TransactionBoundary transactionBoundary) {
        return new JooqZoneMatrixSettingsRepository(transactionBoundary);
    }

    /** The snapshot staleness threshold as an operator setting (contract 5.9, 6.2 item 9, Amendment 2026-11-23): none stored is the interim 24 h. */
    @Bean
    public ZoneMatrixSettingsService zoneMatrixSettingsService(ZoneMatrixSettingsRepository settings) {
        return new ZoneMatrixSettingsService(settings, Clock.systemUTC());
    }

    /** The own bounded pool lives inside the service; {@code close} shuts it down in order when the context stops. */
    @Bean(destroyMethod = "close")
    public ZoneMatrixRunService zoneMatrixRunService(
            ZoneMatrixRunRepository runs,
            ZoneMatrixRepository versions,
            ObjectProvider<PolicyQueryService> policies,
            ZoneMatrixSettingsService settings,
            @Value("${ui2.zone-matrix.run-time-limit-seconds:30}") long timeLimitSeconds,
            @Value("${ui2.zone-matrix.run-heap-ceiling-mb:512}") long heapCeilingMb) {
        if (heapCeilingMb < 1L) {
            throw new IllegalArgumentException("ui2.zone-matrix.run-heap-ceiling-mb must be at least 1");
        }
        ZoneMatrixRunService service = new ZoneMatrixRunService(runs, versions,
                ZoneMatrixRunService.catalogOf(policies.getIfAvailable()),
                new ObjectMapper(), Clock.systemUTC(), Duration.ofSeconds(timeLimitSeconds),
                Math.multiplyExact(heapCeilingMb, 1024L * 1024L), settings::threshold);
        // Amendment 2026-12-09: the days a finding resolved by a version change stays listed (default 7) is an operator setting.
        service.setResolvedWindowDays(settings::resolvedWindowDays);
        return service;
    }

    /**
     * Amendment 2026-11-30, A.1 Q2: the stored HA policy pairing outcomes decide whether a pair of ASA / FortiGate
     * members counts once in the headline. Wired after both beans exist; without the pairing service every member counts.
     */
    @Bean
    public SmartInitializingSingleton zoneMatrixHaPairingWiring(
            ZoneMatrixRunService runs, ObjectProvider<HaPolicyPairService> haPairs) {
        return () -> runs.setHaPairResults(new RecentHaPairResults(haPairs));
    }

    /**
     * The HA policy pairing outcomes, re-read at most once per {@value #TTL_SECONDS} seconds: the comparison hashes every
     * member policy, and a summary read must not repeat it per request. A failed read is not kept.
     */
    private static final class RecentHaPairResults implements Supplier<List<HaPolicyPairing.Result>> {
        static final long TTL_SECONDS = 30;
        private record Cached(Instant at, List<HaPolicyPairing.Result> results) {}
        private final ObjectProvider<HaPolicyPairService> source;
        private volatile Cached cached;

        RecentHaPairResults(ObjectProvider<HaPolicyPairService> source) { this.source = source; }

        @Override public List<HaPolicyPairing.Result> get() {
            HaPolicyPairService service = source.getIfAvailable();
            if (service == null) return null;
            Instant now = Instant.now();
            Cached last = cached;
            if (last != null && now.isBefore(last.at().plusSeconds(TTL_SECONDS))) return last.results();
            List<HaPolicyPairing.Result> fresh = List.copyOf(service.evaluatePairs());
            cached = new Cached(now, fresh);
            return fresh;
        }
    }

    /** Section 5.1: a run left RUNNING by a pod kill is set FAILED at startup; only the count is logged. */
    @Bean
    public ApplicationListener<ApplicationReadyEvent> zoneMatrixRunStartupRecovery(ZoneMatrixRunService runs) {
        return event -> {
            try {
                runs.recoverInterrupted();
            } catch (RuntimeException e) {
                LOG.warn("zone_matrix_runs_startup_recovery_failed error_class={}", e.getClass().getSimpleName());
            }
        };
    }

    /**
     * Completed-collection trigger (section 5.1, ZM-8): polls stored {@code policy_snapshot} metadata and submits runs
     * only when scheduling and the zone-matrix collection trigger are both enabled.
     */
    @Bean
    public CollectionPollTrigger zoneMatrixCollectionPollTrigger(
            ZoneMatrixRunService runs,
            @Value("${ui2.scheduling.enabled:false}") boolean schedulingEnabled,
            @Value("${ui2.zone-matrix.collection-trigger-enabled:true}") boolean collectionTriggerEnabled) {
        return new CollectionPollTrigger(runs, schedulingEnabled && collectionTriggerEnabled);
    }

    public static final class CollectionPollTrigger {
        private final ZoneMatrixRunService runs;
        private final boolean enabled;

        CollectionPollTrigger(ZoneMatrixRunService runs, boolean enabled) {
            this.runs = runs;
            this.enabled = enabled;
        }

        public boolean isEnabled() {
            return enabled;
        }

        @Scheduled(
                fixedDelayString = "${ui2.zone-matrix.collection-poll-ms:60000}",
                initialDelayString = "${ui2.zone-matrix.collection-poll-initial-ms:30000}")
        public void pollCompletedCollections() {
            if (!enabled) return;
            try {
                runs.submitCompletedCollections();
            } catch (RuntimeException e) {
                LOG.warn("zone_matrix_collection_poll_failed error_class={}", e.getClass().getSimpleName());
            }
        }
    }

    /**
     * Section 3.1 / ZM-40: the byte limit on every zone matrix body, applied before Jackson reads it. Ordered just after
     * the security chain, so a caller without a session or the right still gets 401/403 and learns nothing from a 413.
     */
    @Bean
    public FilterRegistrationBean<ZoneMatrixRequestSizeFilter> zoneMatrixRequestSizeFilter() {
        var registration = new FilterRegistrationBean<>(new ZoneMatrixRequestSizeFilter());
        registration.addUrlPatterns(ZoneMatrixRequestSizeFilter.URL_PATTERN);
        registration.setOrder(AFTER_SECURITY_FILTER_CHAIN);
        return registration;
    }

    /** compliance_admin through a real binding (the root identity never counts as holding it); root by its authority. */
    static ZoneMatrixService.Principals principals(RbacEvaluator rbac) {
        return new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) {
                var decision = rbac.evaluate(actor, Optional.of(RoleToken.COMPLIANCE_ADMIN), Instant.now());
                return decision.outcome().proceeds() && !RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
            }
            @Override public boolean isRoot(String actor) {
                var decision = rbac.evaluate(actor, Optional.empty(), Instant.now());
                return RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
            }
        };
    }
}
