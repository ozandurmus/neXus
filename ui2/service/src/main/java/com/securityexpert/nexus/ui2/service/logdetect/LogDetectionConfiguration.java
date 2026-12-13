package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogRetentionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogReviewSampleRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogRetentionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;
import com.securityexpert.nexus.ui2.service.privacy.HmacKeyProvider;
import com.securityexpert.nexus.ui2.service.systemlog.SystemLogReadService;

/**
 * Wires the log detection engine, phases P1 and P2 (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 8.1 option (a)): the
 * log-analysis job runs in ui2-service, bounded per pass, and does nothing while {@code log_detection_settings.enabled}
 * is false (the default). Phase P2 (layer B) is wired beside it and does nothing unless {@code p2_enabled} is also true
 * (default false) and a catalog version is FROZEN. The read side is always wired so a switched-off engine answers with
 * its state.
 */
@Configuration(proxyBeanMethods = false)
public class LogDetectionConfiguration {
    /** Chunks one pass may index (design 8.1: bounded concurrency and a per-window time budget are mandatory). */
    static final int PASS_MAX_CHUNKS = 40;
    static final Duration PASS_BUDGET = Duration.ofMinutes(2);

    @Bean
    public LogDetectionRepository logDetectionRepository(TransactionBoundary transactions) {
        return new JooqLogDetectionRepository(transactions);
    }

    @Bean
    public HardwareMarkers hardwareMarkers(HmacKeyProvider keys) {
        return new HardwareMarkers(new LogKeyToken(keys.getSecretKey()));
    }

    @Bean
    public LogTemplateRepository logTemplateRepository(TransactionBoundary transactions) {
        return new JooqLogTemplateRepository(transactions);
    }

    @Bean
    public LogTemplateNormaliser logTemplateNormaliser() {
        return new LogTemplateNormaliser();
    }

    @Bean
    public LogDetectionP2Service logDetectionP2Service(LogDetectionRepository findings, LogTemplateRepository templates,
            SystemLogReadService reader, HardwareMarkers markers, LogTemplateNormaliser normaliser, HmacKeyProvider keys) {
        return new LogDetectionP2Service(findings, templates, reader, markers, normaliser, new LogTemplateIds(keys.getSecretKey()),
                new LogKeyToken(keys.getSecretKey()));
    }

    @Bean
    public LogCatalogService logCatalogService(LogTemplateRepository templates, SystemLogReadService reader,
            HardwareMarkers markers, LogTemplateNormaliser normaliser, HmacKeyProvider keys) {
        return new LogCatalogService(templates, reader, markers, normaliser, new LogTemplateIds(keys.getSecretKey()),
                new LogKeyToken(keys.getSecretKey()));
    }

    /** The catalog admin; the offline build runs on one daemon thread, one build at a time. */
    @Bean
    public LogCatalogAdmin logCatalogAdmin(LogCatalogService catalogs, LogTemplateRepository templates,
            LogSuppressionRepository suppressions) {
        java.util.concurrent.ExecutorService executor = java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "log-catalog-build");
            t.setDaemon(true);
            return t;
        });
        return new LogCatalogAdmin(catalogs, templates, suppressions, executor, Clock.systemUTC());
    }

    @Bean
    public LogDetectionService logDetectionService(LogDetectionRepository repository, SystemLogReadService reader,
            HardwareMarkers markers) {
        return new LogDetectionService(repository, reader, markers);
    }

    @Bean
    public LogFindingReadService logFindingReadService(LogDetectionRepository repository, DeviceReadRepository devices,
            LogSuppressionRepository suppressions, LogTemplateRepository templates) {
        return new LogFindingReadService(repository, Clock.systemUTC(), new LogFindingPeer(new LogFindingPeer.Port() {
            @Override
            public java.util.Optional<LogFindingPeer.Cluster> clusterOf(String deviceId) {
                var self = devices.findSummary(deviceId);
                if (self.isEmpty() || self.get().clusterMemberRef().isEmpty() || self.get().clusterMemberRef().get().isBlank()) {
                    return java.util.Optional.empty();
                }
                String ref = self.get().clusterMemberRef().get();
                var others = devices.findMembersByClusterRef(ref).stream().filter(d -> !d.deviceId().equals(deviceId))
                        .map(d -> new LogFindingPeer.Member(d.deviceId(), d.observedHostname().orElse(null))).toList();
                return java.util.Optional.of(new LogFindingPeer.Cluster(ref, others));
            }

            @Override
            public LogDetectionRepository.PeerDay markerDay(String peerDeviceId, String sourceKey, String markerId,
                    java.time.LocalDate day) {
                return repository.peerDayCount(peerDeviceId, sourceKey, markerId, day);
            }

            @Override
            public LogDetectionRepository.PeerDay templateDay(String peerDeviceId, String sourceKey, String templateId,
                    String catalogVersion, java.time.LocalDate day) {
                return repository.peerTemplateDayCount(peerDeviceId, sourceKey, templateId, catalogVersion, day);
            }
        }), suppressions).withTemplates(templates);
    }

    /** The fleet rare-events read side (design section 9); device names come from the device read port. */
    @Bean
    public LogRareTemplateReadService logRareTemplateReadService(LogDetectionRepository detection, LogTemplateRepository templates,
            DeviceReadRepository devices) {
        return new LogRareTemplateReadService(detection, templates, ids -> {
            Map<String, String> names = new HashMap<>();
            Set<String> wanted = new HashSet<>(ids);
            for (var identity : devices.listNameIdentities()) {
                if (wanted.contains(identity.deviceId()) && identity.hostname().isPresent()) names.put(identity.deviceId(), identity.hostname().get());
            }
            return names;
        }, Clock.systemUTC());
    }

    /** The fleet log findings read side (design sections 3.4 and 9); names and vendor/model facts come from the device read port. */
    @Bean
    public LogFleetFindingReadService logFleetFindingReadService(LogDetectionRepository detection, LogTemplateRepository templates,
            DeviceReadRepository devices) {
        return new LogFleetFindingReadService(detection, templates, ids -> {
            Map<String, String> names = new HashMap<>();
            Set<String> wanted = new HashSet<>(ids);
            for (var identity : devices.listNameIdentities()) {
                if (wanted.contains(identity.deviceId()) && identity.hostname().isPresent()) names.put(identity.deviceId(), identity.hostname().get());
            }
            return names;
        }, ids -> {
            Map<String, LogFleetFindingReadService.DeviceFact> facts = new HashMap<>();
            Set<String> wanted = new HashSet<>(ids);
            for (var d : devices.listAll()) {
                if (wanted.contains(d.deviceId())) facts.put(d.deviceId(), new LogFleetFindingReadService.DeviceFact(d.vendorHint(),
                        d.observedModel().orElse(null)));
            }
            return facts;
        }, Clock.systemUTC());
    }

    /**
     * The backtest replay of layer B: a dry run over stored evidence, compared with the stored findings; stores nothing. The layer C
     * card count takes the card thresholds and suppressions from the finding read side, so it counts what that read would.
     */
    @Bean
    public LogBacktestService logBacktestService(LogDetectionRepository findings, LogTemplateRepository templates,
            LogDetectionP2Service p2, LogFindingReadService reader) {
        return new LogBacktestService(findings, templates, p2, Clock.systemUTC(), reader::cardThresholds, reader::withCardSuppressions);
    }

    /** The pipeline status read (how far the indexer is, what it could not read); counts only. */
    @Bean
    public LogPipelineStatusService logPipelineStatusService(LogDetectionRepository repository) {
        return new LogPipelineStatusService(repository, Clock.systemUTC());
    }

    @Bean
    public LogSuppressionRepository logSuppressionRepository(TransactionBoundary transactions) {
        return new JooqLogSuppressionRepository(transactions);
    }

    @Bean
    public LogSuppressionService logSuppressionService(LogSuppressionRepository suppressions) {
        return new LogSuppressionService(suppressions, Clock.systemUTC());
    }

    /** The review sample of the shadow period (design section 6.2 items 5 and 6): the draw, the labels and the precision proxy. */
    @Bean
    public LogReviewSampleRepository logReviewSampleRepository(TransactionBoundary transactions) {
        return new JooqLogReviewSampleRepository(transactions);
    }

    @Bean
    public ReviewSampleService reviewSampleService(LogReviewSampleRepository samples, LogDetectionRepository findings) {
        return new ReviewSampleService(samples, findings, Clock.systemUTC());
    }

    @Bean
    public LogDetectionRunner logDetectionRunner(LogDetectionService service, LogDetectionP2Service p2,
            @Value("${ui2.scheduling.enabled:false}") boolean schedulingEnabled) {
        return new LogDetectionRunner(service, p2, schedulingEnabled);
    }

    @Bean
    public LogRetentionRepository logRetentionRepository(TransactionBoundary transactions) {
        return new JooqLogRetentionRepository(transactions);
    }

    @Bean
    public LogRetentionService logRetentionService(LogRetentionRepository store, LogDetectionRepository repository) {
        return new LogRetentionService(store, repository, Clock.systemUTC());
    }

    @Bean
    public LogRetentionRunner logRetentionRunner(LogRetentionService service,
            @Value("${ui2.scheduling.enabled:false}") boolean schedulingEnabled) {
        return new LogRetentionRunner(service, schedulingEnabled);
    }

    /**
     * The daily retention pass (design section 8.5), behind the same P1 switch as the detection pass: once a day at 03:40
     * device-local (Europe/Istanbul), outside the detection windows of the collection schedule, bounded batches of one
     * transaction each. With scheduling off or the P1 switch off it does nothing.
     */
    public static final class LogRetentionRunner {
        static final Duration PASS_BUDGET = Duration.ofMinutes(20);
        private final LogRetentionService service;
        private final boolean schedulingEnabled;

        LogRetentionRunner(LogRetentionService service, boolean schedulingEnabled) {
            this.service = service;
            this.schedulingEnabled = schedulingEnabled;
        }

        @Scheduled(cron = "0 40 3 * * *", zone = "Europe/Istanbul")
        public void tick() {
            if (!schedulingEnabled) return;
            try {
                service.runOnce(PASS_BUDGET);
            } catch (RuntimeException e) {
                System.getLogger(LogRetentionRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "log retention pass failed cause={0}", e.getClass().getSimpleName());
            }
        }
    }

    /**
     * One bounded pass every five minutes when scheduling is on: P1, then P2. Each pass checks its own switch; the P2
     * pass runs only when both switches are on, so with P2 off (the default) this tick is exactly the P1 tick.
     */
    public static final class LogDetectionRunner {
        private final LogDetectionService service;
        private final LogDetectionP2Service p2;
        private final boolean schedulingEnabled;

        LogDetectionRunner(LogDetectionService service, LogDetectionP2Service p2, boolean schedulingEnabled) {
            this.service = service;
            this.p2 = p2;
            this.schedulingEnabled = schedulingEnabled;
        }

        @Scheduled(initialDelayString = "PT3M", fixedDelayString = "PT5M")
        public void tick() {
            if (!schedulingEnabled) return;
            try {
                service.runOnce(PASS_MAX_CHUNKS, PASS_BUDGET);
            } catch (RuntimeException e) {
                System.getLogger(LogDetectionRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "log detection pass failed cause={0}", e.getClass().getSimpleName());
            }
            try {
                p2.runOnce(PASS_MAX_CHUNKS, PASS_BUDGET);
            } catch (RuntimeException e) {
                System.getLogger(LogDetectionRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "log detection P2 pass failed cause={0}", e.getClass().getSimpleName());
            }
        }
    }
}
