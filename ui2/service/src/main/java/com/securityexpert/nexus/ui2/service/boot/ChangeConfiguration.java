package com.securityexpert.nexus.ui2.service.boot;

import java.nio.file.Path;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.JooqProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.platform.SecretFile;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeWriteService;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService;
import com.securityexpert.nexus.ui2.service.change.RuleListService;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.ProtectedSitesService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;

/** Wiring of the change module's rule list resolver and job records; it holds no transport and no credential. */
@Configuration
public class ChangeConfiguration {

    @Bean
    public RuleListService ruleListService(TransactionBoundary transactionBoundary,
            ObjectProvider<TopologyNamePseudonymizer> names, ObjectProvider<DeviceRepository> devices) {
        return new RuleListService(new PolicyRuleIndexRepository(transactionBoundary), delivery(transactionBoundary),
                names.getIfAvailable(), hostnames(devices));
    }

    /** The stored policy of a job's check is the one the policy screens read; without that service no policy is readable. */
    @Bean
    public RuleChangeJobService ruleChangeJobService(TransactionBoundary transactionBoundary,
            ObjectProvider<PolicyQueryService> policies, ObjectProvider<TopologyNamePseudonymizer> names,
            ObjectProvider<DeviceRepository> devices, ObjectProvider<ProtectedSitesService> sites) {
        return RuleChangeJobService.withProtectedSites(new RuleChangeJobRepository(transactionBoundary),
                new PolicyRuleIndexRepository(transactionBoundary), delivery(transactionBoundary), id -> {
                    var query = policies.getIfAvailable();
                    return query == null ? Optional.empty() : query.find(id);
                }, names.getIfAvailable(), hostnames(devices),
                () -> sites.getObject().networksForRuleChanges(),
                new JooqProtectedSiteSettingsRepository(transactionBoundary));
    }

    /** The job made from a narrowing's or a merge's preview; the Policy screens reach it through the platform interface. */
    @Bean
    public RuleChangeWriteService ruleChangeWriteService(TransactionBoundary transactionBoundary,
            ObjectProvider<ProtectedSitesService> sites) {
        return RuleChangeWriteService.withProtectedSites(new RuleChangeJobRepository(transactionBoundary),
                new RuleChangeSettingsRepository(transactionBoundary), delivery(transactionBoundary), Clock.systemUTC(),
                () -> sites.getObject().networksForRuleChanges(),
                new JooqProtectedSiteSettingsRepository(transactionBoundary));
    }

    /** Without the artefact store key the rule copies cannot be read; everything else works. */
    @Bean
    public RuleChangeRunService ruleChangeRunService(TransactionBoundary transactionBoundary,
            RuleChangeJobService jobs, PolicyInstallMonitoringService installs,
            ObjectProvider<TopologyNamePseudonymizer> names) {
        String keyFile = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_KEY_FILE", "");
        RuleChangeCopyStore copies = keyFile.isBlank() ? null : new RuleChangeCopyStore(transactionBoundary,
                ArtefactStoreCipher.fromBase64Key(SecretFile.readRequired(Path.of(keyFile), "artefact_store_key")));
        return new RuleChangeRunService(jobs, new RuleChangeJobRepository(transactionBoundary),
                new RuleChangeRunRepository(transactionBoundary), new RuleChangeSettingsRepository(transactionBoundary),
                copies, installs::rowsForPackages, names.getIfAvailable(),
                new JobWindowPolicy(Clock.systemUTC(), 360), RuleChangeLock.fromEnvironment());
    }

    /** The hostnames the Policy page names a policy source with; null without a device directory. */
    private static Supplier<Map<String, String>> hostnames(ObjectProvider<DeviceRepository> devices) {
        return () -> {
            var repository = devices.getIfAvailable();
            if (repository == null) return null;
            var names = new HashMap<String, String>();
            repository.listNameIdentities()
                    .forEach(d -> d.hostname().ifPresent(h -> names.put(d.deviceId(), h)));
            return names;
        };
    }

    private static Supplier<Map<String, String>> delivery(TransactionBoundary transactionBoundary) {
        var snapshots = new PolicySnapshotRepository(transactionBoundary);
        return () -> {
            var statuses = new HashMap<String, String>();
            snapshots.delivery().forEach((id, delivery) -> statuses.put(id, delivery.status()));
            return statuses;
        };
    }
}
