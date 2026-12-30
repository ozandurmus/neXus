package com.securityexpert.nexus.ui2.service.boot;

import java.util.List;
import java.util.Optional;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSettingsStore;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleTrafficService;
import com.securityexpert.nexus.ui2.service.policy.PolicySplunkLogService;
import com.securityexpert.nexus.ui2.service.policy.RuleTrafficStart;
import com.securityexpert.nexus.ui2.service.splunk.SplunkClient;
import com.securityexpert.nexus.ui2.service.splunk.SplunkConnection;
import com.securityexpert.nexus.ui2.service.splunk.SplunkConnectionService;
import com.securityexpert.nexus.ui2.service.splunk.SplunkLogins;
import com.securityexpert.nexus.ui2.service.splunk.SplunkRunSlots;
import com.securityexpert.nexus.ui2.service.splunk.SplunkSearchService;

/** Wiring of the Splunk connection (PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY): only the service asks Splunk. */
@Configuration
public class SplunkConfiguration {

    @Bean
    public SplunkSettingsStore splunkSettingsStore(TransactionBoundary transactionBoundary) {
        return new JooqSplunkSettingsStore(transactionBoundary);
    }

    @Bean
    public SplunkConnectionLog splunkConnectionLog(TransactionBoundary transactionBoundary) {
        return new JooqSplunkConnectionLog(transactionBoundary);
    }

    @Bean
    public SplunkConnection.Certificates splunkCertificates(TransactionBoundary transactionBoundary) {
        var trust = new HttpsCertificateTrustRepository(transactionBoundary);
        return new SplunkConnection.Certificates() {
            @Override
            public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
                return trust.entriesBeside(host, port);
            }

            @Override
            public HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                    HttpsCertificateTrustRepository.Certificate certificate, String actor) {
                return trust.observeBeside(host, port, certificate, actor);
            }

            @Override
            public boolean accept(String host, int port, String pendingId, String actor) {
                return trust.acceptBeside(host, port, pendingId, actor);
            }
        };
    }

    @Bean
    public SplunkLogins splunkLogins(CredentialStorePort credentials, CredentialRepository records,
            CredentialStoreCipher cipher) {
        return new SplunkLogins(credentials, records, cipher);
    }

    @Bean
    public SplunkConnection splunkConnection(SplunkSettingsStore settings, SplunkConnectionLog log,
            SplunkConnection.Certificates certificates, SplunkLogins logins) {
        return new SplunkConnection(settings, log, certificates, logins, new SplunkClient());
    }

    @Bean
    public SplunkConnectionService splunkConnectionService(SplunkSettingsStore settings, SplunkConnectionLog log,
            SplunkConnection.Certificates certificates, SplunkLogins logins, SplunkConnection connection) {
        return new SplunkConnectionService(settings, log, certificates, logins, connection);
    }

    /** One per person and two in all, for the free search and the question for one rule together. */
    @Bean
    public SplunkRunSlots splunkRunSlots() {
        return new SplunkRunSlots();
    }

    @Bean(destroyMethod = "close")
    public SplunkSearchService splunkSearchService(SplunkConnection connection, TransactionBoundary transactionBoundary,
            SplunkRunSlots slots) {
        return new SplunkSearchService(connection, new JooqSplunkSearchLog(transactionBoundary), slots);
    }

    @Bean(destroyMethod = "close")
    public PolicySplunkLogService policySplunkLogService(SplunkConnection connection,
            TransactionBoundary transactionBoundary, SplunkRunSlots slots, ObjectProvider<RuleTrafficStart> starts) {
        return new PolicySplunkLogService(connection, new JooqSplunkSearchLog(transactionBoundary), slots,
                lastInstall(starts));
    }

    @Bean(destroyMethod = "close")
    public PolicyRuleTrafficService policyRuleTrafficService(SplunkConnection connection,
            TransactionBoundary transactionBoundary, SplunkRunSlots slots, ObjectProvider<RuleTrafficStart> starts) {
        return new PolicyRuleTrafficService(connection, new JooqSplunkSearchLog(transactionBoundary), slots,
                lastInstall(starts));
    }

    /** With no {@link RuleTrafficStart} bean the last install is unknown and the person enters the start. */
    private static RuleTrafficStart lastInstall(ObjectProvider<RuleTrafficStart> starts) {
        return policyId -> {
            RuleTrafficStart start = starts.getIfAvailable();
            return start == null ? Optional.empty() : start.lastInstall(policyId);
        };
    }
}
