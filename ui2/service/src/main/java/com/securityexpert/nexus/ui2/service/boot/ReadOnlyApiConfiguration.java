package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.apache.catalina.Valve;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.AbstractProtocol;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.service.apiaccount.ReadOnlyApiFilter;
import com.securityexpert.nexus.ui2.service.apiaccount.ReadOnlyApiRecorder;
import com.securityexpert.nexus.ui2.service.apiaccount.ReadOnlyApiSettings;
import com.securityexpert.nexus.ui2.service.apiaccount.SentAddressValve;

/**
 * The read-only API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md, lane 3). {@code ui2.read-api.port} is 0 until lane 5
 * gives it a number: no connector is opened and no key is read. The limits are product configuration, not account settings.
 */
@Configuration
public class ReadOnlyApiConfiguration {

    private static final int INTERNAL_PORT = 8086;

    @Bean
    ReadOnlyApiSettings readOnlyApiSettings(@Value("${ui2.read-api.port:0}") int port,
            @Value("${server.port:8080}") int mainPort,
            @Value("${ui2.read-api.threads:16}") int threads,
            @Value("${ui2.read-api.key-checks:2}") int keyChecks,
            @Value("${ui2.read-api.key-check-wait-millis:2000}") long keyCheckWaitMillis,
            @Value("${ui2.read-api.answers:8}") int answers,
            @Value("${ui2.read-api.answer-wait-millis:5000}") long answerWaitMillis,
            @Value("${ui2.read-api.policy-reads:1}") int policyReads,
            @Value("${ui2.read-api.policy-wait-millis:5000}") long policyWaitMillis,
            @Value("${ui2.read-api.max-answer-bytes:33554432}") int maxAnswerBytes,
            @Value("${ui2.read-api.table-limit:5000}") int tableLimit,
            @Value("${ui2.read-api.refusals-per-address:60}") int refusalsPerAddress,
            @Value("${ui2.read-api.refusals-total:600}") int refusalsTotal,
            @Value("${ui2.read-api.proxy-networks:}") List<String> proxyNetworks) {
        if (port != 0 && (port == mainPort || port == INTERNAL_PORT)) {
            throw new IllegalArgumentException("ui2.read-api.port must be a port of its own");
        }
        List<String> named = proxyNetworks.stream().map(String::strip).filter(one -> !one.isEmpty()).toList();
        return new ReadOnlyApiSettings(port, threads, keyChecks, Duration.ofMillis(keyCheckWaitMillis), answers,
                Duration.ofMillis(answerWaitMillis), policyReads, Duration.ofMillis(policyWaitMillis), maxAnswerBytes, tableLimit,
                refusalsPerAddress, refusalsTotal, named.isEmpty() ? ReadOnlyApiSettings.CLUSTER_NETWORKS : named);
    }

    /**
     * Own threads and a bounded number of connections, so that neither a flood nor slow callers take anything from port 8080. An
     * encoded slash and TRACE are passed on: the filter refuses them and its refusal is recorded.
     */
    @Bean
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> readOnlyApiConnector(ReadOnlyApiSettings settings) {
        return factory -> {
            if (settings.port() == 0) return;
            Connector connector = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
            connector.setPort(settings.port());
            connector.setEncodedSolidusHandling("passthrough");
            connector.setAllowTrace(true);
            connector.setXpoweredBy(false);
            if (connector.getProtocolHandler() instanceof AbstractProtocol<?> protocol) {
                protocol.setMaxThreads(settings.threads());
                protocol.setMinSpareThreads(Math.min(2, settings.threads()));
                protocol.setMaxConnections(settings.threads() * 8);
                protocol.setAcceptCount(settings.threads() * 4);
                protocol.setConnectionTimeout(10_000);
                protocol.setKeepAliveTimeout(15_000);
            }
            factory.addAdditionalConnectors(connector);
            // First, whatever other valves Spring Boot adds before or after this.
            List<Valve> valves = new ArrayList<>(factory.getEngineValves());
            valves.add(0, new SentAddressValve(settings.port()));
            factory.setEngineValves(valves);
        };
    }

    @Bean
    ReadOnlyApiRecorder readOnlyApiRecorder(ApiAccessRepository repository, ReadOnlyApiSettings settings) {
        return new ReadOnlyApiRecorder(repository, settings, Clock.systemUTC());
    }

    @Bean
    ReadOnlyApiFilter readOnlyApiFilter(ReadOnlyApiSettings settings, ApiAccessRepository repository,
            ReadOnlyApiRecorder recorder) {
        return new ReadOnlyApiFilter(settings, repository, recorder, Clock.systemUTC());
    }
}
