package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Duration;
import java.util.List;

/**
 * Product configuration of the read-only API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md section 5, "for all accounts
 * together"). These limits protect people's screens and no account setting can lift them.
 *
 * @param port               0: there is no API port and no key is ever read
 * @param threads            own threads of the connector, so the API cannot take one of port 8080
 * @param keyChecks          key checks at the same time; one more waits up to {@code keyCheckWait}
 * @param answers            answers held in memory at the same time; one more waits up to {@code answerWait}
 * @param policyReads        policy reads at the same time, before {@code PolicyBulkhead}
 * @param maxAnswerBytes     a larger answer is refused
 * @param tableLimit         most rows of one table of a generic device
 * @param refusalsPerAddress refusals of one address recorded one by one in a minute; the rest share one row
 * @param refusalsTotal      the same for all addresses together
 * @param proxyNetworks      networks of the cluster and of further proxies: never the address of a caller
 */
public record ReadOnlyApiSettings(int port, int threads, int keyChecks, Duration keyCheckWait, int answers, Duration answerWait,
        int policyReads, Duration policyWait, int maxAnswerBytes, int tableLimit, int refusalsPerAddress, int refusalsTotal,
        List<String> proxyNetworks) {

    /** The pod and the service network of the cluster: what counts as a proxy when {@code ui2.read-api.proxy-networks} is empty. */
    public static final List<String> CLUSTER_NETWORKS = List.of("10.42.0.0/16", "10.43.0.0/16");

    public ReadOnlyApiSettings {
        proxyNetworks = List.copyOf(proxyNetworks);
        if (port < 0 || port > 65_535) throw new IllegalArgumentException("ui2.read-api.port is no port");
        if (threads < 1 || keyChecks < 1 || answers < 1 || policyReads < 1 || maxAnswerBytes < 1 || tableLimit < 1
                || refusalsPerAddress < 1 || refusalsTotal < 1) {
            throw new IllegalArgumentException("a limit of ui2.read-api must be at least 1");
        }
        for (String network : proxyNetworks) {
            if (AllowedNetwork.read(network) == null) {
                throw new IllegalArgumentException("ui2.read-api.proxy-networks holds a text that is no network");
            }
        }
    }

    /** The starting values of the contract. */
    public static ReadOnlyApiSettings startingValues(int port) {
        return new ReadOnlyApiSettings(port, 16, 2, Duration.ofSeconds(2), 8, Duration.ofSeconds(5), 1, Duration.ofSeconds(5),
                32 * 1024 * 1024, 5_000, 60, 600, CLUSTER_NETWORKS);
    }
}
