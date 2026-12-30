package com.securityexpert.nexus.ui2.persistence.identity;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * What the read-only API port reads and records (V504, READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md sections 2 to 7): the key
 * check, one usage row per request, the first use of a key from an address, and what the notifications are derived from. No
 * method takes a key; the digest leaves the database only for the comparison.
 */
public interface ApiAccessRepository {

    /** The product switch and, when the key id exists, what one request needs of its key and account. */
    record Check(boolean accessOn, Optional<Holder> holder) {
    }

    /**
     * {@code expired} by the clock of the database; {@code addressAllowed} is false for an unreadable address.
     * {@code allowedFeatures}: the stored words; none means the account may read nothing.
     */
    record Holder(String keyId, String digest, boolean revoked, boolean expired, String accountId, boolean accountOn,
            boolean addressAllowed, boolean realNames, List<String> allowedFeatures, int requestsPerMinute, int deviceListsPerMinute,
            int parallelRequests) {
        public Holder {
            allowedFeatures = List.copyOf(allowedFeatures);
        }

        @Override
        public String toString() {
            return "Holder[redacted]";
        }
    }

    /**
     * One row of {@code api_account_usage}. Null where it is not known or does not apply: account and key of an unknown key,
     * an unreadable address, a route that is not on the list, the rows of an answer that is no list.
     * {@code parametersJson}: one JSON object of text values.
     */
    record Usage(Instant occurredAt, int durationMillis, String accountId, String keyId, String clientAddress, String method,
            String route, List<String> routeIds, String parametersJson, String result, Integer status, Integer rows, long bytes,
            int requests) {
        public Usage {
            routeIds = List.copyOf(routeIds);
        }

        @Override
        public String toString() {
            return "Usage[redacted]";
        }
    }

    /** A usage row as the reader gets it, newest first. */
    record StoredUsage(long usageId, Usage usage) {
    }

    /** {@code accountId} null: every account. Rows strictly before {@code before} and {@code beforeId}; null: from now. */
    record UsageQuery(String accountId, Instant before, Long beforeId, int limit) {
    }

    /** When a key was used last with success, and the 429 answers of an account in the last 24 hours. */
    record LastUse(String keyId, Instant at) {
    }

    record LimitHits(String accountId, long requests) {
    }

    record KeyEvent(String accountId, String keyId, boolean firstKey) {
    }

    record KeyRefusals(String accountId, String keyId, String result, long requests) {
    }

    record ExpiringKey(String accountId, String keyId, Instant expiresAt) {
    }

    /** Bytes of the running day and the mean of the account's earlier days with use. */
    record Volume(String accountId, long today, long usualDay) {
    }

    /** Empty when the product switch has no row. {@code clientAddress} may be null. */
    Optional<Check> check(String keyId, String clientAddress);

    void record(Usage usage);

    /** True when this call stored the pair; a pair that is there already stays as it is. */
    boolean firstUse(String actor, String keyId, String clientAddress);

    List<StoredUsage> usage(UsageQuery query);

    List<LastUse> lastUses();

    List<LimitHits> limitHitsOfTheLastDay();

    long usageTableBytes();

    /** Removes at most {@code batch} rows older than {@code keepDays}; the database refuses fewer than 30 days. */
    long pruneUsage(int keepDays, int batch);

    /** The database clock, so that every event window has one source of time. */
    Instant now();

    /** Keys made in {@code (from, to]}. */
    List<KeyEvent> keysMade(Instant from, Instant to);

    /** First uses from an address in {@code (from, to]}. */
    List<KeyEvent> firstUses(Instant from, Instant to);

    /** Requests in {@code (from, to]} that were refused with one of {@code results} although the key itself is known. */
    List<KeyRefusals> refusals(Instant from, Instant to, List<String> results);

    List<ExpiringKey> keysExpiringWithinDays(int days);

    /** Accounts used today that have at least {@code earlierDays} earlier days with use among the last 14. */
    List<Volume> volumes(int earlierDays);
}
