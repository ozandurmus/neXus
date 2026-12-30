package com.securityexpert.nexus.ui2.persistence.identity;

import java.time.Instant;
import java.util.List;

/**
 * Read-only API accounts, their keys and the product switch (V502, READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md). A key is
 * known here by its id and its SHA-256 only; no read of this interface returns the digest. Every write is one transaction with
 * the acting person and leaves its rows in the audit log.
 */
public interface ApiAccountRepository {

    /** At most this many live keys (neither revoked nor expired) per account. */
    int MAX_LIVE_KEYS = 2;

    enum KeyState { LIVE, EXPIRED, REVOKED }

    enum Outcome { DONE, NOT_FOUND, CHANGED_MEANWHILE, TWO_LIVE_KEYS }

    /** The product switch, the validity of new keys and how long usage rows are kept. */
    record Access(boolean enabled, int keyValidityDays, int usageRetentionDays, String reason, String changedBy, Instant changedAt) {
    }

    /**
     * What a person sets on an account. {@code allowedAddresses}: networks as {@code address/length}; empty means no access.
     * {@code allowedFeatures}: the words of the closed set in V505; empty means the account may read nothing, null in a change
     * keeps the stored ones.
     */
    record Settings(String displayName, String purpose, String responsiblePerson, boolean realNames,
            List<String> allowedAddresses, List<String> allowedFeatures, int requestsPerMinute, int deviceListsPerMinute, int parallelRequests) {
        public Settings {
            allowedAddresses = List.copyOf(allowedAddresses);
            allowedFeatures = allowedFeatures == null ? null : List.copyOf(allowedFeatures);
        }

        @Override
        public String toString() {
            return "Settings[redacted]";
        }
    }

    /** {@code revoked*} are null until the key is revoked. */
    record Key(String keyId, KeyState state, String reason, String createdBy, Instant createdAt, Instant expiresAt,
            Instant revokedAt, String revokedBy, String revokeReason) {
    }

    /** {@code keys}: newest first, ended ones included. */
    record Account(String accountId, Settings settings, boolean enabled, int revision, String reason, String createdBy,
            Instant createdAt, String changedBy, Instant changedAt, List<Key> keys) {
        public Account {
            keys = List.copyOf(keys);
        }
    }

    /** A key to store: its public id and the SHA-256 (lower-case hex) of the whole key. */
    record NewKey(String keyId, String digest) {
        @Override
        public String toString() {
            return "NewKey[redacted]";
        }
    }

    Access access();

    List<Account> accounts();

    /** Stores the account, switched off, with its first key. */
    void create(String actor, String accountId, Settings settings, NewKey key, String reason);

    /** Changing masked names to real ones revokes every key of the account. */
    Outcome change(String actor, String accountId, int readRevision, Settings settings, String reason);

    Outcome switchAccount(String actor, String accountId, boolean enabled, String reason);

    /** Adds a key; the old one stays until it is revoked or ends. */
    Outcome rotate(String actor, String accountId, NewKey key, String reason);

    /** Revoking a revoked key changes nothing: the first revocation stays on record. */
    Outcome revokeKey(String actor, String keyId, String reason);

    /** Revokes every key of the account and switches it off. */
    Outcome revokeAccount(String actor, String accountId, String reason);

    /** {@code usageRetentionDays} null keeps the stored number. */
    void saveAccess(String actor, boolean enabled, int keyValidityDays, Integer usageRetentionDays, String reason);

    /** Revokes every key of every account and turns the product switch off; returns how many keys were revoked. */
    int revokeAll(String actor, String reason);
}
