package com.securityexpert.nexus.ui2.service.privacy;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** V53 {@code pseudonym_registry}: the first claim of a candidate wins, and a raw key keeps its claim. */
public final class JooqPseudonymRegistry implements PseudonymRegistry {

    private final TransactionBoundary transactionBoundary;
    private final Map<String, String> byRaw = new ConcurrentHashMap<>();
    private final Set<String> taken = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean loaded = new AtomicBoolean();

    public JooqPseudonymRegistry(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
    }

    private void ensureLoaded() {
        if (loaded.get()) return;
        synchronized (this) {
            if (loaded.get()) return;
            transactionBoundary.inTransaction(dsl -> {
                for (var record : dsl.fetch("select kind, raw_key, pseudonym from pseudonym_registry")) {
                    String k = record.get(0, String.class);
                    String r = record.get(1, String.class);
                    String p = record.get(2, String.class);
                    if (k != null && r != null && p != null) {
                        byRaw.put(k + "|" + r, p);
                        taken.add(k + "|" + p);
                    }
                }
                return null;
            });
            loaded.set(true);
        }
    }

    /**
     * What one claim transaction learned. The caches are updated from it only after the transaction returned, so a
     * transaction that fails at commit leaves no pseudonym in this instance that the table does not hold (V54 kind of
     * instability). {@code held} false means the candidates are exhausted: nothing is stored and {@code claim} throws
     * {@link PseudonymRegistryExhaustedException} (it never returns a candidate another raw key holds).
     */
    private record Outcome(String pseudonym, boolean held, List<String> takenByOthers, int skippedAsTaken) {}

    /** From the cache this instance loaded once and kept up to date with its own claims; one load, no write. */
    @Override
    public java.util.Optional<String> peek(String kind, String rawKey) {
        String rawCacheKey = kind + "|" + rawKey;
        String cached = byRaw.get(rawCacheKey);
        if (cached != null) return java.util.Optional.of(cached);
        ensureLoaded();
        return java.util.Optional.ofNullable(byRaw.get(rawCacheKey));
    }

    @Override
    public String claim(String kind, String rawKey, List<String> candidates) {
        String rawCacheKey = kind + "|" + rawKey;
        String cached = byRaw.get(rawCacheKey);
        if (cached != null) return cached;
        ensureLoaded();
        cached = byRaw.get(rawCacheKey);
        if (cached != null) return cached;
        Outcome outcome = transactionBoundary.inTransaction(dsl -> {
            var existing = dsl.fetchOptional("select pseudonym from pseudonym_registry where kind = {0} and raw_key = {1}", kind, rawKey);
            if (existing.isPresent()) {
                return new Outcome(existing.get().get(0, String.class), true, List.of(), 0);
            }
            List<String> takenByOthers = new java.util.ArrayList<>();
            int skippedAsTaken = 0;
            for (String candidate : candidates) {
                String candidateKey = kind + "|" + candidate;
                if (taken.contains(candidateKey)) {
                    skippedAsTaken++;
                    continue;
                }
                int inserted = dsl.execute("insert into pseudonym_registry(kind, raw_key, pseudonym) values ({0}, {1}, {2}) "
                        + "on conflict do nothing", kind, rawKey, candidate);
                if (inserted == 1) {
                    return new Outcome(candidate, true, takenByOthers, skippedAsTaken);
                }
                var raced = dsl.fetchOptional("select pseudonym from pseudonym_registry where kind = {0} and raw_key = {1}", kind, rawKey);
                if (raced.isPresent()) {
                    // The conflict was on the raw key (another instance claimed it first): the candidate may still be free.
                    return new Outcome(raced.get().get(0, String.class), true, takenByOthers, skippedAsTaken);
                }
                takenByOthers.add(candidate);
            }
            return new Outcome(null, false, takenByOthers, skippedAsTaken);
        });
        for (String candidate : outcome.takenByOthers()) taken.add(kind + "|" + candidate);
        if (!outcome.held()) {
            throw new PseudonymRegistryExhaustedException(kind, candidates.size(),
                    outcome.skippedAsTaken() + outcome.takenByOthers().size());
        }
        taken.add(kind + "|" + outcome.pseudonym());
        byRaw.put(rawCacheKey, outcome.pseudonym());
        return outcome.pseudonym();
    }
}
