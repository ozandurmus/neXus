package com.securityexpert.nexus.ui2.service.privacy;

import java.util.List;

/**
 * Makes pseudonyms unique per kind: a raw name (by its keyed hash) claims the first free candidate once, and
 * keeps it; when no candidate is free it throws {@link PseudonymRegistryExhaustedException}. {@link #inMemory()} is the process-local fallback for tests and for a service without a database.
 */
public interface PseudonymRegistry {

    String claim(String kind, String rawKey, List<String> candidates);

    /**
     * The pseudonym a raw key already holds, or empty; never claims and never writes (PO decision 2026-12-17: a
     * hostname inside free text reuses a name already handed out but never mints one).
     */
    default java.util.Optional<String> peek(String kind, String rawKey) {
        return java.util.Optional.empty();
    }

    static PseudonymRegistry inMemory() {
        return new PseudonymRegistry() {
        private final java.util.Map<String, String> byRaw = new java.util.concurrent.ConcurrentHashMap<>();
        private final java.util.Set<String> taken = java.util.concurrent.ConcurrentHashMap.newKeySet();

        @Override
        public synchronized String claim(String kind, String rawKey, List<String> candidates) {
            String existing = byRaw.get(kind + "|" + rawKey);
            if (existing != null) {
                return existing;
            }
            for (String candidate : candidates) {
                if (taken.add(kind + "|" + candidate)) {
                    byRaw.put(kind + "|" + rawKey, candidate);
                    return candidate;
                }
            }
            throw new PseudonymRegistryExhaustedException(kind, candidates.size(), candidates.size());
        }

        @Override
        public java.util.Optional<String> peek(String kind, String rawKey) {
            return java.util.Optional.ofNullable(byRaw.get(kind + "|" + rawKey));
        }
        };
    }
}
