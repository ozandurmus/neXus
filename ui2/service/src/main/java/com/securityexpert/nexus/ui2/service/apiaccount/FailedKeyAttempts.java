package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * "Too many failures" (contract section 2): ten answers 401 to one address in five minutes, then each further 401 of that
 * address is a 429 for fifteen minutes. It only ever changes the answer of a request that is refused anyway, so nobody can stop
 * an account with wrong keys. In memory, 10,000 addresses, the oldest leaves first.
 */
final class FailedKeyAttempts {

    static final int MOST = 10;
    static final Duration WITHIN = Duration.ofMinutes(5);
    static final Duration BLOCK = Duration.ofMinutes(15);
    static final int ADDRESSES = 10_000;

    private static final class Entry {
        private final Deque<Instant> failures = new ArrayDeque<>(MOST);
        private Instant blockedUntil = Instant.MIN;
    }

    private final Map<String, Entry> byAddress = new LinkedHashMap<>();

    /** Counts one refusal; the seconds to wait when it is answered 429, or 0 when it is answered 401. */
    synchronized long failed(String address, Instant now) {
        String key = address == null ? "" : address;
        Entry entry = byAddress.get(key);
        if (entry == null) {
            if (byAddress.size() >= ADDRESSES) {
                Iterator<String> oldest = byAddress.keySet().iterator();
                oldest.next();
                oldest.remove();
            }
            entry = new Entry();
            byAddress.put(key, entry);
        }
        if (now.isBefore(entry.blockedUntil)) {
            return Math.max(1, Duration.between(now, entry.blockedUntil).toSeconds());
        }
        while (!entry.failures.isEmpty() && !entry.failures.peekFirst().isAfter(now.minus(WITHIN))) {
            entry.failures.removeFirst();
        }
        entry.failures.addLast(now);
        if (entry.failures.size() >= MOST) {
            entry.failures.clear();
            entry.blockedUntil = now.plus(BLOCK);
        }
        return 0;
    }

    synchronized int addresses() {
        return byAddress.size();
    }
}
