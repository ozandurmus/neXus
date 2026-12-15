package com.securityexpert.nexus.ui2.service.security;

import java.time.Instant;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/** C3 source/identity admission before LDAP. Exact opaque submitted identity, no normalization. */
public final class LoginAttemptThrottle {
    private record Window(Instant expires, int used) { }
    /** Tracked entries per map. Insertion order is creation order, and a window's expiry is fixed at creation. */
    static final int DEFAULT_MAX_ENTRIES = 10000;
    private final int maxEntries;
    private final Map<String, Window> sources = new LinkedHashMap<>();
    private final Map<String, Window> identities = new LinkedHashMap<>();

    public LoginAttemptThrottle() { this(DEFAULT_MAX_ENTRIES); }

    LoginAttemptThrottle(int maxEntries) {
        if (maxEntries < 1) throw new IllegalArgumentException("maxEntries");
        this.maxEntries = maxEntries;
    }

    public synchronized boolean admit(String source, String identity, Instant now) {
        sources.values().removeIf(window -> !now.isBefore(window.expires()));
        identities.values().removeIf(window -> !now.isBefore(window.expires()));
        String sourceKey = key(source);
        String identityKey = key(identity);
        Window s = sources.getOrDefault(sourceKey, new Window(now.plusSeconds(60), 0));
        Window i = identities.getOrDefault(identityKey, new Window(now.plusSeconds(300), 0));
        if (s.used() >= 10 || i.used() >= 5) return false;
        // M-13 (2026-12-15): at the cap the oldest tracked entries make room for a new one; the table full of other sources'
        // entries used to refuse every login, which let a flood from many sources lock everyone out.
        makeRoom(sources, sourceKey);
        makeRoom(identities, identityKey);
        sources.put(sourceKey, new Window(s.expires(), s.used() + 1));
        // Reserve before the call, so simultaneous binds cannot exceed the failed-attempt ceiling.
        identities.put(identityKey, new Window(i.expires(), i.used() + 1));
        return true;
    }

    /** A key not yet tracked evicts the oldest entry when the map is full; a tracked key keeps its place. */
    private void makeRoom(Map<String, Window> map, String key) {
        if (map.containsKey(key)) return;
        var oldest = map.keySet().iterator();
        while (map.size() >= maxEntries && oldest.hasNext()) {
            oldest.next();
            oldest.remove();
        }
    }

    public synchronized void succeeded(String identity) {
        String key = key(identity);
        Window window = identities.get(key);
        if (window != null) identities.put(key, new Window(window.expires(), Math.max(0, window.used() - 1)));
    }

    private static String key(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                    (value == null ? "" : value.strip().toLowerCase(java.util.Locale.ROOT)).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException("login_throttle_unavailable"); }
    }
}
