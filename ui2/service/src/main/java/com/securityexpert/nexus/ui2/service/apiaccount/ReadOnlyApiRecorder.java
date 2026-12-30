package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.DisposableBean;
import org.springframework.scheduling.annotation.Scheduled;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Usage;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiCaller;

/**
 * The record of every request on the API port (contract section 7). An exception of a method here means "not recorded", and then
 * nothing but a 503 may leave. Refusals above the limits of a minute share one row with their exact number; it is stored when
 * the minute is over. Accepted requests are never summed up.
 */
public class ReadOnlyApiRecorder implements DisposableBean {

    /** The refusal could not be recorded, or an earlier summary row is still waiting for the database. */
    static final class NotRecorded extends RuntimeException {
        NotRecorded(Throwable cause) {
            super("the usage row was not stored", cause);
        }
    }

    static final String SUMMED = "REFUSALS_SUMMED";
    static final String KEY_REMOVED = "[key removed]";
    static final int MOST_CHARACTERS = 200;
    private static final int FIRST_USES_KEPT = 10_000;
    private static final long MINUTE = 60_000;
    private static final System.Logger LOG = System.getLogger(ReadOnlyApiRecorder.class.getName());
    private static final ObjectMapper JSON = new ObjectMapper();

    private final ApiAccessRepository repository;
    private final ReadOnlyApiSettings settings;
    private final Clock clock;

    private final Object lock = new Object();
    private final Map<String, Integer> recordedByAddress = new HashMap<>();
    private long minute;
    private int recorded;
    private long summed;
    private final List<Usage> waiting = new ArrayList<>();
    private volatile boolean summariesFail;

    private final Set<String> firstUses = java.util.Collections.newSetFromMap(new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > FIRST_USES_KEPT;
        }
    });

    public ReadOnlyApiRecorder(ApiAccessRepository repository, ReadOnlyApiSettings settings, Clock clock) {
        this.repository = repository;
        this.settings = settings;
        this.clock = clock;
    }

    void accepted(Usage usage) {
        store(usage);
    }

    /** One row, or one more in the summary row of this minute. */
    void refused(Usage usage) {
        storeEndedMinutes();
        boolean alone;
        synchronized (lock) {
            turnMinute(clock.millis());
            String address = usage.clientAddress() == null ? "" : usage.clientAddress();
            alone = recorded < settings.refusalsTotal()
                    && recordedByAddress.getOrDefault(address, 0) < settings.refusalsPerAddress();
            if (alone) {
                recorded++;
                recordedByAddress.merge(address, 1, Integer::sum);
            } else if (!summariesFail) {
                summed++;
            }
        }
        if (alone) store(usage);
        else if (summariesFail) throw new NotRecorded(null);
    }

    /** Stores the first use of a key from an address; what was stored once is not asked for again. */
    void firstUse(ReadOnlyApiCaller caller, String address) {
        String pair = caller.keyId() + " " + address;
        synchronized (firstUses) {
            if (firstUses.contains(pair)) return;
        }
        try {
            repository.firstUse(caller.actor(), caller.keyId(), address);
        } catch (RuntimeException failure) {
            throw notRecorded(failure);
        }
        synchronized (firstUses) {
            firstUses.add(pair);
        }
    }

    private void store(Usage usage) {
        try {
            repository.record(usage);
        } catch (RuntimeException failure) {
            throw notRecorded(failure);
        }
    }

    private static NotRecorded notRecorded(RuntimeException failure) {
        LOG.log(System.Logger.Level.ERROR, "[READ_API_NOT_RECORDED] {0}", failure.getClass().getSimpleName());
        return new NotRecorded(failure);
    }

    private void turnMinute(long now) {
        long current = now / MINUTE;
        if (current == minute) return;
        if (summed > 0) {
            waiting.add(new Usage(Instant.ofEpochMilli(minute * MINUTE), 0, null, null, null, null, null, List.of(), "{}", SUMMED,
                    null, null, 0, (int) Math.min(summed, Integer.MAX_VALUE)));
        }
        minute = current;
        recorded = 0;
        summed = 0;
        recordedByAddress.clear();
    }

    /** Also when no request follows a flood: its summary row must not wait for the next one. */
    @Scheduled(fixedDelay = 15_000, initialDelay = 15_000)
    public void storeEndedMinutes() {
        List<Usage> rows;
        synchronized (lock) {
            turnMinute(clock.millis());
            if (waiting.isEmpty()) return;
            rows = List.copyOf(waiting);
            waiting.clear();
        }
        storeSummaries(rows);
    }

    private void storeSummaries(List<Usage> rows) {
        for (int i = 0; i < rows.size(); i++) {
            try {
                repository.record(rows.get(i));
                summariesFail = false;
            } catch (RuntimeException failure) {
                summariesFail = true;
                synchronized (lock) {
                    waiting.addAll(0, rows.subList(i, rows.size()));
                }
                LOG.log(System.Logger.Level.ERROR, "[READ_API_SUMMARY_NOT_RECORDED] {0}", failure.getClass().getSimpleName());
                return;
            }
        }
    }

    /** The minute that is still running is stored too. */
    @Override
    public void destroy() {
        List<Usage> rows;
        synchronized (lock) {
            turnMinute((minute + 1) * MINUTE);
            rows = List.copyOf(waiting);
            waiting.clear();
        }
        storeSummaries(rows);
    }

    /**
     * A value as it may be stored: no control characters, no text that looks like a key or holds the secret of the presented one,
     * at most {@value #MOST_CHARACTERS} characters.
     */
    static String storable(String value, String presentedKey) {
        String text = value.codePoints().filter(c -> !Character.isISOControl(c) && !(c >= 0xD800 && c <= 0xDFFF))
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
        if (holdsKey(text, presentedKey)) return KEY_REMOVED;
        return text.codePointCount(0, text.length()) <= MOST_CHARACTERS ? text
                : text.substring(0, text.offsetByCodePoints(0, MOST_CHARACTERS));
    }

    static boolean holdsKey(String text, String presentedKey) {
        return text.toLowerCase(java.util.Locale.ROOT).contains("owk_") || holdsSecret(text, presentedKey);
    }

    /** The secret starts at position 21; a cut-off key counts while at least 16 characters of it are there. */
    static boolean holdsSecret(String text, String presentedKey) {
        return presentedKey != null && presentedKey.length() >= 37 && text.contains(presentedKey.substring(21));
    }

    static String parameters(Map<String, String> sent, String presentedKey) {
        Map<String, String> stored = new LinkedHashMap<>();
        sent.forEach((name, value) -> stored.put(name, storable(value, presentedKey)));
        try {
            return JSON.writeValueAsString(stored);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
