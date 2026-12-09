package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository;

/** In-memory {@link RouLedgerSettingsRepository}: counts reads, can be made to fail or to hold no row. */
final class FakeRouLedgerSettingsRepository implements RouLedgerSettingsRepository {
    private final Clock clock;
    Settings stored;
    boolean failReads;
    int reads;
    final List<String> writes = new ArrayList<>();
    /** The three evidence thresholds of each write: tolerance bp, value-set cap, minimum days. */
    final List<String> evidenceWrites = new ArrayList<>();

    FakeRouLedgerSettingsRepository(Clock clock) { this.clock = clock; }

    FakeRouLedgerSettingsRepository(Clock clock, long rows, long bytes) {
        this(clock);
        this.stored = new Settings(rows, bytes, 90, 400, clock.instant(), "seed");
    }

    @Override public Optional<Settings> read() {
        reads++;
        if (failReads) throw new IllegalStateException("settings store down");
        return Optional.ofNullable(stored);
    }

    @Override public Settings write(String actorFingerprint, long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays,
            int unattributableToleranceBp, int valueSetMaxEntries, int minValueSetDays) {
        writes.add(actorFingerprint + ":" + maxRows + ":" + maxBytes + ":" + valueSetRetentionDays + ":" + removalRetentionDays);
        evidenceWrites.add(unattributableToleranceBp + ":" + valueSetMaxEntries + ":" + minValueSetDays);
        stored = new Settings(maxRows, maxBytes, valueSetRetentionDays, removalRetentionDays, unattributableToleranceBp, valueSetMaxEntries,
            minValueSetDays, clock.instant(), actorFingerprint);
        return stored;
    }
}
