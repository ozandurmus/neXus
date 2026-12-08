package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import com.securityexpert.nexus.ui2.persistence.report.ReportSettingsRepository;

/** An in-memory {@link ReportSettingsRepository}: a row that can be absent, a read that can fail, and a record of the writes. */
public final class InMemoryReportSettings implements ReportSettingsRepository {

    private static final Instant STORED_AT = Instant.parse("2026-12-05T08:00:00Z");

    public volatile Settings row = new Settings(30, STORED_AT, "report-settings-migration");
    public volatile RuntimeException readFailure;
    public volatile RuntimeException writeFailure;
    public final List<String> writes = new CopyOnWriteArrayList<>();
    public volatile int reads;

    public static InMemoryReportSettings withDays(int days) {
        InMemoryReportSettings s = new InMemoryReportSettings();
        s.row = new Settings(days, STORED_AT, "synthetic-secadmin");
        return s;
    }

    @Override
    public Optional<Settings> read() {
        reads++;
        if (readFailure != null) throw readFailure;
        return Optional.ofNullable(row);
    }

    @Override
    public Settings writeRetentionDays(String actorFingerprint, int retentionDays) {
        if (writeFailure != null) throw writeFailure;
        writes.add(actorFingerprint + ":" + retentionDays);
        row = new Settings(retentionDays, STORED_AT.plusSeconds(60), actorFingerprint);
        return row;
    }
}
