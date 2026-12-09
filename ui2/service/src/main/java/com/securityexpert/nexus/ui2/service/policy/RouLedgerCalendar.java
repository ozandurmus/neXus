package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalDouble;
import java.util.Set;
import java.util.TreeMap;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredUpload;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * The gateway day calendar of the ledger screen (amendment section 13; PO decision 2026-11-30 22:10 in {@link RouLedgerDayCoverage}).
 * For each of the last N ledger days and each enrolled gateway of the policy (its targets): {@code COVERED} when at least one upload of the
 * day names the gateway in its gateway set; {@code UNKNOWN} when the day holds an upload but none names the gateway (the log carried no row
 * for it: never "covered with no traffic"); {@code NO_UPLOAD} when the day holds no upload at all. Per day also the uploads, rows,
 * unattributable rows and their ratio (decision D9): a measured count and ratio, never a verdict. A day is {@code DEGRADED} only when the
 * installation setting of the unattributable-row tolerance ({@link LedgerEvidenceThresholds}, D9) is above its default of 0 and the day's ratio is
 * above it; at the default the calendar shows the measured ratio only and every measured day reads {@code MEASURED}, as before the setting existed
 * (the coverage words, which charge every unattributable row at tolerance 0, are unchanged by this). The setting is read at each answer, so a
 * change applies to the next read of the calendar.
 *
 * <p>The answer is device ids, a presentation name beside each (masked for a masked viewer by the policy projection), counts, dates and
 * closed words. No gateway log value, alias or digest ever leaves this class. The day cut is the ledger time zone (D8).</p>
 */
@Service
public class RouLedgerCalendar {
    public static final int DEFAULT_DAYS = 35;
    public static final int MAX_DAYS = 90;
    /** Gateways listed in one answer; the rest is {@code moreGateways}. */
    public static final int MAX_GATEWAYS = 50;

    public static final String COVERED = "COVERED", UNKNOWN = "UNKNOWN", NO_UPLOAD = "NO_UPLOAD";
    public static final String MEASURED = "MEASURED", DEGRADED = "DEGRADED", NOT_MEASURED = "NOT_MEASURED";
    public static final Set<String> GATEWAY_WORDS = Set.of(COVERED, UNKNOWN, NO_UPLOAD);
    public static final Set<String> DAY_QUALITY_WORDS = Set.of(MEASURED, DEGRADED, NOT_MEASURED);
    public static final Set<String> DAY_STATE_WORDS = Set.of("UPLOADED", NO_UPLOAD);

    private final RouLedgerRepository repository;
    private final Clock clock;
    private final ZoneId zone;
    private final java.util.function.Supplier<OptionalDouble> degradedAboveRatioSource;

    @Autowired
    public RouLedgerCalendar(TransactionBoundary transactions, @Value("${ui2.rou-ledger.time-zone:UTC}") String ledgerZone,
            RouLedgerSettingsService settings) {
        this(new JooqRouLedgerRepository(transactions), Clock.systemUTC(), ZoneId.of(ledgerZone), () -> {
            int bp = settings.evidence().toleranceBp();
            return bp > LedgerEvidenceThresholds.DEFAULT_TOLERANCE_BP ? OptionalDouble.of(bp / (double) LedgerEvidenceThresholds.MAX_TOLERANCE_BP)
                : OptionalDouble.empty();
        });
    }

    RouLedgerCalendar(RouLedgerRepository repository, Clock clock, ZoneId zone, OptionalDouble degradedAboveRatio) {
        this(repository, clock, zone, () -> Objects.requireNonNull(degradedAboveRatio, "degradedAboveRatio"));
    }

    RouLedgerCalendar(RouLedgerRepository repository, Clock clock, ZoneId zone, java.util.function.Supplier<OptionalDouble> degradedAboveRatio) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.zone = Objects.requireNonNull(zone, "zone");
        this.degradedAboveRatioSource = Objects.requireNonNull(degradedAboveRatio, "degradedAboveRatio");
    }

    /** The requested number of days, kept inside 1 to {@link #MAX_DAYS}; null means the default. */
    public static int clampDays(Integer requested) {
        return requested == null ? DEFAULT_DAYS : Math.max(1, Math.min(MAX_DAYS, requested));
    }

    /**
     * @param scope the policy id (the ledger scope)
     * @param targets the policy's targets: the enrolled gateways
     * @param days how many ledger days, ending with today (the ledger day of the clock); see {@link #clampDays}
     */
    public Map<String, Object> calendar(String scope, List<Target> targets, int days) {
        int count = clampDays(days);
        OptionalDouble degradedAboveRatio = degradedAboveRatioSource.get();
        LocalDate today = clock.instant().atZone(zone).toLocalDate();
        LocalDate oldest = today.minusDays(count - 1L);

        // One entry per enrolled device id (a device with two targets is one gateway), in presentation order then id.
        Map<String, String> nameById = new TreeMap<>();
        for (Target target : targets) {
            if (target.deviceId() != null && !target.deviceId().isEmpty()) nameById.merge(target.deviceId(), target.name() == null ? "" : target.name(), (a, b) -> a);
        }
        List<Map.Entry<String, String>> ordered = new ArrayList<>(nameById.entrySet());
        ordered.sort(Comparator.<Map.Entry<String, String>, String>comparing(Map.Entry::getValue).thenComparing(Map.Entry::getKey));
        int shown = Math.min(MAX_GATEWAYS, ordered.size());
        List<Map<String, Object>> gateways = new ArrayList<>();
        List<String> ids = new ArrayList<>();
        for (Map.Entry<String, String> entry : ordered.subList(0, shown)) {
            Map<String, Object> gateway = new LinkedHashMap<>();
            gateway.put("deviceId", entry.getKey()); gateway.put("name", entry.getValue());
            gateways.add(gateway); ids.add(entry.getKey());
        }

        Map<LocalDate, List<StoredUpload>> byDay = new LinkedHashMap<>();
        for (StoredUpload upload : repository.uploadsSince(scope, oldest)) {
            if (upload.day().isAfter(today)) continue;
            byDay.computeIfAbsent(upload.day(), d -> new ArrayList<>()).add(upload);
        }

        List<Map<String, Object>> ledgerDays = new ArrayList<>();
        int daysHeld = 0;
        for (LocalDate day = today; !day.isBefore(oldest); day = day.minusDays(1)) {
            List<StoredUpload> uploads = byDay.getOrDefault(day, List.of());
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("ledgerDay", day.toString());
            entry.put("open", day.equals(today));
            entry.put("dayState", uploads.isEmpty() ? NO_UPLOAD : "UPLOADED");
            entry.put("sealed", !uploads.isEmpty() && uploads.stream().allMatch(u -> "SEALED".equals(u.status())));
            long rows = 0, unattributable = 0;
            Set<String> covered = new HashSet<>();
            for (StoredUpload upload : uploads) {
                rows += upload.rowCount(); unattributable += upload.unattributableCount();
                covered.addAll(upload.gatewaySet());
            }
            if (!uploads.isEmpty()) daysHeld++;
            entry.put("uploads", uploads.size());
            entry.put("rows", rows);
            entry.put("unattributableRows", unattributable);
            // The ratio is the two counts divided; a day with no rows has no ratio (never 0 %).
            Double ratio = rows > 0 ? (double) unattributable / (double) rows : null;
            entry.put("unattributableRatio", ratio);
            entry.put("dayQuality", ratio == null ? NOT_MEASURED : degradedAboveRatio.isPresent() && ratio > degradedAboveRatio.getAsDouble() ? DEGRADED : MEASURED);
            List<String> words = new ArrayList<>(ids.size());
            for (String id : ids) words.add(uploads.isEmpty() ? NO_UPLOAD : covered.contains(id) ? COVERED : UNKNOWN);
            entry.put("gatewayWords", words);
            ledgerDays.add(entry);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("daysRequested", count);
        out.put("daysHeld", daysHeld);
        out.put("gatewayCount", ordered.size());
        out.put("moreGateways", ordered.size() - shown);
        out.put("gateways", gateways);
        out.put("ledgerDays", ledgerDays);
        // The tolerance setting (D9): null while it is at its default of 0, so no day is DEGRADED and the measured ratio is shown instead.
        out.put("degradedAboveRatio", degradedAboveRatio.isPresent() ? degradedAboveRatio.getAsDouble() : null);
        out.put("timezone", zone.getId());
        return out;
    }
}
