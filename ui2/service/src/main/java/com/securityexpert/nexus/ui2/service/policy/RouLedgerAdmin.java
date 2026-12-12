package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DeleteOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UploadSummary;

/**
 * The reads and the one administered table of the usage ledger screen (amendment sections 6.2 and 13): the summary of the days held and the
 * gateway alias table ("log value X = enrolled device Y", confirmed once per scope by a security_admin, exact equality, D7). The summary is
 * counts, dates and closed words only: no gateway value, alias, digest, rule key or object id.
 */
@Service
public class RouLedgerAdmin {
    /** Days listed in one summary; the rest is "+N more". */
    static final int MAX_DAYS = 60;
    /** A log value is stored exactly as the log writes it; this bounds it like the table's CHECK (1 to 512 characters). */
    static final int MAX_VALUE = 512;

    private static final System.Logger LOG = System.getLogger(RouLedgerAdmin.class.getName());

    private final RouLedgerRepository repository;
    private final Clock clock;
    private final ZoneId zone;
    private volatile RouLedgerDayIntake.CoverageRecompute coverage;
    private volatile RouLedgerRemovedRules removedRules;

    public RouLedgerAdmin(TransactionBoundary transactions) {
        this(new JooqRouLedgerRepository(transactions));
    }

    @Autowired
    public RouLedgerAdmin(TransactionBoundary transactions, @Value("${ui2.rou-ledger.time-zone:UTC}") String ledgerZone) {
        this(new JooqRouLedgerRepository(transactions), Clock.systemUTC(), ZoneId.of(ledgerZone));
    }

    RouLedgerAdmin(RouLedgerRepository repository) {
        this(repository, Clock.systemUTC(), ZoneId.of("UTC"));
    }

    RouLedgerAdmin(RouLedgerRepository repository, Clock clock, ZoneId zone) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.zone = Objects.requireNonNull(zone, "zone");
    }

    @Autowired(required = false)
    public void setCoverageRecompute(RouLedgerDayIntake.CoverageRecompute coverage) {
        this.coverage = coverage;
    }

    @Autowired(required = false)
    public void setRemovedRules(RouLedgerRemovedRules removedRules) {
        this.removedRules = removedRules;
    }

    /**
     * The summary's {@code removedRules} block (amendment 7.4): the rules the ledger saw removed, with the history read up to now. Without the read
     * wired, or when it fails, the block says {@code unreadable}: an unknown list is never an empty one.
     */
    public Map<String, Object> removedRules(String scope, String vendor) {
        RouLedgerRemovedRules read = removedRules;
        return read == null ? Map.of("unreadable", true) : read.read(scope, vendor, clock.instant().plusSeconds(86_400));
    }

    /** The ledger day of the installation clock (D8): the day the correction window is counted from. */
    private LocalDate today() {
        return clock.instant().atZone(zone).toLocalDate();
    }

    /**
     * Per day held (newest first, at most {@link #MAX_DAYS}): the summed counts of the uploads of that day, the number of gateways they
     * covered, the invalid rows by closed reason and whether the day is still correctable ({@code LIVE}) or sealed. {@code coverage} is
     * {@code UNKNOWN} until the rule-day coverage words exist for the scope: a day held says what was uploaded, never that a rule is covered.
     */
    public Map<String, Object> summary(String scope) {
        List<UploadSummary> uploads = repository.uploadSummaries(scope);
        LocalDate today = today();
        Map<LocalDate, List<UploadSummary>> byDay = new java.util.LinkedHashMap<>();
        for (UploadSummary upload : uploads) byDay.computeIfAbsent(upload.day(), d -> new ArrayList<>()).add(upload);
        List<Map<String, Object>> days = new ArrayList<>();
        for (var entry : byDay.entrySet()) {
            if (days.size() >= MAX_DAYS) break;
            long rows = 0, attributed = 0, unattributable = 0, notInSnapshot = 0; int gateways = 0; boolean sealed = true;
            Map<String, Long> invalid = new TreeMap<>();
            String uploadedAt = "";
            List<Map<String, Object>> uploadList = new ArrayList<>();
            for (UploadSummary u : entry.getValue()) {
                Map<String, Object> one = new LinkedHashMap<>();
                one.put("uploadId", u.uploadId());
                one.put("variant", u.variant());
                one.put("status", u.status());
                one.put("gatewayCount", u.gatewayCount());
                one.put("rows", u.rowCount());
                one.put("uploadedAt", u.createdAt() == null ? "" : u.createdAt().toString());
                // A sealed upload, or a live one past the correction window that no fold has sealed yet, cannot be deleted (6.3).
                one.put("deletable", !"SEALED".equals(u.status()) && !RouLedgerRepository.isSealed(u.day(), today));
                uploadList.add(one);
                rows += u.rowCount(); attributed += u.attributedCount(); unattributable += u.unattributableCount();
                notInSnapshot += u.notInSnapshotCount(); gateways += u.gatewayCount();
                if (!"SEALED".equals(u.status())) sealed = false;
                u.invalidByReason().forEach((word, n) -> invalid.merge(word, n, Long::sum));
                if (u.createdAt() != null && u.createdAt().toString().compareTo(uploadedAt) > 0) uploadedAt = u.createdAt().toString();
            }
            Map<String, Object> day = new LinkedHashMap<>();
            day.put("day", entry.getKey().toString());
            day.put("status", sealed ? "SEALED" : "LIVE");
            day.put("uploads", entry.getValue().size());
            day.put("uploadList", uploadList);
            day.put("rows", rows);
            day.put("attributedRows", attributed);
            day.put("unattributableRows", unattributable);
            day.put("notInSnapshotRows", notInSnapshot);
            day.put("gatewayCount", gateways);
            day.put("invalidByReason", invalid);
            day.put("uploadedAt", uploadedAt);
            day.put("coverage", "UNKNOWN");
            days.add(day);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", days);
        out.put("daysHeld", byDay.size());
        out.put("moreDays", Math.max(0, byDay.size() - days.size()));
        out.put("coverage", "UNKNOWN");
        // The number of observed value sets held: a count only (no value is opened); null when it could not be read, which the screen prints as UNKNOWN.
        Long valueSets = null;
        try { valueSets = repository.countValueSets(scope); }
        catch (RuntimeException failure) { LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER_SUMMARY] value set count unreadable (" + failure.getClass().getSimpleName() + ")"); }
        out.put("valueSetsHeld", valueSets);
        return out;
    }

    /** Deletes the observed value sets of one scope on demand (PO Q6); returns the rows deleted. Nothing is decrypted or read. */
    public long deleteValueSets(String actor, String scope) {
        return repository.deleteValueSets(actor, scope);
    }

    /** What {@link #deleteUpload} did: the repository's closed word, and whether the day's coverage words were recomputed from the uploads that remain. */
    public record Deletion(DeleteOutcome outcome, boolean coverageRecomputed) {}

    /**
     * Deletes one upload of the scope (amendment 6.3: this resolves a DAY_OVERLAP; a sealed day is refused, its daily rows are folded).
     * The upload's counts leave the ledger with it; the other uploads of the day and every older day stay. The day's coverage words rested
     * on the day's uploads, so the repository removes them; when other uploads of the day remain they are recomputed from those (when the
     * coverage engine is wired), otherwise the day has no word at all, never a stale one.
     */
    public Deletion deleteUpload(String actor, String scope, String uploadId) {
        LocalDate day = repository.uploadSummaries(scope).stream().filter(u -> u.uploadId().equals(uploadId)).map(UploadSummary::day).findFirst().orElse(null);
        DeleteOutcome outcome = repository.deleteUpload(actor, scope, uploadId, today());
        boolean recomputed = false;
        RouLedgerDayIntake.CoverageRecompute recompute = coverage;
        if (outcome == DeleteOutcome.DELETED && day != null && recompute != null && !repository.uploadsOfDay(scope, day).isEmpty()) {
            try { recompute.recomputeDay(actor, scope, day); recomputed = true; }
            catch (RuntimeException failure) { LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER_DELETE] coverage recompute failed (" + failure.getClass().getSimpleName() + ")"); }
        }
        return new Deletion(outcome, recomputed);
    }

    /** The confirmed aliases of a scope. Only the controller decides who may read the values: a masked viewer gets {@link #aliasCount}. */
    public List<GatewayAlias> aliases(String scope) {
        return repository.aliases(scope);
    }

    public int aliasCount(String scope) {
        return repository.aliases(scope).size();
    }

    /** Result of a confirmation: {@code created} is false when the value already has an alias in the scope (nothing is changed). */
    public record Confirmation(boolean created, String aliasId) {}

    /** Confirms "log value = device" for the scope. The value is stored exactly as given; an existing alias of the same value is never overwritten. */
    public Confirmation confirmAlias(String actor, String scope, String logValue, String deviceId) {
        if (logValue == null || logValue.isEmpty() || logValue.length() > MAX_VALUE || logValue.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("ALIAS_VALUE: a log value of 1 to 512 characters without control characters is required");
        }
        if (deviceId == null || deviceId.isEmpty() || deviceId.length() > 256 || deviceId.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("ALIAS_DEVICE: a device id of 1 to 256 characters is required");
        }
        Optional<String> existing = repository.resolveAlias(scope, logValue);
        if (existing.isPresent()) return new Confirmation(false, "");
        String id = UUID.randomUUID().toString();
        repository.putAlias(actor, new GatewayAlias(id, scope, logValue, deviceId, actor, null));
        return new Confirmation(true, id);
    }

    /** Removes one alias of the scope; false when the scope has no alias with this id. */
    public boolean removeAlias(String actor, String scope, String aliasId) {
        boolean ofScope = repository.aliases(scope).stream().anyMatch(a -> a.aliasId().equals(aliasId));
        return ofScope && repository.deleteAlias(actor, aliasId);
    }
}
