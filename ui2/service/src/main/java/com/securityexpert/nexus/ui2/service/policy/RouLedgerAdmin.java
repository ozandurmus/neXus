package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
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

    private final RouLedgerRepository repository;

    @Autowired
    public RouLedgerAdmin(TransactionBoundary transactions) {
        this(new JooqRouLedgerRepository(transactions));
    }

    RouLedgerAdmin(RouLedgerRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    /**
     * Per day held (newest first, at most {@link #MAX_DAYS}): the summed counts of the uploads of that day, the number of gateways they
     * covered, the invalid rows by closed reason and whether the day is still correctable ({@code LIVE}) or sealed. {@code coverage} is
     * {@code UNKNOWN} until the rule-day coverage words exist for the scope: a day held says what was uploaded, never that a rule is covered.
     */
    public Map<String, Object> summary(String scope) {
        List<UploadSummary> uploads = repository.uploadSummaries(scope);
        Map<LocalDate, List<UploadSummary>> byDay = new java.util.LinkedHashMap<>();
        for (UploadSummary upload : uploads) byDay.computeIfAbsent(upload.day(), d -> new ArrayList<>()).add(upload);
        List<Map<String, Object>> days = new ArrayList<>();
        for (var entry : byDay.entrySet()) {
            if (days.size() >= MAX_DAYS) break;
            long rows = 0, attributed = 0, unattributable = 0, notInSnapshot = 0; int gateways = 0; boolean sealed = true;
            Map<String, Long> invalid = new TreeMap<>();
            String uploadedAt = "";
            for (UploadSummary u : entry.getValue()) {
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
        return out;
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
