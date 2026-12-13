package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;

/**
 * A synthetic in-memory {@link LogSuppressionRepository}: the same contract, no database. The effective state of a finding is
 * decided by {@link LogSuppressionRules}, the pure twin of the SQL; {@code now} is the test's clock.
 */
class InMemoryLogSuppressionRepository implements LogSuppressionRepository {
    final List<SuppressionRow> rows = new ArrayList<>();
    /** Actor and action of every write, like the audit trigger would record: {@code actor|SUPPRESS|id}. */
    final List<String> audit = new ArrayList<>();
    Supplier<Instant> now = Instant::now;
    Supplier<Collection<FindingRow>> findings = List::of;
    /** The stored vendor word of a device (a device absent here has no stored vendor) and the devices with coverage per vendor|source. */
    final Map<String, String> vendors = new LinkedHashMap<>();
    final Map<String, Integer> cohortSizes = new LinkedHashMap<>();

    /** Whether an active suppression holds the finding at the repository's clock. */
    boolean holds(FindingRow f) {
        Instant at = now.get();
        return rows.stream().anyMatch(s -> LogSuppressionRules.holds(s, f, vendors.get(f.deviceId()), at));
    }

    @Override
    public SuppressionRow create(String actor, SuppressionRow row) {
        rows.add(row);
        audit.add(actor + "|SUPPRESS|" + row.suppressionId());
        return row;
    }

    @Override
    public Optional<SuppressionRow> find(String id) {
        return rows.stream().filter(r -> r.suppressionId().equals(id)).findFirst();
    }

    @Override
    public Optional<SuppressionRow> revoke(String actor, String id, String reason, Instant at) {
        for (int i = 0; i < rows.size(); i++) {
            SuppressionRow r = rows.get(i);
            if (!r.suppressionId().equals(id) || r.revokedAt() != null) continue;
            SuppressionRow revoked = new SuppressionRow(r.suppressionId(), r.ruleKind(), r.ruleKey(), r.scope(), r.deviceIds(),
                    r.cohortVendor(), r.cohortSourceKey(), r.reason(), r.createdBy(), r.createdAt(), r.expiresAt(), at, actor, reason);
            rows.set(i, revoked);
            audit.add(actor + "|UNSUPPRESS|" + id);
            return Optional.of(revoked);
        }
        return Optional.empty();
    }

    @Override
    public List<SuppressionRow> list(boolean includeInactive, Instant at) {
        return rows.stream().filter(r -> includeInactive || "ACTIVE".equals(r.state(at)))
                .sorted(Comparator.comparing(SuppressionRow::createdAt).reversed()).toList();
    }

    @Override
    public Optional<String> deviceVendor(String deviceId) {
        return Optional.ofNullable(vendors.get(deviceId));
    }

    @Override
    public int cohortDevices(String vendor, String sourceKey) {
        return cohortSizes.getOrDefault(vendor + "|" + sourceKey, 0);
    }

    /** The devices with coverage of a source per stored vendor: {@code source -> vendor -> devices}. */
    final Map<String, Map<String, Integer>> sourceVendors = new LinkedHashMap<>();

    @Override
    public Map<String, Integer> cohortVendors(String sourceKey) {
        return new LinkedHashMap<>(sourceVendors.getOrDefault(sourceKey, Map.of()));
    }

    @Override
    public Map<String, Reference> referencesFor(Collection<String> findingIds) {
        Map<String, Reference> out = new LinkedHashMap<>();
        Instant at = now.get();
        for (FindingRow f : findings.get()) {
            if (!findingIds.contains(f.findingId())) continue;
            rows.stream().filter(s -> LogSuppressionRules.holds(s, f, vendors.get(f.deviceId()), at)).findFirst()
                    .ifPresent(s -> out.put(f.findingId(), new Reference(s.suppressionId(), s.reason(), s.expiresAt(), "ACKNOWLEDGED".equals(f.reviewState()))));
        }
        return out;
    }
}
