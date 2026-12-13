package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link LogSuppressionRepository} over {@code log_finding_suppression}. The two writes are audited (the table carries the
 * audit trigger). The effective review state of a finding is derived from this table at read time, by the one SQL fragment
 * below, so no expiry job exists and an expired or revoked suppression stops holding a finding at the next read.
 */
public final class JooqLogSuppressionRepository implements LogSuppressionRepository {
    public static final String SUPPRESS_ACTION = "log_finding_suppress";
    public static final String UNSUPPRESS_ACTION = "log_finding_unsuppress";
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final int MAX_LIST = 500;
    /** What device_ids holds for a cohort row (V304 keeps V282's one-to-twenty device check); never a valid device id, never read. */
    private static final String COHORT_PLACEHOLDER = "*";
    private static final String COLUMNS = "suppression_id, rule_kind, rule_key, scope, array_to_string(device_ids, ',') as device_ids, "
            + "cohort_vendor, cohort_source_key, reason, created_by, created_at, expires_at, revoked_at, revoked_by, revoke_reason";

    /**
     * Whether the suppression {@code sp} (an active one) holds the finding {@code f}: the rule key names the finding's
     * marker (layer A) or template (layer B), the device is listed (scope DEVICES) or the finding's device has the stored vendor
     * {@code cohort_vendor} and the finding's source key is {@code cohort_source_key} (scope COHORT; a device with no stored
     * vendor is never held), and a layer-A finding of severity weight 1.0 (an S = 1.0
     * marker) is never held, whatever a row says (design section 7.3). Both aliases are fixed: {@code f} is
     * {@code log_finding}, {@code sp} is {@code log_finding_suppression}.
     */
    static final String HOLDS = "sp.revoked_at is null and sp.expires_at > now() "
            + "and ((sp.scope = 'DEVICES' and f.device_id = any(sp.device_ids)) "
            + "or (sp.scope = 'COHORT' and f.source_key = sp.cohort_source_key and exists "
            + "(select 1 from devices dv where dv.device_id = f.device_id and dv.vendor_hint = sp.cohort_vendor))) "
            + "and not (f.layer = 'A' and f.severity_weight >= 1.0) "
            + "and ((sp.rule_kind = 'MARKER' and f.layer = 'A' and f.marker_id = sp.rule_key) "
            + "or (sp.rule_kind = 'TEMPLATE' and f.layer = 'B' and f.template_id = sp.rule_key))";

    /**
     * The review state a reader sees: {@code SUPPRESSED} while an active suppression holds the finding, otherwise the stored
     * state. A stored {@code SUPPRESSED} is never written by the engine or by acknowledge; if one were forced in, it reads
     * {@code OPEN} rather than hiding a finding for ever with no suppression behind it.
     */
    static final String EFFECTIVE_STATE = "(case when exists (select 1 from log_finding_suppression sp where " + HOLDS
            + ") then 'SUPPRESSED' when f.review_state = 'SUPPRESSED' then 'OPEN' else f.review_state end)";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqLogSuppressionRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public SuppressionRow create(String actorFingerprint, SuppressionRow row) {
        for (String d : row.deviceIds()) {
            if (!ID.matcher(d).matches()) throw new IllegalArgumentException("device id outside the closed character set");
        }
        String devices = row.isCohort() ? COHORT_PLACEHOLDER : String.join(",", row.deviceIds());
        return audited.inTransaction(actorFingerprint, SUPPRESS_ACTION, dsl -> {
            dsl.execute("insert into log_finding_suppression(suppression_id, rule_kind, rule_key, scope, device_ids, cohort_vendor, "
                    + "cohort_source_key, reason, created_by, created_at, expires_at) "
                    + "values ({0}, {1}, {2}, {8}, cast({3} as text[]), cast({9} as text), cast({10} as text), {4}, {5}, {6}, {7})",
                    row.suppressionId(), row.ruleKind(), row.ruleKey(), "{" + devices + "}",
                    row.reason(), actorFingerprint, utc(row.createdAt()), utc(row.expiresAt()), row.scope(), row.cohortVendor(), row.cohortSourceKey());
            return select(dsl, row.suppressionId()).orElseThrow();
        });
    }

    @Override
    public Optional<SuppressionRow> find(String suppressionId) {
        return transactions.inTransaction(dsl -> select(dsl, suppressionId));
    }

    @Override
    public Optional<SuppressionRow> revoke(String actorFingerprint, String suppressionId, String reason, Instant at) {
        return audited.inTransaction(actorFingerprint, UNSUPPRESS_ACTION, dsl -> {
            int updated = dsl.execute("update log_finding_suppression set revoked_at = {1}, revoked_by = {2}, revoke_reason = {3} "
                    + "where suppression_id = {0} and revoked_at is null", suppressionId, utc(at), actorFingerprint, reason);
            if (updated == 0) return Optional.<SuppressionRow>empty();
            return select(dsl, suppressionId);
        });
    }

    @Override
    public List<SuppressionRow> list(boolean includeInactive, Instant now) {
        return transactions.inTransaction(dsl -> dsl.fetch("select " + COLUMNS + " from log_finding_suppression "
                + "where cast({0} as boolean) or (revoked_at is null and expires_at > {1}) order by created_at desc, suppression_id limit " + MAX_LIST,
                includeInactive, utc(now)).map(JooqLogSuppressionRepository::row));
    }

    @Override
    public Map<String, Reference> referencesFor(Collection<String> findingIds) {
        Map<String, Reference> out = new LinkedHashMap<>();
        if (findingIds.isEmpty()) return out;
        for (String id : findingIds) {
            if (!id.matches("[0-9a-f]{32}")) throw new IllegalArgumentException("finding id outside the closed character set");
        }
        String array = "{" + String.join(",", findingIds) + "}";
        return transactions.inTransaction(dsl -> {
            for (Record r : dsl.fetch("select distinct on (f.finding_id) f.finding_id, sp.suppression_id, sp.reason, sp.expires_at, "
                    + "(f.review_state = 'ACKNOWLEDGED') as acknowledged from log_finding f join log_finding_suppression sp on "
                    + HOLDS + " where f.finding_id = any(cast({0} as text[])) "
                    + "order by f.finding_id, sp.expires_at desc, sp.suppression_id", array)) {
                out.put(r.get("finding_id", String.class), new Reference(r.get("suppression_id", String.class),
                        r.get("reason", String.class), instant(r, "expires_at"), Boolean.TRUE.equals(r.get("acknowledged", Boolean.class))));
            }
            return out;
        });
    }

    @Override
    public Optional<String> deviceVendor(String deviceId) {
        return transactions.inTransaction(dsl -> dsl.fetchOptional("select vendor_hint from devices where device_id = {0}", deviceId)
                .map(r -> r.get("vendor_hint", String.class)).filter(v -> !v.isBlank()));
    }

    @Override
    public int cohortDevices(String vendor, String sourceKey) {
        return transactions.inTransaction(dsl -> dsl.fetchOne("select count(distinct c.device_id) as n from log_coverage c "
                + "join devices dv on dv.device_id = c.device_id where dv.vendor_hint = {0} and c.source_key = {1}",
                vendor, sourceKey).get("n", Integer.class));
    }

    @Override
    public Map<String, Integer> cohortVendors(String sourceKey) {
        return transactions.inTransaction(dsl -> {
            Map<String, Integer> out = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select dv.vendor_hint as vendor, count(distinct c.device_id) as n from log_coverage c "
                    + "join devices dv on dv.device_id = c.device_id where c.source_key = {0} and dv.vendor_hint is not null "
                    + "and dv.vendor_hint <> '' group by dv.vendor_hint order by dv.vendor_hint", sourceKey)) {
                out.put(r.get("vendor", String.class), r.get("n", Integer.class));
            }
            return out;
        });
    }

    private static Optional<SuppressionRow> select(DSLContext dsl, String id) {
        return dsl.fetchOptional("select " + COLUMNS + " from log_finding_suppression where suppression_id = {0}", id)
                .map(JooqLogSuppressionRepository::row);
    }

    private static SuppressionRow row(Record r) {
        String devices = "COHORT".equals(r.get("scope", String.class)) ? null : r.get("device_ids", String.class);
        return new SuppressionRow(r.get("suppression_id", String.class), r.get("rule_kind", String.class),
                r.get("rule_key", String.class), r.get("scope", String.class),
                devices == null || devices.isEmpty() ? List.of() : Arrays.asList(devices.split(",")),
                r.get("cohort_vendor", String.class), r.get("cohort_source_key", String.class), r.get("reason", String.class),
                r.get("created_by", String.class), instant(r, "created_at"), instant(r, "expires_at"),
                instant(r, "revoked_at"), r.get("revoked_by", String.class), r.get("revoke_reason", String.class));
    }

    private static Instant instant(Record r, String field) {
        OffsetDateTime v = r.get(field, OffsetDateTime.class);
        return v == null ? null : v.toInstant();
    }

    private static OffsetDateTime utc(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }
}
