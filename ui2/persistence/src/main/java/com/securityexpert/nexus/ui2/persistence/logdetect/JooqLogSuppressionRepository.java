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
    private static final String COLUMNS = "suppression_id, rule_kind, rule_key, array_to_string(device_ids, ',') as device_ids, "
            + "reason, created_by, created_at, expires_at, revoked_at, revoked_by, revoke_reason";

    /**
     * Whether the suppression {@code sp} (an active one) holds the finding {@code f}: the rule key names the finding's
     * marker (layer A) or template (layer B), the device is listed, and a layer-A finding of severity weight 1.0 (an S = 1.0
     * marker) is never held, whatever a row says (design section 7.3). Both aliases are fixed: {@code f} is
     * {@code log_finding}, {@code sp} is {@code log_finding_suppression}.
     */
    static final String HOLDS = "sp.revoked_at is null and sp.expires_at > now() and f.device_id = any(sp.device_ids) "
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
        return audited.inTransaction(actorFingerprint, SUPPRESS_ACTION, dsl -> {
            dsl.execute("insert into log_finding_suppression(suppression_id, rule_kind, rule_key, device_ids, reason, created_by, "
                    + "created_at, expires_at) values ({0}, {1}, {2}, cast({3} as text[]), {4}, {5}, {6}, {7})",
                    row.suppressionId(), row.ruleKind(), row.ruleKey(), "{" + String.join(",", row.deviceIds()) + "}",
                    row.reason(), actorFingerprint, utc(row.createdAt()), utc(row.expiresAt()));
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

    private static Optional<SuppressionRow> select(DSLContext dsl, String id) {
        return dsl.fetchOptional("select " + COLUMNS + " from log_finding_suppression where suppression_id = {0}", id)
                .map(JooqLogSuppressionRepository::row);
    }

    private static SuppressionRow row(Record r) {
        String devices = r.get("device_ids", String.class);
        return new SuppressionRow(r.get("suppression_id", String.class), r.get("rule_kind", String.class),
                r.get("rule_key", String.class), devices == null || devices.isEmpty() ? List.of() : Arrays.asList(devices.split(",")),
                r.get("reason", String.class), r.get("created_by", String.class), instant(r, "created_at"), instant(r, "expires_at"),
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
