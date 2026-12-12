package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.IntSupplier;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageSummaryRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.RuleRecord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.platform.RuleLabel;

/**
 * The removed rules of one policy's usage ledger (amendment section 7.4 "Rule removed": history kept and read-only, the rule appears under
 * removed rules with its last seen; section 11 and D15: the cumulative rows are kept {@code removal_retention_days} days after removal).
 * A rule the ledger recorded and the intake marked removed is listed, newest removal first, at most {@value #MAX_LISTED}; the rest is a count.
 *
 * <p><b>Label.</b> The ledger key is opaque (7.1) and carries no name. A label comes only from the rule history of the same policy: a
 * {@code removed} revision whose ledger key, built with {@link RouLedgerRuleKeys#key(String, String, String, String, String, String)} (the
 * function the intake uses) from the identity the revision kept, equals the record's key. Never by name: a re-created rule has a new key and
 * never inherits an old label (7.4 "Rule re-created"). A record with no such revision, and every name-fallback record, has no label.</p>
 *
 * <p>The answer holds no ledger key, digest or gateway value. Every value is a ledger day, a count or a rule label. A read that fails gives
 * {@code {unreadable: true}}, never an empty list. No clock is read here: the one instant the history is read up to comes in.</p>
 */
@Service
public class RouLedgerRemovedRules {
    /** Rules listed at most; the rest are counted in {@code notShown}. */
    static final int MAX_LISTED = 50;
    /** History pages read at most (of {@value PAGE} revisions each). */
    static final int MAX_PAGES = 10;
    static final int PAGE = 500;
    private static final String HISTORY_UUID_PREFIX = "uuid:";

    /** What a {@code removed} history revision kept of the rule: the history key, the stored rule id and the label parts. */
    record Removal(String historyKey, String ruleId, String number, String name, String comment) {}

    /** The {@code removed} revisions of one policy, newest first, read up to {@code to}. */
    interface History {
        List<Removal> removals(String policyId, Instant to);
    }

    private final RouLedgerRepository repository;
    private final History history;
    private final IntSupplier removalDays;

    @Autowired
    public RouLedgerRemovedRules(TransactionBoundary transactions, RouLedgerSettingsService settings) {
        this(new JooqRouLedgerRepository(transactions), new RepositoryHistory(new PolicyChangeRepository(transactions)),
            () -> settings.retention().removalDays());
    }

    RouLedgerRemovedRules(RouLedgerRepository repository, History history, IntSupplier removalDays) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.history = Objects.requireNonNull(history, "history");
        this.removalDays = Objects.requireNonNull(removalDays, "removalDays");
    }

    /** The block {@code removedRules} of the ledger summary for one policy of vendor {@code vendor}; {@code readUpTo} bounds the history read. */
    public Map<String, Object> read(String scope, String vendor, Instant readUpTo) {
        try {
            return build(scope, vendor, readUpTo);
        } catch (RuntimeException failure) {
            // The failure class only: a message may carry a value.
            System.getLogger(RouLedgerRemovedRules.class.getName()).log(System.Logger.Level.WARNING,
                "[ROU_LEDGER_REMOVED_RULES] unreadable (" + failure.getClass().getSimpleName() + ")");
            return Map.of("unreadable", true);
        }
    }

    private Map<String, Object> build(String scope, String vendor, Instant readUpTo) {
        List<RuleRecord> removed = repository.rules(scope).stream().filter(r -> r.removedOn() != null)
            .sorted(Comparator.comparing(RuleRecord::removedOn).reversed().thenComparing(RuleRecord::ruleKey)).toList();
        Integer keptDays = keptDays();
        List<RuleRecord> listed = removed.subList(0, Math.min(MAX_LISTED, removed.size()));
        Map<String, CoverageSummaryRow> coverage = new HashMap<>();
        Map<String, Removal> labelled = new HashMap<>();
        if (!listed.isEmpty()) {
            for (CoverageSummaryRow row : repository.coverageSummary(scope)) coverage.put(row.ruleKey(), row);
            for (Removal removal : history.removals(scope, readUpTo)) {
                // The history keeps the identity under its own key ("uuid:" and the vendor value); the ledger key is rebuilt from it.
                String uuid = removal.historyKey() != null && removal.historyKey().startsWith(HISTORY_UUID_PREFIX)
                    ? removal.historyKey().substring(HISTORY_UUID_PREFIX.length()) : null;
                RouLedgerRuleKeys.key(vendor, scope, uuid, removal.ruleId(), null, null)
                    .filter(keyed -> !keyed.identityFallback()).ifPresent(keyed -> labelled.putIfAbsent(keyed.key(), removal));
            }
        }
        List<Map<String, Object>> rules = new ArrayList<>();
        for (RuleRecord record : listed) rules.add(one(record, repository.usage(scope, record.ruleKey()), coverage.get(record.ruleKey()),
            record.identityFallback() ? null : labelled.get(record.ruleKey()), keptDays));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rules", rules);
        out.put("notShown", removed.size() - listed.size());
        out.put("removalRetentionDays", keptDays);
        return out;
    }

    /** Presentation hint of amendment 7.4 "Rule re-created": the latest removal day among the removed rules that carried the name, and how many did. */
    public record SameNameHint(LocalDate removedOn, int count) {}

    /**
     * The removed ledger rules, other than the one with key {@code ownKey}, whose rule history carried exactly the name {@code name} (both
     * trimmed; no case folding, no similarity, no number match): the newest removal day and the count, or empty. Presentation only (7.4):
     * a name is never a join key, so nothing of the removed rule's history is returned, and a name-fallback record never counts. A history
     * that cannot be read, or any other failure, gives empty: "no hint", never an error and never a guess. {@code readUpTo} bounds the history
     * read like {@link #read}; no clock is read here.
     */
    public Optional<SameNameHint> sameNameHint(String scope, String vendor, String name, String ownKey, Instant readUpTo) {
        if (name == null || name.isBlank()) return Optional.empty();
        try {
            String wanted = name.trim();
            Map<String, LocalDate> candidates = new HashMap<>();
            for (RuleRecord record : repository.rules(scope)) {
                if (record.removedOn() != null && !record.identityFallback() && !record.ruleKey().equals(ownKey)) candidates.put(record.ruleKey(), record.removedOn());
            }
            if (candidates.isEmpty()) return Optional.empty();
            Map<String, LocalDate> matched = new HashMap<>();
            for (Removal removal : history.removals(scope, readUpTo)) {
                if (removal.name() == null || !wanted.equals(removal.name().trim())) continue;
                String uuid = removal.historyKey() != null && removal.historyKey().startsWith(HISTORY_UUID_PREFIX)
                    ? removal.historyKey().substring(HISTORY_UUID_PREFIX.length()) : null;
                RouLedgerRuleKeys.key(vendor, scope, uuid, removal.ruleId(), null, null).filter(keyed -> !keyed.identityFallback())
                    .map(RouLedgerRuleKeys.Keyed::key).filter(candidates::containsKey).ifPresent(key -> matched.put(key, candidates.get(key)));
            }
            return matched.isEmpty() ? Optional.empty()
                : Optional.of(new SameNameHint(matched.values().stream().max(Comparator.naturalOrder()).orElseThrow(), matched.size()));
        } catch (RuntimeException failure) {
            System.getLogger(RouLedgerRemovedRules.class.getName()).log(System.Logger.Level.WARNING,
                "[ROU_LEDGER_REMOVED_RULES] name hint unreadable (" + failure.getClass().getSimpleName() + ")");
            return Optional.empty();
        }
    }

    private Integer keptDays() {
        try { return removalDays.getAsInt(); }
        catch (RuntimeException unreadable) { return null; }
    }

    private static Map<String, Object> one(RuleRecord record, List<UsageRow> usage, CoverageSummaryRow coverage, Removal removal, Integer keptDays) {
        UsageRow row = usage.stream().filter(u -> u.dimension() == Dimension.RULE).findFirst().orElse(null);
        String label = removal == null ? null : RuleLabel.of(removal.number(), removal.name(), removal.comment());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("label", label == null || label.isBlank() ? null : label);
        out.put("removedOn", record.removedOn().toString());
        out.put("addedOn", record.addedOn() == null ? null : record.addedOn().toString());
        out.put("lastSeenInLogs", row == null || row.lastSeen() == null ? null : row.lastSeen().atOffset(ZoneOffset.UTC).toLocalDate().toString());
        out.put("daysSeen", row == null ? null : row.daysSeen());
        out.put("flowCount", row == null ? null : row.flowCount());
        // Covered days of the rule before it was removed (no coverage is written after the removal); null when the ledger holds no coverage row.
        out.put("coveredDays", coverage == null ? null : coverage.coveredDays());
        LocalDate until = keptDays == null ? null : record.removedOn().plusDays(keptDays);
        out.put("keptUntil", until == null ? null : until.toString());
        out.put("identityFallback", record.identityFallback());
        return out;
    }

    /** The production history: the removed revisions of {@link PolicyChangeRepository}, a rule's label parts read from the revision's own changes. */
    static final class RepositoryHistory implements History {
        private static final ObjectMapper JSON = new ObjectMapper();
        private final PolicyChangeRepository repository;

        RepositoryHistory(PolicyChangeRepository repository) {
            this.repository = repository;
        }

        @Override public List<Removal> removals(String policyId, Instant to) {
            var filter = new PolicyChangeRepository.Filter(Instant.EPOCH, to, policyId, "", "removed", "", false);
            long ceiling = repository.ceiling();
            List<Removal> out = new ArrayList<>();
            PolicyChangeRepository.Position position = null;
            for (int page = 0; page < MAX_PAGES; page++) {
                List<PolicyChangeRepository.Row> rows = repository.rows(filter, ceiling, position);
                if (rows.isEmpty()) break;
                for (PolicyChangeRepository.Row row : rows) out.add(removal(row));
                PolicyChangeRepository.Row last = rows.get(rows.size() - 1);
                position = new PolicyChangeRepository.Position(Instant.parse(last.time()), last.revision());
                if (rows.size() < PAGE) break;
            }
            return out;
        }

        private static Removal removal(PolicyChangeRepository.Row row) {
            String number = row.number() == null ? null : String.valueOf(row.number()), name = row.name(), comment = null;
            try {
                List<Map<String, Object>> changes = JSON.readValue(row.changes(), new TypeReference<>() {});
                for (Map<String, Object> change : changes) {
                    Object value = change.get("before") != null ? change.get("before") : change.get("after");
                    if (value == null) continue;
                    switch (String.valueOf(change.get("field"))) {
                        case "number" -> number = String.valueOf(value);
                        case "name" -> name = String.valueOf(value);
                        case "comment" -> comment = String.valueOf(value);
                        default -> { }
                    }
                }
            } catch (java.io.IOException | RuntimeException unreadable) {
                // The parts the row itself carries stay; nothing is guessed.
            }
            return new Removal(row.ruleKey(), row.ruleId(), number, name, comment);
        }
    }
}
