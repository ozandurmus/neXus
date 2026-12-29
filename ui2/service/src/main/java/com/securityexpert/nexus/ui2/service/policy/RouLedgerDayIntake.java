package com.securityexpert.nexus.ui2.service.policy;

import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DailyRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.MemberFact;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.RuleRecord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UploadOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UploadResult;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The day intake of the rule object usage ledger, variant S1 (amendment sections 6.1-6.3, 6.7, 7.1-7.3, 8, 9; step L5): the first writer
 * of the ledger. It reads one uploaded day that the log platform already aggregated (a row = rule identity, gateway identity, source,
 * destination, service, count, first time, last time), entirely in memory, and keeps only ledger facts: the registry counts, the daily
 * per-rule and per-object aggregates, the rule and member identity facts and a SHA-256 digest of the decompressed bytes. No row, header,
 * column mapping or file is persisted (ROU-L1).
 *
 * <ul>
 * <li><b>The day.</b> The ledger time zone is one installation setting (UTC by default, D8). Every valid row's first and last time must
 * fall on one calendar day of that zone, or the whole upload is {@link Outcome#DAY_MISMATCH} (ROU-L3).</li>
 * <li><b>The gateways.</b> The covered set comes from the log's own gateway identities ({@link RouLedgerDayCoverage}, PO 2026-11-30 22:10):
 * there is no manifest and no operator selection. A row naming a gateway without a confirmed alias, or one that is not enrolled for this
 * policy, is counted and never attributed. A day that covers no gateway is not stored ({@link Outcome#NO_COVERED_GATEWAY}).</li>
 * <li><b>The rule.</b> A row belongs to a rule only when its rule value resolves to exactly one rule of this policy's security rulebases
 * (id, uuid or name, exact equality, as the one-off analysis does); an empty, ambiguous or unusable value is unattributable, and a well
 * formed value that no rule of the policy holds is counted as not in the snapshot (6.7). The ledger key is the vendor's stable identity
 * ({@link RouLedgerRuleKeys}).</li>
 * <li><b>The objects.</b> The per-object states are the one-rule usage list of {@link OfflineAnalysis}, judged on each object's own
 * address or service set; only {@code USED} objects get a daily row.</li>
 * <li><b>Idempotency.</b> {@link RouLedgerRepository#putUpload} decides ACCEPTED, SUPERSEDED, ALREADY_INGESTED, DAY_OVERLAP and DAY_SEALED
 * in one transaction (D2, ROU-L2).</li>
 * </ul>
 *
 * <p><b>Observed value sets</b> (section 10, D15; step L9): for every attributed rule and each of the source, destination and service cells
 * the day's observed values are compressed to ranges ({@link RouObservedValueSets}) and stored sealed with the artefact cipher, next to the
 * daily rows and in the same transaction, so a superseding upload replaces them. Without the artefact key the upload keeps everything else and
 * stores no value set (never a plain one); {@link Result#valueSetsStored()} says which.</p>
 *
 * <p>Out of this step: the S2 marginals variant and the source collapse prefix (the PO is still designing the volume method).</p>
 */
@Service
public class RouLedgerDayIntake {
    /** Distinct (rule, value) aggregates kept in memory per upload; the one-off analysis bound, kept for the ledger (record 5.5). */
    static final int MAX_AGGREGATES = 500_000;
    /** Distinct gateway values per upload; a policy enrols at most 200 gateways (registry CHECK), so more values than this is not a gateway export. */
    static final int MAX_GATEWAY_VALUES = 1_000;
    /** What every LIMIT_EXCEEDED answer tells the operator (PO 2026-12-02): the limits stay per file, so a larger day goes in as several files. */
    public static final String SPLIT_ADVICE = "split this day's export by gateway (origin) and upload the parts together";
    static final String ACTOR_FALLBACK = "system:rou-ledger-intake";
    private static final System.Logger LOG = System.getLogger(RouLedgerDayIntake.class.getName());
    private static final Pattern PORT = Pattern.compile("[0-9]{1,5}"), PROTOCOL = Pattern.compile("[a-z0-9-]{1,20}");
    private static final Pattern SAFE_DETAIL = Pattern.compile("[A-Z_]+: [A-Za-z0-9 ,;./()-]+");
    private static final Set<String> TCP_UDP = Set.of("tcp", "udp");

    /** The closed words an upload answers with: the repository's five, then the refusals and the named reasons nothing was stored. */
    public enum Outcome {
        ACCEPTED, SUPERSEDED, ALREADY_INGESTED, DAY_OVERLAP, DAY_SEALED,
        DAY_MISMATCH, LIMIT_EXCEEDED, NO_COVERED_GATEWAY, EMPTY_DAY, UNREADABLE, MAPPING_INCOMPLETE, VENDOR_NOT_EVALUABLE, POLICY_NOT_FOUND
    }

    /** The four limits that stop one file (ROU-L14): the structured answer behind the {@code LIMIT_EXCEEDED: <word>} prefix of a refusal reason. */
    public enum Limit { ROWS, BYTES, AGGREGATES, GATEWAY_VALUES }

    /** Recomputes the rule-day coverage words of one day after an upload was ACCEPTED or SUPERSEDED (G1455, RouCoverageService.recomputeDay). */
    public interface CoverageRecompute {
        void recomputeDay(String actor, String scope, LocalDate day);
    }

    /**
     * What one upload did. Counts only: no gateway value, rule value, row or digest. {@code reason} is a closed word or a fixed refusal
     * text, never an echo of the file. {@code limit} names the limit that stopped a {@link Outcome#LIMIT_EXCEEDED} file and {@code limitValue}
     * the number in force at that moment (the stored setting for rows and bytes, the constant for the other two); both are absent (null, 0) otherwise.
     */
    public record Result(Outcome outcome, String uploadId, LocalDate day, long rows, long attributedRows, long unattributableRows,
            long notInSnapshotRows, long dayMismatchRows, Map<String, Long> invalidByReason, int coveredGateways, int unresolvedGatewayValues,
            int notEnrolledGatewayValues, boolean identityFactsRecorded, boolean coverageRecomputed, String reason, boolean valueSetsStored,
            Limit limit, long limitValue) {
        /** An upload that no limit stopped: {@code limit} is absent and {@code limitValue} is 0. */
        public Result(Outcome outcome, String uploadId, LocalDate day, long rows, long attributedRows, long unattributableRows,
                long notInSnapshotRows, long dayMismatchRows, Map<String, Long> invalidByReason, int coveredGateways, int unresolvedGatewayValues,
                int notEnrolledGatewayValues, boolean identityFactsRecorded, boolean coverageRecomputed, String reason, boolean valueSetsStored) {
            this(outcome, uploadId, day, rows, attributedRows, unattributableRows, notInSnapshotRows, dayMismatchRows, invalidByReason, coveredGateways,
                unresolvedGatewayValues, notEnrolledGatewayValues, identityFactsRecorded, coverageRecomputed, reason, valueSetsStored, null, 0);
        }
        /** A result that stored no value set (every refusal; an upload whose value sets the caller does not report). */
        public Result(Outcome outcome, String uploadId, LocalDate day, long rows, long attributedRows, long unattributableRows,
                long notInSnapshotRows, long dayMismatchRows, Map<String, Long> invalidByReason, int coveredGateways, int unresolvedGatewayValues,
                int notEnrolledGatewayValues, boolean identityFactsRecorded, boolean coverageRecomputed, String reason) {
            this(outcome, uploadId, day, rows, attributedRows, unattributableRows, notInSnapshotRows, dayMismatchRows, invalidByReason, coveredGateways,
                unresolvedGatewayValues, notEnrolledGatewayValues, identityFactsRecorded, coverageRecomputed, reason, false, null, 0);
        }
        static Result refused(Outcome outcome, String reason) {
            return new Result(outcome, null, null, 0, 0, 0, 0, 0, Map.of(), 0, 0, 0, false, false, reason);
        }
    }

    private final PolicyQueryService policies;
    private final RouLedgerRepository repository;
    private final Clock clock;
    private final ZoneId zone;
    /** The limits are read once at the start of each upload and kept for all of it: a setting changed mid-stream applies to the next upload. */
    private volatile Supplier<LedgerUploadLimits.Current> limits;
    /** The distinct-aggregate cap one upload runs under: {@link #MAX_AGGREGATES} in production (a constant, not a setting); a test lowers it to reach the cap without half a million rows. */
    private volatile int maxAggregates = MAX_AGGREGATES;
    private volatile CoverageRecompute coverage;
    /** The most ranges one rule x cell x day keeps in an observed value set: the operator setting, read at the start of each day's value sets. */
    private volatile java.util.function.IntSupplier valueSetMaxEntries = () -> LedgerEvidenceThresholds.DEFAULT_VALUE_SET_MAX_ENTRIES;
    /** The sealer of the observed value sets; empty (the default) means the artefact key is not available and no value set is stored. */
    private volatile Supplier<Optional<ObservedValueSetSealer>> sealers = Optional::empty;

    @Autowired
    public RouLedgerDayIntake(PolicyQueryService policies, TransactionBoundary transactions,
            @Value("${ui2.rou-ledger.time-zone:UTC}") String ledgerZone) {
        this(policies, new JooqRouLedgerRepository(transactions), Clock.systemUTC(), ZoneId.of(ledgerZone));
    }

    RouLedgerDayIntake(PolicyQueryService policies, RouLedgerRepository repository, Clock clock, ZoneId zone) {
        this(policies, repository, clock, zone, LedgerUploadLimits.MAX_ROWS);
    }

    /** {@code maxRows} is {@link LedgerUploadLimits#MAX_ROWS} in production; a test passes a small figure to reach the limit without ten million rows. */
    RouLedgerDayIntake(PolicyQueryService policies, RouLedgerRepository repository, Clock clock, ZoneId zone, long maxRows) {
        this(policies, repository, clock, zone, () -> new LedgerUploadLimits.Current(maxRows, LedgerUploadLimits.MAX_BYTES,
            LedgerUploadLimits.MAX_COMPRESSED_BYTES, LedgerUploadLimits.Source.DEFAULT));
    }

    /** {@code limits} is read once at the start of each upload; in production it is the cached settings read. */
    RouLedgerDayIntake(PolicyQueryService policies, RouLedgerRepository repository, Clock clock, ZoneId zone,
            Supplier<LedgerUploadLimits.Current> limits) {
        this.limits = Objects.requireNonNull(limits, "limits");
        this.policies = Objects.requireNonNull(policies, "policies");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.zone = Objects.requireNonNull(zone, "zone");
    }

    /** The stored upload limits (a security_admin setting); without it the defaults apply, exactly as before the setting existed. */
    @Autowired(required = false)
    public void setSettings(RouLedgerSettingsService settings) {
        this.limits = settings;
        this.valueSetMaxEntries = () -> settings.evidence().valueSetMaxEntries();
    }

    /** Test seam: the cell cap of the observed value sets. */
    void useValueSetMaxEntries(java.util.function.IntSupplier maxEntries) {
        this.valueSetMaxEntries = Objects.requireNonNull(maxEntries, "maxEntries");
    }

    /** The artefact-cipher sealer of the observed value sets (D15); without the bean no value set is stored. */
    @Autowired(required = false)
    public void setValueSetSealer(ObservedValueSetSealerSource source) {
        this.sealers = source::sealer;
    }

    /** Test seam: a sealer (or none) for the observed value sets. */
    void useValueSetSealer(Supplier<Optional<ObservedValueSetSealer>> sealers) {
        this.sealers = Objects.requireNonNull(sealers, "sealers");
    }

    @Autowired(required = false)
    public void setCoverageRecompute(CoverageRecompute coverage) {
        this.coverage = coverage;
    }

    /** Test seam, like the {@code maxRows} constructor: lowers the aggregate cap of this intake; the answer then reports the cap actually in force. */
    void setMaxAggregates(int cap) { this.maxAggregates = cap; }

    /** The one-rule bookkeeping of an upload: its ledger key, the aggregated traffic and the rule-level span. */
    private static final class RuleDay {
        final RouLedgerRuleKeys.KeyedRule rule; final OfflineAnalysis.Traffic traffic;
        long flows; Instant first, last;
        /** True when a row of the rule could not be fed to the object intervals (IPv6, another protocol): its observed value sets would miss it. */
        boolean unmatchable;
        RuleDay(RouLedgerRuleKeys.KeyedRule rule) { this.rule = rule; this.traffic = new OfflineAnalysis.Traffic(rule.section(), rule.rule()); }
    }

    private static final class LimitExceeded extends RuntimeException {
        final Limit limit;
        LimitExceeded(Limit limit) { super(limit.name(), null, false, false); this.limit = limit; }
    }

    /**
     * Reads one decompressed S1 day for the policy {@code policyId} and records it. {@code mapping} names the columns exactly as the one-off
     * upload does ({@code source}, {@code destination}, {@code port}, {@code protocol}, {@code count}); the ledger needs {@code rule} (the rule
     * identity), {@code device} (the gateway identity) and {@code time} (the first time; {@code lastTime} the last, equal to the first when absent).
     * The stream is read once and never kept. An {@link IOException} of the stream itself is not handled here.
     */
    public Result ingest(String actor, String policyId, InputStream decompressed, Map<String, String> mapping) throws IOException {
        String uploader = actor == null || actor.isBlank() ? ACTOR_FALLBACK : actor;
        final LedgerUploadLimits.Current limits = this.limits.get();
        final int maxAggregates = this.maxAggregates;
        Optional<PolicySnapshot> found = policies.find(policyId);
        if (found.isEmpty()) return Result.refused(Outcome.POLICY_NOT_FOUND, "POLICY_NOT_FOUND");
        PolicySnapshot snapshot = found.get();
        if (!RouLedgerRuleKeys.evaluable(snapshot.metadata().vendor())) {
            return Result.refused(Outcome.VENDOR_NOT_EVALUABLE, "VENDOR_NOT_EVALUABLE: this vendor has no stable rule identity for the ledger");
        }
        if (mapping == null || !mapping.containsKey("rule") || !mapping.containsKey("device") || !mapping.containsKey("time")) {
            return Result.refused(Outcome.MAPPING_INCOMPLETE, "MAPPING_INCOMPLETE: map the rule, gateway (device) and time columns");
        }
        MessageDigest digest;
        try { digest = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException("SHA-256 is part of every Java runtime", impossible); }
        Set<String> enrolled = new HashSet<>();
        for (var target : snapshot.metadata().targets()) if (target.deviceId() != null && !target.deviceId().isEmpty()) enrolled.add(target.deviceId());
        Map<String, Optional<String>> aliasMemo = new HashMap<>();
        java.util.function.Function<String, Optional<String>> alias = value ->
            aliasMemo.computeIfAbsent(value, v -> repository.resolveAlias(policyId, v));

        Map<String, RouLedgerRuleKeys.KeyedRule> keyed = RouLedgerRuleKeys.keyedRules(snapshot);
        Map<String, Set<String>> names = new HashMap<>();
        Map<String, String> ledgerKeyByRuleId = new HashMap<>();
        keyed.forEach((key, rule) -> ledgerKeyByRuleId.put(rule.rule().id(), key));
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                names.computeIfAbsent(rule.id(), k -> new HashSet<>()).add(rule.id());
                if (rule.uuid() != null && !rule.uuid().isBlank()) names.computeIfAbsent(rule.uuid(), k -> new HashSet<>()).add(rule.id());
                if (rule.name() != null && !rule.name().isBlank()) names.computeIfAbsent(rule.name(), k -> new HashSet<>()).add(rule.id());
            }
        }

        long rows = 0, attributed = 0, unattributable = 0, notInSnapshot = 0, mismatch = 0, aggregates = 0;
        Map<String, Long> invalid = new TreeMap<>();
        Map<String, RuleDay> perRule = new LinkedHashMap<>();
        Set<String> gatewayValues = new HashSet<>();
        LocalDate day = null;
        try {
            var counted = new CountingStream(new DigestInputStream(decompressed, digest), limits.maxBytes());
            var csv = new OfflineCsv(counted, Long.MAX_VALUE);
            List<String> headers = csv.next();
            Map<String, Integer> columns = OfflineCsv.mapping(headers, mapping);
            List<String> row;
            while ((row = csv.next()) != null) {
                if (++rows > limits.maxRows()) throw new LimitExceeded(Limit.ROWS);
                if (Thread.currentThread().isInterrupted()) throw new IOException("ANALYSIS_INTERRUPTED");
                long count; Instant first, last; String source, destination, port, protocol;
                try {
                    if (row.size() != headers.size()) throw new OfflineAnalysis.RowProblem("column count mismatch");
                    count = OfflineAnalysis.count(OfflineAnalysis.value(row, columns, "count"), columns.containsKey("count"));
                    first = OfflineAnalysis.time(OfflineAnalysis.value(row, columns, "time"), true);
                    last = columns.containsKey("lastTime") ? OfflineAnalysis.time(OfflineAnalysis.value(row, columns, "lastTime"), true) : first;
                    if (last.isBefore(first)) throw new OfflineAnalysis.RowProblem("invalid time (last before first)");
                    source = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "source"));
                    destination = OfflineAnalysis.address(OfflineAnalysis.value(row, columns, "destination"));
                    port = OfflineAnalysis.value(row, columns, "port");
                    if (!PORT.matcher(port).matches() || Integer.parseInt(port) > 65535) throw new OfflineAnalysis.RowProblem("invalid destination port");
                    port = Integer.toString(Integer.parseInt(port));
                    protocol = OfflineAnalysis.value(row, columns, "protocol").toLowerCase(java.util.Locale.ROOT);
                    if (protocol.equals("6")) protocol = "tcp"; if (protocol.equals("17")) protocol = "udp";
                    if (!PROTOCOL.matcher(protocol).matches()) throw new OfflineAnalysis.RowProblem("invalid protocol");
                } catch (OfflineAnalysis.RowProblem bad) { invalid.merge(reasonWord(bad.getMessage()), 1L, Long::sum); continue; }
                // One day (6.1): the first valid row names it; a row on another day, or spanning midnight, refuses the whole upload below.
                LocalDate firstDay = first.atZone(zone).toLocalDate(), lastDay = last.atZone(zone).toLocalDate();
                if (day == null && firstDay.equals(lastDay)) day = firstDay;
                if (day == null || !firstDay.equals(day) || !lastDay.equals(day)) { mismatch++; continue; }
                if (mismatch > 0) continue;
                // The gateway named by the log itself (the exact value, never trimmed): it is coverage evidence even when the row is later not attributable.
                String gateway = OfflineAnalysis.rawValue(row, columns, "device");
                if (gateway.isEmpty()) { invalid.merge("GATEWAY_MISSING", 1L, Long::sum); continue; }
                if (gatewayValues.add(gateway) && gatewayValues.size() > MAX_GATEWAY_VALUES) throw new LimitExceeded(Limit.GATEWAY_VALUES);
                Optional<String> device = alias.apply(gateway);
                if (device.isEmpty()) { invalid.merge("GATEWAY_NOT_CONFIRMED", 1L, Long::sum); continue; }
                if (!enrolled.contains(device.get())) { invalid.merge("GATEWAY_NOT_ENROLLED", 1L, Long::sum); continue; }
                String ruleValue = OfflineAnalysis.rawValue(row, columns, "rule");
                if (ruleValue.isEmpty() || ruleValue.length() > 512 || ruleValue.chars().anyMatch(Character::isISOControl)) { unattributable++; continue; }
                Set<String> hit = names.get(ruleValue);
                if (hit == null) { notInSnapshot++; continue; }
                String ledgerKey = hit.size() == 1 ? ledgerKeyByRuleId.get(hit.iterator().next()) : null;
                if (ledgerKey == null) { unattributable++; continue; }
                attributed++;
                RuleDay ruleDay = perRule.computeIfAbsent(ledgerKey, k -> new RuleDay(keyed.get(k)));
                ruleDay.flows += count;
                if (ruleDay.first == null || first.isBefore(ruleDay.first)) ruleDay.first = first;
                if (ruleDay.last == null || last.isAfter(ruleDay.last)) ruleDay.last = last;
                if (source.contains(":") || destination.contains(":") || !TCP_UDP.contains(protocol)) {
                    // Counted for the rule, but no object interval can take it: the day cannot call an object of this rule unused on this evidence.
                    invalid.merge("OBJECT_NOT_MATCHABLE", 1L, Long::sum);
                    ruleDay.unmatchable = true;
                    continue;
                }
                aggregates += OfflineAnalysis.feedSpan(ruleDay.traffic, count, first, last, source, destination, protocol, port);
                if (aggregates > maxAggregates) throw new LimitExceeded(Limit.AGGREGATES);
            }
        } catch (LimitExceeded limit) {
            return new Result(Outcome.LIMIT_EXCEEDED, null, day, rows, 0, 0, 0, 0, Map.of(), 0, 0, 0, false, false,
                "LIMIT_EXCEEDED: " + limit.getMessage() + ": " + SPLIT_ADVICE, false, limit.limit, valueInForce(limit.limit, limits, maxAggregates));
        } catch (IllegalArgumentException invalidInput) {
            // An unreadable file gives no coverage for any gateway (UNKNOWN / fail-closed): nothing is derived and nothing is stored.
            String message = invalidInput.getMessage();
            if (message != null && message.startsWith("LIMIT_EXCEEDED")) return Result.refused(Outcome.LIMIT_EXCEEDED, message + ": " + SPLIT_ADVICE);
            boolean mappingProblem = message != null && (message.startsWith("CSV_MAPPING") || message.startsWith("CSV_HEADER"));
            return Result.refused(mappingProblem ? Outcome.MAPPING_INCOMPLETE : Outcome.UNREADABLE,
                message != null && SAFE_DETAIL.matcher(message).matches() ? message : "CSV_INVALID");
        }
        if (rows == 0) return Result.refused(Outcome.UNREADABLE, "CSV_EMPTY: at least one data row is required");
        if (mismatch > 0) {
            return new Result(Outcome.DAY_MISMATCH, null, day, rows, 0, 0, 0, mismatch, Map.of(), 0, 0, 0, false, false,
                "DAY_MISMATCH: every row's first and last time must fall on one day of the ledger time zone");
        }
        if (day == null) return new Result(Outcome.EMPTY_DAY, null, null, rows, 0, 0, 0, 0, Map.copyOf(invalid), 0, 0, 0, false, false,
            "EMPTY_DAY: no row of the file could be read");
        RouLedgerDayCoverage.Result covered = RouLedgerDayCoverage.derive(enrolled, gatewayValues, alias, true);
        List<String> gateways = covered.coveredGateways();
        if (gateways.isEmpty()) {
            return new Result(Outcome.NO_COVERED_GATEWAY, null, day, rows, 0, unattributable, notInSnapshot, 0, Map.copyOf(invalid), 0,
                covered.unresolvedValues(), covered.notEnrolledValues(), false, false,
                "NO_COVERED_GATEWAY: no gateway value of the file has a confirmed alias to a gateway of this policy");
        }
        List<DailyRow> daily = dailyRows(snapshot, perRule);
        String digestHex = HexFormat.of().formatHex(digest.digest());
        String uploadId = UUID.randomUUID().toString();
        Upload upload = new Upload(uploadId, policyId, day, gateways, "S1", null, null, zone.getId(), digestHex, null, rows, attributed,
            unattributable, notInSnapshot, invalid);
        LocalDate today = clock.instant().atZone(zone).toLocalDate();
        List<ValueSetRow> valueSets = observedValueSets(perRule);
        UploadResult stored = repository.putUpload(uploader, upload, gateways, daily, valueSets == null ? List.of() : valueSets, today);
        UploadOutcome outcome = stored.outcome();
        boolean facts = false, recomputed = false;
        if (outcome == UploadOutcome.ACCEPTED || outcome == UploadOutcome.SUPERSEDED) {
            // The upload is already stored; a failure below is reported, never hidden, and the next upload repeats both steps.
            try { recordIdentityFacts(uploader, policyId, snapshot, keyed, day); facts = true; }
            catch (RuntimeException failure) { LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER_INTAKE] identity facts failed (" + failure.getClass().getSimpleName() + ")"); }
            CoverageRecompute recompute = coverage;
            if (recompute != null) {
                try { recompute.recomputeDay(uploader, policyId, day); recomputed = true; }
                catch (RuntimeException failure) {
                    LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER_INTAKE] coverage recompute failed (" + failure.getClass().getSimpleName() + ")");
                    clearCoverage(uploader, policyId, day);
                }
            }
        }
        boolean keepsId = outcome == UploadOutcome.ACCEPTED || outcome == UploadOutcome.SUPERSEDED || outcome == UploadOutcome.ALREADY_INGESTED;
        return new Result(Outcome.valueOf(outcome.name()), keepsId ? stored.uploadId() : null, day, rows, attributed, unattributable, notInSnapshot, 0,
            Map.copyOf(invalid), gateways.size(), covered.unresolvedValues(), covered.notEnrolledValues(), facts, recomputed, outcome.name(),
            valueSets != null && (outcome == UploadOutcome.ACCEPTED || outcome == UploadOutcome.SUPERSEDED));
    }

    /**
     * A day whose words could not be recomputed has no word at all (not computed), never one that rested on the uploads as they were before:
     * a superseded or a further file changed them. The stored upload is untouched.
     */
    private void clearCoverage(String actor, String scope, LocalDate day) {
        try { repository.replaceCoverage(actor, scope, day, List.of()); }
        catch (RuntimeException failure) { LOG.log(System.Logger.Level.WARNING, "[ROU_LEDGER_INTAKE] coverage clear failed (" + failure.getClass().getSimpleName() + ")"); }
    }

    /**
     * The sealed value set rows of the day, or null when none can be stored (no artefact key, or a set could not be sealed): the rest of
     * the upload is stored all the same, and a plain value set is never the fallback.
     */
    private List<ValueSetRow> observedValueSets(Map<String, RuleDay> perRule) {
        Optional<ObservedValueSetSealer> sealer;
        try { sealer = sealers.get(); } catch (RuntimeException unavailable) { return null; }
        if (sealer.isEmpty()) return null;
        Map<String, OfflineAnalysis.Traffic> traffic = new LinkedHashMap<>();
        Set<String> incomplete = new HashSet<>();
        perRule.forEach((key, day) -> { traffic.put(key, day.traffic); if (day.unmatchable) incomplete.add(key); });
        return RouObservedValueSets.build(traffic, incomplete, sealer.get(), valueSetMaxEntries.getAsInt()).orElse(null);
    }

    /** The daily rows: one RULE row per rule that carried a row, and one row per USED object of it (7.2; a group is one row, reached twice or not). */
    private static List<DailyRow> dailyRows(PolicySnapshot snapshot, Map<String, RuleDay> perRule) {
        List<DailyRow> out = new ArrayList<>();
        for (var entry : perRule.entrySet()) {
            RuleDay day = entry.getValue();
            if (day.flows <= 0 || day.first == null) continue;
            out.add(new DailyRow(entry.getKey(), Dimension.RULE, "", day.flows, day.first, day.last));
            Set<String> seen = new HashSet<>();
            for (Map<String, Object> usage : OfflineAnalysis.Usage.list(snapshot, day.traffic, null, 0, 0)) {
                if (!"USED".equals(usage.get("state")) || !(usage.get("firstSeen") instanceof String from) || !(usage.get("lastSeen") instanceof String to)) continue;
                String objectId = (String) usage.get("objectId");
                Dimension dimension = switch ((String) usage.get("dimension")) {
                    case "source" -> Dimension.SOURCE; case "destination" -> Dimension.DESTINATION; default -> Dimension.SERVICE;
                };
                long flows = ((Number) usage.get("flowCount")).longValue();
                if (flows <= 0 || objectId.isEmpty() || !seen.add(dimension + "\u001f" + objectId)) continue;
                out.add(new DailyRow(entry.getKey(), dimension, objectId, flows, Instant.parse(from), Instant.parse(to)));
            }
        }
        return out;
    }

    /**
     * Rule and member add and removal facts against the snapshot the day was attributed with (7.2, 7.3, 7.4; ROU-L7). A rule or member new to
     * the ledger is recorded with the upload's day; a removed one keeps its history and is marked removed; a re-added one restarts its
     * memberSince. A snapshot with collection failures removes nothing: a missing rule may be a gap, not a removal.
     */
    private void recordIdentityFacts(String actor, String scope, PolicySnapshot snapshot, Map<String, RouLedgerRuleKeys.KeyedRule> keyed, LocalDate day) {
        Map<String, RuleRecord> known = new HashMap<>();
        for (RuleRecord rule : repository.rules(scope)) known.put(rule.ruleKey(), rule);
        List<RuleRecord> newRules = new ArrayList<>();
        keyed.forEach((key, rule) -> {
            RuleRecord existing = known.get(key);
            if (existing == null || existing.removedOn() != null) newRules.add(new RuleRecord(key, rule.keyed().identityFallback(), day, null));
        });
        repository.recordRules(actor, scope, newRules);
        boolean complete = snapshot.failures().isEmpty();
        if (complete) {
            List<String> gone = new ArrayList<>();
            known.forEach((key, rule) -> { if (rule.removedOn() == null && !keyed.containsKey(key)) gone.add(key); });
            repository.markRulesRemoved(actor, scope, gone, day);
        }
        Map<MemberFact, UsageRow> existing = new HashMap<>();
        for (UsageRow row : repository.usage(scope, null)) {
            if (row.dimension() != Dimension.RULE) existing.put(new MemberFact(row.ruleKey(), row.dimension(), row.objectId()), row);
        }
        Set<MemberFact> desired = new HashSet<>();
        List<MemberFact> add = new ArrayList<>();
        for (var entry : keyed.entrySet()) {
            for (MemberFact member : RouLedgerRuleKeys.members(snapshot, entry.getKey(), entry.getValue().rule())) {
                if (!desired.add(member)) continue;
                UsageRow row = existing.get(member);
                if (row == null || row.memberRemoved() || row.memberSince() == null) add.add(member);
            }
        }
        repository.recordMembers(actor, scope, add, day);
        if (complete) {
            List<MemberFact> removed = new ArrayList<>();
            existing.forEach((member, row) -> {
                if (!row.memberRemoved() && keyed.containsKey(member.ruleKey()) && !desired.contains(member)) removed.add(member);
            });
            repository.markMembersRemoved(actor, scope, removed, day);
        }
    }

    /** The number of one limit as this upload ran under it: the settings it read at its start for rows and bytes, the fixed constant for the other two. */
    static long valueInForce(Limit limit, LedgerUploadLimits.Current limits, int maxAggregates) {
        return switch (limit) {
            case ROWS -> limits.maxRows();
            case BYTES -> limits.maxBytes();
            case AGGREGATES -> maxAggregates;
            case GATEWAY_VALUES -> MAX_GATEWAY_VALUES;
        };
    }

    /** Maps a row problem of the shared row reader to the closed reason words of the registry. */
    private static String reasonWord(String problem) {
        if (problem == null) return "ROW_INVALID";
        if (problem.startsWith("column count")) return "COLUMN_COUNT";
        if (problem.startsWith("invalid count")) return "COUNT";
        if (problem.startsWith("invalid time")) return "TIME";
        if (problem.startsWith("invalid IP")) return "ADDRESS";
        if (problem.startsWith("invalid destination port")) return "PORT";
        if (problem.startsWith("invalid protocol")) return "PROTOCOL";
        return "ROW_INVALID";
    }

    /** Counts the decompressed bytes of the day against the byte limit the upload started with. */
    private static final class CountingStream extends java.io.FilterInputStream {
        private final long limit; private long bytes;
        CountingStream(InputStream in, long limit) { super(in); this.limit = limit; }
        private void count(long n) { if (n > 0 && (bytes += n) > limit) throw new LimitExceeded(Limit.BYTES); }
        @Override public int read() throws IOException { int b = in.read(); if (b >= 0) count(1); return b; }
        @Override public int read(byte[] b, int off, int len) throws IOException { int n = in.read(b, off, len); count(n); return n; }
    }
}
