package com.securityexpert.nexus.ui2.service.advisorystore;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.FeedRun;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredAdvisory;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredKnownExploited;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.lifecycle.DeviceLifecycleRepository;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel;
import com.securityexpert.nexus.ui2.service.advisory.CheckPointGaiaComparator;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryCore;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.VerdictKind;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryEstate.AdvisoryRow;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryEstate.DeviceAssessment;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryEstate.DeviceFacts;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryEstate.DeviceVerdict;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryEstate.SourceState;
import com.securityexpert.nexus.ui2.service.lifecycle.LifecycleProjection;

/**
 * The read interface of advisory matching, part 1 (docs/design/ADVISORY_MATCHING_CONTRACT.md section 8). Verdicts are
 * computed here, when read, from one load of the stored advisories, rules and known-exploited set (section 5); nothing
 * is cached or stored. Advisory text is public data and is returned as plain strings; advisory links are returned only
 * when they are {@code https} and on the source's link host list (rule 7). Device names are returned under the key
 * {@code hostname} next to {@code device_id}, which the response masking advice pseudonymizes for the replay viewer exactly
 * as it does for the Lifecycle fleet rows.
 *
 * <p>When the advisory core bean is absent (the branch started without the matching lane) the list is empty, the sources
 * table is still real, and each device reads {@code NOT_COVERED} with the reason {@code NO_COMPARATOR}.</p>
 */
@Service
public final class AdvisoryReadService {

    private final AdvisoryRepository repository;
    private final DeviceRepository devices;
    private final Supplier<Optional<AdvisoryCore>> core;
    /** Hotfix level per device id (Check Point: {@code R81.20 Jumbo Take 119}); read once per request. */
    private final Supplier<Map<String, String>> hotfixLevels;
    /** Check Point Live Patch rows per device id: a label on a verdict only, never a verdict (amendment A-2026-11-13). */
    private final Supplier<Map<String, List<DeviceLifecycleRepository.LivePatchItem>>> livePatches;

    @Autowired
    public AdvisoryReadService(AdvisoryRepository repository, DeviceRepository devices, ObjectProvider<AdvisoryCore> core,
            ObjectProvider<DevicePlatformFactsRepository> platformFacts, ObjectProvider<DeviceLifecycleRepository> lifecycle) {
        this(repository, devices, () -> Optional.ofNullable(core.getIfAvailable()), () -> {
            DevicePlatformFactsRepository facts = platformFacts.getIfAvailable();
            return facts == null ? Map.of() : hotfixLevels(facts.findAll());
        }, () -> {
            DeviceLifecycleRepository stored = lifecycle.getIfAvailable();
            return stored == null ? Map.of() : stored.livePatchByDevice();
        });
    }

    public AdvisoryReadService(AdvisoryRepository repository, DeviceRepository devices, Supplier<Optional<AdvisoryCore>> core) {
        this(repository, devices, core, Map::of, Map::of);
    }

    public AdvisoryReadService(AdvisoryRepository repository, DeviceRepository devices, Supplier<Optional<AdvisoryCore>> core,
            Supplier<Map<String, String>> hotfixLevels, Supplier<Map<String, List<DeviceLifecycleRepository.LivePatchItem>>> livePatches) {
        this.repository = repository;
        this.devices = devices;
        this.core = core;
        this.hotfixLevels = hotfixLevels;
        this.livePatches = livePatches;
    }

    /** The hotfix level of each device that has one stored. */
    public static Map<String, String> hotfixLevels(Map<String, DevicePlatformFacts> facts) {
        Map<String, String> out = new HashMap<>();
        if (facts != null) {
            facts.forEach((id, f) -> f.hotfixLevel().ifPresent(level -> out.put(id, level)));
        }
        return out;
    }

    /** The device facts the verdicts need, from the device directory (the same stored columns the Lifecycle view reads). */
    public static DeviceFacts facts(DeviceSummaryRecord d) {
        return facts(d, null);
    }

    /** As {@link #facts(DeviceSummaryRecord)}; a Check Point device is compared by its software version and Jumbo take. */
    public static DeviceFacts facts(DeviceSummaryRecord d, String hotfixLevel) {
        return new DeviceFacts(d.deviceId(), d.vendorHint(), d.role(), d.observedModel().orElse(null),
                comparedVersion(d.vendorHint(), d.observedSoftwareVersion().orElse(null), hotfixLevel), d.observedHostname().orElse(null));
    }

    /**
     * The version a device is compared by: the stored software version, and for Check Point that version joined with the
     * stored Jumbo take (amendment A-2026-11-13, {@link CheckPointGaiaComparator#compose}).
     */
    public static String comparedVersion(String vendorHint, String softwareVersion, String hotfixLevel) {
        return "check_point".equals(vendorHint) ? CheckPointGaiaComparator.compose(softwareVersion, hotfixLevel) : softwareVersion;
    }

    /** The Vulnerabilities object of each device (key: device id) for the Lifecycle fleet payload. */
    public Map<String, Map<String, Object>> vulnerabilities(List<DeviceFacts> facts, Instant now) {
        Map<String, Map<String, Object>> result = new LinkedHashMap<>();
        Optional<AdvisoryCore> available = core.get();
        if (available.isEmpty()) {
            for (DeviceFacts d : facts) result.put(d.deviceId(), assessmentJson(new DeviceAssessment(
                    AdvisoryEstate.NOT_COVERED, "NO_COMPARATOR", null, 0, 0, 0, 0, 0, null, null, 0)));
            return result;
        }
        AdvisoryEstate estate = estate(available.get(), facts, sourceStates(now), now, false);
        estate.devices().forEach((id, a) -> result.put(id, assessmentJson(a)));
        return result;
    }

    /** {@code GET /api/v2/lifecycle/advisories}. */
    public Map<String, Object> list(Instant now) {
        var body = new LinkedHashMap<String, Object>();
        body.put("as_of", now.toString());
        Optional<AdvisoryCore> available = core.get();
        if (available.isEmpty()) {
            body.put("advisories", List.of());
            return body;
        }
        AdvisoryEstate estate = estate(available.get(), deviceFacts(), sourceStates(now), now, false);
        body.put("advisories", estate.advisories().stream().filter(AdvisoryRow::listed).sorted(AdvisoryEstate.LIST_ORDER)
                .map(AdvisoryReadService::advisoryJson).toList());
        return body;
    }

    /** {@code GET /api/v2/lifecycle/advisories/{id}}; empty for an unknown id. */
    public Optional<Map<String, Object>> detail(String advisoryId, Instant now) {
        Optional<AdvisoryCore> available = core.get();
        if (available.isEmpty()) return Optional.empty();
        AdvisoryEstate estate = estate(available.get(), deviceFacts(), sourceStates(now), now, true);
        return estate.advisories().stream().filter(r -> r.advisory().advisoryId().equals(advisoryId)).findFirst().map(row -> {
            var body = new LinkedHashMap<String, Object>();
            body.put("advisory", advisoryJson(row));
            body.put("fix_rules", row.fixRules().stream().map(p -> fixRuleJson(advisoryId, p)).toList());
            Map<String, List<DeviceLifecycleRepository.LivePatchItem>> patches =
                    AdvisoryModel.SOURCE_CHECKPOINT.equals(row.advisory().source()) ? livePatches.get() : Map.of();
            body.put("devices", row.verdicts().stream().sorted(VERDICT_ORDER).map(v -> {
                Map<String, Object> json = verdictJson(advisoryId, v);
                if (AdvisoryModel.SOURCE_CHECKPOINT.equals(row.advisory().source())) {
                    json.put("live_patch", livePatchLabel(row.advisory(), patches.get(v.device().deviceId())));
                }
                return json;
            }).toList());
            return body;
        });
    }

    /** {@code GET /api/v2/lifecycle/advisory-sources}: the four sources in display order, each with the basis of its age. */
    public Map<String, Object> sources(Instant now) {
        Map<String, SourceState> states = sourceStates(now);
        Map<String, FeedRun> latest = new HashMap<>();
        repository.latestRuns().forEach(r -> latest.put(r.source(), r));
        var rows = new ArrayList<Map<String, Object>>();
        for (String key : AdvisorySources.KEYS) {
            SourceState s = states.get(key);
            FeedRun run = latest.get(key);
            var row = new LinkedHashMap<String, Object>();
            row.put("source", key);
            row.put("last_run_at", run == null ? null : text(run.endedAt() != null ? run.endedAt() : run.startedAt()));
            row.put("outcome", run == null ? null : run.outcome() == null ? "RUNNING" : run.outcome());
            row.put("reason", run == null ? null : run.reason());
            row.put("advisories", s.advisories());
            row.put("needs_review", s.needsReview());
            row.put("oldest", text(s.oldest()));
            row.put("newest", text(s.newest()));
            row.put("age_days", s.ageDays());
            row.put("age_state", s.ageState());
            if (AdvisoryModel.SOURCE_CHECKPOINT.equals(key)) {
                row.put("trains", checkpointTrains(repository.advisories(Optional.of(key)), now).values().stream().map(t -> {
                    var train = new LinkedHashMap<String, Object>();
                    train.put("train", t.train());
                    train.put("loaded_at", text(t.loadedAt()));
                    train.put("age_days", t.ageDays());
                    train.put("age_state", t.ageState());
                    train.put("cves", t.cves());
                    train.put("cves_without_advisory", t.cvesWithoutAdvisory());
                    train.put("usable", t.usable());
                    return train;
                }).toList());
            }
            rows.add(row);
        }
        return Map.of("sources", rows);
    }

    // ---- loading ------------------------------------------------------------------------------------------------

    private List<DeviceFacts> deviceFacts() {
        Map<String, String> hotfix = hotfixLevels.get();
        return devices.listAll().stream().map(d -> facts(d, hotfix.get(d.deviceId()))).toList();
    }

    /**
     * @param withLines true when the vendor line of every proposal is shown (the advisory detail); otherwise the stored lines
     *                  are read only when a decision exists, because only a decision needs the line it was bound to
     */
    private AdvisoryEstate estate(AdvisoryCore advisoryCore, List<DeviceFacts> facts, Map<String, SourceState> sources, Instant now,
            boolean withLines) {
        List<StoredAdvisory> advisories = repository.advisories(Optional.empty());
        List<StoredKnownExploited> kev = repository.knownExploited();
        return AdvisoryEstate.evaluate(advisoryCore, advisories, kev, sources, checkpointTrains(advisories, now), facts,
                fixRuleContext(withLines));
    }

    private FixRuleProposals.Context fixRuleContext(boolean withLines) {
        List<AdvisoryRepository.StoredFixRuleDecision> decisions = repository.fixRuleDecisions();
        return new FixRuleProposals.Context(withLines || !decisions.isEmpty() ? repository.allJumboStatements() : List.of(), decisions);
    }

    /**
     * The state of each Check Point train with a resolved-issues page (amendment A-2026-11-13, corrected 2026-11-14): age of
     * the last page accepted in full, and how many CVE ids that page names have no stored advisory.
     */
    Map<String, AdvisoryEstate.TrainState> checkpointTrains(List<StoredAdvisory> advisories, Instant now) {
        java.util.Set<String> stored = new java.util.HashSet<>();
        for (StoredAdvisory a : advisories) if (AdvisoryModel.SOURCE_CHECKPOINT.equals(a.source())) stored.add(a.advisoryId());
        Map<String, java.util.Set<String>> cves = repository.jumboCveIdsByTrain();
        Map<String, AdvisoryRepository.JumboPageLoad> loads = new HashMap<>();
        repository.jumboPageLoads().forEach(l -> loads.put(l.train(), l));
        Map<String, AdvisoryEstate.TrainState> out = new LinkedHashMap<>();
        for (String train : CheckPointGaiaComparator.COVERED_TRAINS) {
            var load = loads.get(train);
            Instant loadedAt = load == null ? null : load.loadedAt();
            Long age = AdvisoryEstate.ageDays(loadedAt, now);
            var named = cves.getOrDefault(train, java.util.Set.of());
            int missing = (int) named.stream().filter(c -> !stored.contains(AdvisoryModel.SOURCE_CHECKPOINT + ":" + c)).count();
            out.put(train, new AdvisoryEstate.TrainState(train, loadedAt, age, AdvisoryEstate.ageState(age), named.size(), missing));
        }
        return out;
    }

    /** One state per source key: counts and dates from the store, the age from the last OK or PARTIAL run. */
    Map<String, SourceState> sourceStates(Instant now) {
        Map<String, AdvisoryRepository.SourceSummary> summaries = new HashMap<>();
        repository.sourceSummaries().forEach(s -> summaries.put(s.source(), s));
        Map<String, FeedRun> good = new HashMap<>();
        repository.lastGoodRuns().forEach(r -> good.put(r.source(), r));
        List<StoredKnownExploited> kev = repository.knownExploited();
        Map<String, SourceState> states = new LinkedHashMap<>();
        for (String key : AdvisorySources.KEYS) {
            var summary = summaries.get(key);
            int count = summary == null ? 0 : summary.advisories();
            LocalDate oldest = summary == null ? null : summary.oldest();
            LocalDate newest = summary == null ? null : summary.newest();
            if ("cisa_kev".equals(key)) {
                // The known-exploited catalog holds entries, not advisories: its count and dates are those of the entries.
                count = kev.size();
                oldest = kev.stream().map(StoredKnownExploited::dateAdded).min(Comparator.naturalOrder()).orElse(null);
                newest = kev.stream().map(StoredKnownExploited::dateAdded).max(Comparator.naturalOrder()).orElse(null);
            }
            FeedRun run = good.get(key);
            Instant lastGood = run == null ? null : run.endedAt();
            Long age = AdvisoryEstate.ageDays(lastGood, now);
            states.put(key, new SourceState(key, lastGood, age, AdvisoryEstate.ageState(age), count,
                    summary == null ? 0 : summary.needsReview(), oldest, newest));
        }
        return states;
    }

    // ---- JSON ---------------------------------------------------------------------------------------------------

    static Map<String, Object> assessmentJson(DeviceAssessment a) {
        var body = new LinkedHashMap<String, Object>();
        body.put("state", a.state());
        body.put("reason", a.reason());
        body.put("product_key", a.productKey());
        body.put("affected", a.affected());
        body.put("affected_exploited", a.affectedExploited());
        body.put("affected_critical_high", a.affectedCriticalHigh());
        body.put("affected_critical", a.affectedCritical());
        body.put("affected_high", a.affectedHigh());
        body.put("affected_medium", a.affectedMedium());
        body.put("affected_low", a.affectedLow());
        body.put("not_evaluable", a.notEvaluable());
        body.put("fixed", a.fixed());
        body.put("pending", a.pending());
        body.put("worst_severity", a.worstSeverity());
        if (a.compared() == null) {
            body.put("compared", null);
        } else {
            var c = new LinkedHashMap<String, Object>();
            c.put("source", a.compared().source());
            c.put("advisories", a.compared().advisories());
            c.put("oldest", text(a.compared().oldest()));
            c.put("newest", text(a.compared().newest()));
            c.put("loaded_at", text(a.compared().lastGoodAt()));
            c.put("age_days", a.compared().ageDays());
            body.put("compared", c);
        }
        return body;
    }

    static Map<String, Object> advisoryJson(AdvisoryRow row) {
        StoredAdvisory a = row.advisory();
        var body = new LinkedHashMap<String, Object>();
        body.put("advisory_id", a.advisoryId());
        body.put("source", a.source());
        body.put("title", a.title());
        body.put("severity", a.severity());
        body.put("cvss_score", a.cvssScore());
        body.put("cve_ids", a.cveIds());
        body.put("exploited", row.exploited());
        body.put("exploited_since", text(row.exploitedSince()));
        body.put("published_on", text(a.publishedOn()));
        body.put("updated_on", text(a.updatedOn()));
        body.put("source_url", AdvisorySources.linkAllowed(a.source(), a.sourceUrl()) ? a.sourceUrl() : null);
        body.put("parse_state", a.parseState());
        body.put("parse_note", a.parseNote());
        body.put("devices", Map.of("affected", row.counts().affected(), "fixed", row.counts().fixed(),
                "not_affected", row.counts().notAffected(), "not_evaluable", row.counts().notEvaluable(),
                "pending", row.counts().pending()));
        return body;
    }

    /**
     * One proposed Check Point fix rule (contract A.9): the take the vendor's resolved-issues page implies, the public vendor
     * line(s) it was read from with their SHA-256, and the decision state. The row carries the advisory id so that the
     * response masking advice lets the version text and the vendor line through for the masked persona.
     */
    static Map<String, Object> fixRuleJson(String advisoryId, FixRuleProposals.Proposal p) {
        var body = new LinkedHashMap<String, Object>();
        body.put("advisory_id", advisoryId);
        body.put("product_key", p.productKey());
        body.put("train", p.train());
        body.put("take", p.take());
        body.put("proposed_take", p.train() + " Jumbo Take " + p.take());
        body.put("line", p.lines().isEmpty() ? null : String.join("\n", p.lines()));
        body.put("line_sha256", p.lineSha256());
        body.put("decidable", p.decidable());
        body.put("state", p.state().name());
        body.put("decided_by", p.decidedBy());
        body.put("decided_at", text(p.decidedAt()));
        return body;
    }

    private static final Comparator<DeviceVerdict> VERDICT_ORDER = Comparator
            .comparingInt((DeviceVerdict v) -> rank(v.kind()))
            .thenComparing(v -> v.device().hostname() == null ? "" : v.device().hostname())
            .thenComparing(v -> v.device().deviceId());

    private static int rank(VerdictKind kind) {
        return switch (kind) { case AFFECTED -> 0; case NOT_EVALUABLE -> 1; case FIXED -> 2; case NOT_AFFECTED -> 3; default -> 4; };
    }

    /**
     * One device row of an advisory. It carries the advisory id so that the response masking advice lets the version and
     * the vendor's fix text through for the masked persona (a four-part version would otherwise be masked as an address);
     * the hostname next to the device id is pseudonymized as on every other screen.
     */
    static Map<String, Object> verdictJson(String advisoryId, DeviceVerdict v) {
        var body = new LinkedHashMap<String, Object>();
        body.put("advisory_id", advisoryId);
        body.put("device_id", v.device().deviceId());
        body.put("hostname", v.device().hostname());
        body.put("vendor", v.device().vendorHint() == null ? null : LifecycleProjection.vendor(v.device().vendorHint()));
        body.put("version", v.device().version());
        body.put("verdict", v.kind().name());
        body.put("basis", v.basis());
        body.put("fixed_text", v.fixedText());
        return body;
    }

    private static final java.util.regex.Pattern SK_IN_LINK = java.util.regex.Pattern.compile("/results/sk/(sk[0-9]{1,10})$");

    /**
     * The Live Patch label of one Check Point device row (amendment A-2026-11-13): the patch whose references name one of
     * the advisory's CVE ids or its sk article, with the status {@code cplp list} gave. A label only: the verdict never uses
     * it (contract: verdicts that use Live Patch facts are out of scope). Null when the device lists no such patch.
     */
    static Map<String, Object> livePatchLabel(StoredAdvisory advisory, List<DeviceLifecycleRepository.LivePatchItem> patches) {
        if (patches == null || patches.isEmpty()) return null;
        java.util.Set<String> refs = new java.util.HashSet<>(advisory.cveIds());
        if (advisory.sourceUrl() != null) {
            var m = SK_IN_LINK.matcher(advisory.sourceUrl());
            if (m.find()) refs.add(m.group(1));
        }
        for (var p : patches) {
            if (p.refs() != null && p.refs().stream().anyMatch(refs::contains)) {
                var label = new LinkedHashMap<String, Object>();
                label.put("patch", p.patchId());
                label.put("status", p.status());
                label.put("used_in_verdict", false);
                return label;
            }
        }
        return null;
    }

    private static String text(LocalDate date) { return date == null ? null : date.toString(); }

    private static String text(Instant instant) { return instant == null ? null : instant.toString(); }
}
