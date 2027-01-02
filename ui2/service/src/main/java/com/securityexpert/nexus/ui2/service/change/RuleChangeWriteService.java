package com.securityexpert.nexus.ui2.service.change;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.platform.rulechange.PanRuleWriting;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The job that writes new rules from a narrowing (docs/design/RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md sections 4 and
 * 5): plans the order with {@link EditCompiler}, refuses what may never be written and keeps the rest with the request
 * bodies a run would send. A merge of the merge analysis becomes the same kind of job
 * (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md). No number refuses: the day number, the job number and a large publish are warnings. It reads stored data and writes Overwatch's own tables only; no manager is contacted.
 *
 * <p>A planned body names what does not exist yet: {@code {"newObject": name}} for an object the run creates first and
 * {@code {"asOldRule": names}} for the narrowed rule's own cell; the run puts the UIDs there.</p>
 */
public final class RuleChangeWriteService implements RuleWriteJobs {

    /** More changes than this in one publish is warned of: no larger publish has been proven (contract V2 section 6). */
    static final int LARGE_PUBLISH_CHANGES = 100;
    private static final String WRITE = "WRITE";

    private final RuleChangeJobRepository jobs;
    private final RuleChangeSettingsRepository settings;
    private final Supplier<Map<String, String>> delivery;
    private final Clock clock;
    private final Supplier<ProtectedSites> sites;
    private final ObjectMapper json = new ObjectMapper();

    /** @param delivery by policy id, whether the manager still delivers it */
    public RuleChangeWriteService(RuleChangeJobRepository jobs, RuleChangeSettingsRepository settings,
            Supplier<Map<String, String>> delivery, Clock clock) {
        this(jobs, settings, delivery, clock, () -> ProtectedSites.NONE);
    }

    /**
     * A service whose merges warn about old rules of protected sites.
     *
     * @param siteNetworks the IPAM rows of the protected locations that protect
     */
    public static RuleChangeWriteService withProtectedSites(RuleChangeJobRepository jobs,
            RuleChangeSettingsRepository settings, Supplier<Map<String, String>> delivery, Clock clock,
            Supplier<List<IpamNetworkRepository.Network>> siteNetworks, ProtectedSiteSettingsRepository extras) {
        return new RuleChangeWriteService(jobs, settings, delivery, clock,
                RuleChangeJobService.currentSites(siteNetworks, extras));
    }

    /** @param sites throws {@link RuleChangeJobService.Refusal} when they cannot be read */
    RuleChangeWriteService(RuleChangeJobRepository jobs, RuleChangeSettingsRepository settings,
            Supplier<Map<String, String>> delivery, Clock clock, Supplier<ProtectedSites> sites) {
        this.sites = Objects.requireNonNull(sites);
        this.jobs = Objects.requireNonNull(jobs);
        this.settings = Objects.requireNonNull(settings);
        this.delivery = Objects.requireNonNull(delivery);
        this.clock = Objects.requireNonNull(clock);
    }

    /** The day of the day limit begins at local midnight of the job windows' time zone. */
    static Instant startOfDay(Instant now) {
        return now.atZone(JobWindowPolicy.ZONE_ID).toLocalDate().atStartOfDay(JobWindowPolicy.ZONE_ID).toInstant();
    }

    /** The numbers warn and the person decides (PO 2026-12-28: no refusal by a number), on both vendors. */
    static RuleChangeJobApi.WriteWarning dayWarning(int limit, int written, int asked) {
        return new RuleChangeJobApi.WriteWarning("DAY_LIMIT", "This order passes the day number of " + limit
                + " new rules: " + written + " are already written today and this order adds " + asked + DECIDE);
    }

    static RuleChangeJobApi.WriteWarning stepWarning(int limit, int asked) {
        return new RuleChangeJobApi.WriteWarning("STEP_LIMIT", "This order writes " + asked + " new rules, more than "
                + "the " + limit + " new rules one job writes on this manager (Settings)" + DECIDE);
    }

    /** Empty when the publish is not a large one. */
    static Optional<RuleChangeJobApi.WriteWarning> sizeWarning(int changes, boolean paloAlto) {
        if (changes <= LARGE_PUBLISH_CHANGES) return Optional.empty();
        String one = paloAlto ? "commit" : "publish";
        return Optional.of(new RuleChangeJobApi.WriteWarning("TOO_MANY_CHANGES", "This order holds " + changes
                + " changes in one " + one + ". A " + one + " of more than " + LARGE_PUBLISH_CHANGES
                + " changes has not been proven" + DECIDE));
    }

    private static final String DECIDE = ". This is a warning; you decide.";

    @Override
    public Answer create(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Map<String, String> labels, RuleWriteJobs.Settings asked) {
        // A Panorama policy has its own planner and requests: createPanorama. No job, ledger or engine row is made here.
        if ("PAN".equals(snapshot.metadata().vendor())) {
            return refused(409, "PLAN_REFUSED", "This order is made for a Check Point policy only.");
        }
        String name = name(order, asked);
        if (name == null) return nameRefused();
        EditPlan plan = EditCompiler.compile(order, snapshot, inventories, formats, labels);
        return keep(order, snapshot, plan, null, labels, asked, name);
    }

    @Override
    public Answer createPanorama(EditOrder order, PolicySnapshot snapshot, PanoramaObjects objects, NameFormats formats,
            Map<String, String> labels, RuleWriteJobs.Settings asked) {
        if (!"PAN".equals(snapshot.metadata().vendor())) {
            return refused(409, "PLAN_REFUSED", "This order is made for a Palo Alto policy only.");
        }
        if (!asked.rehearsal() && !PanRuleWriting.REAL_RUN_SWITCHED_ON) {
            return refused(409, PanRuleWriting.REAL_RUN_OFF_CODE, PanRuleWriting.REAL_RUN_OFF_WORDS);
        }
        String name = name(order, asked);
        if (name == null) return nameRefused();
        EditPlan plan = PanEditCompiler.compile(order, snapshot, objects, formats, labels);
        return keep(order, snapshot, plan, objects, labels, asked, name);
    }

    @Override
    public String whyNoMerge(String managerId, String domain) {
        if (!settings.vendorEnabled(RuleChangeVendor.CHECK_POINT)) return RuleChangeRefusal.VENDOR_SWITCH_OFF.name();
        return settings.targetAllowed(managerId, domain) ? null : RuleChangeRefusal.TARGET_NOT_PERMITTED.name();
    }

    @Override
    public Answer createMerge(MergeOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, RuleWriteJobs.Settings asked) {
        String name = name("Merge rules " + order.requestNumber(), asked);
        if (name == null) return nameRefused();
        MergePlan plan = MergeCompiler.compile(order, snapshot, inventories, formats);
        if (!plan.refusals().isEmpty()) {
            return refused(409, "PLAN_REFUSED", "This merge cannot be written: " + plan.refusals().get(0).text());
        }
        if (!proven(plan)) {
            String why = List.of(plan.notWider(), plan.nothingLost()).stream()
                    .filter(proof -> !"INSIDE".equals(proof.state())).map(EditPlan.Proof::reason).findFirst()
                    .or(() -> plan.place().inTheWay().stream().map(MergePlan.InTheWay::reason).findFirst())
                    .orElse("no reason is stored");
            return refused(409, "CANNOT_TELL", "This merge cannot be proven (CANNOT_TELL), so it is not written: " + why);
        }
        var metadata = snapshot.metadata();
        // The compiler answered for every old rule, so each stands once in the policy and is readable.
        Map<String, PolicySnapshot.Rule> stored = new LinkedHashMap<>();
        PolicySnapshot.Section section = null;
        for (var old : plan.oldRules()) {
            for (var candidate : snapshot.sections()) {
                if (PolicySnapshot.outsideSecurityEvaluation(metadata, candidate)) continue;
                for (var rule : candidate.rules()) {
                    if (!old.uid().equals(rule.uuid())) continue;
                    if (section == null) section = candidate;
                    stored.put(old.uid(), rule);
                }
            }
        }
        String text = RuleChangeJobService.disableText(name);
        List<RuleChangeDigest.OldRule> old = new ArrayList<>();
        for (var rule : stored.values()) {
            var content = StoredRuleContent.of(snapshot, rule).orElseThrow();
            old.add(new RuleChangeDigest.OldRule(rule.uuid(), nameOr(rule.name(), rule.uuid()), RuleComparison.digest(content),
                    content.comment().isEmpty() ? text : content.comment() + " " + text));
        }
        var merged = plan.rule();
        String layer = layer(snapshot, section, plan.place().layer());
        String anchorUid = plan.place().anchorUid();
        List<RuleChangeJobRepository.WriteItem> items = new ArrayList<>();
        Set<String> changeLines = new LinkedHashSet<>();
        items.add(item(items, "RULE", merged.name(), "W8", body("layer", layer, "position", Map.of("above", anchorUid),
                "name", merged.name(), "source", asOldRules(merged.source()), "destination", asOldRules(merged.destination()),
                "service", asOldRules(merged.service()), "action", merged.action(), "track", track(merged.track()),
                "install-on", merged.installOn(), "enabled", true, "comments", merged.comment()), changeLines));
        for (var rule : old) {
            items.add(item(items, "OLD_RULE", rule.name(), "C3", body("layer", layer, "uid", rule.uid(), "enabled", false,
                    "comments", rule.comment()), changeLines));
        }
        List<String> requestLines = RuleChangeRequestLines.merge();
        var write = new RuleChangeDigest.Write(metadata.sourceId(), metadata.containerName(), order.requestNumber(), anchorUid,
                old.get(0).contentDigest(), List.of(new RuleChangeDigest.NewRule(merged.name(), anchorUid, merged.comment(),
                        same(merged.source()), same(merged.destination()), same(merged.service()), merged.action(),
                        merged.track(), merged.installOn())), List.of(), text, null, List.of(), items.size(), List.of(),
                new RuleChangeDigest.Merge(order.differingCell(), old, plan.place().betweenUids()));

        List<EditPlan.Notice> notices = new ArrayList<>(plan.warnings());
        notices.addAll(protectedSites(snapshot, stored.values()));
        var kept = new MergePlan(plan.policyCollectedAt(), plan.objectsCollectedAt(), plan.state(), merged, plan.oldRules(),
                plan.place(), plan.notWider(), plan.nothingLost(), notices, plan.refusals());
        Map<String, String> digestSettings = RuleChangeDigest.writeSettings(Boolean.toString(asked.rehearsal()), MERGE_LEVEL);
        String planJson = write(Map.of("plan", kept, "settings", digestSettings, "write", stored(write)));
        if (!asked.rehearsal()) {
            List<String> open = openFacts(jobs, false, metadata.sourceId(), layer, requestLines, planJson);
            if (!open.isEmpty()) return refused(409, rehearsalCode(open), String.join(" ", open));
        }
        List<Map<String, String>> warnings = new ArrayList<>(notices.stream()
                .map(w -> Map.of("code", w.code(), "subject", w.subject(), "text", w.text())).toList());
        return store(asked, snapshot, new Ready(name, order.requestNumber(), MERGE_LEVEL, layer, old.get(0).name(), write,
                RuleChangeDigest.write(null, digestSettings, requestLines, write), requestLines, planJson, items,
                write.touchedRules(), 1, 0, 0), warnings);
    }

    /** A merge has no narrowing level; the record needs one of its closed words. */
    private static final String MERGE_LEVEL = "EXACT";

    private static boolean proven(MergePlan plan) {
        return plan.state() == MergePlan.State.PROVEN && "INSIDE".equals(plan.notWider().state())
                && "INSIDE".equals(plan.nothingLost().state()) && plan.place().state() == MergePlan.PlaceState.SAFE;
    }

    /** Every cell of a merged rule holds objects of the old rules; the run puts their UIDs there. */
    private static List<Object> asOldRules(List<MergePlan.Entry> cell) {
        return cell.stream().map(entry -> (Object) Map.of("asOldRule", List.of(entry.name()))).toList();
    }

    private static List<String> same(List<MergePlan.Entry> cell) {
        return cell.stream().map(entry -> "same:" + entry.name()).toList();
    }

    /** An old rule that touches a protected site warns, and so do sites that cannot be read. */
    private List<EditPlan.Notice> protectedSites(PolicySnapshot snapshot, Collection<PolicySnapshot.Rule> rules) {
        ProtectedSites.OfPolicy judged;
        try {
            judged = sites.get().new OfPolicy(snapshot);
        } catch (RuleChangeJobService.Refusal unreadable) {
            return List.of(new EditPlan.Notice("PROTECTED_SITES_NOT_READ", "protected-sites",
                    "The protected sites could not be read, so it is not known whether an old rule touches one."));
        }
        List<EditPlan.Notice> notices = new ArrayList<>();
        for (var rule : rules) {
            judged.matches(rule).stream().findFirst().ifPresent(match -> notices.add(new EditPlan.Notice(
                    RuleChangeCheck.PROTECTED_SITE_NETWORK, rule.uuid(), "Old rule " + nameOr(rule.name(), rule.uuid())
                            + " touches a protected site: " + match.object() + " is in " + match.network()
                            + (match.location() == null ? "" : " (" + match.location() + ")") + ".")));
        }
        return notices;
    }

    /** The order as it is stored. A part that is not used is left out: an earlier rehearsal still matches its real run. */
    private ObjectNode stored(RuleChangeDigest.Write write) {
        ObjectNode stored = json.valueToTree(write);
        if (write.scopes().isEmpty()) stored.remove("scopes");
        if (write.merge() == null) stored.remove("merge");
        return stored;
    }

    private static String name(EditOrder order, RuleWriteJobs.Settings asked) {
        return name("Write rules " + order.origin().requestNumber(), asked);
    }

    /** Null when the job's name is not usable. */
    private static String name(String standard, RuleWriteJobs.Settings asked) {
        String name = asked.name() == null || asked.name().isBlank() ? standard : asked.name().strip();
        return name.length() > RuleChangeJobService.NAME_MAX || name.indexOf(0) >= 0 ? null : name;
    }

    private static Answer nameRefused() {
        return refused(400, "NAME_REQUIRED", "A job name has at most 120 characters.");
    }

    /**
     * Keeps a plan as a job, the same way for both vendors.
     *
     * @param panorama the manager's stored objects for a Palo Alto plan; null for a Check Point one
     */
    private Answer keep(EditOrder order, PolicySnapshot snapshot, EditPlan plan, PanoramaObjects panorama,
            Map<String, String> labels, RuleWriteJobs.Settings asked, String name) {
        boolean paloAlto = panorama != null;
        if (!plan.refusals().isEmpty()) {
            return refused(409, "PLAN_REFUSED", "This order cannot be written: " + plan.refusals().get(0).text());
        }
        if (plan.rules().isEmpty()) return refused(409, "PLAN_REFUSED", "This order holds no rule to write.");
        if (plan.rules().stream().anyMatch(rule -> rule.state() == EditPlan.RuleState.CANNOT_TELL
                || !"INSIDE".equals(rule.notWider().state()))) {
            return refused(409, "CANNOT_TELL", "A rule of this order cannot be proven (CANNOT_TELL), so it is not written: "
                    + unproven(plan));
        }
        var toWrite = plan.rules().stream().filter(rule -> rule.state() == EditPlan.RuleState.TO_WRITE).toList();
        var label = plan.labels().stream().findFirst().orElse(null);
        int changes = plan.newObjects().size() + toWrite.size() + (label != null && label.changed() ? 1 : 0);
        var metadata = snapshot.metadata();
        // The compiler answered for every anchor it planned above, so the rule is there and readable.
        String anchorUid = plan.rules().get(0).place().anchorUid();
        if (plan.rules().stream().anyMatch(rule -> !anchorUid.equals(rule.place().anchorUid()))) {
            return refused(409, "PLAN_REFUSED", "One order narrows one rule.");
        }
        PolicySnapshot.Section section = null;
        PolicySnapshot.Rule anchor = null;
        for (var candidate : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(metadata, candidate)) continue;
            for (var rule : candidate.rules()) {
                if (anchorUid.equals(rule.uuid())) {
                    section = candidate;
                    anchor = rule;
                }
            }
        }
        var content = StoredRuleContent.of(snapshot, anchor).orElseThrow();
        // On Panorama the layer is the pre or the post rulebase of the device group.
        String layer = paloAlto ? plan.rules().get(0).place().layer()
                : layer(snapshot, section, plan.rules().get(0).place().layer());

        List<RuleChangeJobRepository.WriteItem> items = new ArrayList<>();
        Set<String> changeLines = new LinkedHashSet<>();
        if (label != null) {
            if (label.changed()) {
                items.add(item(items, "LABEL", nameOr(label.name(), anchorUid), paloAlto ? "A6" : "W9",
                        body("layer", layer, "uid", anchorUid, "comments", label.comment()), changeLines));
            } else {
                items.add(skipped(items, "LABEL", nameOr(label.name(), anchorUid), "ALREADY_THERE"));
            }
        }
        for (var object : plan.newObjects()) {
            items.add(item(items, "OBJECT", object.name(), paloAlto ? panLine(object.type()) : line(object.type()),
                    objectBody(object), changeLines));
        }
        for (var rule : plan.rules()) {
            if (rule.state() != EditPlan.RuleState.TO_WRITE) {
                items.add(skipped(items, "RULE", nameOr(rule.name(), rule.existing().uid()), "ALREADY_THERE"));
                continue;
            }
            items.add(item(items, "RULE", rule.name(), paloAlto ? "A4" : "W8", ruleBody(layer, rule, content),
                    changeLines));
        }
        List<String> requestLines = paloAlto ? RuleChangeRequestLines.panWrite(changeLines, asked.rehearsal())
                : RuleChangeRequestLines.write(changeLines);

        var write = digestInput(plan, toWrite, metadata, order.origin().requestNumber(), anchorUid, content,
                labels.values().stream().findFirst().orElse(""), label, changes, panorama);
        Map<String, String> digestSettings = RuleChangeDigest.writeSettings(Boolean.toString(asked.rehearsal()),
                asked.level());
        String digest = RuleChangeDigest.write(null, digestSettings, requestLines, write);
        String planJson = write(Map.of("plan", plan, "settings", digestSettings, "write", stored(write)));
        List<Map<String, String>> warnings = new ArrayList<>(plan.warnings().stream()
                .map(w -> Map.of("code", w.code(), "subject", w.subject(), "text", w.text())).toList());
        if (!asked.rehearsal()) {
            // A real run needs what the rehearsal of this same order showed (contract V2 section 6).
            List<String> open = openFacts(jobs, paloAlto, metadata.sourceId(), layer, requestLines, planJson);
            if (!open.isEmpty()) return refused(409, rehearsalCode(open), String.join(" ", open));
        }
        int rules = plan.rules().size();
        return store(asked, snapshot, new Ready(name, order.origin().requestNumber(), asked.level(), layer, anchor.name(),
                write, digest, requestLines, planJson, items, rules, toWrite.size(), rules - toWrite.size(),
                plan.newObjects().size()), warnings);
    }

    /**
     * An order that may be kept.
     *
     * @param rules    the number a person types at the approval
     * @param newRules the rules the run creates; only these count against the numbers
     */
    private record Ready(String name, String requestNumber, String level, String layer, String anchorName,
            RuleChangeDigest.Write write, String digest, List<String> requestLines, String planJson,
            List<RuleChangeJobRepository.WriteItem> items, int rules, int newRules, int alreadyThere, int newObjects) {
    }

    private Answer store(RuleWriteJobs.Settings asked, PolicySnapshot snapshot, Ready ready,
            List<Map<String, String>> warnings) {
        var metadata = snapshot.metadata();
        boolean paloAlto = "PAN".equals(metadata.vendor());
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        List<RuleChangeJobApi.WriteWarning> numbers = new ArrayList<>();
        int limit = settings.dailyRuleLimit(metadata.sourceId());
        int written = jobs.newRulesWritten(metadata.sourceId(), startOfDay(now));
        if (written + ready.newRules() > limit) numbers.add(dayWarning(limit, written, ready.newRules()));
        if (!asked.rehearsal()) {
            int step = settings.jobRuleLimit(metadata.sourceId());
            if (ready.newRules() > step) numbers.add(stepWarning(step, ready.newRules()));
        }
        sizeWarning(ready.write().changes(), paloAlto).ifPresent(numbers::add);
        numbers.forEach(w -> warnings.add(Map.of("code", w.code(), "subject", "", "text", w.text())));

        String jobId = UUID.randomUUID().toString();
        String at = now.toString();
        var job = new RuleChangeJobRepository.Job(jobId, ready.name(), WRITE, "CHECKED", 1, null, null, List.of(), 0, 100, "",
                "GO_ON", 30, 1, null, ready.digest(), 0, ready.rules(), 1, "[]", at, at, at, null);
        var part = new RuleChangeJobRepository.Part(1, metadata.id(), paloAlto ? "PAN" : "CP", metadata.sourceId(),
                metadata.sourceName(), metadata.containerName(), metadata.name(), metadata.collectedAt(),
                snapshot.ruleComplete(), delivery.get().getOrDefault(metadata.id(), "UNKNOWN"));
        var header = new RuleChangeJobRepository.WriteHeader(ready.requestNumber(), ready.level(), ready.layer(),
                ready.write().anchorUid(), ready.anchorName(), ready.write().anchorDigest(), ready.write().labelText(),
                ready.write().changes(), ready.requestLines(), ready.planJson());
        jobs.createWrite(job, part, new RuleChangeJobRepository.Write(asked.rehearsal(), header, ready.items()), asked.actor());

        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("jobId", jobId);
        answer.put("name", ready.name());
        answer.put("action", WRITE);
        answer.put("state", "CHECKED");
        answer.put("rehearsal", asked.rehearsal());
        answer.put("ruleCount", ready.rules());
        answer.put("newRules", ready.newRules());
        answer.put("alreadyThere", ready.alreadyThere());
        answer.put("newObjects", ready.newObjects());
        answer.put("changes", ready.write().changes());
        answer.put("digest", ready.digest());
        answer.put("requestLines", ready.requestLines());
        answer.put("items", ready.items().stream().map(i -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("seq", i.seq());
            row.put("kind", i.kind());
            row.put("name", i.name());
            row.put("requestLine", i.requestLine());
            row.put("state", i.state());
            return row;
        }).toList());
        answer.put("warnings", warnings);
        return new Answer(201, answer);
    }

    /**
     * What keeps a real run of the order shut, in words; empty: the rehearsal of the same order proves every fact it
     * depends on. {@link RehearsalProof#NONE} alone: there is no such rehearsal.
     */
    static List<String> openFacts(RuleChangeJobRepository jobs, boolean paloAlto, String managerId, String layer,
            List<String> requestLines, String planJson) {
        return ordered(planJson)
                .flatMap(order -> jobs.rehearsal(managerId, layer, requestLines, planJson)
                        .map(seen -> paloAlto ? PanRehearsalFacts.open(order.write(), seen.facts())
                                : RehearsalProof.open(order.write(), seen)))
                .orElse(List.of(RehearsalProof.NONE));
    }

    static String rehearsalCode(List<String> open) {
        return open.equals(List.of(RehearsalProof.NONE)) ? "REHEARSAL_REQUIRED" : "REHEARSAL_FACT_OPEN";
    }

    /** What the approval of a stored write job covers, and whether every rule of its plan was proven inside. */
    record Ordered(Map<String, String> settings, RuleChangeDigest.Write write, boolean proven) {
    }

    /** Empty when the stored plan cannot be read. */
    static Optional<Ordered> ordered(String planJson) {
        ObjectMapper mapper = new ObjectMapper();
        try {
            JsonNode stored = mapper.readTree(planJson);
            if (!stored.path("write").isObject()) return Optional.empty();
            var write = mapper.treeToValue(stored.path("write"), RuleChangeDigest.Write.class);
            if (write == null) return Optional.empty();
            // The stored JSON does not keep the order of the keys.
            Map<String, String> settings = RuleChangeDigest.writeSettings(
                    stored.path("settings").path("rehearsal").asText(), stored.path("settings").path("level").asText());
            boolean proven = stored.path("plan").path("rules").isArray();
            if (write.merge() != null) {
                JsonNode plan = stored.path("plan");
                proven = "PROVEN".equals(plan.path("state").asText())
                        && "INSIDE".equals(plan.path("notWider").path("state").asText())
                        && "INSIDE".equals(plan.path("nothingLost").path("state").asText())
                        && "SAFE".equals(plan.path("place").path("state").asText());
            }
            for (JsonNode rule : stored.path("plan").path("rules")) {
                proven &= "INSIDE".equals(rule.path("notWider").path("state").asText());
            }
            return Optional.of(new Ordered(settings, write, proven));
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
    }

    /** Whether a stored write job merges rules. */
    static boolean merge(String planJson) {
        return ordered(planJson).map(order -> order.write().merge() != null).orElse(false);
    }

    private static Answer refused(int status, String code, String message) {
        return new Answer(status, Map.of("code", code, "error", code, "message", message));
    }

    private static String unproven(EditPlan plan) {
        return plan.rules().stream()
                .filter(rule -> rule.state() == EditPlan.RuleState.CANNOT_TELL || !"INSIDE".equals(rule.notWider().state()))
                .flatMap(rule -> {
                    var why = java.util.stream.Stream.of(rule.source(), rule.destination(), rule.service())
                            .flatMap(List::stream).map(EditPlan.Entry::why).filter(Objects::nonNull);
                    return rule.state() == EditPlan.RuleState.CANNOT_TELL ? why
                            : java.util.stream.Stream.of(rule.notWider().reason());
                }).findFirst().orElse("no reason is stored");
    }

    /** What the approval covers (contract section 5): only what would be written, and what was found standing. */
    private static RuleChangeDigest.Write digestInput(EditPlan plan, List<EditPlan.RulePlan> toWrite,
            PolicySnapshot.Metadata metadata, String requestNumber, String anchorUid, RuleComparison.Content content,
            String labelText, EditPlan.Label label, int changes, PanoramaObjects panorama) {
        var rules = toWrite.stream().map(rule -> new RuleChangeDigest.NewRule(rule.name(), rule.place().anchorUid(),
                rule.comment(), tokens(rule.source()), tokens(rule.destination()), tokens(rule.service()), rule.action(),
                content.log(), content.appliesTo())).toList();
        List<RuleChangeDigest.WriteObject> objects = new ArrayList<>();
        plan.newObjects().forEach(o -> objects.add(new RuleChangeDigest.WriteObject(o.type(), o.name(), o.value(), null)));
        Map<String, EditPlan.Entry> reused = new LinkedHashMap<>();
        toWrite.stream().flatMap(rule -> java.util.stream.Stream.of(rule.source(), rule.destination(), rule.service()))
                .flatMap(List::stream).filter(e -> e.state() == EditPlan.EntryState.FOUND)
                .forEach(e -> reused.putIfAbsent(e.uid(), e));
        // Panorama names an object by its name, so the order carries what the name has to hold; Check Point by its UID. A
        // Check Point service chosen with a protocol handler carries both: the run compares it with this type and port.
        reused.forEach((uid, entry) -> objects.add(panorama == null && entry.handler() == null
                ? new RuleChangeDigest.WriteObject(null, null, null, uid)
                : new RuleChangeDigest.WriteObject(entry.type(), entry.name(), entry.value(), uid)));
        var there = plan.rules().stream().filter(rule -> rule.state() == EditPlan.RuleState.ALREADY_THERE)
                .map(rule -> rule.existing().uid()).toList();
        // The device groups the plan read: a change of the hierarchy since then stops the run.
        List<String> scopes = panorama == null ? List.of() : RuleChangeDigest.scopes(
                panorama.line(metadata.containerId()).orElseThrow().stream().filter(scope -> !scope.shared())
                        .map(PanoramaObjects.Scope::name).toList(),
                panorama.below(metadata.containerId()).stream().map(PanoramaObjects.Scope::name).toList());
        return new RuleChangeDigest.Write(metadata.sourceId(), metadata.containerName(), requestNumber, anchorUid,
                RuleComparison.digest(content), rules, List.copyOf(objects), labelText,
                label != null && label.changed() ? label.comment() : null, there, changes, scopes);
    }

    private static List<String> tokens(List<EditPlan.Entry> cell) {
        return cell.stream().flatMap(entry -> switch (entry.state()) {
            case FOUND -> java.util.stream.Stream.of("uid:" + entry.uid());
            case NEW -> java.util.stream.Stream.of("new:" + entry.name());
            case SAME -> entry.anchorObjects().stream().map(anchorObject -> "same:" + anchorObject);
            case CANNOT_TELL -> throw new IllegalStateException("an unproven entry is never ordered");
        }).toList();
    }

    private static Map<String, Object> ruleBody(String layer, EditPlan.RulePlan rule, RuleComparison.Content content) {
        return body("layer", layer, "position", Map.of("above", rule.place().anchorUid()), "name", rule.name(),
                "source", references(rule.source()), "destination", references(rule.destination()),
                "service", references(rule.service()), "action", content.action(), "track", track(content.log()),
                "install-on", content.appliesTo(), "enabled", true, "comments", rule.comment());
    }

    private static List<Object> references(List<EditPlan.Entry> cell) {
        return cell.stream().map(entry -> (Object) switch (entry.state()) {
            case FOUND -> entry.uid();
            case NEW -> Map.of("newObject", entry.name());
            case SAME -> Map.of("asOldRule", entry.anchorObjects());
            case CANNOT_TELL -> throw new IllegalStateException("an unproven entry is never ordered");
        }).toList();
    }

    /** The stored track words ({@link StoredRuleContent#cpLog}) as the manager's track object. */
    private static Map<String, Object> track(List<String> log) {
        Map<String, Object> track = new LinkedHashMap<>();
        for (String word : log) {
            int equals = word.indexOf('=');
            if (equals < 0) {
                track.put(word, true);
                continue;
            }
            String key = word.substring(0, equals);
            String value = word.substring(equals + 1);
            // type and alert are words; the other settings are yes or no.
            track.put(key, "type".equals(key) || "alert".equals(key) ? value : Boolean.valueOf(value));
        }
        return track;
    }

    private static String line(String type) {
        return switch (type) {
            case "host" -> "W3";
            case "network" -> "W4";
            case "address-range" -> "W5";
            case "service-tcp" -> "W6";
            case "service-udp" -> "W7";
            default -> throw new IllegalStateException("no request line creates this object type");
        };
    }

    private static String panLine(String type) {
        return switch (type) {
            case "host", "network" -> "A1";
            case "address-range" -> "A2";
            case "service-tcp", "service-udp" -> "A3";
            default -> throw new IllegalStateException("no request line creates this object type");
        };
    }

    /** Field names as they ran on the managers (W3, W4, W6); range and udp are settled in the rehearsal. */
    private static Map<String, Object> objectBody(EditPlan.NewObject object) {
        String value = object.value();
        return switch (object.type()) {
            case "host" -> body("name", object.name(), "ip-address", value);
            case "network" -> body("name", object.name(), "subnet", value.substring(0, value.indexOf('/')),
                    "mask-length", Integer.parseInt(value.substring(value.indexOf('/') + 1)));
            case "address-range" -> body("name", object.name(), "ip-address-first", value.substring(0, value.indexOf('-')),
                    "ip-address-last", value.substring(value.indexOf('-') + 1));
            default -> body("name", object.name(), "port", value, "match-for-any", false);
        };
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    private RuleChangeJobRepository.WriteItem item(List<RuleChangeJobRepository.WriteItem> items, String kind, String name,
            String line, Map<String, Object> body, Set<String> changeLines) {
        changeLines.add(line);
        return new RuleChangeJobRepository.WriteItem(items.size() + 1, kind, name, line, write(body), "PLANNED", null);
    }

    private static RuleChangeJobRepository.WriteItem skipped(List<RuleChangeJobRepository.WriteItem> items, String kind,
            String name, String note) {
        return new RuleChangeJobRepository.WriteItem(items.size() + 1, kind, name, null, null, "SKIPPED", note);
    }

    private static String nameOr(String name, String uid) {
        return name == null || name.isBlank() ? uid : name;
    }

    /** The layer's UID when the stored policy knows it, else its name. */
    private static String layer(PolicySnapshot snapshot, PolicySnapshot.Section section, String name) {
        return snapshot.metadata().layerEnds().stream().filter(end -> end.sectionIds().contains(section.id()))
                .map(PolicySnapshot.LayerEnd::layerUid).filter(Objects::nonNull).findFirst().orElse(name);
    }

    private String write(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException(failed);
        }
    }
}
