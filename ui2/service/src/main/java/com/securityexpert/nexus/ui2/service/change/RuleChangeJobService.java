package com.securityexpert.nexus.ui2.service.change;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.PanRuleWriting;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The records of rule change jobs up to the check (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md): create, read,
 * change, tick, cancel, export. A job keeps the list as it was checked; no manager or device is contacted.
 */
public final class RuleChangeJobService {

    static final int LISTED = 100, NAME_MAX = 120, DESCRIPTION_MAX = 200;
    /** Measured on 2026-12-25/26 (design section 7): seconds to write one rule and to commit, Palo Alto only. */
    private static final double WRITE_MIN = 1.3, WRITE_MAX = 1.8;
    private static final int COMMIT_MIN = 85, COMMIT_MAX = 336;
    private static final Set<String> ACTIONS = Set.of("DISABLE", "DELETE");
    /** How a take back reads in the answers; its stored action is DELETE. */
    private static final String TAKE_BACK = "TAKE_BACK";

    /** A request that cannot be taken: {@code status} and the closed code of the answer. */
    static final class Refusal extends RuntimeException {
        private final int status;
        private final String code;
        private final String field;
        private final String message;

        Refusal(int status, String code, String field) {
            this(status, code, field, null);
        }

        /** @param message the reason in a plain sentence, or null */
        Refusal(int status, String code, String field, String message) {
            super(code);
            this.status = status;
            this.code = code;
            this.field = field;
            this.message = message;
        }

        int status() {
            return status;
        }

        Map<String, String> body() {
            if (message != null) return Map.of("error", code, "message", message);
            return field == null ? Map.of("error", code) : Map.of("error", code, "field", field);
        }
    }

    private final RuleChangeJobRepository jobs;
    private final RuleChangeCheck check;
    private final Function<String, Optional<PolicySnapshot>> policies;
    private final TopologyNamePseudonymizer names;
    private final Supplier<Map<String, String>> hostnames;
    private final ObjectMapper json = new ObjectMapper();

    /** @param names the pseudonyms of the masked answer; null refuses a masked request */
    public RuleChangeJobService(RuleChangeJobRepository jobs, PolicyRuleIndexRepository index,
            Supplier<Map<String, String>> delivery, Function<String, Optional<PolicySnapshot>> policies,
            TopologyNamePseudonymizer names) {
        this(jobs, index, delivery, policies, names, () -> null);
    }

    /** @param hostnames the manager names of an answer by device id, see {@link ManagerName#of} */
    public RuleChangeJobService(RuleChangeJobRepository jobs, PolicyRuleIndexRepository index,
            Supplier<Map<String, String>> delivery, Function<String, Optional<PolicySnapshot>> policies,
            TopologyNamePseudonymizer names, Supplier<Map<String, String>> hostnames) {
        this(jobs, index, delivery, policies, names, hostnames, () -> ProtectedSites.NONE);
    }

    private RuleChangeJobService(RuleChangeJobRepository jobs, PolicyRuleIndexRepository index,
            Supplier<Map<String, String>> delivery, Function<String, Optional<PolicySnapshot>> policies,
            TopologyNamePseudonymizer names, Supplier<Map<String, String>> hostnames, Supplier<ProtectedSites> sites) {
        this.hostnames = Objects.requireNonNull(hostnames);
        this.jobs = Objects.requireNonNull(jobs);
        this.check = new RuleChangeCheck(index, delivery, policies, sites);
        this.policies = policies;
        this.names = names;
    }

    /**
     * A service whose checks warn about rules of protected sites: the site networks and the stored extra networks as they
     * are at the time of each check. A check that cannot read them is refused; it never passes as "nothing protected".
     *
     * @param siteNetworks the IPAM rows of the protected locations that protect
     */
    public static RuleChangeJobService withProtectedSites(RuleChangeJobRepository jobs, PolicyRuleIndexRepository index,
            Supplier<Map<String, String>> delivery, Function<String, Optional<PolicySnapshot>> policies,
            TopologyNamePseudonymizer names, Supplier<Map<String, String>> hostnames,
            Supplier<List<IpamNetworkRepository.Network>> siteNetworks, ProtectedSiteSettingsRepository extras) {
        return new RuleChangeJobService(jobs, index, delivery, policies, names, hostnames,
                currentSites(siteNetworks, extras));
    }

    /** The protected sites as they are when asked; a {@link Refusal} when they cannot be read. */
    static Supplier<ProtectedSites> currentSites(Supplier<List<IpamNetworkRepository.Network>> siteNetworks,
            ProtectedSiteSettingsRepository extras) {
        return () -> {
            try {
                return ProtectedSites.of(siteNetworks.get(), extras.current()
                        .map(ProtectedSiteSettingsRepository.Stored::extraNetworks).orElse(List.of()));
            } catch (RuntimeException unreadable) {
                throw new Refusal(503, "PROTECTED_SITES_NOT_READABLE", null,
                        "The protected sites could not be read, so the rules were not checked. Try again.");
            }
        };
    }

    /** What a disabled rule gets at the end of its comment when nobody chose another text. */
    static String disableText(String jobName) {
        return "Disabled by Overwatch job " + jobName;
    }

    public RuleChangeJobApi.JobList list(boolean masked) {
        RuleChangeJobView view = view(masked);
        var stored = jobs.list(LISTED);
        Set<String> takeBacks = stored.stream().anyMatch(job -> "DELETE".equals(job.action()))
                ? jobs.takeBackJobIds() : Set.of();
        // Only a write job and a take back have a stored order that can hold a merge.
        Set<String> merges = !takeBacks.isEmpty() || stored.stream().anyMatch(job -> "WRITE".equals(job.action()))
                ? jobs.mergeJobIds() : Set.of();
        var listed = stored.stream()
                .map(job -> view.summary(job, takeBacks.contains(job.jobId()) ? TAKE_BACK : job.action(),
                        merges.contains(job.jobId())))
                .toList();
        return new RuleChangeJobApi.JobList(listed, Math.max(0, jobs.count() - listed.size()));
    }

    public RuleChangeJobApi.JobView read(String jobId, boolean masked) {
        return render(any(jobId), view(masked));
    }

    public RuleChangeJobApi.JobView create(RuleChangeJobApi.JobRequest request, String actor) {
        if (request == null) throw new Refusal(400, "BODY_REQUIRED", null);
        String name = name(request.name());
        String action = action(request.action());
        RuleChangeJobRepository.Job settings = settings(name, action, request.settings(), null);
        Instant listMade = instant(request.listMadeAt(), "listMadeAt");
        var checked = check.run(action, request.lines(), blankToNull(request.candidateId()), listMade);
        String now = now();
        var stored = assemble(UUID.randomUUID().toString(), 1, name, action, settings, listMade, List.of(), checked, now, now);
        jobs.create(stored, actor);
        return read(stored.job().jobId(), false);
    }

    /** A field left out keeps its stored value; an empty text clears the chosen policy, the list time or the start time. */
    public RuleChangeJobApi.JobView change(String jobId, RuleChangeJobApi.JobRequest request, String actor) {
        if (request == null) throw new Refusal(400, "BODY_REQUIRED", null);
        var before = open(jobId);
        var job = before.job();
        if (Boolean.TRUE.equals(request.leaveOutProtected())) return leaveOutProtected(before, actor);
        String name = request.name() == null ? job.name() : name(request.name());
        String action = request.action() == null ? job.action() : action(request.action());
        var settings = settings(name, action, request.settings(), job);
        Instant listMade = request.listMadeAt() == null ? RuleChangeCheck.instant(job.listMadeAt())
                : instant(request.listMadeAt(), "listMadeAt");
        boolean newList = request.lines() != null;
        List<String> lines = newList ? request.lines() : pasted(before.items());
        // A new list is chosen for anew, and its risky rules are left out again.
        String kept = request.candidateId() == null && !newList ? job.chosenCandidateId() : blankToNull(request.candidateId());
        RuleChangeCheck.Checked checked;
        try {
            checked = check.run(action, lines, kept, listMade);
        } catch (RuleListResolver.Refusal refusal) {
            // The policy chosen before is no longer stored: propose again.
            if (request.candidateId() != null || !"UNKNOWN_CANDIDATE".equals(refusal.code())) throw refusal;
            checked = check.run(action, lines, null, listMade);
        }
        var after = assemble(jobId, job.revision(), name, action, settings, listMade, newList ? List.of() : job.tickedClasses(),
                checked, job.createdAt(), now());
        if (!jobs.replace(after, actor, "rule_change_job_update")) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        return read(jobId, false);
    }

    /**
     * Takes the rules of protected sites out of the job, with the lines that repeat them. What stays keeps its check, its
     * ticks and its proven content, and the job gets a new digest.
     */
    private RuleChangeJobApi.JobView leaveOutProtected(RuleChangeJobRepository.Stored before, String actor) {
        var job = before.job();
        Set<Integer> left = before.items().stream()
                .filter(i -> i.partNo() != null && i.warningClasses().contains(RuleChangeCheck.PROTECTED_SITE_NETWORK)
                        && (RuleChangeCheck.WILL_CHANGE.equals(i.result())
                                || RuleChangeCheck.NEEDS_A_LOOK.equals(i.result())))
                .map(RuleChangeJobRepository.Item::lineNo).collect(Collectors.toSet());
        if (left.isEmpty()) return read(job.jobId(), false);
        List<RuleChangeJobRepository.Item> items = before.items().stream()
                .filter(i -> !left.contains(i.lineNo()) && (i.duplicateOf() == null || !left.contains(i.duplicateOf())))
                .toList();
        if (items.stream().noneMatch(i -> i.partNo() != null)) {
            throw new Refusal(409, "ONLY_PROTECTED_RULES", null,
                    "Every rule of this job is of a protected site, so nothing would be left. Cancel the job instead.");
        }
        Set<Integer> partNos = items.stream().map(RuleChangeJobRepository.Item::partNo).filter(Objects::nonNull)
                .collect(Collectors.toSet());
        List<RuleChangeJobRepository.Part> parts = before.parts().stream().filter(p -> partNos.contains(p.partNo()))
                .toList();
        var smaller = new RuleChangeJobRepository.Job(job.jobId(), job.name(), job.action(), job.state(), job.revision(),
                job.chosenCandidateId(), job.listMadeAt(), job.tickedClasses(), job.firstBatch(), job.rulesPerCommit(),
                job.description(), job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(),
                job.digest(), items.size(), job.selectedRules(), parts.size(), job.candidatesJson(), job.createdAt(), now(),
                job.checkedAt(), job.cancelledAt());
        var after = new RuleChangeJobRepository.Stored(with(smaller, job.tickedClasses(), parts, items), parts, items);
        if (!jobs.replace(after, actor, "rule_change_job_update")) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        return read(job.jobId(), false);
    }

    /**
     * The items of a delete job made from a disable job, judged against the protected sites of now. A rule of a protected
     * site starts unticked, even when it was ticked for the disable. An item whose stored policy cannot be read keeps what
     * the earlier job found.
     */
    List<RuleChangeJobRepository.Item> markProtected(List<RuleChangeJobRepository.Part> parts,
            List<RuleChangeJobRepository.Item> items) {
        ProtectedSites sites = check.currentSites();
        if (sites.isEmpty() && items.stream()
                .noneMatch(i -> i.warningClasses().contains(RuleChangeCheck.PROTECTED_SITE_NETWORK))) {
            return items;
        }
        Map<Integer, RuleChangeJobRepository.Part> byNo = parts.stream()
                .collect(Collectors.toMap(RuleChangeJobRepository.Part::partNo, p -> p));
        Map<String, Optional<PolicySnapshot>> loaded = new java.util.HashMap<>();
        return items.stream().map(item -> {
            var part = byNo.get(item.partNo());
            var snapshot = loaded.computeIfAbsent(part.policyId(), policies).orElse(null);
            var matches = check.protectedSites(sites, snapshot, part.target(), item.uid(), item.name());
            List<String> warnings = new ArrayList<>(item.warningClasses());
            String detailJson = item.detailJson();
            if (matches.isPresent()) {
                warnings.remove(RuleChangeCheck.PROTECTED_SITE_NETWORK);
                if (!matches.get().isEmpty()) warnings.add(RuleChangeCheck.PROTECTED_SITE_NETWORK);
                detailJson = write(read(detailJson, new TypeReference<RuleChangeCheck.Detail>() { })
                        .withProtectedSites(matches.get()));
            }
            boolean touched = warnings.contains(RuleChangeCheck.PROTECTED_SITE_NETWORK);
            String result = touched ? RuleChangeCheck.NEEDS_A_LOOK
                    : warnings.isEmpty() ? RuleChangeCheck.WILL_CHANGE : item.result();
            return new RuleChangeJobRepository.Item(item.lineNo(), item.inputText(), item.kind(), result,
                    item.reason(), item.duplicateOf(), item.partNo(), item.uid(), item.name(), item.layerUid(), item.layer(),
                    item.rulebase(), item.position(), item.contentDigest(), List.copyOf(warnings),
                    item.ticked() && !touched, detailJson);
        }).toList();
    }

    /**
     * The warnings a job made from an earlier one counts as ticked. None, unless it holds a rule of a protected site: then
     * the person has to be able to tick that one, so the warnings accepted in the earlier job stay ticked.
     */
    static List<String> carriedTicks(List<RuleChangeJobRepository.Item> items) {
        if (items.stream().noneMatch(i -> i.warningClasses().contains(RuleChangeCheck.PROTECTED_SITE_NETWORK))) {
            return List.of();
        }
        return RuleChangeCheck.WARNING_CLASSES.stream()
                .filter(c -> !RuleChangeCheck.PROTECTED_SITE_NETWORK.equals(c)
                        && items.stream().anyMatch(i -> i.warningClasses().contains(c)))
                .toList();
    }

    static List<RuleChangeJobRepository.Item> withoutProtected(List<RuleChangeJobRepository.Item> items) {
        return items.stream().map(item -> !item.warningClasses().contains(RuleChangeCheck.PROTECTED_SITE_NETWORK) ? item
                : new RuleChangeJobRepository.Item(item.lineNo(), item.inputText(), item.kind(), item.result(),
                        item.reason(), item.duplicateOf(), item.partNo(), item.uid(), item.name(), item.layerUid(),
                        item.layer(), item.rulebase(), item.position(), item.contentDigest(),
                        item.warningClasses().stream()
                                .filter(w -> !RuleChangeCheck.PROTECTED_SITE_NETWORK.equals(w)).toList(),
                        item.ticked(), item.detailJson()))
                .toList();
    }

    /** Ticking a class selects the rules whose every warning class is ticked; nothing else changes. */
    public RuleChangeJobApi.JobView tick(String jobId, RuleChangeJobApi.TickRequest request, String actor) {
        if (request == null || request.warningClass() == null || request.ticked() == null) {
            throw new Refusal(400, "BODY_REQUIRED", null);
        }
        if (!RuleChangeCheck.WARNING_CLASSES.contains(request.warningClass())) {
            throw new Refusal(400, "UNKNOWN_WARNING_CLASS", null);
        }
        var before = open(jobId);
        var job = before.job();
        List<String> ticked = RuleChangeCheck.WARNING_CLASSES.stream()
                .filter(c -> c.equals(request.warningClass()) ? request.ticked() : job.tickedClasses().contains(c)).toList();
        List<RuleChangeJobRepository.Item> items = before.items().stream()
                .map(i -> withTick(i, selected(i.result(), i.warningClasses(), ticked))).toList();
        var after = new RuleChangeJobRepository.Stored(with(job, ticked, before.parts(), items), before.parts(), items);
        if (!jobs.replace(after, actor, "rule_change_job_tick")) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        return read(jobId, false);
    }

    /** A job that writes new rules can be cancelled too. */
    public RuleChangeJobApi.JobView cancel(String jobId, String actor) {
        if ("CANCELLED".equals(any(jobId).job().state())) throw new Refusal(409, "JOB_CANCELLED", null);
        if (!jobs.cancel(jobId, actor)) throw new Refusal(409, "CHANGED_MEANWHILE", null);
        return render(any(jobId), view(false));
    }

    /** The selected rules as a workbook; the export is recorded before the bytes leave. */
    public byte[] export(String jobId, String actor) {
        var stored = stored(jobId);
        Map<Integer, RuleChangeJobRepository.Part> parts = stored.parts().stream()
                .collect(Collectors.toMap(RuleChangeJobRepository.Part::partNo, p -> p));
        List<List<String>> checkPoint = new ArrayList<>(), paloAlto = new ArrayList<>();
        for (var item : inRunOrder(stored.items())) {
            var part = parts.get(item.partNo());
            if ("CP".equals(part.vendor())) checkPoint.add(List.of(part.target(), part.policyName(), item.uid()));
            else paloAlto.add(List.of(part.target(), item.name()));
        }
        byte[] bytes = RuleChangeExport.workbook(checkPoint, paloAlto);
        jobs.recordExport(jobId, stored.job().digest(), checkPoint.size() + paloAlto.size(), actor);
        return bytes;
    }

    // ---- assembling ---------------------------------------------------------------------------------------------------

    private RuleChangeJobRepository.Stored assemble(String jobId, int revision, String name, String action,
            RuleChangeJobRepository.Job settings, Instant listMade, List<String> ticked, RuleChangeCheck.Checked checked,
            String createdAt, String checkedAt) {
        List<RuleChangeJobRepository.Part> parts = checked.parts().stream().map(p -> new RuleChangeJobRepository.Part(
                p.partNo(), p.policyId(), p.vendor(), p.managerId(), p.manager(), p.target(), p.policy(), p.collectedAt(),
                p.complete(), p.delivery())).toList();
        List<RuleChangeJobRepository.Item> items = checked.items().stream().map(i -> new RuleChangeJobRepository.Item(
                i.line(), i.text(), i.kind(), i.result(), i.reason(), i.duplicateOf(), i.partNo(), i.uid(), i.name(),
                i.layerUid(), i.layer(), i.rulebase(), i.position(), i.contentDigest(), i.warnings(),
                selected(i.result(), i.warnings(), ticked), write(i.detail()))).toList();
        var job = new RuleChangeJobRepository.Job(jobId, name, action, checked.draft() ? "DRAFT" : "CHECKED", revision,
                checked.chosen(), listMade == null ? null : listMade.toString(), ticked, settings.firstBatch(),
                settings.rulesPerCommit(), settings.description(), settings.afterBatch(), settings.commitWaitMinutes(),
                settings.stopAfterFailures(), settings.startAt(), "", items.size(), 0, parts.size(), write(checked.candidates()),
                createdAt, checkedAt, checkedAt, null);
        return new RuleChangeJobRepository.Stored(with(job, ticked, parts, items), parts, items);
    }

    /** The job with these ticks, its selected rule count and the digest over what is selected. */
    static RuleChangeJobRepository.Job with(RuleChangeJobRepository.Job job, List<String> ticked,
            List<RuleChangeJobRepository.Part> parts, List<RuleChangeJobRepository.Item> items) {
        Map<Integer, RuleChangeJobRepository.Part> byNo = parts.stream()
                .collect(Collectors.toMap(RuleChangeJobRepository.Part::partNo, p -> p));
        List<RuleChangeDigest.Rule> rules = inRunOrder(items).stream().map(i -> {
            var part = byNo.get(i.partNo());
            return new RuleChangeDigest.Rule(part.managerId(), part.target(), i.uid(), i.name(),
                    i.layerUid() != null ? i.layerUid() : i.layer(), i.contentDigest());
        }).toList();
        String digest = RuleChangeDigest.job(job.action(), null, digestSettings(job), List.of(), rules);
        return new RuleChangeJobRepository.Job(job.jobId(), job.name(), job.action(), job.state(), job.revision(),
                job.chosenCandidateId(), job.listMadeAt(), ticked, job.firstBatch(), job.rulesPerCommit(), job.description(),
                job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(), digest, job.lineCount(),
                rules.size(), job.partCount(), job.candidatesJson(), job.createdAt(), job.updatedAt(), job.checkedAt(),
                job.cancelledAt());
    }

    private static Map<String, String> digestSettings(RuleChangeJobRepository.Job job) {
        Map<String, String> settings = new LinkedHashMap<>();
        settings.put("firstBatch", Integer.toString(job.firstBatch()));
        settings.put("rulesPerCommit", Integer.toString(job.rulesPerCommit()));
        settings.put("description", job.description());
        settings.put("afterBatch", job.afterBatch());
        settings.put("commitWaitMinutes", Integer.toString(job.commitWaitMinutes()));
        settings.put("stopAfterFailures", Integer.toString(job.stopAfterFailures()));
        settings.put("startAt", job.startAt());
        return settings;
    }

    /** The selected rules, policy by policy, each in list order. */
    private static List<RuleChangeJobRepository.Item> inRunOrder(List<RuleChangeJobRepository.Item> items) {
        return items.stream().filter(RuleChangeJobRepository.Item::ticked)
                .sorted(Comparator.comparing(RuleChangeJobRepository.Item::partNo)
                        .thenComparingInt(RuleChangeJobRepository.Item::lineNo))
                .toList();
    }

    static boolean selected(String result, List<String> warnings, List<String> ticked) {
        return RuleChangeCheck.WILL_CHANGE.equals(result)
                || RuleChangeCheck.NEEDS_A_LOOK.equals(result) && ticked.containsAll(warnings);
    }

    private static RuleChangeJobRepository.Item withTick(RuleChangeJobRepository.Item i, boolean ticked) {
        return new RuleChangeJobRepository.Item(i.lineNo(), i.inputText(), i.kind(), i.result(), i.reason(), i.duplicateOf(),
                i.partNo(), i.uid(), i.name(), i.layerUid(), i.layer(), i.rulebase(), i.position(), i.contentDigest(),
                i.warningClasses(), ticked, i.detailJson());
    }

    /** The stored list with its line numbers, blank lines included. */
    private static List<String> pasted(List<RuleChangeJobRepository.Item> items) {
        List<String> lines = new ArrayList<>();
        for (var item : items) {
            while (lines.size() < item.lineNo() - 1) lines.add("");
            lines.add(item.inputText());
        }
        return lines;
    }

    // ---- reading ------------------------------------------------------------------------------------------------------

    private RuleChangeJobApi.JobView render(RuleChangeJobRepository.Stored stored, RuleChangeJobView view) {
        var job = stored.job();
        Map<Integer, String> vendors = stored.parts().stream()
                .collect(Collectors.toMap(RuleChangeJobRepository.Part::partNo, RuleChangeJobRepository.Part::vendor));
        Map<String, Integer> results = RuleChangeJobView.zeroes(RuleChangeCheck.RESULTS);
        Map<String, Integer> warnings = RuleChangeJobView.zeroes(RuleChangeCheck.WARNING_CLASSES);
        int notKnown = 0;
        List<RuleChangeJobApi.ItemView> items = new ArrayList<>();
        for (var item : stored.items()) {
            var detail = read(item.detailJson(), new TypeReference<RuleChangeCheck.Detail>() { });
            results.merge(item.result(), 1, Integer::sum);
            item.warningClasses().forEach(c -> warnings.merge(c, 1, Integer::sum));
            if (item.partNo() != null && detail.hits() == null && detail.lastHit() == null) notKnown++;
            items.add(view.item(item, detail, item.partNo() == null ? null : vendors.get(item.partNo())));
        }
        var order = "WRITE".equals(job.action()) ? writeView(stored, view) : null;
        var takeBack = "DELETE".equals(job.action()) ? takeBackView(job.jobId(), view) : null;
        boolean ordered = order != null || takeBack != null;
        var parts = stored.parts().stream().map(p -> {
            if (ordered) return view.part(p, job.selectedRules(), job.selectedRules());
            var of = stored.items().stream().filter(i -> Objects.equals(i.partNo(), p.partNo())).toList();
            return view.part(p, of.size(), (int) of.stream().filter(RuleChangeJobRepository.Item::ticked).count());
        }).toList();
        var candidates = read(job.candidatesJson(), new TypeReference<List<RuleChangeJobApi.CandidateView>>() { })
                .stream().map(view::candidate).toList();
        return new RuleChangeJobApi.JobView(job.jobId(), view.jobName(job.name()),
                takeBack == null ? job.action() : TAKE_BACK, job.state(), job.digest(),
                job.createdAt(), job.updatedAt(), job.checkedAt(), job.cancelledAt(), job.listMadeAt(),
                job.chosenCandidateId(), view.settings(job), job.tickedClasses(), job.lineCount(), job.selectedRules(),
                results, warnings, job.listMadeAt() != null, notKnown, parts, items, candidates, estimate(stored), order,
                takeBack);
    }

    private RuleChangeJobApi.WriteView writeView(RuleChangeJobRepository.Stored stored, RuleChangeJobView view) {
        var order = jobs.findWrite(stored.job().jobId())
                .orElseThrow(() -> new IllegalStateException("stored rule change record not readable"));
        var part = stored.parts().get(0);
        // While the Palo Alto real run is off, that is what keeps it shut, not a fact of a rehearsal.
        List<String> open = "PAN".equals(part.vendor()) && !PanRuleWriting.REAL_RUN_SWITCHED_ON
                ? List.of(PanRuleWriting.REAL_RUN_OFF_WORDS)
                : RuleChangeWriteService.openFacts(jobs, "PAN".equals(part.vendor()), part.managerId(),
                        order.header().layer(), order.header().requestLines(), order.header().planJson());
        var answer = "PAN".equals(part.vendor()) ? jobs.validationAnswer(stored.job().jobId()).orElse(null) : null;
        if (RuleChangeWriteService.merge(order.header().planJson())) {
            return view.merge(order, mergePlan(order), open, refusals(stored.job().jobId(), order));
        }
        return view.write(order, plan(order), open, "PAN".equals(part.vendor())
                ? rehearsalFacts(stored.job().jobId(), part.managerId(), order, view, answer) : List.of(),
                "PAN".equals(part.vendor()) ? jobs.liveNotes(stored.job().jobId())
                        : refusals(stored.job().jobId(), order), answer);
    }

    /** What the manager said to refused requests; read only when an item is refused. */
    private List<String> refusals(String jobId, RuleChangeJobRepository.Write order) {
        return order.items().stream().anyMatch(item -> "REFUSED".equals(item.state()))
                ? jobs.liveNotes(jobId, RuleChangeLiveLines.MANAGER_REFUSAL) : List.of();
    }

    /**
     * Each thing a Palo Alto rehearsal has to show for this order and whether it did: by this job's own run when it is a
     * rehearsal that recorded anything, else by the newest finished rehearsal of the same order.
     */
    private List<RuleChangeJobApi.RehearsalFact> rehearsalFacts(String jobId, String managerId,
            RuleChangeJobRepository.Write order, RuleChangeJobView view,
            RuleChangeJobRepository.ValidationAnswer answer) {
        var ordered = RuleChangeWriteService.ordered(order.header().planJson()).orElse(null);
        if (ordered == null) return List.of();
        Map<String, String> own = order.rehearsal() ? jobs.rehearsalFacts(jobId) : Map.of();
        Map<String, String> seen = !own.isEmpty() ? own
                : jobs.rehearsal(managerId, order.header().layer(), order.header().requestLines(),
                        order.header().planJson()).map(RehearsalProof.Rehearsal::facts).orElse(Map.of());
        // Who accepted a warning is known for this job's own run only; another rehearsal's is said as a person.
        String person = own.isEmpty() || answer == null ? "a person" : view.person(answer.by());
        return PanRehearsalFacts.needed(ordered.write()).stream()
                .map(fact -> new RuleChangeJobApi.RehearsalFact(fact.lines(), fact.words(),
                        "YES".equals(seen.get(fact.key())),
                        PanRehearsalFacts.WARNED_ACCEPTED.equals(seen.get(fact.key())) ? person : null))
                .toList();
    }

    /** Null when the job is a delete over a list. The write job's plan says what the items are. */
    private RuleChangeJobApi.TakeBackView takeBackView(String jobId, RuleChangeJobView view) {
        var order = jobs.findWrite(jobId).orElse(null);
        if (order == null) return null;
        var covered = RuleChangeTakeBack.ordered(order.header().planJson())
                .orElseThrow(() -> new IllegalStateException("stored rule change record not readable"));
        if (covered.merge() != null) {
            return view.takeBackMerge(order, covered, jobs.findWrite(covered.sourceJobId()).map(this::mergePlan).orElse(null),
                    refusals(jobId, order));
        }
        EditPlan plan = jobs.findWrite(covered.sourceJobId()).map(this::plan).orElse(null);
        String written = covered.writtenComment();
        String restored = written == null ? null
                : RuleChangeTakeBack.commentBefore(written, order.header().labelText()).orElse(null);
        return view.takeBack(order, covered.sourceJobId(), plan, restored);
    }

    private EditPlan plan(RuleChangeJobRepository.Write order) {
        return plan(order, EditPlan.class);
    }

    private MergePlan mergePlan(RuleChangeJobRepository.Write order) {
        return plan(order, MergePlan.class);
    }

    private <T> T plan(RuleChangeJobRepository.Write order, Class<T> type) {
        try {
            return json.treeToValue(json.readTree(order.header().planJson()).get("plan"), type);
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException("stored rule change record not readable", failed);
        }
    }

    /** Commits are per policy; the first, small batch is taken once, from the first Palo Alto policy. */
    static RuleChangeJobApi.Estimate estimate(RuleChangeJobRepository.Stored stored) {
        int paloAlto = 0, checkPoint = 0, commits = 0;
        boolean first = stored.job().firstBatch() > 0;
        for (var part : stored.parts()) {
            int rules = (int) stored.items().stream()
                    .filter(i -> i.ticked() && Objects.equals(i.partNo(), part.partNo())).count();
            if (!"PAN".equals(part.vendor())) {
                checkPoint += rules;
                continue;
            }
            paloAlto += rules;
            if (first && rules > 0) {
                commits++;
                rules -= Math.min(rules, stored.job().firstBatch());
                first = false;
            }
            commits += (rules + stored.job().rulesPerCommit() - 1) / stored.job().rulesPerCommit();
        }
        return new RuleChangeJobApi.Estimate(paloAlto, commits, (int) Math.round(paloAlto * WRITE_MIN) + commits * COMMIT_MIN,
                (int) Math.round(paloAlto * WRITE_MAX) + commits * COMMIT_MAX, checkPoint,
                checkPoint > 0 ? "NOT_MEASURED_YET" : null);
    }

    /**
     * A job over a list of rules. A job that writes new rules and its take back hold none, and none of these routes may
     * rewrite them.
     */
    private RuleChangeJobRepository.Stored stored(String jobId) {
        var stored = any(jobId);
        if ("WRITE".equals(stored.job().action()) || takeBack(jobId, stored.job().action())) {
            throw new Refusal(409, "WRITE_JOB", null);
        }
        return stored;
    }

    /** A delete job with an order is the take back of a write job (V2 section 5). */
    private boolean takeBack(String jobId, String action) {
        return "DELETE".equals(action) && jobs.findWrite(jobId).isPresent();
    }

    /** The stored policy as the policy screens read it; empty when it cannot be read. */
    Optional<PolicySnapshot> policy(String policyId) {
        return policies.apply(policyId);
    }

    private RuleChangeJobRepository.Stored any(String jobId) {
        if (jobId == null || jobId.length() != 36) throw new Refusal(404, "JOB_NOT_FOUND", null);
        return jobs.find(jobId).orElseThrow(() -> new Refusal(404, "JOB_NOT_FOUND", null));
    }

    private RuleChangeJobRepository.Stored open(String jobId) {
        var stored = stored(jobId);
        if ("CANCELLED".equals(stored.job().state())) throw new Refusal(409, "JOB_CANCELLED", null);
        return stored;
    }

    private RuleChangeJobView view(boolean masked) {
        if (masked && names == null) throw new IllegalStateException("rule change projection unavailable");
        return new RuleChangeJobView(masked ? names : null, hostnames.get());
    }

    // ---- request values -----------------------------------------------------------------------------------------------

    private static String name(String name) {
        String value = name == null ? "" : name.strip();
        if (value.isEmpty() || value.length() > NAME_MAX || value.indexOf(0) >= 0) {
            throw new Refusal(400, "NAME_REQUIRED", "name");
        }
        return value;
    }

    private static String action(String action) {
        if (action == null || !ACTIONS.contains(action)) throw new Refusal(400, "ACTION_NOT_SUPPORTED", "action");
        return action;
    }

    /** The settings of design section 5; a value left out keeps the stored one, or takes the default. Only these fields are read. */
    static RuleChangeJobRepository.Job settings(String name, String action, RuleChangeJobApi.SettingsRequest request,
            RuleChangeJobRepository.Job stored) {
        var asked = request != null ? request
                : new RuleChangeJobApi.SettingsRequest(null, null, null, null, null, null, null);
        int firstBatch = number(asked.firstBatch(), stored == null ? 10 : stored.firstBatch(), 0, 50, "firstBatch");
        int perCommit = number(asked.rulesPerCommit(), stored == null ? 500 : stored.rulesPerCommit(), 1, 500,
                "rulesPerCommit");
        int wait = number(asked.commitWaitMinutes(), stored == null ? 30 : stored.commitWaitMinutes(), 15, 60,
                "commitWaitMinutes");
        int failures = number(asked.stopAfterFailures(), stored == null ? 5 : stored.stopAfterFailures(), 1, 50,
                "stopAfterFailures");
        String description = asked.description() != null ? asked.description()
                : stored != null ? stored.description() : disableText(name);
        if (description.length() > DESCRIPTION_MAX || description.indexOf(0) >= 0) {
            throw new Refusal(400, "SETTING_OUT_OF_RANGE", "description");
        }
        String after = asked.afterBatch() != null ? asked.afterBatch() : stored != null ? stored.afterBatch() : "GO_ON";
        if (!"GO_ON".equals(after) && !"WAIT".equals(after)) throw new Refusal(400, "SETTING_OUT_OF_RANGE", "afterBatch");
        Instant startAt = asked.startAt() != null ? instant(asked.startAt(), "startAt")
                : stored != null ? RuleChangeCheck.instant(stored.startAt()) : null;
        return new RuleChangeJobRepository.Job(null, name, action, null, 0, null, null, List.of(), firstBatch, perCommit,
                description, after, wait, failures, startAt == null ? null : startAt.toString(), null, 0, 0, 0, null, null,
                null, null, null);
    }

    private static int number(Integer asked, int otherwise, int min, int max, String field) {
        int value = asked == null ? otherwise : asked;
        if (value < min || value > max) throw new Refusal(400, "SETTING_OUT_OF_RANGE", field);
        return value;
    }

    /** Null for an empty text. */
    private static Instant instant(String text, String field) {
        if (text == null || text.isBlank()) return null;
        Instant value = RuleChangeCheck.instant(text);
        if (value == null) throw new Refusal(400, "TIME_NOT_READABLE", field);
        return value;
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() || text.indexOf(0) >= 0 ? null : text;
    }

    private static String now() {
        return Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
    }

    private String write(Object value) {
        try {
            return json.writeValueAsString(value);
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException(failed);
        }
    }

    private <T> T read(String text, TypeReference<T> type) {
        try {
            return json.readValue(text, type);
        } catch (JsonProcessingException failed) {
            throw new IllegalStateException("stored rule change record not readable", failed);
        }
    }
}
