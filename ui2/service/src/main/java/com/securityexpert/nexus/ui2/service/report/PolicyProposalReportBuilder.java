package com.securityexpert.nexus.ui2.service.report;

import com.securityexpert.nexus.ui2.platform.RuleLabel;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyCpUnusedCaveat;
import com.securityexpert.nexus.ui2.service.policy.RuleReferenceDates;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsights;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalObservation;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyZeroHits;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * POL-01, the Policy Insights cleanup and change proposal report (Policy Insights Part R lane R-6; design
 * POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.5; PO 2026-12-07: PDF, CSV and XLSX). One report of either one
 * stored proposal (its rules, chosen options and pinned rule versions) or one finding queue of one policy as the latest
 * stored snapshot has it (the findings, no option chosen). Sections, in order: the header and freshness block, the coverage
 * and UNKNOWN block (never omitted), the action and effect summary, the ordered change-board table, the before and after
 * appendix (reorder and merge items only) and the fixed limits.
 *
 * <ul>
 *   <li><b>Stored evidence only.</b> The proposal, the latest stored snapshot and its analysis are read through the policy
 *       services; no device is contacted and nothing is written. Part W (device writes) does not exist in this report.</li>
 *   <li><b>View.</b> A masked view (a MASKED projection, or any replay viewer) takes every policy value through the
 *       function the Insights and proposal routes use ({@link Source#masked}): rule and package names are pseudonyms,
 *       operator reasons read "reason present", principals are tokens. The one report masking pass then covers the rest.</li>
 *   <li><b>Words.</b> Nothing here says safe, ready, pass or healthy for an unproven finding; an unreadable or unproven
 *       value is printed as UNKNOWN or NOT_EVALUABLE, and a capped list says how many rows it does not list.</li>
 * </ul>
 */
public final class PolicyProposalReportBuilder implements ReportBuilder {

    public static final String PROPOSAL_NOT_FOUND = "PROPOSAL_NOT_FOUND";
    public static final String POLICY_NOT_FOUND = "POLICY_NOT_FOUND";
    public static final String PLANE_SNAPSHOT = "stored policy snapshot";

    /** The two fixed sentences every POL-01 report carries (design 2.5 item 4). */
    public static final String HONESTY_RECORDS = "Overwatch records proposed policy changes and owner/administrator approvals; "
            + "it has not modified any firewall or management server.";
    public static final String HONESTY_INTENT = "All findings reflect parsed management policy intent as of the snapshot "
            + "timestamp above; gateway installation state is not verified (INSTALL_STATE_NOT_VERIFIED).";

    /** The most rows the change-board table lists; the rest is counted, never listed ("+N more"). */
    public static final int MAX_ROWS = PolicyQueryService.REPORT_MAX_INSIGHTS;
    /** The most rows the before and after appendix lists. */
    public static final int MAX_ORDER_ROWS = 200;

    /** The insight types of each queue (the Insights screen's own queue membership); {@code all} is every type. */
    public static final Map<String, Set<String>> QUEUE_TYPES = Map.of(
            "expired", Set.of("I9"),
            "objects", Set.of("I11", "I12"),
            "disabled", Set.of("I8"),
            "shadowed", Set.of("I1", "I2", "I3", "I4"),
            "unused", Set.of("I10"),
            "broad", Set.of("I6", "I13", "I14"),
            "reorder", Set.of("I7", "I5"),
            "all", Set.of());

    private static final Map<String, String> QUEUE_LABEL = Map.of("objects", "Unused and duplicate objects", "expired", "Expired", "disabled", "Disabled",
            "shadowed", "Shadowed", "unused", "Unused", "broad", "Broad", "reorder", "Reorder and merge", "all", "All insights");
    /** The I5 counter word of a narrow rule above its wide rule ({@code PolicyMerge}) and its name in the report: no merge. */
    private static final String NARROWED_RESULT = "NARROW_ABOVE_WIDE", NARROWED_LABEL = "Narrowed rule above its wider rule (not a merge)";
    private static final Map<String, String> TYPE_LABEL = Map.ofEntries(Map.entry("I1", "Redundant (shadowed)"),
            Map.entry("I2", "Conflicting (shadowed)"), Map.entry("I3", "Covered by earlier rules together"),
            Map.entry("I4", "Partly shadowed"), Map.entry("I5", "Merge candidate"), Map.entry("I6", "Broad rule"),
            Map.entry("I7", "Reorder candidate"), Map.entry("I8", "Disabled rule"), Map.entry("I9", "Time-limited rule"),
            Map.entry("I10", "Zero or old hits"), Map.entry("I11", "Unused object"), Map.entry("I12", "Duplicate objects"),
            Map.entry("I13", "Unused cell member"),
            Map.entry("I14", "Observed narrower"));
    private static final Map<String, String> ACTION_LABEL = Map.of("ALLOW", "Allow", "DENY", "Deny", "OTHER", "Other");
    private static final List<String> OPTIONS = List.of("DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "MERGE_RULES",
            "KEEP_WITH_REASON", "REMOVE_MEMBER", "NARROW_RULE");
    private static final Map<String, String> OPTION_LABEL = Map.of("DELETE_RULE", "Delete", "DISABLE_RULE", "Disable",
            "REORDER_RULE", "Reorder", "MERGE_RULES", "Merge", "KEEP_WITH_REASON", "Keep (with reason)",
            "REMOVE_MEMBER", "Remove member", "NARROW_RULE", "Narrow (new rule above)");
    private static final List<String> EFFECTS = List.of("NO_BEHAVIOUR_CHANGE", "VERDICT_SAFE_INSPECTION_CHANGES",
            "BEHAVIOUR_MAY_CHANGE", "RETENTION_NOTE");
    private static final Map<String, String> EFFECT_LABEL = Map.of("NO_BEHAVIOUR_CHANGE", "No behaviour change",
            "VERDICT_SAFE_INSPECTION_CHANGES", "Verdict-safe, inspection changes", "BEHAVIOUR_MAY_CHANGE",
            "Behaviour may change", "RETENTION_NOTE", "Retention note");
    private static final List<String> GRADES = List.of("PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE");
    private static final List<String> ITEM_OBSERVATIONS = List.of(
            "PENDING", "REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "MERGE_OBSERVED",
            "KEPT_VALID", "KEPT_INVALIDATED", "DRIFTED");
    private static final Map<String, String> ITEM_OBSERVATION_MEANING = Map.of(
            "PENDING", "awaiting a newer completed policy collection or management change",
            "REMOVAL_OBSERVED", "rule key, or the planned cell member, absent in a completed post-approval snapshot",
            "DISABLE_OBSERVED", "rule observed with enabled = false in a completed post-approval snapshot",
            "REORDER_OBSERVED", "rule observed above its target rule in the same layer in a completed post-approval snapshot",
            "MERGE_OBSERVED", "new merged rule created above disabled members (CREATED_OBSERVED + DISABLE_OBSERVED), or surviving rule cell widened to the union, in a completed post-approval snapshot",
            "KEPT_VALID", "kept rule and reachable object hashes still match in the latest completed snapshot",
            "KEPT_INVALIDATED", "kept rule or reachable object hash changed in a later completed snapshot (rule resurfaced)",
            "DRIFTED", "rule or target rule changed in a way that does not match the approved option");
    private static final String UNKNOWN = "UNKNOWN";
    private static final String NOT_DECIDED = "Not decided (queue snapshot)";

    /** What POL-01 reads: one stored proposal, or one policy's stored snapshot analysis, and the screen's projection. */
    public interface Source {
        /** True when a proposal with this id is stored (existence only). */
        boolean proposalExists(String proposalId);

        /** True when a stored snapshot of this policy exists (existence only; no analysis is run). */
        boolean policyExists(String policyId);

        /** The stored proposal as the screen route answers it, plus the target rule of each reorder or merge item. */
        Optional<Map<String, Object>> proposal(String proposalId);

        /**
         * The facts of one policy's latest stored snapshot: package, collection time, completeness, counts, the not
         * evaluable reasons, and at most {@code cap} insights of {@code types} (every type when empty), unmasked.
         */
        Optional<Map<String, Object>> facts(String policyId, int days, Set<String> types, int cap);

        /** The cleanup run block of a proposal that is a stage of a run (unmasked); empty otherwise. */
        default Optional<Map<String, Object>> cleanupRun(String proposalId) {
            return Optional.empty();
        }

        /** The latest stored snapshot of one policy as the screens judge it (the unused-rule workbook). */
        default Optional<PolicySnapshot> snapshot(String policyId) {
            return Optional.empty();
        }

        /** The policy change history of one snapshot, for the rules' reference dates. */
        default RuleReferenceDates.History ruleHistory(PolicySnapshot snapshot) {
            return RuleReferenceDates.History.NONE;
        }

        /** The screen route's projection for a masked view (the aiview projection of the Policy screens). */
        Map<String, Object> masked(Map<String, Object> body);

        /** Production source over the policy services. */
        static Source of(PolicyProposalService proposals, PolicyQueryService policies) {
            return of(proposals, policies, proposalId -> Optional.empty());
        }

        /** As above, with the cleanup runs that link proposals into stages. */
        static Source of(PolicyProposalService proposals, PolicyQueryService policies,
                java.util.function.Function<String, Optional<Map<String, Object>>> cleanupRuns) {
            Objects.requireNonNull(cleanupRuns, "cleanupRuns");
            Objects.requireNonNull(proposals, "proposals");
            Objects.requireNonNull(policies, "policies");
            return new Source() {
                @Override
                public boolean proposalExists(String proposalId) {
                    return proposals.proposalExists(proposalId);
                }

                @Override
                public boolean policyExists(String policyId) {
                    return policies.exists(policyId);
                }

                @Override
                public Optional<Map<String, Object>> proposal(String proposalId) {
                    return proposals.reportDetail(proposalId);
                }

                @Override
                public Optional<Map<String, Object>> facts(String policyId, int days, Set<String> types, int cap) {
                    return policies.find(policyId).map(s -> policies.reportFacts(s, days, types, cap));
                }

                @Override
                public Optional<Map<String, Object>> cleanupRun(String proposalId) {
                    return cleanupRuns.apply(proposalId);
                }

                @Override
                public Optional<PolicySnapshot> snapshot(String policyId) {
                    return policies.find(policyId);
                }

                @Override
                public RuleReferenceDates.History ruleHistory(PolicySnapshot snapshot) {
                    return policies.ruleHistory(snapshot);
                }

                @Override
                public Map<String, Object> masked(Map<String, Object> body) {
                    return policies.maskedForReport(body);
                }
            };
        }
    }

    /**
     * The one fixed sentence that states the Unused threshold of a queue run and where the number came from (PO D3,
     * 2026-12-09): the installation setting when the request named none, otherwise the number set for this report.
     */
    public static String unusedSentence(int days, boolean fromSetting) {
        return "Unused for " + days + " days (" + (fromSetting ? "installation setting" : "set for this report") + ")";
    }

    @Override
    public ReportTemplate template() {
        return ReportTemplate.POL_01;
    }

    static ReportService.Refusal proposalNotFound() {
        return new ReportService.Refusal(404, PROPOSAL_NOT_FOUND, "No stored proposal has this id");
    }

    static ReportService.Refusal policyNotFound() {
        return new ReportService.Refusal(404, POLICY_NOT_FOUND, "No stored policy snapshot has this id");
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        Source source = data.policyProposals();
        ReportParameters p = ctx.parameters();
        if (p.policyIds() != null) return PolicyUnusedRulesReport.build(ctx, source);
        boolean masked = ctx.caller().maskedView();
        Map<String, Object> proposal = null;
        String policyId;
        String queue = null;
        // A proposal run lists no queue finding, so no unused threshold applies to it; a queue run always carries its
        // resolved number (request or installation setting, ReportParameters.parse).
        int days = p.unusedDays() == null ? ReportParameters.DEFAULT_UNUSED_DAYS : p.unusedDays();
        Set<String> types = Set.of();
        int cap = 0;
        if (p.proposalMode()) {
            proposal = source.proposal(p.proposalId()).orElseThrow(PolicyProposalReportBuilder::proposalNotFound);
            policyId = str(proposal, "policyId");
            if (masked) proposal = source.masked(proposal);
            // An object proposal of a cleanup run has no package snapshot and no rule: it has its own board.
            if (PolicyObjectProposalReport.handles(proposal)) {
                Map<String, Object> run = source.cleanupRun(p.proposalId()).orElse(null);
                if (run != null && masked) run = map(source.masked(Map.of("cleanupRun", run)).get("cleanupRun"));
                return PolicyObjectProposalReport.build(ctx, proposal, run);
            }
        } else {
            policyId = p.policyId();
            queue = p.findingQueue();
            types = QUEUE_TYPES.get(queue);
            // An action filter is applied after the facts are read, so nothing may be cut off before it.
            cap = p.findingAction() == null ? MAX_ROWS : Integer.MAX_VALUE;
        }
        Map<String, Object> facts = source.facts(policyId, days, types, cap).orElse(null);
        if (facts == null && proposal == null) throw policyNotFound();
        if (facts != null && masked) facts = source.masked(facts);
        if (facts != null && p.findingAction() != null) facts = withAction(facts, p.findingAction());
        Facts f = new Facts(facts);
        Instant now = ctx.now();

        List<Row> rows = proposal != null ? proposalRows(proposal) : queueRows(f);
        long total = proposal != null ? rows.size() : Math.max(rows.size(), f.number("total", rows.size()));
        List<String> notices = new ArrayList<>(List.of(HONESTY_RECORDS, HONESTY_INTENT));
        if (!f.supported() && facts != null) {
            notices.add("UNSUPPORTED: the stored package is of a vendor Policy Insights does not analyse; no finding or "
                    + "coverage is listed for it, which does not mean it has none.");
        }
        if (facts == null) {
            notices.add("NO EVIDENCE: the stored policy snapshot of this proposal is no longer available, so the coverage "
                    + "counts and the target rule positions are UNKNOWN.");
        } else if (!f.complete()) {
            notices.add("INCOMPLETE: the stored snapshot was collected incompletely; a rule missing from it is not known to "
                    + "be absent from the policy.");
        }
        if (total > rows.size()) {
            notices.add("+" + (total - rows.size()) + " more findings of this queue are not listed (the report lists at most "
                    + MAX_ROWS + ").");
        }
        Instant collected = proposal != null ? instant(str(proposal, "snapshotCollectedAt")) : f.collectedAt();
        PlaneAsOf plane = new PlaneAsOf(PLANE_SNAPSHOT, collected, collected, collected == null ? 0 : 1, 1,
                collected != null && Freshness.stale(collected, now) ? 1 : 0, "policy snapshots");

        List<Section> sections = new ArrayList<>();
        sections.add(headerSection(ctx, proposal, queue, p.findingAction(), days, p.unusedDaysFromSetting(), f, collected, now));
        sections.add(coverageSection(f, rows, proposal != null, collected, proposal));
        sections.add(summarySection(rows, proposal != null, proposal));
        sections.add(changeBoardSection(rows, total, proposal != null));
        if (proposal != null) {
            Section order = orderSection(rows);
            if (order != null) sections.add(order);
            Section shape = mergeShapeSection(rows);
            if (shape != null) sections.add(shape);
            Map<String, Object> run = source.cleanupRun(p.proposalId()).orElse(null);
            if (run != null) {
                if (masked) run = map(source.masked(Map.of("cleanupRun", run)).get("cleanupRun"));
                sections.add(PolicyCleanupReportSection.section(run, proposal));
            }
        }
        return ReportBuilder.document(ctx, List.of(plane), notices, sections);
    }

    // ---- sections -------------------------------------------------------------------------------------------

    /** The facts with only the findings whose rule is of {@code actionClass}; the total counts those. */
    private static Map<String, Object> withAction(Map<String, Object> facts, String actionClass) {
        if (!(facts.get("insights") instanceof List<?> insights)) return facts;
        List<?> kept = insights.stream()
                .filter(i -> i instanceof Map<?, ?> m && actionClass.equals(m.get("actionClass"))).toList();
        Map<String, Object> out = new java.util.LinkedHashMap<>(facts);
        out.put("insights", kept);
        out.put("total", kept.size());
        return out;
    }

    private static Section headerSection(Context ctx, Map<String, Object> proposal, String queue, String action, int days,
            boolean daysFromSetting, Facts f, Instant collected, Instant now) {
        List<List<Cell>> rows = new ArrayList<>();
        rows.add(kv("Report", Cell.text(proposal != null ? "Stored proposal" : "Queue snapshot: " + QUEUE_LABEL.get(queue))));
        rows.add(kv("Generated at (UTC)", Cell.time(now)));
        rows.add(kv("Generated by", Cell.principal(ctx.actor())));
        rows.add(kv("Package", Cell.text(f.packageName())));
        rows.add(kv("Vendor", Cell.text(f.vendor(proposal == null ? null : str(proposal, "vendor")))));
        rows.add(kv("Snapshot collected at (UTC)", Cell.time(collected)));
        rows.add(kv("Age of the snapshot evidence", Cell.text(Freshness.age(collected, now))));
        rows.add(kv("Snapshot completeness", Cell.text(proposal != null
                ? completeness(proposal.get("snapshotComplete")) : completeness(f.completeRaw()))));
        rows.add(kv("Hit-counter evidence", Cell.text(f.hitCounters())));
        if (proposal != null) {
            rows.add(kv("Proposal id", Cell.text(str(proposal, "proposalId"))));
            rows.add(kv("Proposal state", Cell.status(orUnknown(str(proposal, "proposalState")))));
            rows.add(kv("Proposal title", Cell.text(orUnknown(str(proposal, "proposalTitle")))));
            rows.add(kv("Proposal digest (SHA-256)", Cell.text(orUnknown(str(proposal, "proposalDigest")))));
            rows.add(kv("Digest pinned", Cell.text(Boolean.TRUE.equals(proposal.get("digestPinned"))
                    ? "yes" : "no (draft: digest of the content as it stands now)")));
            rows.add(kv("Correlation id", Cell.text(orUnknown(str(proposal, "correlationId")))));
            rows.add(kv("Package equivalence", Cell.text(orUnknown(str(proposal, "packageEquivalence")))));
            rows.add(kv("Created by", principal(str(proposal, "createdBy"))));
            rows.add(kv("Created at (UTC)", Cell.time(instant(str(proposal, "createdAt")))));
            rows.add(kv("Approved by", principal(str(proposal, "approvedBy"))));
            rows.add(kv("Approved at (UTC)", Cell.time(instant(str(proposal, "approvedAt")))));
            rows.add(kv("Observation state", Cell.status(orUnknown(str(proposal, "observationState")))));
            Instant latestObserved = latestObservedAt(proposal);
            if (latestObserved != null) {
                rows.add(kv("Latest passive observation at (UTC)", Cell.time(latestObserved)));
            }
            rows.add(kv("Summary note", Cell.text(presence(str(proposal, "summaryNote")))));
            rows.add(kv("Change ticket reference", Cell.text(presence(str(proposal, "changeTicketRef")))));
        } else {
            rows.add(kv("Finding queue", Cell.text(queue)));
            if (action != null) rows.add(kv("Rule action filter", Cell.text(ACTION_LABEL.get(action))));
            rows.add(kv("Unused threshold", Cell.text(unusedSentence(days, daysFromSetting))));
            String observation = f.unusedObservationSentence();
            if (observation != null) rows.add(kv("Unused observation gate", Cell.text(observation)));
        }
        Table table = new Table("header", "Header and freshness", ReportBuilder.columns("field", "Field", "value", "Value"),
                rows, "No header.");
        List<String> notes = new ArrayList<>();
        notes.add("Times are UTC. Every age is the age of the stored evidence, not of this report.");
        // PO 2026-12-16 (D2): the unused queue of a Check Point package says what a zero hit count proves.
        if (proposal == null && "unused".equals(queue) && PolicyCpUnusedCaveat.applies(f.vendor(null))) {
            notes.addAll(PolicyCpUnusedCaveat.SENTENCES);
        }
        return new Section("header", "Header and freshness", List.of(), List.of(), List.of(table), notes);
    }

    private static Section coverageSection(Facts f, List<Row> rows, boolean proposalMode, Instant proposalSnapshot,
            Map<String, Object> proposal) {
        List<List<Cell>> counts = new ArrayList<>();
        counts.add(measure("Enabled security rules", f.countOrUnknown("rules"), "enabled security rules in the stored snapshot"));
        counts.add(measure("Disabled rules", f.countOrUnknown("disabledRules"), "disabled rules in the stored snapshot (not part of the enabled count)"));
        counts.add(measure("Rules outside the security rulebase", f.countOrUnknown("outsideSecurityRules"),
                "NAT and other rules the findings do not cover"));
        counts.add(measure("Rules decided", f.countOrUnknown("decided"),
                "enabled security rules whose shadowing could be decided from the policy alone"));
        counts.add(measure("Rules not readable", f.countOrUnknown("notReadable"),
                "enabled security rules whose own selectors or constraints could not be read (UNKNOWN, never a pass)"));
        counts.add(measure("Rules waiting behind an earlier rule", f.countOrUnknown("waiting"),
                "readable rules that wait behind an earlier rule that could not be read"));
        counts.add(measure("Hit counters collected", f.countOrUnknown("hitsCollected"), "enabled security rules with a stored hit counter"));
        counts.add(measure("Hit counters missing", f.countOrUnknown("hitsMissing"), "enabled security rules without a stored hit counter"));
        long notEvaluableRows = rows.stream().filter(r -> "NOT_EVALUABLE".equals(r.grade)).count();
        counts.add(measure(proposalMode ? "Proposal items graded NOT_EVALUABLE" : "Listed findings graded NOT_EVALUABLE",
                Long.toString(notEvaluableRows), "listed rows whose evidence could not be evaluated; they are not decided"));
        Table countsTable = new Table("coverage", "Coverage", ReportBuilder.columns("measure", "Measure", "count", "Count",
                "counts", "What it counts"), counts, "No coverage.");

        List<List<Cell>> reasons = new ArrayList<>();
        for (Map<String, Object> n : f.notEvaluable()) {
            String evidence = n.get("evidence") instanceof List<?> l ? String.join("; ", l.stream().map(String::valueOf).toList()) : UNKNOWN;
            Object rules = n.get("rules");
            reasons.add(List.of(Cell.text(orUnknown(str(n, "insightType"))), Cell.text(evidence),
                    Cell.text(rules instanceof Number num ? Long.toString(num.longValue()) : "package as a whole"),
                    Cell.text(raise(n))));
        }
        Table reasonTable = new Table("not_evaluated", "Not evaluated, with the reason",
                ReportBuilder.columns("type", "Insight type", "reason", "Reason", "rules", "Rules not evaluated",
                        "needs", "What would raise it"), reasons,
                f.known() ? "Every insight type could be evaluated for the whole package." : "UNKNOWN: no stored snapshot to read the reasons from.");

        List<String> notes = new ArrayList<>();
        notes.add("Coverage counts are those of the latest stored snapshot of the policy"
                + (f.collectedAt() == null ? "" : ", collected " + f.collectedAt()) + ".");
        if (proposalMode && f.collectedAt() != null && proposalSnapshot != null && !f.collectedAt().equals(proposalSnapshot)) {
            notes.add("The proposal is pinned to an older snapshot (" + proposalSnapshot + "); its rules are re-checked against "
                    + "the latest one only when the proposal is approved.");
        }
        if (proposal != null && Boolean.FALSE.equals(proposal.get("snapshotComplete"))) {
            notes.add("The snapshot the proposal was pinned to was incomplete.");
        }
        notes.add("A rule or finding that could not be evaluated is shown as UNKNOWN or NOT_EVALUABLE; it is never counted as "
                + "healthy, unused or safe.");
        return new Section("coverage", "Coverage and UNKNOWN", List.of(), List.of(), List.of(countsTable, reasonTable), notes);
    }

    private static Section summarySection(List<Row> rows, boolean proposalMode, Map<String, Object> proposal) {
        List<Table> tables = new ArrayList<>();
        List<Kpi> kpis = new ArrayList<>();
        if (proposalMode) {
            kpis.add(new Kpi("Proposal items", Integer.toString(rows.size()), "INFO"));
            String obsState = proposal == null ? UNKNOWN : orUnknown(str(proposal, "observationState"));
            kpis.add(new Kpi("Passive observation", obsState, observationKpiTone(obsState)));
            List<List<Cell>> byEffect = new ArrayList<>();
            List<List<Cell>> byGrade = new ArrayList<>();
            for (String option : OPTIONS) {
                List<Row> chosen = rows.stream().filter(r -> option.equals(r.optionCode)).toList();
                List<Cell> effectRow = new ArrayList<>(List.of(Cell.text(OPTION_LABEL.get(option))));
                for (String effect : EFFECTS) {
                    effectRow.add(Cell.number(chosen.stream().filter(r -> effect.equals(r.effectCode)).count()));
                }
                effectRow.add(Cell.number(chosen.size()));
                byEffect.add(effectRow);
                List<Cell> gradeRow = new ArrayList<>(List.of(Cell.text(OPTION_LABEL.get(option))));
                for (String grade : GRADES) gradeRow.add(Cell.number(chosen.stream().filter(r -> grade.equals(r.grade)).count()));
                gradeRow.add(Cell.number(chosen.size()));
                byGrade.add(gradeRow);
            }
            List<ReportDocument.Column> effectCols = new ArrayList<>(ReportBuilder.columns("option", "Option"));
            for (String e : EFFECTS) effectCols.add(new ReportDocument.Column(e, EFFECT_LABEL.get(e)));
            effectCols.add(new ReportDocument.Column("total", "Total"));
            tables.add(new Table("options_by_effect", "Options by behavioural effect", effectCols, byEffect, "No items."));
            List<ReportDocument.Column> gradeCols = new ArrayList<>(ReportBuilder.columns("option", "Option"));
            for (String g : GRADES) gradeCols.add(new ReportDocument.Column(g, g));
            gradeCols.add(new ReportDocument.Column("total", "Total"));
            tables.add(new Table("options_by_grade", "Options by evidence grade", gradeCols, byGrade, "No items."));

            List<List<Cell>> byObservation = new ArrayList<>();
            for (String obs : ITEM_OBSERVATIONS) {
                long count = rows.stream().filter(r -> obs.equals(r.observation)).count();
                byObservation.add(List.of(Cell.status(obs), Cell.number(count),
                        Cell.text(ITEM_OBSERVATION_MEANING.getOrDefault(obs, UNKNOWN))));
            }
            long otherObs = rows.stream().filter(r -> !ITEM_OBSERVATIONS.contains(r.observation)).count();
            if (otherObs > 0) {
                byObservation.add(List.of(Cell.status(UNKNOWN), Cell.number(otherObs),
                        Cell.text("unrecognized or missing item observation status")));
            }
            tables.add(new Table("items_by_observation", "Passive observation summary",
                    ReportBuilder.columns("observation", "Passive observation", "items", "Items", "counts", "What it counts"),
                    byObservation, "No items."));
        } else {
            kpis.add(new Kpi("Findings listed", Integer.toString(rows.size()), "INFO"));
            List<List<Cell>> byType = new ArrayList<>();
            for (String type : TYPE_LABEL.keySet().stream().sorted(java.util.Comparator.comparingInt(
                    t -> Integer.parseInt(t.substring(1)))).toList()) {
                // A narrowed pair is its own row beside the merge candidates (PO 2026-12-30).
                for (boolean narrowed : new boolean[] {false, true}) {
                    List<Row> ofType = rows.stream().filter(r -> type.equals(r.type) && r.narrowed == narrowed).toList();
                    if (ofType.isEmpty()) continue;
                    List<Cell> row = new ArrayList<>(List.of(Cell.text(type + " " + (narrowed ? NARROWED_LABEL : TYPE_LABEL.get(type)))));
                    for (String grade : GRADES) row.add(Cell.number(ofType.stream().filter(r -> grade.equals(r.grade)).count()));
                    row.add(Cell.number(ofType.size()));
                    byType.add(row);
                }
            }
            List<ReportDocument.Column> cols = new ArrayList<>(ReportBuilder.columns("type", "Finding"));
            for (String g : GRADES) cols.add(new ReportDocument.Column(g, g));
            cols.add(new ReportDocument.Column("total", "Total"));
            tables.add(new Table("findings_by_type", "Findings by type and evidence grade", cols, byType,
                    "No finding is listed for this queue."));
        }
        List<String> notes = proposalMode
                ? List.of("Counts of the proposal's items. A proposal records a decision; it does not execute it.")
                : List.of("A queue snapshot lists findings only: no option is chosen and no effect is assessed until a proposal is saved.");
        return new Section("summary", proposalMode ? "Action and behavioural-effect summary" : "Finding summary", List.of(), kpis,
                tables, notes);
    }

    private static Section changeBoardSection(List<Row> rows, long total, boolean proposalMode) {
        List<List<Cell>> cells = new ArrayList<>();
        for (Row r : rows) {
            cells.add(List.of(Cell.number(r.step), Cell.text(r.number), Cell.text(r.name), Cell.text(r.ruleKey),
                    Cell.text(r.section), Cell.text(r.finding), Cell.text(r.grade), Cell.text(r.evidence),
                    Cell.text(r.option), Cell.text(r.effect), Cell.text(r.warnings), Cell.text(r.ruleHash),
                    Cell.text(r.objectsHash), Cell.text(r.reason),
                    proposalMode ? Cell.status(r.observation) : Cell.text(r.observation)));
        }
        Table table = new Table("change_board", "Change board", ReportBuilder.columns("step", "Step", "number", "Rule #",
                "name", "Rule name", "key", "Rule key", "section", "Layer / section", "finding", "Finding", "grade",
                "Evidence grade", "evidence", "Key evidence", "option", "Chosen option", "effect", "Effect",
                "warnings", "Policy warnings", "rule_hash", "Rule hash (prefix)", "objects_hash", "Objects hash (prefix)",
                "reason", "Reason", "observation", "Passive observation"), cells,
                proposalMode ? "The proposal has no items." : "No finding of this queue is stored.");
        List<String> notes = new ArrayList<>();
        notes.add(proposalMode
                ? "Items are listed in step order. Hash prefixes are the first 12 characters of the rule version the operator saw."
                : "Findings are listed in the Insights list order; broad rules (I6) come first in risk order (Zone Matrix, Any cells, the five high-risk services, hits). No option, effect or rule version is pinned in a queue snapshot.");
        if (total > rows.size()) notes.add("+" + (total - rows.size()) + " more not listed.");
        return new Section("change_board", "Ordered change-board table", List.of(), List.of(), List.of(table), notes);
    }

    /** S12 (design section 8): the merge steps of one item as one cell, the same sentences the screen and the CLI answer carry. */
    private static String mergeAfter(Map<String, Object> shape) {
        if (shape == null) return "Merge shape " + UNKNOWN;
        if (!"PROPOSED".equals(str(shape, "shapeStatus"))) {
            return "Merge NOT_EVALUABLE (" + orUnknown(str(shape, "shapeReason")) + "): no merge is proposed for this pair";
        }
        return String.join(" ", shape.get("mergeSteps") instanceof List<?> steps ? steps.stream().map(String::valueOf).toList() : List.of(UNKNOWN));
    }

    private static Section mergeShapeSection(List<Row> rows) {
        // A consolidation group of a cleanup run has no pair shape: its new rule is in the cleanup run section.
        List<Row> merges = rows.stream().filter(r -> "MERGE_RULES".equals(r.optionCode) && !r.consolidationGroup).toList();
        if (merges.isEmpty()) return null;
        List<List<Cell>> cells = new ArrayList<>();
        for (Row r : merges.stream().limit(MAX_ORDER_ROWS).toList()) {
            Map<String, Object> shape = r.shape;
            boolean proposed = shape != null && "PROPOSED".equals(str(shape, "shapeStatus"));
            cells.add(List.of(Cell.number(r.step), Cell.text(shape == null ? UNKNOWN : orUnknown(str(shape, "shapeStatus"))),
                    Cell.text(shape == null ? UNKNOWN : str(shape, "shapeReason") == null ? "-" : str(shape, "shapeReason")),
                    Cell.text(proposed ? str(shape, "carriedName") : "-"), Cell.text(proposed ? str(shape, "carriedComment") : "-"),
                    Cell.text(proposed ? str(shape, "carriedDescription") : "-"),
                    Cell.text(proposed ? joined(java.util.stream.Stream.of(str(shape, "carriedNote"), str(shape, "descriptionNote"),
                            str(shape, "profileNote")).filter(Objects::nonNull).toList()) : "-")));
        }
        Table table = new Table("merge_shape", "Merge shape and carried text", ReportBuilder.columns("step", "Step", "status", "Shape",
                "reason", "Reason", "name", "New rule name", "comment", "New rule comment", "description", "New rule description",
                "note", "Notes"), cells, "No merge item.");
        List<Table> tables = new ArrayList<>();
        tables.add(table);
        List<Row> observedMerges = merges.stream().filter(r -> r.mergeObservation != null).limit(MAX_ORDER_ROWS).toList();
        if (!observedMerges.isEmpty()) {
            List<List<Cell>> obsCells = new ArrayList<>();
            for (Row r : observedMerges) {
                Map<String, Object> mo = r.mergeObservation;
                String newObs = orUnknown(str(mo, "newRuleObservation"));
                String createdText = "-";
                if ("CREATED_OBSERVED".equals(newObs)) {
                    String num = mo.get("createdRuleNumber") instanceof Number n && n.longValue() > 0
                            ? "#" + n.longValue() : "#?";
                    String key = str(mo, "createdRuleKey");
                    createdText = key != null && !key.isBlank() ? num + " (" + key + ")" : num;
                }
                String drift = str(mo, "driftReason");
                obsCells.add(List.of(
                        Cell.number(r.step),
                        Cell.status(newObs),
                        Cell.text(createdText),
                        Cell.text(drift == null || drift.isBlank() ? "-" : drift),
                        Cell.text(formatMemberObservations(mo.get("memberObservations")))));
            }
            tables.add(new Table("merge_observation", "Merge passive observation",
                    ReportBuilder.columns("step", "Step", "new_rule", "New rule observation", "created_rule", "Created rule",
                            "drift_reason", "Drift reason", "members", "Member observations"),
                    obsCells, "No passive observation recorded."));
        }
        List<String> notes = new ArrayList<>();
        notes.add("Each merge adds one new rule at the position of its top-most member and disables (never deletes) the members; "
                + "rollback re-enables the members and disables the new rule. A person applies these steps; nothing is executed from here.");
        notes.add("Carried text is the members' values in rule order joined by one space, empty values skipped, never truncated.");
        if (merges.size() > MAX_ORDER_ROWS) notes.add("+" + (merges.size() - MAX_ORDER_ROWS) + " more not listed.");
        return new Section("merge_shape", "Merge shape", List.of(), List.of(), List.copyOf(tables), notes);
    }

    private static String formatMemberObservations(Object rawMembers) {
        if (!(rawMembers instanceof List<?> list) || list.isEmpty()) return UNKNOWN;
        List<String> parts = new ArrayList<>(list.size());
        for (Object entry : list) {
            if (!(entry instanceof Map<?, ?> m)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> member = (Map<String, Object>) m;
            String num = member.get("number") instanceof Number n && n.longValue() > 0 ? "#" + n.longValue() : "#?";
            String key = orUnknown(str(member, "ruleKey"));
            String obs = orUnknown(str(member, "memberObservation"));
            parts.add(num + " (" + key + "): " + obs);
        }
        return parts.isEmpty() ? UNKNOWN : String.join("; ", parts);
    }

    private static Section orderSection(List<Row> rows) {
        List<Row> moves = rows.stream().filter(r -> "REORDER_RULE".equals(r.optionCode) || "MERGE_RULES".equals(r.optionCode)).toList();
        if (moves.isEmpty()) return null;
        List<List<Cell>> cells = new ArrayList<>();
        for (Row r : moves.stream().limit(MAX_ORDER_ROWS).toList()) {
            cells.add(List.of(Cell.number(r.step), Cell.text(r.number), Cell.text(r.name), Cell.text(r.section),
                    Cell.text(r.option), Cell.text("Rule #" + r.number + " at its stored position"), Cell.text(r.after)));
        }
        Table table = new Table("order_appendix", "Before and after", ReportBuilder.columns("step", "Step", "number", "Rule #",
                "name", "Rule name", "section", "Layer / section", "option", "Option", "before", "Before", "after", "After"),
                cells, "No reorder or merge item.");
        List<String> notes = new ArrayList<>();
        notes.add("Positions are those of the latest stored snapshot. The proposed order is a recommendation recorded here, not "
                + "an applied change.");
        if (moves.size() > MAX_ORDER_ROWS) notes.add("+" + (moves.size() - MAX_ORDER_ROWS) + " more not listed.");
        return new Section("order_appendix", "Before and after order", List.of(), List.of(), List.of(table), notes);
    }

    // ---- rows -----------------------------------------------------------------------------------------------

    /** One change-board row, all text already in the caller's view. */
    private static final class Row {
        int step;
        String number = UNKNOWN, name = UNKNOWN, ruleKey = UNKNOWN, section = UNKNOWN, finding = UNKNOWN, grade = UNKNOWN,
                evidence = "", option = NOT_DECIDED, effect = "Not assessed", warnings = "", ruleHash = "Not pinned",
                objectsHash = "Not pinned", reason = "-", observation = "Not applicable", after = "";
        String optionCode = "", effectCode = "", type = "";
        Map<String, Object> shape;
        boolean consolidationGroup;
        Map<String, Object> mergeObservation;
        boolean narrowed;
    }

    @SuppressWarnings("unchecked")
    private static List<Row> proposalRows(Map<String, Object> proposal) {
        List<Row> out = new ArrayList<>();
        if (!(proposal.get("items") instanceof List<?> items)) return out;
        for (Object o : items) {
            if (!(o instanceof Map<?, ?> raw) || out.size() >= MAX_ROWS) continue;
            Map<String, Object> item = (Map<String, Object>) raw;
            Row r = new Row();
            r.step = (int) number(item.get("stepOrder"), out.size() + 1);
            r.number = numberText(item.get("number"));
            r.name = ruleText(str(item, "ruleName"), str(item, "ruleComment"));
            r.ruleKey = orUnknown(str(item, "ruleKey"));
            r.section = orUnknown(str(item, "sectionId"));
            r.type = orUnknown(str(item, "insightType"));
            r.finding = r.type + " " + TYPE_LABEL.getOrDefault(r.type, UNKNOWN) + " (" + orUnknown(str(item, "findingQueue")) + ")";
            r.grade = orUnknown(str(item, "evidenceGrade"));
            r.evidence = joined(visibleEvidenceCodes(item.get("evidenceCodes")));
            r.optionCode = orUnknown(str(item, "optionKind"));
            r.option = OPTION_LABEL.getOrDefault(r.optionCode, UNKNOWN);
            r.effectCode = orUnknown(str(item, "changeEffect"));
            r.effect = EFFECT_LABEL.getOrDefault(r.effectCode, UNKNOWN);
            r.warnings = joined(item.get("policyWarnings"));
            r.ruleHash = prefix(str(item, "ruleHash"));
            r.objectsHash = Boolean.TRUE.equals(item.get("objectsHashUnknown")) ? UNKNOWN : prefix(str(item, "objectsHash"));
            r.reason = presence(str(item, "decisionReason"));
            r.observation = orUnknown(str(item, "itemObservation"));
            Map<String, Object> target = item.get("targetRule") instanceof Map<?, ?> t ? (Map<String, Object>) t : null;
            if ("REORDER_RULE".equals(r.optionCode)) {
                r.after = target == null ? "Placed above its target rule (the target rule is UNKNOWN in the latest stored snapshot)"
                        : "Placed directly above rule #" + numberText(target.get("number")) + targetText(target);
            } else if ("REMOVE_MEMBER".equals(r.optionCode)) {
                r.after = "The listed members are removed from the rule's cells (see the cleanup run section)";
            } else if ("NARROW_RULE".equals(r.optionCode)) {
                r.after = "A narrower rule is written directly above this rule, which stays enabled as a logged catch-all "
                        + "(see the cleanup run section)";
            } else if ("MERGE_RULES".equals(r.optionCode) && Boolean.TRUE.equals(item.get("consolidationGroup"))) {
                r.consolidationGroup = true;
                r.after = "Member of a consolidation group: one new rule is written above the top-most member and this rule "
                        + "stays enabled (see the cleanup run section)";
            } else if ("MERGE_RULES".equals(r.optionCode)) {
                r.shape = item.get("mergeShape") instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
                r.mergeObservation = item.get("mergeObservation") instanceof Map<?, ?> mo ? (Map<String, Object>) mo : null;
                r.after = mergeAfter(r.shape);
            }
            out.add(r);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Row> queueRows(Facts f) {
        List<Row> out = new ArrayList<>();
        for (Map<String, Object> insight : f.insights()) {
            if (out.size() >= MAX_ROWS) break;
            Row r = new Row();
            r.step = out.size() + 1;
            List<Map<String, Object>> rules = insight.get("rules") instanceof List<?> l
                    ? l.stream().filter(x -> x instanceof Map<?, ?>).map(x -> (Map<String, Object>) x).toList() : List.of();
            if (!rules.isEmpty()) {
                r.number = String.join("; ", rules.stream().map(x -> numberText(x.get("number"))).toList());
                r.name = String.join("; ", rules.stream().map(x -> ruleText(str(x, "name"), str(x, "comment"))).toList());
                r.ruleKey = String.join("; ", rules.stream().map(x -> orUnknown(str(x, "ruleId"))).toList());
            } else {
                r.number = "-";
                r.name = "(object finding, no rule)";
                r.ruleKey = joined(insight.get("objectIds"));
            }
            r.section = "-";
            r.type = orUnknown(str(insight, "insightType"));
            r.narrowed = "I5".equals(r.type) && insight.get("counter") instanceof Map<?, ?> c && NARROWED_RESULT.equals(c.get("mergeResult"));
            r.finding = r.type + " " + (r.narrowed ? NARROWED_LABEL : TYPE_LABEL.getOrDefault(r.type, UNKNOWN));
            r.grade = orUnknown(str(insight, "evidenceGrade"));
            r.evidence = joined(insight.get("evidence")) + counterText(r.type, insight.get("counter"), f.oldestFirstHit());
            out.add(r);
        }
        return out;
    }

    /** The words of the I9 sub-kinds in the report (the wire name {@code EXPIRING_14D} never prints; the horizon is in the evidence sentence). */
    private static final Map<String, String> SCHEDULE_WORDS = Map.of("EXPIRED", "expired", "EXPIRING_14D", "expiring", "SCHEDULE_UNKNOWN", "schedule unknown",
            "BOUNDED", "bounded (inventory, not a finding)", "OPEN_ENDED_RECURRING", "open-ended recurring (inventory, not a finding)");
    private static final Map<String, String> BOUND_WORDS = Map.of("BOUNDED_ONE_TIME", "one-time window", "BOUNDED_RECURRING_HOURS", "bounded daily or repeating hours",
            "OPEN_ENDED", "no end date", "UNKNOWN", "bound unknown");

    private static String counterText(String insightType, Object counter, Object oldestFirstHit) {
        if (!(counter instanceof Map<?, ?> c)) return "";
        List<String> parts = new ArrayList<>();
        Object hits = c.get("hits");
        if (hits instanceof Number n) parts.add("hits " + n.longValue());
        // A zero-hit row says since when the counters count; an I10 row already carries the sentence in its evidence.
        if (!"I10".equals(insightType) && c.containsKey("lastHit") && PolicyZeroHits.applies(hits, c.get("lastHit"))) {
            parts.add(PolicyZeroHits.sentence(oldestFirstHit));
        }
        // I8: only an OBSERVED rule carries a day count; FIRST_COLLECTION and UNKNOWN print nothing (never an invented duration).
        Object age = c.get("observedDisabledDays");
        if ("OBSERVED".equals(c.get("disabledSinceState")) && age instanceof Number n && n.longValue() >= 0) {
            parts.add("disabled " + n.longValue() + " d at the snapshot");
        }
        // An I9 sub-kind prints as words, never as its frozen wire name; no number that the stored insight does not carry.
        if (c.get("scheduleSubKind") instanceof String sub) parts.add(SCHEDULE_WORDS.getOrDefault(sub, "schedule unknown"));
        if (c.get("scheduleBound") instanceof String bound && "I9".equals(insightType)) parts.add(BOUND_WORDS.getOrDefault(bound, "bound unknown"));
        if ("I9".equals(insightType) && c.get("usedByRules") instanceof Number used && used.longValue() >= 1) {
            parts.add("schedule used by " + used.longValue() + (used.longValue() == 1 ? " rule" : " rules") + " in this package");
        }
        if ("I10".equals(insightType) && c.get("observedDays") instanceof Number seen && seen.longValue() >= 0) {
            parts.add("observed " + seen.longValue() + " days at the snapshot");
        }
        if (("I1".equals(insightType) || "I2".equals(insightType)) && Boolean.TRUE.equals(c.get("shadowedButHit"))) parts.add("shadowed but hit");
        // The stored end as the insights CSV words it (same method); nothing when there is no readable end, never a guess.
        String end = PolicyInsights.scheduleEndWord(insightType, c);
        if (!end.isEmpty()) parts.add("schedule end " + end);
        for (String key : List.of("reorderResult", "mergeResult")) {
            if (c.get(key) instanceof String s && s.matches("[A-Z_0-9]{1,40}")) parts.add(s);
        }
        if (c.get("broadRisk") instanceof Map<?, ?> risk) parts.add(broadRiskText(risk));
        return parts.isEmpty() ? "" : " [" + String.join("; ", parts) + "]";
    }

    /**
     * Flow 9a: the risk rank of a broad rule as one sentence of closed words: the rank among the package's ranked broad rules, the points
     * (a closed table, never a percentage), the reasons in the table's order and what the Zone Matrix evidence was.
     */
    private static String broadRiskText(Map<?, ?> risk) {
        StringBuilder out = new StringBuilder("risk rank ").append(numberText(risk.get("rank"))).append(" of ").append(numberText(risk.get("of")))
                .append(", ").append(numberText(risk.get("points"))).append(" points");
        if (risk.get("reasons") instanceof List<?> reasons && !reasons.isEmpty()) {
            List<String> words = new ArrayList<>();
            for (Object reason : reasons) if (reason instanceof Map<?, ?> m && m.get("word") instanceof String w) words.add(w);
            out.append(": ").append(String.join(", ", words));
        }
        out.append("; Zone Matrix ").append(risk.get("zoneMatrixState") instanceof String z ? z : UNKNOWN);
        if (risk.get("zoneMatrixRunAt") instanceof String at) out.append(" (run ").append(at).append(")");
        return out.toString();
    }

    // ---- facts of the stored snapshot -----------------------------------------------------------------------

    /** The facts map of the policy's latest stored snapshot (possibly absent) with defensive reads. */
    private static final class Facts {
        private final Map<String, Object> m;

        Facts(Map<String, Object> m) {
            this.m = m;
        }

        boolean known() {
            return m != null;
        }

        boolean supported() {
            return m == null || !Boolean.FALSE.equals(m.get("supported"));
        }

        Object completeRaw() {
            return m == null ? null : m.get("complete");
        }

        boolean complete() {
            return m == null || Boolean.TRUE.equals(m.get("complete"));
        }

        Instant collectedAt() {
            return m == null ? null : instant(str(m, "collectedAt"));
        }

        String packageName() {
            if (m == null || !(m.get("package") instanceof Map<?, ?> p)) return UNKNOWN;
            Object name = p.get("name");
            return name instanceof String s && !s.isBlank() ? s : UNKNOWN;
        }

        String vendor(String fallback) {
            String v = m == null ? null : str(m, "vendor");
            return v != null ? v : fallback != null ? fallback : UNKNOWN;
        }

        long number(String key, long fallback) {
            return m == null ? fallback : PolicyProposalReportBuilder.number(m.get(key), fallback);
        }

        private Map<?, ?> counts() {
            return m != null && m.get("counts") instanceof Map<?, ?> c ? c : Map.of();
        }

        String countOrUnknown(String key) {
            return counts().get(key) instanceof Number n ? Long.toString(n.longValue()) : UNKNOWN;
        }

        /**
         * The Unused gate in short sentences, or null when the stored facts carry none: how many rules each proof offers and how
         * many are held, each count saying what it counts (PO 2026-12-23: the management server's dates decide first).
         */
        String unusedObservationSentence() {
            if (m == null || !(m.get("unusedObservation") instanceof Map<?, ?> o)) return null;
            long window = o.get("requiredDays") instanceof Number r ? r.longValue() : 90;
            Object observed = o.get("packageObservedDays");
            return "Unused window: " + window + " days. Offered: " + countText(o.get("offeredByLastHit"))
                    + " rules whose last hit on the management server is older than the window; " + countText(o.get("offeredByVendorDate"))
                    + " rules with no hit recorded whose vendor rule date is older than the window; " + countText(o.get("offeredByObservation"))
                    + " rules with no hit recorded and no such date that Overwatch has watched for the window. Held: "
                    + countText(o.get("underObservation")) + " rules with no hit recorded and no such date, watched for fewer days; "
                    + countText(o.get("unproven")) + " such rules whose watched days cannot be read. Package watched: "
                    + (observed instanceof Number d ? d.longValue() + " days" : "UNKNOWN days") + " at the snapshot.";
        }

        private static String countText(Object v) {
            return v instanceof Number n ? Long.toString(n.longValue()) : UNKNOWN;
        }

        String hitCounters() {
            if (!(counts().get("hitsCollected") instanceof Number c) || !(counts().get("hitsMissing") instanceof Number miss)) {
                return UNKNOWN;
            }
            return "stored for " + c.longValue() + " enabled security rules, missing for " + miss.longValue()
                    + " (hit counts are those collected with the snapshot)";
        }

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> notEvaluable() {
            if (m == null || !(m.get("notEvaluable") instanceof List<?> l)) return List.of();
            return l.stream().filter(x -> x instanceof Map<?, ?>).map(x -> (Map<String, Object>) x).toList();
        }

        Object oldestFirstHit() {
            return m == null ? null : m.get(PolicyZeroHits.FIELD);
        }

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> insights() {
            if (m == null || !(m.get("insights") instanceof List<?> l)) return List.of();
            return l.stream().filter(x -> x instanceof Map<?, ?>).map(x -> (Map<String, Object>) x).toList();
        }
    }

    // ---- small helpers --------------------------------------------------------------------------------------

    private static String raise(Map<String, Object> n) {
        if (!(n.get("raiseTo") instanceof Map<?, ?> r)) return UNKNOWN;
        String grade = r.get("evidenceGrade") instanceof String g ? g : UNKNOWN;
        String needs = r.get("insightNeeds") instanceof String s ? s : UNKNOWN;
        return "to " + grade + " needs " + needs;
    }

    /** An actor as a masked-or-raw principal cell; a missing actor is a dash, never an identity. */
    private static Cell principal(String name) {
        return name == null || name.isBlank() ? Cell.text("-") : Cell.principal(name);
    }

    private static List<Cell> kv(String key, Cell value) {
        return List.of(Cell.text(key), value);
    }

    private static List<Cell> measure(String label, String count, String counts) {
        return List.of(Cell.text(label), Cell.text(count), Cell.text(counts));
    }

    private static String completeness(Object complete) {
        if (Boolean.TRUE.equals(complete)) return "COMPLETE";
        if (Boolean.FALSE.equals(complete)) return "INCOMPLETE";
        return UNKNOWN;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static String presence(String text) {
        return text == null || text.isBlank() ? "absent" : text;
    }

    private static String prefix(String hex) {
        if (hex == null || hex.isBlank()) return UNKNOWN;
        return hex.length() <= 12 ? hex : hex.substring(0, 12);
    }

    private static String joined(Object value) {
        if (!(value instanceof List<?> list) || list.isEmpty()) return "";
        return String.join("; ", list.stream().map(String::valueOf).toList());
    }

    private static List<String> visibleEvidenceCodes(Object value) {
        if (!(value instanceof List<?> list) || list.isEmpty()) return List.of();
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            String token = String.valueOf(item);
            if (!PolicyProposalObservation.isInternalMergePinToken(token)) {
                out.add(token);
            }
        }
        return out;
    }

    private static String observationKpiTone(String obsState) {
        if ("OBSERVED_PARTIAL".equals(obsState) || "STALE_SNAPSHOT".equals(obsState)) return "WARN";
        if (UNKNOWN.equals(obsState)) return UNKNOWN;
        return "INFO";
    }

    private static Instant latestObservedAt(Map<String, Object> proposal) {
        if (proposal == null || !(proposal.get("items") instanceof List<?> items)) return null;
        Instant latest = null;
        for (Object o : items) {
            if (!(o instanceof Map<?, ?> item)) continue;
            Object raw = item.get("observedAt");
            Instant parsed = raw instanceof String s ? instant(s) : null;
            if (parsed != null && (latest == null || parsed.isAfter(latest))) {
                latest = parsed;
            }
        }
        return latest;
    }

    private static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof String s ? s : null;
    }

    /** The name part of the rule label: UNKNOWN only when the source carried no name field at all, else name, comment or empty. */
    private static String ruleText(String name, String comment) {
        return name == null && comment == null ? UNKNOWN : RuleLabel.text(name, comment);
    }

    /** The target rule's name part, with its leading space: name, else comment, else nothing (the label rule). */
    private static String targetText(Map<String, Object> target) {
        String text = RuleLabel.text(str(target, "name"), str(target, "comment"));
        return text.isEmpty() ? "" : " " + text;
    }

    private static String orUnknown(String text) {
        return text == null || text.isBlank() ? UNKNOWN : text;
    }

    private static long number(Object value, long fallback) {
        return value instanceof Number n ? n.longValue() : fallback;
    }

    private static String numberText(Object value) {
        return value instanceof Number n ? Long.toString(n.longValue()) : UNKNOWN;
    }

    private static Instant instant(String text) {
        if (text == null || text.isBlank()) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
