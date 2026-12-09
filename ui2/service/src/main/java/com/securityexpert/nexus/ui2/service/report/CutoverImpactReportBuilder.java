package com.securityexpert.nexus.ui2.service.report;

import com.securityexpert.nexus.ui2.platform.RuleLabel;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.CutoverPathTargets;
import com.securityexpert.nexus.ui2.service.policy.CutoverAssessmentService;
import com.securityexpert.nexus.ui2.service.policy.CutoverFlowRetention;
import com.securityexpert.nexus.ui2.service.policy.CutoverPrivacy;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Column;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * ACI-01, one stored pre-cutover impact assessment through Reports R1 (ACI segmentation design 4.7; PO decision
 * record 2026-11-14: "Export: CSV through Reports R1 (stored file, formula guard), following the caller's screen view;
 * raw needs the R1 raw right"). Sections, in order: the assessment (header, coverage with counts, evidence age), the
 * counts per decision, the flows of the four result tabs plus the not evaluable flows, and the fixed limits.
 *
 * <ul>
 *   <li><b>Stored evidence only.</b> Flows are the stored bounded tuples read through the assessment service; an
 *       upload is never re-read and no device is contacted. A block whose stored rows are fewer than its count says
 *       "+N more not stored".</li>
 *   <li><b>View.</b> A masked view (a MASKED projection, or any replay viewer) takes every field through
 *       {@link CutoverPrivacy} (the function the screen route uses); addresses stay as cells for the one R1 masking
 *       pass, which uses the same address masker. The rule number, uid and name are printed only to a caller holding
 *       {@code policy_read}, projected as the screen shows them (pseudonyms in a masked view).</li>
 *   <li><b>Words.</b> Verdict, coverage, decision reasons and flags use {@link CutoverImpactWording}, the screen's
 *       sentences; nothing here says safe, ready, pass, healthy or symmetric.</li>
 * </ul>
 */
public final class CutoverImpactReportBuilder implements ReportBuilder {

    public static final String ASSESSMENT_NOT_FOUND = "ASSESSMENT_NOT_FOUND";
    public static final String PLANE_ASSESSMENT = "stored cutover assessment";
    public static final String PLANE_TARGET_POLICY = "target policy snapshot";
    public static final String PLANE_OLD_POLICY = "old-path policy snapshot";
    /** The text of a block whose stored rows were removed by the retention at the default days (the screen's own sentence). */
    public static final String EXPIRED_NOTE = expiredNote(CutoverFlowRetention.DEFAULT_RETENTION_DAYS);

    /** The same sentence for the stored retention days. */
    public static String expiredNote(int days) {
        return "Flow rows were removed after " + days + " days (retention); the verdict and counts are kept.";
    }
    private static final String WITHHELD = CutoverPrivacy.WITHHELD;

    /** The stored rows of one block and how many rows the store holds for it. */
    public record Rows(long total, List<Map<String, Object>> items) {
        public Rows {
            items = List.copyOf(items);
        }
    }

    /** What ACI-01 reads: one stored assessment, its segment and its stored flow rows; and the screen's projection. */
    public interface Source {
        /** True when an assessment with this id is stored (existence only; no policy is loaded). */
        boolean exists(String assessmentId);

        /** The stored assessment as the screen route answers it (head, summary, staleness), unprojected. */
        Optional<Map<String, Object>> assessment(String assessmentId);

        /** The segment the assessment was made for, unprojected. */
        Optional<Map<String, Object>> segment(String segmentId);

        /** Every stored row of one kind ({@code FLOW}, {@code MISSING_RULE}) and decision ({@code null}: any). */
        Rows rows(String assessmentId, String kind, String decision);

        /** True when the assessment is past retention and its flow rows were removed. */
        boolean flowsExpired(String assessmentId);

        /** The stored retention days (the number the expired-rows note names). */
        default int retentionDays() { return CutoverFlowRetention.DEFAULT_RETENTION_DAYS; }

        /** The screen route's projection for a masked view ({@link CutoverPrivacy}). */
        Map<String, Object> masked(Map<String, Object> body);

        /** Production source over the cutover services and the screen's masker. */
        static Source of(CutoverAssessmentService service, CutoverPathTargets paths, CutoverFlowRetention retention,
                TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
            Objects.requireNonNull(service, "service");
            Objects.requireNonNull(paths, "paths");
            Objects.requireNonNull(retention, "retention");
            Objects.requireNonNull(names, "names");
            Objects.requireNonNull(ips, "ips");
            return new Source() {
                @Override
                public boolean exists(String assessmentId) {
                    return service.assessmentExists(assessmentId);
                }

                @Override
                public Optional<Map<String, Object>> assessment(String assessmentId) {
                    return service.assessment(assessmentId, paths.currentSnapshotId());
                }

                @Override
                public Optional<Map<String, Object>> segment(String segmentId) {
                    return service.segment(segmentId);
                }

                @Override
                public Rows rows(String assessmentId, String kind, String decision) {
                    List<Map<String, Object>> all = new ArrayList<>();
                    long total = 0;
                    for (int page = 0; page < MAX_PAGES; page++) {
                        Map<String, Object> found = service.flows(assessmentId, kind, decision, page);
                        total = found.get("total") instanceof Number n ? n.longValue() : 0;
                        List<Map<String, Object>> items = rowsOf(found.get("items"));
                        all.addAll(items);
                        if (items.isEmpty() || all.size() >= total) break;
                    }
                    return new Rows(total, all);
                }

                @Override
                public boolean flowsExpired(String assessmentId) {
                    return retention.flowsExpired(assessmentId);
                }

                @Override
                public int retentionDays() {
                    return retention.retentionDays();
                }

                @Override
                public Map<String, Object> masked(Map<String, Object> body) {
                    return CutoverPrivacy.mask(body, names, ips, CutoverPathTargets.REASONS);
                }
            };
        }
    }

    /** A page holds 100 rows and an assessment at most 50,000 tuples; the bound only guards a runaway read. */
    private static final int MAX_PAGES = 700;

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rowsOf(Object items) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (items instanceof List<?> list) {
            for (Object o : list) if (o instanceof Map<?, ?> m) out.add((Map<String, Object>) m);
        }
        return out;
    }

    @Override
    public ReportTemplate template() {
        return ReportTemplate.ACI_01;
    }

    /** The five result blocks in the screen's order: label, row kind, decision, count key. */
    private record Block(String id, String label, String kind, String decision) {
    }

    private static final List<Block> BLOCKS = List.of(
            new Block("would_drop", "Would drop", "FLOW", "WOULD_DROP"),
            new Block("not_decided", "Not decided", "FLOW", "NOT_DECIDED"),
            new Block("missing_rules", "Missing rules", "MISSING_RULE", null),
            new Block("would_allow", "Would allow", "FLOW", "WOULD_ALLOW"),
            new Block("not_evaluable", "Not evaluable", "FLOW", "NOT_EVALUABLE"));

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        Source source = Objects.requireNonNull(data.cutoverImpact(), "cutover assessment source");
        Caller caller = ctx.caller();
        String id = ctx.parameters().assessmentId();
        Map<String, Object> stored = id == null ? null : source.assessment(id).orElse(null);
        if (stored == null) throw notFound();
        View v = new View(source, caller);
        Map<String, Object> a = v.shown(stored);
        Map<String, Object> counts = map(a.get("counts"));
        Instant now = ctx.now();
        Optional<Map<String, Object>> segmentRaw = source.segment(str(stored.get("segmentId")));
        Map<String, Object> segment = segmentRaw.map(v::shown).orElse(Map.of());
        Map<String, DeviceSummaryRecord> devices = new LinkedHashMap<>();
        if (stored.get("targetDeviceId") instanceof String dev && !dev.isEmpty()) {
            for (DeviceSummaryRecord d : data.devices()) if (dev.equals(d.deviceId())) devices.put(dev, d);
        }

        List<Section> sections = new ArrayList<>();
        sections.add(assessmentSection(ctx, v, stored, a, segment, devices, now));
        sections.add(countsSection(counts));
        for (Block block : BLOCKS) sections.add(blockSection(source, v, id, block, counts));
        sections.add(new Section("limits", "Limits of this assessment", List.of(), List.of(), List.of(), CutoverImpactWording.LIMITS));

        List<String> notices = new ArrayList<>();
        if (Boolean.TRUE.equals(a.get("stale"))) {
            List<String> reasons = new ArrayList<>();
            for (Object r : list(a.get("staleReasons"))) reasons.add(CutoverImpactWording.staleReason(str(r)));
            notices.add("STALE: " + (reasons.isEmpty() ? "the evidence changed since this assessment" : String.join("; ", reasons))
                    + ". Run a new assessment before relying on it.");
        }
        if (!caller.policyRead()) {
            notices.add("The deciding rule's number, uid and name are withheld: this session lacks policy_read.");
        }
        ReportTemplate t = ctx.template();
        return new ReportDocument(t.id(), t.title(), t.audience(), t.question(), now, ReportDocument.UNPROJECTED,
                ctx.parameters().asMap(), planes(stored, now), notices, sections);
    }

    static ReportService.Refusal notFound() {
        return new ReportService.Refusal(404, ASSESSMENT_NOT_FOUND, "No stored assessment has this id");
    }

    // ---- the caller's view ------------------------------------------------------------------------------------

    /** The caller's projection of stored maps: the screen's masker in a masked view, the stored values otherwise. */
    private static final class View {
        private final Source source;
        final boolean masked;
        final boolean policyRead;

        View(Source source, Caller caller) {
            this.source = source;
            this.masked = caller.maskedView();
            // A masked view carries rule identity as pseudonyms only to a caller who may read policies at all.
            this.policyRead = caller.policyRead();
        }

        Map<String, Object> shown(Map<String, Object> raw) {
            return masked ? source.masked(raw) : raw;
        }

        /** An address cell: the validated raw value for the one masking pass, or the withheld marker. */
        Cell address(Map<String, Object> raw, Map<String, Object> shown, String key) {
            String value = str(raw.get(key));
            if (value.isEmpty()) return Cell.text("");
            if (masked && WITHHELD.equals(shown.get(key))) return Cell.text(WITHHELD);
            return new Cell(value, ReportDocument.CellKind.ADDRESS, null);
        }
    }

    // ---- sections ---------------------------------------------------------------------------------------------

    private Section assessmentSection(Context ctx, View v, Map<String, Object> raw, Map<String, Object> a,
            Map<String, Object> segment, Map<String, DeviceSummaryRecord> devices, Instant now) {
        List<List<Cell>> header = new ArrayList<>();
        header.add(row("Product version", orUnknown(productVersion())));
        header.add(row("Generated at (UTC)", now.toString()));
        header.add(row("Generated by", v.masked ? orUnknown(str(v.shown(Map.<String, Object>of("actor", orUnknown(ctx.actor()))).get("actor")))
                : orUnknown(ctx.actor())));
        header.add(row("View", v.masked ? "Masked" : "Raw"));
        header.add(row("Assessment id", orUnknown(str(a.get("assessmentId")))));
        header.add(row("Segment name", orUnknown(str(segment.get("name")))));
        header.add(row("Segment revision (at assessment)", orUnknown(str(a.get("segmentRevision")))));
        boolean override = "OPERATOR_OVERRIDE".equals(a.get("targetSource"));
        header.add(row("Target source", CutoverImpactWording.targetSource(str(a.get("targetSource")))));
        if (override) {
            String deviceId = str(raw.get("targetDeviceId"));
            DeviceSummaryRecord d = devices.get(deviceId);
            header.add(List.of(Cell.text("Target firewall"), ReportBuilder.device(d, deviceId)));
            header.add(row("Target vendor", orUnknown(str(a.get("targetVendor")))));
        } else {
            header.add(row("Target firewall", "Per flow, from its computed path"));
            header.add(row("Target vendor", "Per flow, from its computed path"));
        }
        header.add(row("Target context", "Not stored with the assessment"));
        String zones = str(a.get("segmentZone")) + "|" + str(a.get("peerZone"));
        header.add(row("PAN zone pair (segment / peer)", "|".equals(zones) ? "Not set"
                : orUnknown(str(a.get("segmentZone"))) + " / " + orUnknown(str(a.get("peerZone")))));
        header.add(row("Engine version", orUnknown(str(a.get("engineVersion")))));
        header.add(row("Assessed at", orUnknown(str(a.get("createdAt")))));
        header.add(row("Status", "INCOMPLETE".equals(a.get("status")) ? "Incomplete" : "COMPLETE".equals(a.get("status")) ? "Complete" : "UNKNOWN"));
        header.add(row("Verdict", CutoverImpactWording.readiness(str(a.get("readiness")))));
        header.add(row("Verdict line", orUnknown(str(a.get("headline")))));
        header.add(row("Stale", Boolean.TRUE.equals(a.get("stale")) ? "Yes" : Boolean.FALSE.equals(a.get("stale")) ? "No" : "UNKNOWN"));

        List<List<Cell>> coverage = new ArrayList<>();
        for (Object o : list(a.get("coverage"))) {
            Map<String, Object> item = map(o);
            coverage.add(List.of(Cell.text(orUnknown(str(item.get("code")))), Cell.text(CutoverImpactWording.coverage(item)),
                    item.get("count") instanceof Number n ? Cell.number(n.longValue()) : Cell.text("")));
        }

        List<List<Cell>> evidence = new ArrayList<>();
        evidence.add(evidenceRow("Assessment made", str(a.get("createdAt")), instant(a.get("createdAt")), now));
        if (a.get("targetPolicyId") != null || a.get("targetCollectedAt") != null) {
            evidence.add(evidenceRow("Target policy snapshot collected", str(a.get("targetCollectedAt")),
                    instant(a.get("targetCollectedAt")), now));
        } else {
            evidence.add(List.of(Cell.text("Target policy snapshot collected"), Cell.text("No stored policy evaluated"),
                    Cell.text("UNKNOWN")));
        }
        if (a.get("oldPolicyId") != null) {
            evidence.add(evidenceRow("Old-path policy snapshot collected", str(a.get("oldCollectedAt")),
                    instant(a.get("oldCollectedAt")), now));
        }
        for (Object o : list(a.get("coverage"))) {
            Map<String, Object> item = map(o);
            if (!"LOG_PERIOD".equals(item.get("code"))) continue;
            evidence.add(List.of(Cell.text("Logged period (age of its end)"),
                    Cell.text(orUnknown(str(item.get("periodStart"))) + " – " + orUnknown(str(item.get("periodEnd")))),
                    Cell.text(Freshness.age(instant(item.get("periodEnd")), now))));
        }

        return new Section("assessment", "Assessment", List.of(), List.of(), List.of(
                new Table("header", "Header", ReportBuilder.columns("field", "Field", "value", "Value"), header, "UNKNOWN"),
                new Table("coverage", "What this verdict covers, and what it does not",
                        ReportBuilder.columns("code", "Code", "sentence", "Sentence", "count", "Count"), coverage,
                        "The server returned no coverage list: read this verdict as incomplete."),
                new Table("evidence_age", "Evidence age at generation",
                        ReportBuilder.columns("evidence", "Evidence", "at", "Collected or period", "age", "Age at generation"),
                        evidence, "UNKNOWN")), List.of());
    }

    private Section countsSection(Map<String, Object> counts) {
        List<List<Cell>> rows = new ArrayList<>();
        rows.add(countRow("Would drop", counts.get("WOULD_DROP"), "distinct flows the target policy would drop"));
        rows.add(countRow("Not decided", counts.get("NOT_DECIDED"), "distinct flows the lookup could not decide"));
        rows.add(countRow("Not evaluable", counts.get("NOT_EVALUABLE"), "distinct flows the target policy cannot be evaluated for"));
        rows.add(countRow("Would allow", counts.get("WOULD_ALLOW"), "distinct flows the target policy would allow"));
        rows.add(countRow("Distinct flows", counts.get("tuples"), "distinct flow tuples assessed in this segment's scope"));
        rows.add(countRow("Logged connections", counts.get("flows"), "connections of those flows in the uploaded logs"));
        rows.add(countRow("Already dropped today", counts.get("alreadyDroppedTuples"),
                "distinct flows the log records as dropped on the current path; shown, not counted as blockers"));
        rows.add(countRow("Missing-rule groups", counts.get("missingRuleGroups"),
                "groups of flows by destination and service that may need a rule"));
        return new Section("counts", "Counts per decision", List.of(), List.of(), List.of(new Table("counts", "Counts",
                ReportBuilder.columns("counted", "Counted", "value", "Value", "means", "What it counts"), rows, "UNKNOWN")),
                List.of("Flows already dropped today are shown but are not counted as blockers."));
    }

    private Section blockSection(Source source, View v, String id, Block block, Map<String, Object> counts) {
        Rows found = source.rows(id, block.kind(), block.decision());
        Object expectedValue = block.decision() == null ? counts.get("missingRuleGroups") : counts.get(block.decision());
        List<String> notes = new ArrayList<>();
        if (block.decision() == null) {
            notes.add("Flows the target would drop or leaves undecided while the old path allows them (or has no old-path "
                    + "reference), grouped by destination and service: candidates for rules to add, to review, not to apply as "
                    + "they are.");
        }
        List<List<Cell>> rows = new ArrayList<>();
        for (Map<String, Object> raw : found.items()) {
            rows.add(block.decision() == null ? missingRow(v, raw) : flowRow(v, raw));
        }
        long listed = rows.size();
        long expected = expectedValue instanceof Number n ? n.longValue() : Math.max(found.total(), listed);
        boolean expired = listed == 0 && expected > 0 && source.flowsExpired(id);
        if (expired) notes.add(expiredNote(source.retentionDays()));
        // Labelled, so the line never starts with "+" (the CSV guard would prefix a quote to such a cell).
        if (expected > listed) notes.add(block.label() + ": +" + (expected - listed) + " more not stored");
        String empty = block.decision() == null ? "No missing-rule group in this assessment."
                : "No flow is " + block.label().toLowerCase(java.util.Locale.ROOT) + " in this assessment.";
        List<Column> columns = block.decision() == null
                ? ReportBuilder.columns("direction", "Direction", "sources", "Sources", "source_count", "Source count",
                        "destination", "Destination", "service", "Service", "connections", "Connections",
                        "first_seen", "First seen", "last_seen", "Last seen", "decisions", "Decisions",
                        "old_rule_number", "Old-path rule number", "old_rule_uid", "Old-path rule uid",
                        "old_rule_name", "Old-path rule name")
                : ReportBuilder.columns("direction", "Direction", "source", "Source", "destination", "Destination",
                        "service", "Service", "connections", "Connections", "first_seen", "First seen",
                        "last_seen", "Last seen", "decision", "Decision", "reason_code", "Decision reason code",
                        "reason", "Decision reason", "rule_number", "Deciding rule number", "rule_uid", "Deciding rule uid",
                        "rule_name", "Deciding rule name", "flags", "Flags", "old_decision", "Old-path decision",
                        "old_rule_number", "Old-path rule number", "old_rule_uid", "Old-path rule uid",
                        "old_rule_name", "Old-path rule name");
        String title = block.label() + (expectedValue instanceof Number n ? " · " + n.longValue() : "");
        return new Section(block.id(), title, List.of(), List.of(), List.of(new Table(block.id(),
                block.decision() == null ? "Missing-rule groups" : "Flows", columns, rows, empty)), notes);
    }

    // ---- rows -------------------------------------------------------------------------------------------------

    private List<Cell> flowRow(View v, Map<String, Object> raw) {
        Map<String, Object> f = v.shown(raw);
        List<String> flags = new ArrayList<>();
        Map<String, Object> conditional = map(f.get("conditionalRule"));
        List<String> constraints = new ArrayList<>();
        for (Object c : list(f.get("droppedConstraints"))) constraints.add(str(c));
        for (Object o : list(f.get("flags"))) {
            String flag = str(o);
            flags.add(flag + ": " + CutoverImpactWording.flag(flag, conditional.isEmpty() ? null : ruleText(v, conditional), constraints));
        }
        String reason = str(f.get("decisionReason"));
        String reasonCode = reason.isBlank() ? "UNKNOWN" : reason;
        String sentence = CutoverImpactWording.reasonSentence(reasonCode);
        Map<String, Object> rule = map(f.get("decidingRule"));
        Map<String, Object> old = map(f.get("oldPathRule"));
        String oldDecision = str(f.get("oldPathDecision"));
        List<Cell> out = new ArrayList<>();
        out.add(Cell.text(CutoverImpactWording.direction(str(f.get("direction")))));
        out.add(v.address(raw, f, "flowSource"));
        out.add(v.address(raw, f, "flowDestination"));
        out.add(Cell.text(service(f)));
        out.add(number(f.get("flowCount")));
        out.add(Cell.text(str(f.get("firstSeen"))));
        out.add(Cell.text(str(f.get("lastSeen"))));
        out.add(Cell.text(CutoverImpactWording.decision(str(f.get("decision")))));
        out.add(Cell.text(reasonCode));
        out.add(Cell.text(sentence == null ? reasonCode : sentence));
        out.addAll(ruleCells(v, rule));
        out.add(Cell.text(String.join(" | ", flags)));
        out.add(Cell.text(oldDecision.isEmpty() ? "" : CutoverImpactWording.decision(oldDecision) + " ("
                + CutoverImpactWording.reasonText(str(f.get("oldPathReason"))) + ")"));
        out.addAll(ruleCells(v, old));
        return out;
    }

    private List<Cell> missingRow(View v, Map<String, Object> raw) {
        Map<String, Object> m = v.shown(raw);
        List<String> parts = new ArrayList<>();
        List<?> rawSources = list(raw.get("flowSources"));
        List<?> shownSources = list(m.get("flowSources"));
        for (int i = 0; i < rawSources.size(); i++) {
            parts.add(v.masked && i < shownSources.size() && WITHHELD.equals(shownSources.get(i)) ? WITHHELD : str(rawSources.get(i)));
        }
        String sources = !rawSources.isEmpty() ? String.join(", ", parts)
                : str(raw.get("sourceRange")).isEmpty() ? ""
                : v.masked && WITHHELD.equals(m.get("sourceRange")) ? WITHHELD : str(raw.get("sourceRange"));
        List<String> decisions = new ArrayList<>();
        for (Object o : list(m.get("decisionCounts"))) {
            Map<String, Object> d = map(o);
            decisions.add(CutoverImpactWording.decision(str(d.get("decision"))) + " " + str(d.get("count")));
        }
        List<Cell> out = new ArrayList<>();
        out.add(Cell.text(CutoverImpactWording.direction(str(m.get("direction")))));
        out.add(Cell.text(sources));
        out.add(number(m.get("sourceCount")));
        out.add(v.address(raw, m, "flowDestination"));
        out.add(Cell.text(service(m)));
        out.add(number(m.get("flowCount")));
        out.add(Cell.text(str(m.get("firstSeen"))));
        out.add(Cell.text(str(m.get("lastSeen"))));
        out.add(Cell.text(String.join(" · ", decisions)));
        out.addAll(ruleCells(v, map(m.get("oldPathRule"))));
        return out;
    }

    /** Number, uid and name of a rule; empty without a rule, withheld without {@code policy_read}. */
    private static List<Cell> ruleCells(View v, Map<String, Object> rule) {
        if (rule.isEmpty()) return List.of(Cell.text(""), Cell.text(""), Cell.text(""));
        if (!v.policyRead) {
            return List.of(Cell.text(CutoverImpactWording.RULE_WITHHELD), Cell.text(CutoverImpactWording.RULE_WITHHELD),
                    Cell.text(CutoverImpactWording.RULE_WITHHELD));
        }
        return List.of(Cell.text(str(rule.get("number"))), Cell.text(str(rule.get("ruleId"))), Cell.text(RuleLabel.text(str(rule.get("name")), str(rule.get("comment")))));
    }

    /** The screen's rule text ({@code #number name (action)}), or the withheld marker without {@code policy_read}. */
    private static String ruleText(View v, Map<String, Object> rule) {
        if (rule.isEmpty()) return "";
        if (!v.policyRead) return CutoverImpactWording.RULE_WITHHELD;
        String number = str(rule.get("number"));
        String text = RuleLabel.text(str(rule.get("name")), str(rule.get("comment")));
        String label = (number.isEmpty() ? "" : "#" + number) + (number.isEmpty() || text.isEmpty() ? "" : " ") + text;
        String action = str(rule.get("action"));
        return label + (action.isEmpty() ? "" : (label.isEmpty() ? "" : " ") + "(" + action + ")");
    }

    private static String service(Map<String, Object> f) {
        String protocol = str(f.get("protocol"));
        String port = str(f.get("port"));
        return protocol.isEmpty() && port.isEmpty() ? "UNKNOWN" : protocol + "/" + port;
    }

    private static List<Cell> evidenceRow(String label, String at, Instant instant, Instant now) {
        return List.of(Cell.text(label), Cell.text(at.isEmpty() ? "UNKNOWN" : at), Cell.text(Freshness.age(instant, now)));
    }

    private static List<Cell> countRow(String label, Object value, String means) {
        return List.of(Cell.text(label), value instanceof Number n ? Cell.number(n.longValue()) : Cell.text("UNKNOWN"),
                Cell.text(means));
    }

    private static List<Cell> row(String label, String value) {
        return List.of(Cell.text(label), Cell.text(value));
    }

    private static Cell number(Object value) {
        return value instanceof Number n ? Cell.number(n.longValue()) : Cell.text("UNKNOWN");
    }

    // ---- data as of -------------------------------------------------------------------------------------------

    /** The stored assessment and the policy snapshots it cites; age is the age of that evidence at generation. */
    static List<PlaneAsOf> planes(Map<String, Object> stored, Instant now) {
        List<PlaneAsOf> planes = new ArrayList<>();
        Instant made = instant(stored.get("createdAt"));
        planes.add(new PlaneAsOf(PLANE_ASSESSMENT, made, made, made == null ? 0 : 1, 1, Boolean.TRUE.equals(stored.get("stale")) ? 1 : 0,
                "assessments"));
        if (stored.get("targetPolicyId") != null || stored.get("targetCollectedAt") != null) {
            planes.add(Freshness.plane(PLANE_TARGET_POLICY, java.util.Collections.singletonList(instant(stored.get("targetCollectedAt"))),
                    1, now, "policy snapshots"));
        }
        if (stored.get("oldPolicyId") != null) {
            planes.add(Freshness.plane(PLANE_OLD_POLICY, java.util.Collections.singletonList(instant(stored.get("oldCollectedAt"))),
                    1, now, "policy snapshots"));
        }
        return planes;
    }

    // ---- small helpers ----------------------------------------------------------------------------------------

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static String orUnknown(String value) {
        return value == null || value.isBlank() ? "UNKNOWN" : value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return value instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    private static List<?> list(Object value) {
        return value instanceof List<?> l ? l : List.of();
    }

    /** A stored instant: ISO-8601 with {@code Z} or an offset; anything else is no time (UNKNOWN), never a guess. */
    static Instant instant(Object value) {
        if (!(value instanceof String text) || text.isBlank()) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            try {
                return OffsetDateTime.parse(text).toInstant();
            } catch (DateTimeParseException ignored) {
                return null;
            }
        }
    }

    /** The build's implementation version when the jar states one; otherwise the header prints UNKNOWN. */
    private static String productVersion() {
        Package pkg = CutoverImpactReportBuilder.class.getPackage();
        return pkg == null ? null : pkg.getImplementationVersion();
    }
}
