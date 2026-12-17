package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigation.*;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeInvestigationAccessRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.ChainRevision;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRow;
import com.securityexpert.nexus.ui2.service.privacy.HmacKeyProvider;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;

/**
 * Policy Change Investigation, slice 1 read model (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED
 * 2026-12-16). Reads stored history only: {@code policy_rule_history}, its baseline, the Palo Alto config-log links (V208), the
 * snapshot metadata and {@code policy_revision}. No device is contacted and no command exists here; the request is a closed set
 * of typed parameters (section 3), never SQL, a command or a path. The raw model is built once; {@link #respond} projects it for
 * aiview through {@link PolicyChangeInvestigationPrivacy}, and {@link #csv} writes it raw for security_admin.
 *
 * <p>Payload of the run route (documented for the s1c screen, contract section 18): {@code range}, {@code projection},
 * {@code selection}, {@code summary}, {@code rows}, {@code rowsNotListed}, {@code actorPicker}, {@code coverageLine} (only with an
 * actor filter), {@code coverage} and {@code hypotheses} (slice 3, contract section 12).</p>
 */
@Service
public class PolicyChangeInvestigationService {
    /** Listed rows per run; rows beyond it are counted ({@code rowsNotListed}), never dropped silently. */
    public static final int MAX_LISTED_ROWS = 5000;
    /** Candidate rows read per run across all policies; candidates beyond it are counted in the coverage. */
    public static final int MAX_READ_ROWS = 20000;
    /** Access kinds of a run and of its CSV twin (V395 {@code kind}). */
    public static final String RUN = PolicyChangeInvestigationAccessRepository.RUN;
    public static final String EXPORT_CSV = PolicyChangeInvestigationAccessRepository.EXPORT_CSV;
    /** Actor picker values listed; the rest is a count ("+N more"). */
    public static final int MAX_PICKER_VALUES = 200;

    private final PolicyChangeRepository history;
    private final PolicyChangeActorRepository actors;
    private final PolicyChangeInvestigationAccessRepository access;
    private final ObjectMapper mapper;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ips;
    private final byte[] hmacKey;
    /** Reads the P1 installation state and the enrolment of the run's targets (s1d); absent in a service built without it. */
    private volatile PolicyChangeInvestigationInstallation installation;

    @org.springframework.beans.factory.annotation.Autowired
    public PolicyChangeInvestigationService(TransactionBoundary transactions, ObjectMapper mapper, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips, HmacKeyProvider keys) {
        this(new PolicyChangeRepository(transactions), new PolicyChangeActorRepository(transactions),
            new PolicyChangeInvestigationAccessRepository(transactions), mapper, names, ips, keys.getSecretKey());
    }

    PolicyChangeInvestigationService(PolicyChangeRepository history, PolicyChangeActorRepository actors,
            PolicyChangeInvestigationAccessRepository access, ObjectMapper mapper, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips, byte[] hmacKey) {
        this.history = history; this.actors = actors; this.access = access; this.mapper = mapper; this.names = names; this.ips = ips;
        this.hmacKey = hmacKey.clone();
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setInstallation(PolicyChangeInvestigationInstallation installation) { this.installation = installation; }

    /** The built run: the raw body and how many rows it lists (the access row's {@code row_count}). */
    public record Result(Request request, Map<String, Object> body, List<Map<String, Object>> rows) {}

    /** Thrown when the access row cannot be written: the call is refused (503 ACCESS_AUDIT_UNAVAILABLE) and nothing is served. */
    public static final class AccessAuditUnavailable extends RuntimeException {
        public AccessAuditUnavailable(Throwable cause) { super("ACCESS_AUDIT_UNAVAILABLE", cause); }
    }

    // ------------------------------------------------------------------ access audit (section 4.3)

    /** Writes the access row of a run or an export; any failure becomes {@link AccessAuditUnavailable}. */
    public void recordRun(String actor, String kind, boolean masked, Result result) {
        Request r = result.request();
        String filters;
        try { filters = mapper.writeValueAsString(r.filters()); } catch (IOException impossible) { throw new AccessAuditUnavailable(impossible); }
        record(new PolicyChangeInvestigationAccessRepository.Access(actor, kind, masked, r.start(), r.end(), r.zone().getId(), r.policies(),
            r.actors().size(), r.actors().isEmpty() ? null : selectionHmac(r.actors()), null, filters, result.rows().size()));
    }

    /** Writes the access row of one actor-candidate read (always the raw projection: aiview is refused before it). */
    public void recordCandidates(String actor, long revision) {
        record(new PolicyChangeInvestigationAccessRepository.Access(actor, PolicyChangeInvestigationAccessRepository.ACTOR_CANDIDATES, false,
            null, null, null, null, null, null, revision, "{}", null));
    }

    private void record(PolicyChangeInvestigationAccessRepository.Access row) {
        try { access.record(row); } catch (RuntimeException failed) { throw new AccessAuditUnavailable(failed); }
    }

    /**
     * HMAC-SHA256 under the service privacy key of the sorted, exact selected actor values (contract section 9): never a name
     * and never an unkeyed digest. Each value is length-prefixed so no two selections share an encoding.
     */
    String selectionHmac(List<String> selected) {
        try {
            var mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(hmacKey, "HmacSHA256"));
            for (String value : new TreeSet<>(selected)) {
                byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
                mac.update((bytes.length + ":").getBytes(StandardCharsets.UTF_8));
                mac.update(bytes);
            }
            return HexFormat.of().formatHex(mac.doFinal());
        } catch (java.security.GeneralSecurityException impossible) { throw new IllegalStateException(impossible); }
    }

    /** The candidate administrators of one change (security_admin only; the controller refuses aiview first). */
    public List<String> actorCandidates(long revision) { return actors.candidates(revision); }

    // ------------------------------------------------------------------ the run

    public Result run(Request request) {
        Instant horizonEnd = request.end().plus(FALLBACK_HORIZON);
        Map<String, PolicyChangeRepository.Coverage> coverage = history.coverage(request.policies(), request.start(), request.end());
        Map<String, PolicyChangeRepository.LedgerRead> ledgers = history.ledger(request.policies(), request.start(), request.end());
        List<Map<String, Object>> built = new ArrayList<>();
        Map<String, Long> flagged = new TreeMap<>(Map.of("initialCapturesHidden", 0L, "candidatesNotRead", 0L, "nameFallbackRows", 0L,
            "indirectDiffs", 0L, "budgetLimitedRows", 0L, "sharedRuleDuplicates", 0L));
        int readBudget = MAX_READ_ROWS;
        int chainsUsed = 0;
        Map<String, Map<String, Object>> policyFacts = new LinkedHashMap<>();
        for (String policyId : request.policies()) {
            var facts = coverage.get(policyId);
            Map<String, Object> metadata = facts == null ? Map.of() : json(facts.metadata());
            String vendor = PolicyChangeInvestigation.vendor(metadata.get("vendor"));
            policyFacts.put(policyId, metadata);
            if (facts == null || vendor == null) continue;
            var read = history.investigationRows(policyId, request.start(), request.end(), horizonEnd, request.includeInitial(), readBudget);
            readBudget -= read.rows().size();
            flagged.merge("candidatesNotRead", Math.max(0, read.total() - read.rows().size()), Long::sum);
            if (!request.includeInitial()) flagged.merge("initialCapturesHidden", read.initialCaptures(), Long::sum);
            List<Long> unnamed = read.rows().stream().filter(r -> PALO_ALTO.equals(vendor)).map(InvestigationRow::revision).toList();
            Map<Long, PolicyChangeActorRepository.Link> links = unnamed.isEmpty() ? Map.of() : actors.links(unnamed);
            List<Map<String, Object>> placed = new ArrayList<>();
            Map<Object, PolicyChangeRepository.Recorded> recorded = new HashMap<>();
            Set<String> chainKeys = new LinkedHashSet<>();
            for (InvestigationRow row : read.rows()) {
                recorded.put(String.valueOf(row.revision()), row.recorded());
                List<Map<String, Object>> changes = changes(row.changes());
                boolean indirect = indirectDiff(row.changeType(), changes);
                // Section 6.2 (b), slice 2 part 2: on a modified row the rule's own before-stamp (V405) is the exact previous stamp;
                // without a parseable one the slice 1 lookup of an earlier revision of the same rule key applies.
                Instant exactBefore = "modified".equals(row.changeType()) ? instant(row.recorded().beforeVendorTime()) : null;
                Placement placement = place(instant(row.vendorTime()), row.changedOn(), Instant.parse(row.collectedAt()),
                    instant(row.previousBatchAt()), instant(row.exactLowerBound()),
                    exactBefore != null ? exactBefore : instant(row.previousVendorTime()), indirect, request.start(), request.end());
                if (!placement.included()) continue;
                Grade grade = PolicyChangeInvestigation.grade(vendor, row.changeType(), row.changedBy(), row.recorded().beforeChangedBy(),
                    placement.timeStatus(), links.get(row.revision()));
                Map<String, Object> out = rowView(row, metadata, vendor, changes, indirect, placement, grade, request);
                out.put("_ruleKey", row.ruleKey());
                out.put("_changes", changes);
                placed.add(out);
                if ("modified".equals(row.changeType())) chainKeys.add(row.ruleKey());
            }
            // Section 7.1: one chain read and one baseline read per policy, within the run's chain budget (PCI-Q6).
            List<String> budgeted = new ArrayList<>();
            for (String key : chainKeys) if (chainsUsed < MAX_CHAINS) { budgeted.add(key); chainsUsed++; }
            Map<String, List<ChainRevision>> chains = history.ruleChains(policyId, budgeted);
            Map<String, String> baseline = history.baselineFields(policyId, budgeted);
            for (Map<String, Object> out : placed) {
                String key = (String) out.remove("_ruleKey");
                @SuppressWarnings("unchecked") List<Map<String, Object>> changes = (List<Map<String, Object>>) out.remove("_changes");
                Replay replay = null;
                if ("modified".equals(out.get("changeType"))) {
                    if (!budgeted.contains(key)) { replay = new Replay(NOT_EVALUATED_BUDGET, null, null); flagged.merge("budgetLimitedRows", 1L, Long::sum); }
                    else replay = PolicyChangeInvestigation.replay(chains.getOrDefault(key, List.of()), Long.parseLong((String) out.get("revisionId")),
                        baseline.get(key) == null ? null : json(baseline.get(key)), baseline.containsKey(key), this::changes);
                }
                addCells(out, changes, replay, recorded.get(out.get("revisionId")));
                if (Boolean.TRUE.equals(out.get("identityFallback"))) flagged.merge("nameFallbackRows", 1L, Long::sum);
                if (Boolean.TRUE.equals(out.get("indirectDiff"))) flagged.merge("indirectDiffs", 1L, Long::sum);
                built.add(out);
            }
        }
        markShared(built, flagged);
        // Filters on the projected facts (section 3); the actor filter is applied last so the coverage line sees the same scope.
        List<Map<String, Object>> scoped = built.stream().filter(r -> matches(r, request)).toList();
        Map<String, Object> picker = picker(scoped);
        Set<String> selected = new HashSet<>(request.actors());
        List<Map<String, Object>> listed = new ArrayList<>(selected.isEmpty() ? scoped
            : scoped.stream().filter(r -> ATTRIBUTED_GRADES.contains(r.get("grade")) && selected.contains(r.get("actor"))).toList());
        listed.sort(Comparator.comparing((Map<String, Object> r) -> String.valueOf(r.get("_placedAt"))).reversed()
            .thenComparing(r -> Long.parseLong((String) r.get("revisionId")), Comparator.reverseOrder()));
        long notListed = Math.max(0, listed.size() - MAX_LISTED_ROWS);
        if (listed.size() > MAX_LISTED_ROWS) listed = new ArrayList<>(listed.subList(0, MAX_LISTED_ROWS));
        // Slice 2 part 3 (section 10.3): the changed cells' references resolved from the object rows stored with each revision.
        applyObjectDefinitions(listed, flagged);
        // Slice 3 (section 12): the hypothesis panel reads the listed rows (including the private replayed parent rule), then the
        // private keys leave the rows; rows, summary, grades and the CSV are the same with or without it.
        Map<String, Object> hypotheses = PolicyChangeInvestigationHypotheses.evaluate(listed);
        for (Map<String, Object> r : built) { r.remove("_placedAt"); r.remove("_shareKey"); r.remove("_parentRuleId"); }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("contract", "POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16");
        body.put("range", range(request));
        body.put("selection", selection(request));
        body.put("summary", summary(listed));
        body.put("rows", listed);
        body.put("rowsNotListed", notListed);
        body.put("actorPicker", picker);
        if (!selected.isEmpty()) body.put("coverageLine", coverageLine(scoped, selected));
        boolean nothingInScope = built.isEmpty() && flagged.get("candidatesNotRead") == 0L;
        body.put("coverage", coveragePanel(request, coverage, ledgers, policyFacts, flagged, chainsUsed, listed.isEmpty(), nothingInScope));
        body.put("hypotheses", hypotheses);
        if (installation != null) body.put("installationAsOf", installation.applyNow(listed, policyFacts).toString());
        return new Result(request, body, listed);
    }

    /** The response of the run route: raw for security_admin, the closed masked projection for aiview (contract section 8). */
    public PolicyChangeInvestigationResponse respond(Result result, boolean masked) {
        Map<String, Object> body = new LinkedHashMap<>(result.body());
        body.put("projection", masked ? "MASKED" : "RAW");
        return masked ? new PolicyChangeInvestigationResponse(PolicyChangeInvestigationPrivacy.mask(body, names, ips), true)
            : new PolicyChangeInvestigationResponse(body, false);
    }

    // ------------------------------------------------------------------ one row (section 7)

    private Map<String, Object> rowView(InvestigationRow row, Map<String, Object> metadata, String vendor, List<Map<String, Object>> changes,
            boolean indirect, Placement placement, Grade grade, Request request) {
        var zone = request.zone();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revisionId", String.valueOf(row.revision()));
        out.put("policyId", row.policy());
        out.put("policyName", text(metadata.get("name")));
        out.put("sourceId", text(metadata.get("sourceId")));
        out.put("sourceName", text(metadata.get("sourceName")));
        out.put("containerId", text(metadata.get("containerId")));
        out.put("containerName", text(metadata.get("containerName")));
        out.put("vendor", vendor);
        out.put("targets", targets(metadata.get("targets")));
        out.put("ruleKey", row.ruleKey());
        out.put("identityFallback", row.identityFallback());
        out.put("ruleId", row.ruleId());
        out.put("changeType", row.changeType());
        out.put("initialCapture", row.initialCapture());
        out.put("indirectDiff", indirect);
        out.put("netOfEdits", "modified".equals(row.changeType()));
        out.put("beforeState", "added".equals(row.changeType()) ? (row.initialCapture() ? "NOT_CAPTURED" : "RULE_ABSENT") : "PRESENT");
        out.put("afterState", "removed".equals(row.changeType()) ? "RULE_ABSENT" : "PRESENT");
        out.put("changedAt", str(placement.changedAt()));
        out.put("changedAtLocal", local(placement.changedAt(), zone));
        out.put("vendorDate", placement.vendorDate());
        out.put("timeBasis", placement.timeBasis());
        out.put("timeStatus", placement.timeStatus());
        Map<String, Object> window = new LinkedHashMap<>();
        window.put("after", str(placement.windowAfter()));
        window.put("afterLocal", local(placement.windowAfter(), zone));
        window.put("notAfter", str(placement.windowNotAfter()));
        window.put("notAfterLocal", local(placement.windowNotAfter(), zone));
        out.put("eventWindow", window);
        Instant observed = Instant.parse(row.collectedAt());
        out.put("observedAt", observed.toString());
        out.put("observedAtLocal", local(observed, zone));
        out.put("lowerBoundBasis", placement.lowerBoundBasis());
        out.put("fallbackHorizonHours", placement.fallbackHorizonApplied() ? FALLBACK_HORIZON.toHours() : null);
        out.put("observedAfterRangeEnd", placement.observedAfterRangeEnd());
        out.put("actor", grade.actor());
        out.put("grade", grade.grade());
        out.put("actorReason", grade.actorReason());
        out.put("ambiguousCount", grade.ambiguousCount());
        out.put("changedFields", changes.stream().map(c -> String.valueOf(c.get("field"))).toList());
        // Section 7: the layer id comes from the capture context (V405); a row written before it stays null.
        out.put("layerId", row.recorded().layerRef());
        out.put("layerIdStatus", row.recorded().layerRef() != null ? RECORDED : "LAYER_ID_NOT_RECORDED");
        out.put("configurationStatus", "MANAGEMENT_CONFIGURED_AT_COLLECTION");
        out.put("installationStatus", "NOT_EVALUATED");
        out.put("installationAtChange", "UNKNOWN");
        out.put("enforcementStatus", "NOT_EVALUATED");
        out.put("_placedAt", (VENDOR_STAMP.equals(placement.timeBasis()) ? placement.changedAt() : observed).toString());
        out.put("_shareKey", row.ruleKey() + "\u0000" + row.collectedAt() + "\u0000" + row.changeType());
        return out;
    }

    /**
     * The cells of one row (section 7): changed cells from the diff; unchanged cells of a modified row from the replay
     * (section 7.1) with its context status, or UNAVAILABLE. A removed row has a before-state and "after: rule absent"; an added
     * row an after-state and no before. The rule's label, position and layer come from the same evidence.
     */
    private void addCells(Map<String, Object> out, List<Map<String, Object>> changes, Replay replay, PolicyChangeRepository.Recorded recorded) {
        Map<String, Object[]> diff = diff(changes);
        Map<String, Object> before = side(diff, false), after = side(diff, true);
        String type = (String) out.get("changeType");
        Map<String, Object> state = replay == null ? null : replay.state();
        boolean pan = PALO_ALTO.equals(out.get("vendor"));
        List<Map<String, Object>> cells = new ArrayList<>();
        for (var cell : CELLS.entrySet()) {
            String path = cell.getValue();
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("cell", cell.getKey());
            String top = path.startsWith("extras.") ? "extras" : path;
            if ("added".equals(type) || "removed".equals(type)) {
                Object b = value(before, path), a = value(after, path);
                if (b == null && a == null) continue;
                c.put("before", evidence(b, pan)); c.put("after", evidence(a, pan)); c.put("fieldStatus", CHANGED);
            } else if (diff.containsKey(top) && !Objects.equals(value(before, path), value(after, path))) {
                c.put("before", evidence(value(before, path), pan)); c.put("after", evidence(value(after, path), pan)); c.put("fieldStatus", CHANGED);
            } else if (diff.containsKey(top) || state != null && (REPLAYED.equals(replay.status()) || FROM_BASELINE.equals(replay.status())
                    || INCONSISTENT.equals(replay.status()))) {
                Object v = diff.containsKey(top) ? value(after, path) : value(state, path);
                if (v == null && !CORE_CELLS.contains(cell.getKey())) continue;
                c.put("before", evidence(v, pan)); c.put("after", evidence(v, pan)); c.put("fieldStatus", UNCHANGED);
                if (!diff.containsKey(top)) {
                    c.put("contextStatus", replay.status());
                    if (INCONSISTENT.equals(replay.status())) {
                        Object alt = value(replay.backward(), path);
                        c.put("beforeAlt", evidence(alt, pan)); c.put("afterAlt", evidence(alt, pan));
                    }
                }
            } else {
                if (!CORE_CELLS.contains(cell.getKey())) continue;
                c.put("before", null); c.put("after", null); c.put("fieldStatus", UNAVAILABLE);
                c.put("contextStatus", replay == null ? UNAVAILABLE : replay.status());
            }
            cells.add(c);
        }
        out.put("cells", cells);
        // Section 10.4: a row written with the capture columns reports them as recorded (contextStatus RECORDED when nothing was
        // replayed); an older row keeps the replay status, or none. The replay still describes the unchanged cells.
        boolean recordedContext = recorded != null && recorded.hasContext();
        out.put("contextStatus", replay != null ? replay.status() : recordedContext ? RECORDED : null);
        // Label, position and layer: the revision's own side first, then the replayed state.
        Map<String, Object> own = "removed".equals(type) ? before : after;
        Map<String, Object> label = new HashMap<>();
        if (state != null) label.putAll(state);
        label.putAll(own);
        out.put("ruleName", text(label.get("name")));
        Object number = label.get("number");
        out.put("position", number instanceof Number n ? n.intValue() : null);
        out.put("positionBasis", own.get("number") instanceof Number ? "RECORDED_AT_REVISION"
            : number instanceof Number ? "FROM_REPLAY" : "UNKNOWN");
        boolean sectionMoved = "modified".equals(type) && (diff.containsKey("container") || diff.containsKey("section") || diff.containsKey("parentRuleId"));
        out.put("moved", sectionMoved ? "SECTION_CHANGED" : "modified".equals(type) && diff.containsKey("number") ? "ORDER_CHANGED" : "NONE");
        out.put("_parentRuleId", text(label.get("parentRuleId")));
        Object layer = value(label, "extras.layer-name");
        String replayedLayer = layer instanceof List<?> l && !l.isEmpty() ? text(l.get(0)) : null;
        if (recordedContext) {
            out.put("sectionName", recorded.sectionName());
            out.put("container", recorded.container());
            out.put("layerName", recorded.layerName());
            out.put("parentRuleId", recorded.parentRuleId());
            out.put("contextSource", RECORDED);
        } else {
            out.put("sectionName", text(label.get("section")));
            out.put("container", text(label.get("container")));
            out.put("layerName", replayedLayer);
            out.put("parentRuleId", text(label.get("parentRuleId")));
            boolean any = out.get("sectionName") != null || out.get("container") != null || replayedLayer != null || out.get("parentRuleId") != null;
            out.put("contextSource", any ? CONTEXT_REPLAY : CONTEXT_NONE);
        }
        out.put("comment", text(own.get("comment")));
    }

    /**
     * A stored cell value with the evidence class of each object reference (section 7): the name recorded at capture, or
     * UNRESOLVED_AT_CAPTURE when the trigger could not resolve it or, on Panorama, when the id is a synthesized address literal.
     * Slice 1 shows no object definition.
     */
    @SuppressWarnings("unchecked")
    private static Object evidence(Object value, boolean pan) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((k, v) -> out.put(k, evidence(v, pan)));
            if (map.containsKey("id") && map.containsKey("name")) {
                String id = String.valueOf(map.get("id"));
                boolean unresolved = UNRESOLVED_OBJECT.equals(map.get("name")) || pan && id.matches("[0-9A-Fa-f.:/-]+") && id.matches(".*[.:].*");
                out.put("resolution", unresolved ? "UNRESOLVED_AT_CAPTURE" : "NAME_AT_CAPTURE");
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>();
            for (Object item : list) out.add(evidence(item, pan));
            return out;
        }
        return value;
    }

    /**
     * Section 10.3: for each listed revision that has object rows (V409), every reference of a CHANGED cell is resolved from them.
     * A RESOLVED row gives {@code resolution} {@code DEFINITION_AT_CHANGE} and the stored {@code definition} (the closed keys and the
     * object type); an UNRESOLVED row keeps the slice 1 word and says {@code definitionStatus} UNRESOLVED; a CAP_REACHED marker says
     * CAP_REACHED. A Panorama reference that slice 1 already calls UNRESOLVED_AT_CAPTURE (a synthesized address literal, section 7.2)
     * never gets a definition. The row's {@code objectCoverage} counts what was stored and what the cap left out. A revision without
     * object rows (captured before V409) is left exactly as slice 1 built it.
     */
    @SuppressWarnings("unchecked")
    private void applyObjectDefinitions(List<Map<String, Object>> listed, Map<String, Long> flagged) {
        if (listed.isEmpty()) return;
        Map<Long, List<PolicyChangeRepository.ObjectRow>> stored = history.objects(listed.stream().map(r -> Long.parseLong((String) r.get("revisionId"))).toList());
        if (stored == null || stored.isEmpty()) return;
        for (Map<String, Object> row : listed) {
            List<PolicyChangeRepository.ObjectRow> objects = stored.get(Long.parseLong((String) row.get("revisionId")));
            if (objects == null || objects.isEmpty()) continue;
            Map<String, Map<String, PolicyChangeRepository.ObjectRow>> bySide = new HashMap<>();
            long notStored = 0, kept = 0;
            for (var o : objects) {
                bySide.computeIfAbsent(o.side(), k -> new HashMap<>()).put(o.objectId(), o);
                if (DEFINITION_CAP_REACHED.equals(o.resolution())) notStored++; else kept++;
            }
            boolean pan = PALO_ALTO.equals(row.get("vendor"));
            for (Map<String, Object> cell : (List<Map<String, Object>>) row.get("cells")) {
                if (!CHANGED.equals(cell.get("fieldStatus"))) continue;
                for (String side : List.of("before", "after")) annotate(cell.get(side), bySide.getOrDefault(side, Map.of()), pan);
            }
            Map<String, Object> coverage = new LinkedHashMap<>();
            coverage.put("status", notStored > 0 ? OBJECTS_INCOMPLETE : OBJECTS_RECORDED);
            coverage.put("reason", notStored > 0 ? OBJECT_CAP_REACHED : null);
            coverage.put("objectsStored", kept);
            coverage.put("objectsNotStored", notStored);
            row.put("objectCoverage", coverage);
            if (notStored > 0) {
                // present in the coverage counts only when the cap cut a revision of this run (a zero line would be noise on every run)
                flagged.merge("objectCapReachedRows", 1L, Long::sum);
                flagged.merge("objectsNotStored", notStored, Long::sum);
            }
        }
    }

    /** One side of a changed cell: {@code {negated, refs[]}} or a list of references, each annotated in place. */
    @SuppressWarnings("unchecked")
    private void annotate(Object side, Map<String, PolicyChangeRepository.ObjectRow> objects, boolean pan) {
        List<?> refs = side instanceof Map<?, ?> map && map.get("refs") instanceof List<?> l ? l : side instanceof List<?> l ? l : List.of();
        for (Object item : refs) {
            if (!(item instanceof Map<?, ?> raw) || !(raw.get("id") instanceof String id)) continue;
            Map<String, Object> ref = (Map<String, Object>) raw;
            var object = objects.get(id);
            if (object == null) continue;
            boolean unresolvedAtCapture = "UNRESOLVED_AT_CAPTURE".equals(ref.get("resolution"));
            if (DEFINITION_CAP_REACHED.equals(object.resolution())) {
                ref.put("definitionStatus", DEFINITION_CAP_REACHED);
            } else if ("RESOLVED".equals(object.resolution()) && !unresolvedAtCapture) {
                ref.put("resolution", DEFINITION_AT_CHANGE);
                ref.put("definitionStatus", DEFINITION_RECORDED);
                ref.put("definition", definition(object));
            } else {
                ref.put("definitionStatus", DEFINITION_UNRESOLVED);
            }
        }
    }

    /** The stored definition: the object type and the closed keys, nothing else (a stored key outside the set is never copied). */
    private Map<String, Object> definition(PolicyChangeRepository.ObjectRow object) {
        Map<String, Object> stored = json(object.definition());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", object.objectType());
        for (String key : DEFINITION_KEYS) if (stored.containsKey(key)) out.put(key, stored.get(key));
        return out;
    }

    /** Section 7 {@code sharedRule}: the same rule key changed the same way in N policies of one batch. Counted per policy (PCI-Q8). */
    private static void markShared(List<Map<String, Object>> rows, Map<String, Long> flagged) {
        Map<String, Set<String>> policies = new HashMap<>();
        for (var r : rows) policies.computeIfAbsent((String) r.get("_shareKey"), k -> new HashSet<>()).add((String) r.get("policyId"));
        for (var r : rows) {
            int n = policies.get((String) r.get("_shareKey")).size();
            Map<String, Object> shared = new LinkedHashMap<>();
            shared.put("shared", n > 1);
            shared.put("policies", n);
            r.put("sharedRule", shared);
        }
        flagged.put("sharedRuleDuplicates", policies.values().stream().mapToLong(p -> Math.max(0, p.size() - 1)).sum());
    }

    private static boolean matches(Map<String, Object> row, Request request) {
        if (request.vendor() != null && !request.vendor().equals(row.get("vendor"))) return false;
        if (request.changeType() != null && !request.changeType().equals(row.get("changeType"))) return false;
        if (request.grade() != null && !request.grade().equals(row.get("grade"))) return false;
        if (request.timeStatus() != null && !request.timeStatus().equals(row.get("timeStatus"))) return false;
        return request.field() == null || ((List<?>) row.get("changedFields")).contains(request.field());
    }

    /** Section 5.3: distinct attributed actor values in scope and range; ambiguous candidates never; exact values, never merged. */
    private static Map<String, Object> picker(List<Map<String, Object>> rows) {
        TreeSet<String> values = new TreeSet<>();
        for (var r : rows) if (ATTRIBUTED_GRADES.contains(r.get("grade")) && r.get("actor") instanceof String a && !a.isEmpty()) values.add(a);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("values", values.stream().limit(MAX_PICKER_VALUES).toList());
        out.put("more", Math.max(0, values.size() - MAX_PICKER_VALUES));
        return out;
    }

    /** Section 5.2: beside an actor filter, the rows of the same scope and range not attributed to anyone, by grade and reason. */
    private static Map<String, Object> coverageLine(List<Map<String, Object>> scoped, Set<String> selected) {
        Map<String, Long> byGrade = new TreeMap<>();
        Map<String, Long> unknownByReason = new TreeMap<>();
        long total = 0;
        for (var r : scoped) {
            String grade = (String) r.get("grade");
            if (!Set.of(AUDIT_AMBIGUOUS, AUDIT_SUBMITTED_PENDING, NOT_ATTRIBUTABLE, UNKNOWN).contains(grade)) continue;
            total++;
            byGrade.merge(grade, 1L, Long::sum);
            if (UNKNOWN.equals(grade)) unknownByReason.merge(String.valueOf(r.get("actorReason")), 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("selectedActors", selected.size());
        out.put("notAttributedInScope", total);
        out.put("byGrade", byGrade);
        out.put("unknownByReason", unknownByReason);
        return out;
    }

    private static Map<String, Object> summary(List<Map<String, Object>> rows) {
        Map<String, Long> byType = new TreeMap<>(Map.of("added", 0L, "modified", 0L, "removed", 0L));
        Map<String, Long> byGrade = new TreeMap<>(), byTime = new TreeMap<>();
        Set<String> once = new HashSet<>();
        for (var r : rows) {
            byType.merge((String) r.get("changeType"), 1L, Long::sum);
            byGrade.merge((String) r.get("grade"), 1L, Long::sum);
            byTime.merge((String) r.get("timeStatus"), 1L, Long::sum);
            once.add(r.get("ruleKey") + "\u0000" + r.get("observedAt") + "\u0000" + r.get("changeType"));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rows", (long) rows.size());
        out.put("rowsCountOnce", (long) once.size());
        out.put("byChangeType", byType);
        out.put("byGrade", byGrade);
        out.put("byTimeStatus", byTime);
        return out;
    }

    private static Map<String, Object> range(Request request) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("start", request.start().toString());
        out.put("startLocal", local(request.start(), request.zone()));
        out.put("end", request.end().toString());
        out.put("endLocal", local(request.end(), request.zone()));
        out.put("zone", request.zone().getId());
        out.put("halfOpen", true);
        return out;
    }

    private static Map<String, Object> selection(Request request) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", request.policies());
        out.put("actors", request.actors());
        out.put("filters", request.filters());
        return out;
    }

    /**
     * Section 11: per policy the evidence of what history can and cannot show. Slice 2 part 1 adds the capture ledger (section
     * 10.1): each policy's range is COMPLETE, INCOMPLETE (with closed reasons) or NOT_PROVEN (before the ledger), the top-level word
     * is the weakest policy's, and "No changes (complete)" is stated only for a COMPLETE range whose snapshots are rule-complete.
     */
    private Map<String, Object> coveragePanel(Request request, Map<String, PolicyChangeRepository.Coverage> coverage,
            Map<String, PolicyChangeRepository.LedgerRead> ledgers, Map<String, Map<String, Object>> policyFacts, Map<String, Long> flagged,
            int chainsUsed, boolean empty, boolean nothingInScope) {
        List<Map<String, Object>> policies = new ArrayList<>();
        List<String> words = new ArrayList<>();
        boolean snapshotsRuleComplete = true;
        for (String policyId : request.policies()) {
            var facts = coverage.get(policyId);
            Map<String, Object> metadata = policyFacts.getOrDefault(policyId, Map.of());
            String vendor = PolicyChangeInvestigation.vendor(metadata.get("vendor"));
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("policyId", policyId);
            p.put("policyName", text(metadata.get("name")));
            p.put("vendor", vendor);
            if (facts == null || vendor == null) {
                p.put("status", "UNSUPPORTED");
                p.put("completeness", "UNSUPPORTED");
                words.add("UNSUPPORTED");
                policies.add(p);
                continue;
            }
            p.put("status", "READ");
            p.put("historyStart", facts.historyStart());
            p.put("historyStartLocal", local(instant(facts.historyStart()), request.zone()));
            p.put("beforeHistoryStart", "NOT_RECORDED");
            p.put("lastSnapshotAt", facts.snapshotAt());
            p.put("lastSnapshotAtLocal", local(instant(facts.snapshotAt()), request.zone()));
            p.put("snapshotRuleComplete", !facts.gapped());
            p.put("failureReasons", facts.failureReasons());
            // The ledger row of the stored snapshot's write says whether it was captured (PCI-Q4: only a real gap skips); a write
            // older than the ledger keeps the slice 1 rule (any failure blocked capture then).
            boolean notCaptured = facts.snapshotCaptureOutcome() != null ? SKIPPED_FAILURES.equals(facts.snapshotCaptureOutcome())
                : !facts.failureReasons().isEmpty();
            p.put("historyCapture", notCaptured ? "HISTORY_NOT_CAPTURED" : "CAPTURING");
            p.put("historyNotCapturedSince", notCaptured ? facts.lastBatchAt() : null);
            p.put("incompleteRunsInRange", facts.incompleteRuns());
            p.put("collection", facts.incompleteRuns() > 0 ? "COLLECTION_INCOMPLETE" : "NO_INCOMPLETE_RUN_RECORDED");
            LedgerCoverage ledger = ledgerCoverage(ledgers.get(policyId), request.start(), request.end());
            p.put("completeness", ledger.completeness());
            p.put("completenessReasons", ledger.reasons());
            p.put("skipsAndAmbiguousKeys", ledger.skipsAndAmbiguousKeys() == null ? NOT_PROVEN : ledger.skipsAndAmbiguousKeys());
            words.add(ledger.completeness());
            snapshotsRuleComplete &= !facts.gapped();
            p.put("vendorLimits", CHECK_POINT.equals(vendor)
                ? List.of("CP_NAT_NO_TIME_OR_ACTOR", "CP_LAST_MODIFIER_NOT_AUTHORSHIP", "OBJECT_CONTENT_CHANGES_NOT_DETECTED")
                : List.of("PAN_ACTOR_UNKNOWN_UNTIL_CONFIG_LOG_FIX", "OBJECT_CONTENT_CHANGES_NOT_DETECTED"));
            policies.add(p);
        }
        Map<String, Object> budget = new LinkedHashMap<>();
        budget.put("maxSpanDays", MAX_SPAN_DAYS);
        budget.put("maxPolicies", MAX_POLICIES);
        budget.put("maxChains", MAX_CHAINS);
        budget.put("chainsEvaluated", chainsUsed);
        budget.put("fallbackHorizonHours", FALLBACK_HORIZON.toHours());
        Map<String, Object> out = new LinkedHashMap<>();
        String completeness = weakest(words);
        out.put("completeness", completeness);
        out.put("statement", statement(completeness, snapshotsRuleComplete, empty, nothingInScope));
        out.put("policies", policies);
        out.put("counts", flagged);
        out.put("budget", budget);
        return out;
    }

    // ------------------------------------------------------------------ CSV (security_admin, raw; section 8)

    static final String CSV_HEADER = "Revision,Policy id,Policy,Vendor,Rule key,Rule id,Rule name,Change type,Initial capture,Grade,Actor,"
        + "Actor reason,Ambiguous count,Changed at (UTC),Changed at (zone),Time basis,Time status,Window after,Window not after,Observed at,"
        + "Lower bound,Context status,Changed fields,Cells\r\n";

    public void csv(Result result, OutputStream output) throws IOException {
        var writer = new BufferedWriter(new OutputStreamWriter(output, StandardCharsets.UTF_8));
        writer.write(CSV_HEADER);
        for (Map<String, Object> r : result.rows()) {
            @SuppressWarnings("unchecked") Map<String, Object> window = (Map<String, Object>) r.get("eventWindow");
            List<Object> cells = Arrays.asList(r.get("revisionId"), r.get("policyId"), r.get("policyName"), r.get("vendor"), r.get("ruleKey"),
                r.get("ruleId"), r.get("ruleName"), r.get("changeType"), r.get("initialCapture"), r.get("grade"), r.get("actor"), r.get("actorReason"),
                r.get("ambiguousCount"), r.get("changedAt"), r.get("changedAtLocal"), r.get("timeBasis"), r.get("timeStatus"), window.get("after"),
                window.get("notAfter"), r.get("observedAt"), r.get("lowerBoundBasis"), r.get("contextStatus"),
                String.join(" ", ((List<?>) r.get("changedFields")).stream().map(String::valueOf).toList()), mapper.writeValueAsString(r.get("cells")));
            writer.write(String.join(",", cells.stream().map(PolicyChangesService::csvCell).toList()));
            writer.write("\r\n");
        }
        writer.flush();
    }

    // ------------------------------------------------------------------ helpers

    List<Map<String, Object>> changes(String json) {
        try { return json == null ? List.of() : mapper.readValue(json, new TypeReference<List<Map<String, Object>>>() {}); }
        catch (IOException invalid) { throw new IllegalStateException("Stored policy history is invalid"); }
    }

    private Map<String, Object> json(String json) {
        try { return json == null ? Map.of() : mapper.readValue(json, new TypeReference<Map<String, Object>>() {}); }
        catch (IOException invalid) { throw new IllegalStateException("Stored policy document is invalid"); }
    }

    private static List<Map<String, Object>> targets(Object value) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!(value instanceof List<?> list)) return out;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> t)) continue;
            Map<String, Object> target = new LinkedHashMap<>();
            target.put("deviceId", text(t.get("deviceId")));
            target.put("label", text(t.get("name")));
            target.put("enrolled", "UNKNOWN");
            out.add(target);
        }
        return out;
    }

    private static Instant instant(String text) { return text == null ? null : Instant.parse(text); }
    private static String str(Instant instant) { return instant == null ? null : instant.toString(); }
    private static String text(Object value) { return value == null ? null : String.valueOf(value); }
}
