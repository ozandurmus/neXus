package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PortExpression;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Policy Insights cleanup workflows, delivery step 5 (POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 12.4 Flow 10,
 * Q32 FROZEN): the pre-change what-if check of one planned rule. Pure and read-only: the stored snapshot plus one candidate rule at
 * a chosen position is built in memory, analysed by the same engines the Insights screen runs, and compared with the stored
 * analysis of the unchanged snapshot. Nothing is stored, nothing is cached under the stored snapshot's id, no device is contacted and
 * no command is produced (Flow 10 has no write stage).
 *
 * <p>Four checks, each with its own closed state, never merged into one verdict:
 * <ol>
 * <li><b>zoneMatrix</b>: the candidate's verdict against the latest published Zone Matrix version
 * ({@link ZoneCheck}); {@code NOT_EVALUABLE}, {@code UNKNOWN}, {@code NO_PUBLISHED_VERSION} and {@code NOT_APPLICABLE} (a deny rule) are
 * never read as compliant.</li>
 * <li><b>reachability</b>: whether rules before the position already cover the candidate (I1 / I3 same action), conflict with it (I2, I3
 * other action) or overlap it in part (I4); a candidate the engines could not read is {@code NOT_EVALUABLE} with their closed reason.</li>
 * <li><b>mergeAlternative</b>: an I5 pair that includes the candidate (an adjacent rule that differs in exactly one cell). Adjacent rules
 * only: a rule elsewhere in the section is not searched (stated in the limits).</li>
 * <li><b>downstream</b> and <b>breadth</b>: the I1 to I4 findings of later rules that exist only with the candidate (newly shadowed), the
 * candidate's permissiveness verdict and the closed high-risk service table of Q30 (tcp/21, 23, 80, 8080, 389 and nothing else; "Any"
 * service is a separate breadth reason, not a port entry).</li>
 * </ol>
 *
 * <p>Operator input is warned about, never refused on policy grounds (PO 2026-11-18): an any/any/any accept builds and is assessed. Only
 * a malformed request (unknown key, wrong shape, an anchor that names no rule) is refused, with a closed code and no input echoed. An
 * entry that is neither a stored object nor a readable literal becomes an unresolved object, so the engines answer
 * {@code NOT_EVALUABLE} for it instead of a guess. The candidate takes install-on, layer, logging and profile settings from the
 * neighbouring rule (stated in the limits); its time is "any". The answer carries ids, closed words, counts and rule labels only; the
 * candidate's own values are never echoed, and {@link #mask} rebuilds the whole body from closed words for the aiview role.
 */
final class PolicyWhatIf {
    private PolicyWhatIf() {}

    static final int MAX_ENTRIES = 50, MAX_LISTED = 20, MAX_TEXT = 200;
    /** The closed high-risk service table (Q30): exactly these five, nothing else. */
    static final Map<String, String> RISKY_SERVICES = Collections.unmodifiableMap(new LinkedHashMap<>(Map.of(
        "tcp/21", "FTP", "tcp/23", "Telnet", "tcp/80", "HTTP", "tcp/8080", "HTTP", "tcp/389", "LDAP")));
    private static final List<Integer> RISKY_PORTS = List.of(21, 23, 80, 8080, 389);
    static final Set<String> KEYS = Set.of("placement", "anchorRule", "action", "source", "destination", "service", "application",
        "fromZones", "toZones", "days", "format");
    static final Set<String> PLACEMENTS = Set.of("TOP", "BOTTOM", "ABOVE", "BELOW");
    static final Set<String> SECTION_STATES = Set.of("COVERED_SAME_ACTION", "CONFLICT", "COVERED_BY_SEVERAL_RULES", "PARTIAL_OVERLAP", "NOT_COVERED", "NOT_EVALUABLE");
    static final Set<String> HEADLINES = Set.of("SEGMENTATION_VIOLATION", "ALREADY_COVERED", "CONFLICTS_WITH_EARLIER_RULE",
        "MERGE_ALTERNATIVE_AVAILABLE", "SHADOWS_LATER_RULES", "NOT_EVALUABLE", "NO_FINDING");
    static final Set<String> NOTES = Set.of("ANY_SOURCE", "ANY_DESTINATION", "ANY_SERVICE", "ANY_ANY_ANY_ACCEPT", "EMPTY_CELL_READ_AS_ANY",
        "LITERAL_NOT_UNDERSTOOD", "OBJECT_NOT_FOUND", "NAME_AMBIGUOUS", "INSTALL_ON_FROM_NEIGHBOUR", "SETTINGS_FROM_NEIGHBOUR",
        "SNAPSHOT_INCOMPLETE", "APPLICATION_ENTRY_IGNORED_ON_THIS_VENDOR", "ZONES_IGNORED_ON_THIS_VENDOR");
    static final List<String> LIMITS = List.of(
        "Stored management policy intent only: gateway installation state is not verified (INSTALL_STATE_NOT_VERIFIED).",
        "The candidate takes install-on, layer, logging and profile settings from the neighbouring rule and has no time restriction.",
        "A merge alternative is searched among the adjacent rules of the position only; a rule elsewhere in the section is not searched.",
        "An earlier rule that overlaps the candidate in part but has another action is not listed (the engines count it, they do not report it).",
        "Nothing here writes, queues or approves a change; the check changes no policy and contacts no device.");

    /** A malformed request: closed code, fixed sentence, never the input. */
    static final class Invalid extends RuntimeException {
        private final String code;
        Invalid(String code, String message) { super(message); this.code = code; }
        String code() { return code; }
    }

    record Request(String placement, String anchor, String action, List<String> source, List<String> destination, List<String> service,
            List<String> application, List<String> fromZones, List<String> toZones) {}

    /** The engines' answer for one snapshot: the insight report and the hygiene result it was built from. */
    record Analysis(PolicyInsights.Report report, PolicyHygiene.Result hygiene) {}
    interface Analyzer { Analysis run(PolicySnapshot snapshot, boolean hypothetical); }
    /** The Zone Matrix check of the candidate in the hypothetical snapshot; the answer uses the closed keys of {@link #maskZone}. */
    interface ZoneCheck { Map<String, Object> check(PolicySnapshot hypothetical, String candidateRuleId, boolean masked); }

    /** Parses the body; the {@code days} and {@code format} keys belong to the caller. */
    static Request parse(Map<String, Object> body) {
        Map<String, Object> in = body == null ? Map.of() : body;
        if (!KEYS.containsAll(in.keySet())) throw new Invalid("WHAT_IF_REQUEST_INVALID", "The request carries a field the check does not take.");
        String placement = text(in.get("placement"), "TOP");
        if (!PLACEMENTS.contains(placement)) throw new Invalid("WHAT_IF_REQUEST_INVALID", "The placement is not one of TOP, BOTTOM, ABOVE, BELOW.");
        String anchor = in.get("anchorRule") == null ? null : text(in.get("anchorRule"), null);
        if ((placement.equals("ABOVE") || placement.equals("BELOW")) && anchor == null)
            throw new Invalid("WHAT_IF_REQUEST_INVALID", "ABOVE and BELOW name the rule they are relative to.");
        String action = text(in.get("action"), "accept");
        if (!action.equals("accept") && !action.equals("drop")) throw new Invalid("WHAT_IF_REQUEST_INVALID", "The action is accept or drop.");
        return new Request(placement, anchor, action, list(in.get("source")), list(in.get("destination")), list(in.get("service")),
            list(in.get("application")), list(in.get("fromZones")), list(in.get("toZones")));
    }

    private static String text(Object raw, String fallback) {
        if (raw == null) return fallback;
        if (!(raw instanceof String s) || s.isBlank() || s.length() > MAX_TEXT || s.chars().anyMatch(Character::isISOControl))
            throw new Invalid("WHAT_IF_REQUEST_INVALID", "A value is empty, too long or carries a control character.");
        return s.strip();
    }

    private static List<String> list(Object raw) {
        if (raw == null) return List.of();
        if (!(raw instanceof List<?> l) || l.size() > MAX_ENTRIES) throw new Invalid("WHAT_IF_REQUEST_INVALID", "A cell is a list of at most " + MAX_ENTRIES + " entries.");
        List<String> out = new ArrayList<>();
        for (Object o : l) out.add(text(o, null));
        return List.copyOf(out);
    }

    // ---------------------------------------------------------------------------------------------- the hypothetical snapshot

    private static final class Tally {
        int objects, literals, any, unresolved;
        final Set<String> notes = new LinkedHashSet<>();
    }

    record Hypothetical(PolicySnapshot snapshot, String ruleId, Section section, int index, int number, Map<String, Integer> cellCounts,
            Tally tally, Cell serviceCell, List<String> notes) {}

    static String candidateId() { return PolicySnapshot.ref("what-if", "candidate"); }
    private static String anyId() { return PolicySnapshot.ref("what-if", "any"); }

    static Hypothetical build(PolicySnapshot base, Request req) {
        String vendor = base.metadata().vendor();
        Section target = null; int index = 0; Rule template = null;
        List<Section> security = new ArrayList<>();
        for (Section s : base.sections()) if (!PolicySnapshot.outsideSecurityEvaluation(base.metadata(), s)) security.add(s);
        if (security.isEmpty()) throw new Invalid("WHAT_IF_NO_SECURITY_RULEBASE", "The stored package has no security rulebase to place a rule in.");
        if (req.placement().equals("ABOVE") || req.placement().equals("BELOW")) {
            // An exact rule id wins; otherwise the rule number, which must name exactly one rule.
            int hits = 0;
            for (Section s : security) for (int i = 0; i < s.rules().size(); i++) if (s.rules().get(i).id().equals(req.anchor())) {
                target = s; index = i; template = s.rules().get(i); hits = 1;
            }
            if (hits == 0) for (Section s : security) for (int i = 0; i < s.rules().size(); i++) if (String.valueOf(s.rules().get(i).number()).equals(req.anchor())) {
                target = s; index = i; template = s.rules().get(i); hits++;
            }
            if (hits == 0) throw new Invalid("WHAT_IF_ANCHOR_NOT_FOUND", "No rule of the package has that id or number.");
            if (hits > 1) throw new Invalid("WHAT_IF_ANCHOR_AMBIGUOUS", "More than one rule has that number; use the rule id.");
            if (req.placement().equals("BELOW")) index++;
        }
        if (target == null) {
            List<Section> main = security.stream().filter(s -> s.parentRuleId() == null).toList();
            if (main.isEmpty()) throw new Invalid("WHAT_IF_NO_SECURITY_RULEBASE", "The stored package has no security rulebase to place a rule in.");
            if (req.placement().equals("BOTTOM")) {
                target = main.get(main.size() - 1); index = target.rules().size();
                template = target.rules().isEmpty() ? null : target.rules().get(target.rules().size() - 1);
            } else {
                target = main.get(0); index = 0;
                template = target.rules().isEmpty() ? null : target.rules().get(0);
            }
        }
        Map<String, PolicyObject> objects = new HashMap<>(base.objects());
        PolicyObject any = new PolicyObject(anyId(), "ANY", "any", List.of(), List.of(), "RESOLVED");
        objects.put(any.id(), any);
        Map<String, List<String>> byName = new HashMap<>();
        for (PolicyObject o : base.objects().values()) if (o.name() != null) byName.computeIfAbsent(o.name(), k -> new ArrayList<>()).add(o.id());
        Tally t = new Tally();
        Cell source = cell("address", req.source(), objects, byName, t, "source");
        Cell destination = cell("address", req.destination(), objects, byName, t, "destination");
        Cell service = cell("service", req.service(), objects, byName, t, "service");
        Cell application;
        boolean pan = vendor.equals("PAN");
        if (pan) application = req.application().isEmpty() || req.application().stream().allMatch(e -> e.equalsIgnoreCase("any"))
            ? new Cell(List.of(anyId()), false) : cell("application", req.application(), objects, byName, t, "application");
        else {
            application = new Cell(List.of(), false);
            if (!req.application().isEmpty() && !req.application().stream().allMatch(e -> e.equalsIgnoreCase("any"))) t.notes.add("APPLICATION_ENTRY_IGNORED_ON_THIS_VENDOR");
        }
        if (req.source().isEmpty() || req.destination().isEmpty() || req.service().isEmpty()) t.notes.add("EMPTY_CELL_READ_AS_ANY");
        boolean anySource = isAny(source), anyDestination = isAny(destination), anyService = isAny(service);
        if (anySource) t.notes.add("ANY_SOURCE");
        if (anyDestination) t.notes.add("ANY_DESTINATION");
        if (anyService) t.notes.add("ANY_SERVICE");
        if (anySource && anyDestination && anyService && req.action().equals("accept")) t.notes.add("ANY_ANY_ANY_ACCEPT");
        if (!base.failures().isEmpty()) t.notes.add("SNAPSHOT_INCOMPLETE");

        Map<String, List<String>> extras = new TreeMap<>();
        if (template != null) {
            t.notes.add("INSTALL_ON_FROM_NEIGHBOUR");
            for (var e : template.extras().entrySet()) {
                String k = e.getKey();
                if (Set.of("layer-name", "install-on", "target-selectors", "target/negate", "rule-type", "log-setting").contains(k)
                        || vendor.equals("CP") && Set.of("from", "to").contains(k)
                        || k.startsWith("profile-setting/") || k.startsWith("track-")) extras.put(k, e.getValue());
            }
            t.notes.add("SETTINGS_FROM_NEIGHBOUR");
        }
        if (vendor.equals("CP")) {
            extras.put("time", List.of(anyId()));
            extras.putIfAbsent("install-on", List.of(anyId()));
        } else {
            extras.put("from", zones(req.fromZones()));
            extras.put("to", zones(req.toZones()));
            if (req.fromZones().isEmpty() || req.toZones().isEmpty()) t.notes.add("EMPTY_CELL_READ_AS_ANY");
        }
        List<Rule> rules = target.rules();
        int number = index > 0 ? rules.get(index - 1).number() + 1
            : index < rules.size() ? rules.get(index).number() : previousMax(base, target) + 1;
        Rule candidate = new Rule(candidateId(), candidateId(), number, "WHAT-IF-CANDIDATE", true, source, destination, service, application,
            vendor.equals("CP") ? (req.action().equals("accept") ? "Accept" : "Drop") : (req.action().equals("accept") ? "allow" : "deny"),
            template == null ? "Log" : template.log(), "", extras, null);
        List<Section> sections = new ArrayList<>();
        boolean after = false;
        for (Section s : base.sections()) {
            if (s == target) {
                List<Rule> out = new ArrayList<>(rules.subList(0, index));
                out.add(candidate);
                for (Rule r : rules.subList(index, rules.size())) out.add(shift(r));
                sections.add(new Section(s.id(), s.name(), s.source(), s.parentRuleId(), out));
                after = true;
            } else if (after) {
                sections.add(new Section(s.id(), s.name(), s.source(), s.parentRuleId(), s.rules().stream().map(PolicyWhatIf::shift).toList()));
            } else sections.add(s);
        }
        PolicySnapshot hypothetical = new PolicySnapshot(base.metadata(), sections, objects, base.failures());
        Map<String, Integer> counts = new LinkedHashMap<>();
        counts.put("source", req.source().size()); counts.put("destination", req.destination().size());
        counts.put("service", req.service().size()); counts.put("application", req.application().size());
        return new Hypothetical(hypothetical, candidate.id(), target, index, number, counts, t, service, List.copyOf(t.notes));
    }

    private static int previousMax(PolicySnapshot base, Section target) {
        int max = 0;
        for (Section s : base.sections()) {
            if (s == target) break;
            for (Rule r : s.rules()) max = Math.max(max, r.number());
        }
        return max;
    }

    private static Rule shift(Rule r) {
        return new Rule(r.id(), r.uuid(), r.number() + 1, r.name(), r.enabled(), r.source(), r.destination(), r.service(), r.application(),
            r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static List<String> zones(List<String> zones) {
        List<String> clean = zones.stream().filter(z -> !z.equalsIgnoreCase("any")).toList();
        return clean.isEmpty() ? List.of("any") : clean;
    }

    private static boolean isAny(Cell cell) {
        return cell.refs().contains(anyId()) && !cell.negated();
    }

    private static final Pattern SERVICE_LITERAL = Pattern.compile("(?i)(tcp|udp)/([0-9]{1,5})(?:-([0-9]{1,5}))?");

    private static Cell cell(String family, List<String> entries, Map<String, PolicyObject> objects, Map<String, List<String>> byName, Tally t, String slot) {
        if (entries.isEmpty() && !family.equals("application")) { t.any++; return new Cell(List.of(anyId()), false); }
        List<String> refs = new ArrayList<>();
        int n = 0;
        for (String entry : entries) {
            n++;
            if (entry.equalsIgnoreCase("any")) { t.any++; refs.add(anyId()); continue; }
            if (objects.containsKey(entry)) { t.objects++; refs.add(entry); continue; }
            PolicyObject literal = literal(family, entry, slot + n);
            if (literal != null) { t.literals++; objects.put(literal.id(), literal); refs.add(literal.id()); continue; }
            List<String> named = byName.getOrDefault(entry, List.of());
            if (named.size() == 1) { t.objects++; refs.add(named.get(0)); continue; }
            t.unresolved++;
            t.notes.add(named.isEmpty() ? (looksLikeLiteral(family, entry) ? "LITERAL_NOT_UNDERSTOOD" : "OBJECT_NOT_FOUND") : "NAME_AMBIGUOUS");
            PolicyObject missing = new PolicyObject(PolicySnapshot.ref("what-if", slot, Integer.toString(n)), "UNRESOLVED", "unresolved", List.of(), List.of(), "UNRESOLVED");
            objects.put(missing.id(), missing); refs.add(missing.id());
        }
        return new Cell(refs.isEmpty() ? List.of(anyId()) : List.copyOf(refs), false);
    }

    private static boolean looksLikeLiteral(String family, String entry) {
        return family.equals("address") ? entry.matches("[0-9./-]+") : family.equals("service") && entry.matches("(?i)(tcp|udp)/.*");
    }

    private static PolicyObject literal(String family, String entry, String slot) {
        String id = PolicySnapshot.ref("what-if", "literal", slot);
        if (family.equals("address")) {
            try { PolicyRuleQuery.interval(entry); } catch (IllegalArgumentException invalid) { return null; }
            return new PolicyObject(id, "LITERAL", "network", List.of(), List.of(entry), "RESOLVED");
        }
        if (family.equals("service")) {
            var m = SERVICE_LITERAL.matcher(entry);
            if (!m.matches()) return null;
            int a = Integer.parseInt(m.group(2)), b = m.group(3) == null ? a : Integer.parseInt(m.group(3));
            if (a > b || b > 65535) return null;
            String proto = m.group(1).toLowerCase(Locale.ROOT);
            return new PolicyObject(id, "LITERAL", "service-" + proto, List.of(), List.of("protocol/" + proto + "/port: " + (a == b ? a : a + "-" + b)), "RESOLVED");
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------------- assessment

    /** The unmasked body of one check; {@code masked} only tells the zone check which zone names to return. */
    static Map<String, Object> assess(PolicySnapshot base, Request req, Analyzer analyzer, ZoneCheck zone, boolean masked) {
        Map<String, Object> out = new LinkedHashMap<>();
        String vendor = base.metadata().vendor();
        out.put("vendor", vendor);
        if (!PolicyInsights.VENDORS.contains(vendor)) { out.put("supported", false); return out; }
        Hypothetical h = build(base, req);
        Analysis before = analyzer.run(base, false), after = analyzer.run(h.snapshot(), true);
        Map<String, Rule> baseRules = new HashMap<>();
        for (Section s : base.sections()) for (Rule r : s.rules()) baseRules.put(r.id(), r);
        String cid = h.ruleId();
        Set<String> baseInsightIds = new HashSet<>();
        for (var i : before.report().insights()) baseInsightIds.add(i.id());

        out.put("supported", true);
        out.put("package", Map.of("name", String.valueOf(base.metadata().name())));
        out.put("collectedAt", base.metadata().collectedAt());
        out.put("complete", base.failures().isEmpty());
        Map<String, Object> candidate = new LinkedHashMap<>();
        candidate.put("action", req.action());
        candidate.put("placement", req.placement());
        candidate.put("sectionId", h.section().id());
        candidate.put("sectionName", h.section().name());
        candidate.put("position", h.number());
        candidate.put("ruleCountBefore", h.section().rules().size());
        candidate.put("cellCounts", h.cellCounts());
        candidate.put("resolution", Map.of("objects", h.tally().objects, "literals", h.tally().literals, "any", h.tally().any, "unresolved", h.tally().unresolved));
        candidate.put("notes", h.notes());
        out.put("candidate", candidate);

        Map<String, Object> checks = new LinkedHashMap<>();
        Map<String, Object> zoneResult = zone == null ? null : zone.check(h.snapshot(), cid, masked);
        if (zoneResult == null) {
            zoneResult = new LinkedHashMap<>();
            zoneResult.put("state", "NOT_EVALUABLE"); zoneResult.put("reason", "ZONE_MATRIX_UNAVAILABLE");
        }
        checks.put("zoneMatrix", zoneResult);
        Map<String, Object> reach = reachability(after, cid, baseRules);
        checks.put("reachability", reach);
        Map<String, Object> merge = mergeAlternative(after, cid, baseRules);
        checks.put("mergeAlternative", merge);
        Map<String, Object> down = downstream(after, cid, baseRules, baseInsightIds);
        checks.put("downstream", down);
        checks.put("breadth", breadth(after, cid, h));
        out.put("checks", checks);

        String zoneState = String.valueOf(zoneResult.get("state")), reachState = String.valueOf(reach.get("state"));
        List<String> notEvaluated = new ArrayList<>();
        if (Set.of("NOT_EVALUABLE", "UNKNOWN").contains(zoneState)) notEvaluated.add("zoneMatrix");
        if (reachState.equals("NOT_EVALUABLE")) notEvaluated.add("reachability");
        if ("NOT_EVALUABLE".equals(merge.get("state"))) notEvaluated.add("mergeAlternative");
        if ("NOT_EVALUABLE".equals(down.get("state"))) notEvaluated.add("downstream");
        String headline;
        if (zoneState.equals("VIOLATION")) headline = "SEGMENTATION_VIOLATION";
        else if (reachState.equals("COVERED_SAME_ACTION") || reachState.equals("COVERED_BY_SEVERAL_RULES")) headline = "ALREADY_COVERED";
        else if (reachState.equals("CONFLICT")) headline = "CONFLICTS_WITH_EARLIER_RULE";
        else if ("AVAILABLE".equals(merge.get("state"))) headline = "MERGE_ALTERNATIVE_AVAILABLE";
        else if (down.get("newlyAffected") instanceof Number n && n.intValue() > 0) headline = "SHADOWS_LATER_RULES";
        else if (!notEvaluated.isEmpty()) headline = "NOT_EVALUABLE";
        else headline = "NO_FINDING";
        out.put("headline", headline);
        out.put("notEvaluated", notEvaluated);
        out.put("limits", LIMITS);
        out.put("digest", digest(out));
        return out;
    }

    private static List<PolicyInsights.Insight> ownedBy(Analysis a, String cid, String role, Set<String> types) {
        return a.report().insights().stream().filter(i -> types.contains(i.type()))
            .filter(i -> i.rules().stream().anyMatch(r -> r.ruleId().equals(cid) && (role == null || role.equals(r.insightRole())))).toList();
    }

    private static Map<String, Object> ruleRow(String ruleId, Map<String, Rule> baseRules, String role) {
        Rule r = baseRules.get(ruleId);
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("ruleId", ruleId);
        row.put("number", r == null ? null : r.number());
        row.put("name", r == null ? "UNKNOWN" : r.name());
        row.put("role", role);
        return row;
    }

    private static Map<String, Object> reachability(Analysis a, String cid, Map<String, Rule> baseRules) {
        Map<String, Object> out = new LinkedHashMap<>();
        var found = ownedBy(a, cid, "subject", Set.of("I1", "I2", "I3", "I4"));
        PolicyInsights.Insight pick = null;
        for (String type : List.of("I1", "I2", "I3", "I4")) {
            for (var i : found) if (i.type().equals(type) && i.grade().equals(PolicyInsights.PROVEN)) { pick = i; break; }
            if (pick != null) break;
        }
        if (pick != null) {
            String cover = String.valueOf(pick.counter().get("coverAction"));
            String state = switch (pick.type()) {
                case "I1" -> "COVERED_SAME_ACTION";
                case "I2" -> "CONFLICT";
                case "I3" -> cover.equals(PolicyUnionCover.DIFFERENT) ? "CONFLICT"
                    : cover.equals(PolicyUnionCover.INLINE_LAYER) ? "NOT_EVALUABLE" : "COVERED_BY_SEVERAL_RULES";
                default -> "PARTIAL_OVERLAP";
            };
            if (state.equals("NOT_EVALUABLE")) out.put("reason", "COVERED_BY_INLINE_LAYER");
            out.put("state", state);
            out.put("insightType", pick.type());
            List<Map<String, Object>> rows = new ArrayList<>();
            int total = 0;
            for (var r : pick.rules()) {
                if (r.ruleId().equals(cid)) continue;
                total++;
                if (rows.size() < MAX_LISTED) rows.add(ruleRow(r.ruleId(), baseRules, r.insightRole()));
            }
            out.put("rules", rows);
            out.put("more", Math.max(0, total - rows.size()));
            return out;
        }
        var hygiene = a.hygiene().rules().get(cid);
        boolean unread = hygiene == null || "UNKNOWN".equals(hygiene.shadowStatus())
            || a.report().insights().stream().anyMatch(i -> List.of("I1", "I2", "I3", "I4").contains(i.type()) && i.grade().equals(PolicyInsights.NOT_EVALUABLE)
                && i.rules().stream().anyMatch(r -> r.ruleId().equals(cid) && "subject".equals(r.insightRole())));
        if (unread) {
            out.put("state", "NOT_EVALUABLE");
            String reason = hygiene == null ? null : hygiene.shadowReason();
            out.put("reason", reason != null && PolicyHygiene.REASONS.contains(reason) ? reason : "UNKNOWN");
        } else out.put("state", "NOT_COVERED");
        out.put("rules", List.of());
        out.put("more", 0);
        return out;
    }

    private static Map<String, Object> mergeAlternative(Analysis a, String cid, Map<String, Rule> baseRules) {
        Map<String, Object> out = new LinkedHashMap<>();
        var found = a.report().insights().stream().filter(i -> i.type().equals("I5")
            && !PolicyMerge.NARROW_ABOVE_WIDE.equals(i.counter().get("mergeResult"))
            && i.rules().stream().anyMatch(r -> r.ruleId().equals(cid))).toList();
        var proven = found.stream().filter(i -> i.grade().equals(PolicyInsights.PROVEN)).findFirst();
        if (proven.isPresent()) {
            var i = proven.get();
            out.put("state", "AVAILABLE");
            List<Map<String, Object>> rows = new ArrayList<>();
            for (var r : i.rules()) if (!r.ruleId().equals(cid)) rows.add(ruleRow(r.ruleId(), baseRules, r.insightRole()));
            out.put("rules", rows);
            out.put("differingCell", i.counter().get("differingCell"));
        } else if (!found.isEmpty()) {
            out.put("state", "NOT_EVALUABLE"); out.put("rules", List.of());
        } else { out.put("state", "NONE"); out.put("rules", List.of()); }
        return out;
    }

    private static Map<String, Object> downstream(Analysis a, String cid, Map<String, Rule> baseRules, Set<String> baseInsightIds) {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> rows = new ArrayList<>();
        int total = 0, notEvaluable = 0;
        for (var i : a.report().insights()) {
            if (!List.of("I1", "I2", "I3", "I4").contains(i.type())) continue;
            var subject = i.rules().stream().filter(r -> "subject".equals(r.insightRole())).findFirst();
            if (subject.isEmpty() || subject.get().ruleId().equals(cid)) continue;
            if (i.rules().stream().noneMatch(r -> r.ruleId().equals(cid))) continue;
            if (i.grade().equals(PolicyInsights.NOT_EVALUABLE)) { notEvaluable++; continue; }
            if (baseInsightIds.contains(i.id())) continue;
            total++;
            if (rows.size() < MAX_LISTED) {
                Map<String, Object> row = ruleRow(subject.get().ruleId(), baseRules, "subject");
                row.put("insightType", i.type());
                rows.add(row);
            }
        }
        out.put("state", notEvaluable > 0 && total == 0 ? "NOT_EVALUABLE" : "EVALUATED");
        out.put("newlyAffected", total);
        out.put("rules", rows);
        out.put("more", Math.max(0, total - rows.size()));
        out.put("notEvaluable", notEvaluable);
        out.put("evaluatedRules", a.report().counts().rules());
        return out;
    }

    private static Map<String, Object> breadth(Analysis a, String cid, Hypothetical h) {
        Map<String, Object> out = new LinkedHashMap<>();
        var assessment = a.hygiene().rules().get(cid);
        out.put("permissiveness", assessment == null ? null : assessment.permissiveness());
        Risk risk = risk(h.serviceCell(), h.snapshot().objects(), h.snapshot().metadata().vendor());
        List<Map<String, Object>> services = new ArrayList<>();
        for (int port : risk.ports) {
            String key = "tcp/" + port;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("service", key); row.put("label", RISKY_SERVICES.get(key));
            services.add(row);
        }
        out.put("highRiskServices", services);
        out.put("anyService", risk.any);
        out.put("unreadableServiceEntries", risk.unreadable);
        out.put("state", assessment == null || risk.unreadable > 0 ? "PARTLY_EVALUATED" : "EVALUATED");
        return out;
    }

    private static final class Risk { final SortedSet<Integer> ports = new TreeSet<>(); boolean any; int unreadable; int visited; }

    static Risk risk(Cell service, Map<String, PolicyObject> objects, String vendor) {
        Risk risk = new Risk();
        for (String ref : service.refs()) walk(ref, objects, vendor, risk, 0, new HashSet<>());
        return risk;
    }

    private static void walk(String id, Map<String, PolicyObject> objects, String vendor, Risk risk, int depth, Set<String> seen) {
        if (++risk.visited > 500 || depth > 6 || !seen.add(id)) { risk.unreadable++; return; }
        PolicyObject o = objects.get(id);
        if (o == null || !"RESOLVED".equals(o.status())) { risk.unreadable++; return; }
        if (o.type().equals("any")) { risk.any = true; return; }
        if (!o.members().isEmpty()) { for (String m : o.members()) walk(m, objects, vendor, risk, depth + 1, seen); return; }
        String protocol = null;
        List<String> tcpPorts = new ArrayList<>();
        for (String value : o.values()) {
            int split = value.indexOf(": ");
            if (split < 0) { risk.unreadable++; return; }
            String k = value.substring(0, split), v = value.substring(split + 2);
            if (k.equals("protocol")) protocol = v;
            else if (k.equals("protocol/tcp/port")) tcpPorts.add(v);
            else if (k.equals("port")) { if ("tcp".equals(protocol)) tcpPorts.add(v); }
        }
        if (protocol == null && tcpPorts.isEmpty() && o.values().isEmpty()) { risk.unreadable++; return; }
        // "protocol" may follow "port" in the stored order, so a port line read before it is read again here.
        if ("tcp".equals(protocol) && tcpPorts.isEmpty()) for (String value : o.values()) if (value.startsWith("port: ")) tcpPorts.add(value.substring(6));
        for (String expression : tcpPorts) for (String part : expression.split(",", -1)) {
            PortExpression.Range range;
            try { range = PortExpression.read(part, PortExpression.readsComparisons(vendor, "tcp")); }
            catch (NumberFormatException invalid) { range = null; }
            if (range == null) { risk.unreadable++; continue; }
            for (int port : RISKY_PORTS) if (port >= range.first() && port <= range.last()) risk.ports.add(port);
        }
    }

    private static final ObjectMapper CANONICAL = new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);

    /** SHA-256 over the canonical JSON of the body without its digest: a proof that this exact content was produced. */
    static String digest(Map<String, Object> body) {
        try {
            Map<String, Object> copy = new TreeMap<>(body);
            copy.remove("digest");
            byte[] json = CANONICAL.writeValueAsBytes(copy);
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(json));
        } catch (Exception e) { throw new IllegalStateException("digest", e); }
    }

    // ---------------------------------------------------------------------------------------------- projection (aiview)

    private static final Set<String> STATES = Set.of("COMPLIANT", "VIOLATION", "NOT_EVALUABLE", "UNKNOWN", "NOT_APPLICABLE", "NO_PUBLISHED_VERSION",
        "COVERED_SAME_ACTION", "CONFLICT", "COVERED_BY_SEVERAL_RULES", "PARTIAL_OVERLAP", "NOT_COVERED", "AVAILABLE", "NONE", "EVALUATED", "PARTLY_EVALUATED");
    private static final Set<String> NAME_KEYS = Set.of("name", "sectionName");

    /** Rebuilds the body from closed words, ids, counts and pseudonymised labels: a field this table does not name is dropped. */
    static Object mask(Object value, String key, TopologyNamePseudonymizer names) {
        if (value == null || value instanceof Boolean || value instanceof Number) return value;
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            boolean rule = map.containsKey("ruleId");
            map.forEach((k, v) -> {
                String field = String.valueOf(k);
                Object kept = field.equals("name") && v instanceof String s ? (s.equals("UNKNOWN") ? s : names.maskPolicyName(rule ? "rule" : "policy", s))
                    : field.equals("sectionName") && v instanceof String s ? names.maskPolicyName("section", s)
                    : mask(v, field, names);
                if (kept != null || v == null) out.put(field, kept);
            });
            return out;
        }
        if (value instanceof List<?> list) return list.stream().map(item -> mask(item, key, names)).toList();
        if (!(value instanceof String text)) return null;
        boolean ok = switch (key) {
            case "vendor" -> Set.of("CP", "PAN", "ASA", "FGT").contains(text);
            case "ruleId", "sectionId", "insightType" -> text.matches("[0-9A-Za-z:._-]{1,200}");
            case "state" -> STATES.contains(text);
            case "headline" -> HEADLINES.contains(text);
            case "action" -> Set.of("accept", "drop").contains(text);
            case "placement" -> PLACEMENTS.contains(text);
            case "role" -> Set.of("subject", "covering", "overlapping", "merged").contains(text);
            case "reason" -> PolicyHygiene.REASONS.contains(text) || text.matches("[A-Z_]{1,48}");
            case "notes", "notEvaluated" -> NOTES.contains(text) || Set.of("zoneMatrix", "reachability", "mergeAlternative", "downstream").contains(text);
            case "differingCell" -> PolicyMerge.CELLS.contains(text);
            case "severity", "highestSeverity" -> Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO").contains(text);
            case "level" -> Set.of("Low", "Medium", "High", "Unknown").contains(text);
            case "reasons" -> PolicyPrivacy.permissivenessReason(text);
            case "service" -> RISKY_SERVICES.containsKey(text);
            case "label" -> RISKY_SERVICES.containsValue(text);
            case "from", "to" -> text.matches("ZONE-[0-9]{1,4}|UNASSIGNED");
            case "contentSha256", "digest" -> text.matches("[0-9a-f]{64}");
            case "collectedAt" -> { try { java.time.Instant.parse(text); yield true; } catch (RuntimeException e) { yield false; } }
            case "limits" -> LIMITS.contains(text);
            default -> false;
        };
        return ok ? text : (key.equals("reason") ? "UNKNOWN" : null);
    }

    // ---------------------------------------------------------------------------------------------- the POL-01 what-if CSV

    static final String CSV_HEADER = "POL-01 what-if check,Field,Value\r\n";

    /** The proof as CSV: fixed rows of closed words, ids, counts and (masked, for aiview) labels; formulas are neutralised. */
    static byte[] csv(Map<String, Object> body, java.time.Instant generatedAt) {
        StringBuilder csv = new StringBuilder(CSV_HEADER);
        row(csv, "Report", "POL-01 what-if (pre-change check of a planned rule; read-only, nothing is written to any device)");
        row(csv, "Generated at (UTC)", generatedAt.toString());
        row(csv, "Package snapshot collected at (UTC)", body.get("collectedAt"));
        row(csv, "Snapshot complete", body.get("complete"));
        row(csv, "Headline", body.get("headline"));
        if (body.get("candidate") instanceof Map<?, ?> c) {
            for (String k : List.of("action", "placement", "sectionName", "position", "ruleCountBefore", "cellCounts", "resolution", "notes")) row(csv, "Candidate " + k, c.get(k));
        }
        if (body.get("checks") instanceof Map<?, ?> checks) {
            for (var e : checks.entrySet()) {
                if (!(e.getValue() instanceof Map<?, ?> check)) continue;
                for (var f : check.entrySet()) row(csv, e.getKey() + " / " + f.getKey(), f.getValue());
            }
        }
        row(csv, "Not evaluated", body.get("notEvaluated"));
        for (Object l : body.get("limits") instanceof List<?> limits ? limits : List.of()) row(csv, "Limit", l);
        row(csv, "Digest (SHA-256 of this assessment)", body.get("digest"));
        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void row(StringBuilder csv, String field, Object value) {
        csv.append(PolicyQueryService.csvCell("")).append(',').append(PolicyQueryService.csvCell(field)).append(',')
            .append(PolicyQueryService.csvCell(value instanceof Map<?, ?> || value instanceof List<?> ? flat(value) : value)).append("\r\n");
    }

    private static String flat(Object value) {
        if (value instanceof Map<?, ?> m) {
            StringJoiner j = new StringJoiner("; ");
            m.forEach((k, v) -> j.add(k + "=" + flat(v)));
            return j.toString();
        }
        if (value instanceof List<?> l) {
            StringJoiner j = new StringJoiner(" | ");
            for (Object o : l) j.add(flat(o));
            return j.toString();
        }
        return String.valueOf(value);
    }
}
