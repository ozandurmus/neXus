package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.*;
import java.util.function.BiFunction;
import java.util.regex.Pattern;

/**
 * The closed aiview projection of the Policy Change Investigation (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 8,
 * FROZEN -- PO APPROVED 2026-12-16). Every key of the response is registered here with its rule; an unregistered key is
 * withheld (dropped). It never falls through {@link PolicyPrivacy}'s default branch, which passes unknown booleans and numbers
 * and mints pseudonyms for unknown strings; closed words that do not match their vocabulary read UNKNOWN and never reach a
 * pseudonymizer.
 *
 * <p>Per the PO (PCI-Q2, 2026-12-16) administrator values pass unmasked; addresses are subnet-preserving masked, everything else
 * that names an object, rule, policy, container or device is a pseudonym, and the rule comment is withheld. One pseudonym per
 * object id per response: an id is a pseudonym of the id itself, a name a pseudonym of the name text.</p>
 */
public final class PolicyChangeInvestigationPrivacy {
    private PolicyChangeInvestigationPrivacy() {}

    public static final String WITHHELD = "Withheld in AIView";
    private static final Pattern UUID_LIKE = Pattern.compile("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}");
    private static final Pattern IPV4_LIKE = Pattern.compile("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?(?:-[0-9]{1,3}(?:\\.[0-9]{1,3}){3})?");
    private static final Pattern CODE_WORD = Pattern.compile("[A-Z][A-Z0-9_]{0,79}");
    private static final Pattern DATE_ONLY = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    /** Section 8: a protocol word, and a port entry, in the closed shapes of {@code PolicyPrivacy} (the port pattern is the one it uses for {@code values}). */
    private static final Pattern PROTOCOL_WORD = Pattern.compile("tcp|udp|icmp|icmp6|sctp|other|dce-rpc|rpc|ip|[0-9]{1,3}");
    private static final Pattern PORT_ENTRY = Pattern.compile("(?:port|source-port|icmp-type|icmp-code|protocol/(?:tcp|udp)/(?:port|source-port)): [0-9,<>*:/ -]+");
    /** An IPv4 address, prefix or range entry of a definition: the key is a closed word, the value digits, dots, a slash, a dash and spaces only. */
    private static final Pattern IPV4_ENTRY = Pattern.compile("(ipv4-address|ipv4-address-first|ipv4-address-last|subnet4|subnet-mask|ip-netmask|ip-range"
        + "|ip-address-first|ip-address-last|gateway-ipv4): ([0-9./ -]+)");
    private static final Pattern MASK_LENGTH = Pattern.compile("mask-length[46]: [0-9]{1,3}");
    /**
     * The closed object type words a definition may carry (section 10.3, from the collectors' mappers). The family decides the pseudonym namespace
     * of the object's name (section 8): address, service, application or one of the group namespaces; a known type of another family uses the
     * {@code name} namespace. A word outside the set is UNKNOWN: the name uses the {@code name} namespace and no definition is shown.
     */
    static final Set<String> ADDRESS_TYPES = Set.of("address", "host", "network", "address-range", "region", "external-list", "gateway", "any",
        "dynamic-object", "dns-domain", "updatable-object", "access-role", "security-zone");
    static final Set<String> GROUP_TYPES = Set.of("group", "address-group", "service-group", "application-group", "time-group", "dynamic-user-group",
        "profile-group");
    static final Set<String> SERVICE_TYPES = Set.of("service");
    static final Set<String> APPLICATION_TYPES = Set.of("application", "application-filter", "application-defaults");
    static final Set<String> OTHER_TYPES = Set.of("time", "schedule", "action", "track");
    public static final Set<String> OBJECT_TYPES;
    static {
        Set<String> all = new HashSet<>();
        all.addAll(ADDRESS_TYPES); all.addAll(GROUP_TYPES); all.addAll(SERVICE_TYPES); all.addAll(APPLICATION_TYPES); all.addAll(OTHER_TYPES);
        OBJECT_TYPES = Collections.unmodifiableSet(all);
    }
    private static final Set<String> SCHEDULE_TYPES = Set.of("time", "time-group", "schedule");
    private static final Set<String> SCHEDULE_REFERENCE_WORDS = Set.of("always", "any", "Any", "ANY", PolicyChangeInvestigation.UNRESOLVED_OBJECT);
    /** The pseudonym namespace of an object name of this type (section 8); {@code name} when the type is unknown or of no typed family. */
    static String namespace(String type) {
        if (type == null) return "name";
        if (ADDRESS_TYPES.contains(type)) return "address";
        if (GROUP_TYPES.contains(type)) return Set.of("group", "address-group", "service-group", "application-group", "time-group").contains(type) ? type : "group";
        if (SERVICE_TYPES.contains(type)) return "service";
        if (APPLICATION_TYPES.contains(type)) return "application";
        return "name";
    }

    /** A key rule: the raw value and its enclosing object (for a sibling id or the cell name) give the projected value. */
    private interface Rule extends BiFunction<Object, Map<?, ?>, Object> {}

    /** Projects the whole response body for aiview. */
    public static Map<String, Object> mask(Map<String, Object> body, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        Projector projector = new Projector(names, ips);
        projector.learnTypes(body);
        return projector.object(body, projector.top());
    }

    /** The top-level keys this projector knows (for the "unregistered key withheld" test and the s1c payload documentation). */
    public static Set<String> topLevelKeys() { return new Projector(null, null).top().keySet(); }

    /** The row keys this projector knows. */
    public static Set<String> rowKeys() { return new Projector(null, null).row().keySet(); }

    private static final class Projector {
        private final TopologyNamePseudonymizer names;
        private final SubnetPreservingIpMasker ips;
        /** One pseudonym per object id per response: the first name an id was masked under is the one every later occurrence of it gets. */
        private final Map<String, String> pseudonymById = new HashMap<>();
        /** The closed type a stored definition gave an object id anywhere in the response: its name is masked in that namespace at every occurrence. */
        private final Map<String, String> typeById = new HashMap<>();

        /** Reads every reference of the raw body once, before anything is projected, so the first occurrence of an id does not decide its namespace. */
        void learnTypes(Object node) {
            if (node instanceof Map<?, ?> map) {
                if (map.get("id") instanceof String id && map.get("definition") instanceof Map<?, ?> d
                        && d.get("type") instanceof String type && OBJECT_TYPES.contains(type)) typeById.putIfAbsent(id, type);
                for (Object child : map.values()) learnTypes(child);
            } else if (node instanceof List<?> list) {
                for (Object child : list) learnTypes(child);
            }
        }
        Projector(TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) { this.names = names; this.ips = ips; }

        // ---------------------------------------------------------------- object tables

        Map<String, Rule> top() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("contract", closed(Set.of("POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16")));
            t.put("projection", closed(Set.of("MASKED", "RAW")));
            t.put("range", nested(this::range));
            t.put("selection", nested(this::selection));
            t.put("summary", nested(this::summary));
            t.put("rows", list(nested(this::row)));
            t.put("rowsNotListed", number());
            t.put("actorPicker", nested(this::picker));
            t.put("coverageLine", nested(this::coverageLine));
            t.put("coverage", nested(this::coverage));
            t.put("hypotheses", nested(this::hypotheses));
            t.put("installationAsOf", instant());
            return t;
        }

        /**
         * Slice 3 (section 12): enums, numbers, opaque revision and policy ids and instants only. The fixed label is product text.
         * No rule, object or policy name is in this key (the screen reads names from the already masked rows).
         */
        Map<String, Rule> hypotheses() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("status", closed(PolicyChangeInvestigationHypotheses.STATUSES));
            t.put("label", (v, m) -> PolicyChangeInvestigationHypotheses.LABEL.equals(v) ? v : null);
            t.put("items", list(nested(this::hypothesis)));
            t.put("counts", counts(Set.of("candidateRows", "hypotheses", "notEvaluable", "rowsNotEvaluated")));
            return t;
        }

        Map<String, Rule> hypothesis() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("kind", closed(PolicyChangeInvestigationHypotheses.KINDS));
            t.put("confidence", closed(PolicyChangeInvestigationHypotheses.CONFIDENCES));
            t.put("policyId", opaque());
            t.put("batchObservedAt", instant());
            t.put("fromRevisionIds", list((v, m) -> v instanceof String s && s.matches("[0-9]{1,19}") ? s : null));
            t.put("toRevisionIds", list((v, m) -> v instanceof String s && s.matches("[0-9]{1,19}") ? s : null));
            t.put("cells", list(nested(this::hypothesisCell)));
            t.put("competingHypotheses", number());
            t.put("nameDerivedIdentity", bool());
            t.put("reason", closed(PolicyChangeInvestigationHypotheses.REASONS));
            return t;
        }

        Map<String, Rule> hypothesisCell() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("cell", closed(new HashSet<>(PolicyChangeInvestigationHypotheses.REF_CELLS)));
            t.put("state", closed(PolicyChangeInvestigationHypotheses.CELL_STATES));
            return t;
        }

        Map<String, Rule> range() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("start", instant()); t.put("startLocal", offsetTime()); t.put("end", instant()); t.put("endLocal", offsetTime());
            t.put("zone", (v, m) -> v instanceof String z && ZoneId.getAvailableZoneIds().contains(z) ? z : "UNKNOWN");
            t.put("halfOpen", bool());
            return t;
        }

        Map<String, Rule> selection() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("policies", list(opaque()));
            t.put("actors", list(actor()));
            t.put("filters", nested(this::filters));
            return t;
        }

        Map<String, Rule> filters() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("vendor", closed(PolicyChangeInvestigation.VENDORS));
            t.put("changeType", closed(PolicyChangeInvestigation.CHANGE_TYPES));
            t.put("grade", closed(new HashSet<>(PolicyChangeInvestigation.GRADES)));
            t.put("field", closed(PolicyChangesService.FIELDS));
            t.put("timeStatus", closed(new HashSet<>(PolicyChangeInvestigation.TIME_STATUSES)));
            t.put("includeInitial", bool());
            return t;
        }

        Map<String, Rule> summary() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("rows", number()); t.put("rowsCountOnce", number());
            t.put("byChangeType", counts(PolicyChangeInvestigation.CHANGE_TYPES));
            t.put("byGrade", counts(new HashSet<>(PolicyChangeInvestigation.GRADES)));
            t.put("byTimeStatus", counts(new HashSet<>(PolicyChangeInvestigation.TIME_STATUSES)));
            return t;
        }

        Map<String, Rule> picker() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("values", list(actor()));
            t.put("more", number());
            return t;
        }

        Map<String, Rule> coverageLine() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("selectedActors", number()); t.put("notAttributedInScope", number());
            t.put("byGrade", counts(new HashSet<>(PolicyChangeInvestigation.GRADES)));
            t.put("unknownByReason", counts(PolicyChangesService.ACTOR_REASONS));
            return t;
        }

        Map<String, Rule> coverage() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("completeness", closed(Set.of(PolicyChangeInvestigation.COMPLETE, PolicyChangeInvestigation.INCOMPLETE,
                PolicyChangeInvestigation.NOT_PROVEN)));
            t.put("statement", closed(PolicyChangeInvestigation.STATEMENTS));
            t.put("policies", list(nested(this::policyCoverage)));
            t.put("counts", counts(Set.of("initialCapturesHidden", "candidatesNotRead", "nameFallbackRows", "indirectDiffs",
                "budgetLimitedRows", "sharedRuleDuplicates", "objectCapReachedRows", "objectsNotStored")));
            t.put("budget", nested(this::budget));
            return t;
        }

        Map<String, Rule> budget() {
            Map<String, Rule> t = new LinkedHashMap<>();
            for (String k : List.of("maxSpanDays", "maxPolicies", "maxChains", "chainsEvaluated", "fallbackHorizonHours")) t.put(k, number());
            return t;
        }

        Map<String, Rule> policyCoverage() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("policyId", opaque());
            t.put("policyName", policyName());
            t.put("vendor", closed(PolicyChangeInvestigation.VENDORS));
            t.put("status", closed(Set.of("READ", "UNSUPPORTED")));
            t.put("historyStart", instant()); t.put("historyStartLocal", offsetTime());
            t.put("beforeHistoryStart", closed(Set.of("NOT_RECORDED")));
            t.put("lastSnapshotAt", instant()); t.put("lastSnapshotAtLocal", offsetTime());
            t.put("snapshotRuleComplete", bool());
            t.put("failureReasons", list((v, m) -> v instanceof String s && CODE_WORD.matcher(s).matches() ? s : "UNKNOWN"));
            t.put("historyCapture", closed(Set.of("CAPTURING", "HISTORY_NOT_CAPTURED")));
            t.put("historyNotCapturedSince", instant());
            t.put("incompleteRunsInRange", number());
            t.put("collection", closed(Set.of("COLLECTION_INCOMPLETE", "NO_INCOMPLETE_RUN_RECORDED")));
            // Slice 2 part 1 (section 10.1): the capture ledger's facts for the range, or NOT_PROVEN before the ledger.
            t.put("completeness", closed(PolicyChangeInvestigation.COMPLETENESS));
            t.put("completenessReasons", list(closed(PolicyChangeInvestigation.COMPLETENESS_REASONS)));
            Rule ledgerFacts = nested(this::ledgerFacts);
            Rule notProven = closed(Set.of(PolicyChangeInvestigation.NOT_PROVEN));
            t.put("skipsAndAmbiguousKeys", (v, m) -> v instanceof Map<?, ?> ? ledgerFacts.apply(v, m) : notProven.apply(v, m));
            t.put("vendorLimits", list(closed(Set.of("CP_NAT_NO_TIME_OR_ACTOR", "CP_LAST_MODIFIER_NOT_AUTHORSHIP",
                "OBJECT_CONTENT_CHANGES_NOT_DETECTED", "PAN_ACTOR_UNKNOWN_UNTIL_CONFIG_LOG_FIX"))));
            return t;
        }

        /** The capture ledger facts of one policy's range: counts, closed reason codes and opaque uuid rule keys. */
        Map<String, Rule> ledgerFacts() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("coveredFrom", instant());
            for (String k : List.of("captures", "skippedCaptures", "capturesWithAmbiguousKeys", "ambiguousKeysMax", "ambiguousUuidKeysMore"))
                t.put(k, number());
            t.put("skipReasons", codeCounts());
            t.put("ambiguousUuidKeys", list(ruleKey()));
            t.put("ledgerReadLimited", bool());
            return t;
        }

        /** A rule key: a {@code uuid:} key is an opaque id and passes; any other key names a rule and becomes a pseudonym. */
        Rule ruleKey() {
            return (v, m) -> v instanceof String s ? (s.matches("uuid:[0-9A-Za-z-]{1,64}") ? s : names.maskPolicyName("rule-key", s)) : null;
        }

        Map<String, Rule> row() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("revisionId", (v, m) -> v instanceof String s && s.matches("[0-9]{1,19}") ? s : null);
            t.put("policyId", opaque()); t.put("sourceId", opaque()); t.put("containerId", opaque()); t.put("ruleId", opaque());
            // Opaque: the recorded section reference (V405), passed unchanged in both projections.
            t.put("layerId", opaque());
            t.put("parentRuleId", opaque());
            t.put("policyName", policyName());
            t.put("sourceName", (v, m) -> v instanceof String s ? names.maskDeviceName(s, null, m.get("sourceId") instanceof String id ? id : null) : null);
            t.put("containerName", (v, m) -> v instanceof String s ? names.maskDomainName(s) : null);
            t.put("vendor", closed(PolicyChangeInvestigation.VENDORS));
            t.put("targets", list(nested(this::target)));
            t.put("ruleKey", ruleKey());
            t.put("identityFallback", bool());
            t.put("ruleName", (v, m) -> v instanceof String s ? (s.isEmpty() || "UNKNOWN".equals(s) ? s : names.maskPolicyName("rule", s)) : null);
            t.put("position", number());
            t.put("positionBasis", closed(Set.of("RECORDED_AT_REVISION", "FROM_REPLAY", "UNKNOWN")));
            t.put("moved", closed(Set.of("SECTION_CHANGED", "ORDER_CHANGED", "NONE", "UNKNOWN")));
            t.put("sectionName", (v, m) -> v instanceof String s ? PolicyPrivacy.mask(s, "sectionName", names, ips) : null);
            t.put("container", (v, m) -> v instanceof String s ? PolicyPrivacy.mask(s, "source", names, ips) : null);
            t.put("layerName", (v, m) -> v instanceof String s ? names.maskPolicyName("layer-name", s) : null);
            t.put("layerIdStatus", closed(Set.of("LAYER_ID_NOT_RECORDED", PolicyChangeInvestigation.RECORDED)));
            t.put("contextSource", closed(PolicyChangeInvestigation.CONTEXT_SOURCES));
            t.put("changeType", closed(PolicyChangeInvestigation.CHANGE_TYPES));
            t.put("initialCapture", bool()); t.put("indirectDiff", bool()); t.put("netOfEdits", bool());
            t.put("beforeState", closed(Set.of("PRESENT", "RULE_ABSENT", "NOT_CAPTURED")));
            t.put("afterState", closed(Set.of("PRESENT", "RULE_ABSENT")));
            t.put("changedAt", instant()); t.put("changedAtLocal", offsetTime());
            t.put("vendorDate", (v, m) -> v instanceof String s && DATE_ONLY.matcher(s).matches() ? s : null);
            t.put("timeBasis", closed(Set.of(PolicyChangeInvestigation.VENDOR_STAMP, PolicyChangeInvestigation.OBSERVED_AT_COLLECTION)));
            t.put("timeStatus", closed(new HashSet<>(PolicyChangeInvestigation.TIME_STATUSES)));
            t.put("eventWindow", nested(this::window));
            t.put("observedAt", instant()); t.put("observedAtLocal", offsetTime());
            t.put("lowerBoundBasis", closed(Set.of(PolicyChangeInvestigation.LOWER_BOUND_EXACT, PolicyChangeInvestigation.LOWER_BOUND_CONSERVATIVE,
                PolicyChangeInvestigation.LOWER_BOUND_UNKNOWN)));
            t.put("fallbackHorizonHours", number());
            t.put("observedAfterRangeEnd", bool());
            // PCI-Q2 (PO 2026-12-16): administrator names are shown to aiview; candidate names never appear on a row.
            t.put("actor", actor());
            t.put("grade", closed(new HashSet<>(PolicyChangeInvestigation.GRADES)));
            t.put("actorReason", (v, m) -> v == null ? null : v instanceof String s && PolicyChangesService.ACTOR_REASONS.contains(s) ? s : "UNCLASSIFIED");
            t.put("ambiguousCount", number());
            t.put("changedFields", list(closed(PolicyChangesService.FIELDS)));
            t.put("objectCoverage", nested(this::objectCoverage));
            t.put("contextStatus", closed(PolicyChangeInvestigation.CONTEXT_STATUSES));
            t.put("cells", list(nested(this::cell)));
            t.put("comment", (v, m) -> v == null ? null : WITHHELD);
            t.put("configurationStatus", closed(Set.of("MANAGEMENT_CONFIGURED_AT_COLLECTION")));
            Set<String> installationWords = new HashSet<>(PolicyInstallMonitoringService.CLOSED_STATES);
            installationWords.add(PolicyChangeInvestigationInstallation.NOT_EVALUATED);
            t.put("installationStatus", closed(installationWords));
            t.put("installationAtChange", closed(Set.of("UNKNOWN")));
            t.put("installation", list(nested(this::installation)));
            t.put("enforcementStatus", closed(Set.of("NOT_EVALUATED")));
            t.put("sharedRule", nested(this::shared));
            return t;
        }

        Map<String, Rule> window() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("after", instant()); t.put("afterLocal", offsetTime()); t.put("notAfter", instant()); t.put("notAfterLocal", offsetTime());
            return t;
        }

        Map<String, Rule> target() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("deviceId", opaque());
            t.put("label", (v, m) -> v instanceof String s ? names.maskDeviceName(s, null, m.get("deviceId") instanceof String id ? id : null) : null);
            t.put("enrolled", (v, m) -> v instanceof Boolean ? v : v == null ? null : "true".equals(v) || "false".equals(v) ? v : "UNKNOWN");
            return t;
        }

        /** s1d: the P1 state words of the closed vocabulary only; the label is the device pseudonym, the context a virtual-system pseudonym. */
        Map<String, Rule> installation() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("deviceId", opaque());
            t.put("label", (v, m) -> v instanceof String s ? names.maskDeviceName(s, null, m.get("deviceId") instanceof String id ? id : null) : null);
            t.put("context", (v, m) -> v instanceof String s ? (s.isEmpty() ? s : names.maskVirtualSystem(s, null)) : null);
            t.put("enrolled", (v, m) -> v instanceof Boolean ? v : v == null ? null : "UNKNOWN");
            t.put("state", closed(new HashSet<>(PolicyInstallMonitoringService.CLOSED_STATES)));
            t.put("atChange", closed(Set.of("UNKNOWN")));
            t.put("basis", closed(PolicyChangeInvestigationInstallation.BASES));
            t.put("disclosure", closed(Set.of(PolicyChangeInvestigationInstallation.DISCLOSURE)));
            return t;
        }

        /** Slice 2 part 3: whether every object a changed cell referenced was stored, the closed reason when the cap cut the list, and two counts. */
        Map<String, Rule> objectCoverage() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("status", closed(Set.of(PolicyChangeInvestigation.OBJECTS_RECORDED, PolicyChangeInvestigation.OBJECTS_INCOMPLETE)));
            t.put("reason", closed(Set.of(PolicyChangeInvestigation.OBJECT_CAP_REACHED)));
            t.put("objectsStored", number()); t.put("objectsNotStored", number());
            return t;
        }

        Map<String, Rule> shared() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("shared", bool()); t.put("policies", number());
            return t;
        }

        Map<String, Rule> cell() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("cell", closed(PolicyChangeInvestigation.CELLS.keySet()));
            Rule value = (v, m) -> cellValue(String.valueOf(m.get("cell")), v);
            t.put("before", value); t.put("after", value); t.put("beforeAlt", value); t.put("afterAlt", value);
            t.put("fieldStatus", closed(PolicyChangeInvestigation.FIELD_STATUSES));
            t.put("contextStatus", closed(PolicyChangeInvestigation.CONTEXT_STATUSES));
            return t;
        }

        // ---------------------------------------------------------------- cell values (section 8)

        Object cellValue(String cell, Object v) {
            if (v == null) return null;
            switch (cell) {
                case "action": return v instanceof String s ? PolicyPrivacy.mask(s, "action", names, ips) : "UNKNOWN";
                case "enabled": return v instanceof Boolean ? v : null;
                case "fromZones": case "toZones":
                    return v instanceof List<?> zones ? zones.stream().map(z -> z instanceof String s
                        ? PolicyPrivacy.mask(s, "fromZones".equals(cell) ? "from" : "to", names, ips) : WITHHELD).toList() : WITHHELD;
                case "targetSelectors":
                    return v instanceof List<?> serials ? serials.stream().map(z -> z instanceof String s ? names.maskSerial(s) : WITHHELD).toList() : WITHHELD;
                case "time": case "schedule": return refs(v, cell);
                default: return refs(v, null);
            }
        }

        /** {negated, refs[]} or a list of references; each reference {id, name, resolution} or a bare id. */
        Object refs(Object v, String schedule) {
            if (v instanceof Map<?, ?> map && map.containsKey("refs")) {
                Map<String, Object> out = new LinkedHashMap<>();
                if (map.get("negated") instanceof Boolean b) out.put("negated", b);
                out.put("refs", map.get("refs") instanceof List<?> list ? list.stream().map(item -> ref(item, schedule)).toList() : List.of());
                return out;
            }
            if (v instanceof List<?> list) return list.stream().map(item -> ref(item, schedule)).toList();
            return WITHHELD;
        }

        /** {@code schedule}: the cell name of a time or schedule reference, else null. */
        Object ref(Object item, String schedule) {
            if (item instanceof String id) return schedule == null ? id(id) : scheduleId(id);
            if (!(item instanceof Map<?, ?> map)) return WITHHELD;
            Map<String, Object> out = new LinkedHashMap<>();
            String rawId = map.get("id") instanceof String id ? id : null;
            out.put("id", rawId == null ? null : schedule == null ? id(rawId) : scheduleId(rawId));
            Object name = map.get("name");
            // Section 8: the typed namespace only when the stored definition names a type of the closed set.
            Map<?, ?> definition = map.get("definition") instanceof Map<?, ?> d ? d : null;
            String type = definition != null && definition.get("type") instanceof String t && OBJECT_TYPES.contains(t) ? t : null;
            String nameType = type != null ? type : rawId == null ? null : typeById.get(rawId);
            out.put("name", !(name instanceof String s) ? null : schedule == null ? refName(s, rawId, nameType) : scheduleName(s, rawId, nameType, schedule));
            if (map.containsKey("resolution"))
                out.put("resolution", map.get("resolution") instanceof String r && Set.of("NAME_AT_CAPTURE", "UNRESOLVED_AT_CAPTURE",
                    PolicyChangeInvestigation.DEFINITION_AT_CHANGE).contains(r) ? r : "UNKNOWN");
            if (map.containsKey("definitionStatus"))
                out.put("definitionStatus", map.get("definitionStatus") instanceof String r && PolicyChangeInvestigation.DEFINITION_STATUSES.contains(r) ? r : "UNKNOWN");
            if (definition != null) out.put("definition", type == null ? WITHHELD : object(definition, definitionTable()));
            return out;
        }

        /** The registered keys of a stored definition (section 10.3); a key outside the table is withheld. */
        Map<String, Rule> definitionTable() {
            Map<String, Rule> t = new LinkedHashMap<>();
            t.put("type", closed(OBJECT_TYPES));
            t.put("values", list((v, m) -> definitionValue(v)));
            t.put("members", list((v, m) -> v instanceof String s ? id(s) : null));
            t.put("protocol", list((v, m) -> v instanceof String s && PROTOCOL_WORD.matcher(s).matches() ? s : WITHHELD));
            t.put("ports", list((v, m) -> v instanceof String s && PORT_ENTRY.matcher(s).matches() ? s : WITHHELD));
            t.put("negated", bool());
            return t;
        }

        /**
         * One {@code key: value} entry of a definition for aiview: an IPv4 address, prefix or range is subnet-preserving masked and a
         * prefix length passes; IPv6, FQDN, URL, an external list's type and anything else is "Withheld in AIView".
         */
        Object definitionValue(Object v) {
            if (!(v instanceof String entry)) return WITHHELD;
            var ipv4 = IPV4_ENTRY.matcher(entry);
            if (ipv4.matches()) return ipv4.group(1) + ": " + ips.maskText(ipv4.group(2));
            return MASK_LENGTH.matcher(entry).matches() ? entry : WITHHELD;
        }

        /** An object id: a UUID passes (opaque); an address literal (Panorama synthesized) is subnet-masked; anything else a pseudonym of the id. */
        String id(String id) {
            if (UUID_LIKE.matcher(id).matches() || "any".equals(id) || "Any".equals(id)) return id;
            if (IPV4_LIKE.matcher(id).matches()) return ips.maskText(id);
            return names.maskPolicyName("member", id);
        }

        /**
         * Cisco ASA and FortiGate store a schedule's own name where an object id stands: it reads as the pseudonym the rule
         * list gives that schedule.
         */
        String scheduleId(String id) {
            if (UUID_LIKE.matcher(id).matches() || SCHEDULE_REFERENCE_WORDS.contains(id)) return id;
            return names.maskPolicyName("schedule", id);
        }

        /** A schedule object's name in the namespace the object list gives it: its stored type, else the cell's own. */
        String scheduleName(String name, String objectId, String type, String cell) {
            if (SCHEDULE_REFERENCE_WORDS.contains(name)) return name;
            String namespace = type != null && SCHEDULE_TYPES.contains(type) ? type : cell;
            if (objectId == null) return names.maskPolicyName(namespace, name);
            return pseudonymById.computeIfAbsent(objectId, k -> names.maskPolicyName(namespace, name));
        }

        String refName(String name, String objectId, String type) {
            if (PolicyChangeInvestigation.UNRESOLVED_OBJECT.equals(name) || "Any".equals(name) || "any".equals(name)) return name;
            if (objectId == null) return names.maskPolicyName(namespace(type), name);
            return pseudonymById.computeIfAbsent(objectId, k -> names.maskPolicyName(namespace(type), name));
        }

        // ---------------------------------------------------------------- primitive rules

        Map<String, Object> object(Map<?, ?> raw, Map<String, Rule> rules) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (var e : raw.entrySet()) {
                Rule rule = rules.get(String.valueOf(e.getKey()));
                if (rule == null) continue; // unregistered: withheld
                out.put(String.valueOf(e.getKey()), rule.apply(e.getValue(), raw));
            }
            return out;
        }

        Rule nested(java.util.function.Supplier<Map<String, Rule>> table) {
            return (v, m) -> v instanceof Map<?, ?> map ? object(map, table.get()) : null;
        }

        static Rule list(Rule item) {
            return (v, m) -> v instanceof List<?> list ? list.stream().map(x -> item.apply(x, m)).toList() : List.of();
        }

        static Rule closed(Set<String> words) {
            return (v, m) -> v == null ? null : v instanceof String s && words.contains(s) ? s : "UNKNOWN";
        }

        static Rule counts(Set<String> words) {
            return (v, m) -> {
                Map<String, Object> out = new TreeMap<>();
                if (v instanceof Map<?, ?> map) map.forEach((k, n) -> {
                    if (!(n instanceof Number count)) return;
                    String key = words.contains(String.valueOf(k)) ? String.valueOf(k) : "UNKNOWN";
                    out.merge(key, count.longValue(), (a, b) -> ((Number) a).longValue() + ((Number) b).longValue());
                });
                return out;
            };
        }

        /** Counts keyed by a reason code: a closed code word passes, anything else is counted under UNKNOWN. */
        static Rule codeCounts() {
            return (v, m) -> {
                Map<String, Object> out = new TreeMap<>();
                if (v instanceof Map<?, ?> map) map.forEach((k, n) -> {
                    if (!(n instanceof Number count)) return;
                    String key = CODE_WORD.matcher(String.valueOf(k)).matches() ? String.valueOf(k) : "UNKNOWN";
                    out.merge(key, count.longValue(), (a, b) -> ((Number) a).longValue() + ((Number) b).longValue());
                });
                return out;
            };
        }

        static Rule opaque() { return (v, m) -> v instanceof String s ? s : null; }
        static Rule actor() { return (v, m) -> v instanceof String s ? s : null; }
        static Rule bool() { return (v, m) -> v instanceof Boolean ? v : null; }
        static Rule number() { return (v, m) -> v instanceof Number ? v : null; }

        static Rule instant() {
            return (v, m) -> {
                if (!(v instanceof String s)) return null;
                try { return Instant.parse(s).toString(); } catch (RuntimeException invalid) { return null; }
            };
        }

        static Rule offsetTime() {
            return (v, m) -> {
                if (!(v instanceof String s)) return null;
                try { return OffsetDateTime.parse(s).toString(); } catch (RuntimeException invalid) { return null; }
            };
        }

        Rule policyName() { return (v, m) -> v instanceof String s ? names.maskPolicyName("policy", s) : null; }
    }
}
