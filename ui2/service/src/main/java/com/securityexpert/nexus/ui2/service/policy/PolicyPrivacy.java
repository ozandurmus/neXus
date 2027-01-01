package com.securityexpert.nexus.ui2.service.policy;

import java.util.*;
import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;

/** Fail-closed policy projection: unfamiliar fields and free-form extensions never pass through AIView. */
public final class PolicyPrivacy {
    private PolicyPrivacy() {}
    private static final Set<String> OPAQUE = Set.of("id", "sourceId", "containerId", "deviceId", "artefactRef", "parentRuleId", "layerRef", "jobId", "ruleId", "policyId", "uid", "duplicateId", "sectionId", "scopeRef", "coveringRuleId", "blockingRuleId", "pairRef", "insightId", "ruleIds", "objectIds",
            // Durable proposals (PolicyProposalService): opaque ids only; the inline parent path is a path of opaque rule ids.
            "proposalId", "correlationId", "itemId", "supersedesProposalId", "inlineParentPath", "memberRuleIds", "createdRuleId");
    /** The FortiOS setting names FortiGatePolicyMapper writes into {@code fgt-missing-default}: product words, no customer data. */
    private static final Set<String> FGT_SETTING_NAMES = Set.of("srcintf", "dstintf", "status", "action", "srcaddr", "dstaddr", "service",
            "schedule", "srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service", "internet-service-src", "nat", "ippool");
    /** The product's word for a stored history reference to no object. */
    private static final String UNRESOLVED_OBJECT = "Unresolved object";
    /** The vendor words of a reference that names no particular object, and of a schedule that means "no time restriction". */
    private static final Set<String> OBJECT_WORDS = Set.of("any", "Any", "ANY", UNRESOLVED_OBJECT);
    private static final Set<String> SCHEDULE_WORDS = Set.of("always", "any", "Any", "ANY", UNRESOLVED_OBJECT);
    /** How the masked view reads one extra that a vendor mapper writes into a stored rule or NAT rule. */
    private enum Extra {
        /**
         * A schedule: Check Point ("time") and Palo Alto ("schedule") store an object id, Cisco ASA and FortiGate store the
         * schedule's own name under "time". An object id of the same policy or a vendor word passes, else the schedule's pseudonym.
         */
        SCHEDULE,
        /** A VPN: Check Point stores object ids, FortiGate the tunnel's own name. The same rule, with the tunnel's pseudonym. */
        TUNNEL,
        /** References every mapper writes as object ids: an object id or a vendor word passes, any other text is a pseudonym. */
        OBJECTS,
        /** Configuration names: the pseudonym of the field's own namespace ("any" stays where the vendor writes it). */
        NAMES,
        /** A closed vendor word of the rule type. */
        RULE_TYPE,
        /** FortiOS setting names, product words. */
        SETTING_NAMES,
        CHANGE_TIME,
        /** Firewall serials: the keyed serial token. */
        SERIALS,
        /** Never shown. */
        WITHHELD
    }
    /**
     * Every extra key the four mappers write (Check Point, Palo Alto, Cisco ASA, FortiGate). A key with no row is withheld; an
     * architecture test reads the mappers and fails when one of them writes a key that has no row here.
     */
    private static final Map<String, Extra> EXTRAS = extraRules(Map.of(
            Extra.SCHEDULE, List.of("time", "schedule"),
            Extra.TUNNEL, List.of("vpn"),
            Extra.OBJECTS, List.of("install-on", "content", "inline-layer", "translated-source", "translated-destination",
                    "translated-service", "translated-source-fallback", "translated-destination-dynamic"),
            Extra.NAMES, List.of("from", "to", "source-user", "category", "tag", "last-modifier", "layer-name", "log-setting",
                    "profile-setting/group", "profile-setting/profiles/virus", "profile-setting/profiles/spyware",
                    "profile-setting/profiles/vulnerability", "profile-setting/profiles/url-filtering",
                    "profile-setting/profiles/file-blocking", "profile-setting/profiles/wildfire-analysis"),
            Extra.RULE_TYPE, List.of("rule-type"),
            // The schedule state reads "schedule" here: withholding it would show an uncollected schedule as "always".
            Extra.SETTING_NAMES, List.of("fgt-missing-default"),
            Extra.CHANGE_TIME, List.of("last-modified"),
            Extra.SERIALS, List.of("target-selectors"),
            Extra.WITHHELD, List.of(
                    // Check Point
                    "track-accounting", "track-alert", "track-per-connection", "track-per-session", "track-enable-firewall-session",
                    "time-uncollected", "auto-generated",
                    // Palo Alto
                    "target/negate", "target-vsys", "target-tags", "target-unrecognized", "to-interface", "nat-type", "group-tag",
                    "active-active-device-binding", "source-translation-type", "source-translation-interface",
                    "source-translation-interface-ip", "source-translation-interface-floating-ip",
                    "source-translation-bi-directional", "source-translation-fallback-type",
                    "source-translation-fallback-interface", "source-translation-fallback-ip",
                    "source-translation-fallback-floating-ip", "translated-destination-port", "destination-dns-rewrite",
                    "translated-destination-dynamic-port", "destination-dynamic-distribution",
                    // Cisco ASA
                    "asa-direction", "asa-acl", "asa-acl-use", "asa-unparsed", "asa-nat-interfaces", "asa-nat-type", "user",
                    "security-group",
                    // FortiGate
                    "fgt-action", "time-schedule", "fgt-application", "fgt-match-vip", "fgt-match-vip-only",
                    "fgt-internet-service", "fgt-internet-service-src", "fgt-vip", "fgt-unparsed", "fgt-central-snat",
                    "fgt-policy-table", "fgt-not-evaluated-reason")));

    private static Map<String, Extra> extraRules(Map<Extra, List<String>> byRule) {
        Map<String, Extra> out = new HashMap<>();
        byRule.forEach((rule, keys) -> keys.forEach(key -> {
            if (out.put(key, rule) != null) throw new IllegalStateException("two masking rules for one rule extra: " + key);
        }));
        return Map.copyOf(out);
    }

    /** The rule extras that have a decided masking rule. */
    public static Set<String> classifiedExtras() {
        return EXTRAS.keySet();
    }
    /** The form of every object id the policy mappers write ({@code PolicySnapshot.ref}). */
    private static final java.util.regex.Pattern OBJECT_ID = java.util.regex.Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Set<String> ENUMS = Set.of("CP", "PAN", "ASA", "FGT", "permit", "accept", "log", "asa-interfaces", "fgt-interfaces", "zone", "sdwan-zone", "static", "hide", "any", "address", "group", "service", "service-group", "address-group",
            "simple-gateway", "simple-cluster", "cluster", "gateway", "checkpoint-host", "vsx-cluster", "vsx-gateway", "vsx-cluster-member", "CpmiGatewayCluster", "CpmiVsClusterNetobj", "CpmiVsxClusterNetobj", "CpmiVsxNetobj", "CpmiVsxClusterMember",
            "COLLECTION_FAILED", "host", "network", "address-range", "group-with-exclusion", "service-tcp", "service-udp", "service-icmp", "service-icmp6", "service-other", "service-sctp", "service-dce-rpc", "service-rpc", "access-role", "dynamic-object", "dns-domain", "security-zone",
            "times", "time-groups", "gateways-and-servers", "hosts", "networks", "groups", "groups-with-exclusion", "address-ranges", "services-tcp", "services-udp", "services-icmp", "services-icmp6", "services-other", "services-sctp", "services-dce-rpc", "services-rpc", "service-groups", "access-roles", "dynamic-objects", "dns-domains", "security-zones", "unused-objects",
            "LOCAL_FIREWALL", "MANAGEMENT", "application-group", "action", "track", "updatable-object", "tag", "time", "time-group", "schedule", "unresolved", "UNRESOLVED", "UNSUPPORTED", "RESOLVED", "DYNAMIC", "CYCLE", "LIMIT", "UNKNOWN",
            "application", "application-filter", "external-list", "region", "dynamic-user-group", "profile-group",
            "source-nat", "destination-nat", "source-and-destination-nat", "no-nat",
            "MATCH", "MISMATCH", "IN_SYNC", "OUT_OF_SYNC", "PENDING", "Accept", "Drop", "Reject", "allow", "deny", "drop", "reject", "reset-client", "reset-server", "reset-both", "Apply Layer", "Log", "None", "Alert");
    /** Section names fixed by the mappers (never configuration text): shown as they are. ASA interface sections are masked. */
    private static final Set<String> FIXED_SECTION_NAMES = Set.of("Pre rules", "Post rules", "Local rules", "Inline layer unavailable",
            "Pre NAT rules", "Post NAT rules", "Pre default rules", "Post default rules", "Local NAT rules", "Local default rules",
            "global", "ASA security-level default", "ASA NAT section 1", "ASA NAT section 2", "ASA NAT section 3", "ASA not evaluated",
            "FGT implicit deny", "FGT VIP", "FGT central SNAT", "FGT not evaluated");
    private static final Set<String> PROPOSAL_STATE_WORDS = Set.of("DRAFT", "SUBMITTED", "APPROVED", "REJECTED", "WITHDRAWN");
    private static final Map<String, Set<String>> PROPOSAL_STATES = Map.ofEntries(
            Map.entry("proposalState", PROPOSAL_STATE_WORDS), Map.entry("fromState", PROPOSAL_STATE_WORDS), Map.entry("toState", PROPOSAL_STATE_WORDS),
            Map.entry("observationState", Set.of("NOT_APPLICABLE", "WAITING_COLLECTION", "OBSERVED_PARTIAL", "OBSERVED_COMPLETE", "STALE_SNAPSHOT")),
            Map.entry("itemObservation", Set.of("PENDING", "DISABLE_OBSERVED", "REMOVAL_OBSERVED", "REORDER_OBSERVED", "MERGE_OBSERVED", "DRIFTED", "KEPT_VALID", "KEPT_INVALIDATED", "REPLACE_OBSERVED")),
            Map.entry("newRuleObservation", PolicyProposalObservation.MERGE_NEW_RULE_OBSERVATIONS),
            Map.entry("memberObservation", PolicyProposalObservation.MERGE_MEMBER_OBSERVATIONS),
            Map.entry("optionKind", Set.of("DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "MERGE_RULES", "KEEP_WITH_REASON", "REMOVE_OBJECT", "CONSOLIDATE_OBJECT", "REMOVE_MEMBER", "NARROW_RULE")),
            Map.entry("changeEffect", Set.of("NO_BEHAVIOUR_CHANGE", "VERDICT_SAFE_INSPECTION_CHANGES", "BEHAVIOUR_MAY_CHANGE", "RETENTION_NOTE")),
            Map.entry("findingQueue", Set.of("expired", "disabled", "shadowed", "unused", "broad", "reorder", "objects")),
            Map.entry("packageEquivalence", Set.of("EQUIVALENT", "CHANGES", "NOT_PROVEN", "MIXED_NON_EQUIVALENT")),
            Map.entry("eventType", Set.of("CREATED", "UPDATED", "SUBMITTED", "APPROVED", "REJECTED", "WITHDRAWN", "REPORT_GENERATED", "OBSERVATION_RECORDED")));
    private static final Set<String> PROPOSAL_FREE_TEXT = Set.of("proposalTitle", "summaryNote", "decisionReason", "rejectionReason", "changeTicketRef");
    private static final Set<String> PROPOSAL_PRINCIPALS = Set.of("createdBy", "submittedBy", "approvedBy", "rejectedBy", "withdrawnBy", "actor");
    private static final Set<String> PROPOSAL_HASHES = Set.of("proposalDigest", "ruleHash", "objectsHash", "targetRuleHash", "snapshotSha256");
    private static final Set<String> PROPOSAL_DRIFT_REASONS = Set.of("RULE_NOT_FOUND", "RULE_AMBIGUOUS", "RULE_CHANGED", "OBJECTS_CHANGED",
            "OBJECTS_HASH_UNKNOWN", "SNAPSHOT_IDENTITY_CHANGED", "TARGET_RULE_NOT_FOUND", "TARGET_RULE_AMBIGUOUS", "TARGET_RULE_CHANGED",
            PolicyProposalObservation.POSITION_DIFFERS, PolicyProposalObservation.CELL_DIFFERS, PolicyProposalObservation.SETTING_DIFFERS);
    private static final Set<String> HYGIENE_REASONS = PolicyHygiene.REASONS;
    /** One closed reason word of a stored permissiveness verdict (also the evidence of an I6 insight): no name or address. */
    static boolean permissivenessReason(String s) {
        return s.matches("(?:Any |Large CIDR in |Negated )(source|destination|service|application)(?: needs analysis)?") || PolicyRuleMetrics.FIXED_REASONS.contains(s);
    }
    private static final Set<String> HYGIENE_EVIDENCE = PolicyHygiene.EVIDENCE;
    private static final Set<String> MERGE_EMPTY_REASONS = Set.of(PolicyProposalMerges.UNSUPPORTED_VENDOR,
            PolicyProposalMerges.INCOMPLETE, PolicyProposalMerges.NO_CANDIDATE);
    private static final Set<String> MERGE_EQUIVALENCE = Set.of(PolicyReorder.EQUIVALENT, PolicyMerge.NOT_PROVEN);

    /** The label filter echo ({@link PolicyLabelFilter}): label and group ids, opaque policy ids and one flag of the answer; never a name. */
    private static Object maskLabelFilter(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> filter)) return out;
        if (filter.get("values") instanceof List<?> values)
            out.put("values", values.stream().filter(v -> v instanceof String s && PolicyLabelFilter.VALUE.matcher(s).matches()).toList());
        // Policy ids are the opaque ids the policy list already carries under "id".
        if (filter.get("policyIds") instanceof List<?> ids) out.put("policyIds", ids.stream().filter(String.class::isInstance).toList());
        if (filter.get("policyMatches") instanceof Boolean matches) out.put("policyMatches", matches);
        if (filter.get("containerMatches") instanceof Boolean matches) out.put("containerMatches", matches);
        return out;
    }

    public static Object mask(Object value, String key, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        return mask(value, key, names, ips, Set.of());
    }

    /** {@code objectIds}: the ids of the stored policy's objects, known to the caller or carried by the body being projected. */
    static Object mask(Object value, String key, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips, Set<String> objectIds) {
        // Rule cleanup report: its own fail-closed projection.
        if (value instanceof Map<?, ?> report && report.containsKey("cleanupView")) return PolicyRuleCleanupPrivacy.mask(report, names, ips);
        // I14 (observed narrower): the proposal's own entries are plain observed values (prefixes, port ranges, reused object ids); a masked role
        // gets only the counts that sit beside it (narrowToEntries, reuseObjects), never an entry (ROU-L11).
        if (key.equals("narrowTo")) return Map.of();
        // The pre-change what-if check (PolicyWhatIf, cleanup step 5): rebuilt from closed words, ids, counts and pseudonymised labels.
        if (key.equals("whatIf")) return PolicyWhatIf.mask(value, key, names);
        // Cleanup runs (cleanup step 7): their own closed table; the list note is one of two fixed server sentences.
        if (key.equals("cleanupRun") || key.equals("cleanupRuns") || key.equals("objectScopes")) return PolicyCleanupRunPrivacy.mask(value, key, names);
        if (key.equals("cleanupRunsNote")) return value;
        // The rule-ordering recommendation (PolicyRuleOrdering, cleanup step 6): rebuilt from closed words, counts and pseudonymised labels.
        if (key.equals("ruleOrdering")) return PolicyRuleOrdering.mask(value, names);
        if (key.equals("merges")) return value instanceof List<?> steps ? maskMerges(steps, names, ips) : List.of();
        if (key.equals("consolidation")) return maskConsolidation(value, names, ips);
        if (key.equals("mergesRefused")) return maskMergesRefused(value instanceof Map<?, ?> map ? map : Map.of());
        if (key.equals("recertification")) return maskRecertificationSeam(value);
        if (key.equals("vendors")) return maskGatewayCoverage(value, names);
        if (key.equals("recertificationBadge")) return maskRecertificationBadge(value, names, ips);
        if (key.equals("mergeObservation")) return maskMergeObservation(value, names);
        if (key.equals("broadRisk")) return maskBroadRisk(value);
        if (key.equals("crossedProof")) return value instanceof List<?> proofs ? maskCrossedProof(proofs, names) : List.of();
        if (key.equals("moreCrossed")) return value instanceof Number ? value : null;
        if (key.equals("coverageDayList")) return maskCoverageDays(value);
        if (key.equals("removedRules")) return maskRemovedRules(value, names);
        if (key.equals("earlierRemovedRuleSameName")) return maskSameNameHint(value);
        if (key.equals("coverageWordCounts") || key.equals("coverageGaps")) return maskCoverageWordCounts(value);
        // The calendar facts of an I13 window (design 3.3): three booleans and the span in days, nothing else passes.
        if (key.equals("calendarFacts")) return maskCalendarFacts(value);
        if (key.equals("distinctRules")) return maskDistinctRules(value);
        if (key.equals("labelFilter")) return maskLabelFilter(value);
        if (key.equals("byScheduleSubKind")) return maskScheduleSubKindCounts(value);
        if (key.equals("scheduleState")) return PolicyScheduleState.mask(value);
        // One closed-word state per schedule alternative of a rule (rule detail); no schedule text passes.
        if (key.equals("scheduleStates")) return value instanceof List<?> states ? states.stream().map(PolicyScheduleState::mask).toList() : List.of();
        if (key.equals("mergesAccepted")) return value instanceof Number ? value : null;
        if (key.equals("mergesBudgetStopped")) return value instanceof Boolean ? value : null;
        if (key.equals("mergesEmptyReason")) return closedWord(value, MERGE_EMPTY_REASONS);
        if (key.equals("mergesNote")) return value == null ? null
                : value instanceof String note && note.matches("\\+[0-9]+ more") ? note : "UNKNOWN";
        if (value == null || value instanceof Boolean || value instanceof Number) return value;
        // The two fixed Check Point unused-rule sentences (PolicyCpUnusedCaveat); any other text under that key is withheld.
        if (key.equals(PolicyCpUnusedCaveat.FIELD) && value instanceof String sentence)
            return PolicyCpUnusedCaveat.SENTENCES.contains(sentence) ? sentence : "Withheld in AIView";
        if (key.equals("changes") && value instanceof List<?> changes) return changes.stream().map(change -> {
            if (!(change instanceof Map<?, ?> row)) return Map.of();
            String field = String.valueOf(row.get("field"));
            if (!Set.of("name", "number", "enabled", "source", "destination", "service", "application", "action", "log", "comment", "extras", "container", "section", "parentRuleId").contains(field)) return Map.of();
            Map<String, Object> out = new LinkedHashMap<>(); out.put("field", field);
            out.put("before", mask(row.get("before"), field.equals("name") ? "rule" : field, names, ips, objectIds));
            out.put("after", mask(row.get("after"), field.equals("name") ? "rule" : field, names, ips, objectIds));
            return out;
        }).toList();
        if (key.equals("extras") && value instanceof Map<?, ?> extras) {
            Map<String, Object> out = new LinkedHashMap<>();
            extras.forEach((k, v) -> {
                String field = String.valueOf(k);
                Extra rule = EXTRAS.getOrDefault(field, Extra.WITHHELD);
                out.put(field, switch (rule) {
                    case SCHEDULE, TUNNEL, OBJECTS -> reference(v, rule, field, names, objectIds);
                    case NAMES -> mask(v, field, names, ips);
                    case RULE_TYPE -> mask(v, "ruleType", names, ips);
                    case CHANGE_TIME -> mask(v, "changedOn", names, ips);
                    // PAN target selectors are firewall serials: the keyed serial token, the same one targetDevices carries.
                    case SERIALS -> mask(v, "serial", names, ips);
                    case SETTING_NAMES -> v instanceof List<?> settings
                            ? settings.stream().map(s -> s instanceof String name && FGT_SETTING_NAMES.contains(name) ? name : WITHHELD).toList()
                            : List.of(WITHHELD);
                    case WITHHELD -> List.of(WITHHELD);
                });
            });
            return out;
        }
        if (key.equals("permissiveness") && value instanceof Map<?, ?> metric) {
            String level = String.valueOf(metric.get("level"));
            List<?> reasons = metric.get("reasons") instanceof List<?> list ? list : List.of();
            return PolicyRuleMetrics.permissiveness(Set.of("Low", "Medium", "High", "Unknown").contains(level) ? level : "Unknown",
                    reasons.stream().filter(r -> r instanceof String s && permissivenessReason(s)).toList(),
                    metric.get("score") instanceof Number n ? n : 0);
        }
        if (key.equals("refused") && value instanceof Map<?, ?> refused) return PolicyProposalView.maskRefused(refused);
        if (key.equals("order") && value instanceof List<?> sections) return PolicyProposalView.maskOrder(sections);
        // Monthly risky rules (PolicyRiskyMonthReader): the whole answer is rebuilt by its own closed projection.
        if (value instanceof Map<?, ?> row && PolicyRiskyMonthPrivacy.applies(row)) return PolicyRiskyMonthPrivacy.mask(row, names);
        if (value instanceof Map<?, ?> row && row.containsKey("blockedRules") && row.containsKey("partialPrior")) return blockerSplitRow(row);
        if (value instanceof Map<?, ?> map) {
            Set<String> known = withObjectIds(map, objectIds);
            Map<String, Object> out = new LinkedHashMap<>();
            map.forEach((k, v) -> {
                String field = String.valueOf(k);
                if (field.equals("name") && "UNKNOWN".equals(v) && map.containsKey("ruleId")) out.put(field, "UNKNOWN");
                else if (field.equals("name") && "any".equals(map.get("type"))) out.put(field, "ANY");
                else if (field.equals("name") && map.containsKey("rules") && FIXED_SECTION_NAMES.contains(v)) out.put(field, mask(v, "refs", names, ips));
                // A name beside a deviceId that is not text (a list, a map) falls through to the generic projection below instead of failing the cast.
                else if (field.equals("name") && map.containsKey("deviceId") && v instanceof String deviceName) out.put(field, names.maskDeviceName(deviceName, null, map.get("deviceId") instanceof String id ? id : null));
                // One canonical field per source (UI review 2026-10-18, F-2): the tree and the container table both
                // carry the source device's own hostname, masked with its device ID like the Devices screen does.
                else if (field.equals("sourceName") && v instanceof String text && !text.isEmpty() && map.get("sourceId") instanceof String id)
                    out.put(field, names.maskDeviceName(text, null, id));
                else if (field.equals("name") && v instanceof String text) out.put(field, names.maskPolicyName(
                    map.containsKey("sourceId") ? "policy" : map.containsKey("number") ? "rule"
                        : map.containsKey("type") ? objectNameType(String.valueOf(map.get("type"))) : "name", text));
                // Rule object usage entries (OfflineAnalysis.Usage): object references keep their link, reasons come from a closed set.
                else if (map.containsKey("objectId") && map.containsKey("dimension") && v instanceof String text && !text.isEmpty()) {
                    if (field.equals("objectId") || field.equals("parentId")) out.put(field, names.maskPolicyName("member", text));
                    else if (field.equals("reason")) out.put(field, objectUsageReason(text));
                    else out.put(field, mask(v, field, names, ips));
                }
                // The counter of an I11 read from the usage ledger names its evidence source by this one closed word, not a source device name.
                else if (field.equals("source") && "ledger".equals(v) && map.containsKey("minNotSeenCoveredDays")) out.put(field, "ledger");
                else if (field.equals("reason") && map.containsKey("crossedRules") && v instanceof String text)
                    out.put(field, PolicyProposal.BUDGET.equals(text) ? text : "UNKNOWN");
                else out.put(field, mask(v, field, names, ips, known));
            });
            return out;
        }
        if (value instanceof List<?> list) return list.stream().map(item -> mask(item, key, names, ips, objectIds)).toList();
        if (!(value instanceof String text)) return "Withheld in AIView";
        if (text.isEmpty()) return text;
        if (Set.of("usageReasons", "unusedReasons", "usageGaps").contains(key)) return PolicyDomainIndex.REASONS.contains(text) ? text : "UNKNOWN";
        // Gateway day calendar (RouLedgerCalendar): dates and closed words only.
        if (key.equals("ledgerDay")) return text.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}") ? text : "";
        if (key.equals("gatewayWords")) return RouLedgerCalendar.GATEWAY_WORDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("dayState")) return RouLedgerCalendar.DAY_STATE_WORDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("dayQuality")) return RouLedgerCalendar.DAY_QUALITY_WORDS.contains(text) ? text : RouLedgerCalendar.NOT_MEASURED;
        if (key.equals("resolution")) return text.equals("DOMAIN_INVENTORY") ? text : "UNKNOWN";
        if (key.equals("memberStatus")) return Set.of("RESOLVED", "UNKNOWN").contains(text) ? text : "UNKNOWN";
        if (key.equals("memberId")) return names.maskPolicyName("member", text);
        // A firewall serial (PAN target selector, secondary field beside a hostname): never the value, never a hostname.
        if (key.equals("serial")) return names.maskSerial(text);
        if (key.equals("dimension")) return Set.of("source", "destination", "service", "application").contains(text) ? text : "UNKNOWN";
        if (key.equals("observedSource") || key.equals("observedDestination"))
            return text.matches("[0-9.]+(?:/[0-9]{1,2})?") ? ips.maskText(text) : "Withheld in AIView";
        if (key.equals("observedService")) return text.matches("(?:tcp|udp)/[0-9]{1,5}(?:-[0-9]{1,5})?") ? text : "UNKNOWN";
        if (Set.of("periodStart", "periodEnd", "firstTime", "lastTime", "schedulesAsOf", "asOf").contains(key)) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return ""; }
        }
        if (key.equals("objectReason")) return objectUsageReason(text);
        if (key.equals("statReason")) return PolicyLookup.REASONS.contains(text) || HYGIENE_REASONS.contains(text)
            || Set.of("column count mismatch", "invalid count", "invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)",
                "invalid IP address", "invalid destination port", "invalid protocol", "invalid zone", "IPv6 unsupported",
                "protocol unsupported", "no deciding rule", "ALLOWED", "DENIED", "UNKNOWN", "PARTIAL").contains(text) ? text : "UNKNOWN";
        if (key.equals("zeroTraffic")) return text.matches("No traffic in this sample \\(period [0-9TZ:.+–-]+, [0-9]+ rows\\)\\.")
            || text.matches("No traffic in this sample \\(period UNKNOWN–UNKNOWN, [0-9]+ rows\\)\\.") ? text : "No traffic in this sample; period UNKNOWN.";
        if (key.equals("caution")) return OfflineAnalysis.CAUTION;
        if (key.equals("comparisonNote")) return OfflineAnalysis.COMPARISON;
        if (key.equals("attributionNote")) return OfflineAnalysis.ATTRIBUTION;
        if (key.equals("suggestionNote")) return OfflineAnalysis.SET_LIMIT;
        if (key.equals("verdict")) return Set.of("ALLOWED", "DENIED", "PARTIAL", "UNKNOWN").contains(text) ? text : "UNKNOWN";
        if (key.equals("layerEnd")) return Set.of("ACCEPT", "DROP", "NOT_READ").contains(text) ? text : "NOT_READ";
        if (key.equals("endLayerName")) return names.maskPolicyName("layer-name", text);
        if (key.equals("lookupReason")) return PolicyLookup.REASONS.contains(text) || HYGIENE_REASONS.contains(text) ? text : "unsupported rule constraint";
        if (key.equals("limitations")) return PolicyLookup.LIMITATIONS.equals(text) ? text : "Withheld in AIView";
        if (key.equals("caveat")) return PolicyProposalView.CAVEAT.equals(text) ? text : "Withheld in AIView";
        if (key.equals("packageVerdict")) return PolicyProposal.VERDICTS.contains(text) ? text : PolicyReorder.NOT_PROVEN;
        if (key.equals("label")) return PolicyProposalView.LABELS.contains(text) ? text : "UNKNOWN";
        if (key.equals("emptyReason")) return PolicyProposalView.EMPTY_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("result")) return PolicyProposalView.STEP_RESULTS.contains(text) ? text : "UNKNOWN";
        if (key.equals("refused") || key.equals("refusal")) return PolicyProposal.REFUSALS.contains(text) ? text : "UNKNOWN";
        if (key.equals("notTriedNote")) return text.matches("\\+[0-9]+ more not tried") ? text : "UNKNOWN";
        if (key.equals("ruleName")) return maskRuleName(text, names);
        // A section title of the proposal (the section a step leaves or enters): a fixed mapper name as it is, else its stable label.
        if (key.equals("sectionName")) return text.equals("UNKNOWN") || FIXED_SECTION_NAMES.contains(text) ? text : names.maskPolicyName("section", text);
        // Lookup addresses are user-entered or bounded subdivisions in the viewer's address space.
        if (key.equals("querySource") || key.equals("queryDestination")) return text.matches("[0-9./-]{7,35}") ? text : "Withheld in AIView";
        if (key.equals("queryService")) return text.matches("any|(?:tcp|udp)/[0-9]{1,5}") ? text : "UNKNOWN";
        if (key.equals("changedBy") && (text.equals(PolicyChangesService.UNKNOWN_ACTOR)
                || text.matches("AMBIGUOUS \\([0-9]{1,3} administrators before the commit\\)"))) return text;
        if ((key.equals("changedBy") || key.equals("actorName")) && com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.isPendingOutcomeActor(text))
            return com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.pendingOutcomeActor(
                names.maskPolicyName("last-modifier",
                    com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.extractPendingOutcomeAdmin(text)));
        if (key.equals("attributionState")) return PolicyChangesService.ATTRIBUTION_STATES.contains(text) ? text : "UNKNOWN";
        // Insight change trace (PolicyInsightChangeTrace): closed words only; a rule's own text never travels with it.
        if (key.equals("traceState")) return PolicyInsightChangeTrace.TRACE_STATES.contains(text) ? text : PolicyInsightChangeTrace.UNKNOWN;
        if (key.equals("ruleTraceState")) return PolicyInsightChangeTrace.RULE_STATES.contains(text) ? text : PolicyInsightChangeTrace.ID_NOT_COMPARABLE;
        // Trend of one package over its stored collections (PolicyInsightTrend, S6): the fixed note, closed words and collection times only.
        if (key.equals("trendNote")) return PolicyInsightTrend.NOTE.equals(text) ? text : "Withheld in AIView";
        if (key.equals("breakReason")) return PolicyInsightTrend.BREAK_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("startReason")) return PolicyInsightTrend.START_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("unknownReason")) return PolicyInsightTrend.UNKNOWN_REASONS.contains(text) || PolicyInsightFleetReader.UNKNOWN_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("startsAt") || key.equals("endsAt")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        // Counter samples (PolicyInsightCounterSamples, S7): closed words, counts and evidence times only. The answer holds no rule key,
        // target reference, policy id or digest, and a Check Point window is never worded as a reset.
        if (key.equals("sampleState")) return PolicyInsightCounterSamples.STATES.contains(text) ? text : PolicyInsightCounterSamples.UNAVAILABLE;
        if (key.equals("ruleSampleState")) return PolicyCounterSampleWindows.RULE_STATES.contains(text) ? text : PolicyInsightChangeTrace.ID_NOT_COMPARABLE;
        if (key.equals("sampleGrade")) return PolicyCounterSampleWindows.GRADES.contains(text) ? text : PolicyCounterSampleWindows.UNKNOWN;
        if (key.equals("sampleMarker")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.MARKERS.contains(text) ? text : "UNKNOWN";
        if (key.equals("sampleReason")) return Set.of("SNAPSHOT_INCOMPLETE", "HITS_NOT_COLLECTED", "CLOCK_NOT_MONOTONIC", "DAILY_CAP").contains(text) ? text : "UNKNOWN";
        if (key.equals("counterQuantity")) return PolicyCounterSampleWindows.QUANTITIES.contains(text) ? text : PolicyCounterSampleWindows.RETENTION_PERIOD_TOTAL;
        if (key.equals("counterWording")) return PolicyCounterSampleWindows.CP_WORDING.equals(text) ? text : "Counter wording withheld in AIView.";
        // Stored insight counts (PolicyInsightCountReader, S4): closed words of the count tables, the fixed note and the paging instant only.
        if (key.equals("countState")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.COUNT_STATES.contains(text) ? text : "UNKNOWN";
        if (key.equals("notCountedReason")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.NOT_COUNTED_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("rowKind")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.ROW_KINDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("countType")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.INSIGHT_TYPES.contains(text) ? text : "UNKNOWN";
        if (key.equals("countGrade")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.GRADES.contains(text) ? text : "UNKNOWN";
        if (key.equals("subKind")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.SUB_KINDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("countReason")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.REASONS.contains(text) ? text : "UNLISTED";
        if (key.equals("countScope")) return com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.SCOPES.contains(text) ? text : "UNKNOWN";
        if (key.equals("countStatus")) return PolicyInsightCountReader.STATUSES.contains(text) ? text : "UNKNOWN";
        if (key.equals("insightCountsNote")) return PolicyInsightCountReader.NOTE.equals(text) ? text : "Withheld in AIView";
        // Fleet overview of stored counts (PolicyInsightFleetReader, S5): the fixed note and the closed reason a count is UNKNOWN. Package, container
        // and source names reach the aiview role only through the policy, domain and device pseudonyms above (policyName, containerName, sourceName).
        if (key.equals("insightFleetNote")) return PolicyInsightFleetReader.NOTE.equals(text) ? text : "Withheld in AIView";
        if (key.equals("nextBefore")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("actorReason")) return PolicyChangesService.ACTOR_REASONS.contains(text) ? text : "UNCLASSIFIED";
        if (key.equals("changedAtBasis")) return PolicyChangesService.TIME_BASES.contains(text) ? text : "OBSERVED_AT_COLLECTION";
        if (key.equals("changedAt") || key.equals("observedAt")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        // A stored policy's delivery by its manager: a closed word, a time and the one fixed sentence.
        if (key.equals("delivery")) return Set.of("DELIVERED", "NOT_DELIVERED", "NOT_KNOWN").contains(text) ? text : "NOT_KNOWN";
        if (key.equals("notDeliveredSince")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("deliveryNote")) return text.matches("The manager no longer delivers this policy \\(last read (\\d{1,2} [A-Z][a-z]{2}( \\d{4})?|UNKNOWN)\\)")
                ? text : "Withheld in AIView";
        if (key.equals("actorState")) return Set.of("MATCHED", "AMBIGUOUS").contains(text) ? text : "UNKNOWN";
        if (key.equals("nextCursor")) return text.matches("[A-Za-z0-9_-]{1,1024}") ? text : "";
        if (key.equals("revision")) return text.matches("[0-9]+") ? text : "";
        if (key.equals("changedFields")) return PolicyChangesService.FIELDS.contains(text) ? text : "UNKNOWN";
        // Risky rules (PolicyRiskyRules): the list, state and mark codes are closed words.
        if (key.equals("riskList") || key.equals("riskState") || key.equals("riskMarks") || key.equals("riskUnknown"))
            return PolicyRiskyRules.WORDS.contains(text) ? text : "UNKNOWN";
        // Rule decisions (PolicyRuleDecisions): fixed words only, and the open space as digits.
        if (key.equals("decision") || key.equals("ruleDecision")) return PolicyRuleDecisions.CODES.contains(text) ? text : "UNKNOWN";
        if (key.equals("decisionReasons")) return PolicyRuleDecisions.REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("decisionCautions")) return PolicyRuleDecisions.CAUTIONS.contains(text) ? text : "UNKNOWN";
        // The rule decisions' copy of a rule's "uuid": the same pseudonym the policy's own rule rows show.
        if (key.equals("ruleUid")) return names.maskPolicyName("uuid", text);
        if (key.equals("wideFields")) return PolicyRuleDecisions.FIELDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("protectedSites")) return java.util.Arrays.stream(ProtectedSites.State.values()).anyMatch(s -> s.name().equals(text)) ? text : "UNREADABLE";
        if (key.equals("openSpace")) return text.matches("[0-9]{1,30}") ? text : null;
        if (key.equals("shadowStatus")) return Set.of("UNKNOWN", "NOT_SHADOWED", "REDUNDANT", "CONFLICT").contains(text) ? text : "UNKNOWN";
        if (key.equals("shadowReason")) return HYGIENE_REASONS.contains(text) ? text : "unsupported rule constraint";
        // Policy Insights (PolicyInsights): closed vocabularies; anything else reads as the weakest, least specific word.
        if (key.equals("insightType")) return PolicyInsights.TYPES.contains(text) ? text : "UNKNOWN";
        if (key.equals("evidenceGrade")) return PolicyInsights.GRADES.contains(text) ? text : "NOT_EVALUABLE";
        if (key.equals("insightNeeds")) return PolicyInsights.NEEDS.contains(text) ? text : "NOT_RESOLVABLE";
        if (key.equals("scheduleSubKind")) return PolicyInsights.I9_SUB_KINDS.contains(text) || PolicyInsights.TIMED_INVENTORY_SUB_KINDS.contains(text) ? text : PolicyInsights.SCHEDULE_UNKNOWN;
        if (key.equals("scheduleBound")) return PolicyInsights.SCHEDULE_BOUNDS.contains(text) ? text : PolicyInsights.BOUND_UNKNOWN;
        if (key.equals("usedByScope")) return PolicyInsights.USED_BY_PACKAGE.equals(text) ? text : "UNKNOWN";
        if (key.equals("packageObservationStart")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("disabledSinceState")) return PolicyInsights.I8_DISABLED_STATES.contains(text) ? text : PolicyInsights.DISABLED_UNKNOWN;
        if (key.equals("disabledSinceMarker")) return PolicyDisabledRuleFacts.validFirstCollectionMarker(text) ? text : "UNKNOWN";
        if (key.equals("coverAction")) return PolicyUnionCover.COVER_ACTIONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("unionReason")) return PolicyUnionCover.BUDGET.equals(text) || PolicyUnionCover.NOT_EVALUABLE_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("partialReason")) return PolicyPartialShadow.BUDGET.equals(text) || PolicyPartialShadow.NOT_EVALUABLE_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("mergeReason")) return PolicyMerge.BUDGET.equals(text) || PolicyMerge.NOT_EVALUABLE_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("mergeResult")) return PolicyMerge.OFFERED.contains(text) || PolicyMerge.NARROW_ABOVE_WIDE.equals(text) ? text : "UNKNOWN";
        if (key.equals("differingCell")) return PolicyMerge.CELLS.contains(text) ? text : "UNKNOWN";
        if (key.equals("reorderReason")) return PolicyReorder.BUDGET.equals(text) || PolicyReorder.NOT_EVALUABLE_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("reorderResult")) return PolicyReorder.OFFERED.contains(text) ? text : "UNKNOWN";
        if (key.equals("equivalence")) return PolicyReorder.EQUIVALENCE.contains(text) ? text : PolicyReorder.NOT_PROVEN;
        if (key.equals("crossedReason")) return PolicyReorder.CROSSED_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("overlapWhole") || key.equals("overlapPart") || key.equals("overlapUnknown")) return PolicyPartialShadow.DIMENSION_WORDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("insightCaveats")) return PolicyInsights.INSTALL_STATE_NOT_VERIFIED.equals(text) ? text : "UNKNOWN";
        if (key.equals("insightScope")) return Set.of("package", "domain").contains(text) ? text : "UNKNOWN";
        if (key.equals("insightRole")) return Set.of("subject", "covering", "overlapping", "promoteAbove", "crossed", "merged").contains(text) ? text : "UNKNOWN";
        if (key.equals("reasonClass")) return PolicyInsights.REASON_CLASSES.contains(text) ? text : PolicyInsights.NOT_RESOLVABLE;
        if (key.equals("findingClass")) return PolicyHygiene.CLASSES.contains(text) ? text : "unknown";
        if (key.equals("severity")) return PolicyHygiene.SEVERITIES.contains(text) ? text : "LOW";
        if (key.equals("hitSource")) return Set.of("device", "mds").contains(text) ? text : "UNKNOWN";
        // An install-on entry of an insight counter: a target or object entry is a map (masked above like the rule viewer's), the two closed words pass.
        if (key.equals("installOn"))
            return PolicyInsights.INSTALL_ON_UNKNOWN.equals(text) || PolicyInsights.INSTALL_ON_POLICY_TARGETS.equals(text) ? text : "UNKNOWN";
        if (key.equals("counterWindow")) return text.equals(PolicyHygiene.COUNTERS_AS_REPORTED) ? text : "Counter window unknown.";
        if (key.equals("narrowState")) return java.util.Arrays.stream(PolicyInsightsObservedNarrower.CellState.values()).anyMatch(w -> w.name().equals(text)) ? text : "UNKNOWN";
        if (key.equals("missingGroups") || key.equals("viaGroup")) return names.maskDomainName(text);
        if (key.equals("counterState")) return com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(text) ? text : "UNKNOWN";
        if (key.equals("evidence")) {
            String gap = PanDescendantHits.maskedGap(text, name -> names.maskDeviceName(name, null), names::maskDomainName);
            if (gap != null) return gap;
        }
        if (key.equals("evidence")) return HYGIENE_EVIDENCE.contains(text) || PolicyInsights.EVIDENCE.contains(text) || PolicyZeroHits.isSentence(text) || PolicyInsightsObservedNarrower.isWindowSentence(text) || HYGIENE_REASONS.stream().anyMatch(r -> text.equals("Shadowing: " + r + ".")) || permissivenessReason(text)
            ? text : "Evidence withheld in AIView.";

        // Durable change proposals (PolicyProposalService, lane R-4): closed words and lifecycle times pass; every operator free text
        // (title, note, reasons, ticket) reads as "present"; principals are pseudonyms; hashes pass only as 64 lowercase hex.
        if (PROPOSAL_STATES.containsKey(key)) return PROPOSAL_STATES.get(key).contains(text) ? text : "UNKNOWN";
        if (PROPOSAL_FREE_TEXT.contains(key)) return key.equals("changeTicketRef") ? "reference present" : "reason present";
        if (PROPOSAL_PRINCIPALS.contains(key)) return text.startsWith("USR-") || text.startsWith("system:") || text.startsWith("migration:") ? text : names.identityTokens().user(text.strip());
        if (PROPOSAL_HASHES.contains(key)) return text.matches("[0-9a-f]{64}") ? text : "UNKNOWN";
        if (key.equals("ruleKey") || key.equals("targetRuleKey") || key.equals("createdRuleKey")) return text.matches("uuid:[0-9A-Za-z-]{1,64}") ? text : names.maskPolicyName("rule-key", text);
        if (key.equals("evidenceCodes") || key.equals("policyWarnings") || key.equals("droppedStepOrders")) return text.matches("[A-Za-z0-9_:.-]{1,64}") ? text : "UNKNOWN";
        if (key.equals("productModule")) return text.equals("policy") ? text : "UNKNOWN";
        if (key.equals("driftReason")) return PROPOSAL_DRIFT_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("recertificationState")) return PolicyRecertificationBridge.STATES.contains(text) ? text : "UNKNOWN";
        if (key.equals("recertificationReason")) return PolicyRecertificationBridge.validReasonToken(text) ? text : "UNKNOWN";
        if (Set.of("snapshotCollectedAt", "submittedAt", "approvedAt", "rejectedAt", "withdrawnAt", "occurredAt").contains(key)) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (OPAQUE.contains(key) || key.equals("refs") || key.equals("members") || key.equals("collectedAt")
                || key.equals("attemptedAt") || key.equals("oldestCollectedAt") || key.equals("tooOldCollectedAt")) return text;
        if (key.equals("status") && Set.of("COLLECTING", "COLLECTED", "REUSED").contains(text)) return text;
        if (key.equals("mode")) return Set.of("ONE_RULE", "WHOLE_POLICY").contains(text) ? text : "UNKNOWN";
        // Rule object usage ledger detail (RouLedgerRuleDetail, ROU-6): closed words, ledger days and counts pass; names go through the pseudonyms above.
        if (key.equals("ledgerState")) return RouLedgerRuleDetail.STATES.contains(text) ? text : "UNKNOWN";
        if (key.equals("ledgerReason")) return RouLedgerRuleDetail.REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("ledgerObservation")) return RouLedgerRuleDetail.OBSERVATIONS.contains(text) ? text : null;
        if (key.equals("latestCoverageWord")) return RouLedgerRuleDetail.COVERAGE_WORDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("countedWords")) return Set.of("COVERED", "COUNTER_COVERED").contains(text) ? text : "UNKNOWN";
        if (Set.of("ledgerFirstSeen", "ledgerLastSeen", "ledgerMemberSince", "ledgerRemovedOn", "lastCoveredDay", "notSeenWindowFrom", "notSeenWindowTo").contains(key)) {
            if (!text.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) return null;
            try { return java.time.LocalDate.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("state") && Set.of("USED", "NOT_SEEN", "NOT_AUDITABLE", "READY", "NOT_READ_YET").contains(text)) return text;
        if (key.equals("state")) return Set.of("REQUESTED", "CLAIMED", "EXECUTING", "RECONCILING", "COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN", "RECONCILED").contains(text) ? text : "UNKNOWN";
        if (key.equals("outcome")) return Set.of("COMPLETED", "PARTIAL", "FAILED", "UNKNOWN").contains(text) ? text : "UNKNOWN";
        // HA pair policy comparison (HaPolicyPairService): closed outcome and reason sets; a VDOM name is configuration text.
        if (key.equals("haOutcome")) return java.util.Arrays.stream(HaPolicyPairing.Outcome.values()).anyMatch(o -> o.name().equals(text)) ? text : "UNKNOWN";
        if (key.equals("haReason")) return java.util.Arrays.stream(HaPolicyPairing.Reason.values()).anyMatch(r -> r.name().equals(text)) ? text : "UNKNOWN";
        if (key.equals("haContext")) return "single".equals(text) ? text : names.maskPolicyName("context", text);
        if (key.equals("unitFailureCodes")) return failureCode(text);
        if (key.equals("part")) return text.equals("NAT") ? text : "UNKNOWN";
        if (key.equals("reasonCode")) return com.securityexpert.nexus.ui2.policy.PolicySnapshot.UNKNOWN_PART_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("natUidProbe")) return com.securityexpert.nexus.ui2.policy.PolicySnapshot.NAT_UID_PROBE_OUTCOMES.contains(text) ? text : "UNKNOWN";
        if (key.equals("reason")) return text.equals("COLLECTION_SKIPPED") || text.equals(PolicyProposal.BUDGET) ? text : safeReason(text);
        if (key.equals("unusedBasis")) return PolicyInsights.UNUSED_BASES.contains(text) ? text : "UNKNOWN";
        // The reference date of an unused rule (RuleReferenceDates): closed words; the date passes as a time below.
        if (key.equals("referenceKind")) return RuleReferenceDates.KINDS.contains(text) ? text : "UNKNOWN";
        if (key.equals("recentMark")) return RuleReferenceDates.MARKS.contains(text) ? text : "UNKNOWN";
        if (key.equals("changeHistory")) return "UNREADABLE".equals(text) ? text : "UNKNOWN";
        if (Set.of("firstHit", "lastHit", PolicyZeroHits.FIELD, "createdAt", "modifiedAt", "referenceAt", "startedAt", "lastActivityAt", "publishTime", "hitsCollectedAt", "rangeStart", "rangeEnd",
                "scheduleEnd", "observedDisabledSince", "firstCollectionAt", "windowStartAt", "newestEvidenceAt").contains(key)) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("changedOn")) {
            try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { /* Preserve legacy date-only evidence below. */ }
        }
        if (Set.of("start", "end", "changedOn").contains(key)) {
            try {
                if (text.matches("[0-9]{2}:[0-9]{2}(?::[0-9]{2})?")) return java.time.LocalTime.parse(text).toString();
                return com.securityexpert.nexus.ui2.policy.PolicySchedule.date(text);
            } catch (RuntimeException invalid) { return null; }
        }
        if (key.equals("timezone")) {
            // Only a region id the runtime knows is a zone name; anything else (an offset text, a vendor index, an identity) is UNKNOWN.
            return java.time.ZoneId.getAvailableZoneIds().contains(text) ? text : com.securityexpert.nexus.ui2.policy.PolicySchedule.UNKNOWN_ZONE;
        }
        if (key.equals("kind")) return Set.of("one-time", "recurring", "unknown").contains(text) ? text : "unknown";
        if (key.equals("timeStatus")) return Set.of("always", "active", "expired", "upcoming", "unknown").contains(text) ? text : "unknown";
        if (key.equals("timeStatusReason")) return PolicyQueryService.TIME_STATUS_REASON_ZONE.equals(text) ? text : "UNKNOWN";
        if (key.equals("changeType")) return Set.of("added", "removed", "modified").contains(text) ? text : "UNKNOWN";
        if (key.equals("ruleType")) return Set.of("universal", "interzone", "intrazone").contains(text) ? text : "UNKNOWN";
        if (Set.of("from", "to", "source-user", "category").contains(key) && text.equals("any")) return text;
        if (key.equals("changedBy") || key.equals("actorName")) return names.maskPolicyName("last-modifier", text);
        if (key.equals("policyName")) return names.maskPolicyName("policy", text);
        if (key.equals("objectName")) return "UNKNOWN".equals(text) ? text : names.maskPolicyName("object", text);
        if (key.equals("comment") || key.equals("commentPreview")) return "Withheld in AIView";
        // S12 merge shape (PolicyMergeShape): closed words and rule numbers pass; the carried name, comment and description are operator text.
        if (Set.of("carriedName", "carriedComment", "carriedDescription").contains(key)) return "Withheld in AIView";
        if (key.equals("carriedNote")) return PolicyMergeShape.LIMIT_NOTE.equals(text) ? text : "UNKNOWN";
        if (key.equals("descriptionNote")) return PolicyMergeShape.DESCRIPTION_NOTE.equals(text) ? text : "UNKNOWN";
        if (key.equals("profileNote")) return PolicyMergeShape.PROFILE_NOTE.equals(text) ? text : "UNKNOWN";
        if (key.equals("shapeStatus")) return Set.of(PolicyMergeShape.PROPOSED, PolicyMergeShape.NOT_EVALUABLE).contains(text) ? text : "UNKNOWN";
        if (key.equals("shapeReason")) return PolicyMergeShape.REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("cellName")) return PolicyMerge.CELLS.contains(text) ? text : "UNKNOWN";
        if (key.equals("mergeSteps")) return text.matches("[A-Za-z0-9 #,.;:()'/_{}@-]{1,600}") ? text : "UNKNOWN";
        if (key.equals("sourceName")) return names.maskDeviceName(text, null);
        if (key.equals("containerName")) return names.maskDomainName(text);
        // Palo Alto inventory scopes (contract 3.8): the kind is a closed word, the name is a device-group name except the fixed word.
        if (key.equals("scopeKind")) return Set.of("SHARED", "DEVICE_GROUP").contains(text) ? text : "UNKNOWN";
        if (key.equals("scopeName")) return text.equals("Shared") ? text : names.maskDomainName(text);
        if (key.equals("inventoryReason")) return PolicyQueryService.PAN_INVENTORY_REASONS.contains(text) ? text : "UNKNOWN";
        if (key.equals("inventoryNote")) return PolicyQueryService.PAN_INVENTORY_NOTE.equals(text) ? text : "UNKNOWN";
        if (key.equals("countsNote")) return PolicyInsights.PAN_OBJECTS_NOTE.equals(text) ? text : "UNKNOWN";
        if (key.equals("attemptStatus") || key.equals("inventoryStatus"))
            return Set.of("RESOLVED", "COLLECTION_FAILED", "UNKNOWN").contains(text) ? text : "UNKNOWN";
        if (key.equals("permissivenessLevel")) return Set.of("Low", "Medium", "High", "Unknown").contains(text) ? text : "Unknown";
        if (key.equals("level")) return Set.of("zero", "low", "medium", "high").contains(text) ? text : "UNKNOWN";
        if (key.equals("source")) return Set.of("device", "mds", "Shared", "CP access layer", "CP NAT rulebase",
                "ASA access-group", "ASA NAT", "ASA implicit", "ASA not evaluated",
                "FGT firewall policy", "FGT implicit", "FGT NAT", "FGT not evaluated").contains(text) ? text : names.maskDomainName(text);
        if (key.equals("type") || key.equals("status") || key.equals("vendor") || key.equals("action") || key.equals("syncStatus") || key.equals("policyKind"))
            return ENUMS.contains(text) ? text : "UNKNOWN";
        if (key.equals("actionClass")) return PolicyNormalization.ACTION_CLASSES.contains(text) ? text : "OTHER";
        // FortiGate logtraffic values (a fixed CLI vocabulary): all, utm, disable.
        if (key.equals("log")) return ENUMS.contains(text) || Set.of("all", "utm", "disable").contains(text)
                || text.matches("start=(yes|no|UNKNOWN), end=(yes|no|UNKNOWN)") ? text : "UNKNOWN";
        if (key.equals("values") && (text.matches("(?:port|source-port|icmp-type|icmp-code|protocol/(?:tcp|udp)/(?:port|source-port)): [0-9,<>*:/ -]+")
                || text.matches("protocol: (tcp|udp|icmp|icmp6|sctp|other|dce-rpc|rpc|[0-9]{1,3})")
                || text.matches("native-type: [A-Za-z][A-Za-z0-9_-]{0,63}") || text.equals("gateway-addresses: complete") || text.matches("mask-length[46]: [0-9]{1,3}") || text.matches("color: color[0-9]+"))) return text;
        if (key.equals("values") && text.matches("(?:(?:ipv4-address|gateway-ipv4|ipv4-address-first|ipv4-address-last|subnet4|subnet-mask|ip-netmask|ip-range|ip-address-first|ip-address-last): )?[0-9./ -]+"))
            return ips.maskText(text);
        return names.maskPolicyName(key, text);
    }
    /** The objects a body carries beside its rules: a list of rows ("objects", the insight detail's "ruleObjects") or a snapshot's map by id. */
    private static Set<String> withObjectIds(Map<?, ?> body, Set<String> known) {
        Set<String> out = known;
        for (String key : List.of("objects", "ruleObjects")) {
            Object objects = body.get(key);
            if (!(objects instanceof List<?>) && !(objects instanceof Map<?, ?>)) continue;
            if (out == known) out = new HashSet<>(known);
            if (objects instanceof Map<?, ?> byId) for (Object id : byId.keySet()) out.add(String.valueOf(id));
            else for (Object row : (List<?>) objects) if (row instanceof Map<?, ?> object && object.get("id") instanceof String id) out.add(id);
        }
        return out;
    }

    /**
     * A value of a reference extra ({@code Extra.SCHEDULE}, {@code TUNNEL}, {@code OBJECTS}): the id of an object of the stored
     * policy (that object's name is masked in the object list) or a vendor word passes; every other text is a name and reads as a
     * pseudonym. {@code OBJECTS} holds ids only, so there the object id form is enough. The stored rule history carries
     * {@code {id, name}} pairs: there a name beside an id says the id was an object.
     */
    private static Object reference(Object value, Extra rule, String field, TopologyNamePseudonymizer names, Set<String> objectIds) {
        if (value == null || value instanceof Boolean || value instanceof Number) return value;
        if (value instanceof List<?> list) return list.stream().map(item -> reference(item, rule, field, names, objectIds)).toList();
        Set<String> words = rule == Extra.SCHEDULE ? SCHEDULE_WORDS : OBJECT_WORDS;
        if (value instanceof String text)
            return text.isEmpty() || words.contains(text) || objectIds.contains(text)
                    || rule == Extra.OBJECTS && OBJECT_ID.matcher(text).matches()
                    ? text : names.maskPolicyName(referenceNamespace(field), text);
        if (!(value instanceof Map<?, ?> reference)) return WITHHELD;
        Map<String, Object> out = new LinkedHashMap<>();
        boolean stored = reference.get("name") instanceof String name && !name.equals(UNRESOLVED_OBJECT)
                && reference.get("id") instanceof String id && OBJECT_ID.matcher(id).matches();
        if (reference.containsKey("id"))
            out.put("id", stored ? reference.get("id") : reference(reference.get("id"), rule, field, names, objectIds));
        if (reference.containsKey("name")) out.put("name", !(reference.get("name") instanceof String name) ? WITHHELD
                : words.contains(name) ? name : names.maskPolicyName(storedNameNamespace(field), name));
        return out;
    }

    /** The pseudonym namespace of a name a rule extra holds in place of an object id. */
    private static String referenceNamespace(String field) {
        return switch (field) {
            case "time", "schedule" -> "schedule";
            case "vpn" -> "vpn";
            default -> "object";
        };
    }

    /**
     * The namespace of an object's name in a stored history pair: the one the object list gives that object, so a schedule or a
     * tunnel reads the same on every page. Check Point lists a time object as "time" and a VPN community as "unresolved".
     */
    private static String storedNameNamespace(String field) {
        return switch (field) {
            case "schedule" -> "schedule";
            case "time" -> "time";
            case "vpn" -> "unresolved";
            default -> "name";
        };
    }

    /**
     * Local gateway coverage (PolicyGatewayCoverageService): per vendor a closed state word, counts, and per gateway a device
     * pseudonym (the inventory hostname, never an id), a closed reason word and a collection time; nothing else survives.
     */
    private static final Set<String> GATEWAY_VENDORS = Set.of("cisco_asa", "fortinet");
    private static Object maskGatewayCoverage(Object value, TopologyNamePseudonymizer names) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> vendors)) return out;
        for (var entry : vendors.entrySet()) {
            String vendor = String.valueOf(entry.getKey());
            if (!GATEWAY_VENDORS.contains(vendor) || !(entry.getValue() instanceof Map<?, ?> one)) continue;
            Map<String, Object> masked = new LinkedHashMap<>();
            masked.put("state", Set.of("READY", "NOT_READ_YET").contains(String.valueOf(one.get("state"))) ? one.get("state") : "UNKNOWN");
            for (String count : List.of("enrolled", "listed", "noStoredConfiguration", "notReadable", "more"))
                if (one.get(count) instanceof Number n) masked.put(count, n);
            if (one.get("gateways") instanceof List<?> gateways) {
                List<Map<String, Object>> rows = new ArrayList<>();
                for (Object gateway : gateways) {
                    if (!(gateway instanceof Map<?, ?> row)) continue;
                    Map<String, Object> projected = new LinkedHashMap<>();
                    Object name = row.get("name");
                    projected.put("name", name instanceof String text && !text.isEmpty() ? "UNKNOWN".equals(text) ? text : names.maskDeviceName(text, null) : "UNKNOWN");
                    Object reason = row.get("reason");
                    projected.put("reason", Set.of(LocalFirewallPolicyService.NO_STORED_CONFIGURATION, LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE).contains(reason) ? reason : "UNKNOWN");
                    Object lastRunAt = row.get("lastRunAt");
                    String instant = null;
                    if (lastRunAt instanceof String text) { try { instant = java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { /* unreadable time: absent */ } }
                    projected.put("lastRunAt", instant);
                    rows.add(projected);
                }
                masked.put("gateways", rows);
            }
            out.put(vendor, masked);
        }
        return out;
    }
    /** Rule detail coverage days (RouLedgerRuleDetail): a date, a closed word, a clamped count and a closed basis; nothing else survives. */
    private static List<Map<String, Object>> maskCoverageDays(Object value) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!(value instanceof List<?> items)) return out;
        for (Object item : items) {
            if (!(item instanceof Map<?, ?> row)) continue;
            Map<String, Object> entry = new LinkedHashMap<>();
            Object day = row.get("day");
            String date = null;
            if (day instanceof String text && text.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) {
                try { date = java.time.LocalDate.parse(text).toString(); } catch (RuntimeException invalid) { date = null; }
            }
            entry.put("day", date);
            entry.put("word", closedWord(row.get("word"), RouLedgerRuleDetail.COVERAGE_WORDS));
            entry.put("missingGateways", row.get("missingGateways") instanceof Number n ? (int) Math.max(0L, Math.min(Integer.MAX_VALUE, n.longValue())) : 0);
            entry.put("basis", closedWord(row.get("basis"), RouLedgerRuleDetail.COVERAGE_BASES));
            out.add(entry);
        }
        return out;
    }

    /**
     * The removed rules of the ledger summary (RouLedgerRemovedRules): ledger days, clamped counts and the rule label pass; the label goes through
     * the rule pseudonym like every other rule name. Nothing else survives, and an unreadable block stays {@code unreadable}.
     */
    private static Map<String, Object> maskRemovedRules(Object value, TopologyNamePseudonymizer names) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> block)) { out.put("unreadable", true); return out; }
        if (Boolean.TRUE.equals(block.get("unreadable"))) { out.put("unreadable", true); return out; }
        List<Map<String, Object>> rules = new ArrayList<>();
        if (block.get("rules") instanceof List<?> items) for (Object item : items) {
            if (!(item instanceof Map<?, ?> row)) continue;
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("label", row.get("label") instanceof String text && !text.isBlank() ? maskRuleName(text, names) : null);
            for (String day : List.of("removedOn", "addedOn", "lastSeenInLogs", "keptUntil")) entry.put(day, ledgerDay(row.get(day)));
            for (String count : List.of("daysSeen", "flowCount", "coveredDays"))
                entry.put(count, row.get(count) instanceof Number n ? Math.max(0L, n.longValue()) : null);
            entry.put("identityFallback", Boolean.TRUE.equals(row.get("identityFallback")));
            rules.add(entry);
        }
        out.put("rules", rules);
        out.put("notShown", block.get("notShown") instanceof Number n ? Math.max(0L, n.longValue()) : 0L);
        out.put("removalRetentionDays", block.get("removalRetentionDays") instanceof Number n ? Math.max(0L, n.longValue()) : null);
        return out;
    }

    /** The earlier-removed-rule-of-the-same-name hint of the rule detail (RouLedgerRuleDetail): a ledger day and a clamped count, no name; anything else reads as no hint. */
    private static Map<String, Object> maskSameNameHint(Object value) {
        if (!(value instanceof Map<?, ?> hint)) return null;
        String day = ledgerDay(hint.get("removedOn"));
        if (day == null || !(hint.get("count") instanceof Number n)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("removedOn", day);
        out.put("count", (int) Math.max(0L, Math.min(Integer.MAX_VALUE, n.longValue())));
        return out;
    }

    private static String ledgerDay(Object value) {
        if (!(value instanceof String text) || !text.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) return null;
        try { return java.time.LocalDate.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
    }

    /** Rule detail word histogram: only the closed words are keys, each count clamped to a non-negative int. */
    /**
     * The distinct-rule summary of the catalog (PolicyDistinctRules.view): states, closed reason words, counts, an ISO time and the
     * opaque source id pass; any other field is dropped. It holds no name, so aiview sees the same counts.
     */
    private static Map<String, Object> maskDistinctRules(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> view)) return out;
        out.put("state", closedWord(view.get("state"), DISTINCT_STATES));
        out.put("reason", closedWord(view.get("reason"), DISTINCT_REASONS));
        out.put("countedAt", instantText(view.get("countedAt")));
        out.put("stale", Boolean.TRUE.equals(view.get("stale")));
        out.put("lastPassFailed", Boolean.TRUE.equals(view.get("lastPassFailed")));
        var sources = new java.util.ArrayList<Map<String, Object>>();
        if (view.get("sources") instanceof List<?> rows) for (Object item : rows) {
            if (!(item instanceof Map<?, ?> row)) continue;
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("sourceId", row.get("sourceId") instanceof String id ? id : null);
            one.put("vendor", closedWord(row.get("vendor"), Set.of("CP", "PAN")));
            one.put("rulebase", closedWord(row.get("rulebase"), Set.of("ACCESS", "NAT", "OTHER")));
            one.put("state", closedWord(row.get("state"), DISTINCT_STATES));
            one.put("reason", closedWord(row.get("reason"), DISTINCT_REASONS));
            for (String count : List.of("distinct", "stored", "withoutRuleId"))
                one.put(count, row.get(count) instanceof Number n ? (int) Math.max(0L, Math.min(Integer.MAX_VALUE, n.longValue())) : null);
            sources.add(one);
        }
        out.put("sources", sources);
        return out;
    }
    private static final Set<String> DISTINCT_STATES = Set.of("COUNTED", "NOT_COUNTED_YET", "UNKNOWN");
    private static final Set<String> DISTINCT_REASONS = Set.of(PolicyDistinctRules.COUNT_FAILED, PolicyDistinctRules.INCONSISTENT);
    private static String instantText(Object value) {
        if (!(value instanceof String text)) return null;
        try { return java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { return null; }
    }

    private static Map<String, Object> maskCoverageWordCounts(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> counts)) return out;
        counts.forEach((k, v) -> {
            String word = String.valueOf(k);
            if (!RouLedgerRuleDetail.COVERAGE_WORDS.contains(word)) return;
            out.put(word, v instanceof Number n ? (int) Math.max(0L, Math.min(Integer.MAX_VALUE, n.longValue())) : 0);
        });
        return out;
    }

    /** The calendar facts of a counted window: the three booleans and a non-negative span; null when the value is not that shape (never "no month end"). */
    private static Map<String, Object> maskCalendarFacts(Object value) {
        if (!(value instanceof Map<?, ?> facts)) return null;
        if (!(facts.get("monthEnd") instanceof Boolean month && facts.get("quarterEnd") instanceof Boolean quarter && facts.get("yearEnd") instanceof Boolean year
                && facts.get("spanDays") instanceof Number span)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("monthEnd", month); out.put("quarterEnd", quarter); out.put("yearEnd", year);
        out.put("spanDays", (int) Math.max(0L, Math.min(Integer.MAX_VALUE, span.longValue())));
        return out;
    }

    /** I9 schedule sub-kind histogram: only the three closed sub-kind words survive, each count clamped to a non-negative int. */
    private static Map<String, Object> maskScheduleSubKindCounts(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!(value instanceof Map<?, ?> counts)) return out;
        for (String subKind : PolicyInsights.I9_SUB_KINDS) {
            Object count = counts.get(subKind);
            out.put(subKind, count instanceof Number n ? (int) Math.max(0L, Math.min(Integer.MAX_VALUE, n.longValue())) : 0);
        }
        return out;
    }

    private static Map<String, Object> maskMergesRefused(Map<?, ?> refused) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String word : PolicyProposalMerges.REFUSALS) {
            out.put(word, refused.get(word) instanceof Number n ? n : 0);
        }
        return out;
    }

    /** Closed AIView projection for the Rule Recertification seam descriptor (available boolean only). */
    private static Map<String, Object> maskRecertificationSeam(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", value instanceof Map<?, ?> map && Boolean.TRUE.equals(map.get("available")));
        return out;
    }

    /** Closed AIView projection for a rule's derived Recertification badge and V208 manager-change hint (lane R-7). */
    private static Map<String, Object> maskRecertificationBadge(Object value, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips) {
        if (!(value instanceof Map<?, ?> badge)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        String state = badge.get("recertificationState") instanceof String s && PolicyRecertificationBridge.STATES.contains(s)
                ? s : "UNKNOWN";
        out.put("recertificationState", state);
        if (badge.get("recertificationReason") != null) {
            out.put("recertificationReason", badge.get("recertificationReason") instanceof String r
                    && PolicyRecertificationBridge.validReasonToken(r) ? r : "UNKNOWN");
        }
        if (badge.get("attributionState") != null) {
            String attr = String.valueOf(mask(badge.get("attributionState"), "attributionState", names, ips));
            out.put("attributionState", attr);
            if (("VENDOR_STAMPED".equals(attr) || "MATCHED".equals(attr)) && badge.get("actorName") instanceof String actor
                    && !actor.isBlank()) {
                out.put("actorName", mask(actor, "actorName", names, ips));
            }
            if ("UNKNOWN".equals(attr) && badge.get("actorReason") != null) {
                out.put("actorReason", mask(badge.get("actorReason"), "actorReason", names, ips));
            }
        }
        return out;
    }

    /** Project only the merge row and rule-reference fields; never recurse into arbitrary extensions. */
    private static List<Map<String, Object>> maskMerges(List<?> steps, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object item : steps) {
            if (!(item instanceof Map<?, ?> step)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("surviving", maskMergeRuleRef(step.get("surviving"), names));
            row.put("merged", maskMergeRuleRef(step.get("merged"), names));
            row.put("differingCell", closedWord(step.get("differingCell"), PolicyMerge.CELLS));
            Object result = step.get("result");
            row.put("result", result instanceof String word
                    && (PolicyMerge.MERGE_CANDIDATE.equals(word) || PolicyProposalMerges.REFUSALS.contains(word))
                    ? word : "UNKNOWN");
            row.put("reason", closedWord(step.get("reason"), Set.of(PolicyMerge.BUDGET)));
            row.put("accepted", Boolean.TRUE.equals(step.get("accepted")));
            row.put("equivalence", closedWord(step.get("equivalence"), MERGE_EQUIVALENCE));
            if (step.get("shape") != null) row.put("shape", mask(step.get("shape"), "mergeShape", names, ips));
            out.add(row);
        }
        return List.copyOf(out);
    }

    private static final String WITHHELD = "Withheld in AIView";

    /**
     * Cleanup workflows step 4: the consolidation discovery of {@link PolicyConsolidation}. Closed words, counts, rule
     * references and rule numbers pass; every carried name, comment, description and tag is withheld.
     */
    private static Map<String, Object> maskConsolidation(Object value, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        if (!(value instanceof Map<?, ?> in)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("offered", in.get("offered") instanceof Number n ? n : 0);
        out.put("notEvaluable", in.get("notEvaluable") instanceof Number n ? n : 0);
        out.put("evaluatedRules", in.get("evaluatedRules") instanceof Number n ? n : 0);
        Map<String, Object> excluded = new LinkedHashMap<>();
        if (in.get("excluded") instanceof Map<?, ?> map) {
            for (String word : PolicyConsolidation.EXCLUSIONS) if (map.get(word) instanceof Number n) excluded.put(word, n);
        }
        out.put("excluded", excluded);
        out.put("budgetStopped", Boolean.TRUE.equals(in.get("budgetStopped")));
        out.put("emptyReason", closedWord(in.get("emptyReason"), PolicyConsolidation.EMPTY_REASONS));
        out.put("groupsNote", moreWord(in.get("groupsNote")));
        List<Map<String, Object>> groups = new ArrayList<>();
        if (in.get("groups") instanceof List<?> list) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> g)) continue;
                Map<String, Object> row = new LinkedHashMap<>();
                if (g.get("groupId") instanceof String id) row.put("groupId", id);
                if (g.get("sectionId") instanceof String id) row.put("sectionId", id);
                row.put("differingCell", closedWord(g.get("differingCell"), PolicyConsolidation.DIMENSIONS));
                row.put("identityBased", Boolean.TRUE.equals(g.get("identityBased")));
                row.put("status", closedWord(g.get("status"), Set.of(PolicyConsolidation.OFFERED, PolicyConsolidation.NOT_EVALUABLE)));
                row.put("reason", closedWord(g.get("reason"), PolicyConsolidation.GROUP_REASONS));
                row.put("memberCount", g.get("memberCount") instanceof Number n ? n : 0);
                List<Map<String, Object>> members = new ArrayList<>();
                if (g.get("members") instanceof List<?> ms) for (Object m : ms) members.add(maskMergeRuleRef(m, names));
                row.put("members", members);
                row.put("membersNote", moreWord(g.get("membersNote")));
                row.put("placement", closedWord(g.get("placement"), PolicyConsolidation.PLACEMENTS));
                row.put("crossedRules", g.get("crossedRules") instanceof Number n ? n : 0);
                row.put("droppedMembers", g.get("droppedMembers") instanceof Number n ? n : 0);
                row.put("narrowedMembers", g.get("narrowedMembers") instanceof Number n ? n : 0);
                row.put("competingGroups", g.get("competingGroups") instanceof Number n ? n : 0);
                if (g.get("shape") instanceof Map<?, ?> shape) row.put("shape", maskConsolidationShape(shape, names, ips));
                groups.add(row);
            }
        }
        out.put("groups", groups);
        return out;
    }

    private static String moreWord(Object value) {
        return value == null ? null : value instanceof String note && note.matches("\\+[0-9]+ more") ? note : "UNKNOWN";
    }

    private static Map<String, Object> maskConsolidationShape(Map<?, ?> shape, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("shapeStatus", closedWord(shape.get("shapeStatus"), Set.of(PolicyMergeShape.PROPOSED, PolicyMergeShape.NOT_EVALUABLE)));
        out.put("groupSize", shape.get("groupSize") instanceof Number n ? n : 0);
        out.put("groupSentence", shape.get("groupSentence") instanceof String s && s.matches("[0-9]+ rules can merge") ? s : "UNKNOWN");
        out.put("differingCell", closedWord(shape.get("differingCell"), PolicyConsolidation.DIMENSIONS));
        List<String> steps = new ArrayList<>();
        if (shape.get("mergeSteps") instanceof List<?> list) {
            for (Object step : list) steps.add(step instanceof String s && s.matches("[A-Za-z0-9 #,.;:()'/_{}@-]{1,600}") ? s : "UNKNOWN");
        }
        out.put("mergeSteps", steps);
        out.put("memberRuleIds", shape.get("memberRuleIds") instanceof List<?> ids
            ? ids.stream().filter(String.class::isInstance).map(String.class::cast).toList() : List.of());
        out.put("memberNumbers", shape.get("memberNumbers") instanceof List<?> nums
            ? nums.stream().filter(Number.class::isInstance).toList() : List.of());
        for (String text : List.of("carriedName", "carriedComment", "carriedDescription")) {
            out.put(text, shape.get(text) instanceof String s && !s.isEmpty() ? WITHHELD : "");
        }
        out.put("carriedTags", shape.get("carriedTags") instanceof List<?> tags && !tags.isEmpty() ? List.of(WITHHELD) : List.of());
        out.put("nameCollision", Boolean.TRUE.equals(shape.get("nameCollision")));
        List<String> notes = new ArrayList<>();
        if (shape.get("notes") instanceof List<?> list) {
            for (Object note : list) notes.add(note instanceof String s && PolicyConsolidation.SHAPE_NOTES.contains(s) ? s : "UNKNOWN");
        }
        out.put("notes", notes);
        List<Map<String, Object>> cells = new ArrayList<>();
        if (shape.get("mergeCells") instanceof List<?> list) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> cell)) continue;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("cellName", closedWord(cell.get("cellName"), PolicyMerge.CELLS));
                row.put("refs", mask(cell.get("refs"), "refs", names, ips));
                cells.add(row);
            }
        }
        out.put("mergeCells", cells);
        if (shape.get("mergedSourceIdentities") instanceof List<?> users) out.put("mergedSourceIdentities", users.isEmpty() ? List.of() : List.of(WITHHELD));
        out.put("action", shape.get("action") instanceof String s && s.matches("[A-Za-z0-9 _-]{1,40}") ? s : "UNKNOWN");
        out.put("log", shape.get("log") instanceof String s && s.matches("[A-Za-z0-9 _-]{1,40}") ? s : "UNKNOWN");
        return out;
    }

    /** Closed-structure AIView projection for {@code crossedProof} rows on Insights and proposal preview steps. */
    private static List<Map<String, Object>> maskCrossedProof(List<?> items, TopologyNamePseudonymizer names) {
        List<Map<String, Object>> out = new ArrayList<>(items.size());
        for (Object item : items) {
            if (!(item instanceof Map<?, ?> row)) continue;
            Map<String, Object> entry = new LinkedHashMap<>();
            if (row.get("ruleId") instanceof String id) entry.put("ruleId", id);
            if (row.containsKey("ruleName")) {
                entry.put("ruleName", row.get("ruleName") instanceof String name ? maskRuleName(name, names) : "UNKNOWN");
            }
            if (row.containsKey("ruleNumber")) {
                entry.put("ruleNumber", row.get("ruleNumber") instanceof Number n ? n : 0);
            }
            entry.put("crossedReason", row.get("crossedReason") instanceof String reason
                    && PolicyReorder.CROSSED_REASONS.contains(reason) ? reason : "UNKNOWN");
            entry.put("inspectionChanges", Boolean.TRUE.equals(row.get("inspectionChanges")));
            out.add(entry);
        }
        return List.copyOf(out);
    }

    private static Map<String, Object> maskMergeRuleRef(Object value, TopologyNamePseudonymizer names) {
        if (!(value instanceof Map<?, ?> ref)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        if (ref.get("ruleId") instanceof String id) out.put("ruleId", id);
        out.put("ruleName", ref.get("ruleName") instanceof String name ? maskRuleName(name, names) : "UNKNOWN");
        out.put("ruleNumber", ref.get("ruleNumber") instanceof Number n ? n : 0);
        return out;
    }

    private static String maskRuleName(String name, TopologyNamePseudonymizer names) {
        return name.isEmpty() || "UNKNOWN".equals(name) ? name : names.maskPolicyName("rule", name);
    }

    private static String closedWord(Object value, Collection<String> words) {
        if (value == null) return null;
        return value instanceof String word && words.contains(word) ? word : "UNKNOWN";
    }

    /** A blocker-split row (PolicyBlockerSplit): numbers and fixed schema tokens only; each token is re-checked against its closed vocabulary or pattern. */
    private static Map<String, Object> blockerSplitRow(Map<?, ?> row) {
        Map<String, Object> out = new LinkedHashMap<>();
        String cls = String.valueOf(row.get("class")), cell = String.valueOf(row.get("cell")), status = String.valueOf(row.get("status")),
            type = String.valueOf(row.get("type")), nativeType = String.valueOf(row.get("nativeType"));
        out.put("class", HYGIENE_REASONS.contains(cls) ? cls : "UNKNOWN");
        out.put("cell", PolicyBlockerSplit.CELLS.contains(cell) || cell.matches("extra:[a-z0-9/_-]{1,60}") || cell.equals("extra:UNKNOWN") ? cell : "UNKNOWN");
        out.put("status", PolicyBlockerSplit.STATUSES.contains(status) ? status : "UNKNOWN");
        out.put("type", splitTypeToken(type) || "MISSING".equals(type) ? type : "UNKNOWN");
        out.put("nativeType", splitTypeToken(nativeType) ? nativeType : "UNKNOWN");
        out.put("partialPrior", row.get("partialPrior") instanceof Boolean b ? b : "UNKNOWN");
        out.put("blockers", row.get("blockers") instanceof Number n ? n : 0);
        out.put("blockedRules", row.get("blockedRules") instanceof Number n ? n : 0);
        return out;
    }
    /**
     * A vendor schema type token the AIView split may show: a known enum, a Check Point {@code Cpmi*} class name, or a
     * lowercase word list joined by hyphens with no digits (e.g. {@code external-list}, {@code access-role}). A token
     * with a digit, a dot, a space or an upper-case letter outside {@code Cpmi*} (the shape of a hostname or a
     * pseudonym such as FW-TANGO-04) reads UNKNOWN.
     */
    private static boolean splitTypeToken(String token) {
        return ENUMS.contains(token) || "NONE".equals(token) || "UNKNOWN".equals(token)
            || token.matches("Cpmi[A-Za-z]{1,36}") || token.matches("[a-z]{1,20}(?:-[a-z]{1,20}){0,3}");
    }
    static String maskedRuleName(String name, TopologyNamePseudonymizer names) {
        return name.isEmpty() ? name : names.maskPolicyName("rule", name);
    }
    static String maskedSectionName(String section, TopologyNamePseudonymizer names) {
        return section.isEmpty() || FIXED_SECTION_NAMES.contains(section) ? section : names.maskPolicyName("section", section);
    }
    /** The pseudonym the policy screens give the same object, "not " before it for a negated cell. */
    static String maskedObjectName(PolicyRiskyMonthName object, TopologyNamePseudonymizer names) {
        String name = "any".equals(object.kind()) ? "ANY" : "UNKNOWN".equals(object.name()) ? "UNKNOWN"
            : names.maskPolicyName(objectNameType(object.kind()), object.name());
        return object.negated() ? "not " + name : name;
    }

    private static String objectNameType(String type) {
        return switch (type) {
            case "host", "network", "address-range" -> "address";
            case "group-with-exclusion" -> "group";
            case "service-tcp", "service-udp", "service-icmp", "service-icmp6", "service-other", "service-sctp", "service-dce-rpc", "service-rpc" -> "service";
            default -> type;
        };
    }

    public static String failureCode(String text) {
        String code = text.contains(": ") ? text.substring(text.lastIndexOf(": ") + 2) : text;
        if (Set.of("INLINE_LAYER_NAME_MISSING", "COLLECTION_PENDING", "THROTTLED", "VENDOR_NAME_NOT_UNIQUE",
            "FGT_CONFIG_UNBALANCED", "FGT_DEFAULTS_UNPROVEN", "FGT_UNSUPPORTED_MODE", "ASA_UNSUPPORTED_MODE", "ASA_NAT_SECTION2_ORDER_UNPROVEN").contains(code)) return code;
        // Reuse the reason allowlist; unrecognized text remains withheld.
        String safe = safeReason("policy: " + code);
        return safe.startsWith("COLLECTION_FAILED: ") ? safe.substring("COLLECTION_FAILED: ".length())
            : "COLLECTION_FAILED";
    }

    private static final Set<String> OBJECT_USAGE_REASONS = Set.of("any", "negated cell", "not matchable", "unresolved object", "group cycle or depth limit",
        "snapshot collection incomplete", "work budget exceeded", "object limit", "a member is not matchable", "enclosing group not resolved",
        "object not in snapshot", "member object not in snapshot", "a member is not resolved", "group with exclusion operands not in snapshot", "exclusion operand not resolved", "excluded by an except operand",
        "dynamic or unsupported object type", "empty or dynamic group", "missing address values", "missing service values",
        PolicyHygiene.ACCESS_ROLE_CONSTRAINT, "ambiguous object values", "unsupported object members", PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE);
    private static String objectUsageReason(String text) {
        if (OBJECT_USAGE_REASONS.contains(text) || ENGINE_FIXED_REASON.matcher(text).matches()) return text;
        String prefix = "rule cannot be evaluated: ";
        if (text.startsWith(prefix)) return PolicyLookup.REASONS.contains(text.substring(prefix.length())) || HYGIENE_REASONS.contains(text.substring(prefix.length())) ? text : "rule cannot be evaluated";
        return "UNKNOWN";
    }
    /**
     * Object reasons the lookup engine writes that hold no identity and no free text: the ROU-10 sentence with its row count
     * (a decimal of 1 to 18 digits, never a sign, separator or other character; OfflineAnalysis.Usage ENGINE_OWN_PREFIX/SUFFIX, a test
     * fails if the two ever differ), the unattributable-flows sentence (Usage LOG_GAP), and the two port-value texts of a service
     * object. Exact match only, never a prefix.
     */
    private static final java.util.regex.Pattern ENGINE_FIXED_REASON = java.util.regex.Pattern.compile(
        "the log gives [0-9]{1,18} rows to another rule while the lookup engine decides this rule"
        + "|the log names this rule for flows that could not be attributed \\(IPv6 or a protocol other than TCP or UDP\\)"
        + "|unsupported port expression|invalid port range");
    private static String safeReason(String text) {
        if (Set.of("INLINE_LAYER_NAME_MISSING", "COLLECTION_PENDING", "THROTTLED", "VENDOR_NAME_NOT_UNIQUE",
            "FGT_CONFIG_UNBALANCED", "FGT_DEFAULTS_UNPROVEN", "FGT_UNSUPPORTED_MODE", "ASA_UNSUPPORTED_MODE", "ASA_NAT_SECTION2_ORDER_UNPROVEN").contains(text)) return text;
        int delimiter = text.lastIndexOf(": ");
        if (delimiter < 0) return "COLLECTION_FAILED";
        String code = text.substring(delimiter + 2);
        if (!code.matches("(?:HTTP_[0-9]{3}|API_ERROR_[0-9]{1,6}|EXIT_[0-9]+|FAILED_[A-Za-z]+|THROTTLED|TIMEOUT|STREAMING_TIMEOUT|API_SESSION_PRESSURE|SIZE_LIMIT|JOB_DEADLINE|LEASE_LOST|POLICY_GATE_UNAVAILABLE|PANORAMA_TARGET_NOT_FOUND|PANORAMA_COLLECTOR_NOT_WIRED|POLICY_REQUEST_NOT_FOUND|DISCOVERY_RUN_NOT_FOUND|POLICY_SOURCE_NOT_ELIGIBLE|CREDENTIAL_UNRESOLVABLE|CREDENTIAL_UNUSABLE|TRANSPORT_NOT_REGISTERED|TLS_TARGET_UNRESOLVABLE|TRANSPORT_FAILED|INTERRUPTED|XML_PARSE_OR_SIZE_FAILED|API_RESPONSE_ERROR|INVALID_OR_INCOMPLETE_RESPONSE|VENDOR_NAME_NOT_UNIQUE|ChannelFailed|TimedOut|HostKeyRejected|AuthenticationFailed)"))
            return "COLLECTION_FAILED";
        var target = java.util.regex.Pattern.compile("target=([a-f0-9-]{36}|(?:source|manager|mds|pan|run|layer)-[0-9]+)(?=: )").matcher(text);
        if (!target.find()) return "COLLECTION_FAILED: " + code;
        String step = "preflight";
        for (String label : List.of("show-domains", "show-packages", "show-access-rulebase", "show-nat-rulebase", "show devicegroups", "show dg-hierarchy", "shared", "authentication", "credential resolution", "PANORAMA_TARGET", "connect", "access"))
            if (text.startsWith(label) || text.contains(" " + label + " ")) { step = label; break; }
        if (text.startsWith("device group ")) {
            var group = java.util.regex.Pattern.compile("^device group ([a-f0-9-]{36}) ").matcher(text);
            step = group.find() ? "DG " + group.group(1) : "DG";
        }
        return (text.startsWith("PARTIAL_SNAPSHOT ") ? "PARTIAL_SNAPSHOT " : "") + step + " target=" + target.group(1) + ": " + code;
    }

    /**
     * Fail-closed AIView projection of an S12 {@code mergeObservation} map: only closed observation words, opaque rule ids,
     * rule numbers and masked/uuid rule keys survive; any unknown field or free-text value is dropped or collapsed to {@code UNKNOWN}.
     */
    /**
     * Fail-closed AIView projection of a Broad-rule risk ranking ({@link PolicyBroadRisk}, Flow 9a): ranks and points as numbers, closed
     * reason codes with their fixed words (a word that is not one of the table's own reads as the code alone), closed state words and
     * ISO times. No name, address or object text is in the ranking to begin with; this keeps it that way.
     */
    private static Object maskBroadRisk(Object value) {
        if (!(value instanceof Map<?, ?> raw)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        for (String number : List.of("rank", "of", "points", "zoneMatrixVersion")) out.put(number, raw.get(number) instanceof Number n ? n.intValue() : null);
        List<Map<String, Object>> reasons = new ArrayList<>();
        if (raw.get("reasons") instanceof List<?> list) for (Object entry : list) {
            if (!(entry instanceof Map<?, ?> m) || !(m.get("code") instanceof String code) || !PolicyBroadRisk.REASON_CODES.contains(code)) continue;
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("code", code);
            Object word = m.get("word");
            boolean fixed = word instanceof String w && PolicyBroadRisk.REASON_WORDS.contains(w);
            r.put("word", fixed ? word : code);
            r.put("points", m.get("points") instanceof Number n ? n.intValue() : 0);
            reasons.add(r);
        }
        out.put("reasons", reasons);
        out.put("zoneMatrixState", raw.get("zoneMatrixState") instanceof String s && PolicyBroadRisk.ZM_STATES.contains(s) ? s : PolicyBroadRisk.ZM_UNREADABLE);
        out.put("zoneMatrixRuleState", raw.get("zoneMatrixRuleState") instanceof String s && PolicyBroadRisk.RULE_ZM_STATES.contains(s) ? s : PolicyBroadRisk.RULE_NOT_ASSESSED);
        out.put("serviceState", raw.get("serviceState") instanceof String s && PolicyBroadRisk.SERVICE_STATES.contains(s) ? s : PolicyBroadRisk.SERVICE_NOT_READABLE);
        for (String time : List.of("zoneMatrixRunAt", "zoneMatrixSnapshotAt")) {
            String shown = null;
            if (raw.get(time) instanceof String text) { try { shown = java.time.Instant.parse(text).toString(); } catch (RuntimeException invalid) { shown = null; } }
            out.put(time, shown);
        }
        return out;
    }

    private static Object maskMergeObservation(Object value, TopologyNamePseudonymizer names) {
        if (!(value instanceof Map<?, ?> raw)) return Map.of();
        Map<String, Object> out = new LinkedHashMap<>();
        String newObs = raw.get("newRuleObservation") instanceof String s
                && PolicyProposalObservation.MERGE_NEW_RULE_OBSERVATIONS.contains(s) ? s : "UNKNOWN";
        out.put("newRuleObservation", newObs);
        Object rawCreatedKey = raw.get("createdRuleKey");
        out.put("createdRuleKey", PolicyProposalObservation.CREATED_OBSERVED.equals(newObs) && rawCreatedKey instanceof String k && !k.isEmpty()
                ? maskRuleKey(k, names) : null);
        Object rawCreatedId = raw.get("createdRuleId");
        out.put("createdRuleId", PolicyProposalObservation.CREATED_OBSERVED.equals(newObs) && rawCreatedId instanceof String id && !id.isEmpty()
                ? id : null);
        out.put("createdRuleNumber", PolicyProposalObservation.CREATED_OBSERVED.equals(newObs) && raw.get("createdRuleNumber") instanceof Number n
                ? n.intValue() : null);
        Object rawReason = raw.get("driftReason");
        out.put("driftReason", rawReason == null ? null
                : rawReason instanceof String r && PolicyProposalObservation.MERGE_DRIFT_REASONS.contains(r) ? r : "UNKNOWN");
        List<Map<String, Object>> members = new ArrayList<>();
        if (raw.get("memberObservations") instanceof List<?> list) {
            for (Object entry : list) {
                if (!(entry instanceof Map<?, ?> m)) continue;
                Map<String, Object> mOut = new LinkedHashMap<>();
                mOut.put("ruleKey", m.get("ruleKey") instanceof String rk && !rk.isEmpty() ? maskRuleKey(rk, names) : "UNKNOWN");
                mOut.put("ruleId", m.get("ruleId") instanceof String rid && !rid.isEmpty() ? rid : null);
                mOut.put("number", m.get("number") instanceof Number n ? n.intValue() : 0);
                mOut.put("memberObservation", m.get("memberObservation") instanceof String mo
                        && PolicyProposalObservation.MERGE_MEMBER_OBSERVATIONS.contains(mo) ? mo : "UNKNOWN");
                members.add(Collections.unmodifiableMap(mOut));
            }
        }
        out.put("memberObservations", List.copyOf(members));
        return Collections.unmodifiableMap(out);
    }

    private static String maskRuleKey(String key, TopologyNamePseudonymizer names) {
        return key.matches("uuid:[0-9A-Za-z-]{1,64}") ? key : names.maskPolicyName("rule-key", key);
    }

}
