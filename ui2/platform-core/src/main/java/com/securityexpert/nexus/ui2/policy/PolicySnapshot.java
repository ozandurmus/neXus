package com.securityexpert.nexus.ui2.policy;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.nio.charset.StandardCharsets;

/** Parsed management intent, never evidence that a target installed this policy. */
public record PolicySnapshot(Metadata metadata, List<Section> sections, Map<String, PolicyObject> objects, List<CollectionFailure> failures) {
    public PolicySnapshot(Metadata metadata, List<Section> sections, Map<String, PolicyObject> objects) {
        this(metadata, sections, objects, List.of());
    }
    /**
     * The same snapshot with every schedule object read in the device's stored configured zone (PO 2026-11-30 B10); a null
     * zone returns this snapshot unchanged, so a device whose zone is not stored keeps UNKNOWN schedules.
     */
    public PolicySnapshot withScheduleZone(java.time.ZoneId zone) {
        if (zone == null || objects.values().stream().noneMatch(o -> o.schedule() != null)) return this;
        Map<String, PolicyObject> stamped = new java.util.LinkedHashMap<>(objects);
        stamped.replaceAll((id, o) -> o.schedule() == null ? o : new PolicyObject(o.id(), o.name(), o.type(), o.members(),
                o.values(), o.status(), o.schedule().withConfiguredZone(zone)));
        return new PolicySnapshot(metadata, sections, java.util.Collections.unmodifiableMap(stamped), failures);
    }
    /**
     * A device timezone as a stored configuration states it. Only an IANA region id the runtime knows (for example the
     * Check Point {@code set timezone} value or the PAN-OS {@code deviceconfig/system/timezone} value) is a zone; a vendor
     * index, an offset text or anything else is not read as one (UNKNOWN: field presence is not field semantics).
     */
    public static java.util.Optional<java.time.ZoneId> configuredZone(String text) {
        if (text == null) return java.util.Optional.empty();
        // Check Point Gaia writes a region as "Europe / Istanbul": spaces around the slash are representation only.
        String id = text.strip().replaceAll("\\s*/\\s*", "/");
        return java.time.ZoneId.getAvailableZoneIds().contains(id) ? java.util.Optional.of(java.time.ZoneId.of(id)) : java.util.Optional.empty();
    }
    public record CollectionFailure(String layerRef, String reason, String layerName, int offset, String natUidProbe) {
        /**
         * The by-UID read outcome is an opaque enum, and only a name-not-unique NAT failure may carry one. A stored
         * legacy UID_ACCEPTED (the retired one-off probe) is no longer a failure outcome and reads back as absent.
         */
        public CollectionFailure {
            if (UID_ACCEPTED_LEGACY.equals(natUidProbe)) natUidProbe = null;
            if (natUidProbe != null && (!NAT_UID_PROBE_OUTCOMES.contains(natUidProbe) || !VENDOR_NAME_NOT_UNIQUE.equals(reason)))
                throw new IllegalArgumentException("POLICY_NAT_UID_PROBE_OUTCOME_INVALID");
        }
        public CollectionFailure(String layerRef, String reason, String layerName, int offset) {
            this(layerRef, reason, layerName, offset, null);
        }
        public CollectionFailure(String layerRef, String reason) { this(layerRef, reason, "", 0, null); }
    }
    /** The vendor answered with a name-not-unique API error; the part is explicitly UNKNOWN, not missing. */
    public static final String VENDOR_NAME_NOT_UNIQUE = "VENDOR_NAME_NOT_UNIQUE";
    /**
     * Outcomes of the Check Point NAT rulebase read by package UID that follow a name-not-unique answer and did not
     * succeed (a successful read is no failure at all). UID_ACCEPTED belonged to the retired one-off probe.
     */
    public static final String UID_REJECTED = "UID_REJECTED", NOT_EVALUABLE = "NOT_EVALUABLE", UID_ACCEPTED_LEGACY = "UID_ACCEPTED";
    public static final java.util.Set<String> NAT_UID_PROBE_OUTCOMES = java.util.Set.of(UID_REJECTED, NOT_EVALUABLE);
    /** Fixed list of reasons that mark a readable-but-unanswerable part as UNKNOWN instead of incomplete. */
    public static final java.util.Set<String> UNKNOWN_PART_REASONS = java.util.Set.of(VENDOR_NAME_NOT_UNIQUE);
    /** Only the collector's fixed NAT part may carry an UNKNOWN reason; every other failure stays a gap. */
    public static boolean unknownPart(CollectionFailure failure) {
        return failure != null && UNKNOWN_PART_REASONS.contains(failure.reason()) && "NAT".equals(failure.layerName());
    }
    /** Failures that leave every rule of the snapshot collected: hit counters or the object inventory only. */
    public static final java.util.Set<String> ADVISORY_REASONS = java.util.Set.of("POLICY_HITS_UNAVAILABLE", "POLICY_DB_INVENTORY_WRITE_FAILED");
    /**
     * Every rule of the policy is in the snapshot: each failure is advisory or an explicit UNKNOWN part. An in-progress
     * collection checkpoint (COLLECTION_PENDING) and a run that lost a layer (timeout, page error) are not rule-complete.
     * PolicySnapshotRepository applies the same test in SQL; keep the two in step.
     */
    public boolean ruleComplete() {
        return failures.stream().allMatch(f -> ADVISORY_REASONS.contains(f.reason()) || unknownPart(f));
    }
    /** Rules in every section, security and NAT. For code that needs one number; screens show {@link #ruleCounts()} instead. */
    public int ruleCount() {
        int n = 0;
        for (Section section : sections) n += section.rules().size();
        return n;
    }
    /**
     * The rulebase a section belongs to, for counting: ACCESS (security, access-layer and inline-layer rules), NAT, or OTHER
     * (default, implicit and not-evaluated rules). Rule counts are never one mixed total (PO 2026-12-09, section 9 item 4):
     * the kinds are counted apart wherever a count is shown.
     */
    public enum RulebaseKind { ACCESS, NAT, OTHER }
    /**
     * Classifies a section from fixed, mapper-given words only: the Check Point NAT source, the ASA/FortiGate non-security
     * sources and, for vendor PAN, the Palo Alto section names. A Check Point section name is user-controlled and is never read.
     */
    public static RulebaseKind rulebaseKind(String vendor, String name, String source) {
        if ("CP NAT rulebase".equals(source) || "ASA NAT".equals(source) || "FGT NAT".equals(source)) return RulebaseKind.NAT;
        if (source != null && (ASA_NON_SECURITY_SOURCES.contains(source) || FGT_NON_SECURITY_SOURCES.contains(source))) return RulebaseKind.OTHER;
        if ("PAN".equals(vendor) && name != null && PAN_NON_SECURITY_SECTIONS.contains(name))
            return name.equals(PAN_PRE_NAT) || name.equals(PAN_POST_NAT) || name.equals(PAN_LOCAL_NAT) ? RulebaseKind.NAT : RulebaseKind.OTHER;
        return RulebaseKind.ACCESS;
    }
    public static RulebaseKind rulebaseKind(Metadata metadata, Section section) {
        return rulebaseKind(metadata == null ? null : metadata.vendor(), section.name(), section.source());
    }
    /**
     * Rule counts of one snapshot by rulebase. {@code access} counts every access/security rule, including the rules of inline
     * layers; {@code inlineLayer} is the part of {@code access} that sits in an inline layer (a section with a parent rule).
     * {@code inheritedAccess} and {@code inheritedNat} are the parts of {@code access} and {@code nat} that a Palo Alto device-group
     * snapshot carries from Shared or an ancestor scope (the section's source is not the container itself): such a rule is counted
     * once in every descendant's snapshot, so a sum over snapshots counts it several times. {@code total} is the sum of the three rulebases and is for
     * code that needs one number, never for display.
     */
    public record RuleCounts(int access, int inlineLayer, int nat, int other, int inheritedAccess, int inheritedNat) {
        public static final RuleCounts ZERO = new RuleCounts(0, 0, 0, 0, 0, 0);
        public int total() { return access + nat + other; }
        public RuleCounts plus(RuleCounts more) {
            return new RuleCounts(access + more.access, inlineLayer + more.inlineLayer, nat + more.nat, other + more.other,
                    inheritedAccess + more.inheritedAccess, inheritedNat + more.inheritedNat);
        }
        /**
         * One section's contribution. {@code containerName} is the policy's container (the device group of a Palo Alto snapshot);
         * a null container never marks a rule inherited.
         */
        public static RuleCounts ofSection(String vendor, String containerName, String name, String source, boolean inlineParent, int rules) {
            RulebaseKind kind = rulebaseKind(vendor, name, source);
            boolean inherited = "PAN".equals(vendor) && containerName != null && source != null && !source.equals(containerName);
            return new RuleCounts(kind == RulebaseKind.ACCESS ? rules : 0, kind == RulebaseKind.ACCESS && inlineParent ? rules : 0,
                    kind == RulebaseKind.NAT ? rules : 0, kind == RulebaseKind.OTHER ? rules : 0,
                    inherited && kind == RulebaseKind.ACCESS ? rules : 0, inherited && kind == RulebaseKind.NAT ? rules : 0);
        }
    }
    public RuleCounts ruleCounts() {
        RuleCounts counts = RuleCounts.ZERO;
        String vendor = metadata == null ? null : metadata.vendor(), container = metadata == null ? null : metadata.containerName();
        for (Section section : sections)
            counts = counts.plus(RuleCounts.ofSection(vendor, container, section.name(), section.source(), section.parentRuleId() != null, section.rules().size()));
        return counts;
    }
    /** Section names the Panorama mapper gives to rulebases that are not security rules. */
    public static final String PAN_PRE_NAT = "Pre NAT rules", PAN_POST_NAT = "Post NAT rules",
            PAN_PRE_DEFAULT = "Pre default rules", PAN_POST_DEFAULT = "Post default rules";
    /**
     * Section names the local (non-Panorama) firewall mapper gives to the NAT and overridden default rules of one
     * virtual system's stored configuration (path analysis A2, gap G3). Like the Panorama names they are never security.
     */
    public static final String PAN_LOCAL_RULES = "Local rules", PAN_LOCAL_NAT = "Local NAT rules", PAN_LOCAL_DEFAULT = "Local default rules";
    private static final java.util.Set<String> PAN_NON_SECURITY_SECTIONS =
            java.util.Set.of(PAN_PRE_NAT, PAN_POST_NAT, PAN_PRE_DEFAULT, PAN_POST_DEFAULT, PAN_LOCAL_NAT, PAN_LOCAL_DEFAULT);
    /**
     * True for a Palo Alto NAT or default-rules section. These are stored beside the security sections but are never
     * part of security evaluation (lookup, shadowing, hit joins). Only the vendor-fixed names of PAN sections count;
     * a Check Point section name is user-controlled and must never be classified by name.
     */
    public static final java.util.Set<String> ASA_NON_SECURITY_SOURCES = java.util.Set.of("ASA NAT", "ASA implicit", "ASA not evaluated");
    public static final java.util.Set<String> FGT_NON_SECURITY_SOURCES = java.util.Set.of("FGT NAT", "FGT implicit", "FGT not evaluated");
    public static boolean panNonSecurity(Metadata metadata, Section section) {
        return metadata != null && "PAN".equals(metadata.vendor()) && PAN_NON_SECURITY_SECTIONS.contains(section.name());
    }
    /**
     * True for a Check Point NAT rulebase section, a Palo Alto NAT/default section, or an ASA/FortiGate NAT, implicit or
     * not-evaluated section (ACLs used by VPN, crypto or control-plane bindings, A0-ASA-9; FortiGate VIP, central SNAT,
     * implicit deny, and local-in/proxy/security/multicast/DoS policies, A0-FG-3/13/14/15/17/21): not a security rulebase.
     */
    public static boolean outsideSecurityEvaluation(Metadata metadata, Section section) {
        return "CP NAT rulebase".equals(section.source())
                || ASA_NON_SECURITY_SOURCES.contains(section.source())
                || FGT_NON_SECURITY_SOURCES.contains(section.source())
                || panNonSecurity(metadata, section);
    }
    public PolicySnapshot {
        failures = failures == null ? List.of() : List.copyOf(failures);
        sections = List.copyOf(sections);
        objects = Map.copyOf(objects);
    }
    /**
     * Joins adjacent sections that carry the same non-null key, name, source and parent into the first one (its id, the
     * rules concatenated in order). Check Point repeats an enclosing section on every API page it spans; non-adjacent
     * sections, and sections without a key, are never joined.
     */
    public static List<Section> mergeAdjacent(List<Section> sections, java.util.function.Function<Section, String> key) {
        List<Section> merged = new java.util.ArrayList<>();
        String last = null;
        for (Section section : sections) {
            String current = key.apply(section);
            Section previous = merged.isEmpty() ? null : merged.get(merged.size() - 1);
            if (current != null && current.equals(last) && previous.name().equals(section.name())
                    && previous.source().equals(section.source()) && java.util.Objects.equals(previous.parentRuleId(), section.parentRuleId())) {
                List<Rule> rules = new java.util.ArrayList<>(previous.rules());
                rules.addAll(section.rules());
                merged.set(merged.size() - 1, new Section(previous.id(), previous.name(), previous.source(), previous.parentRuleId(), rules));
            } else merged.add(section);
            last = current;
        }
        return merged;
    }
    /** Stored Check Point snapshots predate the page merge and keep no logical section ref: join adjacent same-named CP fragments. */
    public PolicySnapshot withPageSplitsMerged() {
        if (metadata == null || !"CP".equals(metadata.vendor())) return this;
        // The access and NAT rulebases are independent and ordered only within themselves; the collector can interleave
        // their pages (access page, NAT, next access page). Keep each rulebase's own order, list NAT after access, then
        // join the page splits (2026-11-03: 5,761 access rules were cut off from their own section's first page).
        List<Section> ordered = new java.util.ArrayList<>(sections.stream().filter(s -> !"CP NAT rulebase".equals(s.source())).toList());
        ordered.addAll(sections.stream().filter(s -> "CP NAT rulebase".equals(s.source())).toList());
        List<Section> merged = mergeAdjacent(ordered, s -> s.source());
        return merged.size() == sections.size() && ordered.equals(sections) ? this : new PolicySnapshot(metadata, merged, objects, failures);
    }
    /**
     * Stored snapshots carry hit levels only where Check Point supplied them (zero|low|medium|high; the thresholds are the
     * vendor's and are not in this repository); Palo Alto device counters carry none. A missing level becomes an explicit
     * UNKNOWN, except that a complete device total of exactly zero with no recorded last hit is "zero".
     * Low, medium and high are never derived.
     */
    public PolicySnapshot withHitLevels() {
        boolean[] changed = {false};
        List<Section> out = sections.stream().map(s -> new Section(s.id(), s.name(), s.source(), s.parentRuleId(), s.rules().stream().map(r -> {
            HitCounts counts = r.hitCounts() == null ? null : r.hitCounts().withLevel();
            if (counts == r.hitCounts()) return r;
            changed[0] = true;
            return r.withHitCounts(counts);
        }).toList())).toList();
        return changed[0] ? new PolicySnapshot(metadata, out, objects, failures) : this;
    }
    /**
     * {@code inventoryProvenance} is null when the snapshot was mapped without an object inventory (Palo Alto, snapshots
     * stored before 2026-11-04, offline fixtures); otherwise it says how its Check Point objects were completed.
     * {@code layerEnds} lists the Check Point access layers of the policy; empty for other vendors and for snapshots stored
     * before the layer settings were read.
     */
    public record Metadata(String id, String sourceId, String sourceName, String vendor,
            String containerId, String containerName, String name, String collectedAt,
            String artefactRef, List<Target> targets, InventoryProvenance inventoryProvenance, List<LayerEnd> layerEnds) {
        public Metadata(String id, String sourceId, String sourceName, String vendor, String containerId, String containerName,
                String name, String collectedAt, String artefactRef, List<Target> targets) {
            this(id, sourceId, sourceName, vendor, containerId, containerName, name, collectedAt, artefactRef, targets, null, List.of());
        }
        public Metadata(String id, String sourceId, String sourceName, String vendor, String containerId, String containerName,
                String name, String collectedAt, String artefactRef, List<Target> targets, InventoryProvenance inventoryProvenance) {
            this(id, sourceId, sourceName, vendor, containerId, containerName, name, collectedAt, artefactRef, targets,
                    inventoryProvenance, List.of());
        }
        public Metadata { targets = List.copyOf(targets); layerEnds = layerEnds == null ? List.of() : List.copyOf(layerEnds); }
        public Metadata withInventoryProvenance(InventoryProvenance provenance) {
            return new Metadata(id, sourceId, sourceName, vendor, containerId, containerName, name, collectedAt, artefactRef, targets, provenance, layerEnds);
        }
        public Metadata withLayerEnds(List<LayerEnd> ends) {
            return new Metadata(id, sourceId, sourceName, vendor, containerId, containerName, name, collectedAt, artefactRef, targets, inventoryProvenance, ends);
        }
        public Metadata withCollectedAt(String at) {
            return new Metadata(id, sourceId, sourceName, vendor, containerId, containerName, name, at, artefactRef, targets, inventoryProvenance, layerEnds);
        }
    }
    /**
     * Check Point objects that the rulebase objects-dictionary did not carry (group members, at any depth) and that were
     * resolved by exact uid from the stored object inventory of the same management domain, or of the MDS Global domain:
     * how many snapshot objects came from there, and the oldest inventory collection time used (null when none). The
     * inventory is a separate, earlier management read than the rulebase, so its age is part of the evidence.
     * {@code tooOldMissing}: objects whose contents stayed missing while the domain's (or Global domain's) inventory was too
     * old to use when the policy was mapped, with that inventory's collection time in {@code tooOldCollectedAt}; 0 and null
     * otherwise, and in snapshots stored before these fields.
     */
    public record InventoryProvenance(int resolvedObjects, String oldestCollectedAt, int tooOldMissing, String tooOldCollectedAt) {
        public InventoryProvenance(int resolvedObjects, String oldestCollectedAt) { this(resolvedObjects, oldestCollectedAt, 0, null); }
    }
    /** The two words of a Check Point layer's implicit cleanup action that are known; anything else is not read. */
    public static final String LAYER_END_ACCEPT = "accept", LAYER_END_DROP = "drop";
    /**
     * One Check Point access layer (ordered or inline) of a snapshot: the vendor's layer uid, what the layer does with traffic
     * none of its rules matches ({@code accept}, {@code drop}, or null when it was not read or is another word), and the
     * ids of the sections that hold this layer's own rules.
     */
    public record LayerEnd(String layerUid, String action, List<String> sectionIds) {
        public LayerEnd {
            action = LAYER_END_ACCEPT.equals(action) || LAYER_END_DROP.equals(action) ? action : null;
            sectionIds = sectionIds == null ? List.of() : List.copyOf(sectionIds);
        }
    }
    /**
     * The end of the one layer these sections belong to: {@code accept}, {@code drop}, or null (not read). Null too when a
     * section is unknown to {@link Metadata#layerEnds()} or the sections belong to layers that do not agree.
     */
    public String layerEndAction(java.util.Collection<Section> layer) {
        if (layer.isEmpty() || metadata == null) return null;
        Map<String, LayerEnd> bySection = new java.util.HashMap<>();
        for (LayerEnd end : metadata.layerEnds()) for (String id : end.sectionIds()) bySection.put(id, end);
        String action = null;
        java.util.Set<String> uids = new java.util.HashSet<>();
        for (Section section : layer) {
            LayerEnd end = bySection.get(section.id());
            if (end == null || end.action() == null) return null;
            uids.add(end.layerUid());
            action = end.action();
        }
        return uids.size() == 1 ? action : null;
    }
    /** The layer's name as its rules carry it, else its first section's name. */
    public static String layerName(java.util.Collection<Section> layer) {
        for (Section section : layer) for (Rule rule : section.rules()) {
            List<String> names = rule.extras().getOrDefault("layer-name", List.of());
            if (names.size() == 1 && !names.get(0).isBlank()) return names.get(0);
        }
        return layer.stream().map(Section::name).findFirst().orElse("");
    }
    /**
     * Layers that have no rule at all, each as its (empty) sections: an ordered layer when the parent is null, else the
     * inline layer of that parent rule. Their end still decides. Only known from {@link Metadata#layerEnds()}.
     */
    public List<List<Section>> emptyLayers() {
        if (metadata == null || metadata.layerEnds().isEmpty()) return List.of();
        Map<String, Section> byId = new java.util.HashMap<>();
        for (Section section : sections) byId.put(section.id(), section);
        List<List<Section>> out = new java.util.ArrayList<>();
        for (LayerEnd end : metadata.layerEnds()) {
            Map<String, List<Section>> byParent = new java.util.LinkedHashMap<>();
            for (String id : end.sectionIds()) {
                Section section = byId.get(id);
                if (section != null) byParent.computeIfAbsent(section.parentRuleId(), k -> new java.util.ArrayList<>()).add(section);
            }
            for (List<Section> layer : byParent.values())
                if (layer.stream().allMatch(s -> s.rules().isEmpty())) out.add(layer);
        }
        return out;
    }
    /**
     * The same snapshot with the layer settings of one read ({@code layer uid -> accept|drop}); a layer the read did not
     * answer becomes not read, never a kept older value.
     */
    public PolicySnapshot withLayerEndActions(Map<String, String> byLayerUid) {
        if (metadata == null || metadata.layerEnds().isEmpty()) return this;
        List<LayerEnd> ends = metadata.layerEnds().stream()
                .map(e -> new LayerEnd(e.layerUid(), byLayerUid.get(e.layerUid()), e.sectionIds())).toList();
        return ends.equals(metadata.layerEnds()) ? this : new PolicySnapshot(metadata.withLayerEnds(ends), sections, objects, failures);
    }
    /** Enrolled device IDs when matched; otherwise scoped opaque management-target references, never serial-derived joins. */
    public record Target(String deviceId, String name, String context, String syncStatus) {}
    public record Section(String id, String name, String source, String parentRuleId, List<Rule> rules) {
        public Section { rules = List.copyOf(rules); }
    }
    public record Rule(String id, String uuid, int number, String name, Boolean enabled,
            Cell source, Cell destination, Cell service, Cell application, String action,
            String log, String comment, Map<String, List<String>> extras, HitCounts hitCounts) {
        public Rule(String id, String uuid, int number, String name, Boolean enabled,
                Cell source, Cell destination, Cell service, Cell application, String action,
                String log, String comment, Map<String, List<String>> extras) {
            this(id, uuid, number, name, enabled, source, destination, service, application, action, log, comment, extras, null);
        }
        /**
         * Extras keep a fixed (sorted) key order: {@code Map.copyOf} iterates in an order that changes with every JVM start,
         * which made a rule's JSON key order and "the first failing field" of the shadow analysis restart-dependent
         * (2026-11-06 M9 measurement). Null keys and values are still refused, as by {@code Map.copyOf}.
         */
        public Rule { extras = java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(Map.copyOf(extras))); }
        public Rule withHitCounts(HitCounts counts) {
            return new Rule(id, uuid, number, name, enabled, source, destination, service, application, action, log, comment, extras, counts);
        }
    }
    /**
     * Null counters mean insufficient evidence, never zero. Breakdown uses opaque enrolled references.
     * {@code createdAt} is the Check Point rule's {@code creation-time} (Palo Alto reports it per firewall); it lives here
     * because the change history does not compare counters, so learning it is not a change of the rule.
     * {@code counterState} and {@code missingGroups} are set only by the read that judges a Palo Alto rule over every
     * firewall that runs it; a stored snapshot carries neither. {@code missingGroups} names the device groups that run
     * the rule and have no stored counters for it.
     */
    public record HitCounts(Long hits, String firstHit, String lastHit, String source, String collectedAt,
            String level, List<FirewallHits> firewalls, String counterState, List<String> missingGroups, String createdAt) {
        public HitCounts {
            firewalls = firewalls == null ? List.of() : List.copyOf(firewalls);
            missingGroups = missingGroups == null ? List.of() : List.copyOf(missingGroups);
        }
        public HitCounts(Long hits, String firstHit, String lastHit, String source, String collectedAt,
                String level, List<FirewallHits> firewalls) {
            this(hits, firstHit, lastHit, source, collectedAt, level, firewalls, null, List.of());
        }
        public HitCounts(Long hits, String firstHit, String lastHit, String source, String collectedAt,
                String level, List<FirewallHits> firewalls, String counterState, List<String> missingGroups) {
            this(hits, firstHit, lastHit, source, collectedAt, level, firewalls, counterState, missingGroups, null);
        }
        /** Panorama has the rule enabled; no firewall that answered the counter read lists it. */
        public static final String NOT_ON_FIREWALL = "NOT_ON_FIREWALL";
        public static final String LEVEL_UNKNOWN = "UNKNOWN";
        /** Fills a missing level only; a vendor-supplied level is returned as is. */
        public HitCounts withLevel() {
            if (level != null) return this;
            String derived = "device".equals(source) && hits != null && hits == 0 && lastHit == null ? "zero" : LEVEL_UNKNOWN;
            return new HitCounts(hits, firstHit, lastHit, source, collectedAt, derived, firewalls, counterState, missingGroups, createdAt);
        }
    }
    /**
     * One firewall's counter. {@code name} is set when the rule is listed firewall by firewall at read time, and
     * {@code viaGroup} names the child device group through which that firewall runs the rule (null: the rule's own group).
     */
    public record FirewallHits(String deviceId, String context, Long hits, String firstHit, String lastHit,
            String createdAt, String modifiedAt, String collectedAt, String name, String viaGroup) {
        public FirewallHits(String deviceId, String context, Long hits, String firstHit, String lastHit,
                String createdAt, String modifiedAt, String collectedAt) {
            this(deviceId, context, hits, firstHit, lastHit, createdAt, modifiedAt, collectedAt, null, null);
        }
    }
    public record Cell(List<String> refs, boolean negated) {
        public Cell { refs = List.copyOf(refs); }
    }
    public record PolicyObject(String id, String name, String type, List<String> members,
            List<String> values, String status, PolicySchedule schedule) {
        public PolicyObject(String id, String name, String type, List<String> members, List<String> values, String status) {
            this(id, name, type, members, values, status, null);
        }
        public PolicyObject { members = List.copyOf(members); values = List.copyOf(values); }
    }
    /** Length-prefix each identity component; no case/numeric normalization or ambiguous concatenation. */
    public static String ref(String... parts) {
        StringBuilder key = new StringBuilder();
        for (String part : parts) key.append(part.length()).append(':').append(part);
        return UUID.nameUUIDFromBytes(key.toString().getBytes(StandardCharsets.UTF_8)).toString();
    }
}
