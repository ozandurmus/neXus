package com.securityexpert.nexus.ui2.service.label;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.jooq.exception.IntegrityConstraintViolationException;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Mapping;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Assignment;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Decision;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Group;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Label;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Suggestion;
import com.securityexpert.nexus.ui2.service.ipam.IpamNetworkService;
import com.securityexpert.nexus.ui2.service.ipam.IpamRules;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.DeviceTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTargets;
import com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Labels for firewalls and policies (PO decision 2026-12-23): the groups and labels, the suggestions from stored names, a
 * person's decisions and the approved assignments the filters read.
 *
 * <p>A label is an operator's classification. It is never evidence and never an identity or authorization input, and
 * nothing here places an address in a Zone Matrix zone. Only APPROVED assignments filter or count.</p>
 *
 * <p>Suggestions come from two sources: name parts, and on request the IPAM networks a firewall is directly connected to
 * ({@link NetworkEvidence}). Neither approves anything or touches a decision.</p>
 *
 * <p>With {@code masked} true (aiview) device, cluster and policy names are the same pseudonyms the other screens show, a
 * group or label name an operator typed is replaced by an opaque one, and no name part is ever in the answer.</p>
 */
public final class LabelService {

    public static final int MAX_DECISIONS = 5000;
    public static final int MAX_NAME = 40;
    public static final int MAX_PARTS = 20;

    private static final Pattern NAME_PART = Pattern.compile("\\p{L}{2,30}");
    /** The seeded names (V420). A seeded group or label still carrying its own is no operator text and is shown to aiview. */
    static final Map<String, String> SEEDED_NAMES = Map.ofEntries(
            Map.entry("PURPOSE", "Purpose"), Map.entry("ENVIRONMENT", "Environment"), Map.entry("INTERNET", "Internet"),
            Map.entry("DMZ", "DMZ"), Map.entry("APP", "App"), Map.entry("DB", "DB"), Map.entry("MF", "MF"),
            Map.entry("INTRANET", "Intranet"), Map.entry("PARTNER", "Partner"), Map.entry("MANAGEMENT", "Management"),
            Map.entry("PRODUCTION", "Production"), Map.entry("TEST_ODM", "Test/ODM"), Map.entry("DISASTER_SITE", "Disaster site"));

    /** An answer that is not 200: {@code body} always carries {@code error} and {@code message}. */
    public static final class Refusal extends RuntimeException {
        private final int status;
        private final transient Map<String, Object> body;

        Refusal(int status, String code, String message, Map<String, Object> extra) {
            super(code);
            this.status = status;
            this.body = new LinkedHashMap<>();
            this.body.put("error", code);
            this.body.put("message", message);
            this.body.putAll(extra);
        }

        public int status() {
            return status;
        }

        public Map<String, Object> body() {
            return body;
        }
    }

    public record DecisionInput(String targetKind, String targetId, String labelId, String action) {
    }

    private final LabelRepository repository;
    private final LabelTargets targets;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ips;

    private final ConnectedNetworkRepository connected;
    private final Supplier<List<Mapping>> mapping;
    private final Clock clock;

    /** Without the stored networks: no network suggestions. */
    public LabelService(LabelRepository repository, LabelTargets targets, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips) {
        this(repository, targets, names, ips, null, List::of, Clock.systemUTC());
    }

    /** {@code connected} may be null; {@code mapping}: which label an IPAM value suggests. */
    public LabelService(LabelRepository repository, LabelTargets targets, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips, ConnectedNetworkRepository connected, Supplier<List<Mapping>> mapping, Clock clock) {
        this.connected = connected;
        this.mapping = Objects.requireNonNull(mapping, "mapping");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.targets = Objects.requireNonNull(targets, "targets");
        this.names = names;
        this.ips = ips;
    }

    // ------------------------------------------------------------------------------------------------ reads

    /** Groups with their labels and how many firewalls, policies and networks carry each. Retired ones only when {@code canManage}. */
    public Map<String, Object> catalog(boolean canManage, boolean masked) {
        List<Group> groups = repository.groups();
        List<Label> labels = repository.labels();
        Map<String, Carried> carried = carried();
        Map<String, Integer> networks = repository.networkApprovedCounts();
        boolean showRetired = canManage && !masked;
        List<Map<String, Object>> out = new ArrayList<>();
        for (Group group : groups) {
            if (group.retired() && !showRetired) {
                continue;
            }
            List<Map<String, Object>> rows = new ArrayList<>();
            for (Label label : labels) {
                if (!label.groupId().equals(group.id()) || label.retired() && !showRetired) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", label.id());
                row.put("name", shownName("LABEL", label.id(), label.seedKey(), label.name(), masked));
                row.put("seeded", label.seedKey() != null);
                row.put("retired", label.retired());
                if (!masked) {
                    row.put("nameParts", label.nameParts());
                }
                Carried count = carried.getOrDefault(label.id(), Carried.NONE);
                row.put("deviceCount", count.devices().size());
                row.put("policyCount", count.policies().size());
                row.put("networkCount", networks.getOrDefault(label.id(), 0));
                rows.add(row);
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", group.id());
            row.put("name", shownName("GROUP", group.id(), group.seedKey(), group.name(), masked));
            row.put("retired", group.retired());
            row.put("labels", rows);
            out.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("groups", out);
        body.put("canManage", canManage && !masked);
        return body;
    }

    /**
     * What a label filter and a label chip read: the groups and labels in use and the approved assignments by opaque target id.
     * No target name is in the answer.
     */
    public Map<String, Object> approved(boolean masked) {
        List<Label> active = activeLabels();
        Set<String> activeIds = active.stream().map(Label::id).collect(Collectors.toSet());
        List<Map<String, Object>> groups = repository.groups().stream().filter(group -> !group.retired()).map(group -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", group.id());
            row.put("name", shownName("GROUP", group.id(), group.seedKey(), group.name(), masked));
            row.put("labels", active.stream().filter(label -> label.groupId().equals(group.id())).map(label -> Map.of(
                    "id", label.id(), "name", shownName("LABEL", label.id(), label.seedKey(), label.name(), masked))).toList());
            return row;
        }).toList();
        Map<String, List<String>> devices = new LinkedHashMap<>();
        Map<String, List<String>> policies = new LinkedHashMap<>();
        for (Assignment a : repository.assignments()) {
            if (a.state().equals(LabelRepository.APPROVED) && activeIds.contains(a.labelId())) {
                (a.targetKind().equals(LabelRepository.DEVICE) ? devices : policies)
                        .computeIfAbsent(a.targetId(), id -> new ArrayList<>()).add(a.labelId());
            }
        }
        return Map.of("groups", groups, "devices", devices, "policies", policies);
    }

    /**
     * The firewalls and policies with their approved and suggested labels, the unlabelled ones first. A list the caller may
     * not read is absent and said to be not readable, never shown as empty.
     */
    public Map<String, Object> targets(boolean readDevices, boolean readPolicies, boolean masked) {
        List<Label> active = activeLabels();
        Set<String> activeIds = active.stream().map(Label::id).collect(Collectors.toSet());
        Map<String, List<Assignment>> byTarget = repository.assignments().stream()
                .filter(a -> activeIds.contains(a.labelId()) && !a.state().equals(LabelRepository.REJECTED))
                .collect(Collectors.groupingBy(a -> a.targetKind() + '\n' + a.targetId()));
        LabelNameMatcher matcher = matcher(active);
        List<DeviceTarget> devices = targets.devices();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devicesReadable", readDevices);
        body.put("policiesReadable", readPolicies);
        if (readDevices) {
            List<Row> rows = new ArrayList<>();
            Map<String, List<DeviceTarget>> units = units(devices.stream().filter(DeviceTarget::firewall).toList());
            NetworkEvidence.Result evidence = connected == null ? null : evidence(units, active);
            Map<String, Map<String, String[]>> byName = new LinkedHashMap<>();
            units.forEach((key, members) -> byName.put(key, nameHits(members, matcher, active)));
            Map<String, String> groupOf = active.stream().collect(Collectors.toMap(Label::id, Label::groupId));
            Map<String, Group> groups = repository.groups().stream().collect(Collectors.toMap(Group::id, group -> group));
            for (DeviceTarget device : devices) {
                List<Assignment> assigned = byTarget.getOrDefault(LabelRepository.DEVICE + '\n' + device.id(), List.of());
                if (!device.firewall() && assigned.isEmpty()) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", device.id());
                row.put("name", deviceName(device, masked));
                row.put("cluster", clusterName(device.cluster(), masked));
                row.put("vendor", device.vendor());
                row.put("role", device.role());
                putLabels(row, assigned, masked);
                if (evidence != null && device.firewall()) {
                    NetworkEvidence.Unit unit = evidence.units().getOrDefault(unitKey(device), NetworkEvidence.Unit.NONE);
                    putNetworkReasons(row, assigned, unit, byName.getOrDefault(unitKey(device), Map.of()), groupOf, groups,
                            masked);
                }
                Set<String> ambiguous = new TreeSet<>(matcher.match(device.name()).ambiguous());
                ambiguous.addAll(matcher.match(clusterText(device.cluster())).ambiguous());
                putAmbiguous(row, ambiguous, masked);
                rows.add(new Row(row, approvedCount(assigned), text(row.get("cluster")), text(row.get("name"))));
            }
            putRows(body, "devices", rows);
            if (evidence != null) {
                body.put("networkEvidence", evidence.counts().body());
            }
        }
        if (readPolicies) {
            PolicyTargets policies = targets.policies();
            Map<String, DeviceTarget> deviceById = devices.stream()
                    .collect(Collectors.toMap(DeviceTarget::id, device -> device, (a, b) -> a, LinkedHashMap::new));
            List<Row> rows = new ArrayList<>();
            for (PolicyTarget policy : policies.policies()) {
                List<Assignment> assigned = byTarget.getOrDefault(LabelRepository.POLICY + '\n' + policy.id(), List.of());
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", policy.id());
                row.put("vendor", policy.vendor());
                putPolicyNames(row, policy, masked);
                row.put("firewalls", policy.deviceIds().stream().map(deviceById::get).filter(Objects::nonNull)
                        .map(device -> deviceName(device, masked)).filter(Objects::nonNull).sorted().toList());
                putLabels(row, assigned, masked);
                putAmbiguous(row, matcher.match(policy.name()).ambiguous(), masked);
                rows.add(new Row(row, approvedCount(assigned), text(row.get("containerName")), text(row.get("name"))));
            }
            putRows(body, "policies", rows);
            body.put("policiesComplete", policies.complete());
        }
        return body;
    }

    // ------------------------------------------------------------------------------------------ suggestions

    /**
     * Derives the suggestions from the stored names and reconciles them: new pairs are added as SUGGESTED, a live
     * suggestion the names no longer produce is dropped, a decided pair is never touched.
     */
    public Map<String, Object> suggest(String actor) {
        List<Label> active = activeLabels();
        Set<String> activeIds = active.stream().map(Label::id).collect(Collectors.toSet());
        LabelNameMatcher matcher = matcher(active);
        String production = seeded(active, "PRODUCTION");
        String test = seeded(active, "TEST_ODM");
        List<DeviceTarget> firewalls = targets.devices().stream().filter(DeviceTarget::firewall).toList();
        PolicyTargets policies = targets.policies();
        List<Assignment> existing = repository.assignments();
        Map<String, Suggestion> derived = new LinkedHashMap<>();

        units(firewalls).values().forEach(members -> {
            Map<String, String[]> hits = nameHits(members, matcher, active);
            for (DeviceTarget member : members) {
                hits.forEach((label, reason) -> add(derived, new Suggestion(label, LabelRepository.DEVICE, member.id(), reason[0], reason[1])));
            }
        });

        Map<String, Set<String>> approvedByDevice = existing.stream()
                .filter(a -> a.targetKind().equals(LabelRepository.DEVICE) && a.state().equals(LabelRepository.APPROVED)
                        && activeIds.contains(a.labelId()))
                .collect(Collectors.groupingBy(Assignment::targetId, Collectors.mapping(Assignment::labelId, Collectors.toSet())));
        for (PolicyTarget policy : policies.policies()) {
            Map<String, String> byName = new LinkedHashMap<>(matcher.match(policy.name()).hits());
            dropContradiction(byName.keySet(), production, test);
            byName.forEach((label, part) -> add(derived, new Suggestion(label, LabelRepository.POLICY, policy.id(), "POLICY_NAME", part)));
            Set<String> fromFirewalls = new LinkedHashSet<>();
            policy.deviceIds().forEach(id -> fromFirewalls.addAll(approvedByDevice.getOrDefault(id, Set.of())));
            dropContradiction(fromFirewalls, production, test);
            fromFirewalls.forEach(label -> add(derived,
                    new Suggestion(label, LabelRepository.POLICY, policy.id(), "INSTALLED_FIREWALL", null)));
        }

        Set<String> known = existing.stream().map(a -> key(a.labelId(), a.targetKind(), a.targetId())).collect(Collectors.toSet());
        List<Suggestion> added = derived.entrySet().stream().filter(e -> !known.contains(e.getKey())).map(Map.Entry::getValue).toList();
        // Only a target that was evaluated can lose a suggestion: an unreadable policy list proves nothing.
        Set<String> evaluated = firewalls.stream().map(d -> LabelRepository.DEVICE + '\n' + d.id()).collect(Collectors.toSet());
        if (policies.complete()) {
            policies.policies().forEach(p -> evaluated.add(LabelRepository.POLICY + '\n' + p.id()));
        }
        List<String> stale = existing.stream()
                // A network suggestion is withdrawn by the network run only: names alone say nothing about it.
                .filter(a -> a.source().equals(LabelRepository.NAME_SUGGESTION))
                .filter(a -> a.state().equals(LabelRepository.SUGGESTED) && evaluated.contains(a.targetKind() + '\n' + a.targetId())
                        && !derived.containsKey(key(a.labelId(), a.targetKind(), a.targetId())))
                .map(Assignment::id).toList();
        repository.reconcile(actor, added, stale);
        return Map.of("added", added.size(), "withdrawn", stale.size(), "policiesComplete", policies.complete());
    }

    /**
     * On request: derives suggestions from the IPAM networks each firewall is directly connected to (stored inventory and
     * network list, no device contact) and reconciles them. A pair that already has a row is left alone. A network
     * suggestion is withdrawn only when every member's inventory is fresh and neither the networks nor the names give it.
     */
    public Map<String, Object> suggestFromNetworks(String actor) {
        if (connected == null) {
            throw new Refusal(409, "NOT_AVAILABLE", "The stored networks are not available here.", Map.of());
        }
        List<Label> active = activeLabels();
        LabelNameMatcher matcher = matcher(active);
        Map<String, List<DeviceTarget>> units = units(targets.devices().stream().filter(DeviceTarget::firewall).toList());
        NetworkEvidence.Result evidence = evidence(units, active);
        List<Assignment> existing = repository.assignments();
        Map<String, Suggestion> derived = new LinkedHashMap<>();
        Set<String> byName = new LinkedHashSet<>();
        Set<String> evaluated = new LinkedHashSet<>();
        units.forEach((unitKey, members) -> {
            NetworkEvidence.Unit unit = evidence.units().get(unitKey);
            Set<String> names = nameHits(members, matcher, active).keySet();
            for (DeviceTarget member : members) {
                unit.labels().forEach((label, found) -> {
                    if (!found.stale()) {
                        add(derived, new Suggestion(label, LabelRepository.DEVICE, member.id(),
                                LabelRepository.CONNECTED_NETWORK, null));
                    }
                });
                names.forEach(label -> byName.add(key(label, LabelRepository.DEVICE, member.id())));
                if (unit.state() == NetworkEvidence.State.FRESH) {
                    evaluated.add(member.id());
                }
            }
        });
        Set<String> known = existing.stream().map(a -> key(a.labelId(), a.targetKind(), a.targetId())).collect(Collectors.toSet());
        List<Suggestion> added = derived.entrySet().stream().filter(e -> !known.contains(e.getKey())).map(Map.Entry::getValue).toList();
        List<String> stale = existing.stream()
                .filter(a -> a.source().equals(LabelRepository.NETWORK_SUGGESTION) && a.state().equals(LabelRepository.SUGGESTED)
                        && a.targetKind().equals(LabelRepository.DEVICE) && evaluated.contains(a.targetId()))
                .filter(a -> {
                    String pair = key(a.labelId(), a.targetKind(), a.targetId());
                    return !derived.containsKey(pair) && !byName.contains(pair);
                })
                .map(Assignment::id).toList();
        repository.reconcile(actor, added, stale);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("added", added.size());
        body.put("withdrawn", stale.size());
        body.put("networkEvidence", evidence.counts().body());
        return body;
    }

    // ---------------------------------------------------------------------------------------------- decisions

    /** Approve or reject (which also removes) many label and target pairs at once. All or nothing. */
    public Map<String, Object> decide(String actor, List<DecisionInput> inputs) {
        if (inputs == null || inputs.isEmpty() || inputs.size() > MAX_DECISIONS) {
            throw invalid("Choose between 1 and " + MAX_DECISIONS + " changes.");
        }
        Set<String> activeIds = activeLabels().stream().map(Label::id).collect(Collectors.toSet());
        Set<String> deviceIds = targets.devices().stream().map(DeviceTarget::id).collect(Collectors.toSet());
        Set<String> policyIds = inputs.stream().anyMatch(i -> i != null && LabelRepository.POLICY.equals(i.targetKind()))
                ? targets.policies().policies().stream().map(PolicyTarget::id).collect(Collectors.toSet()) : Set.of();
        Map<String, Decision> decisions = new LinkedHashMap<>();
        for (DecisionInput input : inputs) {
            if (input == null || input.labelId() == null || input.targetId() == null) {
                throw invalid("A change names a label and a target.");
            }
            String state = "APPROVE".equals(input.action()) ? LabelRepository.APPROVED
                    : "REJECT".equals(input.action()) ? LabelRepository.REJECTED : null;
            boolean policy = LabelRepository.POLICY.equals(input.targetKind());
            if (state == null || !policy && !LabelRepository.DEVICE.equals(input.targetKind())) {
                throw invalid("A change is APPROVE or REJECT on a DEVICE or a POLICY.");
            }
            if (!activeIds.contains(input.labelId())) {
                throw new Refusal(409, "LABEL_NOT_ACTIVE", "A chosen label was removed. Reload the page.", Map.of());
            }
            if (!(policy ? policyIds : deviceIds).contains(input.targetId())) {
                throw new Refusal(404, "TARGET_NOT_FOUND", "A chosen firewall or policy is no longer there. Reload the page.", Map.of());
            }
            decisions.put(key(input.labelId(), input.targetKind(), input.targetId()),
                    new Decision(input.labelId(), input.targetKind(), input.targetId(), state));
        }
        repository.decide(actor, List.copyOf(decisions.values()));
        // A firewall's approved label is what its policies are suggested.
        suggest(actor);
        return Map.of("changed", decisions.size());
    }

    // ------------------------------------------------------------------------------------- groups and labels

    public Map<String, Object> createGroup(String actor, String name) {
        String checked = checkName(name);
        return named(() -> Map.of("id", repository.createGroup(actor, checked)));
    }

    public Map<String, Object> renameGroup(String actor, String groupId, String name) {
        String checked = checkName(name);
        return named(() -> done(repository.renameGroup(actor, groupId, checked)));
    }

    /** Removing a group or label that something carries first answers how many, and retires only when confirmed. */
    public Map<String, Object> retireGroup(String actor, String groupId, boolean confirmed) {
        List<String> ids = repository.labels().stream().filter(l -> l.groupId().equals(groupId) && !l.retired()).map(Label::id).toList();
        requireConfirmation(ids, confirmed);
        return done(repository.retireGroup(actor, groupId));
    }

    public Map<String, Object> restoreGroup(String actor, String groupId) {
        return named(() -> done(repository.restoreGroup(actor, groupId)));
    }

    public Map<String, Object> reorderGroups(String actor, List<String> ids) {
        repository.reorderGroups(actor, checkIds(ids));
        return Map.of("done", true);
    }

    public Map<String, Object> createLabel(String actor, String groupId, String name, String parts) {
        String checked = checkName(name);
        List<String> checkedParts = checkParts(parts);
        return named(() -> {
            Optional<String> id = repository.createLabel(actor, groupId, checked, checkedParts);
            return Map.of("id", id.orElseThrow(LabelService::notFound));
        });
    }

    public Map<String, Object> updateLabel(String actor, String labelId, String name, String parts) {
        String checked = checkName(name);
        List<String> checkedParts = checkParts(parts);
        return named(() -> done(repository.updateLabel(actor, labelId, checked, checkedParts)));
    }

    public Map<String, Object> retireLabel(String actor, String labelId, boolean confirmed) {
        requireConfirmation(List.of(labelId), confirmed);
        return done(repository.retireLabel(actor, labelId));
    }

    public Map<String, Object> restoreLabel(String actor, String labelId) {
        return named(() -> done(repository.restoreLabel(actor, labelId)));
    }

    public Map<String, Object> reorderLabels(String actor, String groupId, List<String> ids) {
        repository.reorderLabels(actor, groupId, checkIds(ids));
        return Map.of("done", true);
    }

    // ------------------------------------------------------------------------------------------------ pieces

    /** Existing firewalls and policies that carry a label (approved); networks are counted by the repository. */
    private record Carried(Set<String> devices, Set<String> policies) {
        static final Carried NONE = new Carried(Set.of(), Set.of());
    }

    private Map<String, Carried> carried() {
        Set<String> deviceIds = targets.devices().stream().map(DeviceTarget::id).collect(Collectors.toSet());
        PolicyTargets policies = targets.policies();
        Set<String> policyIds = policies.policies().stream().map(PolicyTarget::id).collect(Collectors.toSet());
        Map<String, Carried> out = new LinkedHashMap<>();
        for (Assignment a : repository.assignments()) {
            if (!a.state().equals(LabelRepository.APPROVED)) {
                continue;
            }
            boolean device = a.targetKind().equals(LabelRepository.DEVICE);
            // An unreadable policy list must not hide what carries a label: count the stored assignment then.
            if (device ? deviceIds.contains(a.targetId()) : !policies.complete() || policyIds.contains(a.targetId())) {
                Carried carried = out.computeIfAbsent(a.labelId(), id -> new Carried(new LinkedHashSet<>(), new LinkedHashSet<>()));
                (device ? carried.devices() : carried.policies()).add(a.targetId());
            }
        }
        return out;
    }

    private void requireConfirmation(List<String> labelIds, boolean confirmed) {
        if (confirmed) {
            return;
        }
        Map<String, Carried> carried = carried();
        Set<String> devices = new LinkedHashSet<>();
        Set<String> policies = new LinkedHashSet<>();
        labelIds.forEach(id -> {
            devices.addAll(carried.getOrDefault(id, Carried.NONE).devices());
            policies.addAll(carried.getOrDefault(id, Carried.NONE).policies());
        });
        Map<String, Integer> networkCounts = repository.networkApprovedCounts();
        int networks = labelIds.stream().mapToInt(id -> networkCounts.getOrDefault(id, 0)).sum();
        if (!devices.isEmpty() || !policies.isEmpty() || networks > 0) {
            throw new Refusal(409, "IN_USE", "In use. Confirm to remove it; it can be brought back.",
                    Map.of("devices", devices.size(), "policies", policies.size(), "networks", networks));
        }
    }

    private List<Label> activeLabels() {
        Set<String> groups = repository.groups().stream().filter(g -> !g.retired()).map(Group::id).collect(Collectors.toSet());
        return repository.labels().stream().filter(l -> !l.retired() && groups.contains(l.groupId())).toList();
    }

    private static String unitKey(DeviceTarget device) {
        return device.cluster() == null || device.cluster().isBlank() ? "device\n" + device.id() : "cluster\n" + device.cluster();
    }

    /** A cluster and its members are one unit. */
    private static Map<String, List<DeviceTarget>> units(List<DeviceTarget> firewalls) {
        Map<String, List<DeviceTarget>> units = new LinkedHashMap<>();
        firewalls.forEach(device -> units.computeIfAbsent(unitKey(device), k -> new ArrayList<>()).add(device));
        return units;
    }

    /** Label to reason kind and matched part: the cluster name first, then every member's name. */
    private static Map<String, String[]> nameHits(List<DeviceTarget> members, LabelNameMatcher matcher, List<Label> active) {
        Map<String, String[]> hits = new LinkedHashMap<>();
        matcher.match(clusterText(members.get(0).cluster())).hits()
                .forEach((label, part) -> hits.putIfAbsent(label, new String[] {"CLUSTER_NAME", part}));
        for (DeviceTarget member : members) {
            matcher.match(member.name()).hits().forEach((label, part) -> hits.putIfAbsent(label, new String[] {"DEVICE_NAME", part}));
        }
        dropContradiction(hits.keySet(), seeded(active, "PRODUCTION"), seeded(active, "TEST_ODM"));
        return hits;
    }

    private NetworkEvidence.Result evidence(Map<String, List<DeviceTarget>> units, List<Label> active) {
        List<String> ids = units.values().stream().flatMap(List::stream).map(DeviceTarget::id).toList();
        IpamRules rules = new IpamRules(mapping.get(), active.stream().map(Label::id).collect(Collectors.toSet()));
        return NetworkEvidence.derive(units, connected.connected(ids), rules, clock.instant());
    }

    /**
     * Beside each undecided suggestion, what the connected networks and (for a network suggestion) the name say. Within one
     * group, name suggestions and network suggestions with no label in common are a conflict: both stay, neither is chosen.
     */
    @SuppressWarnings("unchecked")
    private void putNetworkReasons(Map<String, Object> row, List<Assignment> assigned, NetworkEvidence.Unit unit,
            Map<String, String[]> byName, Map<String, String> groupOf, Map<String, Group> groups, boolean masked) {
        Map<String, Object> inventory = new LinkedHashMap<>();
        inventory.put("state", unit.state().name());
        inventory.put("collectedAt", unit.collectedAt() == null ? null : unit.collectedAt().toString());
        row.put("networkInventory", inventory);
        Map<String, Set<String>> named = new LinkedHashMap<>();
        Map<String, Set<String>> networked = new LinkedHashMap<>();
        List<Map<String, Object>> labels = (List<Map<String, Object>>) row.get("labels");
        for (int i = 0; i < assigned.size(); i++) {
            Assignment a = assigned.get(i);
            if (!a.state().equals(LabelRepository.SUGGESTED)) {
                continue;
            }
            Map<String, Object> label = labels.get(i);
            NetworkEvidence.Label found = unit.labels().get(a.labelId());
            String[] name = byName.get(a.labelId());
            boolean fromName = a.source().equals(LabelRepository.NAME_SUGGESTION);
            if (found != null) {
                Map<String, Object> network = new LinkedHashMap<>();
                network.put("interfaces", found.interfaces());
                network.put("virtualSystems", found.virtualSystems());
                network.put("values", found.words().stream().map(word -> Map.of("attribute", word.attribute().name(),
                        "value", IpamNetworkService.shownValue(word.value(), masked))).distinct().toList());
                network.put("collectedAt", found.collectedAt().toString());
                network.put("stale", found.stale());
                label.put("network", network);
                networked.computeIfAbsent(groupOf.get(a.labelId()), g -> new LinkedHashSet<>()).add(a.labelId());
            }
            if (!fromName && name != null) {
                Map<String, Object> also = new LinkedHashMap<>();
                also.put("reason", name[0]);
                if (!masked) {
                    also.put("matchedPart", name[1]);
                }
                label.put("alsoFromName", also);
            }
            if (fromName || name != null) {
                named.computeIfAbsent(groupOf.get(a.labelId()), g -> new LinkedHashSet<>()).add(a.labelId());
            }
        }
        List<String> conflicts = new ArrayList<>();
        named.forEach((groupId, names) -> {
            Set<String> others = networked.get(groupId);
            if (others != null && java.util.Collections.disjoint(names, others)) {
                Group group = groups.get(groupId);
                conflicts.add(shownName("GROUP", group.id(), group.seedKey(), group.name(), masked));
                for (int i = 0; i < assigned.size(); i++) {
                    if (names.contains(assigned.get(i).labelId()) || others.contains(assigned.get(i).labelId())) {
                        labels.get(i).put("conflict", true);
                    }
                }
            }
        });
        row.put("conflicts", conflicts);
    }

    private static LabelNameMatcher matcher(List<Label> active) {
        Map<String, List<String>> parts = new LinkedHashMap<>();
        active.forEach(label -> parts.put(label.id(), label.nameParts()));
        return new LabelNameMatcher(parts);
    }

    private static String seeded(List<Label> labels, String seedKey) {
        return labels.stream().filter(l -> seedKey.equals(l.seedKey())).map(Label::id).findFirst().orElse(null);
    }

    /** A name, or a set of firewalls, that says both Production and Test/ODM is ambiguous: neither is suggested. */
    private static void dropContradiction(Set<String> labelIds, String production, String test) {
        if (production != null && test != null && labelIds.contains(production) && labelIds.contains(test)) {
            labelIds.remove(production);
            labelIds.remove(test);
        }
    }

    private static void add(Map<String, Suggestion> derived, Suggestion s) {
        derived.putIfAbsent(key(s.labelId(), s.targetKind(), s.targetId()), s);
    }

    private static String key(String labelId, String kind, String targetId) {
        return labelId + '\n' + kind + '\n' + targetId;
    }

    /** A cluster reference that is a product key ({@code fgt-ha|...}) is no name. */
    private static String clusterText(String cluster) {
        return cluster == null || cluster.indexOf('|') >= 0 ? null : cluster;
    }

    private String deviceName(DeviceTarget device, boolean masked) {
        String name = device.name();
        if (!masked || name == null) {
            return name;
        }
        if (names == null) {
            return null;
        }
        return device.hostname() != null && !device.hostname().isBlank()
                ? names.maskDeviceName(name, device.cluster(), device.id(), device.managementAddress())
                : names.maskDeviceName(name, device.cluster(), device.id());
    }

    private String clusterName(String cluster, boolean masked) {
        if (cluster == null || cluster.isBlank()) {
            return null;
        }
        if (!masked) {
            return clusterText(cluster);
        }
        return names == null ? null : names.maskClusterName(cluster);
    }

    /** The same projection the policy list applies, so one policy has one pseudonym everywhere. */
    private void putPolicyNames(Map<String, Object> row, PolicyTarget policy, boolean masked) {
        Map<String, Object> plain = new LinkedHashMap<>();
        plain.put("sourceId", policy.sourceId() == null ? "" : policy.sourceId());
        plain.put("name", policy.name() == null ? "" : policy.name());
        plain.put("containerName", policy.containerName() == null ? "" : policy.containerName());
        if (!masked) {
            row.put("name", plain.get("name"));
            row.put("containerName", plain.get("containerName"));
            return;
        }
        Object shown = names == null || ips == null ? null : PolicyPrivacy.mask(plain, "", names, ips);
        row.put("name", shown instanceof Map<?, ?> map ? map.get("name") : "");
        row.put("containerName", shown instanceof Map<?, ?> map ? map.get("containerName") : "");
    }

    private static void putLabels(Map<String, Object> row, List<Assignment> assigned, boolean masked) {
        row.put("labels", assigned.stream().map(a -> {
            Map<String, Object> label = new LinkedHashMap<>();
            label.put("labelId", a.labelId());
            label.put("state", a.state());
            label.put("source", a.source());
            label.put("reason", a.reasonKind());
            if (!masked) {
                label.put("matchedPart", a.matchedPart());
            }
            return label;
        }).toList());
    }

    /** The parts themselves are name parts: a masked answer only says that the name is ambiguous. */
    private static void putAmbiguous(Map<String, Object> row, Set<String> parts, boolean masked) {
        row.put("ambiguous", !parts.isEmpty());
        if (!masked) {
            row.put("ambiguousParts", List.copyOf(parts));
        }
    }

    private static long approvedCount(List<Assignment> assigned) {
        return assigned.stream().filter(a -> a.state().equals(LabelRepository.APPROVED)).count();
    }

    private record Row(Map<String, Object> body, long approved, String group, String name) {
    }

    private static void putRows(Map<String, Object> body, String key, List<Row> rows) {
        rows.sort(Comparator.comparing((Row r) -> r.approved() > 0).thenComparing(Row::group).thenComparing(Row::name));
        body.put(key, rows.stream().map(Row::body).toList());
    }

    private static String text(Object value) {
        return value == null ? "" : value.toString().toLowerCase(Locale.ROOT);
    }

    private static String shownName(String kind, String id, String seedKey, String name, boolean masked) {
        if (!masked || seedKey != null && name.equals(SEEDED_NAMES.get(seedKey))) {
            return name;
        }
        return kind + "-" + id.substring(0, Math.min(6, id.length())).toUpperCase(Locale.ROOT);
    }

    private static String checkName(String name) {
        String trimmed = name == null ? "" : name.strip();
        if (trimmed.isEmpty() || trimmed.length() > MAX_NAME || trimmed.chars().anyMatch(Character::isISOControl)) {
            throw invalid("A name is 1 to " + MAX_NAME + " characters.");
        }
        return trimmed;
    }

    /** Comma or space separated; letters only, because names are split at everything else. */
    static List<String> checkParts(String parts) {
        Set<String> out = new LinkedHashSet<>();
        for (String piece : (parts == null ? "" : parts).split("[,\\s]+")) {
            if (piece.isEmpty()) {
                continue;
            }
            if (!NAME_PART.matcher(piece).matches()) {
                throw invalid("A name part is 2 to 30 letters, without digits or signs.");
            }
            out.add(piece.toLowerCase(Locale.ROOT));
        }
        if (out.size() > MAX_PARTS) {
            throw invalid("At most " + MAX_PARTS + " name parts per label.");
        }
        return List.copyOf(out);
    }

    private static List<String> checkIds(List<String> ids) {
        if (ids == null || ids.isEmpty() || ids.size() > 500 || ids.stream().anyMatch(Objects::isNull)) {
            throw invalid("Give the ids in their new order.");
        }
        return ids;
    }

    private static Map<String, Object> done(boolean changed) {
        if (!changed) {
            throw notFound();
        }
        return Map.of("done", true);
    }

    private static Refusal notFound() {
        return new Refusal(404, "NOT_FOUND", "Not found, or removed meanwhile. Reload the page.", Map.of());
    }

    private static Refusal invalid(String message) {
        return new Refusal(400, "INVALID", message, Map.of());
    }

    private static <T> T named(java.util.function.Supplier<T> write) {
        try {
            return write.get();
        } catch (IntegrityConstraintViolationException duplicate) {
            throw new Refusal(409, "NAME_IN_USE", "That name is already used in this place.", Map.of());
        }
    }
}
