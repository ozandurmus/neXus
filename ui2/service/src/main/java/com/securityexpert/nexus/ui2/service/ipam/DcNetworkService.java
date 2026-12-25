package com.securityexpert.nexus.ui2.service.ipam;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Stored;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Target;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfKey;
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTargets;

/**
 * The data center network table (PO 2026-12-24): the upload (dry run, then replace), the mapping of VRF and tenant to a
 * firewall policy a person sets, per site, and the one lookup from an address or range to the firewall in front of it
 * ({@link #lookup}). The policies a key can be mapped to are the stored ones; no name is compared to guess a mapping.
 *
 * <p>An operator classification: never evidence, never an identity or authorization input. Log lines and refusals carry
 * counts and closed words, never a value of the file. With {@code masked} true (aiview) no network, VLAN, VRF, VLAN group,
 * tenant or policy name is answered, and a single address cannot be asked, as for the IPAM network list.</p>
 */
public final class DcNetworkService {

    static final int MAX_LISTED = 200;
    static final int MAX_KEYS_LISTED = 500;
    static final int MAX_MAPPING_ENTRIES = 500;
    static final int MAX_VRF = 128;
    static final int MAX_TENANT = 256;

    private static final Comparator<VrfKey> BY_KEY = Comparator.comparing(VrfKey::vrf)
            .thenComparing(VrfKey::tenant, Comparator.nullsFirst(Comparator.naturalOrder()));

    private static final Logger LOG = LoggerFactory.getLogger(DcNetworkService.class);

    /**
     * One change of the mapping of a VRF and tenant ({@code tenant} absent: the rows without one). {@code target} is POLICY
     * (with {@code policyId}), SWITCH, or NONE (remove the whole key). {@code secondTarget} is for the second-site network:
     * POLICY (with {@code secondPolicyId}), SWITCH, NONE (remove it), or absent (left as stored).
     */
    public record VrfInput(String vrf, String tenant, String target, String policyId, String secondTarget,
            String secondPolicyId) {
    }

    private final DcNetworkRepository repository;
    private final Supplier<PolicyTargets> policies;
    private final Clock clock;

    public DcNetworkService(DcNetworkRepository repository, Supplier<PolicyTargets> policies, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.policies = Objects.requireNonNull(policies, "policies");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    // ------------------------------------------------------------------------------------------------ upload

    /** The dry run: what replacing the table with this file would do. Nothing is written. */
    public Map<String, Object> preview(byte[] file) {
        Map<String, Object> body = summary(file, parse(file));
        body.put("committed", false);
        return body;
    }

    /** Replaces the table with the file of a dry run, named by its digest. */
    public Map<String, Object> commit(String actor, byte[] file, String reviewedSha256) {
        if (reviewedSha256 == null || !reviewedSha256.equals(IpamNetworkService.sha256(file))) {
            throw new IpamNetworkService.Refusal(409, "FILE_NOT_REVIEWED",
                    "Run the dry run on this exact file and send its fileSha256.", Map.of());
        }
        DcNetworkCsv.Parsed parsed = parse(file);
        if (parsed.rows().isEmpty()) {
            throw new IpamNetworkService.Refusal(422, "NO_VALID_ROW", "The file holds no readable row; nothing was changed.",
                    Map.of("rows", parsed.dataRows(), "unreadableRows", listed(parsed.unreadable())));
        }
        Map<String, Object> body = summary(file, parsed);
        repository.replace(actor, clock.instant(), parsed.rows());
        body.put("committed", true);
        LOG.info("ipam_dc_upload rows={} accepted={} added={} removed={} changed={}", parsed.dataRows(), parsed.rows().size(),
                body.get("networksAdded"), body.get("networksRemoved"), body.get("networksChanged"));
        return body;
    }

    private static DcNetworkCsv.Parsed parse(byte[] file) {
        try {
            return DcNetworkCsv.parse(file);
        } catch (IpamCsv.Rejected rejected) {
            throw new IpamNetworkService.Refusal("FILE_TOO_LARGE".equals(rejected.code()) ? 413 : 422, rejected.code(),
                    rejected.getMessage(), Map.of());
        }
    }

    private Map<String, Object> summary(byte[] file, DcNetworkCsv.Parsed parsed) {
        List<Row> before = repository.rows().stream().map(Stored::row).toList();
        List<VrfMapping> mappings = repository.mappings();
        Map<String, Map<Row, Long>> old = byNetwork(before);
        Map<String, Map<Row, Long>> next = byNetwork(parsed.rows());
        long added = next.keySet().stream().filter(network -> !old.containsKey(network)).count();
        long removed = old.keySet().stream().filter(network -> !next.containsKey(network)).count();
        long changed = next.entrySet().stream()
                .filter(e -> old.containsKey(e.getKey()) && !old.get(e.getKey()).equals(e.getValue())).count();
        Map<VrfKey, VrfMapping> mapped = byKey(mappings);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fileSha256", IpamNetworkService.sha256(file));
        body.put("rows", parsed.dataRows());
        body.put("accepted", parsed.rows().size());
        body.put("skipped", parsed.unreadable().stream().filter(u -> !u.loaded()).count());
        body.put("unreadableRows", listed(parsed.unreadable()));
        body.put("unreadableRowsMore", Math.max(0, parsed.unreadable().size() - MAX_LISTED));
        body.put("missingColumns", parsed.missingColumns());
        body.put("unknownColumns", parsed.unknownColumns());
        body.put("rowsBefore", before.size());
        body.put("networks", next.size());
        body.put("networksAdded", added);
        body.put("networksRemoved", removed);
        body.put("networksChanged", changed);
        body.put("networksUnchanged", next.size() - added - changed);
        body.put("conflictNetworks", new DcNetworkLookup(parsed.rows(), mappings).conflictNetworks().size());
        body.put("rowsWithoutVrf", parsed.rows().stream().filter(row -> row.vrf() == null).count());
        body.put("keys", keys(parsed.rows()).size());
        capped(body, "unmappedKeys", unmappedFirst(parsed.rows(), mapped));
        capped(body, "unmappedSecondSiteKeys", unmappedSecond(parsed.rows(), mapped));
        return body;
    }

    private static void capped(Map<String, Object> body, String name, Map<VrfKey, Integer> unmapped) {
        body.put(name, keyCounts(unmapped).stream().limit(MAX_KEYS_LISTED).toList());
        body.put(name + "More", Math.max(0, unmapped.size() - MAX_KEYS_LISTED));
    }

    private static List<Map<String, Object>> keyCounts(Map<VrfKey, Integer> counts) {
        return counts.entrySet().stream().map(e -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("vrf", e.getKey().vrf());
            entry.put("tenant", e.getKey().tenant());
            entry.put("rows", e.getValue());
            return entry;
        }).toList();
    }

    private static VrfKey key(Row row) {
        return new VrfKey(row.vrf(), row.tenant());
    }

    private static Map<VrfKey, VrfMapping> byKey(List<VrfMapping> mappings) {
        return mappings.stream().collect(Collectors.toMap(VrfMapping::key, Function.identity()));
    }

    /** The keys of the rows that name a VRF, each with its row count. */
    private static Map<VrfKey, Integer> keys(List<Row> rows) {
        Map<VrfKey, Integer> out = new TreeMap<>(BY_KEY);
        rows.stream().filter(row -> row.vrf() != null).forEach(row -> out.merge(key(row), 1, Integer::sum));
        return out;
    }

    private static Map<VrfKey, Integer> unmappedFirst(List<Row> rows, Map<VrfKey, VrfMapping> mapped) {
        Map<VrfKey, Integer> out = keys(rows);
        out.keySet().removeIf(mapped::containsKey);
        return out;
    }

    /**
     * The keys without a second target that need one, with the rows that need it: rows with a second-site network that no
     * row lists as its own (a listed one is decided by that row's key).
     */
    private static Map<VrfKey, Integer> unmappedSecond(List<Row> rows, Map<VrfKey, VrfMapping> mapped) {
        Set<String> own = rows.stream().map(Row::network).collect(Collectors.toSet());
        Map<VrfKey, Integer> out = keys(rows.stream()
                .filter(row -> row.secondSiteNetwork() != null && !own.contains(row.secondSiteNetwork())).toList());
        out.keySet().removeIf(key -> mapped.containsKey(key) && mapped.get(key).secondTarget() != null);
        return out;
    }

    private static Map<String, Map<Row, Long>> byNetwork(List<Row> rows) {
        return rows.stream().collect(Collectors.groupingBy(Row::network, Collectors.groupingBy(Function.identity(), Collectors.counting())));
    }

    private static List<Map<String, Object>> listed(List<DcNetworkCsv.Unreadable> unreadable) {
        return unreadable.stream().limit(MAX_LISTED).map(u -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("row", u.row());
            entry.put("reason", u.reason());
            entry.put("loaded", u.loaded());
            return entry;
        }).toList();
    }

    // ------------------------------------------------------------------------------------------------ lookup

    /** The one lookup: the firewall in front of an address or range, from the stored table and mapping. */
    public DcNetworkLookup.Resolution lookup(DcNetworkLookup.Range range) {
        return resolve(repository.rows(), range);
    }

    private DcNetworkLookup.Resolution resolve(List<Stored> stored, DcNetworkLookup.Range range) {
        return new DcNetworkLookup(stored.stream().map(Stored::row).toList(), repository.mappings()).resolve(range);
    }

    /** The lookup as an answer; refused for aiview, whose question would say whether an address is listed. */
    public Map<String, Object> lookupAnswer(String query, boolean readPolicies, boolean masked) {
        if (masked) {
            throw new IpamNetworkService.Refusal(403, "NOT_PERMITTED", "Addresses cannot be searched in this view.", Map.of());
        }
        DcNetworkLookup.Range range = DcNetworkLookup.Range.parse(query);
        if (range == null) {
            throw invalid("Give an IPv4 address, a block (192.0.2.0/24) or a range (192.0.2.1-192.0.2.9).");
        }
        List<Stored> stored = repository.rows();
        DcNetworkLookup.Resolution found = resolve(stored, range);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", found.status().name());
        body.put("from", DcNetworkLookup.Range.text(found.range().from()));
        body.put("to", DcNetworkLookup.Range.text(found.range().to()));
        body.put("vrfs", found.vrfs());
        if (found.site() != null) {
            body.put("site", found.site().name());
        }
        body.put("matches", found.matches().stream().map(match -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("network", match.network());
            entry.put("secondSite", match.secondSite());
            entry.put("vlanId", match.row().vlanId());
            entry.put("vlanName", match.row().vlanName());
            entry.put("vrf", match.row().vrf());
            entry.put("vlanGroup", match.row().vlanGroup());
            entry.put("tenant", match.row().tenant());
            return entry;
        }).toList());
        body.put("moreMatches", found.moreMatches());
        body.put("partlyInTable", found.partlyInTable());
        if (found.policyId() != null) {
            body.put("policy", policy(found.policyId(), readPolicies ? known(policies.get()) : null));
        }
        body.put("tableRows", stored.size());
        body.put("tableUploadedAt", uploadedAt(stored));
        return body;
    }

    // ------------------------------------------------------------------------------------------------ list

    /** One page of the table, each row with what its network and its second-site network answer. */
    public Map<String, Object> list(int page, int size, boolean canManage, boolean masked) {
        int pageSize = Math.max(1, Math.min(size, IpamNetworkService.MAX_PAGE));
        int pageNumber = Math.max(0, Math.min(page, DcNetworkCsv.MAX_ROWS));
        List<Stored> stored = repository.rows();
        List<VrfMapping> mappings = repository.mappings();
        List<Row> rows = stored.stream().map(Stored::row).toList();
        DcNetworkLookup lookup = new DcNetworkLookup(rows, mappings);
        Map<VrfKey, VrfMapping> mapped = byKey(mappings);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("total", stored.size());
        body.put("page", pageNumber);
        body.put("size", pageSize);
        body.put("rows", stored.stream().skip((long) pageNumber * pageSize).limit(pageSize)
                .map(s -> listed(s, lookup, masked)).toList());
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("networks", rows.stream().map(Row::network).distinct().count());
        counts.put("conflictNetworks", lookup.conflictNetworks().size());
        counts.put("keys", keys(rows).size());
        counts.put("unmappedKeys", unmappedFirst(rows, mapped).size());
        counts.put("unmappedSecondSiteKeys", unmappedSecond(rows, mapped).size());
        body.put("counts", counts);
        body.put("uploadedAt", uploadedAt(stored));
        body.put("canManage", canManage && !masked);
        body.put("masked", masked);
        return body;
    }

    private static Map<String, Object> listed(Stored stored, DcNetworkLookup lookup, boolean masked) {
        Row row = stored.row();
        DcNetworkLookup.Status status = lookup.statusOf(row.network());
        DcNetworkLookup.Status second = row.secondSiteNetwork() == null ? null : lookup.statusOf(row.secondSiteNetwork());
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("id", stored.id());
        if (!masked) {
            entry.put("vlanId", row.vlanId());
            entry.put("vlanName", row.vlanName());
            entry.put("network", row.network());
            entry.put("vrf", row.vrf());
            entry.put("vlanGroup", row.vlanGroup());
            entry.put("tenant", row.tenant());
            entry.put("secondSiteNetwork", row.secondSiteNetwork());
        }
        entry.put("status", status.name());
        entry.put("conflict", status == DcNetworkLookup.Status.CONFLICT || second == DcNetworkLookup.Status.CONFLICT);
        entry.put("secondSite", row.secondSiteNetwork() != null);
        entry.put("secondSiteStatus", second == null ? null : second.name());
        return entry;
    }

    private static String uploadedAt(List<Stored> stored) {
        return stored.stream().map(Stored::importedAt).max(Instant::compareTo).map(Instant::toString).orElse(null);
    }

    // ------------------------------------------------------------------------------------------------ mapping

    /**
     * Every VRF and tenant of the table and every mapped one, which are still unmapped for the first and for the second
     * site, and the policies to pick from. Policy names are answered to a caller who may read policies; aiview gets counts
     * only.
     */
    public Map<String, Object> mapping(boolean canManage, boolean readPolicies, boolean masked) {
        List<Row> rows = repository.rows().stream().map(Stored::row).toList();
        Map<VrfKey, Integer> inTable = keys(rows);
        Map<VrfKey, Integer> secondInTable = keys(rows.stream().filter(row -> row.secondSiteNetwork() != null).toList());
        Map<VrfKey, VrfMapping> mapped = byKey(repository.mappings());
        Set<VrfKey> all = new TreeSet<>(BY_KEY);
        all.addAll(inTable.keySet());
        all.addAll(mapped.keySet());
        Map<VrfKey, Integer> unmapped = unmappedFirst(rows, mapped);
        Map<VrfKey, Integer> unmappedSecond = unmappedSecond(rows, mapped);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("canManage", canManage && !masked);
        body.put("masked", masked);
        body.put("keys", all.size());
        body.put("unmapped", unmapped.size());
        body.put("unmappedSecondSite", unmappedSecond.size());
        body.put("toPolicy", mapped.values().stream().filter(m -> m.target() == Target.POLICY).count());
        body.put("toSwitch", mapped.values().stream().filter(m -> m.target() == Target.SWITCH).count());
        body.put("secondSiteToPolicy", mapped.values().stream().filter(m -> m.secondTarget() == Target.POLICY).count());
        body.put("secondSiteToSwitch", mapped.values().stream().filter(m -> m.secondTarget() == Target.SWITCH).count());
        if (masked) {
            return body;
        }
        PolicyTargets targets = readPolicies ? policies.get() : null;
        Map<String, PolicyTarget> known = targets == null ? null : known(targets);
        body.put("entries", all.stream().map(key -> {
            VrfMapping m = mapped.get(key);
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("vrf", key.vrf());
            entry.put("tenant", key.tenant());
            entry.put("rows", inTable.getOrDefault(key, 0));
            entry.put("secondSiteRows", secondInTable.getOrDefault(key, 0));
            entry.put("target", m == null ? null : m.target().name());
            if (m != null && m.target() == Target.POLICY) {
                entry.put("policy", policy(m.policyId(), known));
            }
            entry.put("secondTarget", m == null || m.secondTarget() == null ? null : m.secondTarget().name());
            if (m != null && m.secondTarget() == Target.POLICY) {
                entry.put("secondPolicy", policy(m.secondPolicyId(), known));
            }
            return entry;
        }).toList());
        body.put("unmappedKeys", keyCounts(unmapped));
        body.put("unmappedSecondSiteKeys", keyCounts(unmappedSecond));
        body.put("policiesReadable", readPolicies);
        if (targets != null) {
            body.put("policiesComplete", targets.complete());
            if (canManage) {
                body.put("knownPolicies", targets.policies().stream().map(p -> policy(p.id(), known)).toList());
            }
        }
        return body;
    }

    /** Adds, changes and removes mappings. A policy is one of the stored ones, picked by its id. */
    public Map<String, Object> saveMapping(String actor, List<VrfInput> inputs) {
        if (inputs == null || inputs.isEmpty() || inputs.size() > MAX_MAPPING_ENTRIES) {
            throw invalid("Give between 1 and " + MAX_MAPPING_ENTRIES + " entries.");
        }
        Map<VrfKey, VrfMapping> stored = byKey(repository.mappings());
        Map<VrfKey, VrfMapping> set = new LinkedHashMap<>();
        Set<VrfKey> removed = new LinkedHashSet<>();
        Set<VrfKey> seen = new LinkedHashSet<>();
        boolean namesPolicy = inputs.stream()
                .anyMatch(i -> i != null && ("POLICY".equals(i.target()) || "POLICY".equals(i.secondTarget())));
        Set<String> known = namesPolicy ? known(policies.get()).keySet() : Set.of();
        for (VrfInput input : inputs) {
            String vrf = input == null || input.vrf() == null ? "" : input.vrf().strip();
            if (vrf.isEmpty() || vrf.length() > MAX_VRF || vrf.chars().anyMatch(Character::isISOControl)) {
                throw invalid("A VRF is 1 to " + MAX_VRF + " characters.");
            }
            String tenant = input.tenant() == null || input.tenant().isBlank() ? null : input.tenant().strip();
            if (tenant != null && (tenant.length() > MAX_TENANT || tenant.chars().anyMatch(Character::isISOControl))) {
                throw invalid("A tenant is at most " + MAX_TENANT + " characters.");
            }
            VrfKey key = new VrfKey(vrf, tenant);
            if (!seen.add(key)) {
                throw invalid("A VRF and tenant is given twice.");
            }
            String policyId = blankToNull(input.policyId());
            String secondPolicyId = blankToNull(input.secondPolicyId());
            String secondTarget = blankToNull(input.secondTarget());
            if ("NONE".equals(input.target())) {
                if (policyId != null || secondPolicyId != null || secondTarget != null && !"NONE".equals(secondTarget)) {
                    throw invalid("A target of NONE removes the whole key; it takes no policy and no second target.");
                }
                removed.add(key);
                continue;
            }
            Target target = target(input.target(), policyId, known);
            Target second = null;
            if (secondTarget == null) {
                if (secondPolicyId != null) {
                    throw invalid("A secondPolicyId goes with a secondTarget of POLICY.");
                }
                VrfMapping before = stored.get(key);
                if (before != null) {
                    second = before.secondTarget();
                    secondPolicyId = before.secondPolicyId();
                }
            } else if ("NONE".equals(secondTarget)) {
                if (secondPolicyId != null) {
                    throw invalid("A secondPolicyId goes with a secondTarget of POLICY.");
                }
            } else {
                second = target(secondTarget, secondPolicyId, known);
            }
            set.put(key, new VrfMapping(vrf, tenant, target, policyId, second, secondPolicyId));
        }
        Set<VrfKey> inTable = keys(repository.rows().stream().map(Stored::row).toList()).keySet();
        repository.saveMappings(actor, new ArrayList<>(set.values()), new ArrayList<>(removed));
        LOG.info("ipam_vrf_mapping saved={} removed={}", set.size(), removed.size());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("saved", set.size());
        body.put("removed", removed.size());
        // Saved all the same: a mapping may be set before the table that names the key is uploaded.
        body.put("keysNotInTable", set.keySet().stream().filter(key -> !inTable.contains(key)).count());
        return body;
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    /** POLICY with one of the stored policies, or SWITCH without one. */
    private static Target target(String word, String policyId, Set<String> known) {
        if ("POLICY".equals(word)) {
            if (policyId == null || !known.contains(policyId)) {
                throw new IpamNetworkService.Refusal(409, "POLICY_NOT_KNOWN", "Pick one of the known policies. Reload the list.",
                        Map.of());
            }
            return Target.POLICY;
        }
        if (policyId == null && "SWITCH".equals(word)) {
            return Target.SWITCH;
        }
        throw invalid("A target is POLICY with a policy id, SWITCH or NONE.");
    }

    private static Map<String, PolicyTarget> known(PolicyTargets targets) {
        Map<String, PolicyTarget> out = new LinkedHashMap<>();
        targets.policies().forEach(p -> out.putIfAbsent(p.id(), p));
        return out;
    }

    /** {@code known} null: the caller may not read policies. A mapped policy that is no longer stored says so. */
    private static Map<String, Object> policy(String id, Map<String, PolicyTarget> known) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("id", id);
        if (known != null) {
            PolicyTarget target = known.get(id);
            entry.put("known", target != null);
            if (target != null) {
                entry.put("name", target.name());
                entry.put("containerName", target.containerName());
                entry.put("vendor", target.vendor());
            }
        }
        return entry;
    }

    private static IpamNetworkService.Refusal invalid(String message) {
        return new IpamNetworkService.Refusal(400, "INVALID", message, Map.of());
    }
}
