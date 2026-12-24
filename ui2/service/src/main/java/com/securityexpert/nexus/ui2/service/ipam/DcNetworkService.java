package com.securityexpert.nexus.ui2.service.ipam;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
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
import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.VrfMapping;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTarget;
import com.securityexpert.nexus.ui2.service.label.LabelTargets.PolicyTargets;

/**
 * The data center network table (PO 2026-12-24): the upload (dry run, then replace), the VRF to firewall policy mapping a
 * person sets, and the one lookup from an address or range to the firewall in front of it ({@link #lookup}). The policies a
 * VRF can be mapped to are the stored ones; no name is compared to guess a mapping.
 *
 * <p>An operator classification: never evidence, never an identity or authorization input. Log lines and refusals carry
 * counts and closed words, never a value of the file. With {@code masked} true (aiview) no network, VLAN, VRF, VLAN group,
 * tenant or policy name is answered, and a single address cannot be asked, as for the IPAM network list.</p>
 */
public final class DcNetworkService {

    static final int MAX_LISTED = 200;
    static final int MAX_VRFS_LISTED = 500;
    static final int MAX_MAPPING_ENTRIES = 500;
    static final int MAX_VRF = 128;

    private static final Logger LOG = LoggerFactory.getLogger(DcNetworkService.class);

    /** One change of the mapping: {@code target} is POLICY (with {@code policyId}), SWITCH, or NONE (remove). */
    public record VrfInput(String vrf, String target, String policyId) {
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
        Set<String> vrfs = vrfs(parsed.rows());
        Set<String> mapped = mappings.stream().map(VrfMapping::vrf).collect(Collectors.toSet());
        List<String> unmapped = vrfs.stream().filter(vrf -> !mapped.contains(vrf)).toList();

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
        body.put("vrfs", vrfs.size());
        body.put("unmappedVrfs", unmapped.stream().limit(MAX_VRFS_LISTED).toList());
        body.put("unmappedVrfsMore", Math.max(0, unmapped.size() - MAX_VRFS_LISTED));
        return body;
    }

    private static Map<String, Map<Row, Long>> byNetwork(List<Row> rows) {
        return rows.stream().collect(Collectors.groupingBy(Row::network, Collectors.groupingBy(Function.identity(), Collectors.counting())));
    }

    private static Set<String> vrfs(List<Row> rows) {
        return rows.stream().map(Row::vrf).filter(Objects::nonNull).collect(Collectors.toCollection(TreeSet::new));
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

    /** One page of the table, each row with what its VRF is mapped to, or that its network is in conflict. */
    public Map<String, Object> list(int page, int size, boolean canManage, boolean masked) {
        int pageSize = Math.max(1, Math.min(size, IpamNetworkService.MAX_PAGE));
        int pageNumber = Math.max(0, Math.min(page, DcNetworkCsv.MAX_ROWS));
        List<Stored> stored = repository.rows();
        List<VrfMapping> mappings = repository.mappings();
        List<Row> rows = stored.stream().map(Stored::row).toList();
        Set<String> conflicts = new DcNetworkLookup(rows, mappings).conflictNetworks();
        Set<String> vrfs = vrfs(rows);
        Map<String, Target> mapped = mappings.stream().collect(Collectors.toMap(VrfMapping::vrf, VrfMapping::target));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("total", stored.size());
        body.put("page", pageNumber);
        body.put("size", pageSize);
        body.put("rows", stored.stream().skip((long) pageNumber * pageSize).limit(pageSize)
                .map(s -> listed(s, mapped, conflicts, masked)).toList());
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("networks", rows.stream().map(Row::network).distinct().count());
        counts.put("conflictNetworks", conflicts.size());
        counts.put("vrfs", vrfs.size());
        counts.put("unmappedVrfs", vrfs.stream().filter(vrf -> !mapped.containsKey(vrf)).count());
        body.put("counts", counts);
        body.put("uploadedAt", uploadedAt(stored));
        body.put("canManage", canManage && !masked);
        body.put("masked", masked);
        return body;
    }

    private static Map<String, Object> listed(Stored stored, Map<String, Target> mapped, Set<String> conflicts, boolean masked) {
        Row row = stored.row();
        boolean conflict = conflicts.contains(row.network())
                || row.secondSiteNetwork() != null && conflicts.contains(row.secondSiteNetwork());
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
        Target target = row.vrf() == null ? null : mapped.get(row.vrf());
        DcNetworkLookup.Status status = conflict ? DcNetworkLookup.Status.CONFLICT
                : target == null ? DcNetworkLookup.Status.VRF_NOT_MAPPED
                : target == Target.SWITCH ? DcNetworkLookup.Status.SWITCH_NO_FIREWALL : DcNetworkLookup.Status.POLICY;
        entry.put("status", status.name());
        entry.put("conflict", conflict);
        entry.put("secondSite", row.secondSiteNetwork() != null);
        return entry;
    }

    private static String uploadedAt(List<Stored> stored) {
        return stored.stream().map(Stored::importedAt).max(Instant::compareTo).map(Instant::toString).orElse(null);
    }

    // ------------------------------------------------------------------------------------------------ mapping

    /**
     * Every VRF of the table and every mapped one, which are still unmapped, and the policies to pick from. Policy names
     * are answered to a caller who may read policies; aiview gets counts only.
     */
    public Map<String, Object> mapping(boolean canManage, boolean readPolicies, boolean masked) {
        List<Row> rows = repository.rows().stream().map(Stored::row).toList();
        Map<String, Integer> inTable = new TreeMap<>();
        rows.stream().map(Row::vrf).filter(Objects::nonNull).forEach(vrf -> inTable.merge(vrf, 1, Integer::sum));
        Map<String, VrfMapping> mapped = new LinkedHashMap<>();
        repository.mappings().forEach(m -> mapped.put(m.vrf(), m));
        Set<String> all = new TreeSet<>(inTable.keySet());
        all.addAll(mapped.keySet());
        List<String> unmapped = inTable.keySet().stream().filter(vrf -> !mapped.containsKey(vrf)).toList();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("canManage", canManage && !masked);
        body.put("masked", masked);
        body.put("vrfs", all.size());
        body.put("unmapped", unmapped.size());
        body.put("toPolicy", mapped.values().stream().filter(m -> m.target() == Target.POLICY).count());
        body.put("toSwitch", mapped.values().stream().filter(m -> m.target() == Target.SWITCH).count());
        if (masked) {
            return body;
        }
        PolicyTargets targets = readPolicies ? policies.get() : null;
        Map<String, PolicyTarget> known = targets == null ? null : known(targets);
        body.put("entries", all.stream().map(vrf -> {
            VrfMapping m = mapped.get(vrf);
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("vrf", vrf);
            entry.put("rows", inTable.getOrDefault(vrf, 0));
            entry.put("target", m == null ? null : m.target().name());
            if (m != null && m.target() == Target.POLICY) {
                entry.put("policy", policy(m.policyId(), known));
            }
            return entry;
        }).toList());
        body.put("unmappedVrfs", unmapped);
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
        Map<String, VrfMapping> set = new LinkedHashMap<>();
        Set<String> removed = new LinkedHashSet<>();
        Set<String> seen = new LinkedHashSet<>();
        Set<String> known = null;
        for (VrfInput input : inputs) {
            String vrf = input == null || input.vrf() == null ? "" : input.vrf().strip();
            if (vrf.isEmpty() || vrf.length() > MAX_VRF || vrf.chars().anyMatch(Character::isISOControl)) {
                throw invalid("A VRF is 1 to " + MAX_VRF + " characters.");
            }
            if (!seen.add(vrf)) {
                throw invalid("A VRF is given twice.");
            }
            String policyId = input.policyId() == null || input.policyId().isBlank() ? null : input.policyId();
            String target = input.target() == null ? "" : input.target();
            if ("POLICY".equals(target)) {
                known = known != null ? known : known(policies.get()).keySet();
                if (policyId == null || !known.contains(policyId)) {
                    throw new IpamNetworkService.Refusal(409, "POLICY_NOT_KNOWN",
                            "Pick one of the known policies. Reload the list.", Map.of());
                }
                set.put(vrf, new VrfMapping(vrf, Target.POLICY, policyId));
            } else if (policyId == null && "SWITCH".equals(target)) {
                set.put(vrf, new VrfMapping(vrf, Target.SWITCH, null));
            } else if (policyId == null && "NONE".equals(target)) {
                removed.add(vrf);
            } else {
                throw invalid("A target is POLICY with a policyId, SWITCH or NONE.");
            }
        }
        Set<String> inTable = vrfs(repository.rows().stream().map(Stored::row).toList());
        repository.saveMappings(actor, new ArrayList<>(set.values()), new ArrayList<>(removed));
        LOG.info("ipam_vrf_mapping saved={} removed={}", set.size(), removed.size());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("saved", set.size());
        body.put("removed", removed.size());
        // Saved all the same: a mapping may be set before the table that names the VRF is uploaded.
        body.put("vrfsNotInTable", set.keySet().stream().filter(vrf -> !inTable.contains(vrf)).count());
        return body;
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
