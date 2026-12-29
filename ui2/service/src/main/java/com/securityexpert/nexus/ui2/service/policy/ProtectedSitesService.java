package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * The V465 "protected sites" setting against the IPAM network list: the chosen location names become the ranges the rule
 * decisions read ({@link ProtectedSites}), and the settings screen gets the locations with their network counts. The list
 * is read and merged once per change of the list (import or a person's assignment) and of the choice. A failed read is
 * never "none chosen": {@link #current()} throws, which the decisions show as UNREADABLE.
 */
@Service
public class ProtectedSitesService {
    /** The networks of one location: every active one, and those that can protect. */
    private record Site(int networks, int protecting) {}

    /** What one reading of the list holds: the counts per location and the rows that can protect. */
    private record Listing(String revision, TreeMap<String, Site> sites, List<IpamNetworkRepository.Network> protecting) {}

    private record Built(Listing listing, List<String> chosen, ProtectedSites sites) {}

    private final Supplier<List<String>> chosen;
    private final Supplier<IpamNetworkRepository> ipam;
    private volatile Listing listing;
    private volatile Built built;

    @Autowired
    public ProtectedSitesService(PolicyScheduleSettingsService settings, ObjectProvider<IpamNetworkRepository> ipam) {
        this(settings::protectedSites, ipam::getIfAvailable);
    }

    ProtectedSitesService(Supplier<List<String>> chosen, Supplier<IpamNetworkRepository> ipam) {
        this.chosen = Objects.requireNonNull(chosen);
        this.ipam = Objects.requireNonNull(ipam);
    }

    /** The protected networks as chosen and listed now. NOT_SET does not read the list; a failing read throws. */
    ProtectedSites current() {
        List<String> names = chosen.get();
        if (names.isEmpty()) return ProtectedSites.NOT_SET;
        Listing now = listing();
        Built known = built;
        if (known != null && known.listing() == now && known.chosen().equals(names)) return known.sites();
        ProtectedSites sites = ProtectedSites.of(now.protecting(), names);
        built = new Built(now, List.copyOf(names), sites);
        return sites;
    }

    /**
     * For rule change jobs: the network rows of the chosen locations that protect there, test networks included
     * ({@link ProtectedSites#protects(IpamNetworkRepository.Network, boolean)}). Empty when no location is chosen; a
     * failing read throws.
     */
    public List<IpamNetworkRepository.Network> networksForRuleChanges() {
        Set<String> wanted = chosen.get().stream().map(String::strip).filter(name -> !name.isEmpty())
                .collect(Collectors.toSet());
        if (wanted.isEmpty()) return List.of();
        IpamNetworkRepository networks = ipam.get();
        if (networks == null) throw new IllegalStateException("no network list");
        return networks.all().stream().filter(network -> {
            String location = network.row().attributes().location();
            return location != null && wanted.contains(location.strip()) && ProtectedSites.protects(network, true);
        }).toList();
    }

    /**
     * The settings answer beside the chosen names: each location of the list with its counts, and the chosen names the list
     * no longer holds. {@code masked} (aiview) gets the counts only, never a name. A list that cannot be read gives no
     * counts (null), not zeros.
     */
    Map<String, Object> describe(List<String> names, boolean masked) {
        Map<String, Object> body = new LinkedHashMap<>();
        Listing now;
        try {
            now = listing();
        } catch (RuntimeException unreadable) {
            now = null;
        }
        body.put("ipam_locations_readable", now != null);
        body.put("protected_site_location_count", now == null ? null : now.sites().size());
        List<Map<String, Object>> options = new ArrayList<>();
        Integer protecting = null, missing = null;
        if (now != null) {
            protecting = 0;
            missing = 0;
            var all = new TreeMap<String, Site>(now.sites());
            for (String name : names) {
                Site site = now.sites().get(name);
                if (site == null) {
                    missing++;
                    all.put(name, new Site(0, 0));
                } else protecting += site.protecting();
            }
            for (var entry : all.entrySet()) {
                Map<String, Object> option = new LinkedHashMap<>();
                option.put("name", entry.getKey());
                option.put("networks", entry.getValue().networks());
                option.put("protecting_networks", entry.getValue().protecting());
                option.put("in_list", now.sites().containsKey(entry.getKey()));
                options.add(option);
            }
        }
        body.put("protected_site_options", masked ? List.of() : options);
        body.put("protected_site_networks", protecting);
        body.put("protected_sites_not_in_list", missing);
        return body;
    }

    private Listing listing() {
        IpamNetworkRepository networks = ipam.get();
        if (networks == null) throw new IllegalStateException("no network list");
        // The revision is read before the rows: a change in between is picked up by the next read.
        String revision = networks.revision();
        Listing known = listing;
        if (known != null && revision != null && revision.equals(known.revision())) return known;
        var sites = new TreeMap<String, Site>();
        List<IpamNetworkRepository.Network> protecting = new ArrayList<>();
        for (var network : networks.all()) {
            String location = network.row().attributes().location();
            if (!IpamNetworkRepository.ACTIVE.equals(network.state()) || location == null || location.isBlank()) continue;
            boolean protects = ProtectedSites.protects(network);
            if (protects) protecting.add(network);
            sites.merge(location.strip(), new Site(1, protects ? 1 : 0),
                    (a, b) -> new Site(a.networks() + b.networks(), a.protecting() + b.protecting()));
        }
        Listing fresh = new Listing(revision, sites, protecting);
        listing = fresh;
        return fresh;
    }
}
