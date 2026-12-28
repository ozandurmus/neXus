package com.securityexpert.nexus.ui2.service.rulechange;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.JooqProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;

/**
 * The protected sites of rule change jobs (docs/design/RULE_CHANGE_PROTECTED_SITES_2026_12_29.md): IPAM location names and
 * extra IPv4 networks. The route gate holds the roles: the ones that read rule change settings read them, only the one
 * that changes those settings writes them. Nothing here contacts a manager; the table audits every write.
 */
@RestController
public final class ProtectedSiteSettingsController {

    static final String PATH = "/api/v2/rule-change-settings/protected-sites";
    static final int MAX_NETWORKS = 2000;
    static final int MAX_LOCATIONS = 200;
    static final int MAX_LOCATION_LENGTH = 200;

    private final ProtectedSiteSettingsRepository repository;
    private final Supplier<List<IpamNetworkRepository.Network>> networks;
    private final Function<String, String> actorName;

    @Autowired
    public ProtectedSiteSettingsController(TransactionBoundary transactions,
            ObjectProvider<IpamNetworkRepository> ipam, ObjectProvider<LocalIdentityResolver> identities) {
        this(new JooqProtectedSiteSettingsRepository(transactions), () -> {
            IpamNetworkRepository known = ipam.getIfAvailable();
            return known == null ? List.of() : known.all();
        }, fingerprint -> {
            LocalIdentityResolver resolver = identities.getIfAvailable();
            return resolver == null ? fingerprint
                    : resolver.resolve(fingerprint).map(record -> record.localIdentityName()).orElse(fingerprint);
        });
    }

    ProtectedSiteSettingsController(ProtectedSiteSettingsRepository repository,
            Supplier<List<IpamNetworkRepository.Network>> networks, Function<String, String> actorName) {
        this.repository = repository;
        this.networks = networks;
        this.actorName = actorName;
    }

    /** {@code revision} is the one the values were read at; 0 when nothing was stored. */
    public record SitesRequest(@JsonProperty("locations") List<String> locations,
            @JsonProperty("extra_networks") List<String> extraNetworks, @JsonProperty("revision") Integer revision,
            @JsonProperty("reason") String reason) {
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> read() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(current());
    }

    @PutMapping(PATH)
    public ResponseEntity<Map<String, Object>> write(@RequestBody SitesRequest body, HttpServletRequest request) {
        if (body.locations() == null || body.extraNetworks() == null || body.revision() == null || body.revision() < 0) {
            return invalid("VALUES_REQUIRED", null);
        }
        String reason = body.reason() == null ? "" : body.reason().strip();
        if (reason.isEmpty()) {
            return invalid("REASON_REQUIRED", null);
        }
        if (reason.length() > RuleChangeSettingsController.MAX_REASON) {
            return invalid("REASON_TOO_LONG", null);
        }
        // The same name typed twice, in any case, is kept once, as it was typed first.
        Map<String, String> locations = new LinkedHashMap<>();
        for (String location : body.locations()) {
            String name = location == null ? "" : location.strip();
            if (name.isEmpty()) continue;
            if (name.length() > MAX_LOCATION_LENGTH || name.indexOf(0) >= 0) return invalid("LOCATION_TOO_LONG", null);
            locations.putIfAbsent(name.toLowerCase(Locale.ROOT), name);
        }
        if (locations.size() > MAX_LOCATIONS) {
            return invalid("TOO_MANY_LOCATIONS", null);
        }
        Set<String> extras = new LinkedHashSet<>();
        for (int i = 0; i < body.extraNetworks().size(); i++) {
            String text = body.extraNetworks().get(i) == null ? "" : body.extraNetworks().get(i).strip();
            if (text.isEmpty()) continue;
            String network = normalised(text);
            if (network == null) return invalid("NETWORK_NOT_READABLE", i + 1);
            extras.add(network);
        }
        if (extras.size() > MAX_NETWORKS) {
            return invalid("TOO_MANY_NETWORKS", null);
        }
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (!repository.save(List.copyOf(locations.values()), List.copyOf(extras), body.revision(), reason, actor)) {
            return ResponseEntity.status(409).body(Map.of("error", "CHANGED_MEANWHILE"));
        }
        return read();
    }

    /** {@code a.b.c.d/len} with the host bits cleared; an address alone is a /32. Null for anything else and for /0. */
    static String normalised(String text) {
        var set = Intervals.network(text);
        if (set.isEmpty() || set.get().isFull()) return null;
        long[] range = set.get().ranges().get(0);
        int length = Long.numberOfLeadingZeros(range[1] - range[0]) - 32;
        return Intervals.addressText(range[0]) + "/" + length;
    }

    private Map<String, Object> current() {
        var stored = repository.current();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("revision", stored.map(ProtectedSiteSettingsRepository.Stored::revision).orElse(0));
        body.put("locations", stored.map(ProtectedSiteSettingsRepository.Stored::locations).orElse(List.of()));
        body.put("extra_networks", stored.map(ProtectedSiteSettingsRepository.Stored::extraNetworks).orElse(List.of()));
        body.put("reason", stored.map(ProtectedSiteSettingsRepository.Stored::reason).orElse(null));
        body.put("changed_by", stored.map(s -> actorName.apply(s.changedBy())).orElse(null));
        body.put("changed_at", stored.map(s -> s.changedAt() == null ? null : s.changedAt().toString()).orElse(null));
        body.put("available_locations", available());
        return body;
    }

    /** The locations of the active IPAM networks with their network counts, by name. */
    private List<Map<String, Object>> available() {
        Map<String, String> names = new TreeMap<>();
        Map<String, Integer> counts = new TreeMap<>();
        for (IpamNetworkRepository.Network network : networks.get()) {
            String location = network.row().attributes().location();
            if (!IpamNetworkRepository.ACTIVE.equals(network.state()) || location == null || location.isBlank()) continue;
            String key = location.strip().toLowerCase(Locale.ROOT);
            names.putIfAbsent(key, location.strip());
            counts.merge(key, 1, Integer::sum);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        names.forEach((key, name) -> out.add(Map.of("name", name, "networks", counts.get(key))));
        return out;
    }

    private static ResponseEntity<Map<String, Object>> invalid(String reason, Integer line) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "VALIDATION_FAILED");
        body.put("reason_code", reason);
        if (line != null) body.put("line", line);
        return ResponseEntity.status(422).body(body);
    }
}
