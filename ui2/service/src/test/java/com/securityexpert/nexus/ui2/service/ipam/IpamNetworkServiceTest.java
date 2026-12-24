package com.securityexpert.nexus.ui2.service.ipam;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Assignment;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Group;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Label;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Suggestion;

/** The IPAM import and list over in-memory rows. Synthetic values only (documentation address ranges). */
class IpamNetworkServiceTest {

    private static final String HEADER = "header-network,address*,netmask*,comment,disabled,network_view,vlans,EA-Zone,EA-Role,"
            + "EA-Environment,EA-Company,unread-column\n";
    private static final String ACTOR = "actor-synthetic";

    private final Store store = new Store();
    private final List<Assignment> assignments = new ArrayList<>();
    private final LabelRepository labels = mock(LabelRepository.class);
    private IpamNetworkService service;

    @BeforeEach
    void setUp() {
        when(labels.groups()).thenReturn(List.of(new Group("g", "Purpose", 1, "PURPOSE", false)));
        when(labels.labels()).thenReturn(List.of(label("l-db", "DB"), label("l-dmz", "DMZ"), label("l-intranet", "Intranet")));
        when(labels.networkAssignments()).thenAnswer(call -> List.copyOf(assignments));
        when(labels.networkAssignments(anyList())).thenAnswer(call -> List.copyOf(assignments));
        doAnswer(call -> {
            List<Suggestion> added = call.getArgument(1);
            List<String> stale = call.getArgument(2);
            assignments.removeIf(a -> stale.contains(a.id()));
            added.forEach(s -> assignments.add(new Assignment("a" + assignments.size() + s.targetId() + s.labelId(), s.labelId(),
                    s.targetKind(), s.targetId(), LabelRepository.SUGGESTED, LabelRepository.NETWORK_VALUE, s.reasonKind(),
                    s.matchedPart())));
            return null;
        }).when(labels).reconcile(any(), anyList(), anyList());
        store.mapping.add(new IpamNetworkRepository.Mapping(IpamNetworkRepository.Field.ROLE, "Db", "l-db"));
        store.mapping.add(new IpamNetworkRepository.Mapping(IpamNetworkRepository.Field.ZONE, "Dmz", "l-dmz"));
        store.mapping.add(new IpamNetworkRepository.Mapping(IpamNetworkRepository.Field.ZONE, "Intranet", "l-intranet"));
        service = new IpamNetworkService(store, labels, fingerprint -> "operator-synthetic",
                Clock.fixed(Instant.parse("2026-12-23T10:00:00Z"), ZoneOffset.UTC));
    }

    private static Label label(String id, String name) {
        return new Label(id, "g", name, 1, name, List.of(), false);
    }

    private static byte[] file(String... rows) {
        return ("\uFEFF" + HEADER + String.join("\n", rows) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sample() {
        return file("network,192.0.2.0,25,synthetic db,False,default,100,Intranet,Db,Production,Synthetic Co,x",
                "network,192.0.2.128,255.255.255.128,old dmz segment,False,default,,Intranet,,,,x",
                "network,198.51.100.0,24,=1+1,True,default,,10.0.0.0,Unknown Role,,,x",
                "network,198.51.100.5,24,host bits,False,default,,,,,,x",
                "network,203.0.113.0,33,bad mask,False,default,,,,,,x");
    }

    private Map<String, Object> commit(byte[] file) {
        return service.commit(ACTOR, file, (String) service.preview(file).get("fileSha256"));
    }

    private Map<String, Object> list(Map<String, String> filter, boolean masked) {
        return service.list(filter, 0, 100, true, masked);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> answer) {
        return (List<Map<String, Object>>) answer.get("rows");
    }

    private Map<String, Object> rowOf(String block) {
        return rows(list(Map.of(), false)).stream().filter(r -> r.get("block").equals(block)).findFirst().orElseThrow();
    }

    @Test
    void theDryRunCountsAndWritesNothing() {
        Map<String, Object> preview = service.preview(sample());

        assertEquals(5, preview.get("rows"));
        assertEquals(3, preview.get("accepted"));
        assertEquals(2, preview.get("refused"));
        assertEquals(Map.of("HOST_BITS_SET", 1, "NETMASK", 1), preview.get("refusedByReason"));
        assertEquals(1, preview.get("unknownColumns"));
        assertEquals(3, preview.get("new"));
        assertEquals(Map.of("zone", 1, "role", 2, "environment", 3), preview.get("needsDecision"));
        assertEquals(1, preview.get("conflicts"), "the comment says dmz, the zone says Intranet");
        assertFalse(preview.toString().contains("192.0.2"), "counts only");
        assertTrue(store.rows.isEmpty());
    }

    @Test
    void theCommitNeedsTheDigestOfTheDryRunAndSuggestsLabels() {
        var refusal = assertThrows(IpamNetworkService.Refusal.class, () -> service.commit(ACTOR, sample(), "0".repeat(64)));
        assertEquals(409, refusal.status());
        assertTrue(store.rows.isEmpty());

        Map<String, Object> committed = commit(sample());

        assertEquals(true, committed.get("committed"));
        assertEquals(3, committed.get("suggestionsAdded"), "db and intranet, then intranet; the unconfirmed zone gives none");
        assertEquals("=1+1", rowOf("198.51.100.0/24").get("description"), "a formula is stored as the text it is");
        assertEquals("DISABLED", rowOf("198.51.100.0/24").get("state"));
        assertNull(rowOf("198.51.100.0/24").get("zone"), "the unconfirmed zone shows empty");
        assertEquals("10.0.0.0", ((Map<?, ?>) rowOf("198.51.100.0/24").get("ipam")).get("zone"));
        assertEquals(List.of("ZONE:Dmz"), rowOf("192.0.2.128/25").get("conflicts"));
    }

    @Test
    void aMaskedListHoldsNoAddressDescriptionVlanOrFreeValue() {
        commit(sample());

        Map<String, Object> masked = list(Map.of(), true);

        String text = masked.toString();
        for (String secret : List.of("192.0.2", "198.51.100", "synthetic db", "Synthetic Co", "Unknown Role", "operator-synthetic")) {
            assertFalse(text.contains(secret), secret);
        }
        assertTrue(rows(masked).stream().noneMatch(r -> r.containsKey("block") || r.containsKey("vlan")
                || r.containsKey("description") || r.containsKey("ipam")));
        assertTrue(rows(masked).stream().anyMatch(r -> IpamNetworkService.OTHER.equals(r.get("role"))));
        assertEquals(false, masked.get("canManage"));
        var refusal = assertThrows(IpamNetworkService.Refusal.class, () -> list(Map.of("description", "db"), true));
        assertEquals(403, refusal.status());
    }

    @Test
    void aPersonsValueNeedsTheConfirmedCountWinsAndCanBeRemoved() {
        commit(sample());
        String id = (String) rowOf("192.0.2.128/25").get("id");
        var selection = new IpamNetworkService.Selection(List.of(id), null);

        var refusal = assertThrows(IpamNetworkService.Refusal.class,
                () -> service.assign(ACTOR, selection, "role", "Db", 2));
        assertEquals("SELECTION_CHANGED", refusal.body().get("error"));

        Map<String, Object> assigned = service.assign(ACTOR, selection, "role", "Db", 1);
        assertEquals(1, assigned.get("networks"));
        assertEquals(List.of(), assigned.get("warnings"));
        assertEquals("Db", rowOf("192.0.2.128/25").get("role"));
        assertEquals("operator-synthetic",
                ((Map<?, ?>) ((Map<?, ?>) rowOf("192.0.2.128/25").get("assigned")).get("role")).get("by"));

        commit(sample());
        assertEquals("Db", rowOf("192.0.2.128/25").get("role"), "the next import keeps it");

        assertEquals(List.of("VALUE_SUGGESTS_NO_LABEL"), service.assign(ACTOR, selection, "role", "Kiosk", 1).get("warnings"));
        service.assign(ACTOR, selection, "role", null, 1);
        assertNull(rowOf("192.0.2.128/25").get("role"));
    }

    @Test
    void aSelectionIsRowsOrAFilterNeverBoth() {
        var both = new IpamNetworkService.Selection(List.of("x"), Map.of());
        assertEquals(400, assertThrows(IpamNetworkService.Refusal.class,
                () -> service.assign(ACTOR, both, "zone", "Dmz", 1)).status());
        assertEquals(400, assertThrows(IpamNetworkService.Refusal.class,
                () -> service.assign(ACTOR, new IpamNetworkService.Selection(null, Map.of()), "owner", "x", 1)).status());
    }

    @Test
    void aFileThatIsNotANetworkExportIsRefusedAsAWhole() {
        var refusal = assertThrows(IpamNetworkService.Refusal.class,
                () -> service.preview("name,address\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(422, refusal.status());
        assertEquals("NOT_A_NETWORK_EXPORT", refusal.body().get("error"));
    }

    /** Only what these tests use: every filter but {@code ids} is ignored. */
    private static final class Store implements IpamNetworkRepository {
        private final Map<BlockKey, Network> rows = new LinkedHashMap<>();
        private final List<Mapping> mapping = new ArrayList<>();

        @Override
        public List<Network> all() {
            return List.copyOf(rows.values());
        }

        private List<Network> matching(Filter filter) {
            return all().stream().filter(n -> filter.ids() == null || filter.ids().contains(n.id())).toList();
        }

        @Override
        public Page page(Filter filter, int offset, int limit) {
            return new Page(matching(filter).size(), matching(filter).stream().skip(offset).limit(limit).toList());
        }

        @Override
        public Facets facets() {
            Map<String, Integer> zones = new LinkedHashMap<>();
            Map<String, Integer> roles = new LinkedHashMap<>();
            Map<String, Integer> environments = new LinkedHashMap<>();
            Map<String, Integer> states = new LinkedHashMap<>();
            for (Network n : all()) {
                zones.merge(n.effectiveZone(), 1, Integer::sum);
                roles.merge(n.effectiveRole(), 1, Integer::sum);
                environments.merge(n.effectiveEnvironment(), 1, Integer::sum);
                states.merge(n.state(), 1, Integer::sum);
            }
            return new Facets(rows.size(), zones, roles, environments, states,
                    (int) all().stream().filter(n -> n.conflict() != null).count(), null);
        }

        @Override
        public List<String> ids(Filter filter) {
            return matching(filter).stream().map(Network::id).toList();
        }

        @Override
        public void apply(String actor, String source, Instant at, List<ImportRow> imported, Set<BlockKey> alsoSeen) {
            for (ImportRow row : imported) {
                BlockKey key = new BlockKey(row.view(), row.block());
                Network before = rows.get(key);
                String id = before == null ? "network-" + rows.size() : before.id();
                rows.put(key, network(id, source, row, before == null ? Assigned.NONE : before.zone(),
                        before == null ? Assigned.NONE : before.role(), before == null ? Assigned.NONE : before.environment(),
                        before == null ? null : before.conflict(), at));
            }
        }

        private static Network network(String id, String source, ImportRow row, Assigned zone, Assigned role, Assigned environment,
                String conflict, Instant at) {
            Attributes a = row.attributes();
            return new Network(id, source, row, zone, role, environment,
                    zone.value() != null ? zone.value() : IpamRules.ipamZone(a.zone()),
                    role.value() != null ? role.value() : a.role(),
                    environment.value() != null ? environment.value() : a.environment(), conflict, at, null);
        }

        @Override
        public int assign(String actor, Filter filter, Field field, String value, int expected, Instant at) {
            List<Network> matched = matching(filter);
            if (matched.size() != expected) {
                return matched.size();
            }
            Assigned assigned = new Assigned(value, actor, at);
            for (Network n : matched) {
                rows.put(new BlockKey(n.row().view(), n.row().block()), network(n.id(), n.source(), n.row(),
                        field == Field.ZONE ? assigned : n.zone(), field == Field.ROLE ? assigned : n.role(),
                        field == Field.ENVIRONMENT ? assigned : n.environment(), n.conflict(), n.importedAt()));
            }
            return matched.size();
        }

        @Override
        public void storeConflicts(String actor, Map<String, String> conflictById) {
            rows.replaceAll((key, n) -> !conflictById.containsKey(n.id()) ? n
                    : network(n.id(), n.source(), n.row(), n.zone(), n.role(), n.environment(), conflictById.get(n.id()),
                            n.importedAt()));
        }

        @Override
        public List<Mapping> mapping() {
            return List.copyOf(mapping);
        }

        @Override
        public void saveMapping(String actor, List<Mapping> entries) {
            mapping.addAll(entries);
        }
    }
}
