package com.securityexpert.nexus.ui2.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/**
 * The Palo Alto policy object inventory (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.2, 3.3; PANINV-2, PANINV-3, PANINV-4):
 * per-scope items, their canonical hash, and the rebuild of a device-group snapshot's full object map from the chain's
 * items plus the stored rule closure. Synthetic Panorama XML only: masked names, documentation addresses; the
 * secret-shaped values are built at run time.
 */
class PanScopeInventoryTest {
    private static final String SOURCE = "manager-1";
    /** DG-ALPHA-CHILD is the child of DG-ALPHA; DG-BRAVO is a sibling of DG-ALPHA. */
    private static final Map<String, String> PARENTS = Map.of("DG-ALPHA", "", "DG-ALPHA-CHILD", "DG-ALPHA", "DG-BRAVO", "");
    private static final String USER = "svc-" + "feed";
    private static final String PASSWORD = String.join("-", "pw", Long.toHexString(0x5eed_f00dL));

    private static String address(String name, String value) {
        return "<entry name='" + name + "'><ip-netmask>" + value + "</ip-netmask></entry>";
    }
    private static String members(String... names) {
        StringBuilder out = new StringBuilder();
        for (String name : names) out.append("<member>").append(name).append("</member>");
        return out.toString();
    }
    private static String rule(String name, String[] source, String[] destination, String[] service, String[] application) {
        return "<entry name='" + name + "' uuid='uuid-" + name + "'><from><member>ZONE-IN</member></from><to><member>ZONE-OUT</member></to>"
                + "<source>" + members(source) + "</source><destination>" + members(destination) + "</destination>"
                + "<service>" + members(service) + "</service><application>" + members(application) + "</application>"
                + "<schedule>" + "SCH-WORKDAYS" + "</schedule><action>allow</action></entry>";
    }
    private static String natRule(String name, String source, String translated, String fallback) {
        return "<entry name='" + name + "' uuid='uuid-" + name + "'><from><member>ZONE-IN</member></from><to><member>ZONE-OUT</member></to>"
                + "<source>" + members(source) + "</source><destination>" + members("any") + "</destination><service>any</service>"
                + "<source-translation><dynamic-ip><translated-address>" + members(translated) + "</translated-address>"
                + "<fallback><translated-address>" + members(fallback) + "</translated-address></fallback></dynamic-ip></source-translation></entry>";
    }

    private static final String SHARED = "<shared>"
            + "<address>" + address("OBJ-SHARED-ONLY", "192.0.2.10/32") + address("OBJ-DUP", "192.0.2.11/32")
            + address("obj-case", "192.0.2.20/32") + address("OBJ-CASE", "192.0.2.21/32")
            + "<entry name='OBJ-DYNAMIC'><dynamic><filter>'tag-a'</filter></dynamic></entry>" + "</address>"
            + "<address-group><entry name='GRP-SHARED-UNREFERENCED'><static>" + members("OBJ-SHARED-ONLY", "OBJ-NOWHERE", "192.0.2.77", "any") + "</static></entry></address-group>"
            + "<service><entry name='SVC-SHARED'><protocol><tcp><port>8443</port></tcp></protocol></entry></service>"
            + "<service-group><entry name='SVG-UNREFERENCED'><members>" + members("SVC-SHARED", "service-http", "service-https", "SVC-NOWHERE") + "</members></entry></service-group>"
            + "<application-group><entry name='APG-UNREFERENCED'><members>" + members("web-browsing", "ssl", "APP-NOWHERE") + "</members></entry></application-group>"
            + "<application-filter><entry name='APF-SHARED'><category><member>networking</member></category><risk><member>1</member></risk></entry></application-filter>"
            + "<external-list><entry name='EDL-SHARED'><type><ip><url>https://edl.example.invalid:8443/list.txt?token=query-secret#fragment</url>"
            + "<recurring><daily><at>03</at></daily></recurring><auth><username>" + USER + "</username><password>" + PASSWORD + "</password></auth>"
            + "<certificate-profile>CP-PRIVATE</certificate-profile></ip></type></entry></external-list>"
            + "<region><entry name='REG-SHARED'><address><member>192.0.2.0/24</member></address><geo-location><latitude>10</latitude><longitude>20</longitude></geo-location></entry></region>"
            + "<profile-group><entry name='PRG-SHARED'><virus><member>AV-1</member></virus></entry></profile-group>"
            + "<tag><entry name='TAG-SHARED'><color>color1</color></entry></tag>"
            + "<schedule><entry name='SCH-WORKDAYS'><schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type></entry></schedule>"
            + "<dynamic-user-group><entry name='DUG-SHARED'><filter>'tag-b'</filter></entry></dynamic-user-group>"
            + "</shared>";

    private static final String CONFIG = "<config>" + SHARED + "<devices><entry name='localhost.localdomain'><device-group>"
            + "<entry name='DG-ALPHA'><address>" + address("OBJ-DUP", "198.51.100.11/32") + address("OBJ-ALPHA-ONLY", "198.51.100.1/32")
            + address("OBJ-AMBIGUOUS", "198.51.100.5/32") + "</address>"
            + "<address-group><entry name='OBJ-AMBIGUOUS'><static>" + members("OBJ-ALPHA-ONLY") + "</static></entry>"
            + "<entry name='GRP-ALPHA-UNREFERENCED'><static>" + members("OBJ-DUP", "OBJ-ALPHA-ONLY") + "</static></entry></address-group></entry>"
            + "<entry name='DG-ALPHA-CHILD'><address>" + address("OBJ-CHILD-ONLY", "203.0.113.1/32") + address("OBJ-DUP", "203.0.113.11/32") + "</address>"
            + "<address-group><entry name='GRP-CHILD'><static>" + members("OBJ-DUP", "OBJ-CHILD-ONLY", "OBJ-ALPHA-ONLY", "EDL-SHARED") + "</static></entry></address-group>"
            + "<pre-rulebase><security><rules>"
            + rule("RULE-CHILD", new String[] {"GRP-CHILD", "OBJ-SHARED-ONLY"}, new String[] {"OBJ-DUP", "198.51.100.200", "REG-SHARED"},
                    new String[] {"SVC-SHARED", "service-http"}, new String[] {"ssl", "APF-SHARED"})
            + "</rules></security></pre-rulebase>"
            + "<post-rulebase><nat><rules>" + natRule("NAT-CHILD", "OBJ-CHILD-ONLY", "OBJ-ALPHA-ONLY", "OBJ-NAT-FALLBACK") + "</rules></nat></post-rulebase></entry>"
            + "<entry name='DG-BRAVO'><address>" + address("OBJ-DUP", "192.0.2.99/32") + address("OBJ-BRAVO-ONLY", "198.51.100.77/32") + "</address>"
            + "<pre-rulebase><security><rules>"
            + rule("RULE-BRAVO", new String[] {"OBJ-BRAVO-ONLY"}, new String[] {"OBJ-DUP"}, new String[] {"any"}, new String[] {"any"})
            + "</rules></security></pre-rulebase></entry>"
            + "</device-group></entry></devices></config>";

    private static final Map<String, List<String>> CATALOGUE = Map.of(
            "ssl", List.of("default/port: tcp/443"), "web-browsing", List.of("default/port: tcp/80"));

    private final PanoramaPolicyMapper mapper = new PanoramaPolicyMapper();
    private final Element root = PolicyXml.parse(CONFIG).getDocumentElement();

    private Element shared() { return PolicyXml.selectRelative(root, "shared").get(0); }
    private Element group(String name) {
        return PolicyXml.selectRelative(root, "devices/entry/device-group/entry").stream()
                .filter(e -> e.getAttribute("name").equals(name)).findFirst().orElseThrow();
    }
    private static String groupRef(String name) { return ref(SOURCE, "device-group", name); }
    private static Metadata metadata(String group) {
        return new Metadata(ref(groupRef(group), "policy"), SOURCE, "Synthetic manager", "PAN", groupRef(group), group, group,
                "2026-11-30T12:00:00Z", "", List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));
    }
    private List<PanScopeItem> sharedItems() { return mapper.scopeItems(SOURCE, PanScopeInventory.sharedRef(SOURCE), shared()); }
    private List<PanScopeItem> groupItems(String name) { return mapper.scopeItems(SOURCE, groupRef(name), group(name)); }
    /** Shared, then the ancestors top-down, then the group itself, as the snapshot's links name them. */
    private List<List<PanScopeItem>> chain(String group) {
        List<String> lineage = new ArrayList<>();
        for (String g = group; g != null && !g.isEmpty(); g = PARENTS.get(g)) lineage.add(0, g);
        List<List<PanScopeItem>> chain = new ArrayList<>(List.of(sharedItems()));
        for (String g : lineage) chain.add(groupItems(g));
        return chain;
    }
    private PolicySnapshot fullUnverified(String group) {
        return PanoramaPolicyMapper.withPredefinedApplications(mapper.mapUnverifiedPrecedence(metadata(group), root, group, PARENTS), CATALOGUE);
    }
    private static PanScopeItem item(List<PanScopeItem> items, String type, String name) {
        return items.stream().filter(i -> i.type().equals(type) && i.name().equals(name)).findFirst().orElseThrow(() -> new AssertionError(type + ":" + name));
    }
    /** A hash of an object map independent of its iteration order. */
    private static String hash(Map<String, PolicyObject> objects) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(new TreeMap<>(objects).toString().getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    // PANINV-2 ------------------------------------------------------------------------------------------------------

    @Test void aNameDefinedInTwoScopesGivesTwoRowsWithDifferentScopeQualifiedIds() {
        var shared = item(sharedItems(), "address", "OBJ-DUP");
        var alpha = item(groupItems("DG-ALPHA"), "address", "OBJ-DUP");
        var child = item(groupItems("DG-ALPHA-CHILD"), "address", "OBJ-DUP");
        var bravo = item(groupItems("DG-BRAVO"), "address", "OBJ-DUP");
        assertEquals(4, Set.of(shared.id(), alpha.id(), child.id(), bravo.id()).size());
        assertEquals(ref(SOURCE, PanScopeInventory.sharedRef(SOURCE), "address", "OBJ-DUP"), shared.id());
        assertEquals(ref(SOURCE, groupRef("DG-ALPHA"), "address", "OBJ-DUP"), alpha.id());
        assertEquals(List.of("ip-netmask: 192.0.2.11/32"), shared.values());
        assertEquals(List.of("ip-netmask: 198.51.100.11/32"), alpha.values());
    }

    @Test void namesThatDifferOnlyInCaseStayTwoRows() {
        var items = sharedItems();
        assertEquals("ip-netmask: 192.0.2.20/32", item(items, "address", "obj-case").values().get(0));
        assertEquals("ip-netmask: 192.0.2.21/32", item(items, "address", "OBJ-CASE").values().get(0));
        assertNotEquals(item(items, "address", "obj-case").id(), item(items, "address", "OBJ-CASE").id());
    }

    @Test void anExternalListKeepsSchemeHostPortAndPathAndNeverItsCredentialsOrCertificateProfile() {
        var items = sharedItems();
        var edl = item(items, "external-list", "EDL-SHARED");
        assertEquals("DYNAMIC", edl.status());
        assertEquals(List.of("type: ip", "url: https://edl.example.invalid:8443/list.txt", "recurring: daily"), edl.values());
        String stored = PanScopeInventory.json(items);
        for (String secret : List.of(USER, PASSWORD, "query-secret", "fragment", "CP-PRIVATE"))
            assertFalse(stored.contains(secret), "stored inventory text must not hold " + secret.length() + " chars of a secret");
    }

    @Test void everyObjectTypeOfTheScopeIsStoredWithItsFamilyMembersAndStatus() {
        var items = sharedItems();
        assertEquals("address", item(items, "address-group", "GRP-SHARED-UNREFERENCED").family());
        assertEquals(List.of("OBJ-SHARED-ONLY", "OBJ-NOWHERE", "192.0.2.77", "any"), item(items, "address-group", "GRP-SHARED-UNREFERENCED").members());
        assertEquals("DYNAMIC", item(items, "address", "OBJ-DYNAMIC").status());
        assertEquals("DYNAMIC", item(items, "application-filter", "APF-SHARED").status());
        assertEquals("DYNAMIC", item(items, "dynamic-user-group", "DUG-SHARED").status());
        assertEquals("RESOLVED", item(items, "region", "REG-SHARED").status());
        assertEquals("recurring", item(items, "schedule", "SCH-WORKDAYS").schedule().kind());
        assertNull(item(items, "address", "OBJ-SHARED-ONLY").schedule());
    }

    @Test void theCanonicalOrderIsTypeThenNameInCodePointOrderAndTheHashIgnoresInputOrder() {
        var items = sharedItems();
        for (int i = 1; i < items.size(); i++)
            assertTrue(PanScopeInventory.CANONICAL.compare(items.get(i - 1), items.get(i)) <= 0, "item " + i);
        var shuffled = new ArrayList<>(items);
        Collections.reverse(shuffled);
        assertEquals(PanScopeInventory.hash(items), PanScopeInventory.hash(shuffled));
        assertTrue(PanScopeInventory.hash(items).matches("[0-9a-f]{64}"));
        assertNotEquals(PanScopeInventory.hash(items), PanScopeInventory.hash(groupItems("DG-ALPHA")));
        // Code point order: a supplementary character sorts after a BMP character above the surrogates.
        assertTrue(PanScopeInventory.compareCodePoints("Ａ", "😀") < 0);
        assertTrue("Ａ".compareTo("😀") > 0);
    }

    // PANINV-3 ------------------------------------------------------------------------------------------------------

    @Test void twoDefinitionsOfOneFamilyAndNameInOneScopeAreBothUnknown() {
        var alpha = groupItems("DG-ALPHA");
        for (var item : List.of(item(alpha, "address", "OBJ-AMBIGUOUS"), item(alpha, "address-group", "OBJ-AMBIGUOUS"))) {
            assertEquals("UNKNOWN", item.status());
            assertTrue(item.members().isEmpty() && item.values().isEmpty());
        }
        assertEquals("RESOLVED", item(alpha, "address", "OBJ-ALPHA-ONLY").status());
        // The mapper's own object for that name is UNKNOWN too, in both orders.
        for (boolean ancestorFirst : List.of(false, true)) {
            var snapshot = mapper.map(metadata("DG-ALPHA"), root, "DG-ALPHA", PARENTS, ancestorFirst);
            assertEquals("UNKNOWN", snapshot.objects().get(ref(metadata("DG-ALPHA").id(), "address", "OBJ-AMBIGUOUS")).status());
        }
    }

    // PANINV-4 ------------------------------------------------------------------------------------------------------

    @Test void theReconstructionEqualsTheFullMapperMapForEveryGroupAndBothPrecedenceOrders() {
        for (String group : List.of("DG-ALPHA", "DG-ALPHA-CHILD", "DG-BRAVO")) {
            var meta = metadata(group);
            for (boolean ancestorFirst : List.of(false, true)) {
                var full = mapper.map(meta, root, group, PARENTS, ancestorFirst);
                var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
                var rebuilt = PanoramaPolicyMapper.reconstruct(meta.id(), chain(group), pruned.objects(), ancestorFirst);
                assertEquals(hash(full.objects()), hash(rebuilt), group + " ancestorFirst=" + ancestorFirst);
                assertEquals(full.objects(), rebuilt, group + " ancestorFirst=" + ancestorFirst);
            }
            var full = fullUnverified(group);
            var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
            var rebuilt = PanoramaPolicyMapper.reconstruct(meta.id(), chain(group), pruned.objects());
            assertEquals(hash(full.objects()), hash(rebuilt), group + " unverified");
            assertEquals(full.objects(), rebuilt, group + " unverified");
        }
    }

    @Test void theReconstructionSurvivesTheStoredFormOfEveryItem() {
        // The stored text is the canonical JSON; a reader parses it back to the same items (and so the same hash).
        for (var items : List.of(sharedItems(), groupItems("DG-ALPHA"), groupItems("DG-ALPHA-CHILD"))) {
            assertEquals(PanScopeInventory.hash(items), PanScopeInventory.hash(PanScopeInventory.canonical(items)));
            assertTrue(PanScopeInventory.json(items).startsWith("[{\"id\":"));
        }
    }

    @Test void thePrunedMapIsTheRuleClosureAndKeepsIdsValuesAndStatusesUnchanged() {
        var full = fullUnverified("DG-ALPHA-CHILD");
        var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
        assertEquals(full.sections(), pruned.sections());
        assertEquals(full.failures(), pruned.failures());
        assertTrue(pruned.objects().size() < full.objects().size());
        pruned.objects().forEach((id, object) -> assertEquals(full.objects().get(id), object));
        String snapshot = metadata("DG-ALPHA-CHILD").id();
        var names = new HashSet<String>();
        pruned.objects().values().forEach(o -> names.add(o.type() + ":" + o.name()));
        // Referenced by the rules, a group's members transitively, literals, unresolved names and the predefined application.
        for (String expected : List.of("address-group:GRP-CHILD", "address:OBJ-SHARED-ONLY", "address:OBJ-DUP", "address:198.51.100.200",
                "region:REG-SHARED", "service:SVC-SHARED", "service:service-http", "application-filter:APF-SHARED",
                "external-list:EDL-SHARED", "address:OBJ-CHILD-ONLY", "address:OBJ-ALPHA-ONLY", "unresolved:OBJ-NAT-FALLBACK", "schedule:SCH-WORKDAYS"))
            assertTrue(names.contains(expected), expected);
        // Visible but never referenced: not copied (R-S2).
        for (String absent : List.of("address-group:GRP-SHARED-UNREFERENCED", "service-group:SVG-UNREFERENCED", "application-group:APG-UNREFERENCED",
                "address:OBJ-DYNAMIC", "address:obj-case", "profile-group:PRG-SHARED", "tag:TAG-SHARED"))
            assertFalse(names.contains(absent), absent);
        // Every predefined-application object is kept, also the one only an unreferenced group names (the catalogue is not stored).
        assertNotNull(pruned.objects().get(ref(snapshot, "predefined-application", "web-browsing")));
        assertNotNull(pruned.objects().get(ref(snapshot, "predefined-application", "ssl")));
    }

    @Test void aCollisionBetweenScopesIsUnknownInTheReconstructionExactlyAsInTheMapper() {
        var meta = metadata("DG-ALPHA-CHILD");
        var rebuilt = PanoramaPolicyMapper.reconstruct(meta.id(), chain("DG-ALPHA-CHILD"),
                PanoramaPolicyMapper.pruneToRuleClosure(fullUnverified("DG-ALPHA-CHILD")).objects());
        assertEquals("UNKNOWN", rebuilt.get(ref(meta.id(), "address", "OBJ-DUP")).status());
        // An unreferenced name defined in two scopes is UNKNOWN too, although the pruned map never held it.
        assertEquals("UNKNOWN", rebuilt.get(ref(meta.id(), "address", "OBJ-AMBIGUOUS")).status());
        // A sibling's object is never visible.
        assertNull(rebuilt.get(ref(meta.id(), "address", "OBJ-BRAVO-ONLY")));
    }

    @Test void unresolvedNamesLiteralsAndPredefinedServicesOfAnUnreferencedGroupComeBack() {
        var meta = metadata("DG-ALPHA");
        var full = fullUnverified("DG-ALPHA");
        var rebuilt = PanoramaPolicyMapper.reconstruct(meta.id(), chain("DG-ALPHA"), PanoramaPolicyMapper.pruneToRuleClosure(full).objects());
        assertEquals("UNRESOLVED", rebuilt.get(ref(meta.id(), "address", "OBJ-NOWHERE")).status());
        assertEquals("RESOLVED", rebuilt.get(ref(meta.id(), "address", "192.0.2.77")).status());
        assertEquals("any", rebuilt.get(ref(meta.id(), "address", "any")).type());
        assertEquals(List.of("protocol/tcp/port: 443"), rebuilt.get(ref(meta.id(), "service", "service-https")).values());
        assertEquals("application-defaults", rebuilt.get(ref(meta.id(), "predefined-application", "web-browsing")).type());
        assertEquals(full.objects(), rebuilt);
    }
}
