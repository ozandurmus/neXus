package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.policy.PolicyController;
import com.securityexpert.nexus.ui2.service.policy.PolicyLookupController;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import java.util.function.Function;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * Cisco ASA and FortiGate policy responses under the aiview masking, with planted names (backlog aiview_masking_leak_audit
 * and asa_fortigate_policy_model; AGENTS.md "Mandatory AIView inspection and post-parsing masking law"; PO decision record
 * 2026-11-14 ASA/FortiGate policy model).
 *
 * <p>One ASA and one FortiGate configuration are parsed and mapped (as {@link AsaPolicyEvaluationTest} and
 * {@link FortiGatePolicyEvaluationTest} do) with every free-text and name-bearing field carrying a marker built at runtime
 * ({@code "PLANT" + "-" + field}) and one literal address ({@link #PLANTED_ADDRESS}) inside comment strings. The snapshots
 * are served the way a local (derived-on-read) snapshot is served: {@link LocalFirewallPolicyService#snapshots()} behind an
 * empty policy database. For the aiview persona a {@link PolicyResponse} body is projected by {@link PolicyPrivacy#mask}
 * exactly as {@code PrivacyMaskingResponseBodyAdvice} does; methods with a {@code masked} flag are called with it set.
 *
 * <p>Covered (every one with masked=true and masked=false):
 * <ul>
 *   <li>{@code PolicyQueryService.page} (rule list and rule search, with and without a query term);</li>
 *   <li>{@code PolicyQueryService.rule} (rule detail: a bound ACE, the unbound ACL ({@code ASA_ACL_NOT_REFERENCED}), the
 *       ACL named only by an unparsed feature ({@code ASA_ACL_USE_UNKNOWN}), FortiGate policies);</li>
 *   <li>{@code PolicyQueryService.hygiene} (hygiene JSON) and {@code PolicyQueryService.hygieneCsv} (hygiene CSV);</li>
 *   <li>{@code PolicyQueryService.object} (object detail: network object, object group, service object, FQDN object,
 *       interface table, FortiGate zone);</li>
 *   <li>{@code PolicyQueryService.domainObjects} (object search), {@code objectDuplicates}, {@code objectUsage},
 *       {@code installations} (local domain);</li>
 *   <li>{@code PolicyQueryService.searchAddresses} (address search; its map is masked by the method itself);</li>
 *   <li>{@code PolicyQueryService.insights} and {@code proposal} (vendor-gated: ASA/FortiGate answer unsupported);</li>
 *   <li>{@code PolicyController.tree}, {@code PolicyController.catalog} (policy devices), {@code PolicyController.haPairs}
 *       ({@code HaPolicyPairService.view}, HA pair views with planted member hostnames, cluster reference and VDOM) and
 *       {@code PolicyController.hygieneSummary} ({@code PolicyHygieneFleetSummary.view});</li>
 *   <li>{@code PolicyLookupController.lookup} (lookup, including its own aiview searchable projection).</li>
 * </ul>
 *
 * <p>Result when written (2026-11-29): no leak; every planted field the snapshots carry is masked in every covered body,
 * the CSV and the searches. Observations that are not leaks: under aiview the ASA lookup answers UNKNOWN for an
 * interface pair, because the masked interface table no longer carries readable nameif values; the mapper's policy display
 * name ("FGT firewall policy" as a policy name) is pseudonymised like any policy name; an ACL named only by an unparsed
 * feature ({@code ASA_ACL_USE_UNKNOWN}) carries no hygiene finding, so it shows as a shadow reason on the rule page and in
 * rule detail, not as a hygiene row.
 *
 * <p>Deliberately skipped:
 * <ul>
 *   <li>{@code domainInventory}: Check Point object inventories only (stored {@code cp_policy_object_inventory}); an ASA or
 *       FortiGate domain has none.</li>
 *   <li>{@code domainHits}: reads stored {@code policy_snapshot} rows only; a derived-on-read ASA/FortiGate domain answers
 *       empty (404).</li>
 *   <li>{@code history} and {@code PolicyChangesService.changes}: stored revision rows only; local snapshots are never
 *       stored, so there is no ASA/FortiGate revision to mask.</li>
 *   <li>{@code insightDetail}: Check Point only (empty for any other vendor, asserted in passing via {@code insights}).</li>
 *   <li>{@code HaPolicyPairService.evaluatePairs}: internal structured result, never a response body.</li>
 *   <li>Offline analysis, cutover and path-analysis bodies: own projections ({@code OfflineAnalysis}, {@code CutoverPrivacy},
 *       path masking) swept by the integration sweeps, not {@code PolicyPrivacy} bodies.</li>
 * </ul>
 *
 * <p>Synthetic values only (192.0.2.x, 198.51.100.x, example.test); no marker value is ever printed by an assertion
 * message beyond its field name.
 */
class AsaFortiGatePolicyMaskingTest {
    private static final String MARK = "PLANT";
    /** A planted marker for one field, built at runtime. */
    static String p(String field) { return MARK + "-" + field; }
    /** A literal address placed only inside free text (remark, description, comment). */
    static final String PLANTED_ADDRESS = "198.51.100." + 213;

    static final String ASA_DEVICE_A = "dev-asa-mask-a", ASA_DEVICE_B = "dev-asa-mask-b";
    static final String FGT_DEVICE_A = "dev-fgt-mask-a", FGT_DEVICE_B = "dev-fgt-mask-b";
    static final String VDOM = p("FGT-VDOM");

    static String asaConfig() {
        return String.join("\n",
            "ASA Version 9.18(4)22",
            "hostname " + p("ASA-HOSTNAME"),
            "interface GigabitEthernet0/0",
            " nameif " + p("ASA-NAMEIF-OUT"),
            " security-level 0",
            " description " + p("ASA-IF-DESCRIPTION"),
            " ip address 192.0.2.1 255.255.255.128",
            "interface GigabitEthernet0/1",
            " nameif " + p("ASA-NAMEIF-IN"),
            " security-level 100",
            " ip address 192.0.2.129 255.255.255.128",
            "object network " + p("ASA-NETOBJ"),
            " host 192.0.2.140",
            " description " + p("ASA-NETOBJ-DESCRIPTION") + " " + PLANTED_ADDRESS,
            "object network " + p("ASA-NETOBJ-DUP"),
            " host 192.0.2.140",
            "object network " + p("ASA-FQDNOBJ"),
            " fqdn " + p("ASA-FQDN").toLowerCase(Locale.ROOT) + ".example.test",
            "object service " + p("ASA-SVCOBJ"),
            " service tcp destination eq 8443",
            "object-group network " + p("ASA-OBJGRP"),
            " description " + p("ASA-OBJGRP-DESCRIPTION"),
            " network-object object " + p("ASA-NETOBJ"),
            " network-object object " + p("ASA-FQDNOBJ"),
            "object-group service " + p("ASA-SVCGRP") + " tcp",
            " port-object eq 8443",
            "access-list " + p("ASA-ACL") + " remark " + p("ASA-REMARK") + " contact " + PLANTED_ADDRESS,
            "access-list " + p("ASA-ACL") + " extended permit tcp any host 192.0.2.150 eq 443",
            "access-list " + p("ASA-ACL") + " extended permit tcp any host 192.0.2.150 eq 443",
            "access-list " + p("ASA-ACL") + " extended permit tcp any object " + p("ASA-NETOBJ-DUP") + " eq 22",
            "access-list " + p("ASA-ACL") + " extended permit tcp any object-group " + p("ASA-OBJGRP") + " object-group " + p("ASA-SVCGRP") + " log",
            // A service object in the destination port position is not read by the parser: the ACE stays unparsed.
            "access-list " + p("ASA-ACL") + " extended permit tcp any object " + p("ASA-NETOBJ") + " object " + p("ASA-SVCOBJ"),
            "access-list " + p("ASA-ACL-ORPHAN") + " extended permit ip any any",
            "access-list " + p("ASA-ACL-DAP") + " extended permit ip any any",
            "access-group " + p("ASA-ACL") + " in interface " + p("ASA-NAMEIF-OUT"),
            "dynamic-access-policy-record " + p("ASA-DAP-RECORD"),
            " network-acl " + p("ASA-ACL-DAP"),
            "");
    }

    static String fgtConfig() {
        String q = "\"";
        return String.join("\n",
            "#config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=1:user=admin",
            "config global",
            "config system global",
            "    set hostname " + q + p("FGT-HOSTNAME") + q,
            "end",
            "config system interface",
            "    edit " + q + p("FGT-IF-WAN") + q,
            "        set vdom " + q + VDOM + q,
            "        set ip 192.0.2.1 255.255.255.128",
            "        set alias " + q + p("FGT-IF-ALIAS") + q,
            "        set description " + q + p("FGT-IF-DESCRIPTION") + " " + PLANTED_ADDRESS + q,
            "    next",
            "    edit " + q + p("FGT-IF-LAN") + q,
            "        set vdom " + q + VDOM + q,
            "        set ip 192.0.2.129 255.255.255.128",
            "    next",
            "    edit " + q + p("FGT-IF-DMZ") + q,
            "        set vdom " + q + VDOM + q,
            "    next",
            "end",
            "end",
            "config vdom",
            "edit " + VDOM,
            "config system zone",
            "    edit " + q + p("FGT-ZONE") + q,
            "        set interface " + q + p("FGT-IF-DMZ") + q,
            "        set intrazone allow",
            "        set description " + q + p("FGT-ZONE-DESCRIPTION") + q,
            "    next",
            "end",
            "config firewall address",
            "    edit " + q + p("FGT-ADDR-SRC") + q,
            "        set subnet 192.0.2.10 255.255.255.255",
            "        set comment " + q + p("FGT-ADDR-COMMENT") + " " + PLANTED_ADDRESS + q,
            "    next",
            "    edit " + q + p("FGT-ADDR-DST") + q,
            "        set subnet 192.0.2.140 255.255.255.255",
            "    next",
            "    edit " + q + p("FGT-ADDR-DUP") + q,
            "        set subnet 192.0.2.140 255.255.255.255",
            "    next",
            "    edit " + q + p("FGT-FQDN-OBJ") + q,
            "        set type fqdn",
            "        set fqdn " + q + p("FGT-FQDN").toLowerCase(Locale.ROOT) + ".example.test" + q,
            "    next",
            "end",
            "config firewall addrgrp",
            "    edit " + q + p("FGT-ADDRGRP") + q,
            "        set member " + q + p("FGT-ADDR-DST") + q + " " + q + p("FGT-FQDN-OBJ") + q,
            "        set comment " + q + p("FGT-ADDRGRP-COMMENT") + q,
            "    next",
            "end",
            "config firewall service custom",
            "    edit " + q + p("FGT-SVC") + q,
            "        set tcp-portrange 8443",
            "        set comment " + q + p("FGT-SVC-COMMENT") + q,
            "    next",
            "end",
            "config firewall service group",
            "    edit " + q + p("FGT-SVCGRP") + q,
            "        set member " + q + p("FGT-SVC") + q,
            "    next",
            "end",
            "config firewall policy",
            "    edit 1",
            "        set name " + q + p("FGT-POLICY-NAME-1") + q,
            "        set srcintf " + q + p("FGT-IF-WAN") + q,
            "        set dstintf " + q + p("FGT-IF-LAN") + q,
            "        set srcaddr " + q + p("FGT-ADDR-SRC") + q,
            "        set dstaddr " + q + p("FGT-ADDR-DST") + q,
            "        set action accept",
            "        set schedule " + q + "always" + q,
            "        set service " + q + p("FGT-SVCGRP") + q,
            "        set logtraffic all",
            "        set comments " + q + p("FGT-COMMENT-1") + " contact " + PLANTED_ADDRESS + q,
            "    next",
            "    edit 2",
            "        set name " + q + p("FGT-POLICY-NAME-2") + q,
            "        set srcintf " + q + p("FGT-IF-WAN") + q,
            "        set dstintf " + q + p("FGT-IF-LAN") + q,
            "        set srcaddr " + q + p("FGT-ADDR-SRC") + q,
            "        set dstaddr " + q + p("FGT-ADDR-DST") + q,
            "        set action accept",
            "        set schedule " + q + "always" + q,
            "        set service " + q + p("FGT-SVCGRP") + q,
            "        set logtraffic all",
            "        set comments " + q + p("FGT-COMMENT-2") + q,
            "    next",
            "    edit 3",
            "        set name " + q + p("FGT-POLICY-NAME-3") + q,
            "        set srcintf " + q + p("FGT-ZONE") + q,
            "        set dstintf " + q + p("FGT-IF-LAN") + q,
            "        set srcaddr " + q + p("FGT-ADDR-SRC") + q,
            "        set dstaddr " + q + p("FGT-ADDRGRP") + q,
            "        set action deny",
            "        set schedule " + q + "always" + q,
            "        set service " + q + "ALL" + q,
            "    next",
            "end",
            "config firewall service custom",
            "    edit " + q + "ALL" + q,
            "        set protocol IP",
            "    next",
            "end",
            "end",
            "");
    }

    static PolicySnapshot asa(String deviceId) {
        return AsaPolicyMapper.map(deviceId, p("ASA-DISPLAY-NAME"), "2026-11-28T10:00:00Z", "artefact-" + deviceId,
            AsaConfigPolicyParser.parse(asaConfig()));
    }
    static PolicySnapshot fgt(String deviceId) {
        var snapshots = FortiGatePolicyMapper.map(deviceId, p("FGT-DISPLAY-NAME"), "2026-11-28T10:00:00Z", "artefact-" + deviceId,
            FortiGateConfigPolicyParser.parse(fgtConfig(), "v7.4.8 build2795"));
        return snapshots.stream().filter(s -> VDOM.equals(s.metadata().containerName())).findFirst().orElseThrow();
    }

    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicySnapshot asaA = asa(ASA_DEVICE_A), asaB = asa(ASA_DEVICE_B);
    final PolicySnapshot fgtA = fgt(FGT_DEVICE_A), fgtB = fgt(FGT_DEVICE_B);
    final LocalFirewallPolicyService local = mock(LocalFirewallPolicyService.class);
    final PolicyQueryService service;
    {
        when(local.snapshots()).thenReturn(List.of(asaA, fgtA));
        when(local.asaSnapshots()).thenReturn(List.of(asaA, asaB));
        when(local.fgtSnapshots()).thenReturn(List.of(fgtA, fgtB));
        // The catalog's distinctRules is counted off the request path; the pass runs inline here so two reads of one body agree.
        // One request instant for the whole test: hygiene (and rule detail) name it as schedulesAsOf, truncated to the second,
        // so with a running clock two reads of one body straddling a second boundary differ in that field alone (seen as the
        // recurring hygieneJsonAndCsvAreMaskedAndKeepTheirEvidence "not deterministic" failure on a loaded pod). The instant
        // is today's, so every age and schedule state is evaluated exactly as with the system clock.
        service = new PolicyQueryService(emptyPolicyDatabase(), mapper, names, local, ips,
            Clock.fixed(Instant.now(), ZoneOffset.UTC), Runnable::run);
    }

    /** No stored policy, inventory or revision; the address search function matches literal host values. */
    private JooqTransactionBoundary emptyPolicyDatabase() {
        var create = DSL.using(SQLDialect.POSTGRES);
        return new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            String sql = context.sql();
            Object[] bindings = context.bindings();
            if (sql.contains("search_policy_address")) {
                String needle = String.valueOf(bindings[1]);
                var rows = create.newResult(new org.jooq.Field<?>[]{DSL.field("uid", String.class)});
                try {
                    for (var node : mapper.readTree(String.valueOf(bindings[0])))
                        for (var v : node.path("values")) if (v.asText().contains(needle)) {
                            var row = create.newRecord(rows.fields());
                            row.set(DSL.field("uid", String.class), node.path("uid").asText());
                            rows.add(row);
                            break;
                        }
                } catch (java.io.IOException e) { throw new java.sql.SQLException(e); }
                return new MockResult[]{new MockResult(rows.size(), rows)};
            }
            if (sql.contains("union") && sql.contains("domain_ref"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"source_id", "domain_ref"}))};
            if (sql.contains("as revision"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"revision"}))};
            return new MockResult[]{new MockResult(0,
                create.fetchFromStringData(new String[]{"snapshot", "object_type", "chunk_generation", "chunk_count"}))};
        }), SQLDialect.POSTGRES));
    }

    // ---- projection and assertion helpers -------------------------------------------------------------------------

    /** What the aiview persona receives for a policy response body: the advice's projection. */
    private Object aiview(Object body) { return PolicyPrivacy.mask(body, "", names, ips); }
    private String json(Object value) {
        try { return mapper.writeValueAsString(value); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    private static Object body(org.springframework.http.ResponseEntity<?> response) {
        assertEquals(200, response.getStatusCode().value());
        return response.getBody() instanceof PolicyResponse policy ? policy.body() : response.getBody();
    }

    /** The fixed vocabulary that must survive the projection wherever the unmasked body carries it. */
    static final List<String> VOCABULARY = List.of("ALLOWED", "DENIED", "UNKNOWN", "PARTIAL", "REDUNDANT", "NOT_SHADOWED", "CONFLICT",
        "shadowed", "unused", "broad", "unknown", "LOW", "MEDIUM", "HIGH", "ASA", "FGT", "LOCAL_FIREWALL", "MANAGEMENT",
        // Section names and sources fixed by the mappers. The mapper's policy display name ("FGT firewall policy" as a
        // policy name) is pseudonymised like any policy name (over-masking, never a leak), so only its section-source
        // use is vocabulary; it is checked on the page, where the section carries it.
        "ASA not evaluated", "ASA security-level default", "ASA access-group", "ASA implicit", "FGT implicit deny",
        "FGT implicit", "FGT not evaluated", "asa-interfaces", "fgt-interfaces",
        "SAME", "HA_POLICY_DIVERGENT", "PAIR_IDENTITY_NOT_MATCH", "MEMBER_POLICY_MISSING",
        PolicyHygiene.ASA_ACL_NOT_REFERENCED, PolicyHygiene.ASA_ACL_USE_UNKNOWN, PolicyLookup.ASA_IMPLICIT_DENY,
        "Earlier enabled rule fully covers this match with the same action.", "first matching rule");

    /**
     * The masked text carries no planted marker (keys included, any case) and no planted literal address; every
     * vocabulary token the unmasked text carries as a whole value is still there.
     */
    private static String withoutAsOf(String body) { return body.replaceAll("\"schedulesAsOf\":\"[^\"]*\"", "\"schedulesAsOf\":\"\""); }
    private void assertMasked(String what, String unmasked, String masked) {
        assertFalse(masked.toUpperCase(Locale.ROOT).contains(MARK), what + ": a planted name survived the aiview projection");
        assertFalse(masked.contains(PLANTED_ADDRESS), what + ": the planted free-text address survived the aiview projection");
        for (String token : VOCABULARY) if (unmasked.contains("\"" + token + "\""))
            assertTrue(masked.contains("\"" + token + "\""), what + ": fixed token lost: " + token);
    }
    /** The unmasked body carries planted markers: the masked assertion cannot pass vacuously. */
    private static void assertPlanted(String what, String unmasked) {
        assertTrue(unmasked.toUpperCase(Locale.ROOT).contains(MARK), what + ": unmasked body carries no planted name (vacuous)");
    }
    /** Masked twice equals masked once (deterministic pseudonyms), unmasked is planted, masked is clean. */
    private void check(String what, Function<Boolean, Object> call) {
        String unmasked = json(call.apply(false));
        String masked = json(call.apply(true));
        assertPlanted(what, unmasked);
        assertMasked(what, unmasked, masked);
        assertEquals(masked, json(call.apply(true)), what + ": masked output is not deterministic");
    }
    /** For a method without a masked flag: the aiview body is the advice's projection of the one body. */
    private void checkBody(String what, java.util.function.Supplier<Object> call) {
        check(what, masked -> masked ? aiview(call.get()) : call.get());
    }
    /** A body that carries no configuration name for this vendor (stated by the caller): masked and deterministic only. */
    private void checkUnplantedBody(String what, java.util.function.Supplier<Object> call) {
        String unmasked = json(call.get()), masked = json(aiview(call.get()));
        assertMasked(what, unmasked, masked);
        assertEquals(masked, json(aiview(call.get())), what + ": masked output is not deterministic");
    }

    private static String ruleId(PolicySnapshot s, String sectionName, int index) {
        return s.sections().stream().filter(x -> x.name().equals(sectionName)).findFirst().orElseThrow().rules().get(index).id();
    }
    private static String ruleIdNamed(PolicySnapshot s, String name) {
        return s.sections().stream().flatMap(x -> x.rules().stream()).filter(r -> r.name().equals(name)).findFirst().orElseThrow().id();
    }
    private static String objectId(PolicySnapshot s, String name) {
        return s.objects().values().stream().filter(o -> name.equals(o.name())).findFirst().orElseThrow().id();
    }
    private static String objectOfType(PolicySnapshot s, String type) {
        return s.objects().values().stream().filter(o -> type.equals(o.type())).findFirst().orElseThrow().id();
    }

    // ---- the fixtures are planted where the brief says ----------------------------------------------------------------

    /** The five fixed-token failures the ASA / FortiGate mappers record on a snapshot pass the aiview projection unchanged. */
    @Test void mapperSnapshotFailureTokensReachTheAiviewProjectionAndLookalikesStayWithheld() throws Exception {
        List<String> tokens = List.of("FGT_CONFIG_UNBALANCED", "FGT_DEFAULTS_UNPROVEN", "FGT_UNSUPPORTED_MODE", "ASA_UNSUPPORTED_MODE",
            "ASA_NAT_SECTION2_ORDER_UNPROVEN");
        List<String> lookalikes = List.of("FGT_CONFIG_UNBALANCEDX", "FGT_CONFIG_UNBALANCED_" + p("HOST"), "fgt_config_unbalanced",
            "FGT_CONFIG_UNBALANCED target=source-1", "config: FGT_CONFIG_UNBALANCED " + PLANTED_ADDRESS, "FGT_CONFIG_UNBALANCED\n");
        List<Map<String, Object>> failures = new java.util.ArrayList<>();
        for (String t : tokens) failures.add(Map.of("layerRef", "layer-1", "layerName", "config-structure", "offset", 0, "reason", t));
        for (String t : lookalikes) failures.add(Map.of("layerRef", "layer-1", "layerName", "config-structure", "offset", 0, "reason", t));
        var masked = mapper.valueToTree(aiview(Map.of("failures", failures))).path("failures");
        for (int i = 0; i < tokens.size(); i++) assertEquals(tokens.get(i), masked.get(i).path("reason").asText(), tokens.get(i));
        for (int i = 0; i < lookalikes.size(); i++) {
            String reason = masked.get(tokens.size() + i).path("reason").asText();
            assertTrue(reason.equals("COLLECTION_FAILED") || reason.startsWith("COLLECTION_FAILED: "), lookalikes.get(i) + " -> " + reason);
            assertFalse(reason.contains("FGT_CONFIG_UNBALANCED"), lookalikes.get(i) + " -> " + reason);
        }
        for (String t : tokens) assertEquals(t, PolicyPrivacy.failureCode(t), t);
        assertEquals("COLLECTION_FAILED", PolicyPrivacy.failureCode("FGT_CONFIG_UNBALANCEDX"));
    }

    @Test void fixturesCarryTheEvidenceTheMaskingMustKeep() {
        var asaHygiene = json(service.hygiene(asaA, 0, "", "", 90).body());
        assertTrue(asaHygiene.contains(PolicyHygiene.ASA_ACL_NOT_REFERENCED), "unbound ACL (ACL_NOT_BOUND) evidence");
        // The ACL named only by an unparsed feature carries no finding: its UNKNOWN use is the rule's shadow reason.
        assertTrue(json(service.rule(asaA, ruleIdNamed(asaA, p("ASA-ACL-DAP")), 90).orElseThrow().body()).contains(PolicyHygiene.ASA_ACL_USE_UNKNOWN),
            "unparsed-feature ACL evidence");
        assertTrue(asaHygiene.contains("\"REDUNDANT\""), "ASA shadowed ACE");
        var fgtHygiene = json(service.hygiene(fgtA, 0, "", "", 90).body());
        assertTrue(fgtHygiene.contains("\"REDUNDANT\""), "FortiGate shadowed policy");
        assertTrue(asaA.sections().stream().anyMatch(s -> s.name().equals("ASA not evaluated")));
        assertEquals(VDOM, fgtA.metadata().containerName());
    }

    /** Planted fields the mapped snapshots carry (a name or text any policy body may show). */
    static final List<String> ASA_CARRIED = List.of("ASA-ACL", "ASA-ACL-DAP", "ASA-ACL-ORPHAN", "ASA-DISPLAY-NAME", "ASA-FQDNOBJ",
        "ASA-NAMEIF-IN", "ASA-NAMEIF-OUT", "ASA-NETOBJ", "ASA-NETOBJ-DUP", "ASA-OBJGRP", "ASA-REMARK", "ASA-SVCGRP", "ASA-SVCOBJ");
    static final List<String> FGT_CARRIED = List.of("FGT-ADDR-DST", "FGT-ADDR-DUP", "FGT-ADDR-SRC", "FGT-ADDRGRP", "FGT-COMMENT-1",
        "FGT-COMMENT-2", "FGT-DISPLAY-NAME", "FGT-FQDN-OBJ", "FGT-IF-DMZ", "FGT-IF-LAN", "FGT-IF-WAN", "FGT-POLICY-NAME-1",
        "FGT-POLICY-NAME-2", "FGT-POLICY-NAME-3", "FGT-SVC", "FGT-SVCGRP", "FGT-VDOM", "FGT-ZONE");

    /**
     * The snapshot carries exactly the planted fields listed above. The mappers drop the others before any response is
     * built (ASA hostname line, interface, network object and object-group descriptions, FQDN values, the DAP record name;
     * FortiGate hostname, interface alias and description, zone description, address, group and service comments, FQDN
     * values): if a mapper starts carrying one, this fails and the new field must join the covered list.
     */
    @Test void snapshotsCarryExactlyTheListedPlantedFieldsAndEveryOneReachesAnUnmaskedBody() {
        var marker = java.util.regex.Pattern.compile("(?i)" + MARK + "-[A-Z0-9-]+");
        for (var c : List.of(Map.entry(asaA, ASA_CARRIED), Map.entry(fgtA, FGT_CARRIED))) {
            var found = new TreeSet<String>();
            var m = marker.matcher(json(c.getKey()));
            while (m.find()) found.add(m.group());
            assertEquals(new TreeSet<>(c.getValue().stream().map(AsaFortiGatePolicyMaskingTest::p).toList()), found,
                c.getKey().metadata().vendor() + ": the set of carried planted fields changed");
            var s = c.getKey();
            String unmasked = json(service.page(s, 0, "", false).body())
                + json(service.domainObjects(s.metadata().sourceId(), s.metadata().containerId(), 0, "", "", "", false).orElseThrow().body());
            for (String field : c.getValue()) assertTrue(unmasked.contains(p(field)), s.metadata().vendor() + ": carried field " + field + " is in no unmasked body");
            assertTrue(unmasked.contains(PLANTED_ADDRESS), s.metadata().vendor() + ": the free-text address is in no unmasked body");
        }
    }

    // ---- PolicyQueryService --------------------------------------------------------------------------------------------

    @Test void rulePagesAndRuleSearchAreMasked() {
        for (var s : List.of(asaA, fgtA)) {
            String v = s.metadata().vendor();
            check(v + " page", masked -> aiviewIf(masked, service.page(s, 0, "", masked).body()));
            check(v + " page sorted by name", masked -> aiviewIf(masked, service.page(s, 0, "", masked, "", 90, "name", "asc").body()));
        }
    }
    @Test void ruleDetailIsMasked() {
        var asaRules = List.of(ruleIdNamed(asaA, p("ASA-ACL-ORPHAN")), ruleIdNamed(asaA, p("ASA-ACL-DAP")),
            asaA.sections().get(0).rules().get(0).id(), asaA.sections().get(0).rules().get(4).id());
        for (String id : asaRules) checkBody("ASA rule detail", () -> service.rule(asaA, id, 90).orElseThrow().body());
        for (var r : fgtA.sections().get(0).rules()) checkBody("FGT rule detail", () -> service.rule(fgtA, r.id(), 90).orElseThrow().body());
    }
    @Test void hygieneJsonAndCsvAreMaskedAndKeepTheirEvidence() {
        for (var s : List.of(asaA, fgtA)) {
            String v = s.metadata().vendor();
            checkBody(v + " hygiene", () -> service.hygiene(s, 0, "", "", 90).body());
            checkBody(v + " hygiene unknown class", () -> service.hygiene(s, 0, "unknown", "", 90).body());
            check(v + " hygiene csv", masked -> new String(service.hygieneCsv(s, "", "", 90, masked), StandardCharsets.UTF_8));
        }
        String asaCsv = new String(service.hygieneCsv(asaA, "", "", 90, true), StandardCharsets.UTF_8);
        assertTrue(asaCsv.contains(PolicyHygiene.ASA_ACL_NOT_REFERENCED));
        assertTrue(asaCsv.contains("\"unused\""));
        String maskedDap = json(aiview(service.rule(asaA, ruleIdNamed(asaA, p("ASA-ACL-DAP")), 90).orElseThrow().body()));
        assertTrue(maskedDap.contains(PolicyHygiene.ASA_ACL_USE_UNKNOWN), "ASA_ACL_USE_UNKNOWN reason kept for aiview (rule detail)");
        assertTrue(json(aiview(service.page(asaA, 0, "", true).body())).contains(PolicyHygiene.ASA_ACL_USE_UNKNOWN),
            "ASA_ACL_USE_UNKNOWN reason kept for aiview (rule page)");
        assertTrue(json(aiview(service.hygiene(fgtA, 0, "", "", 90).body())).contains("\"shadowed\""));
    }
    @Test void objectDetailIsMasked() {
        for (String name : List.of(p("ASA-NETOBJ"), p("ASA-OBJGRP"), p("ASA-SVCOBJ"), p("ASA-FQDNOBJ")))
            checkBody("ASA object detail", () -> service.object(asaA, objectId(asaA, name)).body());
        checkBody("ASA interface table", () -> service.object(asaA, objectOfType(asaA, "asa-interfaces")).body());
        for (String name : List.of(p("FGT-ADDR-SRC"), p("FGT-ADDRGRP"), p("FGT-SVCGRP"), p("FGT-FQDN-OBJ"), p("FGT-ZONE")))
            checkBody("FGT object detail", () -> service.object(fgtA, objectId(fgtA, name)).body());
        checkBody("FGT interface table", () -> service.object(fgtA, objectOfType(fgtA, "fgt-interfaces")).body());
    }
    @Test void domainObjectSearchDuplicatesUsageAndInstallationsAreMasked() {
        for (var s : List.of(asaA, fgtA)) {
            String v = s.metadata().vendor(), src = s.metadata().sourceId(), dom = s.metadata().containerId();
            check(v + " domain objects", masked -> aiviewIf(masked, service.domainObjects(src, dom, 0, "", "", "", masked).orElseThrow().body()));
            check(v + " domain objects sorted", masked -> aiviewIf(masked, service.domainObjects(src, dom, 0, "", "", "", masked, "name", "asc").orElseThrow().body()));
            check(v + " object duplicates", masked -> aiviewIf(masked, service.objectDuplicates(src, dom, 0, "", masked).orElseThrow().body()));
            var dupes = (List<?>) service.objectDuplicates(src, dom, 0, "", false).orElseThrow().body().get("duplicates");
            assertFalse(dupes.isEmpty(), v + ": the planted duplicate addresses form a duplicate group");
            var installations = service.installations(src, dom, 0, "", "", false);
            if (installations.isPresent())
                check(v + " installations", masked -> aiviewIf(masked, service.installations(src, dom, 0, "", "", masked).orElseThrow().body()));
            for (var object : s.objects().values()) if (object.name() != null && object.name().startsWith(MARK)) {
                String uid = object.id();
                var usage = service.objectUsage(src, dom, uid, 0);
                if (usage.isPresent()) checkBody(v + " object usage", () -> service.objectUsage(src, dom, uid, 0).orElseThrow().body());
            }
        }
    }
    @Test void addressSearchIsMasked() {
        check("address search", masked -> service.searchAddresses("192.0.2.140", 50, 0, masked));
        var hits = (List<?>) service.searchAddresses("192.0.2.140", 50, 0, false).get("items");
        assertTrue(hits.size() >= 4, "network objects of both vendors match");
    }
    @Test void vendorGatedInsightsAndProposalCarryNoName() throws Exception {
        for (var s : List.of(asaA, fgtA)) {
            String masked = json(aiview(service.insights(s, 0, "", "", 90).body()));
            assertMasked(s.metadata().vendor() + " insights", json(service.insights(s, 0, "", "", 90).body()), masked);
            assertEquals(false, mapper.readTree(masked).path("supported").asBoolean(true));
            assertTrue(service.insightDetail(s, "any", 90).isEmpty());
            var proposal = service.proposal(s, 90).body();
            assertMasked(s.metadata().vendor() + " proposal", json(proposal), json(aiview(proposal)));
        }
    }

    // ---- controllers over the same service -------------------------------------------------------------------------

    private HaPolicyPairService haPairs() {
        var devices = mock(DeviceReadRepository.class);
        Function<String[], DeviceSummaryRecord> device = a -> new DeviceSummaryRecord(a[0], "gateway", a[1], DeviceEnrollmentState.ENROLLED,
            Optional.of(a[2]), Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(a[3]));
        when(devices.listAll()).thenReturn(List.of(
            device.apply(new String[]{ASA_DEVICE_A, "cisco_asa", p("ASA-MEMBER-HOST-A"), p("ASA-CLUSTER-REF")}),
            device.apply(new String[]{ASA_DEVICE_B, "cisco_asa", p("ASA-MEMBER-HOST-B"), p("ASA-CLUSTER-REF")}),
            device.apply(new String[]{FGT_DEVICE_A, "fortinet", p("FGT-MEMBER-HOST-A"), p("FGT-CLUSTER-REF")}),
            device.apply(new String[]{FGT_DEVICE_B, "fortinet", p("FGT-MEMBER-HOST-B"), p("FGT-CLUSTER-REF")})));
        var identities = mock(HaPairIdentityRepository.class);
        when(identities.find(p("ASA-CLUSTER-REF"))).thenReturn(Optional.of(new HaPairIdentity(p("ASA-CLUSTER-REF"), "cisco_asa", "S1", "S2", HaPairIdentity.State.MATCH)));
        when(identities.find(p("FGT-CLUSTER-REF"))).thenReturn(Optional.of(new HaPairIdentity(p("FGT-CLUSTER-REF"), "fortinet", "S1", "S2", HaPairIdentity.State.MISMATCH)));
        return new HaPolicyPairService(local, devices, identities, Clock.fixed(Instant.parse("2026-11-29T10:00:00Z"), ZoneOffset.UTC));
    }
    @Test void thePolicyDeviceListReadsTheStoredConfigurationsOnce() {
        clearInvocations(local);
        body(new PolicyController(service).catalog());
        verify(local, times(1)).snapshots();
    }
    @Test void treeCatalogHaPairsAndFleetSummaryAreMasked() {
        var pairs = haPairs();
        var fleet = new PolicyHygieneFleetSummary(service, pairs);
        for (int i = 0; i < 10 && fleet.refreshNext(); i++) { /* analyse every container once */ }
        var controller = new PolicyController(service, new PolicyBulkhead(), fleet, pairs);
        checkBody("policy tree (sources)", () -> body(controller.tree("", "", "")));
        // An ASA (single mode) container is named "single" by the mapper; the FortiGate container is the planted VDOM.
        checkUnplantedBody("ASA policy tree (containers)", () -> body(controller.tree(asaA.metadata().sourceId(), "", "")));
        checkBody("FGT policy tree (containers)", () -> body(controller.tree(fgtA.metadata().sourceId(), "", "")));
        assertTrue(json(body(controller.tree(fgtA.metadata().sourceId(), "", ""))).contains(VDOM));
        for (var s : List.of(asaA, fgtA)) {
            checkBody(s.metadata().vendor() + " policy tree (policies)", () -> body(controller.tree(s.metadata().sourceId(), s.metadata().containerId(), "")));
        }
        checkBody("policy devices", () -> body(controller.catalog()));
        String haUnmasked = json(body(controller.haPairs()));
        for (String planted : List.of(p("ASA-MEMBER-HOST-A"), p("FGT-MEMBER-HOST-B"), VDOM))
            assertTrue(haUnmasked.contains(planted), "HA pair view carries the member hostnames and the VDOM unmasked");
        assertFalse(haUnmasked.contains(p("ASA-CLUSTER-REF")), "the pair reference is opaque even unmasked");
        checkBody("HA pairs", () -> body(controller.haPairs()));
        String haMasked = json(aiview(body(controller.haPairs())));
        assertTrue(haMasked.contains("\"SAME\""), "ASA pair compares SAME");
        assertTrue(haMasked.contains("\"PAIR_IDENTITY_NOT_MATCH\""), "FortiGate pair identity MISMATCH stays UNKNOWN with its reason");
        // The fleet summary is counts per container: masked like any policy body (planted container names, if listed).
        String fleetUnmasked = json(body(controller.hygieneSummary("", request(false))));
        assertMasked("hygiene summary", fleetUnmasked, json(aiview(body(controller.hygieneSummary("", request(false))))));
    }

    private MockHttpServletRequest request(boolean aiview) {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, aiview ? "actor-aiview" : "actor-admin");
        request.setAttribute(GateChainInterceptor.SESSION_ID_ATTRIBUTE, "synthetic-session");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, aiview);
        return request;
    }
    @Test void lookupIsMasked() throws Exception {
        var controller = new PolicyLookupController(service, mock(AuthzDecisionRepository.class), names, ips);
        // ASA: ingress/egress nameif typed by an operator; aiview types what it sees (the masked interface names).
        var asaQueries = List.of(
            Map.<String, Object>of("source", "203.0.113.5", "destination", "192.0.2.150", "service", "tcp/443",
                "sourceZone", p("ASA-NAMEIF-OUT"), "destinationZone", p("ASA-NAMEIF-IN")),
            Map.<String, Object>of("source", "203.0.113.5", "destination", "192.0.2.140", "service", "tcp/8443",
                "sourceZone", p("ASA-NAMEIF-OUT"), "destinationZone", p("ASA-NAMEIF-IN")));
        String asaDecided = json(body(controller.lookup(asaA.metadata().id(), asaQueries.get(0), request(false))));
        assertTrue(asaDecided.contains("\"ALLOWED\""), "the operator lookup decides");
        for (var query : asaQueries) {
            String unmasked = json(body(controller.lookup(asaA.metadata().id(), query, request(false))));
            assertPlanted("ASA lookup", unmasked);
            // aiview types the interface names it sees (the masked "from"/"to" of the rule page). The aiview projection
            // of the ASA interface table hides the nameif values the ASA lookup reads, so today the answer fails closed
            // to UNKNOWN (a usability gap, not a leak); the vocabulary is compared with the operator answer to the same
            // typed query.
            var maskedQuery = aiviewQuery(query);
            maskedQuery.put("sourceZone", names.maskPolicyName("from", (String) query.get("sourceZone")));
            maskedQuery.put("destinationZone", names.maskPolicyName("to", (String) query.get("destinationZone")));
            String sameQueryUnmasked = json(body(controller.lookup(asaA.metadata().id(), maskedQuery, request(false))));
            String masked = json(aiview(body(controller.lookup(asaA.metadata().id(), maskedQuery, request(true)))));
            assertMasked("ASA lookup", sameQueryUnmasked, masked);
            String rawTyped = json(aiview(body(controller.lookup(asaA.metadata().id(), query, request(true)))));
            assertFalse(rawTyped.toUpperCase(Locale.ROOT).contains(MARK), "ASA lookup: a typed raw interface name is echoed to aiview");
            // Typed raw names never confirm a raw rule: no ALLOWED from raw interface names and raw addresses.
            assertNotEquals("ALLOWED", mapper.readTree(rawTyped).path("verdict").asText(), "ASA lookup: raw interface names decide for aiview");
            assertTrue(Set.of("ALLOWED", "DENIED", "PARTIAL", "UNKNOWN").contains(mapper.readTree(masked).path("verdict").asText()),
                "the aiview lookup still answers a closed verdict");
            // schedulesAsOf is the request instant, so two requests differ in that one field only.
            assertEquals(withoutAsOf(masked), withoutAsOf(json(aiview(body(controller.lookup(asaA.metadata().id(), maskedQuery, request(true)))))));
        }
        var fgtQuery = Map.<String, Object>of("source", "192.0.2.10", "destination", "192.0.2.140", "service", "tcp/8443",
            "sourceZone", p("FGT-IF-WAN"), "destinationZone", p("FGT-IF-LAN"));
        String unmasked = json(body(controller.lookup(fgtA.metadata().id(), fgtQuery, request(false))));
        assertPlanted("FGT lookup", unmasked);
        assertTrue(unmasked.contains("\"ALLOWED\""), "the operator lookup decides");
        var maskedQuery = new LinkedHashMap<String, Object>(fgtQuery);
        maskedQuery.put("source", seenAddress(fgtA, p("FGT-ADDR-SRC")));
        maskedQuery.put("destination", seenAddress(fgtA, p("FGT-ADDR-DST")));
        maskedQuery.put("sourceZone", names.maskPolicyName("from", p("FGT-IF-WAN")));
        maskedQuery.put("destinationZone", names.maskPolicyName("to", p("FGT-IF-LAN")));
        String masked = json(aiview(body(controller.lookup(fgtA.metadata().id(), maskedQuery, request(true)))));
        String fgtRaw = json(aiview(body(controller.lookup(fgtA.metadata().id(), fgtQuery, request(true)))));
        assertFalse(fgtRaw.toUpperCase(Locale.ROOT).contains(MARK), "FGT lookup: a typed raw interface name is echoed to aiview");
        assertNotEquals("ALLOWED", mapper.readTree(fgtRaw).path("verdict").asText(), "FGT lookup: raw interface names and addresses decide for aiview");
        assertMasked("FGT lookup", unmasked, masked);
        assertEquals("ALLOWED", mapper.readTree(masked).path("verdict").asText(), "aiview decides in its own (masked) address and name space");
        assertEquals(withoutAsOf(masked), withoutAsOf(json(aiview(body(controller.lookup(fgtA.metadata().id(), maskedQuery, request(true)))))));
    }

    /** The query aiview types: the addresses it sees (the masked address space of the rule viewer). */
    private LinkedHashMap<String, Object> aiviewQuery(Map<String, Object> query) {
        var out = new LinkedHashMap<String, Object>(query);
        for (String key : List.of("source", "destination")) out.put(key, ips.maskText((String) query.get(key)));
        return out;
    }
    /** The host address aiview sees for an address object in the masked object detail. */
    private String seenAddress(PolicySnapshot s, String objectName) {
        JsonNode object = mapper.valueToTree(aiview(service.object(s, objectId(s, objectName)).body()));
        for (var value : object.path("object").path("values")) {
            var m = java.util.regex.Pattern.compile("([0-9]{1,3}(?:\\.[0-9]{1,3}){3})").matcher(value.asText());
            if (m.find()) return m.group(1);
        }
        throw new AssertionError("no masked address for an address object");
    }

    // ---- free-text search cannot confirm a raw name ------------------------------------------------------------------

    @Test void maskedSearchCannotBeUsedAsAnOracleForPlantedNamesOrComments() throws Exception {
        for (var s : List.of(asaA, fgtA)) {
            String v = s.metadata().vendor();
            var words = v.equals("ASA")
                ? List.of(p("ASA-ACL"), p("ASA-REMARK"), p("ASA-NETOBJ"), p("ASA-OBJGRP"), p("ASA-NAMEIF-OUT"), MARK)
                : List.of(p("FGT-POLICY-NAME-1"), p("FGT-COMMENT-1"), p("FGT-ADDR-SRC"), p("FGT-ZONE"), VDOM, MARK);
            for (String word : words) {
                assertEquals(0, service.page(s, 0, word, true).body().get("total"), v + " rule search confirms a planted name");
                String objectSearch = json(service.domainObjects(s.metadata().sourceId(), s.metadata().containerId(), 0, word, "", "", true).orElseThrow().body());
                assertEquals(0, mapper.readTree(objectSearch).path("total").asInt(-1), v + " object search confirms a planted name");
                assertEquals(0, service.objectDuplicates(s.metadata().sourceId(), s.metadata().containerId(), 0, word, true).orElseThrow().body().get("total"),
                    v + " duplicate search confirms a planted name");
            }
            assertTrue(((Number) service.page(s, 0, MARK, false).body().get("total")).intValue() > 0, v + ": the unmasked search sees the names");
            assertTrue(((Number) service.domainObjects(s.metadata().sourceId(), s.metadata().containerId(), 0, MARK, "", "", false).orElseThrow().body().get("total")).intValue() > 0);
            // The masked name aiview sees does find its rule: the search works in the masked space.
            JsonNode page = mapper.valueToTree(aiview(service.page(s, 0, "", true).body()));
            String maskedName = null;
            for (var section : page.path("sections")) for (var rule : section.path("rules"))
                if (maskedName == null && !rule.path("name").asText().isEmpty()) maskedName = rule.path("name").asText();
            assertNotNull(maskedName);
            assertTrue(((Number) service.page(s, 0, maskedName, true).body().get("total")).intValue() >= 1, v + ": masked name finds its rule");
        }
    }

    private Object aiviewIf(boolean masked, Object body) { return masked ? aiview(body) : body; }
}
