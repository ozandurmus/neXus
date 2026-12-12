package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * The Objects tab's Object type filter on an ASA context and a FortiGate VDOM (backlog
 * asa_fortigate_policy_model__objects_type_filter; PO record 2026-11-14 item 5). Every word the dropdown offers answers a list
 * (and a CSV) instead of 400; an unknown word is still refused; and every type word the two policy mappers store is a word the
 * route accepts, so the next mapper type cannot re-open the bug. The snapshots are served as a derived-on-read local policy is,
 * through the real controller and query service. Synthetic names and documentation addresses only.
 */
class PolicyObjectsTypeFilterTest {
    private static final String ASA_DEVICE = "dev-asa-filter", FGT_DEVICE = "dev-fgt-filter";

    private static final String ASA_CONFIG = String.join("\n",
        "ASA Version 9.18(4)22",
        "hostname FW-TANGO-04",
        "interface GigabitEthernet0/0",
        " nameif outside",
        " security-level 0",
        " ip address 192.0.2.1 255.255.255.128",
        "interface GigabitEthernet0/1",
        " nameif inside",
        " security-level 100",
        " ip address 192.0.2.129 255.255.255.128",
        "object network NET-HOST-01",
        " host 192.0.2.140",
        "object network NET-SUBNET-01",
        " subnet 198.51.100.0 255.255.255.0",
        "object network NET-RANGE-01",
        " range 198.51.100.10 198.51.100.20",
        "object network NET-FQDN-01",
        " fqdn host-tango.example.test",
        "object-group network GRP-NET-01",
        " network-object object NET-HOST-01",
        " network-object object NET-SUBNET-01",
        "object-group service GRP-SVC-01 tcp",
        " port-object eq 8443",
        "time-range TR-TANGO-01",
        " absolute start 7:59 2 january 2026 end 18:00 31 december 2026",
        "access-list ACL-OUT extended permit tcp any host 192.0.2.150 eq 443 time-range TR-TANGO-01",
        "access-list ACL-OUT extended permit tcp any object NET-FQDN-01 eq 22",
        "access-list ACL-OUT extended permit tcp any object NET-RANGE-01 eq 80",
        "access-list ACL-OUT extended permit tcp any object-group GRP-NET-01 object-group GRP-SVC-01",
        "access-group ACL-OUT in interface outside",
        "");

    private static final String FGT_CONFIG = String.join("\n",
        "#config-version=FG10E1-7.4.4-FW-build2662-240514:opmode=0:vdom=0",
        "config system interface",
        "    edit \"port1\"",
        "        set vdom \"root\"",
        "        set ip 198.51.100.1 255.255.255.0",
        "    next",
        "    edit \"port2\"",
        "        set vdom \"root\"",
        "        set ip 203.0.113.1 255.255.255.0",
        "    next",
        "    edit \"port3\"",
        "        set vdom \"root\"",
        "    next",
        "end",
        "config system zone",
        "    edit \"ZONE-DMZ\"",
        "        set interface \"port2\"",
        "    next",
        "end",
        "config system sdwan",
        "    set status enable",
        "    config zone",
        "        edit \"virtual-wan-link\"",
        "        next",
        "    end",
        "    config members",
        "        edit 1",
        "            set interface \"port3\"",
        "            set zone \"virtual-wan-link\"",
        "        next",
        "    end",
        "end",
        "config firewall address",
        "    edit \"ADDR-HOST-01\"",
        "        set subnet 192.0.2.10 255.255.255.255",
        "    next",
        "    edit \"ADDR-NET-01\"",
        "        set subnet 198.51.100.0 255.255.255.0",
        "    next",
        "    edit \"ADDR-RANGE-01\"",
        "        set type iprange",
        "        set start-ip 198.51.100.10",
        "        set end-ip 198.51.100.20",
        "    next",
        "    edit \"ADDR-FQDN-01\"",
        "        set type fqdn",
        "        set fqdn \"host-tango.example.test\"",
        "    next",
        "end",
        "config firewall addrgrp",
        "    edit \"GRP-ADDR-01\"",
        "        set member \"ADDR-HOST-01\" \"ADDR-NET-01\"",
        "    next",
        "end",
        "config firewall service custom",
        "    edit \"SVC-HTTPS-01\"",
        "        set tcp-portrange 443",
        "    next",
        "end",
        "config firewall service group",
        "    edit \"GRP-SVC-01\"",
        "        set member \"SVC-HTTPS-01\"",
        "    next",
        "end",
        "config firewall policy",
        "    edit 1",
        "        set srcintf \"port1\"",
        "        set dstintf \"port2\"",
        "        set srcaddr \"ADDR-HOST-01\" \"ADDR-RANGE-01\"",
        "        set dstaddr \"GRP-ADDR-01\" \"ADDR-FQDN-01\"",
        "        set action accept",
        "        set schedule \"always\"",
        "        set service \"GRP-SVC-01\"",
        "    next",
        "    edit 2",
        "        set srcintf \"ZONE-DMZ\"",
        "        set dstintf \"virtual-wan-link\"",
        "        set srcaddr \"all\"",
        "        set dstaddr \"all\"",
        "        set action accept",
        "        set schedule \"always\"",
        "        set service \"SVC-HTTPS-01\"",
        "    next",
        "end",
        "");

    private final ObjectMapper mapper = new ObjectMapper();
    private final PolicySnapshot asa = AsaPolicyMapper.map(ASA_DEVICE, "Cisco ASA " + ASA_DEVICE, "2026-12-01T10:00:00Z", "artefact-asa",
        AsaConfigPolicyParser.parse(ASA_CONFIG));
    private final PolicySnapshot fgt = FortiGatePolicyMapper.map(FGT_DEVICE, "FortiGate " + FGT_DEVICE, "2026-12-01T10:00:00Z", "artefact-fgt",
        FortiGateConfigPolicyParser.parse(FGT_CONFIG)).get(0);
    private final PolicyController controller;

    {
        var local = mock(LocalFirewallPolicyService.class);
        when(local.snapshots()).thenReturn(List.of(asa, fgt));
        when(local.asaSnapshots()).thenReturn(List.of(asa));
        when(local.fgtSnapshots()).thenReturn(List.of(fgt));
        var service = new PolicyQueryService(emptyPolicyDatabase(), mapper, new TopologyNamePseudonymizer(new byte[32]), local,
            new SubnetPreservingIpMasker(new byte[32]), Clock.systemUTC(), Runnable::run);
        controller = new PolicyController(service);
    }

    /** No stored policy, inventory or revision: the policies are the derived local ones. */
    private static JooqTransactionBoundary emptyPolicyDatabase() {
        var create = DSL.using(SQLDialect.POSTGRES);
        return new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            String sql = context.sql();
            if (sql.contains("union") && sql.contains("domain_ref"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"source_id", "domain_ref"}))};
            if (sql.contains("as revision"))
                return new MockResult[]{new MockResult(0, create.fetchFromStringData(new String[]{"revision"}))};
            return new MockResult[]{new MockResult(0,
                create.fetchFromStringData(new String[]{"snapshot", "object_type", "chunk_generation", "chunk_count"}))};
        }), SQLDialect.POSTGRES));
    }

    private static Set<String> storedTypes(PolicySnapshot snapshot) {
        var types = new TreeSet<String>();
        snapshot.objects().values().forEach(o -> types.add(o.type()));
        return types;
    }

    private static long countOf(PolicySnapshot snapshot, String word) {
        return snapshot.objects().values().stream().filter(o -> PolicyQueryService.objectTypeMatches(o.type(), word)).count();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> bodyOf(org.springframework.http.ResponseEntity<?> response) {
        assertEquals(200, response.getStatusCode().value());
        return ((PolicyResponse) response.getBody()).body();
    }

    private org.springframework.http.ResponseEntity<?> list(PolicySnapshot s, String type) {
        return controller.objects(s.metadata().containerId(), s.metadata().sourceId(), 0, "", type, "", new MockHttpServletRequest());
    }

    private org.springframework.http.ResponseEntity<?> csv(PolicySnapshot s, String type) {
        return controller.objectsCsv(s.metadata().containerId(), s.metadata().sourceId(), "", type, "", "", "", "", new MockHttpServletRequest());
    }

    /** The guard: a type word a mapper stores, or that the filter mapping produces from it, must be a word the route accepts. */
    @Test void everyTypeWordTheMappersStoreIsAnAcceptedFilterWord() {
        for (var snapshot : List.of(asa, fgt)) {
            assertFalse(snapshot.objects().isEmpty());
            for (String stored : storedTypes(snapshot)) {
                assertTrue(PolicyQueryService.validObjectType(stored), "stored type not accepted: " + stored);
                assertTrue(PolicyQueryService.validObjectType(PolicyQueryService.objectType(stored)), "filter word not accepted for: " + stored);
            }
        }
    }

    @Test void theFixturesCoverTheVocabularyTheyAreMeantToGuard() {
        assertTrue(storedTypes(asa).containsAll(List.of("host", "network", "address", "address-range", "address-group", "service-group", "any",
            "schedule", "asa-interfaces")), storedTypes(asa).toString());
        assertTrue(storedTypes(fgt).containsAll(List.of("address", "address-range", "address-group", "service", "service-group", "zone",
            "sdwan-zone", "fgt-interfaces")), storedTypes(fgt).toString());
    }

    @Test void everyAcceptedWordAnswersAListAndAFileForAnAsaContextAndAFortiGateVdom() {
        for (var snapshot : List.of(asa, fgt)) {
            for (String word : PolicyQueryService.OBJECT_TYPE_WORDS) {
                var body = bodyOf(list(snapshot, word));
                assertEquals((int) countOf(snapshot, word), ((Number) body.get("total")).intValue(), snapshot.metadata().vendor() + " list for " + word);
                var file = csv(snapshot, word);
                assertEquals(200, file.getStatusCode().value(), snapshot.metadata().vendor() + " csv for " + word);
                String text = new String((byte[]) file.getBody(), StandardCharsets.UTF_8);
                assertEquals(countOf(snapshot, word) > 0, text.lines().count() > 1, snapshot.metadata().vendor() + " csv rows for " + word);
            }
            assertEquals(snapshot.objects().size(), ((Number) bodyOf(list(snapshot, "")).get("total")).intValue());
        }
    }

    @Test void everyTypeTheListReportsFiltersToExactlyItsRows() {
        for (var snapshot : List.of(asa, fgt)) {
            @SuppressWarnings("unchecked")
            var rows = (List<Map<String, Object>>) bodyOf(list(snapshot, "")).get("objects");
            var reported = new TreeSet<String>();
            rows.forEach(r -> reported.add(String.valueOf(r.get("type"))));
            assertFalse(reported.isEmpty());
            for (String type : reported) {
                long expected = rows.stream().filter(r -> type.equals(r.get("type"))).count();
                assertEquals((int) expected, ((Number) bodyOf(list(snapshot, type)).get("total")).intValue(), "rows of reported type " + type);
            }
        }
    }

    @Test void anUnknownWordIsStillRefusedForTheListAndTheFile() {
        for (var snapshot : List.of(asa, fgt)) {
            for (String word : List.of("bogus", "Address", "address ", "ADDRESS", "host,network", "time-group", "service-tcp", "../zone")) {
                assertEquals(400, list(snapshot, word).getStatusCode().value(), "list " + word);
                assertEquals(400, csv(snapshot, word).getStatusCode().value(), "csv " + word);
            }
        }
        assertEquals(new TreeSet<>(PolicyQueryService.OBJECT_TYPE_WORDS).size(), PolicyQueryService.OBJECT_TYPE_WORDS.size(), "no duplicate word");
        assertFalse(PolicyQueryService.validObjectType(null));
        assertTrue(PolicyQueryService.OBJECT_TYPE_WORDS.stream().noneMatch(String::isBlank));
    }
}
