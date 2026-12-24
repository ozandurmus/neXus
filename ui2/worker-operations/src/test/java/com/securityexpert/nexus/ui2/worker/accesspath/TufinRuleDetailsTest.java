package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Verdict;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.accesspath.SourceTypes;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/**
 * The full rules and members, against a synthetic SecureTrack that behaves as measured on 2026-12-23: the rule lives on the
 * management domain (id 20), not on the gateway (id 10), and the lookup of objects by id leaves some out.
 */
class TufinRuleDetailsTest {

    private static final String API = "/securetrack/api";

    private static final String PATH_ANSWER = """
            {"path_calc_results":{"device_info":[{"id":10,"name":"FW-TANGO-04","type":"mgmt","vendor":"Checkpoint",
              "nextDevices":[{"name":"NET-SERVERS"}],
              "bindings":[{"name":"Network","rules":[
                {"ruleIdentifier":"3","ruleUid":"{UID-7}","name":"synthetic","sources":["grp-synth"],
                 "destinations":["host-web"],"services":["https"],"users":["Any"],"action":"Accept"},
                {"ruleIdentifier":"9","ruleUid":"uid-9","name":"cleanup","sources":["Any"],"destinations":["Any"],
                 "services":["Any"],"users":["Any"],"action":"Drop"}]}]}]}}
            """;

    private static final String RULE_7 = """
            {"rules":{"rule":{"id":4711,"uid":"{uid-7}","rule_number":12,"dest_networks_negated":false,
              "src_network":[{"id":1,"name":"grp-synth","uid":"u1"}],
              "dst_network":{"id":2,"display_name":"host-web","uid":"u2"},
              "dst_service":{"id":3,"name":"https","uid":"u3"}}}}
            """;
    private static final String RULE_9 = """
            {"rules":{"rule":[{"id":4712,"uid":"uid-9","rule_number":40,"src_network":[{"id":7,"name":"Any"}],
              "dst_network":[{"id":7,"name":"Any"}],"dst_service":[{"id":8,"name":"Any"}]}]}}
            """;

    private final Map<String, String> server = new HashMap<>();
    private final List<String> requests = Collections.synchronizedList(new ArrayList<>());
    private final AtomicInteger active = new AtomicInteger();
    private final AtomicInteger most = new AtomicInteger();

    TufinRuleDetailsTest() {
        server.put(API + "/devices", "{\"devices\":{\"device\":[{\"id\":10,\"parent_id\":20},{\"id\":20}]}}");
        server.put(search("10", "UID-7"), "{\"rules\":{}}");
        server.put(search("10", "uid-9"), "{\"rules\":\"\"}");
        server.put(search("20", "UID-7"), RULE_7);
        server.put(search("20", "uid-9"), RULE_9);
        // host-web (id 2) is left out of the answer by id, as seen on Check Point domains.
        objects("1,2", "{\"id\":1,\"name\":\"grp-synth\",\"type\":\"group\",\"member\":[{\"id\":5,\"name\":\"grp-inner\"}]}");
        objects("5", "{\"id\":5,\"name\":\"grp-inner\",\"type\":\"group\",\"member\":[{\"id\":6,\"name\":\"host-a\"},"
                + "{\"id\":1,\"name\":\"grp-synth\"}]}");
        objects("6", "{\"id\":6,\"name\":\"host-a\",\"type\":\"host\",\"ip\":\"192.0.2.10\"}");
        byName("host-web", "{\"id\":98,\"name\":\"host-web\",\"uid\":\"other\",\"type\":\"host\",\"ip\":\"203.0.113.9\"},"
                + "{\"id\":99,\"name\":\"host-web\",\"uid\":\"{U2}\",\"type\":\"host\",\"ip\":\"198.51.100.20\"}");
        server.put(API + "/devices/20/services/3", "{\"services\":{\"service\":{\"id\":3,\"name\":\"https\","
                + "\"type\":\"tcp_service\",\"protocol\":6,\"min\":443,\"max\":443}}}");
    }

    private static String search(String device, String uid) {
        return API + "/rule_search/" + device + "?search_text=uid%3A" + uid + "&start=0&count=5";
    }

    private void objects(String ids, String... items) {
        server.put(API + "/devices/20/network_objects/" + ids,
                "{\"network_objects\":{\"network_object\":[" + String.join(",", items) + "]}}");
    }

    private void byName(String name, String items) {
        server.put(API + "/devices/20/network_objects?name=" + name + "&start=0&count=50",
                "{\"network_objects\":{\"network_object\":[" + items + "]}}");
    }

    private TufinPathClient client() {
        String secret = UUID.randomUUID().toString();
        return new TufinPathClient((path, headers, timeout, maxBytes) -> {
            requests.add(path);
            most.accumulateAndGet(active.incrementAndGet(), Math::max);
            try {
                Thread.sleep(2);
                String body = server.get(path);
                if (body == null && path.startsWith(API + "/devices/20/network_objects/")) body = hosts(path);
                return new PinnedManagementGet.Reply(body == null ? 404 : 200,
                        (body == null ? "" : body).getBytes(StandardCharsets.UTF_8), false, null);
            } finally {
                active.decrementAndGet();
            }
        }, () -> new PanCredentialMaterial("synthetic-reader", secret.toCharArray()));
    }

    /** Hosts of the large group: ids from 1000 on. */
    private static String hosts(String path) {
        List<String> ids = List.of(path.substring(path.lastIndexOf('/') + 1).split(","));
        if (ids.stream().anyMatch(id -> Integer.parseInt(id) < 1000)) return null;
        return "{\"network_objects\":{\"network_object\":[" + ids.stream()
                .map(id -> "{\"id\":" + id + ",\"name\":\"host-" + id + "\",\"type\":\"host\",\"ip\":\"192.0.2.1\"}")
                .collect(Collectors.joining(",")) + "]}}";
    }

    private PairEvaluation evaluate(String pathAnswer) throws Exception {
        TufinPathClient client = client();
        PathAnswer answer = TufinPathResponseParser.parse(pathAnswer.getBytes(StandardCharsets.UTF_8));
        RuleDetails details = client.details(answer);
        return AccessPathEvaluator.evaluate(answer, SourceTypes.NONE, details, "tcp:443");
    }

    private PairEvaluation evaluate() throws Exception {
        return evaluate(PATH_ANSWER);
    }

    private static RuleDetails.Detail permit(PairEvaluation e) {
        return e.rules().get(0).detail();
    }

    @Test
    void theRuleIsFoundUpTheParentChainWithItsCurrentNumberAndMembers() throws Exception {
        PairEvaluation e = evaluate();
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        assertEquals("12", e.rules().get(0).ruleNumber());
        RuleDetails.Detail detail = permit(e);
        assertEquals("4711", detail.tufinRuleId());
        // The group holds itself again through the inner group: the cycle ends.
        assertEquals(List.of(new RuleDetails.Member("grp-synth", "host-a", "192.0.2.10", List.of("grp-synth", "grp-inner"))),
                detail.sources().members());
        assertEquals(1, detail.sources().total());
        // By name after the lookup by id left it out, matched by uid and not the other object of the same name.
        assertEquals(List.of(new RuleDetails.Member("", "host-web", "198.51.100.20", List.of())), detail.destinations().members());
        assertEquals("tcp 443", detail.services().members().get(0).value());
        assertTrue(requests.stream().noneMatch(r -> r.contains("/rules?")), "the rules?uid= filter answers empty: never used");
        assertTrue(requests.contains(search("10", "UID-7")) && requests.contains(search("20", "UID-7")));
        assertTrue(most.get() <= 3, "at most three requests at a time");
    }

    @Test
    void aProtocolWithoutPortsIsDefinedByItsNumberAndTcpWithoutAPortIsNot() throws Exception {
        server.put(API + "/devices/20/services/3", "{\"services\":{\"service\":{\"id\":3,\"name\":\"https\","
                + "\"type\":\"other_service\",\"protocol\":50}}}");
        assertEquals("ip 50", permit(evaluate()).services().members().get(0).value());
        server.put(API + "/devices/20/services/3", "{\"services\":{\"service\":{\"id\":3,\"name\":\"https\","
                + "\"type\":\"tcp_service\",\"protocol\":6}}}");
        assertEquals("", permit(evaluate()).services().members().get(0).value());
    }

    @Test
    void anUnreadableObjectBehindAPermitIsUnknownAndNeverOpen() throws Exception {
        byName("host-web", "");
        PairEvaluation e = evaluate();
        assertEquals(Verdict.UNKNOWN, e.verdict());
        assertEquals(PairEvaluation.UnknownReason.OBJECT_NOT_READ, e.routes().get(0).firewalls().get(0).unknownReason());
        assertEquals(RuleDetails.Unreadable.OBJECT_NOT_READ, permit(e).unreadable());
        assertEquals(null, permit(e).destinations().members().get(0).value());
    }

    @Test
    void aRuleThatIsNowhereOnTheChainIsUnknownAndNeverOpen() throws Exception {
        server.put(search("20", "UID-7"), "{\"rules\":{}}");
        PairEvaluation e = evaluate();
        assertEquals(Verdict.UNKNOWN, e.verdict());
        assertEquals(RuleDetails.Unreadable.RULE_NOT_READ, permit(e).unreadable());
        assertEquals("3", e.rules().get(0).ruleNumber(), "the path answer's number stays when the rule was not read");
    }

    @Test
    void aMissingNestedMemberOrDeviceListIsUnknownToo() throws Exception {
        server.remove(API + "/devices/20/network_objects/6");
        assertEquals(Verdict.UNKNOWN, evaluate().verdict());
        server.remove(API + "/devices");
        assertEquals(Verdict.UNKNOWN, evaluate().verdict());
    }

    @Test
    void severalObjectsOfOneNameWithoutAUidMatchAreNotGuessed() throws Exception {
        byName("host-web", "{\"id\":98,\"name\":\"host-web\",\"uid\":\"a\",\"type\":\"host\",\"ip\":\"203.0.113.9\"},"
                + "{\"id\":99,\"name\":\"host-web\",\"uid\":\"b\",\"type\":\"host\",\"ip\":\"198.51.100.20\"}");
        assertEquals(Verdict.UNKNOWN, evaluate().verdict());
    }

    @Test
    void anAccessRoleNestedInAGroupMakesItAUserRule() throws Exception {
        objects("6", "{\"id\":6,\"name\":\"synthetic-staff\",\"class_name\":\"access_role\"}");
        PairEvaluation e = evaluate();
        assertEquals(1, e.excludedUserRules());
        assertEquals(Verdict.BLOCKED, e.verdict());
        assertEquals(List.of("40"), e.rules().stream().map(r -> r.ruleNumber()).toList());
    }

    @Test
    void aRuleWithUsersIsNotEvenRead() throws Exception {
        PairEvaluation e = evaluate(PATH_ANSWER.replaceFirst("\"users\":\\[\"Any\"\\]", "\"users\":[\"GRP-SYNTH\"]"));
        assertEquals(1, e.excludedUserRules());
        assertTrue(requests.stream().noneMatch(r -> r.contains("uid%3AUID-7")));
    }

    @Test
    void atMostTwoThousandMembersAreKeptAndAllAreCounted() throws Exception {
        String members = IntStream.range(1000, 3500).mapToObj(i -> "{\"id\":" + i + ",\"name\":\"host-" + i + "\"}")
                .collect(Collectors.joining(","));
        objects("1,2", "{\"id\":1,\"name\":\"grp-synth\",\"type\":\"group\",\"member\":[" + members + "]}");
        PairEvaluation e = evaluate();
        assertEquals(Verdict.OPEN_ROUTE, e.verdict());
        RuleDetails.Detail detail = permit(e);
        assertEquals(2500, detail.sources().total());
        assertEquals(1, detail.services().total());
        assertEquals(1999, detail.sources().members().size(), "one of the 2000 is the service");
        assertEquals(1, detail.destinations().total());
        assertEquals(0, detail.destinations().members().size());
        assertTrue(most.get() <= 3);
    }

    @Test
    void whatWasReadIsNotAskedAgainForTheNextPair() throws Exception {
        TufinPathClient client = client();
        PathAnswer answer = TufinPathResponseParser.parse(PATH_ANSWER.getBytes(StandardCharsets.UTF_8));
        client.details(answer);
        int asked = requests.size();
        client.details(answer);
        assertEquals(asked, requests.size());
    }
}
