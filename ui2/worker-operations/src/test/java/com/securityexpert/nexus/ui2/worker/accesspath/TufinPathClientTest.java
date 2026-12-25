package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

class TufinPathClientTest {

    private static final String ANSWER = """
            {"path_calc_results":{"traffic_allowed":true,"device_info":{"name":"FW-TANGO-04","type":"mgmt","vendor":"Checkpoint",
              "incomingInterfaces":[{"name":"outside","ip":"192.0.2.1"}],
              "nextDevices":[{"name":"NET-SERVERS","routes":[{"outgoingInterfaceName":"inside"}]}],
              "bindings":{"name":"Network","rules":[{"ruleIdentifier":"7","ruleUid":"uid-7","name":"synthetic",
                "sources":["Any"],"sourceNegated":false,"destinations":"198.51.100.20","destNegated":true,
                "services":["Any"],"users":["Any"],"action":"Accept"}]}}}}
            """;

    private final List<String> requests = new ArrayList<>();

    private TufinPathClient client(PinnedManagementGet.Reply... replies) {
        Deque<PinnedManagementGet.Reply> queue = new ArrayDeque<>(Arrays.asList(replies));
        String secret = UUID.randomUUID().toString();
        return new TufinPathClient((path, headers, timeout, maxBytes) -> {
            requests.add(path);
            assertEquals("application/json", headers.get("Accept"));
            assertTrue(headers.get("Authorization").startsWith("Basic "));
            assertEquals(120, timeout.toSeconds());
            assertEquals(20 * 1024 * 1024, maxBytes);
            return queue.removeFirst();
        }, () -> new PanCredentialMaterial("synthetic-reader", secret.toCharArray()));
    }

    private static PinnedManagementGet.Reply ok(String body) {
        return new PinnedManagementGet.Reply(200, body.getBytes(StandardCharsets.UTF_8), false, null);
    }

    private static PinnedManagementGet.Reply status(int status) {
        return new PinnedManagementGet.Reply(status, new byte[0], false, null);
    }

    private static PinnedManagementGet.Reply failure(PinnedManagementGet.Failure failure) {
        return new PinnedManagementGet.Reply(0, new byte[0], false, failure);
    }

    private static AccessPathEngine.Failure fails(TufinPathClient client) {
        return assertThrows(AccessPathEngine.Failure.class, () -> client.path("192.0.2.10", "198.51.100.20", "any"));
    }

    @Test
    void sendsTheOneApprovedRequestAndReadsTheAnswer() throws Exception {
        PathAnswer answer = client(ok(ANSWER)).path("192.0.2.10", "198.51.100.20", "any");
        assertEquals(List.of("/securetrack/api/topology/path?src=192.0.2.10&dst=198.51.100.20&service=any&includeIncompletePaths=true"),
                requests);
        PathAnswer.Device device = answer.devices().get(0);
        assertEquals("FW-TANGO-04", device.name());
        assertEquals(List.of("inside"), device.next().get(0).outgoingInterfaces());
        PathAnswer.Rule rule = device.ruleLists().get(0).rules().get(0);
        assertEquals(List.of("198.51.100.20"), rule.destinations());
        assertTrue(rule.destinationNegated());
        assertFalse(rule.sourceNegated());
    }

    @Test
    void refusesAnythingThatIsNotAnAddressAndAService() {
        assertThrows(IllegalArgumentException.class, () -> client().path("192.0.2.10&x=1", "198.51.100.20", "any"));
        for (String service : List.of("tcp:0", "tcp:65536", "icmp:8", "tcp:22&x=1", "ssh", "")) {
            assertThrows(IllegalArgumentException.class, () -> client().path("192.0.2.10", "198.51.100.20", service), service);
        }
        assertTrue(requests.isEmpty());
    }

    @Test
    void onePortIsAskedAsProtocolAndPort() throws Exception {
        client(ok(ANSWER)).path("192.0.2.10", "198.51.100.20", "tcp:443");
        client(ok(ANSWER)).path("192.0.2.10", "198.51.100.20", "udp:53");
        assertEquals(List.of(
                "/securetrack/api/topology/path?src=192.0.2.10&dst=198.51.100.20&service=tcp:443&includeIncompletePaths=true",
                "/securetrack/api/topology/path?src=192.0.2.10&dst=198.51.100.20&service=udp:53&includeIncompletePaths=true"),
                requests);
    }

    @Test
    void onlyTheApprovedRequestsCanBeBuiltOrSent() {
        assertEquals("/securetrack/api/rule_search/20?search_text=uid%3AUID-7&start=0&count=5",
                TufinPathClient.ruleSearch("20", "UID-7"));
        assertEquals("/securetrack/api/devices/20/network_objects/1,2",
                TufinPathClient.objects("20", TufinPathClient.Kind.NETWORK_OBJECTS, List.of("1", "2")));
        assertEquals("/securetrack/api/devices/20/services?name=a%20b%2F..%3Fx%3D1&start=0&count=50",
                TufinPathClient.objectsByName("20", TufinPathClient.Kind.SERVICES, "a b/..?x=1"));
        assertEquals("/securetrack/api/devices/20/interfaces", TufinPathClient.interfaces("20"));
        assertThrows(IllegalArgumentException.class, () -> TufinPathClient.interfaces("20/.."));
        for (String built : List.of(TufinPathClient.DEVICES, TufinPathClient.interfaces("20"),
                TufinPathClient.ruleSearch("20", "a&b=c"),
                TufinPathClient.objectsByName("20", TufinPathClient.Kind.SERVICES, "x&y#z"))) {
            assertTrue(TufinPathClient.approved(built), built);
        }
        for (String refused : List.of("/securetrack/api/devices/20/rules?uid=UID-7", "/securetrack/api/devices/20",
                "/securetrack/api/devices/../users", "/securetrack/api/users", "/securetrack/api/devices?x=1",
                "https://other.example/securetrack/api/devices", "/securetrack/api/devices/20/network_objects/1/usage",
                "/securetrack/api/devices/20/interfaces?count=1", "/securetrack/api/devices/20/interfaces/1",
                "/securetrack/api/rule_search/20?search_text=text&start=0&count=5")) {
            assertFalse(TufinPathClient.approved(refused), refused);
            assertThrows(IllegalArgumentException.class, () -> client().read(refused), refused);
        }
        assertThrows(IllegalArgumentException.class, () -> TufinPathClient.ruleSearch("20/..", "UID-7"));
        assertThrows(IllegalArgumentException.class,
                () -> TufinPathClient.objects("20", TufinPathClient.Kind.SERVICES, List.of("1?x=2")));
        assertThrows(IllegalArgumentException.class, () -> TufinPathClient.objects("20", TufinPathClient.Kind.SERVICES,
                java.util.Collections.nCopies(41, "1")));
        assertTrue(requests.isEmpty());
        assertEquals(List.of("get"), java.util.Arrays.stream(TufinPathClient.Channel.class.getDeclaredMethods())
                .map(java.lang.reflect.Method::getName).toList());
    }

    @Test
    void afterARefusedLoginNothingMoreIsSent() {
        TufinPathClient client = client(status(401));
        fails(client);
        AccessPathEngine.Failure again = assertThrows(AccessPathEngine.Failure.class, () -> client.read(TufinPathClient.DEVICES));
        assertEquals("AUTH_REFUSED", again.code());
        assertTrue(again.stopsRun());
        assertEquals(1, requests.size());
    }

    @Test
    void anOversizedAnswerIsAFailedPairAndIsNotAskedAgain() {
        AccessPathEngine.Failure failure = fails(client(new PinnedManagementGet.Reply(200, new byte[0], true, null)));
        assertEquals("ANSWER_TOO_LARGE", failure.code());
        assertFalse(failure.stopsRun());
        assertEquals(1, requests.size());
    }

    @Test
    void aTimeoutIsAskedOnceMoreAndThenFails() {
        AccessPathEngine.Failure failure = fails(client(failure(PinnedManagementGet.Failure.TIMEOUT),
                failure(PinnedManagementGet.Failure.TIMEOUT)));
        assertEquals("TIMEOUT", failure.code());
        assertEquals(2, requests.size());
    }

    @Test
    void theRetryCanSucceed() throws Exception {
        assertEquals(1, client(status(500), ok(ANSWER)).path("192.0.2.10", "198.51.100.20", "any").devices().size());
        assertEquals(2, requests.size());
    }

    @Test
    void aCutAnswerIsNeverAPartialResult() {
        String cut = ANSWER.substring(0, ANSWER.length() / 2);
        assertEquals("ANSWER_UNREADABLE", fails(client(ok(cut), ok(cut))).code());
    }

    @Test
    void aRefusedCredentialOrAChangedCertificateStopsTheRunAtOnce() {
        AccessPathEngine.Failure auth = fails(client(status(401)));
        assertTrue(auth.stopsRun());
        assertEquals("AUTH_REFUSED", auth.code());
        AccessPathEngine.Failure pin = fails(client(failure(PinnedManagementGet.Failure.CERTIFICATE_CHANGED)));
        assertTrue(pin.stopsRun());
        assertEquals(2, requests.size());
    }
}
