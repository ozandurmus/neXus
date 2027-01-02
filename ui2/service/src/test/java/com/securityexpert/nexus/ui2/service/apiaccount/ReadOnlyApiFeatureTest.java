package com.securityexpert.nexus.ui2.service.apiaccount;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiCaller;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes.Feature;

/** What an account may read (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md, Amendment A-2026-12-30). Synthetic values only. */
class ReadOnlyApiFeatureTest {

    private final ReadOnlyApiPort port = new ReadOnlyApiPort();

    private MockHttpServletResponse send(String method, String target) throws Exception {
        port.clock.plus(Duration.ofMinutes(1));
        return port.send(port.request(method, target));
    }

    private static String everything(MockHttpServletResponse answer) throws Exception {
        StringBuilder all = new StringBuilder().append(answer.getStatus()).append(answer.getContentAsString());
        for (String name : new TreeSet<>(answer.getHeaderNames())) all.append(name).append(answer.getHeaders(name));
        return all.toString();
    }

    /** The routes of the feature are served, every other listed route is answered like a route that is not on the list. */
    private void opensOnly(Set<Feature> features) throws Exception {
        for (String method : List.of("GET", "HEAD")) {
            String unknown = everything(send(method, "/unknown"));
            assertEquals("ROUTE_NOT_ALLOWED", port.last().result());
            for (var route : ReadOnlyApiRoutes.all()) {
                port.served.clear();
                String target = route.path().replace("*", "id-1");
                var answer = send(method, target);
                String what = method + " " + route.path() + " with " + features;
                if (features.stream().anyMatch(route::openedBy)) {
                    assertEquals(200, answer.getStatus(), what);
                    assertEquals(List.of(target), port.served, what);
                } else {
                    assertEquals(unknown, everything(answer), what);
                    assertEquals(List.of(), port.served, what);
                    assertEquals(List.of("FEATURE_NOT_ALLOWED", 403, route.path(), "account-1"), List.of(port.last().result(),
                            port.last().status(), port.last().route(), port.last().accountId()), what);
                }
            }
        }
    }

    @Test
    void eachFeatureOpensItsOwnRoutesAndNoOther() throws Exception {
        for (Feature feature : Feature.values()) {
            port.allow(List.of(feature.name()));
            opensOnly(Set.of(feature));
        }
    }

    /** A device of a kind the account may not read gets the answer of an unknown device; only the row says why. */
    @Test
    void aDeviceOfAnotherKindIsAnsweredLikeAnUnknownDevice() throws Exception {
        port.allow(List.of("FIREWALLS"));
        port.service = (request, response) -> {
            if (request.getServletPath().endsWith("/other")) {
                assertEquals(false, ReadOnlyApiCaller.readableKinds(request).test("cisco_nxos"));
            }
            ReadOnlyApiPort.json(response, 404, "{\"error\":\"NOT_FOUND\"}");
        };
        var unknown = everything(send("GET", "/devices/none"));
        assertEquals("NOT_FOUND", port.last().result());
        assertEquals(unknown, everything(send("GET", "/devices/other")));
        assertEquals(List.of("FEATURE_NOT_ALLOWED", 404, "/devices/*", "account-1"), List.of(port.last().result(),
                port.last().status(), port.last().route(), port.last().accountId()));
    }

    /** One rule for the two kinds, the one of the device lists; a request of a person is never narrowed. */
    @Test
    void theKindOfADeviceIsTheOneOfTheLists() {
        var firewalls = new ReadOnlyApiCaller("account-1", "key", true, Set.of(Feature.FIREWALLS));
        var others = new ReadOnlyApiCaller("account-1", "key", true, Set.of(Feature.OTHER_DEVICES));
        for (String vendor : GenericDevices.VENDORS) {
            assertEquals(List.of(false, true), List.of(firewalls.mayReadKind(vendor), others.mayReadKind(vendor)), vendor);
        }
        for (String vendor : List.of("check_point", "palo_alto", "fortinet", "cisco_asa", "radware", "infoblox")) {
            assertEquals(List.of(true, false), List.of(firewalls.mayReadKind(vendor), others.mayReadKind(vendor)), vendor);
        }
        var person = new org.springframework.mock.web.MockHttpServletRequest();
        assertEquals(true, ReadOnlyApiCaller.readableKinds(person).test("cisco_nxos"));
        assertEquals(null, person.getAttribute(ReadOnlyApiCaller.HIDDEN_DEVICE_ATTRIBUTE));
    }

    @Test
    void nothingChosenOpensNothing() throws Exception {
        port.allow(List.of());
        opensOnly(Set.of());
        verify(port.repository, never()).firstUse(any(), any(), any());
    }

    @Test
    void aStoredWordThatIsNotKnownOpensNothing() throws Exception {
        for (String word : List.of("", "ipam", "IPAM ", "ALL", "*", "IPAM,POLICY")) {
            port.allow(List.of(word));
            assertEquals(403, send("GET", "/api/v2/ipam/networks").getStatus(), word);
            assertEquals("FEATURE_NOT_ALLOWED", port.last().result(), word);
        }
        assertEquals(Set.of(), Feature.stored(null));
        assertEquals(Set.of(Feature.POLICY), Feature.stored(List.of("NOT_A_FEATURE", "POLICY")), "the known word beside it stays");
    }

    @Test
    void aChangeCountsFromTheNextRequest() throws Exception {
        port.allow(List.of("IPAM"));
        assertEquals(403, send("GET", "/devices").getStatus());
        port.allow(List.of("IPAM", "FIREWALLS"));
        assertEquals(200, send("GET", "/devices").getStatus());
        port.allow(List.of("IPAM"));
        assertEquals(403, send("GET", "/devices").getStatus());
        assertEquals(200, send("GET", "/api/v2/ipam/networks").getStatus());
    }

    /** The feature is judged before the query, so a refused route does not say which parameters it knows. */
    @Test
    void aRefusedFeatureIsRefusedBeforeTheQueryIsRead() throws Exception {
        port.allow(List.of());
        assertEquals("{\"error\":\"API_ROUTE_NOT_ALLOWED\"}", send("GET", "/devices?x=1").getContentAsString());
        assertEquals("FEATURE_NOT_ALLOWED", port.last().result());
        assertEquals("{}", port.last().parametersJson());
    }
}
