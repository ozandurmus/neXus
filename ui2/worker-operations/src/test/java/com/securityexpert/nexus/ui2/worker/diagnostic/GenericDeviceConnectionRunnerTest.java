package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

/** The worker's pass over the due devices, and the two-failures rule. */
class GenericDeviceConnectionRunnerTest {

    private static final class Store implements GenericDeviceConnectionRepository {
        final Deque<Due> due = new ArrayDeque<>();
        final Map<String, Connection> states = new LinkedHashMap<>();

        @Override public Optional<Due> nextDue() {
            return Optional.ofNullable(due.poll());
        }

        @Override public void record(String deviceId, Result result, Instant checkedAt) {
            states.put(deviceId, GenericDeviceConnectionRepository.next(
                    Optional.ofNullable(states.get(deviceId)), deviceId, result, checkedAt));
        }

        @Override public Map<String, Connection> connections() {
            return states;
        }

        @Override public Set<String> pendingRequests() {
            return Set.of();
        }

        @Override public boolean requestCheck(String deviceId, String actorFingerprint, String actionId) {
            return true;
        }
    }

    private static final GenericDeviceConnectionRunner.Pins NO_PINS = new GenericDeviceConnectionRunner.Pins() {
        @Override public Optional<String> pinned(String address, int port) {
            return Optional.empty();
        }

        @Override public void changed(String address, int port, HttpsCertificateTrustRepository.Certificate certificate) {
            throw new AssertionError("nothing to record");
        }
    };

    private static GenericDeviceConnectionRepository.Due due(String id, String vendor, String address) {
        return new GenericDeviceConnectionRepository.Due(id, vendor, address, "ssh_exec", Instant.parse("2026-12-24T06:00:00Z"));
    }

    @Test
    void anF5IsAskedOnItsSshPortWhateverPortItsHttpsEndpointHas() {
        List<String> dialled = new ArrayList<>();
        Store store = new Store();
        store.due.add(due("f5-1", "f5_bigip", "192.0.2.10:443"));
        store.due.add(due("f5-2", "f5_bigip", "192.0.2.11"));
        new GenericDeviceConnectionRunner(store, new GenericDeviceProbe((host, port, timeout) -> {
            dialled.add(host + " " + port);
            throw new ConnectException("refused");
        }, Duration.ofSeconds(1)), NO_PINS).tick();
        assertEquals(List.of("192.0.2.10 22", "192.0.2.11 22"), dialled);
    }

    @Test
    void theSwitchIsAskedOnItsSshPortOneDeviceAtATimeAndTheDefaultHttpsPortIsUsedOtherwise() {
        List<String> dialled = new ArrayList<>();
        int[] open = new int[1];
        GenericDeviceProbe.Dialer dialer = (host, port, timeout) -> {
            assertEquals(0, open[0], "one device at a time");
            dialled.add(host + " " + port);
            if (port != 22 && port != 2222) throw new ConnectException("refused");
            open[0]++;
            return new Socket() {
                @Override public InputStream getInputStream() {
                    return new ByteArrayInputStream("SSH-2.0-synthetic\r\n".getBytes(StandardCharsets.ISO_8859_1));
                }

                @Override public void setSoTimeout(int millis) {
                }

                @Override public void close() {
                    open[0]--;
                }
            };
        };
        Store store = new Store();
        store.due.add(due("d1", "cisco_nxos", "192.0.2.1"));
        store.due.add(due("d2", "cisco_nxos", "192.0.2.2:2222"));
        store.due.add(due("d3", "cisco_apic", "192.0.2.3"));
        store.due.add(due("d4", "f5_bigip", "192.0.2.4:8443"));
        store.due.add(due("d5", "citrix_adc", "192.0.2.5:not-a-port"));
        store.due.add(due("d6", "cisco_iosxr", "192.0.2.6"));
        store.due.add(due("d7", "cisco_ios", "192.0.2.7"));
        new GenericDeviceConnectionRunner(store, new GenericDeviceProbe(dialer, Duration.ofSeconds(10)), NO_PINS).tick();

        assertEquals(List.of("192.0.2.1 22", "192.0.2.2 2222", "192.0.2.3 443", "192.0.2.4 22", "192.0.2.6 22",
                "192.0.2.7 22"), dialled);
        assertEquals(GenericDeviceConnectionRepository.Result.REACHABLE, store.states.get("d1").lastResult());
        assertEquals(GenericDeviceConnectionRepository.Result.NO_ROUTE_OR_REFUSED, store.states.get("d3").lastResult());
        assertEquals(GenericDeviceConnectionRepository.Result.NO_ROUTE_OR_REFUSED, store.states.get("d5").lastResult());
        assertTrue(store.due.isEmpty());
    }

    @Test
    void twoFailuresInARowAreNotReachableOneIsNotAndOneGoodCheckRecovers() {
        var at = Instant.parse("2026-12-24T06:00:00Z");
        var bad = GenericDeviceConnectionRepository.Result.TIMEOUT;
        var good = GenericDeviceConnectionRepository.Result.REACHABLE;
        var first = GenericDeviceConnectionRepository.next(Optional.empty(), "d1", bad, at);
        assertEquals(GenericDeviceConnectionRepository.State.UNKNOWN, first.state(), "one failure says nothing yet");
        var up = GenericDeviceConnectionRepository.next(Optional.of(first), "d1", good, at.plusSeconds(3600));
        assertEquals(GenericDeviceConnectionRepository.State.REACHABLE, up.state());
        var once = GenericDeviceConnectionRepository.next(Optional.of(up), "d1", bad, at.plusSeconds(7200));
        assertEquals(GenericDeviceConnectionRepository.State.REACHABLE, once.state());
        assertEquals(up.stateChangedAt(), once.stateChangedAt());
        var twice = GenericDeviceConnectionRepository.next(Optional.of(once), "d1", bad, at.plusSeconds(10800));
        assertEquals(GenericDeviceConnectionRepository.State.NOT_REACHABLE, twice.state());
        assertEquals(at.plusSeconds(10800), twice.stateChangedAt());
        var still = GenericDeviceConnectionRepository.next(Optional.of(twice), "d1", bad, at.plusSeconds(14400));
        assertEquals(twice.stateChangedAt(), still.stateChangedAt(), "no second change while down");
        var back = GenericDeviceConnectionRepository.next(Optional.of(still), "d1", good, at.plusSeconds(18000));
        assertEquals(GenericDeviceConnectionRepository.State.REACHABLE, back.state());
        assertEquals(0, back.consecutiveFailures());
    }
}
