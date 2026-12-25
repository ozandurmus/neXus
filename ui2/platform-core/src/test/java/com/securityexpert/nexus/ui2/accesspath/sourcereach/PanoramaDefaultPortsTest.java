package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.rulequery.ApplicationDefaultPorts;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PanoramaDefaultPorts.Entry;

class PanoramaDefaultPortsTest {

    private static final String OLD = "2026-12-20T08:00:00Z";
    private static final String NEW = "2026-12-24T08:00:00Z";

    private static Entry defaults(String source, String at, String name, String... values) {
        return new Entry(source, at, name, "application-defaults", List.of(values));
    }

    private static ApplicationDefaultPorts of(Entry... entries) {
        return PanoramaDefaultPorts.of(List.of(entries));
    }

    @Test
    void sourcesThatAgreeGiveThePortsAndTheOldestOfTheReads() {
        var known = of(defaults("source-a", NEW, "app-web", "default/port: tcp/80,443"),
                defaults("source-b", OLD, "app-web", "default/port: tcp/443", "default/port: tcp/80")).of("app-web")
                .orElseThrow();

        assertEquals(PortSet.tcp(80, 80).union(PortSet.tcp(443, 443)), known.ports());
        assertEquals(OLD, known.readAt());
    }

    @Test
    void sourcesThatNameDifferentPortsSayNothing() {
        assertTrue(of(defaults("source-a", NEW, "app-web", "default/port: tcp/443"),
                defaults("source-b", NEW, "app-web", "default/port: tcp/8443")).of("app-web").isEmpty());
        // Also when one source's ports cannot be read.
        assertTrue(of(defaults("source-a", NEW, "app-web", "default/port: tcp/443"),
                defaults("source-b", NEW, "app-web", "default/port: UNPARSED")).of("app-web").isEmpty());
    }

    @Test
    void ofOneSourceTheNewestReadCountsAndOneReadThatNamesTwoPortListsSaysNothing() {
        Entry older = defaults("source-a", OLD, "app-web", "default/port: tcp/80");
        Entry newer = defaults("source-a", NEW, "app-web", "default/port: tcp/443");

        assertEquals(PortSet.tcp(443, 443), of(older, newer).of("app-web").orElseThrow().ports());
        assertEquals(NEW, of(newer, older).of("app-web").orElseThrow().readAt());
        assertTrue(of(newer, defaults("source-a", NEW, "app-web", "default/port: tcp/8443")).of("app-web").isEmpty());
    }

    @Test
    void aPolicysOwnApplicationGroupOrFilterOfThatNameIsNotTheVendorsApplication() {
        for (String type : List.of("application", "application-group", "application-filter")) {
            var ports = of(defaults("source-a", NEW, "app-web", "default/port: tcp/443"),
                    new Entry("source-b", NEW, "app-web", type, List.of("default/port: tcp/443")));

            assertTrue(ports.of("app-web").isEmpty(), type);
        }
    }

    @Test
    void namesAreExactAndAnIncompletePortListIsUnknown() {
        var ports = of(defaults("source-a", NEW, "app-web", "default/port: tcp/443"),
                defaults("source-a", NEW, "app-icmp", "default/port: tcp/443", "default/ident-by-icmp-type: UNPARSED"),
                defaults("source-a", NEW, "app-none"));

        assertTrue(ports.of("App-Web").isEmpty());
        assertTrue(ports.of("app-other").isEmpty());
        assertTrue(ports.of("app-icmp").isEmpty());
        assertTrue(ports.of("app-none").isEmpty());
    }
}
