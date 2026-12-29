package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.xpath.XPathFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.policy.PanPolicyGates;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;
import com.securityexpert.nexus.ui2.policy.*;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.*;

class PanoramaPolicyCollectorTest {
    @Test void signedHitGateReadsTheEnrolledMemberDirectlyAndPublishesCounts() throws Exception {
        GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        var replies = responses();
        replies.add(success("<key>synthetic-member-key</key>"));
        replies.add(success("<rule-hit-count><vsys><entry name='vsys1'><rule-base><entry name='security'><rules>"
                + "<entry name='Synthetic child pre'><hit-count>5</hit-count><last-hit-timestamp>100</last-hit-timestamp></entry>"
                + "</rules></entry></rule-base></entry></vsys></rule-hit-count>"));
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        when(repository.panFirewall("device-1")).thenReturn(Optional.of(new PolicyCollectionRepository.FirewallEndpoint("192.0.2.20", "synthetic-ref")));
        when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(true);
        var transport = mock(DeviceTransport.class);
        var index = new AtomicInteger();
        doAnswer(call -> {
            int i = index.getAndIncrement();
            var target = (ApiTarget) call.getArgument(0);
            assertEquals(i < 6 ? "192.0.2.10" : "192.0.2.20", target.baseUrl());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(replies.get(i).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var snapshots = new PanoramaPolicyCollector(transport, signed, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .collect(run, scope, () -> true);
        var counted = snapshots.stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream())
                .filter(r -> r.uuid().equals("uuid-03")).findFirst().orElseThrow();
        assertEquals(5L, counted.hitCounts().hits()); assertEquals("device", counted.hitCounts().source());
        assertEquals(8, index.get());
    }
    @Test void automaticFullRefreshesHitsDespiteRecentAttempt() throws Exception {
        GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        var replies = responses();
        replies.add(success("<key>synthetic-member-key</key>"));
        replies.add(success("<rule-hit-count><vsys><entry name='vsys1'><rule-base><entry name='security'><rules>"
                + "<entry name='Synthetic child pre'><hit-count>5</hit-count><last-hit-timestamp>100</last-hit-timestamp></entry>"
                + "</rules></entry></rule-base></entry></vsys></rule-hit-count>"));
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        when(repository.panFirewall("device-1")).thenReturn(Optional.of(new PolicyCollectionRepository.FirewallEndpoint("192.0.2.20", "synthetic-ref")));
        when(repository.beginDomain(anyString(), anyString(), eq(false))).thenReturn(true);
        var transport = mock(DeviceTransport.class);
        var index = new AtomicInteger();
        doAnswer(call -> {
            int i = index.getAndIncrement();
            var target = (ApiTarget) call.getArgument(0);
            assertEquals(i < 6 ? "192.0.2.10" : "192.0.2.20", target.baseUrl());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(replies.get(i).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var snapshots = new PanoramaPolicyCollector(transport, signed, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .collect(run, new PolicyCollectionRepository.Request("manager-1", "", true, PolicyCollectionRepository.Mode.FULL, "", 0), () -> true);
        var counted = snapshots.stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream())
                .filter(r -> r.uuid().equals("uuid-03")).findFirst().orElseThrow();
        assertEquals(5L, counted.hitCounts().hits()); assertEquals("device", counted.hitCounts().source());
        assertEquals(8, index.get());
        verify(repository).beginDomain(eq("device-1"), anyString(), eq(false));
    }
    @Test void automaticChangedOnlyReportsThrottledHitReads() throws Exception {
        GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        var replies = responses();
        replies.add(success("<key>synthetic-member-key</key>"));
        replies.add(success("<rule-hit-count><vsys><entry name='vsys1'><rule-base><entry name='security'><rules>"
                + "<entry name='Synthetic child pre'><hit-count>5</hit-count><last-hit-timestamp>100</last-hit-timestamp></entry>"
                + "</rules></entry></rule-base></entry></vsys></rule-hit-count>"));
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        when(repository.panFirewall("device-1")).thenReturn(Optional.of(new PolicyCollectionRepository.FirewallEndpoint("192.0.2.20", "synthetic-ref")));
        when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(false);
        var transport = mock(DeviceTransport.class);
        var index = new AtomicInteger();
        doAnswer(call -> {
            int i = index.getAndIncrement();
            var target = (ApiTarget) call.getArgument(0);
            assertEquals(i < 6 ? "192.0.2.10" : "192.0.2.20", target.baseUrl());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(replies.get(i).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var snapshots = new PanoramaPolicyCollector(transport, signed, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .collect(run, new PolicyCollectionRepository.Request("manager-1", "", true, PolicyCollectionRepository.Mode.CHANGED_ONLY, "", 0), () -> true);
        assertEquals(6, index.get());
        assertTrue(snapshots.stream().flatMap(s -> s.failures().stream()).anyMatch(f -> f.reason().equals("THROTTLED")));
        verify(repository).beginDomain(eq("device-1"), anyString(), eq(true));
    }
    // The fixture signs the hit-count read off (V155); most cases here pin it back to DRAFTED so they keep testing the
    // "no hit metrics" path, and the signed cases above map it to SIGNED_OFF explicitly.
    private final GateRegistryPort gates = fixtureGates();
    /** The fixture's gate rows with the hit-count read drafted and the optional predefined App-ID read left out. */
    static GateRegistryPort fixtureGates() {
        return key -> GateRegistryFixtureLoader.loadFromStream(PanoramaPolicyCollectorTest.class
            .getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(row -> row.key().equals(key))
            // The optional predefined App-ID read (V221) is left out here so these cases keep their exact call sequence;
            // PanoramaPolicyCollectorTest#predefinedApplications* cover it.
            .filter(row -> !row.gateId().equals("pan_policy_predefined_applications"))
            .map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.DRAFTED, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
    }
    private final DiscoveryRun run = new DiscoveryRun("run-1", "palo_alto", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final PolicyCollectionRepository.Request scope = new PolicyCollectionRepository.Request("manager-1", "", false);
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);

    @Test void requestBuildersPreserveExactApprovedShapesAndEscapeXPathLiteralsOnce() throws Exception {
        PanPolicyGates.requireAll(gates);
        for (int index = 0; index < 4; index++) {
            var spec = PanoramaPolicyCollector.request(index, "<DG>", "synthetic-key".toCharArray());
            var form = spec.formParams();
            String canonical = "type=" + spec.type() + (index < 2 ? "&action=" + form.get("action") + "&xpath=" + form.get("xpath") : "&cmd=" + form.get("cmd"));
            assertEquals(PanPolicyGates.COMMANDS.get(index), canonical);
            assertEquals(Set.of("X-PAN-KEY"), spec.headers().keySet());
            assertFalse(form.containsKey("target"));
        }
        String name = "Synthetic '&\"<group>";
        var document = PolicyXml.parse("<config><devices><entry name='localhost.localdomain'><device-group>"
                + "<entry name='Synthetic &apos;&amp;&quot;&lt;group&gt;'/></device-group></entry></devices></config>");
        String xpath = PanoramaPolicyCollector.request(1, name, new char[0]).formParams().get("xpath");
        assertEquals(name, XPathFactory.newInstance().newXPath().evaluate(xpath + "/@name", document));
        assertThrows(IllegalStateException.class, () -> PanoramaPolicyCollector.request(1, "", new char[0]));
        assertThrows(IllegalStateException.class, () -> PanPolicyGates.requireAll(key -> List.of()));
    }

    @Test void collectsSharedParentChildPrePostDynamicObjectsAndExactMembersSerially() throws Exception {
        List<XmlApiSpec> sent = new ArrayList<>();
        char[] password = "synthetic-password".toCharArray();
        var collector = collector(responses(), sent, password);
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        var snapshots = collector.collect(run, scope, () -> true);
        assertEquals(2, snapshots.size());
        var child = snapshots.stream().filter(s -> s.metadata().containerName().equals("Synthetic child")).findFirst().orElseThrow();
        assertEquals(List.of("uuid-01", "uuid-02", "uuid-03", "uuid-04", "uuid-05", "uuid-06"), child.sections().stream()
                .flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::uuid).toList());
        assertTrue(child.objects().values().stream().anyMatch(o -> o.status().equals("DYNAMIC")));
        assertTrue(child.objects().values().stream().anyMatch(o -> o.name().equals("Synthetic address") && o.status().equals("UNKNOWN") && o.values().isEmpty()));
        assertEquals("device-1", child.metadata().targets().get(0).deviceId());
        assertEquals("IN_SYNC", child.metadata().targets().get(0).syncStatus());
        assertEquals(6, sent.size());
        verify(repository, never()).panFirewall(anyString());
        assertTrue(snapshots.stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream()).allMatch(r -> r.hitCounts() == null));
        assertEquals("keygen", sent.get(0).type());
        assertEquals("<show><devicegroups/></show>", sent.get(1).formParams().get("cmd"));
        assertEquals("<show><dg-hierarchy></dg-hierarchy></show>", sent.get(2).formParams().get("cmd"));
        assertEquals("/config/shared", sent.get(3).formParams().get("xpath"));
        assertTrue(Arrays.equals(new char[password.length], password));
    }
    /**
     * The fetched XML carries every scope a device-group rule may use: /config/shared and each device group read parent
     * first, ancestors retained until their last descendant is mapped. A three-level lineage (DG-ROOT, DG-MID, DG-LEAF)
     * with a sibling (DG-SIBLING, read before DG-MID) resolves Shared and ancestor objects for DG-LEAF, never the
     * sibling's, and a name defined in two lineage scopes is UNKNOWN (the precedence setting is not collected).
     */
    @Test void leafRulesResolveSharedAndAncestorObjectsFromTheFetchedLineageOnly() throws Exception {
        String rule = "<pre-rulebase><security><rules><entry name='RULE-%s' uuid='uuid-%s'><from><member>ZONE-IN</member></from>"
            + "<to><member>ZONE-OUT</member></to><source>%s</source><destination><member>any</member></destination>"
            + "<service><member>any</member></service><application><member>any</member></application><action>allow</action>"
            + "</entry></rules></security></pre-rulebase>";
        java.util.function.BiFunction<String, String, String> address = (name, value) ->
            "<entry name='" + name + "'><ip-netmask>" + value + "</ip-netmask></entry>";
        List<String> replies = new ArrayList<>(List.of(success("<key>synthetic-key</key>"),
            success("<devicegroups><entry name='DG-ROOT'/><entry name='DG-SIBLING'/><entry name='DG-MID'/><entry name='DG-LEAF'/></devicegroups>"),
            success("<dg-hierarchy><dg name='DG-ROOT'><dg name='DG-SIBLING'/><dg name='DG-MID'><dg name='DG-LEAF'/></dg></dg></dg-hierarchy>"),
            success("<shared><address>" + address.apply("OBJ-SHARED-ONLY", "192.0.2.10/32") + "</address></shared>"),
            success("<entry name='DG-ROOT'><address>" + address.apply("OBJ-ROOT-ONLY", "198.51.100.1/32")
                + address.apply("OBJ-ROOT-AND-LEAF", "198.51.100.2/32") + "</address>"
                + String.format(rule, "ROOT", "ROOT", "<member>OBJ-ROOT-ONLY</member>") + "</entry>"),
            success("<entry name='DG-SIBLING'><address>" + address.apply("OBJ-SIBLING-ONLY", "203.0.113.1/32") + "</address></entry>"),
            success("<entry name='DG-MID'><address>" + address.apply("OBJ-MID-ONLY", "203.0.113.2/32") + "</address></entry>"),
            success("<entry name='DG-LEAF'><address>" + address.apply("OBJ-ROOT-AND-LEAF", "203.0.113.12/32") + "</address>"
                + String.format(rule, "LEAF", "LEAF", "<member>OBJ-SHARED-ONLY</member><member>OBJ-ROOT-ONLY</member><member>OBJ-MID-ONLY</member>"
                    + "<member>OBJ-ROOT-AND-LEAF</member><member>OBJ-SIBLING-ONLY</member><member>OBJ-NOWHERE</member>") + "</entry>")));
        List<XmlApiSpec> sent = new ArrayList<>();
        var snapshots = collector(replies, sent, new char[0]).collect(run, scope, () -> true);
        assertEquals(8, sent.size(), "no read beyond the approved shared and per-group reads");
        assertEquals(4, snapshots.size());
        var leaf = snapshots.stream().filter(s -> s.metadata().containerName().equals("DG-LEAF")).findFirst().orElseThrow();
        assertTrue(leaf.failures().isEmpty());
        // Inherited pre-rules: DG-ROOT's rule precedes DG-LEAF's.
        assertEquals(List.of("RULE-ROOT", "RULE-LEAF"), leaf.sections().stream().flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::name).toList());
        var source = leaf.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> r.name().equals("RULE-LEAF")).findFirst().orElseThrow().source();
        Map<String, PolicySnapshot.PolicyObject> byName = new LinkedHashMap<>();
        for (String id : source.refs()) byName.put(leaf.objects().get(id).name(), leaf.objects().get(id));
        assertEquals(List.of("ip-netmask: 192.0.2.10/32"), byName.get("OBJ-SHARED-ONLY").values());
        assertEquals(List.of("ip-netmask: 198.51.100.1/32"), byName.get("OBJ-ROOT-ONLY").values());
        assertEquals(List.of("ip-netmask: 203.0.113.2/32"), byName.get("OBJ-MID-ONLY").values());
        for (String name : List.of("OBJ-SHARED-ONLY", "OBJ-ROOT-ONLY", "OBJ-MID-ONLY")) assertEquals("RESOLVED", byName.get(name).status(), name);
        assertEquals("UNKNOWN", byName.get("OBJ-ROOT-AND-LEAF").status());
        for (String name : List.of("OBJ-SIBLING-ONLY", "OBJ-NOWHERE")) {
            assertEquals("UNRESOLVED", byName.get(name).status(), name); assertEquals("unresolved", byName.get(name).type(), name);
        }
    }
    @Test void failsClosedOnHierarchyMismatchDtdAndGroupLimit() throws Exception {
        var hierarchy = responses(); hierarchy.set(2, success("<dg-hierarchy><dg name='Synthetic child'/></dg-hierarchy>"));
        assertThrows(RuntimeException.class, () -> collector(hierarchy, new ArrayList<>(), new char[0]).collect(run, scope, () -> true));
        var excessive = responses();
        excessive.set(1, success("<devicegroups>" + "<entry name='Synthetic group'/>".repeat(PanoramaPolicyCollector.MAX_GROUPS + 1) + "</devicegroups>"));
        assertThrows(RuntimeException.class, () -> collector(excessive, new ArrayList<>(), new char[0]).collect(run, scope, () -> true));
        assertThrows(RuntimeException.class, () -> PolicyXml.parse("<!DOCTYPE x [<!ENTITY x SYSTEM 'file:///never-read'>]><config>&x;</config>"));
        assertThrows(RuntimeException.class, () -> collector(responses(), new ArrayList<>(), new char[0]).collect(run, scope, () -> false));
    }

    @Test void acceptsEmptyDeviceGroupShapesAndResultAttributes() throws Exception {
        for (String result : List.of("<result/>", "<result count='0'/>", "<result total-count='0'/>", "<result total-count='0' count='0'/>",
                "<result total-count='1' count='1'><entry name='Synthetic child'/></result>",
                "<result><entry name='Synthetic child' admin='synthetic-user' dirtyId='9'/></result>")) {
            var replies = responses();
            replies.set(5, "<response status='success'>" + result + "</response>");
            var snapshots = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true);
            assertEquals(2, snapshots.size());
            assertTrue(snapshots.stream().allMatch(snapshot -> snapshot.failures().isEmpty()));
            var child = snapshots.get(1);
            assertFalse(child.sections().stream().anyMatch(section -> section.source().equals("Synthetic child") && !section.rules().isEmpty()));
        }
    }

    @Test void partialCollectionRecordsAllFailedGroupsAndMaskedResponseShapes() throws Exception {
        for (String invalid : List.of("<response status='error' code='7'><msg>SyntheticPrivate42</msg></response>",
                "<response status='success' code='19'><result><SyntheticPrivate42>",
                success("<unexpected>SyntheticPrivate42</unexpected>"), success("<entry name='Wrong synthetic group'/>"),
                "<response status='success'><result total-count='1'/></response>")) {
            var replies = responses(); replies.set(5, invalid);
            var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
            List<PolicySnapshot> snapshots;
            try (var recording = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript);
                 var trace = new PolicyCollectionTrace("manager-1", (step, total) -> {})) {
                snapshots = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true);
            }
            assertEquals(1, snapshots.size());
            assertEquals(1, snapshots.get(0).failures().size());
            var failure = snapshots.get(0).failures().get(0);
            assertEquals(PolicySnapshot.ref("manager-1", "device-group", "Synthetic child"), failure.layerRef());
            assertTrue(failure.reason().startsWith("device group "));
            var output = new ByteArrayOutputStream(); transcript.writeTo(output);
            String text = output.toString(StandardCharsets.UTF_8);
            assertTrue(text.contains("PAN_POLICY_SHAPE bytes=" + invalid.getBytes(StandardCharsets.UTF_8).length));
            assertTrue(text.contains("httpStatus=200"));
            assertFalse(text.contains("SyntheticPrivate42"));
            assertFalse(text.contains("Wrong synthetic group"));
        }
    }

    @Test void missingAncestorIsNotPublishedAsCompleteAndAllFailedGroupsFailClosed() throws Exception {
        var replies = responses(); replies.set(4, success("<unexpected/>"));
        assertThrows(IllegalStateException.class, () -> collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true));
        replies.set(5, success("<unexpected/>"));
        assertThrows(IllegalStateException.class, () -> collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true));
        replies.set(2, success("<dg-hierarchy><dg name='Synthetic parent'/><dg name='Synthetic child'/></dg-hierarchy>"));
        replies.set(5, success("<entry name='Synthetic child'/>"));
        var snapshots = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true);
        assertEquals(1, snapshots.size());
        assertEquals("Synthetic child", snapshots.get(0).metadata().containerName());
        assertEquals(1, snapshots.get(0).failures().size());
    }

    @Test void responseShapeMasksUnicodeBoundsOutputAndAllowListsApiAttributes() {
        String diagnostic = PanoramaPolicyCollector.responseShape("<response status='error' code='7'>SyntheticPrivate42</response>", 75, 403);
        assertTrue(diagnostic.contains("httpStatus=403 status=error code=7"));
        assertTrue(diagnostic.contains("shape=<aaaaaaaa aaaaaa='aaaaa' aaaa='9'>aaaaaaaaaaaaaaaa99</aaaaaaaa>"));
        assertFalse(diagnostic.contains("SyntheticPrivate"));
        assertTrue(PanoramaPolicyCollector.responseShape("<response status='private' code='secret'>", 0, null)
                .contains("httpStatus=UNKNOWN status=UNKNOWN code=UNKNOWN"));
        assertTrue(PanoramaPolicyCollector.responseShape("é９".repeat(3000), 12000, 200).endsWith("a9".repeat(1024)));
    }

    @Test void publishesDeviceGroupRuleProgressThroughTheSharedTrace() throws Exception {
        var progress = new ArrayList<PolicyCollectionTrace.LayerProgress>();
        try (var trace = new PolicyCollectionTrace("manager-1", (step, total) -> {}, measurement -> {}, progress::add)) {
            collector(responses(), new ArrayList<>(), new char[0]).collect(run, scope, () -> true, snapshot -> {});
        }
        assertTrue(progress.size() >= 4);
        assertEquals(0, progress.get(progress.size() - 1).layer());
        assertEquals(0, progress.get(progress.size() - 1).layers());
        assertEquals(10, progress.get(progress.size() - 1).rules());
        assertEquals(2, progress.get(progress.size() - 1).packagesDone());
        assertEquals(2, progress.get(progress.size() - 1).packagesTotal());
    }

    @Test void cumulativeResponsesAbove64MbPublishBeforeReadingTheNextGroup() throws Exception {
        var replies = responses();
        List<PolicySnapshot> published = new ArrayList<>();
        var collector = paddedCollector(replies, 35L * 1024 * 1024, 35L * 1024 * 1024, published);
        assertTrue(collector.collect(run, scope, () -> true, published::add).isEmpty());
        assertEquals(2, published.size());
    }

    @Test void oversizedIndependentGroupIsSkippedWithMeasuredBytes() throws Exception {
        var replies = responses();
        replies.set(2, success("<dg-hierarchy><dg name='Synthetic parent'/><dg name='Synthetic child'/></dg-hierarchy>"));
        List<PolicySnapshot> published = new ArrayList<>();
        var collector = paddedCollector(replies, PanoramaPolicyCollector.MAX_RESPONSE_BYTES + 1024, 0, null);
        var failures = collector.collect(run, scope, () -> true, published::add);
        assertEquals(1, published.size());
        assertEquals("Synthetic child", published.get(0).metadata().containerName());
        assertEquals(1, failures.size());
        assertTrue(failures.get(0).reason().startsWith("bytes="));
        assertTrue(failures.get(0).reason().endsWith(": SIZE_LIMIT"));
        assertEquals(PolicySnapshot.ref("manager-1", "device-group", "Synthetic parent"), failures.get(0).layerRef());
    }

    @Test void perGroupRuleLimitSkipsOnlyTheOversizedIndependentGroup() throws Exception {
        var replies = responses();
        replies.set(2, success("<dg-hierarchy><dg name='Synthetic parent'/><dg name='Synthetic child'/></dg-hierarchy>"));
        replies.set(4, success("<entry name='Synthetic parent'><pre-rulebase><security><rules>"
                + "<entry name='Synthetic rule'><action>allow</action></entry>".repeat(50_001)
                + "</rules></security></pre-rulebase></entry>"));
        List<PolicySnapshot> published = new ArrayList<>();
        var failures = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true, published::add);
        assertEquals(1, published.size());
        assertEquals("Synthetic child", published.get(0).metadata().containerName());
        assertEquals(1, failures.size());
        assertTrue(failures.get(0).reason().endsWith(": SIZE_LIMIT"));
    }

    @Test void natAndDefaultRulesComeFromTheSameApprovedReadsWithNoExtraCommand() throws Exception {
        List<XmlApiSpec> sent = new ArrayList<>();
        var snapshots = collector(responses("panorama-nat.xml"), sent, new char[0]).collect(run, scope, () -> true);
        var child = snapshots.stream().filter(s -> s.metadata().containerName().equals("Synthetic child")).findFirst().orElseThrow();
        assertEquals(List.of("uuid-n1", "uuid-n3", "uuid-n4", "uuid-n5", "uuid-n2"), child.sections().stream()
                .filter(s -> List.of(PolicySnapshot.PAN_PRE_NAT, PolicySnapshot.PAN_POST_NAT).contains(s.name()))
                .flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::uuid).toList());
        assertTrue(child.sections().stream().anyMatch(s -> s.name().equals(PolicySnapshot.PAN_POST_DEFAULT)));
        assertTrue(child.objects().values().stream().anyMatch(o -> o.type().equals("external-list")));
        // Same four Panorama reads as before: keygen, device groups, hierarchy, shared, then one read per device group.
        assertEquals(List.of("keygen", "op", "op", "config"), sent.subList(0, 4).stream().map(XmlApiSpec::type).toList());
        assertEquals(6, sent.size());
    }
    @Test void natRuleCountHasItsOwnBoundAndDoesNotCountAgainstTheSecurityBound() throws Exception {
        var replies = responses("panorama-nat.xml");
        replies.set(2, success("<dg-hierarchy><dg name='Synthetic parent'/><dg name='Synthetic child'/></dg-hierarchy>"));
        replies.set(4, success("<entry name='Synthetic parent'><pre-rulebase><security><rules>"
                + "<entry name='Synthetic rule'><action>allow</action></entry>".repeat(49_990)
                + "</rules></security><nat><rules>"
                + "<entry name='Synthetic nat'><source><member>any</member></source></entry>".repeat(49_990)
                + "</rules></nat></pre-rulebase></entry>"));
        List<PolicySnapshot> published = new ArrayList<>();
        var failures = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true, published::add);
        assertEquals(2, published.size(), "99,980 stored rules fit because each kind is bounded separately");
        assertTrue(failures.isEmpty());
        replies.set(4, success("<entry name='Synthetic parent'><pre-rulebase><nat><rules>"
                + "<entry name='Synthetic nat'><source><member>any</member></source></entry>".repeat(50_001) + "</rules></nat></pre-rulebase></entry>"));
        published.clear();
        failures = collector(replies, new ArrayList<>(), new char[0]).collect(run, scope, () -> true, published::add);
        assertEquals(1, published.size());
        assertTrue(failures.get(0).reason().endsWith(": SIZE_LIMIT"));
    }
    @Test void deadlineStopsFurtherReadsAfterCompletedGroupPublication() throws Exception {
        var replies = responses();
        var transport = mock(DeviceTransport.class);
        var clock = new java.util.concurrent.atomic.AtomicLong();
        var next = new AtomicInteger();
        doAnswer(call -> {
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(
                    replies.get(next.getAndIncrement()).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var collector = new PanoramaPolicyCollector(transport, gates,
                ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository,
                java.time.Duration.ofHours(2), clock::get);
        List<PolicySnapshot> published = new ArrayList<>();
        var failure = assertThrows(IllegalStateException.class, () -> collector.collect(run, scope, () -> true, snapshot -> {
            published.add(snapshot);
            clock.set(java.time.Duration.ofHours(2).toNanos());
        }));
        assertTrue(failure.getMessage().endsWith(": JOB_DEADLINE"));
        assertEquals(1, published.size());
        assertEquals(5, next.get());
    }

    private PanoramaPolicyCollector paddedCollector(List<String> replies, long first, long second, List<PolicySnapshot> published) {
        var transport = mock(DeviceTransport.class);
        var next = new AtomicInteger();
        doAnswer(call -> {
            int index = next.getAndIncrement();
            if (index == 5 && published != null) assertEquals(1, published.size());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            String response = replies.get(index);
            int split = response.indexOf("<result>");
            long padding = index == 4 ? first : index == 5 ? second : 0;
            try (var input = new SequenceInputStream(Collections.enumeration(List.of(
                    new ByteArrayInputStream(response.substring(0, split).getBytes(StandardCharsets.UTF_8)),
                    comments(padding), new ByteArrayInputStream(response.substring(split).getBytes(StandardCharsets.UTF_8)))))) {
                return new XmlApiStreamOutcome.Completed<>(200, handler.handle(input));
            }
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        return new PanoramaPolicyCollector(transport, gates,
                ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository);
    }

    private static InputStream comments(long size) {
        byte[] chunk = ("<!--" + "x".repeat(1017) + "-->").getBytes(StandardCharsets.UTF_8);
        return new InputStream() {
            long remaining = (size + chunk.length - 1) / chunk.length * chunk.length;
            int offset;
            @Override public int read() {
                if (remaining == 0) return -1;
                remaining--; int value = chunk[offset++]; offset %= chunk.length; return value;
            }
            @Override public int read(byte[] bytes, int start, int length) {
                if (length == 0) return 0;
                if (remaining == 0) return -1;
                int count = (int) Math.min(Math.min(length, chunk.length - offset), remaining);
                System.arraycopy(chunk, offset, bytes, start, count);
                remaining -= count; offset = (offset + count) % chunk.length; return count;
            }
        };
    }

    @SuppressWarnings("unchecked")
    private PanoramaPolicyCollector collector(List<String> responses, List<XmlApiSpec> sent, char[] password) {
        var transport = mock(DeviceTransport.class);
        AtomicInteger index = new AtomicInteger();
        doAnswer(invocation -> {
            sent.add(invocation.getArgument(1));
            assertEquals(java.time.Duration.ofSeconds(60), invocation.getArgument(2));
            var handler = (XmlApiStreamHandler<Element>) invocation.getArgument(3);
            try (var input = new ByteArrayInputStream(responses.get(index.getAndIncrement()).getBytes(StandardCharsets.UTF_8))) {
                return new XmlApiStreamOutcome.Completed<>(200, handler.handle(input));
            }
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        return new PanoramaPolicyCollector(transport, gates, ref -> new PanCredentialMaterial("synthetic-user", password), repository);
    }
    /** The fixture's gate rows as they are, the predefined App-ID read signed off (V221). */
    private final GateRegistryPort allGates = key -> GateRegistryFixtureLoader.loadFromStream(getClass()
            .getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(row -> row.key().equals(key))
            .filter(row -> !row.gateId().equals("pan_policy_rule_hit_count")).toList();
    private PanoramaPolicyCollector catalogueCollector(String catalogue, List<XmlApiSpec> sent, List<java.time.Duration> timeouts) throws Exception {
        var transport = mock(DeviceTransport.class);
        List<String> replies = responses();
        AtomicInteger index = new AtomicInteger();
        doAnswer(invocation -> {
            XmlApiSpec spec = invocation.getArgument(1);
            sent.add(spec); timeouts.add(invocation.getArgument(2));
            boolean predefined = "/config/predefined/application".equals(spec.formParams().get("xpath"));
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Object>) invocation.getArgument(3);
            try (var input = new ByteArrayInputStream((predefined ? catalogue : replies.get(index.getAndIncrement())).getBytes(StandardCharsets.UTF_8))) {
                return new XmlApiStreamOutcome.Completed<>(200, handler.handle(input));
            }
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        return new PanoramaPolicyCollector(transport, allGates, ref -> new PanCredentialMaterial("synthetic-user", "synthetic-password".toCharArray()), repository);
    }
    /** PO approval 2026-11-14 (option A): one call, the exact literal, 120 s, after the shared read, same session key. */
    @Test void predefinedApplicationsAreReadOnceWithTheApprovedLiteral() throws Exception {
        List<XmlApiSpec> sent = new ArrayList<>(); List<java.time.Duration> timeouts = new ArrayList<>();
        var snapshots = catalogueCollector("<response status='success'><result><application><entry name='APP-ALPHA-01'><default><port>"
            + "<member>tcp/443</member></port></default></entry></application></result></response>", sent, timeouts).collect(run, scope, () -> true);
        assertEquals(2, snapshots.size());
        assertTrue(snapshots.stream().allMatch(s -> s.failures().isEmpty()));
        assertEquals(7, sent.size());
        var spec = sent.get(4);
        assertEquals(PanPolicyGates.PREDEFINED_APPLICATIONS, "type=" + spec.type() + "&action=" + spec.formParams().get("action") + "&xpath=" + spec.formParams().get("xpath"));
        assertEquals(Set.of("X-PAN-KEY"), spec.headers().keySet());
        assertEquals(java.time.Duration.ofSeconds(120), timeouts.get(4));
        assertEquals(1, sent.stream().filter(s -> "/config/predefined/application".equals(s.formParams().get("xpath"))).count());
    }
    @Test void anUnusableCatalogueNeverFailsTheCollection() throws Exception {
        for (String reply : List.of("<response status='error'><msg>synthetic</msg></response>", "not xml",
                "<response status='success'><result><application><entry name='bad name'/></application></result></response>")) {
            List<XmlApiSpec> sent = new ArrayList<>(); List<java.time.Duration> timeouts = new ArrayList<>();
            var snapshots = catalogueCollector(reply, sent, timeouts).collect(run, scope, () -> true);
            assertEquals(2, snapshots.size(), reply);
            assertTrue(snapshots.stream().allMatch(s -> s.failures().isEmpty()), reply);
            assertTrue(snapshots.stream().flatMap(s -> s.objects().values().stream()).noneMatch(o -> o.type().equals("application-defaults")), reply);
        }
    }
    private List<String> responses() throws Exception { return responses("panorama.xml"); }
    private List<String> responses(String fixtureName) throws Exception { return panoramaResponses(fixtureName); }
    static List<String> panoramaResponses(String fixtureName) throws Exception {
        String fixture;
        try (var input = PanoramaPolicyCollectorTest.class.getResourceAsStream("/fixtures/policy/" + fixtureName)) {
            fixture = new String(Objects.requireNonNull(input).readAllBytes(), StandardCharsets.UTF_8);
        }
        Element config = PolicyXml.parse(fixture).getDocumentElement();
        return new ArrayList<>(List.of(success("<key>synthetic-key</key>"),
                success("<devicegroups><entry name='Synthetic parent'/><entry name='Synthetic child'><devices>"
                    + "<entry name='synthetic-member-01'><vsys><entry name='vsys1'><shared-policy-status>In Sync</shared-policy-status>"
                    + "</entry></vsys></entry></devices></entry></devicegroups>"),
                success("<dg-hierarchy><dg name='Synthetic parent'><dg name='Synthetic child'/></dg></dg-hierarchy>"),
                success(xml(PolicyXml.selectRelative(config, "shared").get(0))),
                success(xml(PolicyXml.selectRelative(config, "devices/entry/device-group/entry").get(0))),
                success(xml(PolicyXml.selectRelative(config, "devices/entry/device-group/entry").get(1)))));
    }
    /** A collector over the fixture's own replies, in order; {@code sent} records every request. */
    @SuppressWarnings("unchecked")
    static PanoramaPolicyCollector fixtureCollector(List<String> responses, List<XmlApiSpec> sent, PolicyCollectionRepository repository) {
        var transport = mock(DeviceTransport.class);
        AtomicInteger index = new AtomicInteger();
        try {
            doAnswer(invocation -> {
                sent.add(invocation.getArgument(1));
                var handler = (XmlApiStreamHandler<Element>) invocation.getArgument(3);
                try (var input = new ByteArrayInputStream(responses.get(index.getAndIncrement()).getBytes(StandardCharsets.UTF_8))) {
                    return new XmlApiStreamOutcome.Completed<>(200, handler.handle(input));
                }
            }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        } catch (Exception impossible) { throw new IllegalStateException(impossible); }
        return new PanoramaPolicyCollector(transport, fixtureGates(), ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository);
    }
    static String success(String result) { return "<response status='success'><result>" + result + "</result></response>"; }
    static String xml(Element element) throws Exception {
        var transformer = TransformerFactory.newInstance().newTransformer();
        transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
        var output = new StringWriter(); transformer.transform(new DOMSource(element), new StreamResult(output)); return output.toString();
    }
    // ------------------------------------------------------------------------------------------------------------
    // Palo Alto policy object inventory (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.3, 3.4; PANINV-12): each scope is mapped and
    // stored once right after its read, device-group snapshots keep their rule closure, and no request is added.

    /** Records what each scope stored and answers with the link a real store would return. */
    private static final class RecordingInventory {
        final PanPolicyInventoryRepository store = mock(PanPolicyInventoryRepository.class);
        final Map<String, List<PanScopeItem>> items = new LinkedHashMap<>();
        final Map<String, PanScopeLink> links = new LinkedHashMap<>();
        RecordingInventory() {
            when(store.publish(anyString(), any(), anyString(), anyString(), anyList())).thenAnswer(call -> {
                PanPolicyInventoryRepository.Scope scope = call.getArgument(1);
                List<PanScopeItem> stored = call.getArgument(4);
                items.put(scope.ref(), stored);
                var link = new PanScopeLink(scope.depth(), scope.ref(), "generation-" + scope.depth() + "-" + scope.ref().substring(0, 8),
                    PanScopeInventory.hash(stored));
                links.put(scope.ref(), link);
                return link;
            });
            when(store.generationsPresent(anyList())).thenReturn(true);
        }
    }
    private static final class Published implements PanoramaPolicyCollector.LinkedPublish {
        final List<PolicySnapshot> snapshots = new ArrayList<>();
        final Map<String, List<PanScopeLink>> links = new LinkedHashMap<>();
        @Override public void accept(PolicySnapshot snapshot, List<PanScopeLink> chain) {
            snapshots.add(snapshot); links.put(snapshot.metadata().containerName(), chain);
        }
    }

    @Test void inventoryStoresEachScopeOnceKeepsTheRuleClosureAndSendsNoExtraRequest() throws Exception {
        // Control run without an inventory: the full snapshots, six requests.
        List<XmlApiSpec> controlSent = new ArrayList<>();
        var control = fixtureCollector(responses(), controlSent, repository).collect(run, scope, () -> true);
        assertEquals(6, controlSent.size());
        // Run with an inventory and a publisher that carries links.
        List<XmlApiSpec> sent = new ArrayList<>();
        var inventory = new RecordingInventory();
        var published = new Published();
        var failures = fixtureCollector(responses(), sent, repository).withInventory(inventory.store)
            .collect(run, scope, () -> true, published);
        assertEquals(List.of(), failures);
        // PANINV-12: the same four request kinds in the same order, and the gate rows the collector requires are the five of F1.
        assertEquals(controlSent.stream().map(s -> s.type() + "|" + s.formParams()).toList(), sent.stream().map(s -> s.type() + "|" + s.formParams()).toList());
        assertEquals(6, sent.size());
        assertEquals(4, PanPolicyGates.COMMANDS.size(), "the four approved reads of F1; the optional predefined-application read is not enabled here");
        // Shared once and each group once: three scopes, three stores, in read order.
        verify(inventory.store, times(3)).publish(eq("manager-1"), any(), anyString(), anyString(), anyList());
        assertEquals(3, inventory.items.size());
        var sharedRef = PanScopeInventory.sharedRef("manager-1");
        assertEquals(List.of(sharedRef, PolicySnapshot.ref("manager-1", "device-group", "Synthetic parent"), PolicySnapshot.ref("manager-1", "device-group", "Synthetic child")),
            new ArrayList<>(inventory.items.keySet()));
        assertEquals(List.of("Synthetic address", "Synthetic dynamic", "Synthetic group", "Synthetic nested", "Synthetic HTTPS", "Synthetic services",
            "Synthetic applications", "Synthetic tag").stream().sorted().toList(),
            inventory.items.get(sharedRef).stream().map(PanScopeItem::name).sorted().toList());
        // Each snapshot carries the links of its chain, Shared first, and only its rule closure.
        var parent = published.snapshots.stream().filter(s -> s.metadata().containerName().equals("Synthetic parent")).findFirst().orElseThrow();
        var child = published.snapshots.stream().filter(s -> s.metadata().containerName().equals("Synthetic child")).findFirst().orElseThrow();
        assertEquals(List.of(inventory.links.get(sharedRef), inventory.links.get(parent.metadata().containerId())), published.links.get("Synthetic parent"));
        assertEquals(List.of(inventory.links.get(sharedRef), inventory.links.get(parent.metadata().containerId()), inventory.links.get(child.metadata().containerId())),
            published.links.get("Synthetic child"));
        for (var snapshot : List.of(parent, child)) {
            var full = control.stream().filter(c -> c.metadata().id().equals(snapshot.metadata().id())).findFirst().orElseThrow();
            assertEquals(full.sections(), snapshot.sections(), "rule evaluation sees the same rules");
            assertTrue(snapshot.objects().size() < full.objects().size());
            snapshot.objects().forEach((id, object) -> assertEquals(full.objects().get(id), object));
            // R-S3: the chain's stored items plus the stored closure give back the full object map exactly.
            var chain = new ArrayList<List<PanScopeItem>>();
            for (var link : published.links.get(snapshot.metadata().containerName())) chain.add(inventory.items.get(link.scopeRef()));
            assertEquals(full.objects(), PanoramaPolicyMapper.reconstruct(snapshot.metadata().id(), chain, snapshot.objects()));
        }
    }

    @Test void withoutALinkedPublisherTheSnapshotKeepsItsFullObjectMapAndNothingIsStored() throws Exception {
        var inventory = new RecordingInventory();
        var published = new ArrayList<PolicySnapshot>();
        fixtureCollector(responses(), new ArrayList<>(), repository).withInventory(inventory.store).collect(run, scope, () -> true, published::add);
        var control = fixtureCollector(responses(), new ArrayList<>(), repository).collect(run, scope, () -> true);
        assertEquals(control.stream().map(PolicySnapshot::objects).toList(), published.stream().map(PolicySnapshot::objects).toList());
        verifyNoInteractions(inventory.store);
    }

    @Test void anInventoryWriteFailureNeverFailsTheCollectionAndPublishesTheFullSnapshotWithAnAdvisoryGap() throws Exception {
        var inventory = new RecordingInventory();
        doThrow(new PolicyDatabaseFailure("synthetic", "INVENTORY_UPSERT", 1)).when(inventory.store).publish(anyString(), any(), anyString(), anyString(), anyList());
        var published = new Published();
        var failures = fixtureCollector(responses(), new ArrayList<>(), repository).withInventory(inventory.store)
            .collect(run, scope, () -> true, published);
        assertEquals(3, failures.size());
        assertTrue(failures.stream().allMatch(f -> f.reason().equals("POLICY_DB_INVENTORY_WRITE_FAILED")));
        var control = fixtureCollector(responses(), new ArrayList<>(), repository).collect(run, scope, () -> true);
        assertEquals(control.stream().map(PolicySnapshot::objects).toList(), published.snapshots.stream().map(PolicySnapshot::objects).toList());
        assertTrue(published.links.values().stream().allMatch(List::isEmpty));
    }

    @Test void aGroupReadThatFailsRecordsTheAttemptAndKeepsEarlierEvidence() throws Exception {
        var inventory = new RecordingInventory();
        var replies = responses();
        replies.set(5, "<response status='error'><msg>synthetic refusal</msg></response>");
        var published = new Published();
        var failures = fixtureCollector(replies, new ArrayList<>(), repository).withInventory(inventory.store)
            .collect(run, scope, () -> true, published);
        assertEquals(1, failures.size());
        String childRef = PolicySnapshot.ref("manager-1", "device-group", "Synthetic child");
        verify(inventory.store).markFailed(eq("manager-1"), eq(childRef), anyString(), anyString());
        verify(inventory.store, never()).markFailed(eq("manager-1"), eq(PanScopeInventory.sharedRef("manager-1")), anyString(), anyString());
        assertEquals(1, published.snapshots.size());
    }

    @Test void activeTranscriptDoesNotRejectPanoramaAndRetainsOnlyDerivedMeasurements() throws Exception {
        var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
        var sent = new ArrayList<XmlApiSpec>();
        try (var recording = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript);
             var trace = new PolicyCollectionTrace("manager-1", (step, total) -> {})) {
            assertEquals(2, collector(responses(), sent, new char[0]).collect(run, scope, () -> true).size());
        }
        var bytes = new java.io.ByteArrayOutputStream(); transcript.writeTo(bytes);
        String text = bytes.toString(StandardCharsets.UTF_8);
        assertEquals(6, sent.size());
        assertTrue(text.contains("show devicegroups"));
        assertTrue(text.contains("bytes="));
        assertTrue(text.contains("durationMs="));
        assertFalse(text.contains("synthetic-key"));
        assertFalse(text.contains("Synthetic child"));
        assertFalse(text.contains("192.0.2.10"));
    }
    @Test void httpFailureNamesStepAndOpaqueTargetWithoutVendorErrorText() throws Exception {
        var transport = mock(DeviceTransport.class);
        var responses = responses();
        AtomicInteger index = new AtomicInteger();
        doAnswer(call -> {
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            int i = index.getAndIncrement();
            return i == 0 ? new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(responses.get(0).getBytes(StandardCharsets.UTF_8))))
                : new XmlApiStreamOutcome.Completed<Element>(403, null);
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        try (var trace = new PolicyCollectionTrace("manager-1", (step, total) -> {})) {
            var error = assertThrows(IllegalStateException.class, () -> new PanoramaPolicyCollector(transport, gates,
                ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository).collect(run, scope, () -> true));
            assertTrue(error.getMessage().contains("show devicegroups"));
            assertTrue(error.getMessage().contains("target=manager-1"));
            assertTrue(error.getMessage().endsWith("HTTP_403"));
        }
        verify(transport, times(2)).xmlApiCallStreaming(any(), any(), any(), any());
    }
    @Test void missingCredentialsFailAtNamedPreflightBeforeAnyApiContact() {
        var transport = mock(DeviceTransport.class);
        try (var trace = new PolicyCollectionTrace("manager-1", (step, total) -> {})) {
            var error = assertThrows(IllegalStateException.class, () -> new PanoramaPolicyCollector(transport, gates,
                ref -> { throw new IllegalStateException("private synthetic detail"); }, repository).collect(run, scope, () -> true));
            assertTrue(error.getMessage().contains("credential resolution target=manager-1"));
            assertTrue(error.getMessage().endsWith("CREDENTIAL_UNRESOLVABLE"));
            assertFalse(error.getMessage().contains("private synthetic detail"));
        }
        verifyNoInteractions(transport);
    }

    @Test void normalizedManagementUrlUsesExistingTransportUriResolution() throws Exception {
        var transport = mock(DeviceTransport.class);
        AtomicInteger index = new AtomicInteger(); var responses = responses();
        doAnswer(call -> {
            assertEquals("https://192.0.2.10:443", ((ApiTarget) call.getArgument(0)).baseUrl());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(responses.get(index.getAndIncrement()).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var normalized = new DiscoveryRun("run-1", "palo_alto", "https://192.0.2.10:443", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        assertEquals(2, new PanoramaPolicyCollector(transport, gates,
            ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository).collect(normalized, scope, () -> true).size());
    }

    @Test void optionsDefaultPreservesExistingAllDgAndHitCountBehaviour() throws Exception {
        GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        var replies = responses();
        replies.add(success("<key>synthetic-member-key</key>"));
        replies.add(success("<rule-hit-count><vsys><entry name='vsys1'><rule-base><entry name='security'><rules>"
                + "<entry name='Synthetic child pre'><hit-count>5</hit-count><last-hit-timestamp>100</last-hit-timestamp></entry>"
                + "</rules></entry></rule-base></entry></vsys></rule-hit-count>"));
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        when(repository.panFirewall("device-1")).thenReturn(Optional.of(new PolicyCollectionRepository.FirewallEndpoint("192.0.2.20", "synthetic-ref")));
        when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(true);
        var transport = mock(DeviceTransport.class);
        var index = new AtomicInteger();
        doAnswer(call -> {
            int i = index.getAndIncrement();
            var target = (ApiTarget) call.getArgument(0);
            assertEquals(i < 6 ? "192.0.2.10" : "192.0.2.20", target.baseUrl());
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(replies.get(i).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var snapshots = new PanoramaPolicyCollector(transport, signed, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .collect(run, scope, () -> true, PanoramaPolicyCollector.Options.DEFAULT);
        assertEquals(2, snapshots.size());
        var counted = snapshots.stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream())
                .filter(r -> r.uuid().equals("uuid-03")).findFirst().orElseThrow();
        assertEquals(5L, counted.hitCounts().hits());
        assertEquals("device", counted.hitCounts().source());
        assertEquals(8, index.get());
    }

    @Test void skipHitsProducesExpectedSnapshotWithZeroFirewallHitCountReads() throws Exception {
        GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                    r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                    r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        var replies = responses();
        when(repository.panTargets("run-1", "manager-1", "synthetic-member-01", "vsys1", "IN_SYNC"))
                .thenReturn(List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        when(repository.panFirewall("device-1")).thenReturn(Optional.of(new PolicyCollectionRepository.FirewallEndpoint("192.0.2.20", "synthetic-ref")));
        when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(true);
        var transport = mock(DeviceTransport.class);
        var index = new AtomicInteger();
        var targetsSeen = new ArrayList<String>();
        doAnswer(call -> {
            int i = index.getAndIncrement();
            var target = (ApiTarget) call.getArgument(0);
            targetsSeen.add(target.baseUrl());
            assertEquals("192.0.2.10", target.baseUrl(), "skipHits must contact Panorama only");
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(replies.get(i).getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var natSettings = new PolicyCompletenessSettings(Optional.empty(), Optional.empty(), Optional.of("device-1"));
        var openWindow = new com.securityexpert.nexus.ui2.platform.JobWindowPolicy(
                java.time.Clock.fixed(java.time.Instant.parse("2026-10-18T03:05:00Z"), java.time.ZoneOffset.UTC), 60);
        var snapshots = new PanoramaPolicyCollector(transport, signed, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .withCompleteness(natSettings, openWindow, null)
                .collect(run, scope, () -> true, new PanoramaPolicyCollector.Options(true, false));
        assertEquals(2, snapshots.size());
        assertTrue(snapshots.stream().allMatch(s -> s.failures().isEmpty()));
        var child = snapshots.stream().filter(s -> s.metadata().containerName().equals("Synthetic child")).findFirst().orElseThrow();
        assertEquals(List.of("uuid-01", "uuid-02", "uuid-03", "uuid-04", "uuid-05", "uuid-06"), child.sections().stream()
                .flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::uuid).toList());
        assertTrue(snapshots.stream().flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream()).allMatch(r -> r.hitCounts() == null));
        assertEquals(6, index.get());
        assertEquals(Set.of("192.0.2.10"), new HashSet<>(targetsSeen));
        verify(repository, never()).panFirewall(anyString());
        verify(repository, never()).beginDomain(anyString(), anyString(), anyBoolean());
    }

    @Test void ancestorOnlyDownloadsSharedAndAncestorChainAndSkipsUnrelatedSibling() throws Exception {
        String rule = "<pre-rulebase><security><rules><entry name='RULE-%s' uuid='uuid-%s'><from><member>ZONE-IN</member></from>"
            + "<to><member>ZONE-OUT</member></to><source>%s</source><destination><member>any</member></destination>"
            + "<service><member>any</member></service><application><member>any</member></application><action>allow</action>"
            + "</entry></rules></security></pre-rulebase>";
        java.util.function.BiFunction<String, String, String> address = (name, value) ->
            "<entry name='" + name + "'><ip-netmask>" + value + "</ip-netmask></entry>";
        Map<String, String> byXpath = Map.of(
            "/config/shared", success("<shared><address>" + address.apply("OBJ-SHARED", "192.0.2.10/32") + "</address></shared>"),
            "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='parent-dg']",
                success("<entry name='parent-dg'><address>" + address.apply("OBJ-PARENT", "198.51.100.1/32") + "</address>"
                    + String.format(rule, "PARENT", "parent", "<member>OBJ-PARENT</member>") + "</entry>"),
            "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='child-dg']",
                success("<entry name='child-dg'><address>" + address.apply("OBJ-CHILD", "198.51.100.2/32") + "</address>"
                    + String.format(rule, "CHILD", "child", "<member>OBJ-SHARED</member><member>OBJ-PARENT</member><member>OBJ-CHILD</member>") + "</entry>")
        );
        var transport = mock(DeviceTransport.class);
        List<XmlApiSpec> sent = new ArrayList<>();
        doAnswer(call -> {
            XmlApiSpec spec = call.getArgument(1);
            sent.add(spec);
            String reply;
            if ("keygen".equals(spec.type())) reply = success("<key>synthetic-key</key>");
            else if ("<show><devicegroups/></show>".equals(spec.formParams().get("cmd")))
                reply = success("<devicegroups><entry name='parent-dg'/><entry name='child-dg'/><entry name='other-dg'/></devicegroups>");
            else if ("<show><dg-hierarchy></dg-hierarchy></show>".equals(spec.formParams().get("cmd")))
                reply = success("<dg-hierarchy><dg name='parent-dg'><dg name='child-dg'/></dg><dg name='other-dg'/></dg-hierarchy>");
            else {
                String xpath = spec.formParams().get("xpath");
                assertFalse(xpath.contains("other-dg"), "other-dg must not be requested");
                reply = Objects.requireNonNull(byXpath.get(xpath), "unexpected xpath: " + xpath);
            }
            @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
            return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(reply.getBytes(StandardCharsets.UTF_8))));
        }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
        var targetScope = new PolicyCollectionRepository.Request("manager-1", PolicySnapshot.ref("manager-1", "device-group", "child-dg"), false);
        var snapshots = new PanoramaPolicyCollector(transport, gates, ref -> new PanCredentialMaterial("synthetic-user", new char[0]), repository)
                .collect(run, targetScope, () -> true, new PanoramaPolicyCollector.Options(true, true));
        assertEquals(1, snapshots.size());
        var child = snapshots.get(0);
        assertEquals("child-dg", child.metadata().containerName());
        assertTrue(child.failures().isEmpty());
        assertEquals(List.of("RULE-PARENT", "RULE-CHILD"), child.sections().stream().flatMap(s -> s.rules().stream()).map(PolicySnapshot.Rule::name).toList());
        List<String> configXpaths = sent.stream().filter(s -> "config".equals(s.type())).map(s -> s.formParams().get("xpath")).toList();
        assertEquals(List.of(
                "/config/shared",
                "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='parent-dg']",
                "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='child-dg']"),
                configXpaths);
        assertTrue(sent.stream().noneMatch(s -> s.formParams().getOrDefault("xpath", "").contains("other-dg")));
    }

    @Test void ancestorOnlyWithEmptyDomainRefKeepsFullHierarchyBehaviour() throws Exception {
        List<XmlApiSpec> sent = new ArrayList<>();
        var snapshots = collector(responses(), sent, new char[0])
                .collect(run, scope, () -> true, new PanoramaPolicyCollector.Options(false, true));
        assertEquals(2, snapshots.size());
        assertEquals(6, sent.size());
    }

    @Test void ancestorOnlyWithAbsentDomainRefFailsClosedBeforeConfigDownload() throws Exception {
        List<XmlApiSpec> sent = new ArrayList<>();
        List<PolicySnapshot> published = new ArrayList<>();
        var absentScope = new PolicyCollectionRepository.Request("manager-1", PolicySnapshot.ref("manager-1", "device-group", "missing-dg"), false);
        var error = assertThrows(IllegalStateException.class, () -> collector(responses(), sent, new char[0])
                .collect(run, absentScope, () -> true, published::add, new PolicyObservations(), new PanoramaPolicyCollector.Options(true, true)));
        assertTrue(error.getMessage().endsWith(": DEVICE_GROUP_NOT_FOUND"));
        assertTrue(published.isEmpty());
        assertEquals(3, sent.size(), "fails closed after dg-hierarchy without reading /config/shared or any DG");
        assertTrue(sent.stream().noneMatch(s -> "config".equals(s.type())));
    }

    // ------------------------------------------------------------------------------------------------------------
    // One sign-in per firewall and run: the key is shared by the virtual systems of that firewall and wiped at the end.

    private static final String PARENT = "Synthetic parent", CHILD = "Synthetic child";

    /** Answers each request by its kind; a member is "serial/vsys" and serial synthetic-member-0N is device-N. */
    private final class Fleet {
        final Map<String, List<String>> groups = new LinkedHashMap<>(Map.of(PARENT, List.of()));
        final List<String> signIns = new java.util.concurrent.CopyOnWriteArrayList<>(), hitReads = new java.util.concurrent.CopyOnWriteArrayList<>();
        final List<char[]> keys = new java.util.concurrent.CopyOnWriteArrayList<>();
        /** Every request in the order it was sent: "address kind". */
        final List<String> requests = new java.util.concurrent.CopyOnWriteArrayList<>();
        final Set<String> requestThreads = java.util.concurrent.ConcurrentHashMap.newKeySet();
        /** Firewall addresses whose sign-in fails. */
        final Set<String> unreachable = new HashSet<>();
        final AtomicInteger inFlight = new AtomicInteger(), mostInFlight = new AtomicInteger(), mostPerAddress = new AtomicInteger();
        final Map<String, AtomicInteger> perAddress = new java.util.concurrent.ConcurrentHashMap<>();
        /** When set, this many firewall sign-ins must be in flight together before any of them answers. */
        java.util.concurrent.CyclicBarrier signInsTogether;
        final Deque<String> refs = new ArrayDeque<>();
        /** Hit reads (by vsys) answered with a refused key, and whether the refusal is an HTTP status or a PAN code. */
        final Set<String> refused = new HashSet<>();
        int refusedStatus = 403;
        boolean failFirstSignIn;

        Fleet(List<String> parent, List<String> child) { groups.put(PARENT, parent); groups.put(CHILD, child); }

        PanoramaPolicyCollector collector() throws Exception {
            var config = responses();
            GateRegistryPort signed = key -> gates.findByCanonicalKey(key).stream().map(r -> r.gateId().equals("pan_policy_rule_hit_count")
                    ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                        r.actionClass(), SignOffState.SIGNED_OFF, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                        r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
            StringBuilder listed = new StringBuilder("<devicegroups>");
            for (String group : List.of(PARENT, CHILD)) {
                listed.append("<entry name='").append(group).append("'><devices>");
                Map<String, List<String>> bySerial = new LinkedHashMap<>();
                for (String member : groups.get(group))
                    bySerial.computeIfAbsent(member.split("/")[0], k -> new ArrayList<>()).add(member.split("/")[1]);
                bySerial.forEach((serial, contexts) -> {
                    listed.append("<entry name='").append(serial).append("'><vsys>");
                    contexts.forEach(c -> listed.append("<entry name='").append(c).append("'/>"));
                    listed.append("</vsys></entry>");
                });
                listed.append("</devices></entry>");
            }
            listed.append("</devicegroups>");
            reset(repository);
            when(repository.panTargets(anyString(), anyString(), anyString(), anyString(), anyString())).thenAnswer(call -> {
                String serial = call.getArgument(2), context = call.getArgument(3);
                return List.of(new PolicySnapshot.Target("device-" + serial.substring(serial.length() - 1), "FW-TANGO-04", context, "UNKNOWN"));
            });
            when(repository.panFirewall(anyString())).thenAnswer(call -> Optional.of(new PolicyCollectionRepository.FirewallEndpoint(
                    "192.0.2." + (20 + Integer.parseInt(((String) call.getArgument(0)).substring("device-".length()))),
                    refs.isEmpty() ? "synthetic-ref" : refs.poll())));
            when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(true);
            var transport = mock(DeviceTransport.class);
            var panoramaKey = new java.util.concurrent.atomic.AtomicBoolean();
            doAnswer(call -> {
                var target = (ApiTarget) call.getArgument(0);
                XmlApiSpec spec = call.getArgument(1);
                String cmd = spec.formParams().getOrDefault("cmd", ""), xpath = spec.formParams().get("xpath");
                int status = 200;
                String reply;
                boolean firewall = !"192.0.2.10".equals(target.baseUrl());
                requests.add(target.baseUrl() + " " + ("keygen".equals(spec.type()) ? "keygen" : cmd.startsWith("<show><rule-hit-count>") ? "hits" : "intent"));
                requestThreads.add(Thread.currentThread().getName());
                var here = perAddress.computeIfAbsent(target.baseUrl(), unused -> new AtomicInteger());
                mostPerAddress.accumulateAndGet(here.incrementAndGet(), Math::max);
                mostInFlight.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
                try {
                if (firewall && "keygen".equals(spec.type()) && signInsTogether != null)
                    signInsTogether.await(30, java.util.concurrent.TimeUnit.SECONDS);
                if ("keygen".equals(spec.type())) {
                    if (!panoramaKey.compareAndSet(false, true)) signIns.add(target.baseUrl());
                    reply = failFirstSignIn && signIns.size() == 1 || unreachable.contains(target.baseUrl())
                            ? "<response status='error' code='403'/>" : success("<key>synthetic-key</key>");
                } else if (cmd.startsWith("<show><rule-hit-count>")) {
                    var name = java.util.regex.Pattern.compile("<vsys-name><entry name='([^']+)'").matcher(cmd);
                    assertTrue(name.find());
                    String vsys = name.group(1);
                    hitReads.add(target.baseUrl() + " " + vsys);
                    if (refused.contains(vsys)) status = refusedStatus;
                    reply = refused.contains(vsys) ? "<response status='error' code='403'/>"
                            : success("<rule-hit-count><vsys><entry name='" + vsys + "'><rule-base><entry name='security'><rules>"
                                + "<entry name='Synthetic child pre'><hit-count>5</hit-count><last-hit-timestamp>100</last-hit-timestamp></entry>"
                                + "</rules></entry></rule-base></entry></vsys></rule-hit-count>");
                } else if (xpath != null) {
                    reply = "/config/shared".equals(xpath) ? config.get(3) : config.get(xpath.contains(PARENT) ? 4 : 5);
                } else reply = cmd.contains("devicegroups") ? success(listed.toString()) : config.get(2);
                @SuppressWarnings("unchecked") var handler = (XmlApiStreamHandler<Element>) call.getArgument(3);
                return new XmlApiStreamOutcome.Completed<>(status, handler.handle(new ByteArrayInputStream(reply.getBytes(StandardCharsets.UTF_8))));
                } finally {
                    inFlight.decrementAndGet();
                    here.decrementAndGet();
                }
            }).when(transport).xmlApiCallStreaming(any(), any(), any(), any());
            var collector = new PanoramaPolicyCollector(transport, signed,
                    ref -> new PanCredentialMaterial("synthetic-user", "synthetic-password".toCharArray()), repository);
            collector.firewallKeyIssued = keys::add;
            return collector;
        }

        void assertKeysWiped(int issued) {
            assertEquals(issued, keys.size());
            for (char[] key : keys) assertArrayEquals(new char[key.length], key);
        }
    }

    private static final String ONE = "synthetic-member-01/", TWO = "synthetic-member-02/";

    private static PolicySnapshot.HitCounts childPreHits(List<PolicySnapshot> snapshots) {
        return snapshots.stream().filter(s -> s.metadata().containerName().equals(CHILD))
                .flatMap(s -> s.sections().stream()).flatMap(s -> s.rules().stream())
                .filter(r -> r.uuid().equals("uuid-03")).findFirst().orElseThrow().hitCounts();
    }

    @Test void threeVirtualSystemsOfOneFirewallShareOneSignIn() throws Exception {
        var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", ONE + "vsys2", ONE + "vsys3"));
        var snapshots = fleet.collector().collect(run, scope, () -> true);
        assertEquals(List.of("192.0.2.21"), fleet.signIns);
        assertEquals(List.of("192.0.2.21 vsys1", "192.0.2.21 vsys2", "192.0.2.21 vsys3"), fleet.hitReads);
        assertEquals(15L, childPreHits(snapshots).hits());
        assertEquals(3, childPreHits(snapshots).firewalls().size());
        fleet.assertKeysWiped(1);
    }

    @Test void everyFirewallSignsInOnItsOwn() throws Exception {
        var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", TWO + "vsys1"));
        var snapshots = fleet.collector().collect(run, scope, () -> true);
        assertEquals(List.of("192.0.2.21", "192.0.2.22"), fleet.signIns.stream().sorted().toList());
        assertEquals(10L, childPreHits(snapshots).hits());
        fleet.assertKeysWiped(2);
    }

    @Test void deviceGroupsThatShareAFirewallShareItsSignIn() throws Exception {
        var fleet = new Fleet(List.of(ONE + "vsys1"), List.of(ONE + "vsys2"));
        fleet.collector().collect(run, scope, () -> true);
        assertEquals(List.of("192.0.2.21"), fleet.signIns);
        assertEquals(2, fleet.hitReads.size());
        fleet.assertKeysWiped(1);
    }

    @Test void aDifferentCredentialReferenceSignsInOnItsOwn() throws Exception {
        var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", ONE + "vsys2"));
        fleet.refs.addAll(List.of("synthetic-ref-a", "synthetic-ref-b"));
        fleet.collector().collect(run, scope, () -> true);
        assertEquals(2, fleet.signIns.size());
        fleet.assertKeysWiped(2);
    }

    @Test void aRefusedKeyIsDroppedWithoutARepeatAndTheNextVirtualSystemSignsInAnew() throws Exception {
        for (int status : new int[] {403, 200}) {
            var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", ONE + "vsys2", ONE + "vsys3"));
            fleet.refused.add("vsys2");
            fleet.refusedStatus = status;
            var snapshots = fleet.collector().collect(run, scope, () -> true);
            assertEquals(2, fleet.signIns.size(), "status " + status);
            assertEquals(3, fleet.hitReads.size(), "status " + status);
            assertNull(childPreHits(snapshots).hits());
            assertEquals(2, childPreHits(snapshots).firewalls().size());
            fleet.assertKeysWiped(2);
        }
    }

    @Test void aFailedSignInIsNotRememberedForTheNextVirtualSystem() throws Exception {
        var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", ONE + "vsys2", ONE + "vsys3"));
        fleet.failFirstSignIn = true;
        fleet.collector().collect(run, scope, () -> true);
        assertEquals(2, fleet.signIns.size());
        assertEquals(2, fleet.hitReads.size());
        fleet.assertKeysWiped(1);
    }

    @Test void firewallKeysAreWipedWhenTheRunFails() throws Exception {
        var fleet = new Fleet(List.of(ONE + "vsys1"), List.of(TWO + "vsys1"));
        var collector = fleet.collector();
        var published = new AtomicInteger();
        assertThrows(UnsupportedOperationException.class, () -> collector.collect(run, scope, () -> true, snapshot -> {
            if (published.incrementAndGet() == 2) throw new UnsupportedOperationException("synthetic publish failure");
        }));
        fleet.assertKeysWiped(2);
    }

    @Test void firewallKeysAreWipedWhenTheRunIsCancelled() throws Exception {
        var fleet = new Fleet(List.of(), List.of(ONE + "vsys1", ONE + "vsys2"));
        var collector = fleet.collector();
        try (var cancellation = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(() -> !fleet.hitReads.isEmpty())) {
            var error = assertThrows(IllegalStateException.class, () -> collector.collect(run, scope, () -> true));
            assertTrue(error.getMessage().endsWith("CANCELLED"), error.getMessage());
        }
        assertEquals(1, fleet.hitReads.size());
        fleet.assertKeysWiped(1);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Four firewalls at a time (PO 2026-12-29): the firewalls of a device group side by side, one request each.

    /** Eight firewalls with two virtual systems each, all in one device group. */
    private Fleet eightFirewalls() {
        List<String> members = new ArrayList<>();
        for (int firewall = 1; firewall <= 8; firewall++)
            for (int vsys = 1; vsys <= 2; vsys++) members.add("synthetic-member-0" + firewall + "/vsys" + vsys);
        return new Fleet(List.of(), members);
    }

    private record Run(List<String> snapshots, List<String> failures, List<String> transcript) {}

    /** One run with a throttled virtual system, a refused key and an unreachable firewall; times are blanked. */
    private Run mixedRun(Fleet fleet, int atOnce) throws Exception {
        var collector = fleet.collector().withHitFirewallsAtOnce(atOnce);
        fleet.unreachable.add("192.0.2.23");
        fleet.refused.add("vsys2");
        when(repository.beginDomain(anyString(), anyString(), anyBoolean())).thenAnswer(call -> !"device-5".equals(call.getArgument(0)));
        var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
        List<PolicySnapshot> snapshots;
        try (var recording = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript)) {
            snapshots = collector.collect(run, scope, () -> true);
        }
        var bytes = new ByteArrayOutputStream();
        transcript.writeTo(bytes);
        var json = new com.fasterxml.jackson.databind.ObjectMapper();
        List<String> lines = new ArrayList<>();
        long sequence = 0;
        for (String line : bytes.toString(StandardCharsets.UTF_8).split("\n")) {
            var entry = json.readTree(line);
            assertEquals(++sequence, entry.path("seq").asLong());
            lines.add(entry.path("kind").asText() + " " + entry.path("text").asText().replaceAll("durationMs=\\d+", "durationMs=N"));
        }
        List<String> published = new ArrayList<>();
        for (var snapshot : snapshots)
            published.add(json.writeValueAsString(snapshot).replaceAll("\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d+)?Z", "TIME"));
        List<String> failures = snapshots.get(0).failures().stream().map(f -> f.layerRef() + " " + f.reason()).toList();
        return new Run(published, failures, lines);
    }

    @Test void fourFirewallsAreAskedAtATimeAndNeverOneTwice() throws Exception {
        var fleet = eightFirewalls();
        var collector = fleet.collector();
        fleet.signInsTogether = new java.util.concurrent.CyclicBarrier(4);
        var snapshots = collector.collect(run, scope, () -> true);
        assertEquals(4, fleet.mostInFlight.get());
        assertEquals(1, fleet.mostPerAddress.get());
        assertEquals(8, fleet.signIns.size());
        assertEquals(16, fleet.hitReads.size());
        for (int firewall = 1; firewall <= 8; firewall++) {
            String address = "192.0.2." + (20 + firewall);
            assertEquals(List.of(address + " keygen", address + " hits", address + " hits"),
                    fleet.requests.stream().filter(r -> r.startsWith(address + " ")).toList());
            assertEquals(List.of(address + " vsys1", address + " vsys2"),
                    fleet.hitReads.stream().filter(r -> r.startsWith(address + " ")).toList());
        }
        assertEquals(80L, childPreHits(snapshots).hits());
        assertEquals(16, childPreHits(snapshots).firewalls().size());
        fleet.assertKeysWiped(8);
    }

    @Test void snapshotsFailuresAndNotesAreTheSameAsOneFirewallAtATime() throws Exception {
        Run oneByOne = mixedRun(eightFirewalls(), 1);
        var fleet = eightFirewalls();
        Run sideBySide = mixedRun(fleet, 4);
        assertTrue(fleet.requestThreads.size() > 1, "the firewalls were not read by reader threads");
        assertEquals(oneByOne.failures(), sideBySide.failures());
        assertEquals(2, oneByOne.failures().stream().filter(f -> f.endsWith("THROTTLED")).count());
        assertTrue(oneByOne.transcript().contains("note POLICY_HITS_UNAVAILABLE"));
        assertEquals(oneByOne.transcript(), sideBySide.transcript());
        assertEquals(oneByOne.snapshots(), sideBySide.snapshots());
        assertEquals(1, fleet.mostPerAddress.get());
    }

    @Test void aFailingFirewallDoesNotStopTheOthers() throws Exception {
        var fleet = eightFirewalls();
        var collector = fleet.collector();
        fleet.unreachable.add("192.0.2.21");
        var snapshots = collector.collect(run, scope, () -> true);
        assertEquals(14, fleet.hitReads.size());
        assertNull(childPreHits(snapshots).hits());
        assertEquals(14, childPreHits(snapshots).firewalls().size());
        fleet.assertKeysWiped(7);
    }

    @Test void aCancelOrALostLeaseStopsEveryReaderAndWipesTheKeys() throws Exception {
        for (String stop : List.of("CANCELLED", "LEASE_LOST")) {
            var fleet = eightFirewalls();
            var collector = fleet.collector();
            fleet.signInsTogether = new java.util.concurrent.CyclicBarrier(4);
            boolean cancel = stop.equals("CANCELLED");
            try (var cancellation = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(() -> cancel && !fleet.hitReads.isEmpty())) {
                var error = assertThrows(IllegalStateException.class,
                        () -> collector.collect(run, scope, () -> cancel || fleet.hitReads.isEmpty()));
                assertTrue(error.getMessage().endsWith(stop), error.getMessage());
            }
            assertEquals(0, fleet.inFlight.get(), "no request is left running");
            assertEquals(4, fleet.signIns.size(), stop);
            assertTrue(fleet.hitReads.size() >= 1 && fleet.hitReads.size() <= 4, stop + " " + fleet.hitReads);
            fleet.assertKeysWiped(4);
        }
    }

    @Test void theSettingOneKeepsTodaysRequestOrderOnTheJobThread() throws Exception {
        var fleet = eightFirewalls();
        fleet.collector().withHitFirewallsAtOnce(1).collect(run, scope, () -> true);
        List<String> expected = new ArrayList<>(List.of("192.0.2.10 keygen"));
        for (int read = 0; read < 5; read++) expected.add("192.0.2.10 intent");
        for (int firewall = 1; firewall <= 8; firewall++) {
            String address = "192.0.2." + (20 + firewall);
            expected.addAll(List.of(address + " keygen", address + " hits", address + " hits"));
        }
        assertEquals(expected, fleet.requests);
        assertEquals(Set.of(Thread.currentThread().getName()), fleet.requestThreads);
    }

    @Test void theSettingIsKeptBetweenOneAndFour() throws Exception {
        assertEquals(4, PanoramaPolicyCollector.hitFirewalls("9"));
        assertEquals(1, PanoramaPolicyCollector.hitFirewalls("0"));
        assertEquals(1, PanoramaPolicyCollector.hitFirewalls("-3"));
        assertEquals(2, PanoramaPolicyCollector.hitFirewalls(" 2 "));
        assertEquals(4, PanoramaPolicyCollector.hitFirewalls("many"));
        var nine = eightFirewalls();
        var collector = nine.collector().withHitFirewallsAtOnce(9);
        nine.signInsTogether = new java.util.concurrent.CyclicBarrier(4);
        collector.collect(run, scope, () -> true);
        assertEquals(4, nine.mostInFlight.get());
        var none = eightFirewalls();
        none.collector().withHitFirewallsAtOnce(0).collect(run, scope, () -> true);
        assertEquals(1, none.mostInFlight.get());
    }
}
