package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Cell;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Matrix;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Zone;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunServiceTest.DirectExecutor;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunServiceTest.FakeRuns;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * Zone matrix delivery step AFD-4 (docs/design/ZONE_MATRIX_CONTRACT.md Amendment 2026-11-30, A.4 section 8.2, A.5 step 4,
 * A.6 row AF-18): the masked view of a Cisco ASA and of a FortiGate policy shows no interface, {@code nameif}, VDOM,
 * zone, ACL, object or policy name of the device, and no log line of an evaluation or a run carries one.
 *
 * <p>The configuration text is synthetic and every identity name carries a planted marker, so a name that reaches a
 * masked payload or a log line is found by a plain search. Documentation ranges only.</p>
 */
class ZoneMatrixAsaFgtMaskingTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant T0 = Instant.parse("2026-11-30T08:00:00Z");

    private static final String Z_USER = UUID.nameUUIDFromBytes("user".getBytes(StandardCharsets.UTF_8)).toString();
    private static final String Z_DB = UUID.nameUUIDFromBytes("db".getBytes(StandardCharsets.UTF_8)).toString();

    /** Every identity name of the two fixtures below; none may appear in a masked payload or in a log line. */
    private static final List<String> PLANTED = List.of(
            "ACL-PLANTED-01", "ACL-PLANTED-02", "ACL-PLANTED-03", "NIF-PLANTED-IN", "NIF-PLANTED-OUT",
            "NIF-PLANTED-DMZ", "OBJ-PLANTED-DB", "GRP-PLANTED-USERS", "REMARK-PLANTED-01", "FGT-IF-PLANTED-01",
            "FGT-IF-PLANTED-03", "VDOM-PLANTED-01", "FGT-ZONE-PLANTED-01", "FGT-POL-PLANTED-01", "FGT-POL-PLANTED-02",
            "FGT-ADDR-PLANTED-01", "FGT-ADDR-PLANTED-02", "FGT-ADDR-PLANTED-03", "FGT-POL-PLANTED-03", "FGT-SVC-PLANTED-01", "FGT-SCHED-PLANTED-01",
            "FGT-VIP-PLANTED-01", "FGT-NOTE-PLANTED-01");

    private final List<ZoneMatrixRunService> services = new ArrayList<>();

    @AfterEach void closeAll() { services.forEach(ZoneMatrixRunService::close); }

    // ------------------------------------------------------------------ fixtures

    private static final String ASA_CONFIG = """
            ASA Version 9.18(4)22
            interface GigabitEthernet0/0
             nameif NIF-PLANTED-OUT
             security-level 0
            interface GigabitEthernet0/1
             nameif NIF-PLANTED-IN
             security-level 100
            interface GigabitEthernet0/2
             nameif NIF-PLANTED-DMZ
             security-level 50
            object network OBJ-PLANTED-DB
             host 203.0.113.10
            object-group network GRP-PLANTED-USERS
             network-object host 192.0.2.10
            access-list ACL-PLANTED-01 remark REMARK-PLANTED-01
            access-list ACL-PLANTED-01 extended permit tcp object-group GRP-PLANTED-USERS object OBJ-PLANTED-DB eq 5432
            access-list ACL-PLANTED-01 extended permit tcp host 172.16.9.5 host 203.0.113.10 eq 5432
            access-list ACL-PLANTED-02 extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5432
            access-list ACL-PLANTED-03 extended permit tcp host 192.0.2.12 host 203.0.113.10 eq 5432
            access-group ACL-PLANTED-01 in interface NIF-PLANTED-IN
            access-group ACL-PLANTED-03 out interface NIF-PLANTED-OUT
            """;

    private static final String FGT_CONFIG = """
            #config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=1:user=admin
            config vdom
            edit VDOM-PLANTED-01
            config system interface
                edit "FGT-IF-PLANTED-01"
                    set vdom "VDOM-PLANTED-01"
                    set ip 192.0.2.1 255.255.255.128
                next
                edit "FGT-IF-PLANTED-03"
                    set vdom "VDOM-PLANTED-01"
                    set ip 203.0.113.1 255.255.255.0
                next
            end
            config system zone
                edit "FGT-ZONE-PLANTED-01"
                    set intrazone allow
                    set interface "FGT-IF-PLANTED-01"
                next
            end
            config firewall address
                edit "all"
                next
                edit "FGT-ADDR-PLANTED-01"
                    set subnet 192.0.2.10 255.255.255.255
                next
                edit "FGT-ADDR-PLANTED-02"
                    set subnet 203.0.113.10 255.255.255.255
                next
                edit "FGT-ADDR-PLANTED-03"
                    set subnet 172.16.9.5 255.255.255.255
                next
            end
            config firewall vip
                edit "FGT-VIP-PLANTED-01"
                    set extip 203.0.113.20
                    set mappedip "203.0.113.30"
                next
            end
            config firewall schedule recurring
                edit "FGT-SCHED-PLANTED-01"
                    set day monday
                next
            end
            config firewall service custom
                edit "FGT-SVC-PLANTED-01"
                    set tcp-portrange 5432
                next
            end
            config firewall policy
                edit 1
                    set name "FGT-POL-PLANTED-01"
                    set srcintf "FGT-IF-PLANTED-01"
                    set dstintf "FGT-IF-PLANTED-03"
                    set action accept
                    set srcaddr "FGT-ADDR-PLANTED-01"
                    set dstaddr "FGT-ADDR-PLANTED-02"
                    set schedule "FGT-SCHED-PLANTED-01"
                    set service "FGT-SVC-PLANTED-01"
                    set comments "FGT-NOTE-PLANTED-01"
                next
                edit 2
                    set name "FGT-POL-PLANTED-02"
                    set srcintf "FGT-IF-PLANTED-01"
                    set dstintf "FGT-IF-PLANTED-03"
                    set action accept
                    set srcaddr "FGT-ADDR-PLANTED-01"
                    set dstaddr "FGT-VIP-PLANTED-01"
                    set schedule "always"
                    set service "FGT-SVC-PLANTED-01"
                next
                edit 3
                    set name "FGT-POL-PLANTED-03"
                    set srcintf "FGT-IF-PLANTED-01"
                    set dstintf "FGT-IF-PLANTED-03"
                    set action accept
                    set srcaddr "FGT-ADDR-PLANTED-03"
                    set dstaddr "FGT-ADDR-PLANTED-02"
                    set schedule "always"
                    set service "FGT-SVC-PLANTED-01"
                next
            end
            next
            end
            """;

    private static PolicySnapshot asa(String deviceId, Instant collectedAt) {
        return withTarget(AsaPolicyMapper.map(deviceId, "FW-TANGO-04", collectedAt.toString(), "artefact-" + deviceId,
                AsaConfigPolicyParser.parse(ASA_CONFIG)), deviceId, "NIF-PLANTED-IN");
    }

    private static PolicySnapshot fgt(String deviceId, Instant collectedAt) {
        List<PolicySnapshot> all = FortiGatePolicyMapper.map(deviceId, "FW-TANGO-04", collectedAt.toString(),
                "artefact-" + deviceId, FortiGateConfigPolicyParser.parse(FGT_CONFIG));
        assertEquals(1, all.size());
        assertEquals("VDOM-PLANTED-01", all.get(0).metadata().containerName(), "the VDOM name is the container name");
        return all.get(0);
    }

    /** The snapshot with one target whose context is the planted name (an ASA context or a FortiGate VDOM). */
    private static PolicySnapshot withTarget(PolicySnapshot s, String deviceId, String context) {
        PolicySnapshot.Metadata m = s.metadata();
        var meta = new PolicySnapshot.Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(),
                m.containerName(), m.name(), m.collectedAt(), m.artefactRef(),
                List.of(new PolicySnapshot.Target(deviceId, "FW-TANGO-04", context, "IN_SYNC")), m.inventoryProvenance(), m.layerEnds());
        return new PolicySnapshot(meta, s.sections(), s.objects(), s.failures());
    }

    private static ZoneMatrixContent content() {
        return new ZoneMatrixContent(
                List.of(new Zone(Z_USER, "Z-USER", "", "USER", List.of(ZoneBlock.parse("192.0.2.0/25"))),
                        new Zone(Z_DB, "Z-DB", "", "DATABASE", List.of(ZoneBlock.parse("203.0.113.0/24")))),
                new Matrix("DENY_ALL", "MEDIUM", null, List.of(), List.<Cell>of()));
    }

    // ------------------------------------------------------------------ helpers

    private static String json(Object payload) {
        try {
            return MAPPER.writeValueAsString(payload);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static void assertNoPlantedName(String what, String text) {
        String lower = text.toLowerCase(java.util.Locale.ROOT);
        for (String planted : PLANTED) {
            assertFalse(lower.contains(planted.toLowerCase(java.util.Locale.ROOT)), what + " carries " + planted);
        }
    }

    private static final class FixedCatalog implements PolicyCatalog {
        final Map<String, PolicySnapshot> snapshots = new ConcurrentHashMap<>();
        final List<Map<String, Object>> views = new ArrayList<>();

        void put(PolicySnapshot s) {
            snapshots.put(s.metadata().id(), s);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.metadata().id());
            m.put("name", s.metadata().name());
            m.put("vendor", s.metadata().vendor());
            m.put("sourceId", s.metadata().sourceId());
            m.put("sourceName", s.metadata().sourceName());
            m.put("containerId", s.metadata().containerId());
            m.put("containerName", s.metadata().containerName());
            m.put("collectedAt", s.metadata().collectedAt());
            m.put("ruleCount", s.ruleCount());
            m.put("targets", List.of());
            views.add(m);
        }

        @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(views); }

        @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.ofNullable(snapshots.get(policyId)); }
    }

    // ------------------------------------------------------------------ AF-18

    @Test
    void af18_theMaskedEvaluationOfAnAsaAndAFortiGatePolicyCarriesNoPlantedName() {
        var matrix = new ZoneMatrixService(new ZoneMatrixServiceTest.Memory(), new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return false; }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(T0, ZoneOffset.UTC));
        for (PolicySnapshot snapshot : List.of(asa("dev-asa-01", T0), fgt("dev-fgt-01", T0))) {
            var result = ZoneMatrixEvaluator.evaluate(snapshot, "v-1", 1, content(), T0);
            assertTrue(result.evaluated(), snapshot.metadata().vendor());
            assertFalse(result.rules().isEmpty(), snapshot.metadata().vendor());
            // Both masked callers: the masked persona, and a named caller without policy_read.
            String masked = json(matrix.projectEvaluation(result, content(), View.MASKED, true, true));
            String namesWithoutPolicyRead = json(matrix.projectEvaluation(result, content(), View.NAMES, false, false));
            assertFalse(result.zoneDefinitionGaps().isEmpty(), "the fixture reaches the zone-definition gap rows");
            // Positive control: the unmasked view of the same result does carry planted names, so the search is not vacuous.
            String unmasked = json(matrix.projectEvaluation(result, content(), View.NAMES, true, true));
            assertTrue(unmasked.contains("PLANTED"), snapshot.metadata().vendor() + " unmasked view carries the names");
            assertNoPlantedName(snapshot.metadata().vendor() + " masked evaluation", masked);
            assertNoPlantedName(snapshot.metadata().vendor() + " evaluation without policy_read", namesWithoutPolicyRead);
        }
    }

    @Test
    void af18_theMaskedStoredSummaryOfAnAsaAndAFortiGatePolicyCarriesNoPlantedNameAndTheSamePseudonymRepeats() {
        var versions = new ZoneMatrixServiceTest.Memory();
        var catalog = new FixedCatalog();
        var clock = Clock.fixed(T0, ZoneOffset.UTC);
        var runService = new ZoneMatrixRunService(new FakeRuns(), versions, catalog, MAPPER, clock, Duration.ofMinutes(5),
                ZoneMatrixStaleness.INTERIM_PO_2026_11_23, new DirectExecutor(), ZoneMatrixRunService.newWatchdog());
        services.add(runService);
        var matrix = new ZoneMatrixService(versions, new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, clock, catalog, null, null, null, runService::submitPublishedVersion);
        catalog.put(asa("dev-asa-01", T0));
        catalog.put(fgt("dev-fgt-01", T0));
        matrix.createZone("security-1", null, new ZoneMatrixService.ZoneInput("Z-USER", "", "USER", List.of("192.0.2.0/25")));
        long rev = versions.draft().orElseThrow().revision();
        matrix.createZone("security-1", rev, new ZoneMatrixService.ZoneInput("Z-DB", "", "DATABASE", List.of("203.0.113.0/24")));
        var draft = versions.draft().orElseThrow();
        matrix.publish("compliance-1", false, new ZoneMatrixService.PublishRequest(draft.revision(), draft.contentSha256(), null));

        var stored = runService.storedSummary();
        assertEquals(2, stored.policies().size(), "both vendors are evaluated");
        assertFalse(stored.findings().isEmpty());
        assertTrue(stored.policies().stream().anyMatch(p -> !p.coverageItems().isEmpty()));

        String first = null;
        for (var labels : List.of(matrix.summaryLabels(View.MASKED, false), matrix.summaryLabels(View.MASKED, true, true),
                matrix.summaryLabels(View.NAMES, false))) {
            var view = ZoneMatrixSummaryView.project(stored, labels, ZoneMatrixSummaryView.Query.defaults());
            String text = json(view);
            assertNoPlantedName("masked stored summary", text);
            if (first == null) first = text;
        }
        // The same view twice gives the same pseudonyms: a name keeps one pseudonym within a view.
        assertEquals(first, json(ZoneMatrixSummaryView.project(stored, matrix.summaryLabels(View.MASKED, false),
                ZoneMatrixSummaryView.Query.defaults())));
    }

    @Test
    void af18_noLogLineOfAnEvaluationOrARunCarriesAPlantedName() {
        Logger root = (Logger) LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME);
        Level before = root.getLevel();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        root.setLevel(Level.ALL);
        root.addAppender(appender);
        try {
            var versions = new ZoneMatrixServiceTest.Memory();
            var catalog = new FixedCatalog();
            var clock = Clock.fixed(T0, ZoneOffset.UTC);
            var runService = new ZoneMatrixRunService(new FakeRuns(), versions, catalog, MAPPER, clock, Duration.ofMinutes(5),
                    ZoneMatrixStaleness.INTERIM_PO_2026_11_23, new DirectExecutor(), ZoneMatrixRunService.newWatchdog());
            services.add(runService);
            var matrix = new ZoneMatrixService(versions, new ZoneMatrixService.Principals() {
                @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
                @Override public boolean isRoot(String actor) { return false; }
            }, MAPPER, clock, catalog, null, null, null, runService::submitPublishedVersion);
            catalog.put(asa("dev-asa-01", T0));
            catalog.put(fgt("dev-fgt-01", T0));
            matrix.createZone("security-1", null,
                    new ZoneMatrixService.ZoneInput("Z-USER", "", "USER", List.of("192.0.2.0/25")));
            long rev = versions.draft().orElseThrow().revision();
            matrix.createZone("security-1", rev,
                    new ZoneMatrixService.ZoneInput("Z-DB", "", "DATABASE", List.of("203.0.113.0/24")));
            var draft = versions.draft().orElseThrow();
            matrix.publish("compliance-1", false,
                    new ZoneMatrixService.PublishRequest(draft.revision(), draft.contentSha256(), null));
            runService.submitCompletedCollections();
            runService.storedSummary();
            // The on-demand evaluation path logs too.
            for (PolicySnapshot snapshot : List.of(asa("dev-asa-01", T0), fgt("dev-fgt-01", T0))) {
                matrix.projectEvaluation(ZoneMatrixEvaluator.evaluate(snapshot, "v-1", 1, content(), T0), content(),
                        View.MASKED, false, false);
            }
            assertFalse(appender.list.isEmpty(), "the runs and evaluations log something to be searched");
            for (ILoggingEvent event : appender.list) {
                assertNoPlantedName("log line " + event.getFormattedMessage(), event.getFormattedMessage());
                assertNull(event.getThrowableProxy(), "no stack trace or exception message");
            }
        } finally {
            root.detachAppender(appender);
            root.setLevel(before);
        }
    }
}
