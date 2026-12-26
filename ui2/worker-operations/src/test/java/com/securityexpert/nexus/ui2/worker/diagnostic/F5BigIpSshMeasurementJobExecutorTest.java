package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code f5_bigip_ssh_measurement} executor end to end: the product's SSH transport against an in-process SSH server that
 * behaves like a tmsh login. Loopback only; synthetic names and addresses (FW-TANGO-04, 192.0.2.x, 198.51.100.x).
 */
class F5BigIpSshMeasurementJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TMSH_PROMPT =
            "synthetic@(FW-TANGO-04)(cfg-sync Standalone)(Active)(/Common)(tmos)# ";
    /** Every value of a synthetic answer; none may appear in what is stored. */
    private static final List<String> VALUES = List.of("FW-TANGO-04", "192.0.2.", "198.51.100.", "TANGO", "ROMEO",
            "SIERRA", "15.1.10", "0.0.5", "synthetic-text");

    private static final Map<String, String> ANSWERS = new HashMap<>();
    static {
        ANSWERS.put("show sys version", """

                Sys::Version
                Main Package
                  Product     BIG-IP
                  Version     15.1.10
                  Build       0.0.5""");
        ANSWERS.put("list auth partition", """
                auth partition Common {
                    description "synthetic-text { with a brace
                    and a second line }"
                }
                auth partition ROMEO {
                    default-route-domain 1
                }""");
        ANSWERS.put("list net route-domain id parent partition strict vlans", """
                net route-domain 0 {
                    id 0
                    partition Common
                    strict enabled
                    vlans {
                        tango-vlan
                        /ROMEO/romeo-vlan
                    }
                }""");
        ANSWERS.put("list net self", """
                net self SIERRA/TANGO-self {
                    address 192.0.2.10%1/24
                    traffic-group traffic-group-local-only
                    vlan romeo-vlan
                }""");
        ANSWERS.put("list net route", "");
        ANSWERS.put("show net route static dynamic field-fmt", """
                net route 198.51.100.0/24 {
                    destination 198.51.100.0/24
                    gateway 192.0.2.1
                }""");
        ANSWERS.put("list ltm virtual recursive", """
                ltm virtual Common/TANGO-vs {
                    destination Common/192.0.2.20:https
                    ip-protocol tcp
                    profiles {
                        tangoprofile { }
                        ROMEO-clientssl {
                            context clientside
                        }
                    }
                    rules {
                        sierrarule
                    }
                    source-address-translation {
                        type automap
                    }
                    vlans-enabled
                }""");
        ANSWERS.put("list ltm pool recursive", """
                ltm pool Common/TANGO-pool {
                    members {
                        Common/192.0.2.30:http {
                            address 192.0.2.30
                        }
                    }
                }""");
        ANSWERS.put("list ltm snatpool recursive", """
                ltm snatpool Common/TANGO-snat {
                    members {
                        Common/198.51.100.5
                    }
                }""");
        ANSWERS.put("list ltm snat-translation recursive", """
                ltm snat-translation Common/198.51.100.5 {
                    address 198.51.100.5
                }""");
    }

    /** The server side: how one login shell behaves. Shared with {@link F5SourceJobExecutorTest}. */
    static final class FakeDevice {
        final String password = UUID.randomUUID().toString();
        final AtomicInteger passwordChecks = new AtomicInteger();
        final AtomicInteger shells = new AtomicInteger();
        final List<String> commands = new CopyOnWriteArrayList<>();
        final List<String> keys = new CopyOnWriteArrayList<>();
        final Map<String, String> answers = new HashMap<>(ANSWERS);
        String prompt = TMSH_PROMPT;
        String paged;
        String asked;
        String dropAt;
        /** A command this login never answers. */
        String hangOn;
        boolean noTerminal;
        boolean bash;

        void shell(InputStream in, OutputStream out) throws IOException {
            shells.incrementAndGet();
            if (noTerminal) {
                write(out, "This account is currently not available.\r\n");
                return;
            }
            write(out, "Last login: synthetic\r\n" + prompt);
            StringBuilder line = new StringBuilder();
            int c;
            while ((c = in.read()) >= 0) {
                if (c != '\n' && c != '\r') {
                    line.append((char) c);
                    continue;
                }
                String command = line.toString();
                line.setLength(0);
                if (command.isEmpty()) {
                    write(out, "\r\n" + prompt);
                    continue;
                }
                commands.add(command);
                if (command.equals(dropAt)) return;
                if (command.equals(hangOn)) continue;
                write(out, command + "\r\n");
                String answer = bash ? "bash: " + command.split(" ")[0] + ": command not found"
                        : answers.getOrDefault(command, "");
                if (command.equals(asked)) {
                    write(out, "Display all 1234 items? (y/n) ");
                    keys.add(String.valueOf((char) in.read()));
                    write(out, "y\r\n");
                }
                if (command.equals(paged)) {
                    String[] pages = answer.split("\n", 3);
                    write(out, pages[0] + "\r\n--More--");
                    keys.add(String.valueOf((char) in.read()));
                    write(out, "\r        \r" + pages[1] + "\r\n---(less 50%)---");
                    keys.add(String.valueOf((char) in.read()));
                    write(out, "\r                \r" + pages[2].replace("\n", "\r\n") + "\r\n\u001b[7m(END)\u001b[27m");
                    keys.add(String.valueOf((char) in.read()));
                    write(out, "\r\u001b[K" + prompt);
                    continue;
                }
                write(out, (answer.isEmpty() ? "" : answer.replace("\n", "\r\n") + "\r\n") + prompt);
            }
        }

        private static void write(OutputStream out, String text) throws IOException {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
        }
    }

    private static final class Measurements implements SystemLogMeasurementRepository {
        final List<String[]> rows = new ArrayList<>();

        @Override public boolean record(String jobId, long epoch, String deviceId, String vendor, String source, String summary) {
            rows.add(new String[] {vendor, source, summary});
            return true;
        }

        final List<Measurement> earlier = new ArrayList<>();

        @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
            return earlier.stream().filter(m -> s.filter(m.source()::equals).isPresent()).toList();
        }
    }

    /** A started loopback SSH server that behaves like the login of {@code device}. */
    static SshServer serve(FakeDevice device, Path directory) throws IOException {
        SshServer server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(directory.resolve("hostkey.ser")));
        server.setPasswordAuthenticator((user, given, session) -> {
            device.passwordChecks.incrementAndGet();
            return device.password.equals(given);
        });
        server.setShellFactory(channel -> new Command() {
            private InputStream in;
            private OutputStream out;
            private org.apache.sshd.server.ExitCallback exit;

            @Override public void setInputStream(InputStream in) { this.in = in; }
            @Override public void setOutputStream(OutputStream out) { this.out = out; }
            @Override public void setErrorStream(OutputStream err) { }
            @Override public void setExitCallback(org.apache.sshd.server.ExitCallback callback) { this.exit = callback; }

            @Override public void start(ChannelSession session, org.apache.sshd.server.Environment env) {
                Thread thread = new Thread(() -> {
                    try {
                        device.shell(in, out);
                    } catch (IOException closed) {
                        // the client closed the shell
                    }
                    exit.onExit(0);
                });
                thread.setDaemon(true);
                thread.start();
            }

            @Override public void destroy(ChannelSession session) { }
        });
        server.start();
        return server;
    }

    @TempDir Path temporary;
    private final FakeDevice device = new FakeDevice();
    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
    private final Measurements measurements = new Measurements();
    private SshServer server;
    private TestEndpointAdmission admission;
    private String password;
    private final CredentialFailureAlertRepository alerts = mock(CredentialFailureAlertRepository.class);
    /** What the executor asked about running F5 logins; {@code busy} answers yes. */
    private final List<List<String>> loginQuestions = new ArrayList<>();
    private boolean busy;

    @BeforeEach
    void start() throws IOException {
        server = serve(device, temporary);
        admission = new TestEndpointAdmission();
        password = device.password;
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
        when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
        register("f5_bigip");
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt");
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
    }

    @AfterEach
    void stop() throws IOException {
        admission.close();
        server.stop(true);
    }

    private void register(String vendor) {
        register(vendor, DeviceEnrollmentState.DRAFT);
    }

    private void register(String vendor, DeviceEnrollmentState state) {
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                Instant.now(), false, state, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "https", "127.0.0.1", Instant.now())));
    }

    private static GateRegistryPort gates() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(F5BigIpSshMeasurementJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private void run(String allowed) {
        run(allowed, "device-1");
    }

    private void run(String allowed, String namedDevice) {
        var transport = new SshExecTransport(ref -> new SshCredentialMaterial("synthetic", password.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true)
                .withPasswordQuestionAnswer();
        var waits = new F5TmshShell.Waits(Duration.ofSeconds(10), Duration.ofMillis(300), Duration.ofMillis(300),
                Duration.ofMillis(500));
        F5LoginRuns logins = (credential, exceptJob, jobTypes, states) -> {
            assertEquals("credential-ref", credential);
            assertEquals("job-1", exceptJob);
            loginQuestions.add(jobTypes);
            return busy;
        };
        new F5BigIpSshMeasurementJobExecutor(leases, attempts, devices, transport, gates(), measurements,
                new F5BigIpSshMeasurement.Settings(allowed, namedDevice), alerts, logins, System::nanoTime, waits)
                .execute("job-1", 1L, "device-1", "127.0.0.1", server.getPort(), "credential-ref");
    }

    private static String all() {
        return String.join(",", F5BigIpSshMeasurement.ISSUE_ORDER.stream().map(Row::name).toList());
    }

    private static List<String> literals() {
        return F5BigIpSshMeasurement.ISSUE_ORDER.stream().map(Row::literal).toList();
    }

    private JsonNode stored(Row row) throws IOException {
        for (String[] entry : measurements.rows) if (entry[1].equals(row.source())) return JSON.readTree(entry[2]);
        throw new AssertionError("no projection for " + row);
    }

    private static List<String> texts(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(node -> out.add(node.asText()));
        return out;
    }

    private void assertFinished(JobState state, String reason) {
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.EXECUTING), eq(state), eq("system:worker"),
                eq("f5_ssh_measurement_finished"), eq(reason));
    }

    @Test
    void aConnectionClosedBeforeThePasswordOpensNoAlertAndHoldsNothing() {
        server.addSessionListener(new org.apache.sshd.common.session.SessionListener() {
            @Override public void sessionEvent(org.apache.sshd.common.session.Session session, Event event) {
                if (event == Event.KeyEstablished) session.close(true);
            }
        });

        run(all());

        assertFinished(JobState.FAILED, "CONNECTION_CLOSED_BEFORE_PASSWORD");
        assertEquals(0, device.passwordChecks.get());
        assertEquals(List.of(), device.commands);
        org.mockito.Mockito.verifyNoInteractions(alerts);
    }

    @Test
    void theTenCommandsRunInOrderOnOneLoginAndOnlyTheProjectionIsStored() throws IOException {
        device.paged = "list ltm virtual recursive";
        device.asked = "list ltm pool recursive";
        run(all());

        assertFinished(JobState.COMPLETED, "F5_SSH_MEASUREMENT_RECORDED");
        assertEquals(literals(), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertEquals(1, device.shells.get());
        assertEquals(List.of(" ", " ", "q", "y"), device.keys);
        assertEquals(10, measurements.rows.size());
        for (String[] entry : measurements.rows) {
            assertEquals("f5_bigip", entry[0]);
            for (String value : VALUES) assertFalse(entry[2].contains(value), entry[1] + " holds " + value + ": " + entry[2]);
            for (String name : List.of("tangoprofile", "clientssl", "sierrarule", "tango-vlan", "romeo-vlan", "Common"))
                assertFalse(entry[2].contains(name), entry[1] + " holds " + name + ": " + entry[2]);
        }
        for (Row row : F5BigIpSshMeasurement.ISSUE_ORDER) {
            assertEquals(row == Row.S5 ? "EMPTY" : "OK", stored(row).get("outcome").asText(), row.name());
        }
        assertEquals("15.1", stored(Row.S1).get("versionMajorMinor").asText());
        assertEquals(2, stored(Row.S2).get("objectCount").asInt());
        assertEquals(2, stored(Row.S2).get("partitionCount").asInt());
        assertEquals(List.of("id", "partition", "strict", "vlans"), texts(stored(Row.S3).at("/propertyNames/level1")));
        assertEquals(2, stored(Row.S3).get("partitionCount").asInt());
        assertTrue(stored(Row.S4).get("routeDomainSuffixPresent").asBoolean());
        assertFalse(stored(Row.S6).get("routeDomainSuffixPresent").asBoolean());
        assertEquals(0, stored(Row.S6).get("partitionCount").asInt());
        JsonNode virtual = stored(Row.S7);
        assertEquals(1, virtual.get("objectCount").asInt());
        assertEquals(3, virtual.get("pagerPrompts").asInt());
        assertEquals(List.of("destination", "ip-protocol", "profiles", "rules", "source-address-translation", "vlans-enabled"),
                texts(virtual.at("/propertyNames/level1")));
        assertEquals(List.of("type"), texts(virtual.at("/propertyNames/level2")));
        assertEquals(List.of("context"), texts(virtual.at("/propertyNames/level3")));
        assertEquals(1, stored(Row.S8).get("objectCount").asInt());
        assertEquals("MEASURED", virtual.get("rowState").asText());
        assertTrue(virtual.has("level2BlockCount"));
        assertEquals("LISTED", stored(Row.S8).at("/propertyNames/state").asText());
        assertFalse(stored(Row.S8).has("level2BlockCount"));
    }

    /** {@code path -> "blocks/count {class=n}"} of a stored S8, S9 or S10 row. */
    private static Map<String, String> shape(JsonNode row) {
        Map<String, String> paths = new TreeMap<>();
        row.at("/propertyNames/paths").forEach(entry -> paths.put(entry.get("path").asText(),
                entry.get("blocks").asInt() + "/" + entry.get("count").asInt() + " " + entry.get("values")));
        return paths;
    }

    private static final String POOLS = """
            ltm pool ROMEO/TANGO-pool {
                members {
                    ROMEO/tango-node%2:http {
                        address 192.0.2.30%2
                        fqdn {
                            autopopulate disabled
                        }
                        session monitor-enabled
                    }
                    webnode:443 {
                        address 2001:db8::5
                        priority-group 5
                        metadata {
                            sierra-entry {
                                value synthetic-text
                            }
                        }
                    }
                }
                monitor min 1 of {
                    tcp
                    sierra-monitor
                }
            }
            ltm pool TANGO-pool-b {
                description "synthetic-text { with a brace
                and a second line }"
                members {
                    db01.example.test:https {
                        address 192.0.2.31
                    }
                }
                monitor min 1 of { tcp sierra-monitor }
                allow-snat yes
                app-service none
                service-down-action reset
                slow-ramp-time https
            }""";

    @Test
    void poolsGiveEveryLevelAsAPathWithCountsAndValueClassesAndNoName() throws IOException {
        register("f5_bigip", DeviceEnrollmentState.ENROLLED);
        device.answers.put("list ltm pool recursive", POOLS);
        run("S8");

        assertFinished(JobState.COMPLETED, "F5_SSH_MEASUREMENT_RECORDED");
        assertEquals(List.of("list ltm pool recursive"), device.commands);
        JsonNode pool = stored(Row.S8);
        Map<String, String> expected = new TreeMap<>();
        expected.put("allow-snat", "0/1 {\"yes/no word\":1}");
        expected.put("app-service", "0/1 {\"none\":1}");
        expected.put("description", "0/1 {\"other\":1}");
        expected.put("members", "2/2 {}");
        expected.put("members > <item>", "3/3 {}");
        expected.put("members > <item> > address", "0/3 {\"address\":2,\"address%number\":1}");
        expected.put("members > <item> > fqdn", "1/1 {}");
        expected.put("members > <item> > fqdn > autopopulate", "0/1 {\"enabled/disabled word\":1}");
        expected.put("members > <item> > metadata", "1/1 {}");
        expected.put("members > <item> > metadata > <item>", "1/1 {}");
        expected.put("members > <item> > metadata > <item> > value", "0/1 {\"other\":1}");
        expected.put("members > <item> > priority-group", "0/1 {\"number\":1}");
        expected.put("members > <item> > session", "0/1 {\"other\":1}");
        expected.put("monitor", "2/2 {}");
        expected.put("monitor > <item>", "0/4 {}");
        expected.put("service-down-action", "0/1 {\"other\":1}");
        expected.put("slow-ramp-time", "0/1 {\"port word\":1}");
        assertEquals(expected, shape(pool));
        assertEquals("LISTED", pool.at("/propertyNames/state").asText());
        assertEquals(2, pool.get("objectCount").asInt());
        assertEquals("OK", pool.get("outcome").asText());
        assertEquals("MEASURED", pool.get("rowState").asText());
        assertTrue(pool.get("percentPresent").asBoolean());
        assertTrue(pool.get("partitionPrefixPresent").asBoolean());
        for (String value : List.of("tango-node", "webnode", "sierra-entry", "sierra-monitor", "db01", "example.test",
                "TANGO-pool", "ROMEO", "192.0.2.", "2001:db8", "synthetic-text", "monitor-enabled", "reset", "tcp"))
            assertFalse(pool.toString().contains(value), value + " in " + pool);
    }

    @Test
    void sourceAddressPoolsAndTranslationsGiveTheirShape() throws IOException {
        device.answers.put("list ltm snatpool recursive", """
                ltm snatpool TANGO-snat-a {
                    members {
                        192.0.2.40
                        ROMEO/tango-translation
                    }
                }
                ltm snatpool sierra-snat {
                    members {
                        sierratranslation
                        198.51.100.7%2
                    }
                }""");
        device.answers.put("list ltm snat-translation recursive", """
                ltm snat-translation 192.0.2.40 {
                    address 192.0.2.40
                    arp enabled
                    connection-limit 0
                    traffic-group traffic-group-1
                    disabled
                }
                ltm snat-translation sierratranslation {
                    address 198.51.100.7%2
                    inherited-traffic-group no
                }""");
        run("S9,S10");

        assertEquals(Map.of("members", "2/2 {}", "members > <item>", "0/4 {}"), shape(stored(Row.S9)));
        assertEquals(Map.of("address", "0/2 {\"address\":1,\"address%number\":1}", "arp",
                "0/1 {\"enabled/disabled word\":1}", "connection-limit", "0/1 {\"number\":1}", "disabled",
                "0/1 {\"none\":1}", "inherited-traffic-group", "0/1 {\"yes/no word\":1}", "traffic-group",
                "0/1 {\"other\":1}"), shape(stored(Row.S10)));
        for (String value : List.of("tango-translation", "sierratranslation", "sierra-snat", "TANGO", "ROMEO", "192.0.2.",
                "198.51.100.", "traffic-group-1"))
            for (String[] entry : measurements.rows) assertFalse(entry[2].contains(value), value + " in " + entry[2]);
    }

    /** Every place of an S8 to S10 answer that carries a name or a value, filled with names of every form. */
    @Test
    void aNameThatLooksLikeAnAddressOrAHostNameNeverAppearsInTheStoredText() throws IOException {
        List<String> names = List.of("zz-tango", "zz-tango-04.example.test", "192.0.2.99", "2001:db8::99", "zzromeo",
                "Common/zz-sierra", "/Common/zz-sierra2", "zz_under", "ZZ-UPPER", "\"zz quoted name\"", "198.51.100.9%7");
        StringBuilder pools = new StringBuilder();
        StringBuilder snatPools = new StringBuilder();
        StringBuilder translations = new StringBuilder();
        for (String name : names) {
            pools.append("""
                    ltm pool %1$s {
                        description %1$s
                        members {
                            %1$s {
                                address %1$s
                                fqdn {
                                    name %1$s
                                }
                                metadata {
                                    %1$s {
                                        value %1$s
                                    }
                                }
                            }
                            %1$s:http { }
                            zzplain {
                                zzinner {
                                    %1$s {
                                    }
                                }
                            }
                        }
                        monitor min 1 of { %1$s zz-two }
                        profiles {
                            %1$s
                        }
                    }
                    """.formatted(name));
            snatPools.append("""
                    ltm snatpool %1$s {
                        members {
                            %1$s
                        }
                    }
                    """.formatted(name));
            translations.append("""
                    ltm snat-translation %1$s {
                        address %1$s
                        traffic-group %1$s
                    }
                    """.formatted(name));
        }
        device.answers.put("list ltm pool recursive", pools.toString().strip());
        device.answers.put("list ltm snatpool recursive", snatPools.toString().strip());
        device.answers.put("list ltm snat-translation recursive", translations.toString().strip());
        run("S8,S9,S10");

        assertEquals(3, measurements.rows.size());
        for (String[] entry : measurements.rows) {
            JsonNode row = JSON.readTree(entry[2]);
            assertEquals("OK", row.get("outcome").asText(), entry[2]);
            assertEquals(names.size(), row.get("objectCount").asInt());
            String text = entry[2].toLowerCase(java.util.Locale.ROOT);
            for (String fragment : List.of("zz", "example", "192.0.2", "2001:db8", "198.51.100", "quoted"))
                assertFalse(text.contains(fragment), fragment + " in " + entry[2]);
        }
    }

    @Test
    void aSecondRunWithTheSameAccountWaitsItsTurnAndDoesNotLogIn() {
        busy = true;
        assertThrows(EndpointRuntime.AdmissionWait.class, () -> run(all()));

        assertEquals(0, device.passwordChecks.get());
        assertTrue(measurements.rows.isEmpty());
        assertEquals(List.of(F5BigIpRead.LOGIN_JOB_TYPES), loginQuestions);
        verify(leases, org.mockito.Mockito.never()).transitionState(anyString(), org.mockito.ArgumentMatchers.anyLong(), any(), any(),
                anyString(), anyString());
    }

    @Test
    void aLoginThatSucceedsClosesTheHoldOfTheAccount() {
        run("S1");

        verify(alerts).closeOnSuccess("credential-ref");
        verify(alerts, org.mockito.Mockito.never()).recordAuthenticationFailure(any(), any(), any(), any());
    }

    @Test
    void anUnsetOrOtherDeviceSettingRefusesWithoutAConnection() {
        for (String named : new String[] {null, "", "device-2", "DEVICE-1"}) run(all(), named);

        assertEquals(0, device.passwordChecks.get());
        assertEquals(0, device.shells.get());
        assertTrue(measurements.rows.isEmpty());
        verify(leases, org.mockito.Mockito.times(4)).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED),
                eq(JobState.REJECTED), eq("system:worker"), eq("f5_ssh_measurement_claim_check"),
                eq("F5_SSH_MEASUREMENT_DEVICE_NOT_NAMED"));
    }

    @Test
    void aUnitThatAlreadyReceivedACommandIsNotMeasuredAgain() {
        measurements.earlier.add(new SystemLogMeasurementRepository.Measurement("m-1", "device-1", "f5_bigip",
                Row.S1.source(), Instant.now(), "{\"commandSent\": true}", "job-0"));
        run(all());

        assertEquals(0, device.passwordChecks.get());
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("f5_ssh_measurement_claim_check"), eq("F5_SSH_MEASUREMENT_ALREADY_RUN"));
    }

    @Test
    void aRefusedCommandEndsOnlyItsRowWithTheVendorErrorClass() throws IOException {
        device.answers.put("list net self", "Syntax Error: \"self\" unexpected argument");
        device.answers.put("list net route", "01070823:3: Read Access Denied: user (synthetic-text) does not have access");
        device.answers.put("list ltm virtual recursive", "ltm virtual Common/TANGO-vs {\n    pool Common/TANGO-pool");
        run(all());

        assertFinished(JobState.COMPLETED, "F5_SSH_MEASUREMENT_RECORDED");
        assertEquals(literals(), device.commands);
        assertEquals("REFUSED", stored(Row.S4).get("outcome").asText());
        assertEquals("SYNTAX_ERROR", stored(Row.S4).get("errorClass").asText());
        assertEquals("ACCESS_DENIED", stored(Row.S5).get("errorClass").asText());
        assertEquals("01070823:3", stored(Row.S5).get("errorCode").asText());
        assertEquals("NOT_COMPLETE", stored(Row.S7).get("outcome").asText());
        assertFalse(measurements.rows.stream().anyMatch(entry -> entry[2].contains("synthetic-text")));
    }

    @Test
    void aWrongPasswordIsTriedOnceAndNothingIsSent() throws IOException {
        server.setUserAuthFactories(List.of(
                org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        password = UUID.randomUUID().toString();
        when(alerts.recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString())).thenReturn(
                new CredentialFailureAlertRepository.Recorded(true, true, 1, 0, Optional.empty()));
        run(all());

        assertEquals(1, device.passwordChecks.get(), "one login attempt and no second one");
        assertEquals(List.of(), device.commands);
        assertFinished(JobState.FAILED, "AUTH_FAILED");
        assertEquals("NOT_SENT", stored(Row.S1).get("rowState").asText());
        assertEquals("AUTH_FAILED", stored(Row.S1).get("reason").asText());
        assertEquals(10, measurements.rows.size());
        verify(alerts).recordAuthenticationFailure("credential-ref", "f5_bigip", "job-1", "device-1");
        verify(alerts, org.mockito.Mockito.never()).hold(anyString(), anyString());
        verify(alerts, org.mockito.Mockito.never()).closeOnSuccess(anyString());
    }

    @Test
    void aSecondRefusedUnitHoldsTheAccount() throws IOException {
        password = UUID.randomUUID().toString();
        when(alerts.recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString())).thenReturn(
                new CredentialFailureAlertRepository.Recorded(false, true,
                        CredentialFailureAlertRepository.HOLD_DEVICE_THRESHOLD, 0, Optional.empty()));
        run(all());

        verify(alerts).hold("credential-ref", "device-1");
    }

    @Test
    void anEchoedQuestionSendsNoPasswordAndIsItsOwnReason() throws IOException {
        server.setUserAuthFactories(List.of(
                org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        server.setKeyboardInteractiveAuthenticator(
                new org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator() {
                    @Override public org.apache.sshd.server.auth.keyboard.InteractiveChallenge generateChallenge(
                            org.apache.sshd.server.session.ServerSession session, String user, String lang, String methods) {
                        var challenge = new org.apache.sshd.server.auth.keyboard.InteractiveChallenge();
                        challenge.setInteractionName("");
                        challenge.setInteractionInstruction("");
                        challenge.setLanguageTag("");
                        challenge.addPrompt("Password: ", true);
                        return challenge;
                    }

                    @Override public boolean authenticate(org.apache.sshd.server.session.ServerSession session, String user,
                            List<String> responses) {
                        throw new AssertionError("nothing is answered");
                    }
                });
        run(all());

        assertEquals(0, device.passwordChecks.get());
        assertEquals(List.of(), device.commands);
        assertFinished(JobState.FAILED, "LOGIN_QUESTION_NOT_ANSWERED_ECHO");
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED_ECHO", stored(Row.S1).get("reason").asText());
        verify(attempts).writeOutcome("attempt", 1L, "EXPECTATION_UNMET", "LOGIN_QUESTION_NOT_ANSWERED echo", false,
                null, null, null);
    }

    @Test
    void aWrongHostKeySendsNothing() throws IOException {
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.of("0".repeat(64)));
        run(all());

        assertEquals(0, device.passwordChecks.get(), "the credential is never sent to an unknown key");
        assertEquals(0, device.shells.get());
        assertEquals(List.of(), device.commands);
        assertFinished(JobState.FAILED, "HOST_KEY_MISMATCH");
    }

    @Test
    void aLoginWithABashShellEndsAsNotTmshAfterTheFirstCommand() throws IOException {
        device.bash = true;
        device.prompt = "[synthetic@FW-TANGO-04:Active:Standalone] ~ # ";
        run(all());

        assertEquals(List.of("show sys version"), device.commands);
        assertEquals("NOT_TMSH", stored(Row.S1).get("outcome").asText());
        assertEquals("TMSH_NOT_AVAILABLE", stored(Row.S2).get("reason").asText());
        assertFinished(JobState.FAILED, "TMSH_NOT_AVAILABLE");
    }

    @Test
    void aLoginWithoutATerminalEndsAsNotTmshWithoutACommand() throws IOException {
        device.noTerminal = true;
        run(all());

        assertEquals(List.of(), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertFinished(JobState.FAILED, "TMSH_NOT_AVAILABLE");
    }

    @Test
    void aLostSessionStopsTheRunAndIsNotLoggedInAgain() throws IOException {
        device.dropAt = "list net route-domain id parent partition strict vlans";
        run(all());

        assertEquals(literals().subList(0, 3), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertEquals("CHANNEL_FAILED", stored(Row.S3).get("outcome").asText());
        assertEquals("NOT_SENT", stored(Row.S4).get("rowState").asText());
        assertFinished(JobState.FAILED, "SESSION_LOST");
    }

    @Test
    void anotherVendorAnEmptySettingAndAReplayedJobNeverLogIn() {
        register("cisco_nxos");
        run(all());
        register("f5_bigip");
        run("");
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("f5_ssh_measurement_claim_check"), eq("F5_SSH_MEASUREMENT_UNAVAILABLE"));
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("f5_ssh_measurement_claim_check"), eq("F5_SSH_MEASUREMENT_NOT_ALLOWED"));

        when(attempts.findByJobAndStep("job-1", 0)).thenAnswer(call -> List.of(
                mock(com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt.class)));
        run(all());
        assertFinished(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        assertEquals(0, device.passwordChecks.get());
    }
}
