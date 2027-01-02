package com.securityexpert.nexus.ui2.integration.support;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate.Estate;
import com.securityexpert.nexus.ui2.integration.support.AiviewSweepEstate.ValueClass;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiAccountService;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiKeys;
import com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.ipam.DcNetworkService;
import com.securityexpert.nexus.ui2.service.ipam.IpamNetworkService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/**
 * The whole application on a real database with the read-only API port open, the synthetic estate of the aiview sweeps, a switch
 * with a stored read, an F5 unit and both network tables. Everything is synthetic; keys are made by the service itself.
 */
public final class ReadOnlyApiTestApplication implements AutoCloseable {

    public static final String ALLOWED = "192.0.2.10";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER).build();
    /** A CPU-throttled runner gets more time through the same variable as the aiview sweeps. */
    private static final Duration TIMEOUT = Duration.ofSeconds(
            Long.parseLong(Optional.ofNullable(System.getenv("UI2_TEST_HTTP_TIMEOUT_S")).filter(s -> !s.isBlank()).orElse("30")));

    public record Account(String accountId, String keyId, String key) {
        @Override
        public String toString() {
            return "Account[" + accountId + "]";
        }
    }

    public final Ui2PostgresFixture fixture;
    public final ConfigurableApplicationContext context;
    public final Estate estate;
    public final int apiPort;
    public final int mainPort;
    public final String switchId = Ui2Rows.opaqueId("dev");
    public final String f5Id = Ui2Rows.opaqueId("dev");
    /** Every seeded value that a masked answer may not hold. */
    public final Map<String, ValueClass> raw;
    private final Path work;
    private String session;

    public ReadOnlyApiTestApplication(String label, String... settings) throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate(label);
        work = Files.createTempDirectory("ui2-read-api-");
        byte[] storeKey = new byte[32];
        RANDOM.nextBytes(storeKey);
        ArtefactStore store = new FileArtefactStore(Files.createDirectory(work.resolve("artefacts")),
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(storeKey)));
        estate = Estate.generate();
        AiviewSweepEstate.seedInto(fixture, store, estate);
        raw = new LinkedHashMap<>(estate.raw());
        seedGenericDevices();
        seedObjectLists();
        apiPort = freePort();
        List<String> args = new ArrayList<>(List.of("--server.port=0", "--spring.main.banner-mode=off",
                "--ui2.db.url=" + fixture.databaseJdbcUrl(),
                "--ui2.db.user-file=" + fixture.appUserSecretFile(),
                "--ui2.db.password-file=" + fixture.appPasswordSecretFile(),
                "--ui2.db.migrate-user-file=" + fixture.migrateUserSecretFile(),
                "--ui2.db.migrate-password-file=" + fixture.migratePasswordSecretFile(),
                "--ui2.role-binding.group-reference-key-file=" + keyFile("group_ref.key"),
                "--ui2.credential-store.key-file=" + keyFile("credential.key"),
                "--ui2.failover.master-key-file=" + work.resolve("failover.key"),
                "--ui2.packet-analysis.root=" + Files.createDirectory(work.resolve("pa")),
                "--ui2.sanitizer.work-dir=" + Files.createDirectory(work.resolve("sanitizer")),
                // What Spring Boot chooses by itself in Kubernetes: Tomcat then rewrites X-Forwarded-For.
                "--server.forward-headers-strategy=native",
                "--ui2.scheduling.enabled=false", "--ui2.read-api.port=" + apiPort));
        args.addAll(Arrays.asList(settings));
        context = new SpringApplicationBuilder(Ui2Application.class)
                .initializers(ctx -> ctx.addBeanFactoryPostProcessor(beans -> useTestStore(beans, store)))
                .run(args.toArray(String[]::new));
        mainPort = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
        importNetworks();
        rebuildMap();
        accounts().saveAccess(Ui2Rows.ACTOR, true, 180, null, "Synthetic: on for this test");
    }

    /** Below the range that outgoing connections take their ports from, or one of them could own it when the server starts. */
    private static int freePort() throws IOException {
        for (int i = 0; i < 50; i++) {
            try (ServerSocket free = new ServerSocket(20_000 + RANDOM.nextInt(10_000))) {
                return free.getLocalPort();
            } catch (java.net.BindException taken) {
                // The next one.
            }
        }
        throw new IOException("no free port");
    }

    /** As in the aiview sweeps: the store of this test, and not the fixed machine port, which another fork may own. */
    private static void useTestStore(ConfigurableListableBeanFactory beans, ArtefactStore store) {
        BeanDefinitionRegistry registry = (BeanDefinitionRegistry) beans;
        registry.removeBeanDefinition("artefactStoreAccess");
        beans.registerSingleton("artefactStoreAccess", new DeviceCompositionConfiguration.ArtefactStoreAccess(store));
        registry.removeBeanDefinition("machineConnector");
    }

    private Path keyFile(String name) throws IOException {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return Files.writeString(work.resolve(name), Base64.getEncoder().encodeToString(key));
    }

    private static String tag() {
        byte[] bytes = new byte[3];
        RANDOM.nextBytes(bytes);
        return "x" + HexFormat.of().formatHex(bytes);
    }

    private String rawName(String name, ValueClass kind) {
        raw.put(name, kind);
        return name;
    }

    private void seedGenericDevices() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            device(db, switchId, "cisco_nxos", rawName("sw" + tag() + "-core-01", ValueClass.HOSTNAME), credential);
            device(db, f5Id, "f5_bigip", rawName("lb" + tag() + "-dmz-01", ValueClass.HOSTNAME), credential);
        }
        saveSwitchRead(1, Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS));
    }

    private static void device(Connection db, String id, String vendor, String hostname, String credential) throws Exception {
        db.setAutoCommit(false);
        Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
        try (var insert = db.createStatement()) {
            insert.execute(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED").replace("'harness-vendor'", "'" + vendor + "'"));
        }
        try (PreparedStatement name = db.prepareStatement("update devices set observed_hostname = ? where device_id = ?")) {
            name.setString(1, hostname);
            name.setString(2, id);
            name.executeUpdate();
        }
        db.commit();
        db.setAutoCommit(true);
        Ui2Rows.insertEndpoint(db, id);
    }

    /** One more stored device of a vendor, in a cluster when a reference is given. */
    public String seedDevice(String vendor, String clusterReference) throws Exception {
        String id = Ui2Rows.opaqueId("dev");
        try (Connection db = fixture.migrateConnection()) {
            device(db, id, vendor, "unit-" + tag() + "-synthetic-01", Ui2Rows.insertCredentialReference(db));
            if (clusterReference != null) {
                db.setAutoCommit(false);
                Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
                try (PreparedStatement update = db.prepareStatement(
                        "update devices set cluster_member_ref = ? where device_id = ?")) {
                    update.setString(1, clusterReference);
                    update.setString(2, id);
                    update.executeUpdate();
                }
                db.commit();
                db.setAutoCommit(true);
            }
        }
        return id;
    }

    /** An estate of the size the product is made for, for the look at times and sizes. */
    public void seedMany(int firewalls, int switches, int routesOfOneSwitch) throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (var batch = db.createStatement()) {
                for (int i = 0; i < firewalls + switches; i++) {
                    String id = Ui2Rows.opaqueId("dev");
                    String vendor = i < firewalls ? "check_point" : "cisco_nxos";
                    batch.addBatch(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED").replace("'harness-vendor'", "'" + vendor + "'"));
                    batch.addBatch("update devices set observed_hostname = 'unit" + i + "-synthetic-site-01', observed_model = "
                            + "'synthetic-model', observed_software_version = 'synthetic 1.0' where device_id = '" + id + "'");
                    batch.addBatch("insert into endpoints(endpoint_id, device_id, transport_kind, address_ref) values ('"
                            + Ui2Rows.opaqueId("ep") + "', '" + id + "', 'ssh_exec', '198.51.100." + i % 250 + "')");
                }
                batch.executeBatch();
            }
            db.commit();
        }
        saveSwitchRead(routesOfOneSwitch, Instant.now().minus(1, ChronoUnit.MINUTES).truncatedTo(ChronoUnit.SECONDS));
        rebuildMap();
    }

    /** The application builds the map once when it starts; two builds at the same time are refused. */
    private void rebuildMap() throws InterruptedException {
        long end = System.nanoTime() + Duration.ofMinutes(1).toNanos();
        while (true) {
            try {
                context.getBean(TopologyService.class).rebuild(Ui2Rows.ACTOR);
                return;
            } catch (TopologyService.Refusal running) {
                if (System.nanoTime() > end) throw running;
                Thread.sleep(200);
            }
        }
    }

    /** The job of a switch read as the product writes it, with its capability. */
    private String insertSwitchJob(Connection db) throws SQLException {
        String id = Ui2Rows.opaqueId("job");
        db.setAutoCommit(false);
        Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
        try (PreparedStatement insert = db.prepareStatement("insert into jobs(job_id, job_type, capability_id, target_kind, "
                + "target_device_id, submitted_by_actor_fingerprint, state, action_class) "
                + "values (?, ?, ?, 'device', ?, ?, 'REQUESTED', 'read')")) {
            insert.setString(1, id);
            insert.setString(2, NxosSwitchRead.CAPABILITY);
            insert.setString(3, NxosSwitchRead.CAPABILITY);
            insert.setString(4, switchId);
            insert.setString(5, Ui2Rows.ACTOR);
            insert.executeUpdate();
        }
        db.commit();
        db.setAutoCommit(true);
        return id;
    }

    private void saveSwitchRead(int routes, Instant at) throws SQLException {
        var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        String job;
        try (Connection db = fixture.appConnection()) {
            job = insertSwitchJob(db);
        }
        String run = Ui2Rows.opaqueId("run");
        String vrf = rawName("VRF-" + tag() + "-PAY", ValueClass.ZONE_OR_SEGMENT_NAME);
        var vlan = new InventoryInterface(Ui2Rows.opaqueId("if"), "Vlan10", Optional.empty(), InventoryInterface.KIND_VLAN,
                InventoryInterface.STATE_UP, List.of(new InventoryAddress(Ui2Rows.opaqueId("addr"), "192.0.2.66/28",
                        InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)));
        List<InventoryRoute> table = new ArrayList<>();
        List<SwitchReadRepository.RouteDetail> details = new ArrayList<>();
        for (int i = 0; i < routes; i++) {
            String id = Ui2Rows.opaqueId("route");
            table.add(new InventoryRoute(id, routes == 1 ? "203.0.113.248/29" : "198." + (18 + (i >> 16)) + "." + (i >> 8 & 255) + "."
                    + (i & 255) + "/32", Optional.of("192.0.2.65"), Optional.empty(), InventoryRoute.PROTOCOL_STATIC, Optional.of(vrf)));
            details.add(new SwitchReadRepository.RouteDetail(id, Optional.of("static"), Optional.of(1L), Optional.empty(),
                    Optional.of(false)));
        }
        new JooqDeviceInventoryRepository(transactions).recordRun(new InventoryRun(run, switchId, job, at, 1,
                List.of(new InventoryContext(vrf, List.of(vlan), table)), List.of()), "system:worker", "nxos_switch_read");
        List<SwitchReadRepository.RowOutcome> rows = List.of("N4", "N5", "N6", "N7", "N10").stream()
                .map(id -> new SwitchReadRepository.RowOutcome(id, "OK", Optional.empty(), Optional.of(1), 0, at)).toList();
        new JooqSwitchReadRepository(transactions).save(new SwitchReadRepository.Run("read-" + tag(), switchId, job,
                Optional.of(run), at, at, "COMPLETE", rows, List.of(new SwitchReadRepository.Vrf(vrf, "up")),
                List.of(new SwitchReadRepository.Feature("hsrp", "enabled")),
                List.of(new SwitchReadRepository.Vdc(Optional.of("1"), "active")),
                List.of(new SwitchReadRepository.HsrpGroup("Vlan10", 10, false, Optional.of(150), true, "active",
                        Optional.of("192.0.2.65"))), details), "system:worker", "nxos_switch_read");
    }

    /** The stored object lists of the domain of the seeded policy: a group with its host, and the gateway it is installed on. */
    private void seedObjectLists() throws Exception {
        var policies = new PolicyCollectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(),
                SQLDialect.POSTGRES)));
        String at = "2026-11-24T11:55:00Z";
        String source = estate.management().id();
        String host = "uid-" + Ui2Rows.opaqueId("host");
        String group = "uid-" + Ui2Rows.opaqueId("group");
        String gateway = "uid-" + Ui2Rows.opaqueId("gw");
        var hosts = new CpObjectInventory(source, estate.domainId(), "hosts", at, "RESOLVED", "", List.of(
                new CpObjectInventory.Item(host, host, rawName("h-" + tag() + "-inv", ValueClass.OBJECT_NAME), "host", List.of(),
                        List.of("ipv4-address: 192.0.2.77"), null, List.of())), 1, 0.1);
        var groups = new CpObjectInventory(source, estate.domainId(), "groups", at, "RESOLVED", "", List.of(
                new CpObjectInventory.Item(group, group, rawName("g-" + tag() + "-inv", ValueClass.OBJECT_NAME), "group",
                        List.of(host), List.of(), null, List.of())), 1, 0.1);
        var gateways = new CpObjectInventory(source, estate.domainId(), "gateways-and-servers", at, "RESOLVED", "", List.of(
                new CpObjectInventory.Item(gateway, gateway, estate.cpMemberA().hostname(), "simple-gateway", List.of(),
                        List.of("ipv4-address: " + estate.cpMemberA().managementAddress(), "gateway-addresses: complete"), null,
                        List.of(new CpObjectInventory.Installation(estate.policyName(), true)), null,
                        new CpObjectInventory.GatewayAddresses(List.of(estate.cpMemberA().managementAddress()), true))), 1, 0.1);
        ObjectMapper json = new ObjectMapper();
        for (CpObjectInventory list : List.of(hosts, groups, gateways)) {
            policies.saveInventory(source, estate.domainId(), list.type(), at, json.writeValueAsString(list), Ui2Rows.ACTOR);
        }
    }

    private void importNetworks() {
        var ipam = context.getBean(IpamNetworkService.class);
        byte[] networks = ("header-network,address*,netmask*,comment,disabled,network_view,vlans,EA-Zone,EA-Role,EA-Environment\n"
                + "network,192.0.2.0,25," + rawName("ipam-" + tag() + "-db", ValueClass.OBJECT_NAME)
                + ",False,default,100,Intranet,Db,Production\n").getBytes(StandardCharsets.UTF_8);
        ipam.commit(Ui2Rows.ACTOR, networks, (String) ipam.preview(networks).get("fileSha256"));
        ipam.assign(Ui2Rows.ACTOR, new IpamNetworkService.Selection(null, Map.of()), "zone", "Dmz", 1);
        var center = context.getBean(DcNetworkService.class);
        byte[] table = ("VLAN id,VLAN name,network,VRF,VLAN group,tenant,second-site network\n100,"
                + rawName("vlan-" + tag() + "-app", ValueClass.OBJECT_NAME) + ",192.0.2.0/24,"
                + rawName("VRF-" + tag() + "-APP", ValueClass.ZONE_OR_SEGMENT_NAME)
                + ",group-a,tenant-a,198.51.100.0/24\n").getBytes(StandardCharsets.UTF_8);
        center.commit(Ui2Rows.ACTOR, table, (String) center.preview(table).get("fileSha256"));
    }

    // ------------------------------------------------------------------ accounts

    public ApiAccountService accounts() {
        return context.getBean(ApiAccountService.class);
    }

    /** An account that is switched on and reads from {@link #ALLOWED}. */
    public Account account(String names, int requestsPerMinute, int deviceListsPerMinute, int parallel) {
        return account(names, java.util.Arrays.stream(ReadOnlyApiRoutes.Feature.values()).map(Enum::name).toList(), ALLOWED,
                requestsPerMinute, deviceListsPerMinute, parallel);
    }

    /**
     * The same with what the account may read and the one address it reads from; {@link #account(String, int, int, int)} may read
     * everything on the list. A test with many refusals takes addresses of its own: above 60 a minute from one address they share
     * one usage row, for every account that reads from there.
     */
    public Account account(String names, List<String> features, String address, int requestsPerMinute, int deviceListsPerMinute,
            int parallel) {
        Map<String, Object> made = accounts().create(Ui2Rows.ACTOR, new ApiAccountService.Entry("Synthetic system " + tag(),
                "Synthetic test", "Synthetic person", names, List.of(address), features, requestsPerMinute, deviceListsPerMinute, parallel),
                "Synthetic: made for this test");
        String id = (String) made.get("account_id");
        accounts().switchAccount(Ui2Rows.ACTOR, id, true, "Synthetic: on for this test");
        return new Account(id, (String) made.get("key_id"), ((ApiKeys.Shown) made.get("key")).text());
    }

    // ------------------------------------------------------------------ requests

    public HttpRequest.Builder api(String target, Account account) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + apiPort + ReadOnlyApiRoutes.PREFIX + target))
                .timeout(TIMEOUT).header("Authorization", "Bearer " + account.key()).header("X-Forwarded-For", ALLOWED);
    }

    public static HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    public static HttpClient http() {
        return HTTP;
    }

    public HttpResponse<String> get(String target, Account account) throws Exception {
        return send(api(target, account));
    }

    /** The same read on the main port in the session of aiview, one login for the whole application. */
    public synchronized HttpResponse<String> person(String target) throws Exception {
        if (session == null) {
            var login = send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + mainPort + "/login")).timeout(TIMEOUT)
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(
                            new ObjectMapper().writeValueAsString(Map.of("username", "aiview", "password", "aiview")))));
            if (login.statusCode() != 200) throw new IllegalStateException("aiview login answered " + login.statusCode());
            session = login.headers().allValues("set-cookie").stream().filter(one -> one.startsWith("ui2_session="))
                    .map(one -> one.split(";", 2)[0]).findFirst().orElseThrow();
        }
        return send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + mainPort + target)).timeout(TIMEOUT)
                .header("Accept", "application/json").header("Cookie", session));
    }

    /**
     * One request target for every listed route, with seeded ids. {@code #} and a word follow the path when one route has
     * answers of more than one shape.
     */
    public Map<String, String> targets() {
        Map<String, String> targets = new LinkedHashMap<>();
        targets.put("/api/v2/ipam/networks", "/api/v2/ipam/networks?page=0&size=50");
        targets.put("/api/v2/ipam/dc-networks", "/api/v2/ipam/dc-networks?page=0&size=50");
        targets.put("/api/v2/ipam/dc-networks/lookup", "/api/v2/ipam/dc-networks/lookup?address=192.0.2.20");
        targets.put("/devices", "/devices");
        targets.put("/devices/*", "/devices/" + estate.cpMemberA().id());
        targets.put("/devices/*/inventory", "/devices/" + estate.cpMemberA().id() + "/inventory");
        targets.put("/clusters/*/inventory", "/clusters/" + estate.cluster() + "/inventory");
        targets.put("/api/v2/generic-devices", "/api/v2/generic-devices");
        targets.put("/api/v2/generic-devices/*#switch", "/api/v2/generic-devices/" + switchId + "?limit=50");
        targets.put("/api/v2/generic-devices/*#f5", "/api/v2/generic-devices/" + f5Id);
        targets.put("/api/v2/topology", "/api/v2/topology");
        targets.put("/api/v2/topology/map", "/api/v2/topology/map");
        targets.put("/api/v2/topology/exits", "/api/v2/topology/exits");
        targets.put("/api/v2/topology/map/nodes/*/routes", "/api/v2/topology/map/nodes/" + mapNode() + "/routes");
        String policy = estate.policyId();
        String domain = "/api/v2/policy/domains/" + estate.domainId();
        String source = "?source=" + estate.management().id();
        targets.put("/api/v2/policy/tree", "/api/v2/policy/tree");
        targets.put("/api/v2/policy/tree#domains", "/api/v2/policy/tree" + source);
        targets.put("/api/v2/policy/tree#policies", "/api/v2/policy/tree" + source + "&container=" + estate.domainId());
        targets.put("/api/v2/policy/policies/*", "/api/v2/policy/policies/" + policy + "?page=0");
        targets.put("/api/v2/policy/policies/*/rules", "/api/v2/policy/policies/" + policy + "/rules?ruleId=" + estate.ruleId());
        targets.put("/api/v2/policy/devices/*", "/api/v2/policy/devices/" + estate.cpMemberA().id() + "?page=0");
        targets.put("/api/v2/policy/domains/*/objects", domain + "/objects" + source + "&page=0");
        targets.put("/api/v2/policy/domains/*/gateways", domain + "/gateways" + source + "&page=0");
        targets.put("/api/v2/policy/objects/*", "/api/v2/policy/objects/" + estate.objectId() + "?policy=" + policy);
        return targets;
    }

    private String mapNode() {
        return context.getBean(TopologyService.class).current().orElseThrow().nodes().stream()
                .filter(node -> node.kind() != com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph.NodeKind.CLOUD)
                .findFirst().orElseThrow().nodeId();
    }

    // ------------------------------------------------------------------ the database

    public long count(String sql, Object... values) throws SQLException {
        try (Connection db = fixture.migrateConnection(); PreparedStatement query = db.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) query.setObject(i + 1, values[i]);
            try (var rows = query.executeQuery()) {
                rows.next();
                return rows.getLong(1);
            }
        }
    }

    /** Rows of every table of the schema. */
    public Map<String, Long> rowsOfEveryTable() throws SQLException {
        Map<String, Long> rows = new HashMap<>();
        try (Connection db = fixture.migrateConnection(); var statement = db.createStatement()) {
            List<String> tables = new ArrayList<>();
            try (var names = statement.executeQuery("select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace "
                    + "where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relispartition")) {
                while (names.next()) tables.add(names.getString(1));
            }
            for (String table : tables) {
                try (var one = statement.executeQuery("select count(*) from \"" + table + "\"")) {
                    one.next();
                    rows.put(table, one.getLong(1));
                }
            }
        }
        return rows;
    }

    @Override
    public void close() throws IOException {
        context.close();
        fixture.close();
        try (var paths = Files.walk(work)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        }
    }
}
