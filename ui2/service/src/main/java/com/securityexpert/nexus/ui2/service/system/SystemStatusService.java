package com.securityexpert.nexus.ui2.service.system;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.jooq.Record;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqRetentionQueries;

/**
 * Administration › System (Product Owner, 2026-09-22: "a service view -- which pods, their states, what they
 * consume, like top").
 * <ul>
 * <li>Pods: the Kubernetes API of the pod's own namespace, read with the pod's service account (a namespaced,
 * read-only Role: pods list, metrics list) -- phase, readiness, restarts, age, image digest, CPU and memory
 * use and limits. No write verb exists on that Role.</li>
 * <li>Storage: the artefact store (bytes from the manifests, and the volume's own free space), the
 * configuration evidence, and the database size.</li>
 * </ul>
 * When the service account or the metrics API is unavailable the answer says so; nothing is estimated.
 */
@Service
public class SystemStatusService {

    private static final Path SA_DIR = Path.of("/var/run/secrets/kubernetes.io/serviceaccount");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final TransactionBoundary transactionBoundary;
    private final com.securityexpert.nexus.ui2.persistence.device.DeviceRepository deviceRepository;
    private final DiskHeadroomService diskHeadroom;

    public SystemStatusService(TransactionBoundary transactionBoundary,
            com.securityexpert.nexus.ui2.persistence.device.DeviceRepository deviceRepository,
            DiskHeadroomService diskHeadroom) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
        this.deviceRepository = Objects.requireNonNull(deviceRepository, "deviceRepository");
        this.diskHeadroom = Objects.requireNonNull(diskHeadroom, "diskHeadroom");
    }

    /**
     * Pod and storage answers are read-mostly and expensive to build (the Kubernetes API, then a dozen counts); the
     * top-bar health light reads pods on every screen. Both are served from a snapshot refreshed in the background
     * every {@value #PODS_FRESH_SECONDS} / {@value #STORAGE_FRESH_SECONDS} s while somebody reads them; the body
     * states its own age ({@code read_at}, {@code cache_age_seconds}, {@code refresh_every_seconds}).
     */
    static final int PODS_FRESH_SECONDS = 10;
    static final int STORAGE_FRESH_SECONDS = 30;
    private final BackgroundSnapshot<Map<String, Object>> podsSnapshot = new BackgroundSnapshot<>("system-pods",
            this::readPods, Duration.ofSeconds(PODS_FRESH_SECONDS), Duration.ofMinutes(5));
    private final BackgroundSnapshot<Map<String, Object>> storageSnapshot = new BackgroundSnapshot<>("system-storage",
            this::readStorage, Duration.ofSeconds(STORAGE_FRESH_SECONDS), Duration.ofMinutes(5));

    public Map<String, Object> pods() {
        return withAge(podsSnapshot.get(), PODS_FRESH_SECONDS);
    }

    public Map<String, Object> storage() {
        return withAge(storageSnapshot.get(), STORAGE_FRESH_SECONDS);
    }

    /** The owner kinds of the product's own long-running service pods; a Job's pod (CI, e2e, one-off) is none of them. */
    private static final java.util.Set<String> SERVICE_OWNER_KINDS = java.util.Set.of("ReplicaSet", "StatefulSet", "DaemonSet");

    /**
     * The pod answer a customer role sees (PO 2026-12-07): only the product's own long-running service pods. Scheduled
     * runs, CI and end-to-end test pods and one-off Jobs are engineering surfaces, listed for the aiview persona alone, so
     * a failed test job can never reach the customer's view of the product's health. Does not change the snapshot.
     */
    public static Map<String, Object> serviceView(Map<String, Object> body) {
        Object pods = body.get("pods");
        if (!(pods instanceof List<?> rows)) return body;
        Map<String, Object> view = new LinkedHashMap<>(body);
        view.put("pods", rows.stream().filter(row -> row instanceof Map<?, ?> m
                && m.get("owner_kind") instanceof String kind && SERVICE_OWNER_KINDS.contains(kind)).toList());
        return view;
    }

    private static Map<String, Object> withAge(BackgroundSnapshot.Value<Map<String, Object>> snapshot, int refreshEvery) {
        Map<String, Object> body = new LinkedHashMap<>(snapshot.value());
        body.put("cache_age_seconds", Math.max(0, Duration.between(snapshot.computedAt(), Instant.now()).toSeconds()));
        body.put("refresh_every_seconds", refreshEvery);
        return body;
    }

    /** Reads the pods now (the snapshot's compute; package-visible for tests). */
    Map<String, Object> readPods() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("read_at", Instant.now().toString());
        // Current disk usage against the headroom thresholds; present on every answer, also when pods cannot be read.
        body.put("disk", diskHeadroom.payload());
        body.put("quarantined_by_role", transactionBoundary.inTransaction(db -> db.fetch(
            "select owner_role as owner,count(*) as quarantined_permits from ("
            + "select owner_role from endpoint_admission where state='QUARANTINED' union all "
            + "select owner_role from runtime_task_lease where state='QUARANTINED') permits "
            + "group by owner_role order by owner_role").intoMaps()));
        if (!Files.exists(SA_DIR.resolve("token"))) {
            body.put("available", false);
            body.put("reason", "the service runs without a Kubernetes service account token; pod status cannot be read");
            body.put("pods", List.of());
            return body;
        }
        try {
            String namespace = Files.readString(SA_DIR.resolve("namespace")).strip();
            HttpClient client = client();
            JsonNode pods = get(client, "/api/v1/namespaces/" + namespace + "/pods");
            Map<String, JsonNode> usage = new HashMap<>();
            String metricsNote = null;
            try {
                JsonNode metrics = get(client, "/apis/metrics.k8s.io/v1beta1/namespaces/" + namespace + "/pods");
                for (JsonNode item : metrics.path("items")) {
                    usage.put(item.path("metadata").path("name").asText(), item);
                }
            } catch (IOException e) {
                metricsNote = "CPU and memory use are unavailable: " + e.getMessage();
            }
            List<Map<String, Object>> rows = new ArrayList<>();
            for (JsonNode pod : pods.path("items")) {
                rows.add(podRow(pod, usage.get(pod.path("metadata").path("name").asText())));
            }
            rows.sort((a, b) -> String.valueOf(a.get("name")).compareTo(String.valueOf(b.get("name"))));
            body.put("available", true);
            body.put("namespace", namespace);
            body.put("metrics_note", metricsNote);
            body.put("pods", rows);
            body.put("modules", moduleHealth(rows));
            long unmapped = transactionBoundary.inTransaction(db -> db.fetchOne("select count(*) from jobs "
                + "where state='REQUESTED' and (job_type is distinct from capability_id or ui2_job_module(capability_id) is null)").get(0, Long.class));
            body.put("unmapped_queued_jobs", unmapped);
            if (unmapped > 0) System.getLogger(SystemStatusService.class.getName()).log(System.Logger.Level.WARNING,
                "JOB_OWNER_NOT_EVALUABLE queued={0}", unmapped);
            body.put("endpoint_admission", transactionBoundary.inTransaction(db -> db.fetch(
                "select owner_role,purpose_class,state,count(*) as count,extract(epoch from (now()-min(requested_at))) as oldest_age_seconds "
                + "from endpoint_admission group by owner_role,purpose_class,state order by owner_role,purpose_class,state")
                .stream().map(record -> Map.of("role", record.get("owner_role", String.class),
                    "purpose", record.get("purpose_class", String.class), "state", record.get("state", String.class),
                    "count", record.get("count", Long.class), "oldest_age_seconds", record.get("oldest_age_seconds", Double.class))).toList()));
        } catch (IOException | InterruptedException | RuntimeException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            body.put("available", false);
            body.put("reason", "the Kubernetes API could not be read: " + e.getMessage());
            body.put("pods", List.of());
        }
        return body;
    }

    private List<Map<String, Object>> moduleHealth(List<Map<String, Object>> pods) {
        return transactionBoundary.inTransaction(db -> {
            List<Map<String, Object>> modules = new ArrayList<>();
            // One pass over the few jobs that were ever deferred (247 of 49.7 k on 2026-11-14), not a full jobs
            // scan per module (10 x ~100 ms).
            Map<String, Long> deferralsByModule = new HashMap<>();
            for (Record r : db.fetch("select ui2_job_module(capability_id) as module, sum(admission_deferrals) as deferrals "
                    + "from jobs where admission_deferrals > 0 group by 1")) {
                if (r.get("module", String.class) != null) {
                    deferralsByModule.put(r.get("module", String.class), r.get("deferrals", Long.class));
                }
            }
            for (Record control : db.fetch("select module,effective_owner,drain_requested,drain_generation,drain_ack_generation,extract(epoch from (now()-drain_requested_at)) as drain_age_seconds,pool_active,pool_idle,pool_pending,pool_timeouts,pool_wait_nanos,admission_wait_ms,admission_grants,"
                    + "(select owner_heartbeat_at>now()-interval '60 seconds' from module_runtime_control owner where owner.module=module_runtime_control.effective_owner) as live from module_runtime_control order by module")) {
                String module = control.get("module", String.class);
                String owner = control.get("effective_owner", String.class);
                var queued = db.fetchOne("select count(*),extract(epoch from (now()-min(submitted_at))) from jobs "
                    + "where state='REQUESTED' and ui2_job_module(capability_id)={0}", module);
                long depth = queued.get(0, Long.class);
                String component = owner.equals("general") ? "worker" : owner;
                long ready = pods.stream().filter(row -> component.equals(row.get("component"))
                    && "Running".equals(row.get("phase")) && "1/1".equals(row.get("ready"))).count();
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("module", module); row.put("owner", owner); row.put("ready_pods", ready);
                row.put("queued", depth); row.put("oldest_age_seconds", queued.get(1, Double.class));
                row.put("draining", control.get("drain_requested", Boolean.class));
                for (String field : List.of("pool_active", "pool_idle", "pool_pending", "pool_timeouts", "pool_wait_nanos", "admission_wait_ms", "admission_grants"))
                    row.put(field, control.get(field));
                row.put("owner_live", Boolean.TRUE.equals(control.get("live", Boolean.class)));
                row.put("admission_timeouts", deferralsByModule.getOrDefault(module, 0L));
                boolean live = Boolean.TRUE.equals(control.get("live", Boolean.class));
                String alert = consumerAlert(module, depth, ready, live,
                    Boolean.TRUE.equals(control.get("drain_requested", Boolean.class)), control.get("drain_age_seconds", Double.class));
                if (alert != null) {
                    row.put("alert", alert);
                    System.getLogger(SystemStatusService.class.getName()).log(System.Logger.Level.WARNING,
                        "{0} queued={1}", alert, depth);
                }
                row.put("permits", db.fetchOne("select count(*) from endpoint_admission where owner_role={0} and state='LEASED'", owner).get(0, Long.class));
                row.put("quarantined_permits", db.fetchOne("select (select count(*) from endpoint_admission where owner_role={0} and state='QUARANTINED') "
                    + "+ (select count(*) from runtime_task_lease where owner_role={0} and state='QUARANTINED')", owner).get(0, Long.class));
                modules.add(row);
            }
            return modules;
        });
    }

    /** A drain older than this is a stuck cutover, no longer a rollout in progress. */
    static final long STUCK_DRAIN_SECONDS = 30 * 60;

    /**
     * The alert for one module row, or null. A drain suppresses the missing-consumer alert only while it is recent;
     * after {@link #STUCK_DRAIN_SECONDS} the suppression ends and a STUCK_DRAIN alert names the state, so a failed
     * cutover that left a drain fence can never hide itself (2026-10-05 class of incident).
     */
    static String consumerAlert(String module, long depth, long ready, boolean live, boolean draining, Double drainAgeSeconds) {
        boolean stuck = draining && drainAgeSeconds != null && drainAgeSeconds > STUCK_DRAIN_SECONDS;
        boolean consumerMissing = depth > 0 && (ready == 0 || !live);
        if ((module.equals("policy") || module.equals("backup")) && consumerMissing && (!draining || stuck)) {
            return module.toUpperCase(java.util.Locale.ROOT) + "_CONSUMER_MISSING";
        }
        return stuck ? "STUCK_DRAIN" : null;
    }

    static Map<String, Object> podRow(JsonNode pod, JsonNode usage) {
        Map<String, Object> row = new LinkedHashMap<>();
        JsonNode meta = pod.path("metadata");
        JsonNode status = pod.path("status");
        String name = meta.path("name").asText();
        row.put("name", name);
        row.put("component", meta.path("labels").path("app.kubernetes.io/component").asText(componentOf(name)));
        row.put("phase", status.path("phase").asText());
        // What runs the pod (2026-11-14): the controlling owner's kind and name (ReplicaSet, StatefulSet, DaemonSet, Job;
        // null for a bare pod) and when the pod was created. The top-bar health light uses them to tell a service pod
        // from a scheduled CronJob run and from a one-off Job, whose finished pods stay listed after they end.
        JsonNode controller = null;
        for (JsonNode ref : meta.path("ownerReferences")) {
            if (controller == null || ref.path("controller").asBoolean()) {
                controller = ref;
            }
        }
        row.put("owner_kind", controller == null ? null : controller.path("kind").asText(null));
        row.put("owner_name", controller == null ? null : controller.path("name").asText(null));
        row.put("created_at", meta.path("creationTimestamp").asText(null));
        int ready = 0;
        int total = 0;
        int restarts = 0;
        String waiting = null;
        String image = null;
        for (JsonNode cs : status.path("containerStatuses")) {
            total++;
            if (cs.path("ready").asBoolean()) {
                ready++;
            }
            restarts += cs.path("restartCount").asInt();
            if (cs.path("state").has("waiting")) {
                waiting = cs.path("state").path("waiting").path("reason").asText();
            }
            image = cs.path("imageID").asText(cs.path("image").asText());
        }
        row.put("ready", ready + "/" + total);
        row.put("restarts", restarts);
        row.put("state", waiting != null ? waiting : status.path("phase").asText());
        String started = status.path("startTime").asText(null);
        row.put("started_at", started);
        row.put("image_digest", image == null ? null : image.contains("sha256:")
                ? image.substring(image.indexOf("sha256:"), Math.min(image.length(), image.indexOf("sha256:") + 19)) : image);
        long cpuLimit = 0;
        long memLimit = 0;
        for (JsonNode c : pod.path("spec").path("containers")) {
            cpuLimit += milliCpu(c.path("resources").path("limits").path("cpu").asText(""));
            memLimit += bytes(c.path("resources").path("limits").path("memory").asText(""));
        }
        row.put("cpu_limit_millicores", cpuLimit == 0 ? null : cpuLimit);
        row.put("memory_limit_bytes", memLimit == 0 ? null : memLimit);
        if (usage != null) {
            long cpu = 0;
            long mem = 0;
            for (JsonNode c : usage.path("containers")) {
                cpu += milliCpu(c.path("usage").path("cpu").asText(""));
                mem += bytes(c.path("usage").path("memory").asText(""));
            }
            row.put("cpu_millicores", cpu);
            row.put("memory_bytes", mem);
        } else {
            row.put("cpu_millicores", null);
            row.put("memory_bytes", null);
        }
        return row;
    }

    private static String componentOf(String podName) {
        String[] parts = podName.split("-");
        return parts.length > 1 ? parts[1] : podName;
    }

    static long milliCpu(String quantity) {
        if (quantity == null || quantity.isBlank()) {
            return 0;
        }
        if (quantity.endsWith("n")) {
            return Long.parseLong(quantity.substring(0, quantity.length() - 1)) / 1_000_000;
        }
        if (quantity.endsWith("u")) {
            return Long.parseLong(quantity.substring(0, quantity.length() - 1)) / 1_000;
        }
        if (quantity.endsWith("m")) {
            return Long.parseLong(quantity.substring(0, quantity.length() - 1));
        }
        return Math.round(Double.parseDouble(quantity) * 1000);
    }

    static long bytes(String quantity) {
        if (quantity == null || quantity.isBlank()) {
            return 0;
        }
        String[][] units = {{"Ki", "1024"}, {"Mi", "1048576"}, {"Gi", "1073741824"}, {"Ti", "1099511627776"},
                {"k", "1000"}, {"M", "1000000"}, {"G", "1000000000"}};
        for (String[] u : units) {
            if (quantity.endsWith(u[0])) {
                return Math.round(Double.parseDouble(quantity.substring(0, quantity.length() - u[0].length())) * Long.parseLong(u[1]));
            }
        }
        return Math.round(Double.parseDouble(quantity));
    }

    private static HttpClient client() throws IOException {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            try (var in = Files.newInputStream(SA_DIR.resolve("ca.crt"))) {
                int i = 0;
                for (var cert : cf.generateCertificates(in)) {
                    trust.setCertificateEntry("k8s-ca-" + i++, (X509Certificate) cert);
                }
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ssl = SSLContext.getInstance("TLSv1.3");  // TLSv1.3 context: same defaults as "TLS" (1.3 and 1.2); 1.0/1.1 stay off
            ssl.init(null, tmf.getTrustManagers(), null);
            return HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(5)).build();
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException("the cluster CA could not be loaded", e);
        }
    }

    private static JsonNode get(HttpClient client, String path) throws IOException, InterruptedException {
        String token = Files.readString(SA_DIR.resolve("token")).strip();
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://kubernetes.default.svc" + path))
                .header("Authorization", "Bearer " + token).timeout(Duration.ofSeconds(8)).GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException("HTTP " + response.statusCode() + " for " + path.replaceAll("/namespaces/[^/]+", "/namespaces/*"));
        }
        return JSON.readTree(response.body());
    }

    /** Stored artefacts only: a pruned artefact keeps its manifest row, so every backup_artefact read here is live-filtered. */
    Map<String, Object> readStorage() {
        String root = OverwatchEnv.getOrDefault("UI2_ARTEFACT_STORE_ROOT", "");
        Path rootPath = root.isBlank() ? null : Path.of(root);
        return storage(rootPath, null);
    }

    Map<String, Object> storage(Path rootPath, Long configuredQuotaBytes) {
        // Names as the device list serves them (observed hostname, else the discovery name) -- F21, 2026-09-23.
        Map<String, com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> summaries = new HashMap<>();
        deviceRepository.listRegistered().forEach(d -> summaries.put(d.deviceId(), d));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("read_at", Instant.now().toString());
        long[] manifestStoredBytes = {0L};
        transactionBoundary.inTransaction(dsl -> {
            List<Map<String, Object>> backups = new ArrayList<>();
            long backupBytes = 0L;
            for (Record r : dsl.fetch("select vendor, artefact_class, count(*) as artefacts, count(distinct device_id) as devices, "
                    + "coalesce(sum(ciphertext_bytes), 0) as stored_bytes, coalesce(sum(plaintext_bytes), 0) as original_bytes, "
                    + "min(created_at) as oldest, max(created_at) as newest from backup_artefact a where true"
                    + JooqRetentionQueries.andNotRemoved("a")
                    + " group by vendor, artefact_class order by vendor, artefact_class")) {
                Map<String, Object> row = new LinkedHashMap<>();
                Long rowStoredBytes = r.get("stored_bytes", Long.class);
                row.put("vendor", r.get("vendor", String.class));
                row.put("class", r.get("artefact_class", String.class));
                row.put("artefacts", r.get("artefacts", Long.class));
                row.put("devices", r.get("devices", Long.class));
                row.put("stored_bytes", rowStoredBytes);
                row.put("original_bytes", r.get("original_bytes", Long.class));
                row.put("oldest", ts(r.get("oldest", Timestamp.class)));
                row.put("newest", ts(r.get("newest", Timestamp.class)));
                backups.add(row);
                if (rowStoredBytes != null) {
                    backupBytes += rowStoredBytes;
                }
            }
            body.put("backups", backups);
            List<Map<String, Object>> top = new ArrayList<>();
            for (Record r : dsl.fetch("select b.device_id, d.observed_hostname as hostname, d.cluster_member_ref, count(*) as artefacts, "
                    + "sum(b.ciphertext_bytes) as stored_bytes from backup_artefact b left join devices d on d.device_id = b.device_id "
                    + "where true" + JooqRetentionQueries.andNotRemoved("b")
                    + " group by b.device_id, d.observed_hostname, d.cluster_member_ref order by stored_bytes desc limit 10")) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("device_id", r.get("device_id", String.class));
                var summary = summaries.get(r.get("device_id", String.class));
                row.put("hostname", summary == null ? r.get("hostname", String.class) : summary.observedHostname().orElse(null));
                row.put("cluster_member_ref", summary == null ? r.get("cluster_member_ref", String.class) : summary.clusterMemberRef().orElse(null));
                row.put("artefacts", r.get("artefacts", Long.class));
                row.put("stored_bytes", r.get("stored_bytes", Long.class));
                top.add(row);
            }
            body.put("top_devices", top);
            Record c = dsl.fetchOne("select count(*) as artefacts, coalesce(sum(ciphertext_bytes), 0) as stored_bytes "
                    + "from configuration_artefact");
            Map<String, Object> configuration = new LinkedHashMap<>();
            Long configStoredBytes = c.get("stored_bytes", Long.class);
            configuration.put("artefacts", c.get("artefacts", Long.class));
            configuration.put("stored_bytes", configStoredBytes);
            configuration.put("text_in_database_bytes", dsl.fetchOne(
                    "select coalesce(sum(octet_length(sanitized_text)), 0) from device_configuration_run").get(0, Long.class));
            body.put("configuration", configuration);
            body.put("database_bytes", dsl.fetchOne("select pg_database_size(current_database())").get(0, Long.class));
            manifestStoredBytes[0] = backupBytes + (configStoredBytes == null ? 0L : configStoredBytes);
            return null;
        });
        Map<String, Object> volume = new LinkedHashMap<>();
        if (rootPath != null && Files.isDirectory(rootPath)) {
            long diskUsedBytes = 0L;
            try {
                diskUsedBytes = FileArtefactStore.usedBytes(rootPath);
            } catch (RuntimeException ignored) {
                // Fall back to manifestStoredBytes if directory traversal fails.
            }
            long usedBytes = Math.max(manifestStoredBytes[0], diskUsedBytes);
            try {
                FileStore store = Files.getFileStore(rootPath);
                long totalBytes = store.getTotalSpace();
                volume.put("total_bytes", totalBytes);
                volume.put("usable_bytes", store.getUsableSpace());
                DiskVolumeReading reading = DiskVolumeReading.measured("artefact_store", store.getTotalSpace(),
                        store.getUnallocatedSpace(), store.getUsableSpace(), diskHeadroom.policy());
                volume.put("used_percent", reading.usedPercent());
                volume.put("level", reading.level().token());
                volume.put("note", "the artefact volume is a host-path volume: its size is the host disk's, not the 5 Gi the claim declares");
                long quotaBytes = configuredQuotaBytes != null
                        ? configuredQuotaBytes
                        : FileArtefactStore.resolveConfiguredQuotaBytes(System.getenv())
                                .orElseGet(() -> FileArtefactStore.defaultQuotaBytes(totalBytes));
                populateQuotaStatus(volume, usedBytes, quotaBytes);
            } catch (IOException e) {
                volume.put("note", "the artefact volume could not be measured: " + e.getMessage());
                long quotaBytes = configuredQuotaBytes != null
                        ? configuredQuotaBytes
                        : FileArtefactStore.resolveConfiguredQuotaBytes(System.getenv())
                                .orElse(FileArtefactStore.DEFAULT_MAX_QUOTA_BYTES);
                populateQuotaStatus(volume, usedBytes, quotaBytes);
            }
        } else {
            volume.put("note", "this pod has no artefact store mounted");
            long quotaBytes = configuredQuotaBytes != null
                    ? configuredQuotaBytes
                    : FileArtefactStore.resolveConfiguredQuotaBytes(System.getenv())
                            .orElse(FileArtefactStore.DEFAULT_MAX_QUOTA_BYTES);
            populateQuotaStatus(volume, manifestStoredBytes[0], quotaBytes);
        }
        body.put("artefact_volume", volume);
        return body;
    }

    private static void populateQuotaStatus(Map<String, Object> volume, long usedBytes, long quotaBytes) {
        long safeUsed = Math.max(0L, usedBytes);
        long safeQuota = Math.max(1L, quotaBytes);
        boolean nearLimit = FileArtefactStore.isNearLimit(safeUsed, safeQuota);
        boolean quotaExceeded = safeUsed >= safeQuota;
        long usagePercent = Math.min(100L, Math.round((100.0 * safeUsed) / safeQuota));
        volume.put("quota_bytes", safeQuota);
        volume.put("used_bytes", safeUsed);
        volume.put("remaining_bytes", Math.max(0L, safeQuota - safeUsed));
        volume.put("usage_percent", usagePercent);
        volume.put("near_limit", nearLimit);
        volume.put("quota_exceeded", quotaExceeded);
        if (quotaExceeded) {
            volume.put("warning", FileArtefactStore.QUOTA_EXCEEDED_REASON
                    + ": artefact store usage (" + safeUsed + " bytes) has reached or exceeded the enforced quota ("
                    + safeQuota + " bytes); new backup writes are refused until retention pruning or quota adjustment frees capacity");
        } else if (nearLimit) {
            long warnThresholdPct = Math.round(FileArtefactStore.NEAR_LIMIT_WARN_FRACTION * 100);
            volume.put("warning", FileArtefactStore.NEAR_QUOTA_WARNING_CODE
                    + ": artefact store usage (" + safeUsed + " of " + safeQuota + " bytes, " + usagePercent
                    + "%) has reached the " + warnThresholdPct + "% warning threshold");
        } else {
            volume.put("warning", null);
        }
    }

    private static String ts(Timestamp t) {
        return t == null ? null : t.toInstant().toString();
    }
}
