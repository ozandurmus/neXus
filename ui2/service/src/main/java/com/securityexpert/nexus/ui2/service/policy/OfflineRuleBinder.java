package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import org.springframework.stereotype.Service;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Binds the rows of an uploaded log to stored policies by rule identity (ROU ledger amendment D17), so the operator selects no policy.
 *
 * <p>The mapping names a {@code rule} column (Check Point {@code rule_uid}, Palo Alto {@code Rule UUID}) and may name a {@code layer}
 * column (Check Point {@code layer_uuid}) and a {@code device} column (Palo Alto firewall {@code Serial Number}). Each row is given to
 * the one stored policy whose rule has exactly that uuid ({@link OfflineRuleIndex}); the gateway, hostname and address columns are
 * never read for binding. A row is counted, not attributed, when its rule is in no stored policy, in two different policies that the
 * firewall's own assignment cannot tell apart, or when it carries no rule identity. The rows of each policy are collected in memory
 * (never on disk, as {@link OfflineCsv} promises) and handed unchanged to {@link OfflineAnalysis}.
 */
@Service
public final class OfflineRuleBinder {
    /** The distinct (rule, layer, firewall) combinations resolved per upload; a bound on the lookup memo, not on rows. */
    static final int MAX_DISTINCT_IDENTITIES = 500_000;
    private static final Pattern COUNT = Pattern.compile("[0-9]{1,10}");
    public static final List<String> OUTCOMES = List.of("RESOLVED", "RESOLVED_NEWEST", "RESOLVED_BY_DEVICE", "RULE_NOT_IN_ANY_SNAPSHOT",
        "AMBIGUOUS", "RULE_IDENTITY_MISSING", "ROW_UNREADABLE");

    private final PolicyQueryService policies;
    private final Map<String, OfflineRuleIndex.Contribution> contributions = new ConcurrentHashMap<>();
    private volatile PolicyFirewallNames firewalls;

    public OfflineRuleBinder(PolicyQueryService policies) { this.policies = policies; }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setDeviceRepository(DeviceRepository devices) { this.firewalls = devices == null ? null : new PolicyFirewallNames(devices); }

    /** The rows of one policy, as CSV text with the upload's own header, and how many rows and flows they carry. */
    public static final class Bucket {
        public final String policyId;
        private ByteArrayOutputStream csv = new ByteArrayOutputStream();
        public long rows, flows;
        Bucket(String policyId) { this.policyId = policyId; }
        /** The collected rows; taken once, after which the bucket holds nothing. */
        public byte[] take() { byte[] bytes = csv.toByteArray(); csv = null; return bytes; }
    }
    /** Buckets by policy id, and counters by outcome (rows and flows). Counters carry no identity value. */
    public record Result(Map<String, Bucket> buckets, Map<String, Long> rows, Map<String, Long> flows, long totalRows, long totalFlows, int storedPolicies) {
        public long attributedRows() { return rows.get("RESOLVED") + rows.get("RESOLVED_NEWEST") + rows.get("RESOLVED_BY_DEVICE"); }
    }

    /** True when the mapping names a rule column: the only case in which the policy needs no selection. */
    public static boolean bindable(Map<String, String> mapping) { return mapping != null && mapping.containsKey("rule"); }

    public Result bind(InputStream input, Map<String, String> mapping) throws IOException {
        var csv = new OfflineCsv(input, OfflineCsv.MAX_BYTES);
        var headers = csv.next();
        var columns = OfflineCsv.mapping(headers, mapping);
        if (!columns.containsKey("rule")) throw new IllegalArgumentException("POLICY_REQUIRED: map the rule column, or choose the policy");
        int rule = columns.get("rule"); Integer layer = columns.get("layer"), device = columns.get("device"), count = columns.get("count");
        var index = new OfflineRuleIndex(policies, contributions);
        var rows = new LinkedHashMap<String, Long>(); var flows = new LinkedHashMap<String, Long>();
        for (String outcome : OUTCOMES) { rows.put(outcome, 0L); flows.put(outcome, 0L); }
        var buckets = new LinkedHashMap<String, Bucket>();
        var memo = new HashMap<String, OfflineRuleIndex.Resolution>();
        byte[] header = line(headers);
        long total = 0, totalFlows = 0;
        List<String> row;
        while ((row = csv.next()) != null) {
            if (++total > OfflineCsv.MAX_ROWS) throw new IllegalArgumentException("CSV_ROW_LIMIT: maximum 2000000 rows");
            if (Thread.currentThread().isInterrupted()) throw new IOException("ANALYSIS_INTERRUPTED");
            if (row.size() != headers.size()) { rows.merge("ROW_UNREADABLE", 1L, Long::sum); flows.merge("ROW_UNREADABLE", 1L, Long::sum); totalFlows++; continue; }
            long weight = 1;
            if (count != null) { String value = row.get(count); weight = COUNT.matcher(value).matches() ? Long.parseLong(value) : 0; }
            totalFlows += weight;
            String uuid = row.get(rule);
            if (uuid.isEmpty()) { tally(rows, flows, "RULE_IDENTITY_MISSING", weight); continue; }
            String layerValue = layer == null || row.get(layer).isEmpty() ? null : row.get(layer);
            String serial = device == null || row.get(device).isEmpty() ? null : row.get(device);
            String key = uuid.length() + ":" + uuid + (layerValue == null ? "" : "|" + layerValue.length() + ":" + layerValue) + (serial == null ? "" : "#" + serial);
            var resolution = memo.get(key);
            if (resolution == null) {
                if (memo.size() >= MAX_DISTINCT_IDENTITIES) throw new IllegalArgumentException("AGGREGATE_LIMIT: maximum 500000 distinct rule identities; split the sample");
                resolution = index.resolve(uuid, layerValue, deviceOf(serial));
                memo.put(key, resolution);
            }
            tally(rows, flows, resolution.outcome().name(), weight);
            if (!resolution.bound()) continue;
            var bucket = buckets.get(resolution.policyId());
            if (bucket == null) {
                bucket = new Bucket(resolution.policyId()); buckets.put(resolution.policyId(), bucket);
                bucket.csv.write(header);
            }
            bucket.rows++; bucket.flows += weight;
            bucket.csv.write(line(row));
        }
        if (total == 0) throw new IllegalArgumentException("CSV_EMPTY: at least one data row is required");
        return new Result(buckets, rows, flows, total, totalFlows, index.policies);
    }

    private static void tally(Map<String, Long> rows, Map<String, Long> flows, String outcome, long weight) {
        rows.merge(outcome, 1L, Long::sum); flows.merge(outcome, weight, Long::sum);
    }

    /** The enrolled device of a firewall serial: exact whole-value equality with the inventory serial; null when none or not unique. */
    private String deviceOf(String serial) {
        var names = firewalls;
        if (serial == null || names == null) return null;
        Object id = names.selector(serial).get("deviceId");
        return id instanceof String text && !text.isEmpty() ? text : null;
    }

    /** One CSV record, quoted only where a field needs it, ended with a line feed. */
    private static byte[] line(List<String> fields) {
        var out = new StringBuilder();
        for (int i = 0; i < fields.size(); i++) {
            if (i > 0) out.append(',');
            String value = fields.get(i);
            if (value.indexOf(',') >= 0 || value.indexOf('"') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0)
                out.append('"').append(value.replace("\"", "\"\"")).append('"');
            else out.append(value);
        }
        return out.append('\n').toString().getBytes(StandardCharsets.UTF_8);
    }
}
