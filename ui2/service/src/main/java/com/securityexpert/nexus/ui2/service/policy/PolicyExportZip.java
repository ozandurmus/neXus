package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * {@code export.zip}: every stored policy as the rules CSV of the single-policy download (same renderer, NAT rulebases as rows)
 * and {@code index.csv}. One policy is read, rendered and written at a time, without a temporary file; a CSV is complete in
 * memory before its entry starts, so a policy that cannot be rendered leaves no half file and is named in the index with the
 * reason.
 */
final class PolicyExportZip {
    static final String INDEX = "index.csv";
    static final String INDEX_HEADER = "Manager,Domain or device group,Policy,Rules,Disabled,Blocking (enabled deny rules),Read at,File,Note\r\n";
    private final PolicyQueryService policies;
    private final RouRuleLedgerView ledger;

    PolicyExportZip(PolicyQueryService policies, RouRuleLedgerView ledger) { this.policies = policies; this.ledger = ledger; }

    void write(OutputStream out, List<PolicySnapshot.Metadata> catalog, boolean masked, boolean contents, int days) throws IOException {
        StringBuilder index = new StringBuilder(INDEX_HEADER);
        var zip = new ZipOutputStream(out, StandardCharsets.UTF_8);
        int number = 0;
        for (var metadata : catalog) {
            number++;
            String manager = "UNKNOWN", domain = "UNKNOWN", policy = "UNKNOWN", file = "", note = "";
            Object rules = "UNKNOWN", disabled = "UNKNOWN", blocking = "UNKNOWN";
            byte[] body = null;
            try {
                Map<String, Object> view = policies.metadata(metadata);
                if (masked) view = policies.maskedForReport(view);
                manager = String.valueOf(view.get("sourceName"));
                domain = String.valueOf(view.get("containerName"));
                policy = String.valueOf(view.get("name"));
                var snapshot = policies.find(metadata.id()).orElse(null);
                if (snapshot == null) note = "Not rendered: the stored policy was not found";
                else {
                    int[] counts = counts(snapshot);
                    rules = counts[0]; disabled = counts[1]; blocking = counts[2];
                    String id = metadata.id();
                    var csv = policies.rulesCsv(snapshot, "", masked, "", days, "", "",
                        ledger == null ? null : ids -> ledger.rulesForPolicy(id, ids), "", contents);
                    body = csv.body();
                    note = Stream.of(String.valueOf(view.getOrDefault("deliveryNote", "")),
                        csv.capped() ? "The file holds only the first rules" : "",
                        csv.cellsCut() ? "Some contents cells left members out" : "",
                        snapshot.ruleComplete() ? "" : "Stored policy is incomplete").filter(s -> !s.isEmpty()).collect(Collectors.joining("; "));
                }
            } catch (RuntimeException | StackOverflowError failed) {
                body = null;
                note = "Not rendered: the stored policy could not be read or rendered";
            }
            if (body != null) {
                file = fileName(number, manager, domain, policy);
                zip.putNextEntry(new ZipEntry(file));
                zip.write(body);
                zip.closeEntry();
                zip.flush();
            }
            index.append(Stream.of(manager, domain, policy, rules, disabled, blocking, metadata.collectedAt(), file, note)
                .map(PolicyQueryService::csvCell).collect(Collectors.joining(","))).append("\r\n");
        }
        zip.putNextEntry(new ZipEntry(INDEX));
        zip.write(index.toString().getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
        zip.finish();
    }

    /** Rules, disabled rules and enabled access rules whose action denies. */
    private static int[] counts(PolicySnapshot snapshot) {
        int rules = 0, disabled = 0, blocking = 0;
        for (var section : snapshot.sections()) {
            boolean access = PolicySnapshot.rulebaseKind(snapshot.metadata(), section) == PolicySnapshot.RulebaseKind.ACCESS;
            for (var rule : section.rules()) {
                rules++;
                if (Boolean.FALSE.equals(rule.enabled())) disabled++;
                else if (access && "DENY".equals(PolicyNormalization.actionClass(rule.action()))) blocking++;
            }
        }
        return new int[] {rules, disabled, blocking};
    }

    /** A flat, portable entry name; the running number keeps it unique. */
    static String fileName(int number, String manager, String domain, String policy) {
        String words = (manager + "_" + domain + "_" + policy).replaceAll("[^\\p{L}\\p{N}._ -]", "_");
        if (words.length() > 120) words = words.substring(0, 120);
        return String.format(Locale.ROOT, "%03d_%s.csv", number, words);
    }
}
