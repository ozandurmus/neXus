package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

/**
 * Turns an unmapped controller response type into a work item instead of a failed build (PO decision 2026-12-15, Mythos
 * M-04, {@code docs/design/PO_DECISION_RECORD_2026_12_15_SECURITY_REVIEW_DECISIONS.md} section 4).
 *
 * <p>The test enumerates every controller handler's response type by reflection (all controllers of the service, not only
 * the routes the replay viewer can reach), unwraps {@code ResponseEntity}, {@code Optional}, collections, arrays and maps to
 * the concrete leaf types, and keeps the ones the masking advice does not list
 * ({@link ReplayViewerResponseMaskingArchTest#unmappedResponseTypes()}). At runtime such a type is never returned raw to
 * aiview: the advice masks it generically and raises a notification. This test writes the list to
 * {@code build/reports/masking/unmapped-response-types.txt} (type, then its routes) and fails <b>only</b> when the list
 * grows beyond {@value #ALLOWLIST}, the committed list of the types that are unmapped today. A type that disappears from
 * the list never fails the build.</p>
 *
 * <p><b>A new controller response type fails this test.</b> Fix it in one of two ways:</p>
 * <ol>
 *   <li><b>Add masking for the type</b> (preferred): the type then leaves the report. Either a self-masking wrapper (a record with {@code boolean masked} and {@code body}, an {@code instanceof} branch
 *       with the {@code if (!x.masked()) throw new IllegalStateException} guard in {@code PrivacyMaskingResponseBodyAdvice}),
 *       or a record the advice masks inside {@code maskObject} -- register it in {@code GENERIC_MASKED_DTOS} of
 *       {@link ReplayViewerResponseMaskingArchTest} with the test method that proves it pseudonymizes synthetic values, or,
 *       when it carries counts, booleans, enums and opaque ids only, in {@code IDENTITY_FREE_DTOS} there and in
 *       {@code IDENTITY_FREE_BODY_TYPES} of the advice.</li>
 *   <li><b>Or accept it as a work item</b>: add the type's binary name ({@code pkg.Outer$Inner}) as one line to the
 *       allowlist file. It stays masked generically at runtime and raises the once-per-hour notification until a lane maps
 *       it. When a lane maps a type that is on the allowlist, it deletes that type's line in the same change.</li>
 * </ol>
 */
class ResponseTypeMaskingCoverageTest {

    static final String ALLOWLIST = "architecture-tests/src/test/resources/masking/unmapped-response-types.allowlist";

    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    static SortedSet<String> allowlist() throws IOException {
        SortedSet<String> allowed = new TreeSet<>();
        for (String line : Files.readAllLines(ui2Root().resolve(ALLOWLIST))) {
            String entry = line.strip();
            if (!entry.isEmpty() && !entry.startsWith("#")) {
                allowed.add(entry);
            }
        }
        return allowed;
    }

    private static void writeReport(SortedMap<String, SortedSet<String>> unmapped, SortedSet<String> allowed) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("# Controller response types the masking advice does not list (PO 2026-12-15, M-04).");
        lines.add("# At runtime aiview gets them through the generic masking pass and a notification; each is a work item.");
        for (Map.Entry<String, SortedSet<String>> entry : unmapped.entrySet()) {
            lines.add(entry.getKey() + (allowed.contains(entry.getKey()) ? "  [allowlisted]" : "  [NEW]"));
            for (String route : entry.getValue()) {
                lines.add("    " + route);
            }
        }
        SortedSet<String> stale = new TreeSet<>(allowed);
        stale.removeAll(unmapped.keySet());
        for (String type : stale) {
            lines.add(type + "  [on the allowlist but no longer unmapped: delete its line]");
        }
        Path report = Paths.get(System.getProperty("user.dir"), "build", "reports", "masking", "unmapped-response-types.txt");
        Files.createDirectories(report.getParent());
        Files.write(report, lines);
    }

    @Test
    void unmappedResponseTypesDoNotGrowBeyondTheAllowlist() throws Exception {
        SortedMap<String, SortedSet<String>> unmapped = ReplayViewerResponseMaskingArchTest.unmappedResponseTypes();
        SortedSet<String> allowed = allowlist();
        writeReport(unmapped, allowed);

        assertTrue(ReplayViewerResponseMaskingArchTest.handlers().size() > 200,
                "controller handlers found: " + ReplayViewerResponseMaskingArchTest.handlers().size()
                        + " (a vacuous enumeration proves nothing)");
        SortedSet<String> grown = new TreeSet<>(unmapped.keySet());
        grown.removeAll(allowed);
        StringBuilder message = new StringBuilder("response types with no masking of the advice that are not on the allowlist ")
                .append(ALLOWLIST).append(": map them (see this test's class comment) or add them to the allowlist:");
        for (String type : grown) {
            message.append("\n  ").append(type).append("  <- ").append(unmapped.get(type));
        }
        assertEquals(new TreeSet<String>(), grown, message.toString());
    }
}
