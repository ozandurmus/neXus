package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S4 count storage contract section 11, row S4-18 (FROZEN 2026-12-17): no code path of the insight-count feature issues
 * a device command or reads a device. The writer reads stored snapshots through the query service and writes the two V411 tables; the
 * counting logic is pure; the read reads the two tables and the snapshot metadata. So none of the feature classes may depend on a device
 * transport, a capability gate, the job engine, a worker package, a credential type, the network or a process.
 *
 * <p>Vacuity guard: every feature class must be found, otherwise a rename would leave this fence proving nothing.</p>
 */
class PolicyInsightCountsNoDeviceAccessFenceTest {

    /** The feature's classes: the repository, the counting logic, the writer tick, the reads (one package, the fleet) and the shared background lock. */
    private static final Set<String> FEATURE = Set.of("PolicyInsightCountRepository", "PolicyInsightCounts", "PolicyInsightCountWriter",
        "PolicyInsightCountReader", "PolicyInsightFleetReader", "PolicyBackgroundLock");

    private static final List<String> FORBIDDEN_PACKAGES = List.of("com.securityexpert.nexus.ui2.worker.", "com.securityexpert.nexus.ui2.jobs.",
        "com.securityexpert.nexus.ui2.capability.", "com.securityexpert.nexus.ui2.scheduler.", "java.net.", "javax.net.", "java.nio.channels.",
        "com.jcraft.", "org.apache.sshd.", "org.apache.http.", "java.net.http.");
    private static final Pattern FORBIDDEN_NAMES = Pattern.compile(
        ".*(Transport|GateRegistry|Ssh|Credential|DeviceCommand|CommandGate|ProcessBuilder|HttpClient).*");

    @Test
    void theInsightCountFeatureNeverReachesADeviceACredentialOrTheNetwork() {
        var found = new TreeSet<String>();
        var violations = new TreeSet<String>();
        for (JavaClass c : Ui2ArchitectureTest.productionClasses()) {
            String simple = c.getName().substring(c.getName().lastIndexOf('.') + 1).split("\\$")[0];
            if (!FEATURE.contains(simple)) continue;
            found.add(simple);
            for (Dependency dependency : c.getDirectDependenciesFromSelf()) {
                String target = dependency.getTargetClass().getName();
                boolean forbiddenPackage = FORBIDDEN_PACKAGES.stream().anyMatch(target::startsWith);
                boolean forbiddenName = FORBIDDEN_NAMES.matcher(target.substring(target.lastIndexOf('.') + 1)).matches();
                boolean runtimeExec = target.equals("java.lang.Runtime") || target.equals("java.lang.ProcessBuilder") || target.equals("java.lang.Process");
                if (forbiddenPackage || forbiddenName || runtimeExec) violations.add(simple + " -> " + target);
            }
        }
        assertEquals(new TreeSet<>(FEATURE), found, "vacuous: a feature class was not imported");
        assertTrue(violations.isEmpty(), "the insight-count feature must not reach a device, a credential or the network: " + violations);
    }
}
