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
 * Counter samples contract section 7, row CS-22 (FROZEN 2026-12-16): no code path of the counter-sample feature issues a device
 * command or reads a device. The sampling step reads only the snapshot already inside the publishing transaction and the two V406
 * tables; the read model reads the same two tables; the pruner deletes from them. So none of the four feature classes may depend on
 * a device transport, a capability gate, the job engine, a worker package, a credential type, the network or a process.
 *
 * <p>Vacuity guard: the four classes must be found, otherwise a rename would leave this fence proving nothing.</p>
 */
class PolicyCounterSamplesNoDeviceAccessFenceTest {

    /** The feature's classes: the repository, the pure window logic, the Insights read model and the pruner. */
    private static final Set<String> FEATURE = Set.of("PolicyCounterSampleRepository", "PolicyCounterSampleWindows",
        "PolicyInsightCounterSamples", "PolicyCounterSampleRetention");

    private static final List<String> FORBIDDEN_PACKAGES = List.of("com.securityexpert.nexus.ui2.worker.", "com.securityexpert.nexus.ui2.jobs.",
        "com.securityexpert.nexus.ui2.capability.", "com.securityexpert.nexus.ui2.scheduler.", "java.net.", "javax.net.", "java.nio.channels.",
        "com.jcraft.", "org.apache.sshd.", "org.apache.http.", "java.net.http.");
    private static final Pattern FORBIDDEN_NAMES = Pattern.compile(
        ".*(Transport|GateRegistry|Ssh|Credential|DeviceCommand|CommandGate|ProcessBuilder|HttpClient).*");

    @Test
    void theCounterSampleFeatureNeverReachesADeviceACredentialOrTheNetwork() {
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
        assertTrue(violations.isEmpty(), "the counter-sample feature must not reach a device, a credential or the network: " + violations);
    }
}
