package com.securityexpert.nexus.ui2.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.tngtech.archunit.core.domain.JavaClasses;

/**
 * {@code RULE_CHANGE_JOBS_CONTRACT} section 2: the Panorama rule change client, the class that can send a configuration
 * write for a rule, is used by the rule change module only, and it has no way in for a command, a path or XML text.
 */
class PanRuleChangeClientFenceTest {

    private static final String CLIENT = "..worker.rulechange.pan..";

    @Test
    void onlyTheRuleChangeModuleUsesThePanoramaClient() {
        JavaClasses classes = Ui2ArchitectureTest.productionClasses();
        assertTrue(classes.stream().anyMatch(c -> c.getSimpleName().equals("PanRuleChangeClient")));
        noClasses().that().resideOutsideOfPackage("..worker.rulechange..")
                .should().dependOnClassesThat().resideInAPackage(CLIENT)
                .check(classes);
    }
}
