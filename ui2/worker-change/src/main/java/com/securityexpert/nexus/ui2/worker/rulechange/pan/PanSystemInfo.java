package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Optional;

/** {@code show system info}, as far as a job shows it. */
public record PanSystemInfo(String model, String softwareVersion, Optional<String> hostname) {

    @Override
    public String toString() {
        return "PanSystemInfo[" + softwareVersion + "]";
    }
}
