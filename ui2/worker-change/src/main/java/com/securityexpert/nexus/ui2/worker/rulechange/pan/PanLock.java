package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Optional;

/**
 * One configuration or commit lock. An empty {@code location} means the answer did not say where it is held: it has to be
 * taken as covering everything.
 */
public record PanLock(String holder, Optional<String> location, Optional<String> comment) {

    @Override
    public String toString() {
        return "PanLock[redacted]";
    }
}
