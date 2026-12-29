package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Optional;

/**
 * One configuration or commit lock. An empty {@code location} means the answer did not say where it is held: it has to be
 * taken as covering everything.
 *
 * @param elements the element names of the listed entry as {@link PanAnswerShape} words them, never a value
 */
public record PanLock(String holder, Optional<String> location, Optional<String> comment, String elements) {

    @Override
    public String toString() {
        return "PanLock[redacted]";
    }
}
