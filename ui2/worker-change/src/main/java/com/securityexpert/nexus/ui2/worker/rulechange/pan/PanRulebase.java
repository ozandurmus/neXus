package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.Objects;

/** The pre or post security rulebase of one device group; shared, NAT and default rules cannot be named. */
public record PanRulebase(String deviceGroup, Position position) {

    public enum Position {
        PRE("pre-rulebase"),
        POST("post-rulebase");

        private final String node;

        Position(String node) {
            this.node = node;
        }

        String node() {
            return node;
        }
    }

    public PanRulebase {
        Objects.requireNonNull(deviceGroup, "deviceGroup");
        Objects.requireNonNull(position, "position");
        if (deviceGroup.isEmpty()) {
            throw new IllegalArgumentException("empty device group name");
        }
    }

    @Override
    public String toString() {
        return "PanRulebase[" + position + "]";
    }
}
