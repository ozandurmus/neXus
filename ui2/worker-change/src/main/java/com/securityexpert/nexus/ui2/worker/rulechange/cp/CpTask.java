package com.securityexpert.nexus.ui2.worker.rulechange.cp;

/** The state of one task. Only {@code SUCCEEDED} is success; every word not known here is {@code UNKNOWN}. */
public record CpTask(String id, State state) {

    public enum State {
        IN_PROGRESS, SUCCEEDED, PARTIALLY_SUCCEEDED, FAILED, UNKNOWN;

        static State of(String status) {
            return switch (status) {
                case "in progress" -> IN_PROGRESS;
                case "succeeded" -> SUCCEEDED;
                case "partially succeeded" -> PARTIALLY_SUCCEEDED;
                case "failed" -> FAILED;
                default -> UNKNOWN;
            };
        }
    }

    public boolean ended() {
        return state == State.SUCCEEDED || state == State.PARTIALLY_SUCCEEDED || state == State.FAILED;
    }
}
