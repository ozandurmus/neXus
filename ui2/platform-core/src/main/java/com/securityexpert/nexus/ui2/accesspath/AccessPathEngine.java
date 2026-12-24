package com.securityexpert.nexus.ui2.accesspath;

/**
 * Where the path of one source-destination pair comes from. Tufin answers for now; an Overwatch path engine implements the
 * same interface once the devices in between are enrolled (PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md).
 * An engine is never an input to Trace.
 */
public interface AccessPathEngine {

    /** The source name every result carries, for example {@code TUFIN}. */
    String source();

    /** One pair. Both addresses are validated IPv4 literals and {@code service} is a value {@link AccessPathInput} accepts. */
    PathAnswer path(String sourceIp, String destinationIp, String service) throws Failure, InterruptedException;

    /**
     * The rule detail of an answer this engine gave. A rule that could not be read is reported as such by the returned
     * {@link RuleDetails}, not thrown; only a failure that {@link Failure#stopsRun() stops the run} is thrown.
     */
    default RuleDetails details(PathAnswer answer) throws Failure, InterruptedException {
        return RuleDetails.NOT_OFFERED;
    }

    /** Why a pair has no answer: a closed code word, never a message, an address or a response text. */
    final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;
        private final boolean stopsRun;

        /** {@code stopsRun}: asking for another pair would be wrong (refused credential, unproven endpoint). */
        public Failure(String code, boolean stopsRun) {
            super(code);
            this.code = code;
            this.stopsRun = stopsRun;
        }

        public String code() {
            return code;
        }

        public boolean stopsRun() {
            return stopsRun;
        }
    }
}
