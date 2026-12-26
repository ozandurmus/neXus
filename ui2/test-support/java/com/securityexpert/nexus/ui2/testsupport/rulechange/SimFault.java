package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.time.Duration;

/**
 * One fault, ordered for one request ({@link SimulatedManager#fault}). "Before" means the manager's state is not touched;
 * "after" means the change is made and only the answer is wrong. The job faults apply to the commit or publish that the
 * ordered request starts. Foreign locks, foreign edits, an account without write right and another certificate are not
 * faults of one answer: see the simulators and {@link SimulatedManager#beforeRequest}.
 */
public record SimFault(Type type, int httpStatus, String code, String message, Duration delay) {

    public enum Type {
        ANSWER_LOST_BEFORE, ANSWER_LOST_AFTER, SLOW, HTTP_ERROR_BEFORE, HTTP_ERROR_AFTER, ERROR_CODE,
        BROKEN_BODY_BEFORE, BROKEN_BODY_AFTER, JOB_FAILS, JOB_PARTLY, JOB_NEVER_ENDS
    }

    public static SimFault lostBefore() {
        return of(Type.ANSWER_LOST_BEFORE);
    }

    public static SimFault lostAfter() {
        return of(Type.ANSWER_LOST_AFTER);
    }

    /** The request is carried out at once; its answer leaves only after {@code delay}. */
    public static SimFault slow(Duration delay) {
        return new SimFault(Type.SLOW, 0, null, null, delay);
    }

    public static SimFault httpError(int status) {
        return new SimFault(Type.HTTP_ERROR_BEFORE, status, null, null, null);
    }

    public static SimFault httpErrorAfter(int status) {
        return new SimFault(Type.HTTP_ERROR_AFTER, status, null, null, null);
    }

    /** The vendor's own refusal: Panorama's numeric code, or Check Point's code word. Nothing is changed. */
    public static SimFault errorCode(String code, String message) {
        return new SimFault(Type.ERROR_CODE, 0, code, message, null);
    }

    public static SimFault brokenBodyBefore() {
        return of(Type.BROKEN_BODY_BEFORE);
    }

    public static SimFault brokenBodyAfter() {
        return of(Type.BROKEN_BODY_AFTER);
    }

    /** The job or task ends as failed; nothing reaches the running or published state. */
    public static SimFault jobFails() {
        return of(Type.JOB_FAILS);
    }

    /**
     * Only the first half of the changes (rounded down) reaches the running or published state. Check Point: the task says
     * {@code partially succeeded}. Panorama: the job says {@code FIN} and {@code OK} with a warning line, so only a read of the
     * running rulebase shows it.
     */
    public static SimFault jobPartly() {
        return of(Type.JOB_PARTLY);
    }

    public static SimFault jobNeverEnds() {
        return of(Type.JOB_NEVER_ENDS);
    }

    private static SimFault of(Type type) {
        return new SimFault(type, 0, null, null, null);
    }

    boolean concernsJob() {
        return type == Type.JOB_FAILS || type == Type.JOB_PARTLY || type == Type.JOB_NEVER_ENDS;
    }
}
