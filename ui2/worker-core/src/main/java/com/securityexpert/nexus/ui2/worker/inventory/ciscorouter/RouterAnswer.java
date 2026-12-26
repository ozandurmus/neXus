package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

/**
 * One parsed router answer: a closed outcome and the line counts. {@code value} is set for {@link Outcome#READ} only: an
 * empty or unreadable answer is never shown as an empty class. The counts are data lines; blank lines, the echo of the
 * command, the pager and the date line are in neither.
 */
public record RouterAnswer<T>(Outcome outcome, T value, long readLines, long unreadableLines) {

    public enum Outcome { READ, EMPTY, NOT_READABLE }

    public RouterAnswer {
        if ((outcome == Outcome.READ) != (value != null)) throw new IllegalArgumentException("a value for READ only");
    }

    static <T> RouterAnswer<T> read(T value, long readLines, long unreadableLines) {
        return new RouterAnswer<>(Outcome.READ, value, readLines, unreadableLines);
    }

    static <T> RouterAnswer<T> empty(long readLines) {
        return new RouterAnswer<>(Outcome.EMPTY, null, readLines, 0);
    }

    static <T> RouterAnswer<T> notReadable(long unreadableLines) {
        return new RouterAnswer<>(Outcome.NOT_READABLE, null, 0, unreadableLines);
    }
}
