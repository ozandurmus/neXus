package com.securityexpert.nexus.ui2.worker.inventory.f5;

/**
 * The result of reading one tmsh answer: the parsed class, or why there is none, as a closed state. Only {@link State#READ}
 * carries a value; every other state is "not read" and is never shown as zero, none or OK.
 */
public record F5Read<T>(State state, T value) {

    public enum State {
        READ,
        /** A blank answer: not confirmed empty (contract 7). */
        NO_OBJECTS_RETURNED,
        /** An error line. */
        REFUSED,
        /** A brace or a quoted text left open, or a closing brace too many. */
        NOT_COMPLETE,
        /** Too many characters, too deep or too many objects. */
        OVER_LIMIT,
        /** A property name shaped like a secret: the whole answer is discarded. */
        SECRET_SHAPED,
        /** Text outside an object, another component, two objects with one name, or no version table. */
        MALFORMED
    }

    public F5Read {
        if ((state == State.READ) != (value != null)) throw new IllegalArgumentException("a value exactly when read");
    }

    static <T> F5Read<T> of(T value) {
        return new F5Read<>(State.READ, value);
    }

    static <T> F5Read<T> notRead(State state) {
        return new F5Read<>(state, null);
    }

    public boolean read() {
        return state == State.READ;
    }
}
