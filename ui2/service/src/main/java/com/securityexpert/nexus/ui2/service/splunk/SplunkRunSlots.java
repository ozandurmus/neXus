package com.securityexpert.nexus.ui2.service.splunk;

import java.util.HashSet;
import java.util.Set;

/**
 * The places for a running Splunk question, shared by every screen that asks: one per person and two in all. A place is
 * held until {@link #release}; releasing twice does nothing.
 */
public final class SplunkRunSlots {

    public static final int MAX_RUNNING = 2;

    /** One held place; compared by identity, so an ended run can never free a later one. */
    public static final class Ticket {
        private final String actor;

        private Ticket(String actor) {
            this.actor = actor;
        }
    }

    /** No place is free, with the words for the person. */
    public static final class Full extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;

        private Full(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    private final Set<Ticket> held = new HashSet<>();

    public synchronized Ticket take(String actor) throws Full {
        if (held.stream().anyMatch(ticket -> ticket.actor.equals(actor))) {
            throw new Full("ALREADY_RUNNING", "You have a search running. Cancel it or wait for it.");
        }
        if (held.size() >= MAX_RUNNING) {
            throw new Full("BUSY", "Two searches are running already. Try again when one has ended.");
        }
        Ticket ticket = new Ticket(actor);
        held.add(ticket);
        return ticket;
    }

    public synchronized void release(Ticket ticket) {
        held.remove(ticket);
    }
}
