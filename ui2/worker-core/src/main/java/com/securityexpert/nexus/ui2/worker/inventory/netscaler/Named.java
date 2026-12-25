package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.List;

/** The rows of a named class, and how many objects had no usable name and are not among them. */
public record Named<T>(List<T> rows, int unnamed) {

    public Named {
        rows = List.copyOf(rows);
    }
}
