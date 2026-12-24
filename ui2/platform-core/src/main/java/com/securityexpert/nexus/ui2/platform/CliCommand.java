package com.securityexpert.nexus.ui2.platform;

/**
 * A command of the CLI that another module supplies, found with {@link java.util.ServiceLoader}: the CLI module depends only
 * on this core and the job engine, and a command that runs a screen's own service code lives with that service.
 */
public interface CliCommand {

    String name();

    /** One or more usage lines, without a trailing line break. */
    String usage();

    /** {@code args[0]} is {@link #name()}; returns the process exit code. */
    int run(String[] args);
}
