package com.securityexpert.nexus.ui2.service.script;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Test-JVM resolver that delegates every lookup to the built-in resolver and remembers the host names looked up on the
 * calling thread, so a test can assert that a code path asked the name service nothing (the egress correlation reads
 * stored data only, never DNS; SCRIPT_EXECUTION_CONTRACT Amendment 2026-11-18 item 2). Behaviour is otherwise
 * unchanged for every other test in this JVM.
 */
public final class RecordingInetAddressResolverProvider extends InetAddressResolverProvider {

    private static final ThreadLocal<List<String>> LOOKUPS = ThreadLocal.withInitial(ArrayList::new);

    /** Forgets the lookups seen so far on this thread. */
    static void clear() {
        LOOKUPS.get().clear();
    }

    /** The host names looked up on this thread since {@link #clear()}. */
    static List<String> lookups() {
        return List.copyOf(LOOKUPS.get());
    }

    @Override
    public InetAddressResolver get(Configuration configuration) {
        InetAddressResolver builtin = configuration.builtinResolver();
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                LOOKUPS.get().add(host);
                return builtin.lookupByName(host, policy);
            }

            @Override
            public String lookupByAddress(byte[] addr) throws UnknownHostException {
                return builtin.lookupByAddress(addr);
            }
        };
    }

    @Override
    public String name() {
        return "recording-delegate";
    }
}
