package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;

/**
 * The gateway addresses the switches, ACI fabrics and load balancers that were read say they hold themselves. For the
 * drawing of the Network map only; nothing in it is an input to the path engine, and it does not depend on whether
 * switches or fabrics are routing nodes of the graph.
 */
public interface MiddleReadSource {

    /** No device read: only the path records say what stands in between. */
    MiddleReadSource NONE = new MiddleReadSource() {
        @Override
        public String stamp() {
            return "";
        }

        @Override
        public List<Read> load() {
            return List.of();
        }
    };

    /** {@code hsrpGroup} is set for an HSRP virtual address and null for every other address. */
    record Held(Ipv4Prefix.HostAddress address, Integer hsrpGroup) {
    }

    /**
     * One read device. {@code kind} is a {@link PathMiddle} device kind; {@code readAt} is the age of the oldest read
     * behind {@code addresses}.
     */
    record Read(String deviceId, String kind, String vendor, Optional<String> name, Instant readAt, List<Held> addresses) {
        public Read {
            addresses = List.copyOf(addresses);
        }
    }

    /** Changes when a read or a listed device does; the drawing is computed again then. */
    String stamp();

    /** The read devices that hold at least one address. */
    List<Read> load();
}
