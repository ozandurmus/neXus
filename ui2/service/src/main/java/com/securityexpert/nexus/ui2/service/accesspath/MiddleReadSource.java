package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;

/**
 * What the switches, ACI fabrics and load balancers that were read say about themselves: the addresses they hold and the
 * next hops they forward to. For the drawing of the Network map only; nothing in it is an input to the path engine, and
 * it does not depend on whether switches or fabrics are routing nodes of the graph.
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

    /**
     * {@code hsrpGroup} is set for an HSRP (router: also VRRP) virtual address and null for every other address. {@code floating}: a self
     * address the read marks as moving between the units of a pair. {@code virtualServer}: an address a service is offered
     * on; it is held, but it does not say in which network the device stands. {@code management}: on a management
     * interface or in the management routing context; it never links two devices, and it places only a device that has no
     * other network. {@code noLink}: on a keepalive context, or on an interface not read as up; it never links two devices.
     */
    record Held(Ipv4Prefix.HostAddress address, Integer hsrpGroup, boolean floating, boolean virtualServer,
            boolean management, boolean noLink) {
        public Held(Ipv4Prefix.HostAddress address, Integer hsrpGroup) {
            this(address, hsrpGroup, false, false);
        }

        public Held(Ipv4Prefix.HostAddress address, Integer hsrpGroup, boolean floating, boolean virtualServer) {
            this(address, hsrpGroup, floating, virtualServer, false, false);
        }
    }

    /** A next hop of the device's own routes; {@code defaultRoute}: at least one default route uses it. */
    record NextHop(String address, boolean defaultRoute) {
    }

    /**
     * One read device. {@code kind} is a {@link PathMiddle} device kind; {@code readAt} is the age of the oldest read
     * behind {@code addresses} and {@code nextHops}. {@code otherDomain}: addresses left out because they are of another
     * route domain than the default one, which are never compared with addresses of other domains.
     */
    record Read(String deviceId, String kind, String vendor, Optional<String> name, Instant readAt, List<Held> addresses,
            List<NextHop> nextHops, int otherDomain) {
        public Read {
            addresses = List.copyOf(addresses);
            nextHops = List.copyOf(nextHops);
        }

        public Read(String deviceId, String kind, String vendor, Optional<String> name, Instant readAt,
                List<Held> addresses) {
            this(deviceId, kind, vendor, name, readAt, addresses, List.of(), 0);
        }
    }

    /** Changes when a read or a listed device does; the drawing is computed again then. */
    String stamp();

    /** The devices that were read, also those that hold no usable address: they are counted. */
    List<Read> load();
}
