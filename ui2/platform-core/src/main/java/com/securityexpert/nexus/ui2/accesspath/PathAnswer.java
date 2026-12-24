package com.securityexpert.nexus.ui2.accesspath;

import java.util.List;

/**
 * What a path engine knows about one source-destination pair: the devices on the way, who hands the traffic to whom and the
 * rule lists each device holds for this traffic. It is engine-neutral: the Tufin engine reads it from one SecureTrack answer,
 * an Overwatch engine can later build it from enrolled devices. {@link AccessPathEvaluator} is the only reader that judges it.
 */
public record PathAnswer(List<Device> devices) {

    public PathAnswer {
        devices = List.copyOf(devices);
    }

    /**
     * {@code type} {@code mgmt} is a firewall; every other type is a hop only. {@code id} is the engine's own id of the device
     * ({@code null}: none given); it is opaque and only the engine that wrote it reads it.
     */
    public record Device(String name, String type, String vendor, List<String> incomingInterfaces, List<NextHop> next,
            List<RuleList> ruleLists, String id) {
        public Device {
            incomingInterfaces = List.copyOf(incomingInterfaces);
            next = List.copyOf(next);
            ruleLists = List.copyOf(ruleLists);
        }

        public Device(String name, String type, String vendor, List<String> incomingInterfaces, List<NextHop> next,
                List<RuleList> ruleLists) {
            this(name, type, vendor, incomingInterfaces, next, ruleLists, null);
        }
    }

    /** A name that is no device of this answer stands for the destination side of the path. */
    public record NextHop(String name, List<String> outgoingInterfaces) {
        public NextHop {
            outgoingInterfaces = List.copyOf(outgoingInterfaces);
        }
    }

    /** One rule list on a device: an interface list, a layer or a policy, in rule order. */
    public record RuleList(String name, List<Rule> rules) {
        public RuleList {
            rules = List.copyOf(rules);
        }
    }

    public record Rule(String number, String uid, String name, List<String> sources, boolean sourceNegated,
            List<String> destinations, boolean destinationNegated, List<String> services, boolean serviceNegated,
            List<String> applications, List<String> users, List<String> urlCategories, String action) {
        public Rule {
            sources = List.copyOf(sources);
            destinations = List.copyOf(destinations);
            services = List.copyOf(services);
            applications = List.copyOf(applications);
            users = List.copyOf(users);
            urlCategories = List.copyOf(urlCategories);
        }
    }
}
