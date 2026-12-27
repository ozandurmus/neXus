package com.securityexpert.nexus.ui2.platform.policyedit;

/**
 * One term of a source, destination or service cell. Only the words the narrowing needs exist; addresses are IPv4.
 * {@link Same} is the anchor rule's own cell.
 */
public sealed interface CellTerm {

    enum Word {
        SAME, ADDRESS, NETWORK, RANGE, PORT;

        public static Word of(String word) {
            return Checks.word(Word.class, word);
        }
    }

    enum Protocol {
        TCP, UDP;

        public static Protocol of(String word) {
            return Checks.word(Protocol.class, word);
        }
    }

    Word word();

    record Same() implements CellTerm {
        @Override
        public Word word() {
            return Word.SAME;
        }
    }

    record Address(String address) implements CellTerm {
        public Address {
            Checks.ipv4(address, "address");
        }

        @Override
        public Word word() {
            return Word.ADDRESS;
        }
    }

    /** A network of prefix 1 to 32 with no host bit set; prefix 0 would be Any, which is not a term. */
    record Network(String network, int prefix) implements CellTerm {
        public Network {
            long number = Checks.ipv4(network, "network");
            if (prefix < 1 || prefix > 32) {
                throw new EditRefusedException(EditRefusal.BAD_PREFIX, "prefix");
            }
            if ((number & (0xFFFFFFFFL >>> prefix)) != 0) {
                throw new EditRefusedException(EditRefusal.NOT_A_NETWORK, "network");
            }
        }

        @Override
        public Word word() {
            return Word.NETWORK;
        }
    }

    /** An address range, both ends included. */
    record Range(String first, String last) implements CellTerm {
        public Range {
            if (Checks.ipv4(first, "first") >= Checks.ipv4(last, "last")) {
                throw new EditRefusedException(EditRefusal.BAD_RANGE, "range");
            }
        }

        @Override
        public Word word() {
            return Word.RANGE;
        }
    }

    /** One port, or a port range when {@code portEnd} is above {@code port}; {@code portEnd == port} is one port. */
    record Port(Protocol protocol, int port, int portEnd) implements CellTerm {
        public Port {
            Checks.present(protocol, "protocol");
            if (port < 1 || portEnd > 65535 || portEnd < port) {
                throw new EditRefusedException(EditRefusal.BAD_PORT, "port");
            }
        }

        public Port(Protocol protocol, int port) {
            this(protocol, port, port);
        }

        @Override
        public Word word() {
            return Word.PORT;
        }
    }
}
