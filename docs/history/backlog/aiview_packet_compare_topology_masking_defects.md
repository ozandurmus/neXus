# Fix three masking defects pinned in the aiview packet compare and topology sweep: capture file name as an object key, IPv6 address:port flow labels with a five-digit port

status: planned · target: 8de7abf8 pins them in KNOWN_LEAKS; no production code changed yet

Fixed by 448da669 (batch D20261129-23 #444): the packet compare capture-name keys and the IPv6 address:port flow labels are masked in production code, and AiviewNonGetRoutesSweepTest KNOWN_LEAKS now holds only the reviewed-by-design lookup echo row; the compare and topology rows run as covered 200 paths. Automated validation only (sweep green on local PostgreSQL 16, 2 tests, 0 skipped, 2026-12-05).
