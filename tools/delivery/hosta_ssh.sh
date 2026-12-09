#!/usr/bin/env bash
# Shared SSH/SCP keepalive and timeout options for every HOST-A connection (ship failure class 47).
# Sourced by shell callers under tools/e2e/, tools/delivery/ and tools/delivery/ops/.
# A dead link ends the local ssh/scp client in ~2 min (15s * 8 = 120s).
# Bash 3.2 compatible (macOS /bin/bash).
HOSTA_SSH_OPTS=(-o ServerAliveInterval=15 -o ServerAliveCountMax=8 -o ConnectTimeout=20)
