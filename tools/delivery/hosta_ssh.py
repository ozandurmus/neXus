"""Shared SSH keepalive and timeout options for every HOST-A connection (ship failure class 47).

Imported by Python callers under tools/delivery/ and tools/delivery/ops/.
A dead link ends the local ssh client in ~2 min (15s * 8 = 120s).
"""
from __future__ import annotations

HOSTA_SSH_OPTIONS: tuple[str, ...] = (
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=8",
    "-o", "ConnectTimeout=20",
)
