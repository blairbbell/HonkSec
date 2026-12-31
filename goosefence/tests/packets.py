#!/usr/bin/env python3
"""
===============================================================================
File: packets.py
Project: HonkSec / GooseFence - synthetic export datagrams for the tests
Purpose:
  Builds NetFlow v5, NetFlow v9 and IPFIX datagrams from made-up flows, so no
  test needs a capture from a real network. Not a test file itself.
===============================================================================
"""
from __future__ import annotations

import ipaddress
import struct

EXPORTER = "192.168.10.1"
V4_FIELDS = [(8, 4), (12, 4), (4, 1), (7, 2), (11, 2), (1, 4), (2, 4)]
V6_FIELDS = [(27, 16), (28, 16), (4, 1), (7, 2), (11, 2), (1, 4), (2, 4)]


def packed(address: str) -> bytes:
    """An address in network byte order."""
    return ipaddress.ip_address(address).packed


def v5(flows: list[tuple[str, str, int, int, int]], count: int | None = None) -> bytes:
    """NetFlow v5 datagram from (src, dst, protocol, source port, destination port)."""
    out = struct.pack("!HHIIIIBBH", 5, len(flows) if count is None else count, 1000, 1767225600, 0, 0, 0, 0, 0)
    for src, dst, proto, sport, dport in flows:
        out += packed(src) + packed(dst) + bytes(4) + struct.pack("!HHIIII", 1, 2, 3, 300, 0, 0)
        out += struct.pack("!HHBBBBHHBBH", sport, dport, 0, 0, proto, 0, 0, 0, 0, 0, 0)
    return out


def flow_set(set_id: int, body: bytes, pad: bool = True) -> bytes:
    """One v9 flowset or IPFIX set, padded to 4 bytes."""
    if pad:
        body += bytes(-len(body) % 4)
    return struct.pack("!HH", set_id, len(body) + 4) + body


def template(tid: int, fields: list[tuple]) -> bytes:
    """A template record. A field with a third value is vendor-specific (IPFIX)."""
    out = struct.pack("!HH", tid, len(fields))
    for ftype, flen, *vendor in fields:
        out += struct.pack("!HH", ftype | (0x8000 if vendor else 0), flen)
        out += b"".join(struct.pack("!I", v) for v in vendor)
    return out


def record(src: str, dst: str, proto: int, sport: int, dport: int) -> bytes:
    """A data record matching V4_FIELDS or V6_FIELDS."""
    return packed(src) + packed(dst) + struct.pack("!BHHII", proto, sport, dport, 300, 3)


def v9(*sets: bytes, domain: int = 7) -> bytes:
    """A NetFlow v9 datagram."""
    return struct.pack("!HHIIII", 9, len(sets), 1000, 1767225600, 0, domain) + b"".join(sets)


def ipfix(*sets: bytes, domain: int = 7) -> bytes:
    """An IPFIX datagram."""
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body), 1767225600, 0, domain) + body
