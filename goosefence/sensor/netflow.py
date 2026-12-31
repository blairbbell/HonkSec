#!/usr/bin/env python3
"""
===============================================================================
File: netflow.py
Project: HonkSec / GooseFence - bounded NetFlow v5/v9/IPFIX decoder and receiver
Purpose:
  Turns flow exports into flow METADATA (addresses, protocol, ports, byte and
  packet counts) for goosefence.py. It only receives: nothing in this file can
  send a packet, and no payload is ever returned.

Origin:
  Copied from gooselane/sensor/gooselane-netflow.py at commit da4c6b15
  (last changed there in 2f4b7abe) and adapted. GooseFence does not import
  GooseLane. What changed:
    - Fields the exporter did not send are None, never 0. A TCP/UDP/SCTP port
      reported as 0 is also None, because port 0 is not a real service.
    - Templates are bounded, broken templates are refused, and everything that
      is dropped or cannot be decoded is counted.
    - Variable-length IPFIX fields are decoded, vendor fields are no longer
      mistaken for standard ones, and options data is recognised.
    - Only listed exporters are accepted. The default port is 2056.
    - Captures name the exporter, so templates and the allowlist work the same
      way in a replay. The format is described at CAPTURE_MAGIC.
    - is_lan() and subnet() are gone: VLANs come from the policy's CIDRs.
===============================================================================
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, BinaryIO, Optional

DEFAULT_PORT = 2056  # GooseLane's test receiver uses 2055
MAX_DATAGRAM = 65535
MAX_TEMPLATES_PER_EXPORTER = 256
MAX_FIELDS = 128
MAX_CAPTURE_BYTES = 20 * 1024 * 1024
MAX_UNAPPROVED_LISTED = 32  # distinct unapproved senders named in a report

# Capture file format (all integers big-endian):
#   8 bytes   magic "GFCAP01\n"
#   then for each export datagram:
#     u64       receive time in milliseconds since 1970
#     u8        address family of the exporter: 4 or 6
#     16 bytes  exporter address (IPv4 in the first 4 bytes, the rest zero)
#     u32       length of the datagram, at most 65535
#     n bytes   the datagram as received
CAPTURE_MAGIC = b"GFCAP01\n"
CAPTURE_HEADER = struct.Struct("!QB16sI")

# NetFlow v9 / IPFIX information element ids used here
IE_IN_BYTES, IE_IN_PKTS = 1, 2
IE_PROTO, IE_SRC_PORT, IE_DST_PORT = 4, 7, 11
IE_SRC4, IE_DST4 = 8, 12
IE_SRC6, IE_DST6 = 27, 28
NUMBER_FIELDS = {IE_PROTO: "proto", IE_SRC_PORT: "sport", IE_DST_PORT: "dport",
                 IE_IN_BYTES: "bytes", IE_IN_PKTS: "pkts"}
ADDRESS_FIELDS = {IE_SRC4: ("src4", 4), IE_DST4: ("dst4", 4), IE_SRC6: ("src6", 16), IE_DST6: ("dst6", 16)}

# Elements that can carry pieces of the traffic itself (packet sections, HTTP
# fields). They are never decoded, and datagrams holding them are never captured.
CONTENT_FIELDS = {104, 313, 314, 315, 316, 317, 459, 460, 461, 462, 468, 469, 470}

PORT_PROTOCOLS = {6, 17, 132}  # TCP, UDP, SCTP: the policy can name ports for these

VENDOR = -1    # field type of a vendor-specific element, which is skipped
VARIABLE = -1  # field length of a variable-length IPFIX element

Field = tuple[int, int]
FlowRecord = dict[str, Any]


def canonical_ip(address: str) -> str:
    """Return an address in one spelling. IPv4 written as ::ffff:a.b.c.d becomes plain
    IPv4, so that such a flow cannot slip past a rule written for the IPv4 address."""
    ip = ipaddress.ip_address(address)
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def _pick_address_pair(raw: dict[str, bytes]) -> tuple[Optional[str], Optional[str]]:
    """Choose source and destination from the decoded address fields. Some exporters fill
    both the IPv4 and the IPv6 fields and leave the unused pair zero, so an all-zero pair
    loses. If both families still hold addresses the record is ambiguous: unknown."""
    pairs = []
    for family in ("4", "6"):
        src, dst = raw.get("src" + family), raw.get("dst" + family)
        if any(src or b"") or any(dst or b""):
            pairs.append((src, dst))
    if len(pairs) != 1:
        return None, None
    src, dst = pairs[0]
    # An all-zero address next to a real one is kept: 0.0.0.0 is what a DHCP client sends.
    return tuple(canonical_ip(str(ipaddress.ip_address(a))) if a else None for a in (src, dst))  # type: ignore


def _finish_record(raw_addresses: dict[str, bytes], numbers: dict[str, Optional[int]]) -> FlowRecord:
    """Build a flow record in which every missing or impossible value is None."""
    src, dst = _pick_address_pair(raw_addresses)
    record: FlowRecord = {"src": src, "dst": dst}
    for name in NUMBER_FIELDS.values():
        record[name] = numbers.get(name)
    if record["proto"] is not None and record["proto"] > 255:
        record["proto"] = None
    for name in ("sport", "dport"):
        # Other protocols have no ports; exporters often put the ICMP type there.
        if record["proto"] is not None and record["proto"] not in PORT_PROTOCOLS:
            record[name] = None
        elif not 0 < (record[name] or 0) <= 65535:
            record[name] = None
    return record


class Decoder:
    """Stateful decoder keeping NetFlow v9 / IPFIX templates per exporter.

    stats counts everything that was seen, dropped or not understood. After each
    decode() call, capture_safe tells whether the datagram was fully understood and
    holds only flow metadata, which is the condition for writing it to a capture."""

    def __init__(self, max_templates_per_exporter: int = MAX_TEMPLATES_PER_EXPORTER) -> None:
        """Start without templates."""
        self.max_templates = max_templates_per_exporter
        # exporter -> (version, observation domain, template id) -> (is options template, fields)
        self.templates: dict[str, dict[tuple[int, int, int], tuple[bool, list[Field]]]] = {}
        self.capture_safe = False
        self.stats = {
            "v5": 0, "v9": 0, "ipfix": 0, "records": 0,
            "templates_learned": 0, "templates_dropped": 0, "templates_malformed": 0,
            "sets_without_template": 0, "options_sets_skipped": 0,
            "malformed_datagrams": 0, "malformed_sets": 0,
        }

    def decode(self, data: bytes, exporter: str) -> list[FlowRecord]:
        """Decode one export datagram. Whole records before a broken part are kept."""
        self.capture_safe = True
        version = struct.unpack_from("!H", data)[0] if len(data) >= 2 else 0
        if version == 5 and len(data) >= 24:
            self.stats["v5"] += 1
            records = self._v5(data)
        elif version == 9 and len(data) >= 20:
            self.stats["v9"] += 1
            records = self._sets(data, 20, exporter, 9, struct.unpack_from("!I", data, 16)[0])
        elif version == 10 and len(data) >= 16:
            self.stats["ipfix"] += 1
            if struct.unpack_from("!H", data, 2)[0] != len(data):
                self._bad("malformed_datagrams")
            records = self._sets(data, 16, exporter, 10, struct.unpack_from("!I", data, 12)[0])
        else:
            self._bad("malformed_datagrams")
            records = []
        self.stats["records"] += len(records)
        return records

    def _bad(self, counter: str) -> None:
        """Count something that was not understood, and keep it out of captures."""
        self.stats[counter] += 1
        self.capture_safe = False

    def _v5(self, data: bytes) -> list[FlowRecord]:
        """Decode a NetFlow v5 datagram, which has a fixed layout."""
        count = struct.unpack_from("!H", data, 2)[0]
        if len(data) != 24 + count * 48:
            self._bad("malformed_datagrams")
        out = []
        for off in range(24, min(len(data), 24 + count * 48) - 47, 48):
            r = data[off:off + 48]
            pkts, byts = struct.unpack_from("!II", r, 16)
            sport, dport = struct.unpack_from("!HH", r, 32)
            out.append(_finish_record(
                {"src4": r[0:4], "dst4": r[4:8]},
                {"proto": r[38], "sport": sport, "dport": dport, "pkts": pkts, "bytes": byts},
            ))
        return out

    def _sets(self, data: bytes, off: int, exporter: str, version: int, domain: int) -> list[FlowRecord]:
        """Walk the sets (v9: flowsets) of a datagram."""
        template_set, options_set = (2, 3) if version == 10 else (0, 1)
        out: list[FlowRecord] = []
        while off + 4 <= len(data):
            set_id, length = struct.unpack_from("!HH", data, off)
            if length < 4:
                self._bad("malformed_sets")
                return out
            complete = off + length <= len(data)
            body = data[off + 4:off + length]
            if not complete:
                self._bad("malformed_sets")
            if set_id in (template_set, options_set):
                self._parse_templates(body, exporter, version, domain, set_id == options_set)
            elif set_id >= 256:
                out.extend(self._parse_data(set_id, body, exporter, version, domain, complete))
            elif complete:  # reserved set ids
                self._bad("malformed_sets")
            off += length
        if any(data[off:]):
            self._bad("malformed_sets")
        return out

    def _parse_templates(self, body: bytes, exporter: str, version: int, domain: int, options: bool) -> None:
        """Read the templates in one set. A template that is cut short or makes no sense is
        refused as a whole: decoding data with half a template would invent values."""
        off = 0
        while off + 4 <= len(body) and any(body[off:]):  # zero bytes at the end are padding
            tid, size = struct.unpack_from("!HH", body, off)
            off += 4
            if version == 10 and size == 0:  # template withdrawal
                self._withdraw(exporter, domain, tid)
                continue
            if options:
                # The second count is the scope: v9 gives two byte lengths, IPFIX a field count.
                if off + 2 > len(body):
                    return self._bad("templates_malformed")
                second = struct.unpack_from("!H", body, off)[0]
                off += 2
                field_count = size if version == 10 else (size + second) // 4
            else:
                field_count = size
            if tid < 256 or not 0 < field_count <= MAX_FIELDS:
                return self._bad("templates_malformed")
            fields: list[Field] = []
            for _ in range(field_count):
                if off + 4 > len(body):
                    return self._bad("templates_malformed")
                ftype, flen = struct.unpack_from("!HH", body, off)
                off += 4
                if ftype & 0x8000:
                    if version == 10:
                        if off + 4 > len(body):
                            return self._bad("templates_malformed")
                        off += 4  # enterprise number
                    ftype = VENDOR
                if version == 10 and flen == 65535:
                    flen = VARIABLE
                fields.append((ftype, flen))
            if all(flen == 0 for _, flen in fields):
                return self._bad("templates_malformed")
            self._store_template(exporter, (version, domain, tid), options, fields)

    def _withdraw(self, exporter: str, domain: int, tid: int) -> None:
        """Forget an IPFIX template; ids 2 and 3 withdraw all (options) templates of a domain."""
        known = self.templates.get(exporter, {})
        for key in list(known):
            if key[:2] == (10, domain) and (key[2] == tid or (tid in (2, 3) and known[key][0] == (tid == 3))):
                del known[key]

    def _store_template(self, exporter: str, key: tuple[int, int, int], options: bool, fields: list[Field]) -> None:
        """Keep a template. A full table drops new templates and never evicts one in use."""
        known = self.templates.setdefault(exporter, {})
        if key not in known and len(known) >= self.max_templates:
            self.stats["templates_dropped"] += 1
            return
        known[key] = (options, fields)
        self.stats["templates_learned"] += 1

    def _parse_data(self, tid: int, body: bytes, exporter: str, version: int, domain: int,
                    complete: bool) -> list[FlowRecord]:
        """Decode the records of one data set."""
        template = self.templates.get(exporter, {}).get((version, domain, tid))
        if template is None:
            self._bad("sets_without_template")
            return []
        options, fields = template
        # Long, variable, vendor-specific and content fields may hold parts of the traffic.
        if any(t == VENDOR or t in CONTENT_FIELDS or not 0 <= n <= 16 for t, n in fields):
            self.capture_safe = False
        if options:  # describes the exporter, not a flow
            self.stats["options_sets_skipped"] += 1
            return []
        smallest = sum(1 if n == VARIABLE else n for _, n in fields)
        out: list[FlowRecord] = []
        off = 0
        while off + smallest <= len(body):
            if len(body) - off < 8 and not any(body[off:]):
                break  # padding, which can be as long as a very short record
            parsed = self._parse_record(body, off, fields)
            if parsed is None:
                break
            off, record = parsed
            out.append(record)
        if complete and any(body[off:]):  # what remains must be zero padding
            self._bad("malformed_sets")
        return out

    @staticmethod
    def _parse_record(body: bytes, off: int, fields: list[Field]) -> Optional[tuple[int, FlowRecord]]:
        """Decode one record; None if it does not fit in the set."""
        addresses: dict[str, bytes] = {}
        numbers: dict[str, Optional[int]] = {}
        for ftype, flen in fields:
            if flen == VARIABLE:
                if off >= len(body):
                    return None
                flen = body[off]
                off += 1
                if flen == 255:
                    if off + 2 > len(body):
                        return None
                    flen = struct.unpack_from("!H", body, off)[0]
                    off += 2
            if off + flen > len(body):
                return None
            value = body[off:off + flen]
            off += flen
            if ftype in ADDRESS_FIELDS:
                name, size = ADDRESS_FIELDS[ftype]
                if flen == size:
                    addresses[name] = value
            elif ftype in NUMBER_FIELDS and flen:
                numbers[NUMBER_FIELDS[ftype]] = int.from_bytes(value, "big")
        return off, _finish_record(addresses, numbers)


class CaptureError(ValueError):
    """The capture file is not in the GooseFence format."""


class CaptureWriter:
    """Writes export datagrams for a later replay, up to a size limit. Off by default."""

    def __init__(self, path: str, max_bytes: int = MAX_CAPTURE_BYTES) -> None:
        """Create the file, readable by its owner only. An existing file is not overwritten."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._file: BinaryIO = os.fdopen(fd, "wb")
        self._left = max_bytes - len(CAPTURE_MAGIC)
        self.stats = {"written": 0, "skipped_not_metadata": 0, "skipped_size_limit": 0}
        self._file.write(CAPTURE_MAGIC)

    def add(self, ts_ms: int, exporter: str, data: bytes, safe: bool) -> None:
        """Write one datagram, unless it may hold more than flow metadata or the file is full."""
        if not safe:
            self.stats["skipped_not_metadata"] += 1
            return
        blob = pack_capture(ts_ms, exporter, data)
        if len(blob) > self._left:
            self.stats["skipped_size_limit"] += 1
            return
        self._file.write(blob)
        self._left -= len(blob)
        self.stats["written"] += 1

    def close(self) -> None:
        """Finish the file."""
        self._file.close()


def pack_capture(ts_ms: int, exporter: str, data: bytes) -> bytes:
    """Encode one datagram as a capture entry (also used to build test fixtures)."""
    ip = ipaddress.ip_address(exporter)
    return CAPTURE_HEADER.pack(ts_ms, ip.version, ip.packed.ljust(16, b"\0"), len(data)) + data


def read_capture(path: str, stats: dict[str, int]) -> Iterator[tuple[int, str, bytes]]:
    """Yield (time, exporter, datagram) from a capture. A file that ends in the middle of
    an entry sets stats["capture_truncated"]; an entry that makes no sense raises."""
    with Path(path).open("rb") as fh:
        if fh.read(len(CAPTURE_MAGIC)) != CAPTURE_MAGIC:
            raise CaptureError("not a GooseFence capture file")
        while header := fh.read(CAPTURE_HEADER.size):
            if len(header) < CAPTURE_HEADER.size:
                stats["capture_truncated"] = 1
                return
            ts_ms, family, packed, length = CAPTURE_HEADER.unpack(header)
            if family not in (4, 6) or length > MAX_DATAGRAM:
                raise CaptureError("damaged capture entry")
            data = fh.read(length)
            if len(data) < length:
                stats["capture_truncated"] = 1
                return
            yield ts_ms, canonical_ip(str(ipaddress.ip_address(packed[:4] if family == 4 else packed))), data


def receive(bind: str, port: int, seconds: float,
            clock: Callable[[], float] = time.monotonic) -> Iterator[tuple[int, str, bytes]]:
    """Listen on UDP for a bounded time and yield (time, exporter, datagram). The socket is
    bound and read, nothing else. bind must be an IP address, so no name is looked up."""
    family = socket.AF_INET6 if ipaddress.ip_address(bind).version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.bind((bind, port))
        end = clock() + seconds
        while (left := end - clock()) > 0:
            sock.settimeout(min(1.0, left))
            try:
                data, addr = sock.recvfrom(MAX_DATAGRAM)
            except socket.timeout:
                continue
            # A link-local IPv6 sender carries a "%interface" suffix.
            yield int(time.time() * 1000), canonical_ip(addr[0].split("%")[0]), data


class ExporterFilter:
    """Accepts datagrams from listed exporters only and counts the rest."""

    def __init__(self, allowed: set[str]) -> None:
        """allowed holds addresses as canonical_ip() writes them."""
        self.allowed = allowed
        self.accepted: dict[str, int] = {}
        self.refused_total = 0
        self.refused: dict[str, int] = {}  # bounded: senders can be spoofed

    def accept(self, exporter: str) -> bool:
        """Count one datagram and say whether it may be decoded."""
        if exporter in self.allowed:
            self.accepted[exporter] = self.accepted.get(exporter, 0) + 1
            return True
        self.refused_total += 1
        if exporter in self.refused or len(self.refused) < MAX_UNAPPROVED_LISTED:
            self.refused[exporter] = self.refused.get(exporter, 0) + 1
        return False
