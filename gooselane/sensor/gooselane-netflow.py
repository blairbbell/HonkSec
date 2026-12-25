#!/usr/bin/env python3
"""
===============================================================================
File: gooselane-netflow.py
Project: HonkSec / GooseLane - bounded NetFlow v5/v9/IPFIX collector (TEST ONLY)
Purpose:
  Prepared for the approved NetFlow test of LAN traffic visibility. Listens on
  UDP (default 2055) for flow exports and records flow METADATA only
  (source IP, destination IP, protocol, destination port, packets, bytes,
  input/output interface indexes). No payloads are stored.

  Bounded by design:
    - stops automatically after --minutes (default 30)
    - keeps at most MAX_PAIRS aggregated pair rows in memory
    - writes one small JSON summary on exit (default under the GooseLane data dir)
    - optional raw capture capped at MAX_RAW_BYTES for offline decoding
  NOT scheduled and NOT started unless the NetFlow test is approved and the
  gateway export is confirmed non-disruptive. Alert-only ecosystem; this tool
  only receives packets and never sends any.
===============================================================================
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

MAX_PAIRS = 50_000
MAX_RAW_BYTES = 20 * 1024 * 1024

# IPFIX/NetFlow information element ids we care about
IE_IN_BYTES, IE_IN_PKTS = 1, 2
IE_PROTO, IE_SRC_PORT, IE_DST_PORT = 4, 7, 11
IE_SRC4, IE_DST4 = 8, 12
IE_IN_IF, IE_OUT_IF = 10, 14
IE_SRC6, IE_DST6 = 27, 28


def ip4(b: bytes) -> str:
    return socket.inet_ntoa(b)


class Decoder:
    """Stateful decoder keeping NetFlow v9 / IPFIX templates per exporter."""

    def __init__(self) -> None:
        self.templates: dict[tuple[str, int, int], list[tuple[int, int]]] = {}
        self.stats = {"v5": 0, "v9": 0, "ipfix": 0, "templates": 0, "records": 0, "unknown_templates": 0, "bad": 0}

    def decode(self, data: bytes, exporter: str) -> list[dict]:
        if len(data) < 2:
            self.stats["bad"] += 1
            return []
        ver = struct.unpack("!H", data[:2])[0]
        try:
            if ver == 5:
                return self._v5(data)
            if ver == 9:
                return self._v9(data, exporter)
            if ver == 10:
                return self._ipfix(data, exporter)
        except Exception:
            self.stats["bad"] += 1
            return []
        self.stats["bad"] += 1
        return []

    def _v5(self, data: bytes) -> list[dict]:
        self.stats["v5"] += 1
        count = struct.unpack("!H", data[2:4])[0]
        out = []
        for i in range(count):
            off = 24 + i * 48
            r = data[off:off + 48]
            if len(r) < 48:
                break
            src, dst = ip4(r[0:4]), ip4(r[4:8])
            pkts, byts = struct.unpack("!II", r[16:24])
            sport, dport = struct.unpack("!HH", r[32:36])
            proto = r[38]
            in_if, out_if = struct.unpack("!HH", r[12:16])
            out.append({"src": src, "dst": dst, "proto": proto, "dport": dport, "sport": sport,
                        "pkts": pkts, "bytes": byts, "in_if": in_if, "out_if": out_if})
        return out

    def _parse_template_set(self, body: bytes, exporter: str, domain: int, ipfix: bool) -> None:
        off = 0
        while off + 4 <= len(body):
            tid, fcount = struct.unpack("!HH", body[off:off + 4])
            off += 4
            if tid < 256:
                break
            fields = []
            for _ in range(fcount):
                if off + 4 > len(body):
                    break
                ftype, flen = struct.unpack("!HH", body[off:off + 4])
                off += 4
                if ipfix and ftype & 0x8000:
                    off += 4  # enterprise number
                    ftype &= 0x7FFF
                fields.append((ftype, flen))
            self.templates[(exporter, domain, tid)] = fields
            self.stats["templates"] += 1

    def _parse_data_set(self, tid: int, body: bytes, exporter: str, domain: int) -> list[dict]:
        fields = self.templates.get((exporter, domain, tid))
        if not fields:
            self.stats["unknown_templates"] += 1
            return []
        fixed = all(l != 65535 for _, l in fields)
        rec_len = sum(l for _, l in fields) if fixed else 0
        out = []
        off = 0
        while fixed and off + rec_len <= len(body) and rec_len > 0:
            rec: dict = {}
            p = off
            for ftype, flen in fields:
                v = body[p:p + flen]
                p += flen
                if ftype == IE_SRC4 and flen == 4:
                    rec["src"] = ip4(v)
                elif ftype == IE_DST4 and flen == 4:
                    rec["dst"] = ip4(v)
                elif ftype in (IE_SRC6, IE_DST6) and flen == 16:
                    rec["src" if ftype == IE_SRC6 else "dst"] = socket.inet_ntop(socket.AF_INET6, v)
                elif ftype in (IE_PROTO, IE_DST_PORT, IE_SRC_PORT, IE_IN_BYTES, IE_IN_PKTS, IE_IN_IF, IE_OUT_IF):
                    n = int.from_bytes(v, "big") if flen else 0
                    rec[{IE_PROTO: "proto", IE_DST_PORT: "dport", IE_SRC_PORT: "sport", IE_IN_BYTES: "bytes",
                         IE_IN_PKTS: "pkts", IE_IN_IF: "in_if", IE_OUT_IF: "out_if"}[ftype]] = n
            off += rec_len
            if "src" in rec and "dst" in rec:
                out.append(rec)
        return out

    def _v9(self, data: bytes, exporter: str) -> list[dict]:
        self.stats["v9"] += 1
        domain = struct.unpack("!I", data[16:20])[0]
        return self._sets(data, 20, exporter, domain, False)

    def _ipfix(self, data: bytes, exporter: str) -> list[dict]:
        self.stats["ipfix"] += 1
        domain = struct.unpack("!I", data[12:16])[0]
        return self._sets(data, 16, exporter, domain, True)

    def _sets(self, data: bytes, off: int, exporter: str, domain: int, ipfix: bool) -> list[dict]:
        out: list[dict] = []
        tmpl_id, opt_id = (2, 3) if ipfix else (0, 1)
        while off + 4 <= len(data):
            sid, slen = struct.unpack("!HH", data[off:off + 4])
            if slen < 4:
                break
            body = data[off + 4:off + slen]
            if sid == tmpl_id:
                self._parse_template_set(body, exporter, domain, ipfix)
            elif sid == opt_id:
                pass
            elif sid >= 256:
                out.extend(self._parse_data_set(sid, body, exporter, domain))
            off += slen
        return out


def is_lan(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_private if ":" not in ip else False


def subnet(ip: str) -> str:
    p = ip.split(".")
    return ".".join(p[:3]) + ".0/24" if len(p) == 4 else ip


def main() -> int:
    ap = argparse.ArgumentParser(description="Bounded NetFlow/IPFIX test collector (metadata only)")
    ap.add_argument("--port", type=int, default=2055)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--out", default=str(Path.home() / ".local/share/honksec/gooselane/netflow-test.json"))
    ap.add_argument("--raw", default="")
    a = ap.parse_args()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((a.bind, a.port))
    s.settimeout(1.0)
    dec = Decoder()
    pairs: dict[tuple, dict] = {}
    exporters: dict[str, int] = {}
    raw_fh = open(a.raw, "wb") if a.raw else None
    raw_bytes = 0
    packets = 0
    end = time.monotonic() + a.minutes * 60
    started = time.time()
    while time.monotonic() < end:
        try:
            data, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        packets += 1
        exporters[addr[0]] = exporters.get(addr[0], 0) + 1
        if raw_fh and raw_bytes < MAX_RAW_BYTES:
            raw_fh.write(struct.pack("!IH", len(data), a.port) + data[:65535])
            raw_bytes += len(data) + 6
        for r in dec.decode(data, addr[0]):
            dec.stats["records"] += 1
            k = (r["src"], r["dst"], r.get("proto", 0), r.get("dport", 0))
            if k not in pairs and len(pairs) >= MAX_PAIRS:
                continue
            p = pairs.setdefault(k, {"flows": 0, "bytes": 0, "pkts": 0})
            p["flows"] += 1
            p["bytes"] += int(r.get("bytes", 0))
            p["pkts"] += int(r.get("pkts", 0))
    if raw_fh:
        raw_fh.close()
    lan_pairs = {k: v for k, v in pairs.items() if is_lan(k[0]) and is_lan(k[1])}
    cross = {k: v for k, v in lan_pairs.items() if subnet(k[0]) != subnet(k[1])}
    summary = {
        "started": started, "ended": time.time(), "packets": packets, "exporters": exporters,
        "decoder": dec.stats, "pairs_total": len(pairs), "lan_pairs": len(lan_pairs),
        "lan_cross_subnet_pairs": len(cross),
        "lan_pairs_list": [{"src": k[0], "dst": k[1], "proto": k[2], "dport": k[3], **v} for k, v in sorted(lan_pairs.items())],
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: v for k, v in summary.items() if k != "lan_pairs_list"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
