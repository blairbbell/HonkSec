#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_round2.py
Project: HonkSec - GooseDown round 2 tests
Purpose:
  Exercise direct public egress detection, kill-switch checks, allowlists,
  proxy clients, maintenance windows and the risk scorer with synthetic
  collector output only.

  Names are made up (protected-app, vpn-gateway, proxy-app, vpn-proxy).
  Addresses use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24, 2001:db8::/32) as stand-ins for public addresses, plus
  private ranges.

Run:
  python3 goosedown/tests/test_goosedown_round2.py
  Set GOOSEDOWN_CLASSIFIER_CMD to the built goosedown-audit binary to also
  compare the verified scorer with the Python fallback on every flag combination.
===============================================================================
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR_DIR = os.path.join(HERE, "..", "sensor")
sys.path.insert(0, SENSOR_DIR)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SENSOR_DIR, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gd = _load("goosedown")
r2 = _load("goosedown_round2")

NOW = 1_800_000_000
VPN_ID = "a" * 64
APP_ID = "c" * 64

# Kill switch like a typical VPN container: legacy backend unused (empty ACCEPT),
# nft backend default-deny with tunnel, LAN and a narrow endpoint rule.
KS_NFT_V4 = [
    "-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT DROP",
    "-A OUTPUT -o lo -j ACCEPT",
    "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "-A OUTPUT -s 172.28.0.2/32 -d 192.168.0.0/24 -o eth0 -j ACCEPT",
    "-A OUTPUT -d 203.0.113.9/32 -o eth0 -p udp -m udp --dport 1194 -j ACCEPT",
    "-A OUTPUT -o tun0 -j ACCEPT",
]
KS_NFT_V6 = [
    "-P INPUT DROP", "-P FORWARD DROP", "-P OUTPUT DROP",
    "-A OUTPUT -o lo -j ACCEPT",
    "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "-A OUTPUT -o tun0 -j ACCEPT",
]
EMPTY_ACCEPT = ["-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT"]


def container(name, cid, mode, status="running", health=None):
    return {"name": name, "id": cid, "mode": mode, "status": status, "running": status == "running",
            "restarting": False, "health": health, "pid": 10 if status == "running" else 0,
            "started_at": "2027-01-15T10:00:00Z", "finished_at": "", "compose_project": None,
            "compose_service": None}


def flow(src, dst, proto="tcp", dport=443, unreplied=False, fam=None):
    fam = fam or ("ipv6" if ":" in src else "ipv4")
    tail = " [UNREPLIED]" if unreplied else " [ASSURED]"
    return f"F {fam} 6 {proto} 6 100 ESTABLISHED src={src} dst={dst} sport=40000 dport={dport} src={dst} dst={src} sport={dport} dport=40000{tail}"


def fw(name, v4_legacy, v4_nft, v6_legacy=None, v6_nft=None):
    out = []
    for fam, legacy, nft in (("v4", v4_legacy, v4_nft),
                             ("v6", v6_legacy if v6_legacy is not None else EMPTY_ACCEPT,
                              v6_nft if v6_nft is not None else KS_NFT_V6)):
        for be, rules in (("legacy", legacy), ("nft", nft)):
            if rules is None:
                out.append(f"W {name} {fam} {be} unavailable")
                continue
            out.append(f"W {name} {fam} {be} ok")
            out += [f"R {name} {fam} {be} {r}" for r in rules]
    return out


def snapshot(containers, netns=None, addrs=None, flows=(), firewall=(), proxies=(), proxy_ok=True,
             conntrack="readable", version=2):
    lines = [f"#GOOSEDOWN-COLLECT v{version}", f"#COLLECTED {NOW - 10}", "#DOCKER ok",
             f"#COUNT {len(containers)}"]
    lines += ["C " + json.dumps(c) for c in containers]
    for name, (inode, ifaces) in (netns or {}).items():
        lines.append(f"N {name} {inode} {ifaces}")
    for name, (v4, v6) in ((addrs or {}).items() if version >= 2 else []):
        lines.append(f"A {name} {v4} {v6}")
    lines.append(f"#CONNTRACK {conntrack} {len(flows)}" if conntrack == "readable" else f"#CONNTRACK {conntrack}")
    lines += list(flows)
    if version >= 2:
        lines += list(firewall)
    if version >= 2:
        lines.append("#PROXY " + ("ok" if proxy_ok else "unreadable"))
    lines += list(proxies)
    lines.append(f"#END {len(containers)}")
    return "\n".join(lines) + "\n"


def base_group(app_mode=None):
    cs = [container("vpn-gateway", VPN_ID, "bridge", health="healthy"),
          container("protected-app", APP_ID, app_mode or "container:" + VPN_ID)]
    ns = {"vpn-gateway": ("net:[100]", "tun0"), "protected-app": ("net:[100]", "tun0")}
    addrs = {"vpn-gateway": ("172.28.0.2,10.9.0.2", "-"), "protected-app": ("172.28.0.2,10.9.0.2", "-")}
    return cs, ns, addrs


def policy(**extra):
    cfg = {"version": 1, "groups": [{"name": "example-group", "vpn": "vpn-gateway",
                                     "dependents": ["protected-app"]}]}
    cfg.update(extra)
    return gd.validate_config(cfg)


def evaluate(cfg, text):
    return gd.evaluate(cfg, gd.parse_snapshot(text), {}, now=NOW)


def group_snapshot(flows=(), firewall=None, app_mode=None, addrs_override=None, **kw):
    cs, ns, addrs = base_group(app_mode)
    if app_mode == "host":
        ns["protected-app"] = ("net:[1]", "-")
    if addrs_override:
        addrs.update(addrs_override)
    if app_mode and app_mode != "container:" + VPN_ID:
        addrs["protected-app"] = ("172.28.5.9", "-")
    fwr = firewall if firewall is not None else fw("vpn-gateway", EMPTY_ACCEPT, KS_NFT_V4) + fw("protected-app", EMPTY_ACCEPT, EMPTY_ACCEPT)
    return snapshot(cs, ns, addrs, flows, fwr, **kw)


class EgressTests(unittest.TestCase):
    def test_only_tunnel_endpoint_traffic_is_ok(self):
        text = group_snapshot([flow("172.28.0.2", "203.0.113.9", "udp", 1194)])
        rep = evaluate(policy(), text)
        g = rep["groups"][0]
        self.assertEqual(g["egress"]["state"], "ok")
        self.assertEqual(g["killswitch"]["state"], "ok")
        self.assertEqual(rep["overall"], "ok")

    def test_answered_direct_public_egress_alerts_and_is_attributed_to_group(self):
        text = group_snapshot([flow("172.28.0.2", "198.51.100.20")])
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "alert")
        self.assertEqual(g["egress"]["answered"], 1)
        self.assertIn("group example-group", g["egress"]["reason"])
        self.assertEqual(g["risk_label"], "HIGH")

    def test_unanswered_attempt_is_warning(self):
        text = group_snapshot([flow("172.28.0.2", "198.51.100.20", unreplied=True)])
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "warning")
        self.assertEqual(g["risk_label"], "MEDIUM")

    def test_incoming_reply_is_not_egress(self):
        # A public peer started the connection to the group; the original source is the peer.
        text = group_snapshot([flow("198.51.100.20", "172.28.0.2", dport=8080)])
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "ok")

    def test_private_destinations_are_not_egress(self):
        text = group_snapshot([flow("172.28.0.2", "192.168.0.50"), flow("172.28.0.2", "10.0.0.9"),
                               flow("172.28.0.2", "127.0.0.1")])
        self.assertEqual(evaluate(policy(), text)["groups"][0]["egress"]["state"], "ok")

    def test_ipv6_public_egress(self):
        text = group_snapshot([flow("2001:db8:1::5", "2001:db8:2::9", fam="ipv6")],
                              addrs_override={"vpn-gateway": ("172.28.0.2", "2001:db8:1::5"),
                                              "protected-app": ("172.28.0.2", "2001:db8:1::5")})
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "alert")
        self.assertEqual(g["egress"]["families"], ["ipv6"])

    def test_ipv6_link_local_is_not_public(self):
        text = group_snapshot([flow("2001:db8:1::5", "fe80::1", fam="ipv6")],
                              addrs_override={"vpn-gateway": ("172.28.0.2", "2001:db8:1::5")})
        self.assertEqual(evaluate(policy(), text)["groups"][0]["egress"]["state"], "ok")

    def test_drifted_dependent_on_bridge_uses_its_own_address(self):
        text = group_snapshot([flow("172.28.5.9", "198.51.100.20")], app_mode="bridge")
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "alert")
        self.assertEqual(g["egress"]["state"], "alert")
        self.assertEqual(g["risk_label"], "CRITICAL")

    def test_host_network_dependent_egress_couldnt_check(self):
        text = group_snapshot([], app_mode="host")
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "alert")
        self.assertEqual(g["egress"]["state"], "couldnt_check")

    def test_conntrack_unreadable_is_couldnt_check(self):
        text = group_snapshot([], conntrack="unreadable")
        g = evaluate(policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "couldnt_check")

    def test_addresses_unreadable_is_couldnt_check(self):
        text = group_snapshot([], addrs_override={"vpn-gateway": ("?", "-"), "protected-app": ("?", "-")})
        self.assertEqual(evaluate(policy(), text)["groups"][0]["egress"]["state"], "couldnt_check")

    def test_v1_collector_output_round2_couldnt_check(self):
        cs, ns, _ = base_group()
        text = snapshot(cs, ns, version=1)
        rep = evaluate(policy(), text)
        self.assertEqual(rep["groups"][0]["egress"]["state"], "couldnt_check")

    def test_report_never_contains_destination_addresses(self):
        text = group_snapshot([flow("172.28.0.2", "198.51.100.20"), flow("172.28.0.2", "203.0.113.9", "udp", 1194)])
        blob = json.dumps(evaluate(policy(), text))
        for addr in ("198.51.100.20", "203.0.113.9", "172.28.0.2"):
            self.assertNotIn(addr, blob)


class KillSwitchTests(unittest.TestCase):
    def ks(self, firewall):
        return evaluate(policy(), group_snapshot([], firewall=firewall))["groups"][0]["killswitch"]

    def test_legacy_empty_nft_default_deny_is_ok(self):
        self.assertEqual(self.ks(fw("vpn-gateway", EMPTY_ACCEPT, KS_NFT_V4))["state"], "ok")

    def test_nft_empty_legacy_default_deny_is_ok(self):
        self.assertEqual(self.ks(fw("vpn-gateway", KS_NFT_V4, EMPTY_ACCEPT))["state"], "ok")

    def test_both_backends_accept_without_rules_alerts(self):
        k = self.ks(fw("vpn-gateway", EMPTY_ACCEPT, EMPTY_ACCEPT))
        self.assertEqual(k["state"], "alert")

    def test_permissive_public_exception_alerts(self):
        rules = KS_NFT_V4[:-1] + ["-A OUTPUT -d 198.51.100.0/24 -o eth0 -j ACCEPT", "-A OUTPUT -o tun0 -j ACCEPT"]
        self.assertEqual(self.ks(fw("vpn-gateway", EMPTY_ACCEPT, rules))["state"], "alert")

    def test_unrestricted_accept_outside_tunnel_alerts(self):
        rules = KS_NFT_V4 + ["-A OUTPUT -o eth0 -j ACCEPT"]
        self.assertEqual(self.ks(fw("vpn-gateway", EMPTY_ACCEPT, rules))["state"], "alert")

    def test_ipv6_not_default_deny_alerts(self):
        # The container has a global IPv6 address, so its IPv6 rules matter.
        text = group_snapshot([], firewall=fw("vpn-gateway", EMPTY_ACCEPT, KS_NFT_V4, EMPTY_ACCEPT, EMPTY_ACCEPT),
                              addrs_override={"vpn-gateway": ("172.28.0.2", "2001:db8::2")})
        k = evaluate(policy(), text)["groups"][0]["killswitch"]
        self.assertEqual(k["state"], "alert")
        self.assertIn("v6", k["reason"])

    def test_final_drop_rule_counts_as_default_deny(self):
        rules = ["-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT",
                 "-A OUTPUT -o tun0 -j ACCEPT", "-A OUTPUT -j DROP"]
        self.assertEqual(self.ks(fw("vpn-gateway", EMPTY_ACCEPT, rules))["state"], "ok")

    def test_unreadable_rules_couldnt_check(self):
        k = self.ks(fw("vpn-gateway", None, None, None, None))
        self.assertEqual(k["state"], "couldnt_check")

    def test_inferred_endpoint_allows_only_exact_proto_port(self):
        ok = group_snapshot([flow("172.28.0.2", "203.0.113.9", "udp", 1194)])
        bad = group_snapshot([flow("172.28.0.2", "203.0.113.9", "tcp", 443)])
        self.assertEqual(evaluate(policy(), ok)["groups"][0]["egress"]["state"], "ok")
        self.assertEqual(evaluate(policy(), bad)["groups"][0]["egress"]["state"], "alert")


class AllowlistTests(unittest.TestCase):
    def test_public_range_in_private_subnets_rejected(self):
        with self.assertRaises(gd.ConfigError):
            policy(allowlists={"private_subnets": ["198.51.100.0/24"]})
        with self.assertRaises(gd.ConfigError):
            policy(allowlists={"private_subnets": ["0.0.0.0/0"]})

    def test_private_subnet_allowed(self):
        cfg = policy(allowlists={"private_subnets": ["172.28.0.0/16"]})
        text = group_snapshot([flow("172.28.0.2", "198.51.100.7")])
        self.assertEqual(evaluate(policy(), text)["groups"][0]["egress"]["state"], "alert")
        # 198.51.100.7 is a documentation (public stand-in) address, still alert; private ok:
        text = group_snapshot([flow("172.28.0.2", "172.28.9.9")])
        self.assertEqual(evaluate(cfg, text)["groups"][0]["egress"]["state"], "ok")

    def test_pinned_endpoint_replaces_inferred(self):
        cfg = policy(allowlists={"vpn_endpoints": {"example-group": [
            {"address": "203.0.113.77", "proto": "udp", "port": 51820}]}})
        text = group_snapshot([flow("172.28.0.2", "203.0.113.77", "udp", 51820)])
        self.assertEqual(evaluate(cfg, text)["groups"][0]["egress"]["state"], "ok")
        text = group_snapshot([flow("172.28.0.2", "203.0.113.9", "udp", 1194)])
        self.assertEqual(evaluate(cfg, text)["groups"][0]["egress"]["state"], "alert")

    def test_exception_requires_proto_port_and_narrow_destination(self):
        for bad in ({"container": "protected-app", "destination": "198.51.100.5/32", "proto": "tcp"},
                    {"container": "protected-app", "destination": "198.51.0.0/16", "proto": "tcp", "port": 443},
                    {"container": "protected-app", "destination": "198.51.100.5/32", "port": 443}):
            with self.assertRaises(gd.ConfigError):
                policy(allowlists={"exceptions": [bad]})

    def test_exception_matches_only_its_proto_and_port(self):
        cfg = policy(allowlists={"exceptions": [{"container": "protected-app", "destination": "198.51.100.5/32",
                                                 "proto": "tcp", "port": 443}]})
        self.assertEqual(evaluate(cfg, group_snapshot([flow("172.28.0.2", "198.51.100.5", "tcp", 443)]))
                         ["groups"][0]["egress"]["state"], "ok")
        self.assertEqual(evaluate(cfg, group_snapshot([flow("172.28.0.2", "198.51.100.5", "tcp", 80)]))
                         ["groups"][0]["egress"]["state"], "alert")

    def test_maintenance_window_expires_and_does_not_change_results(self):
        win = [{"start": "2027-01-15T02:30:00-05:00", "end": "2027-01-15T04:00:00-05:00"}]
        cfg = policy(maintenance_windows=win, max_snapshot_age_sec=6 * 3600)
        text = group_snapshot([flow("172.28.0.2", "198.51.100.20")])
        during = gd.evaluate(cfg, gd.parse_snapshot(text), {}, now=NOW)
        after = gd.evaluate(cfg, gd.parse_snapshot(text), {}, now=NOW + 2 * 3600)
        self.assertTrue(during["notifications"]["delay"])
        self.assertFalse(after["notifications"]["delay"])
        self.assertEqual(during["groups"][0]["egress"]["state"], "alert")
        with self.assertRaises(gd.ConfigError):
            policy(maintenance_windows=[{"start": "2027-01-15T07:00:00-05:00", "end": "2027-01-17T02:30:00-05:00"}])


def proxy_snapshot(app_status="running", proxies=("P proxy-app HTTP_PROXY vpn-proxy 8888",),
                   flows=(), vpn_status="running", app_mode="bridge", proxy_ok=True):
    cs = [container("vpn-gateway", VPN_ID, "bridge", health="healthy"),
          container("protected-app", APP_ID, "container:" + VPN_ID),
          container("vpn-proxy", "e" * 64, "bridge", status=vpn_status, health="healthy"),
          container("proxy-app", "f" * 64, app_mode, status=app_status)]
    ns = {"vpn-gateway": ("net:[100]", "tun0"), "protected-app": ("net:[100]", "tun0"),
          "vpn-proxy": ("net:[300]", "tun0"), "proxy-app": ("net:[400]", "-")}
    addrs = {"vpn-gateway": ("172.28.0.2", "-"), "protected-app": ("172.28.0.2", "-"),
             "vpn-proxy": ("172.29.0.2", "-"), "proxy-app": ("172.30.0.5", "-")}
    fwr = fw("vpn-gateway", EMPTY_ACCEPT, KS_NFT_V4) + fw("vpn-proxy", EMPTY_ACCEPT, KS_NFT_V4)
    return snapshot(cs, ns, addrs, flows, fwr, proxies, proxy_ok)


def proxy_policy(**extra):
    cfg = {"version": 1,
           "groups": [{"name": "example-group", "vpn": "vpn-gateway", "dependents": ["protected-app"]},
                      {"name": "proxy-group", "vpn": "vpn-proxy", "dependents": ["proxy-sidecar"]}],
           "proxy_clients": [{"app": "proxy-app", "group": "proxy-group",
                              "proxy_host": "vpn-proxy", "proxy_port": 8888}]}
    cfg.update(extra)
    return gd.validate_config(cfg)


class ProxyClientTests(unittest.TestCase):
    def pc(self, text, cfg=None):
        return evaluate(cfg or proxy_policy(), text)["proxy_clients"][0]

    def test_expected_proxy_and_group_up_is_ok(self):
        p = self.pc(proxy_snapshot(flows=[flow("172.30.0.5", "172.29.0.2", dport=8888)]))
        self.assertEqual(p["proxy_setting"]["state"], "ok")
        self.assertEqual(p["vpn_group"]["state"], "ok")
        self.assertEqual(p["bypass"]["state"], "ok")

    def test_proxy_setting_changed_alerts(self):
        p = self.pc(proxy_snapshot(proxies=["P proxy-app HTTP_PROXY other-proxy 8888"]))
        self.assertEqual(p["proxy_setting"]["state"], "alert")

    def test_proxy_setting_removed_alerts(self):
        p = self.pc(proxy_snapshot(proxies=[]))
        self.assertEqual(p["proxy_setting"]["state"], "alert")

    def test_proxy_settings_unreadable_couldnt_check(self):
        p = self.pc(proxy_snapshot(proxy_ok=False))
        self.assertEqual(p["proxy_setting"]["state"], "couldnt_check")

    def test_vpn_group_down_while_app_runs_alerts(self):
        p = self.pc(proxy_snapshot(vpn_status="exited"))
        self.assertEqual(p["vpn_group"]["state"], "alert")

    def test_direct_public_bypass_alerts(self):
        p = self.pc(proxy_snapshot(flows=[flow("172.30.0.5", "198.51.100.30")]))
        self.assertEqual(p["bypass"]["state"], "alert")
        self.assertEqual(p["risk_label"], "HIGH")

    def test_stopped_app_is_not_applicable(self):
        p = self.pc(proxy_snapshot(app_status="exited", vpn_status="exited"))
        self.assertEqual(p["state"], "not_applicable")

    def test_host_network_app_bypass_couldnt_check(self):
        p = self.pc(proxy_snapshot(app_mode="host"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check")


class ScorerTests(unittest.TestCase):
    def test_python_rules(self):
        z = {k: 0 for k in r2.FLAG_ORDER}
        self.assertEqual(r2.python_risk(z), 0)
        self.assertEqual(r2.python_risk({**z, "couldnt_check": 1}), 2)
        self.assertEqual(r2.python_risk({**z, "attachment_alert": 1}), 3)
        self.assertEqual(r2.python_risk({**z, "attachment_alert": 1, "egress_answered": 1}), 4)
        self.assertEqual(r2.python_risk({**z, "egress_answered": 1, "killswitch_alert": 1}), 4)
        self.assertEqual(r2.python_risk({**z, "proxy_alert": 1, "killswitch_alert": 1}), 4)
        self.assertEqual(r2.python_risk({**z, "attachment_warning": 1}), 1)

    def test_missing_scorer_uses_fallback(self):
        rep = gd.evaluate(policy(), gd.parse_snapshot(group_snapshot([])), {}, now=NOW,
                          classifier_cmd="/nonexistent/goosedown-audit")
        self.assertEqual(rep["scorer"], "python-fallback")

    def test_proofs_state_exact_equality(self):
        with open(os.path.join(HERE, "..", "rattle", "core", "src", "lib.rt"), encoding="utf-8") as fh:
            lib = fh.read()
        for fn in ("evaluate_risk", "is_actionable", "is_incomplete"):
            self.assertIn(f"result ≡ specs.{fn}", lib)
        self.assertIn("#![total]", lib)

    def test_verified_scorer_matches_fallback_everywhere(self):
        cmd = os.environ.get("GOOSEDOWN_CLASSIFIER_CMD")
        if not cmd:
            self.skipTest("GOOSEDOWN_CLASSIFIER_CMD not set")
        rows = []
        combos = list(itertools.product((0, 1), repeat=len(r2.FLAG_ORDER)))
        for i, combo in enumerate(combos):
            rows.append(f"k{i}\t" + "\t".join(map(str, combo)))
        proc = subprocess.run(cmd.split(), input="\n".join(rows) + "\n", capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        got = {json.loads(l)["key"]: json.loads(l)["risk_code"] for l in proc.stdout.splitlines()}
        self.assertEqual(len(got), len(combos))
        for i, combo in enumerate(combos):
            self.assertEqual(got[f"k{i}"], r2.python_risk(dict(zip(r2.FLAG_ORDER, combo))), combo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
