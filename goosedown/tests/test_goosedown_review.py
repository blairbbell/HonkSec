#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_review.py
Project: HonkSec - GooseDown review fixes
Purpose:
  One or more regression tests for every finding in the pull request review of
  GooseDown: kill-switch chain following, broad and negated rules, macvlan and
  ipvlan networks, unreadable addresses, proxy-client warnings, unknown VPN
  group state, warning status and incidents, dry-run state, notification
  config errors, tunnel interface names, collector failures, private_subnets,
  containers without IPv6, unanswered connection-table entries, reminders
  while an incident is open, and message wording.

  Names are made up and addresses use documentation ranges.
===============================================================================
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
SENSOR_DIR = os.path.join(ROOT, "sensor")
COLLECTOR = os.path.join(ROOT, "collector", "goosedown-collect.sh")
sys.path.insert(0, SENSOR_DIR)
sys.path.insert(0, HERE)

import test_goosedown_round2 as fx  # noqa: E402  (fixture helpers)
import goosedown_report as rp  # noqa: E402
import test_goosedown_round3 as r3  # noqa: E402

gd, r2 = fx.gd, fx.r2
NOON = r3.NOON


def ks_rules(rules, v6=None):
    return fx.fw("vpn-gateway", fx.EMPTY_ACCEPT, rules, fx.EMPTY_ACCEPT, v6 if v6 is not None else fx.KS_NFT_V6)


def killswitch(rules, addrs=None, cfg=None, netns=None):
    text = fx.group_snapshot([], firewall=ks_rules(rules), addrs_override=addrs)
    if netns:
        pass
    return fx.evaluate(cfg or fx.policy(), text)["groups"][0]["killswitch"]


class KillSwitchReviewTests(unittest.TestCase):
    def test_custom_chain_accept_is_not_default_deny(self):
        k = killswitch(["-P OUTPUT DROP", "-N CUSTOM", "-A OUTPUT -j CUSTOM", "-A CUSTOM -j ACCEPT"])
        self.assertEqual(k["state"], "alert")

    def test_accept_policy_with_jump_to_drop_chain_is_default_deny(self):
        k = killswitch(["-P OUTPUT ACCEPT", "-N CUSTOM", "-A OUTPUT -o tun0 -j ACCEPT",
                        "-A OUTPUT -j CUSTOM", "-A CUSTOM -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_goto_custom_chain_accept_alerts(self):
        k = killswitch(["-P OUTPUT DROP", "-N CUSTOM", "-A OUTPUT -g CUSTOM", "-A CUSTOM -j ACCEPT"])
        self.assertEqual(k["state"], "alert")

    def test_broad_range_half_internet_alerts(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -d 0.0.0.0/1 -o eth0 -j ACCEPT", "-A OUTPUT -o tun0 -j ACCEPT"])
        self.assertEqual(k["state"], "alert")

    def test_broad_ipv6_range_alerts(self):
        a = r2.analyze_backend(["-P OUTPUT DROP", "-A OUTPUT -d 2000::/3 -j ACCEPT"], {"tun0"})
        self.assertEqual(a["permissive"], 1)

    def test_negated_ctstate_alerts(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -o eth0 -m conntrack ! --ctstate RELATED,ESTABLISHED -j ACCEPT"])
        self.assertEqual(k["state"], "alert")

    def test_negated_interface_alerts(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT ! -o eth1 -j ACCEPT"])
        self.assertEqual(k["state"], "alert")

    def test_typical_kill_switch_still_ok(self):
        k = killswitch(fx.KS_NFT_V4)
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_unknown_target_is_couldnt_check_not_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -j WEIRD-TARGET"])
        self.assertEqual(k["state"], "couldnt_check", k["reason"])

    def test_policy_tunnel_name_is_recognised(self):
        cfg = fx.policy(groups=[{"name": "example-group", "vpn": "vpn-gateway", "dependents": ["protected-app"],
                                 "tunnel_interfaces": ["tunx0"]}])
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -o tunx0 -j ACCEPT"], cfg=cfg)
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_letter_suffix_tunnel_name_is_recognised(self):
        a = r2.analyze_backend(["-P OUTPUT DROP", "-A OUTPUT -o ztabc123 -j ACCEPT"], set())
        self.assertEqual(a["permissive"], 0)

    def test_no_ipv6_makes_v6_not_applicable(self):
        k = killswitch(fx.KS_NFT_V4)   # fixture addresses have no IPv6 ("-")
        text = fx.group_snapshot([], firewall=fx.fw("vpn-gateway", fx.EMPTY_ACCEPT, fx.KS_NFT_V4,
                                                    fx.EMPTY_ACCEPT, fx.EMPTY_ACCEPT))
        k = fx.evaluate(fx.policy(), text)["groups"][0]["killswitch"]
        self.assertEqual(k["state"], "ok", k["reason"])
        self.assertIn("IPv6 not applicable", k["reason"])


def with_lines(text, extra):
    lines = text.rstrip("\n").split("\n")
    idx = next(i for i, l in enumerate(lines) if l.startswith("#END"))
    return "\n".join(lines[:idx] + extra + lines[idx:]) + "\n"


class EgressReviewTests(unittest.TestCase):
    LEAK = None

    def leak_flow(self):
        return fx.flow("172.28.0.2", "198.51.100.7")

    def test_macvlan_is_couldnt_check(self):
        text = with_lines(fx.group_snapshot([]), ["D vpn-gateway macvlan", "D protected-app macvlan"])
        g = fx.evaluate(fx.policy(), text)["groups"][0]
        self.assertEqual(g["egress"]["state"], "couldnt_check")
        self.assertIn("macvlan", g["egress"]["reason"])

    def test_ipvlan_is_couldnt_check(self):
        text = with_lines(fx.group_snapshot([]), ["D vpn-gateway bridge", "D protected-app ipvlan"])
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "couldnt_check")

    def test_bridge_driver_is_ok(self):
        text = with_lines(fx.group_snapshot([]), ["D vpn-gateway bridge", "D protected-app bridge"])
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "ok")

    def test_unknown_driver_is_couldnt_check(self):
        text = with_lines(fx.group_snapshot([]), ["D vpn-gateway ?", "D protected-app bridge"])
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "couldnt_check")

    def test_macvlan_does_not_hide_found_leak(self):
        text = with_lines(fx.group_snapshot([self.leak_flow()]), ["D vpn-gateway macvlan", "D protected-app macvlan"])
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "alert")

    def test_unreadable_dependent_address_does_not_hide_leak(self):
        text = fx.group_snapshot([self.leak_flow()], addrs_override={"protected-app": ("?", "?")})
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "alert")

    def test_unreadable_ipv6_of_one_container_does_not_hide_leak(self):
        text = fx.group_snapshot([self.leak_flow()], addrs_override={"protected-app": ("172.28.0.2", "?")})
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "alert")

    def test_unreadable_address_without_leak_is_couldnt_check(self):
        text = fx.group_snapshot([], addrs_override={"protected-app": ("172.28.0.2", "?")})
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "couldnt_check")

    def test_host_network_dependent_does_not_hide_leak_from_vpn_container(self):
        text = fx.group_snapshot([self.leak_flow()], app_mode="host")
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "alert")

    def test_unlisted_private_destination_counts_when_private_subnets_set(self):
        cfg = fx.policy(allowlists={"private_subnets": ["192.168.0.0/16"]})
        text = fx.group_snapshot([fx.flow("172.28.0.2", "10.20.30.40")])
        self.assertEqual(fx.evaluate(cfg, text)["groups"][0]["egress"]["state"], "alert")
        text = fx.group_snapshot([fx.flow("172.28.0.2", "192.168.5.5")])
        self.assertEqual(fx.evaluate(cfg, text)["groups"][0]["egress"]["state"], "ok")

    def test_private_destinations_fine_without_private_subnets(self):
        text = fx.group_snapshot([fx.flow("172.28.0.2", "10.20.30.40")])
        self.assertEqual(fx.evaluate(fx.policy(), text)["groups"][0]["egress"]["state"], "ok")


class ProxyReviewTests(unittest.TestCase):
    def proxy_group_snapshot(self, app_status="stopped", ifaces="tun0", flows=()):
        cs = [fx.container("vpn-gateway", fx.VPN_ID, "bridge", health="healthy"),
              fx.container("protected-app", fx.APP_ID, "container:" + fx.VPN_ID),
              fx.container("vpn-proxy", "e" * 64, "bridge", health="healthy"),
              fx.container("proxy-sidecar", "d" * 64, "container:" + "e" * 64, status=app_status),
              fx.container("proxy-app", "f" * 64, "bridge")]
        ns = {"vpn-gateway": ("net:[100]", "tun0"), "protected-app": ("net:[100]", "tun0"),
              "vpn-proxy": ("net:[300]", ifaces), "proxy-sidecar": ("net:[300]", ifaces),
              "proxy-app": ("net:[400]", "-")}
        addrs = {"vpn-gateway": ("172.28.0.2", "-"), "protected-app": ("172.28.0.2", "-"),
                 "vpn-proxy": ("172.29.0.2", "-"), "proxy-sidecar": ("172.29.0.2", "-"),
                 "proxy-app": ("172.30.0.5", "-")}
        fwr = fx.fw("vpn-gateway", fx.EMPTY_ACCEPT, fx.KS_NFT_V4) + fx.fw("vpn-proxy", fx.EMPTY_ACCEPT, fx.KS_NFT_V4)
        return fx.snapshot(cs, ns, addrs, flows, fwr, ["P proxy-app HTTP_PROXY vpn-proxy 8888"])

    def pc(self, text):
        rep = fx.evaluate(fx.proxy_policy(), text)
        return rep, rep["proxy_clients"][0]

    def test_proxy_warning_scores_medium_not_info(self):
        text = self.proxy_group_snapshot(app_status="running",
                                         flows=[fx.flow("172.30.0.5", "198.51.100.9", unreplied=True)])
        rep, pc = self.pc(text)
        self.assertEqual(pc["bypass"]["state"], "warning", pc["bypass"])
        self.assertEqual(pc["risk_label"], "MEDIUM")
        grp = next(g for g in rep["groups"] if g["name"] == "proxy-group")
        subs = {s["name"]: s for s in rp.group_subjects(rep)}
        self.assertEqual(subs["proxy-group"]["status"], "warning")
        self.assertIn("egress_attempt", subs["proxy-group"]["flags"])

    def test_missing_tunnel_with_stopped_dependents_is_not_up(self):
        rep, pc = self.pc(self.proxy_group_snapshot(app_status="stopped", ifaces="-"))
        self.assertNotEqual(pc["vpn_group"]["state"], "ok", pc["vpn_group"])

    def test_unreadable_interfaces_are_not_up(self):
        rep, pc = self.pc(self.proxy_group_snapshot(app_status="running", ifaces="?"))
        self.assertEqual(pc["vpn_group"]["state"], "couldnt_check", pc["vpn_group"])

    def test_group_up_still_ok(self):
        rep, pc = self.pc(self.proxy_group_snapshot(app_status="stopped", ifaces="tun0"))
        self.assertEqual(pc["vpn_group"]["state"], "ok", pc["vpn_group"])


class ReportReviewTests(unittest.TestCase):
    def run_(self, rep, st, now, d=None):
        d = d or r3.FakeDelivery()
        out = rp.process(rep, st, now, r3.cfg(), d)
        return out, d

    def test_warning_does_not_close_open_incident(self):
        st = {}
        self.run_(r3.HIGH_DRIFT(), st, NOON)
        warn = r3.report([r3.group(risk=2, state="warning", egress="warning")])
        _, d = self.run_(warn, st, NOON + 300)
        self.assertFalse(any("recovered" in n[1].lower() or "back to normal" in n[2] for n in d.notes()))
        self.assertTrue(st["incidents"]["group:example-group"]["open"])
        _, d = self.run_(r3.report(), st, NOON + 600)
        self.assertEqual(len(d.notes()), 1)
        self.assertIn("recovered", d.notes()[0][1].lower())

    def test_pending_health_warning_does_not_recover(self):
        st = {}
        down = r3.report([r3.group(risk=3, state="alert", health="alert")], overall="alert")
        self.run_(down, st, NOON)
        pending = r3.report([r3.group(risk=1, state="warning", health="warning")])
        _, d = self.run_(pending, st, NOON + 300)
        self.assertEqual(d.notes(), [])
        self.assertTrue(st["incidents"]["group:example-group"]["open"])

    def test_reminder_while_open_incident_cannot_be_checked(self):
        st = {}
        self.run_(r3.HIGH_DRIFT(), st, NOON)
        sent = []
        for day in range(1, 4):
            for step in range(3):
                _, d = self.run_(r3.CC(), st, NOON + day * 86400 + step * 300)
                sent += d.notes()
        self.assertTrue(any("reminder" in n[1].lower() for n in sent), [n[1] for n in sent])

    def test_answered_egress_message_does_not_say_blocking(self):
        rep = r3.report([r3.group(risk=3, state="alert", egress="alert")], overall="alert")
        st = {}
        _, d = self.run_(rep, st, NOON)
        msg = d.notes()[0][2]
        self.assertNotIn("still appears to be blocking", msg)
        self.assertIn("traffic got out", msg)

    def test_unanswered_entry_text_is_not_blocked(self):
        f = rp.PLUGIN_CONTRACT["flags"]["egress_attempt"]
        self.assertNotIn("blocked", f["label"].lower())
        self.assertNotIn("probably blocked", f["meaning"])
        self.assertIn("got past", f["meaning"])


class CliReviewTests(unittest.TestCase):
    def cli(self, args):
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = rp.main(args)
        return rc, buf.getvalue()

    def test_dry_run_then_live_state_not_marked(self):
        with tempfile.TemporaryDirectory() as tmp:
            repf, stf = os.path.join(tmp, "r.json"), os.path.join(tmp, "s.json")
            with open(repf, "w") as fh:
                json.dump(r3.HIGH_DRIFT(), fh)
            self.cli(["--report", repf, "--state", stf, "--now", str(NOON)])
            self.assertFalse(os.path.exists(stf))
            self.cli(["--report", repf, "--state", stf, "--delivery", "mock", "--mock-log",
                      os.path.join(tmp, "m.log"), "--now", str(NOON)])
            self.assertFalse(os.path.exists(stf))

    def write_cfg(self, tmp, content):
        p = os.path.join(tmp, "n.json")
        with open(p, "w") as fh:
            fh.write(content)
        return p

    def test_bad_notify_config_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            repf = os.path.join(tmp, "r.json")
            with open(repf, "w") as fh:
                json.dump(r3.HIGH_DRIFT(), fh)
            bad = [os.path.join(tmp, "missing.json"),
                   self.write_cfg(tmp, "{not json"),
                   os.path.join(tmp, "list.json"),
                   os.path.join(tmp, "tz.json")]
            with open(bad[2], "w") as fh:
                fh.write("[]")
            with open(bad[3], "w") as fh:
                fh.write(json.dumps({"timezone": "Not/AZone"}))
            for b in bad:
                rc, out = self.cli(["--report", repf, "--notify-config", b, "--now", str(NOON)])
                self.assertEqual(rc, 3, (b, out))

    def test_good_notify_config_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            repf = os.path.join(tmp, "r.json")
            with open(repf, "w") as fh:
                json.dump(r3.HIGH_DRIFT(), fh)
            rc, _ = self.cli(["--report", repf, "--notify-config", self.write_cfg(tmp, '{"timezone": "UTC"}')])
            self.assertEqual(rc, 0)


class CollectorReviewTests(unittest.TestCase):
    def run_collector(self, docker_script):
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "docker")
            with open(fake, "w") as fh:
                fh.write(docker_script)
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
            # The collector sets its own PATH, so run a copy whose PATH starts with the stand-in.
            src = open(COLLECTOR).read().replace("PATH=/usr/local/sbin:", "PATH=" + tmp + ":/usr/local/sbin:", 1)
            copy = os.path.join(tmp, "collect.sh")
            with open(copy, "w") as fh:
                fh.write(src)
            return subprocess.run(["bash", copy], capture_output=True, text=True, timeout=60).stdout

    def test_inspect_failure_is_reported(self):
        out = self.run_collector('#!/bin/sh\nif [ "$1" = ps ]; then echo abc; exit 0; fi\nexit 1\n')
        self.assertIn("docker-inspect-failed", out)
        self.assertNotIn("#DOCKER ok", out)

    def test_proxy_inspect_failure_is_unreadable(self):
        script = '''#!/bin/sh
if [ "$1" = ps ]; then echo abc; exit 0; fi
if [ "$1" = inspect ]; then
  n=$(cat "$(dirname "$0")/count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$(dirname "$0")/count"
  if [ $n -le 1 ]; then echo '[{"Name":"/a","Id":"abc","HostConfig":{"NetworkMode":"bridge"},"State":{"Status":"exited","Running":false,"Pid":0}}]'; exit 0; fi
  exit 1
fi
exit 1
'''
        out = self.run_collector(script)
        self.assertIn("#PROXY unreadable", out)

    def test_collector_reports_all_interface_names_and_drivers(self):
        src = open(COLLECTOR).read()
        self.assertNotIn("tun[0-9]|wg[0-9]", src)
        self.assertIn("#GOOSEDOWN-COLLECT v3", src)
        self.assertIn("set -o pipefail", src)


class DocsReviewTests(unittest.TestCase):
    def test_rattle_path(self):
        self.assertIn("../../../rattle/rattle", open(os.path.join(ROOT, "rattle", "MODULE.bazel")).read())

    def test_readme_describes_finished_tool(self):
        text = open(os.path.join(ROOT, "README.md")).read()
        self.assertNotIn("planned for later rounds", text)
        self.assertNotIn("are not covered", text)
        self.assertIn("macvlan", text)
        root = open(os.path.join(ROOT, "..", "README.md")).read()
        self.assertIn("goosedown/", root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
