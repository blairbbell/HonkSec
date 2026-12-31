#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_review2.py
Project: HonkSec - GooseDown second review fixes
Purpose:
  Regression tests for the second review's three "Fix before merge" items: a
  RETURN that matches only some traffic in a kill-switch chain was ignored, so
  exceptions that fall back to an ACCEPT policy passed as default-deny.
  Also covers goto and RETURN that end without a verdict, and proxy clients
  that share another container's network namespace.

  The cases are the reviewer's reproductions, plus the safe variants that must
  stay "ok" so the fix does not turn every RETURN into an alert.

  Names are made up and addresses use documentation ranges.
===============================================================================
"""
from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR_DIR = os.path.join(HERE, "..", "sensor")
sys.path.insert(0, SENSOR_DIR)
sys.path.insert(0, HERE)

import test_goosedown_round2 as fx  # noqa: E402  (fixture helpers)
import test_goosedown_review as rv  # noqa: E402  (kill-switch and snapshot helpers)

gd, r2 = fx.gd, fx.r2
killswitch = rv.killswitch
with_lines = rv.with_lines


class ReturnInKillSwitchChainTests(unittest.TestCase):
    def test_partial_return_in_jumped_chain_with_accept_policy_alerts(self):
        # Reviewer reproduction: UDP to port 9999 returns from KS and meets the ACCEPT policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -o eth0 -p udp -m udp --dport 9999 -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_return_directly_in_output_with_accept_policy_alerts(self):
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -p udp -m udp --dport 9999 -j RETURN",
                        "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_unconditional_return_in_jumped_chain_with_accept_policy_alerts(self):
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS", "-A KS -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_return_with_drop_policy_is_still_default_deny(self):
        # Returned packets meet the DROP policy, so the kill switch still holds.
        k = killswitch(["-P OUTPUT DROP", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -o eth0 -p udp -m udp --dport 9999 -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_partial_return_from_jumped_chain_caught_by_later_drop_is_ok(self):
        # A jump returns to the caller, where the following DROP catches the returned packets.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -p udp -j RETURN", "-A KS -j DROP", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_return_for_established_traffic_only_is_ok(self):
        # RETURN limited to replies of established connections cannot match new egress.
        k = killswitch(["-P OUTPUT DROP", "-N KS", "-A OUTPUT -j KS",
                        "-A KS -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN", "-A KS -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])


class GotoAndReturnInOutputTests(unittest.TestCase):
    def test_goto_chain_without_final_drop_and_accept_policy_alerts(self):
        # Reviewer reproduction: KS ends without a verdict; a goto does not come back,
        # so the ACCEPT policy of OUTPUT decides.
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -g KS", "-N KS", "-A KS -o tun0 -j ACCEPT"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_bare_return_in_output_with_accept_policy_alerts(self):
        # Reviewer reproduction: RETURN in a built-in chain applies its policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-A OUTPUT -j RETURN", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_partial_goto_to_chain_that_falls_through_with_accept_policy_alerts(self):
        # UDP packets goto KS, which falls through; they get the OUTPUT policy, not the later DROP.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -p udp -g KS",
                        "-A KS -o tun0 -j ACCEPT", "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_goto_inside_jumped_chain_falls_back_to_accept_policy_alerts(self):
        # OUTPUT jumps to A; A gotos B; B returns, which leaves A (goto), and A was
        # entered by a jump, so the packet is back in OUTPUT and meets its ACCEPT policy.
        k = killswitch(["-P OUTPUT ACCEPT", "-N A", "-N B", "-A OUTPUT -j A", "-A A -g B",
                        "-A B -j RETURN", "-A A -j DROP"])
        self.assertEqual(k["state"], "alert", k["reason"])

    def test_goto_chain_without_final_drop_and_drop_policy_is_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -g KS", "-N KS", "-A KS -o tun0 -j ACCEPT"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_bare_return_in_output_with_drop_policy_is_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-A OUTPUT -j RETURN", "-A OUTPUT -o eth0 -j ACCEPT"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_jump_chain_without_final_drop_caught_by_later_drop_is_ok(self):
        # Unlike goto, a jump comes back to the next rule of the caller.
        k = killswitch(["-P OUTPUT ACCEPT", "-N KS", "-A OUTPUT -j KS", "-A KS -o tun0 -j ACCEPT",
                        "-A OUTPUT -j DROP"])
        self.assertEqual(k["state"], "ok", k["reason"])

    def test_chain_loop_is_not_ok(self):
        k = killswitch(["-P OUTPUT DROP", "-N A", "-N B", "-A OUTPUT -j A", "-A A -j B", "-A B -j A"])
        self.assertNotEqual(k["state"], "ok", k["reason"])


MV_ID = "9" * 64


def shared_proxy_snapshot(app_mode, app_inode, owner_driver="macvlan", owner_mode="macvlan-net",
                          owner_inode=None, flows=()):
    """
    The proxy fixture plus a macvlan container "vpn-mv" that proxy-app may share.

    owner_inode defaults to the proxy client's inode, so both run in one namespace.
    """
    lines = fx.proxy_snapshot(flows=flows).rstrip("\n").split("\n")
    out = []
    for line in lines:
        if line.startswith("C "):
            rec = json.loads(line[2:])
            if rec["name"] == "proxy-app":
                rec["mode"] = app_mode
            out.append("C " + json.dumps(rec))
        elif line.startswith("N proxy-app "):
            out.append(f"N proxy-app {app_inode} -")
        elif line.startswith("#END"):
            out.append("C " + json.dumps(fx.container("vpn-mv", MV_ID, owner_mode)))
            out.append(f"N vpn-mv {owner_inode or app_inode} -")
            out.append("A vpn-mv 172.30.0.5 -")
            out += ["D vpn-gateway bridge", "D protected-app shared", "D vpn-proxy bridge",
                    f"D vpn-mv {owner_driver}", "D proxy-app shared"]
            # The container count grows by one (vpn-mv).
            out.append(line)
        else:
            out.append(line)
    text = "\n".join(out) + "\n"
    count = sum(1 for l in out if l.startswith("C "))
    text = text.replace("#COUNT 4", f"#COUNT {count}").replace("#END 4", f"#END {count}")
    return text


class SharedNamespaceProxyClientTests(unittest.TestCase):
    def pc(self, text):
        return fx.evaluate(fx.proxy_policy(), text)["proxy_clients"][0]

    def test_proxy_client_sharing_macvlan_container_by_id_is_couldnt_check(self):
        # Reviewer reproduction: proxy-app uses container:vpn-mv, and vpn-mv is on macvlan.
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])
        self.assertNotEqual(p["state"], "ok")

    def test_proxy_client_sharing_macvlan_container_by_name_is_couldnt_check(self):
        p = self.pc(shared_proxy_snapshot("container:vpn-mv", "net:[500]"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])

    def test_proxy_client_sharing_ipvlan_container_is_couldnt_check(self):
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]", owner_driver="ipvlan"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])

    def test_proxy_client_with_same_netns_inode_as_macvlan_container_is_couldnt_check(self):
        # The mode does not name the owner, but the namespace inode matches vpn-mv.
        p = self.pc(shared_proxy_snapshot("bridge", "net:[500]"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])

    def test_proxy_client_sharing_unresolvable_namespace_is_couldnt_check(self):
        # container:<id> of a container that is not listed, and no inode match.
        p = self.pc(shared_proxy_snapshot("container:" + "8" * 64, "net:[500]", owner_inode="net:[600]"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])

    def test_proxy_client_sharing_bridge_container_stays_ok(self):
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]", owner_driver="bridge"))
        self.assertEqual(p["bypass"]["state"], "ok", p["bypass"])

    def test_shared_macvlan_does_not_hide_found_bypass(self):
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]",
                                          flows=[fx.flow("172.30.0.5", "198.51.100.9")]))
        self.assertEqual(p["bypass"]["state"], "alert", p["bypass"])


    def test_proxy_client_checks_connections_of_namespace_owner(self):
        # The owner has another address; a connection from it is traffic from the shared namespace.
        text = shared_proxy_snapshot("container:" + MV_ID, "net:[500]", owner_driver="bridge",
                                     flows=[fx.flow("172.30.0.6", "198.51.100.9")])
        text = text.replace("A vpn-mv 172.30.0.5 -", "A vpn-mv 172.30.0.5,172.30.0.6 -")
        p = self.pc(text)
        self.assertEqual(p["bypass"]["state"], "alert", p["bypass"])

    def test_proxy_client_unreadable_addresses_uses_namespace_owner(self):
        text = shared_proxy_snapshot("container:" + MV_ID, "net:[500]", owner_driver="bridge",
                                     flows=[fx.flow("172.30.0.5", "198.51.100.9")])
        text = text.replace("A proxy-app 172.30.0.5 -", "A proxy-app ? ?")
        p = self.pc(text)
        self.assertEqual(p["bypass"]["state"], "alert", p["bypass"])

    def test_proxy_client_sharing_host_network_owner_is_couldnt_check(self):
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]",
                                          owner_driver="host", owner_mode="host"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])

    def test_proxy_client_namespace_mismatch_is_couldnt_check(self):
        # The referenced owner restarted into a different namespace.
        p = self.pc(shared_proxy_snapshot("container:" + MV_ID, "net:[500]",
                                          owner_driver="bridge", owner_inode="net:[600]"))
        self.assertEqual(p["bypass"]["state"], "couldnt_check", p["bypass"])


if __name__ == "__main__":
    unittest.main()
