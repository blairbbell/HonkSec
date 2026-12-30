#!/usr/bin/env python3
"""
===============================================================================
File: goosedown/tests/test_goosedown_round1.py
Project: HonkSec - GooseDown round 1 tests
Purpose:
  Exercise the policy loader, snapshot parser, attachment checks, VPN health
  checks and "couldn't check" handling with synthetic snapshots only.

  All names are made up (protected-app, vpn-gateway, ...) and all ids are
  repeated hex digits, so nothing here describes a real installation.

Run:
  python3 goosedown/tests/test_goosedown_round1.py
  (FlightSchool picks up every goosedown/tests/test_*.py automatically.)
===============================================================================
"""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR = os.path.join(HERE, "..", "sensor", "goosedown.py")
_spec = importlib.util.spec_from_file_location("goosedown", SENSOR)
gd = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(gd)

NOW = 1_800_000_000  # fixed "current time" for deterministic freshness checks

VPN_ID = "a" * 64
VPN_OLD_ID = "b" * 64
APP_ID = "c" * 64
OTHER_ID = "d" * 64


def container(name, cid, mode, status="running", health=None, pid=100, started="2027-01-15T10:00:00.0Z",
              project=None, service=None, restarting=False):
    """Build one synthetic collector container record."""
    return {"name": name, "id": cid, "mode": mode, "status": status,
            "running": status == "running", "restarting": restarting, "health": health,
            "pid": pid if status == "running" else 0, "started_at": started,
            "finished_at": "0001-01-01T00:00:00Z",
            "compose_project": project, "compose_service": service}


def snapshot(containers, netns=None, collected=NOW - 10, docker="ok", end=True, count=None,
             conntrack="readable"):
    """Render synthetic collector output in the collector's line format."""
    # Round 2 format: a healthy baseline (addresses, empty connection table, default-deny
    # kill switch) so these round 1 tests still judge only attachment and health.
    lines = ["#GOOSEDOWN-COLLECT v2", f"#COLLECTED {collected}", f"#DOCKER {docker}",
             f"#COUNT {len(containers) if count is None else count}"]
    lines += ["C " + json.dumps(c) for c in containers]
    for name, (inode, ifaces) in (netns or {}).items():
        lines.append(f"N {name} {inode} {ifaces}")
    running = [c["name"] for c in containers if c["status"] == "running"]
    for i, name in enumerate(running):
        lines.append(f"A {name} 172.28.{i}.2 -")
    lines.append(f"#CONNTRACK {conntrack}" + (" 0" if conntrack == "readable" else ""))
    for name in running:
        for fam in ("v4", "v6"):
            lines.append(f"W {name} {fam} legacy ok")
            lines += [f"R {name} {fam} legacy -P {c} ACCEPT" for c in ("INPUT", "FORWARD", "OUTPUT")]
            lines.append(f"W {name} {fam} nft ok")
            lines += [f"R {name} {fam} nft -P {c} DROP" for c in ("INPUT", "FORWARD", "OUTPUT")]
            lines.append(f"R {name} {fam} nft -A OUTPUT -o tun0 -j ACCEPT")
    lines.append("#PROXY ok")
    if end:
        lines.append(f"#END {len(containers) if count is None else count}")
    return "\n".join(lines) + "\n"


def healthy_pair():
    """vpn-gateway running and healthy with tun0; protected-app sharing its namespace."""
    cs = [container("vpn-gateway", VPN_ID, "bridge", health="healthy", pid=10),
          container("protected-app", APP_ID, "container:" + VPN_ID, health="healthy", pid=11)]
    ns = {"vpn-gateway": ("net:[100]", "tun0"), "protected-app": ("net:[100]", "tun0")}
    return cs, ns


def policy(**overrides):
    """A one-group policy for the synthetic names."""
    group = {"name": "example-group", "vpn": "vpn-gateway", "dependents": ["protected-app"]}
    group.update(overrides.pop("group", {}))
    cfg = {"version": 1, "groups": [group]}
    cfg.update(overrides)
    return gd.validate_config(cfg)


def run(cfg, text, state=None, now=NOW):
    """Parse and evaluate a snapshot, returning (report, group)."""
    snap = gd.parse_snapshot(text) if text is not None else None
    report = gd.evaluate(cfg, snap, state if state is not None else {}, now=now)
    return report, report["groups"][0]


class PolicyTests(unittest.TestCase):
    """The policy file is validated strictly."""

    def test_example_config_is_valid(self):
        cfg = gd.load_config(os.path.join(HERE, "..", "config.example.json"))
        self.assertEqual(cfg["groups"][0]["vpn"], "vpn-gateway")

    def test_rejects_bad_policies(self):
        bad = [
            {},
            {"groups": []},
            {"groups": [{"name": "g", "vpn": "vpn-gateway", "dependents": []}]},
            {"groups": [{"name": "g", "vpn": "vpn-gateway", "dependents": ["vpn-gateway"]}]},
            {"groups": [{"name": "g", "vpn": "bad name", "dependents": ["protected-app"]}]},
            {"groups": [{"name": "a", "vpn": "vpn-gateway", "dependents": ["protected-app"]},
                        {"name": "b", "vpn": "vpn-gateway-2", "dependents": ["protected-app"]}]},
            {"groups": [{"name": "g", "vpn": "vpn-gateway", "dependents": ["protected-app"]}],
             "health_confirmations": 0},
        ]
        for cfg in bad:
            with self.assertRaises(gd.ConfigError, msg=json.dumps(cfg)):
                gd.validate_config(cfg)


class HealthyTests(unittest.TestCase):
    """The normal case is reported ok."""

    def test_attached_by_full_id_and_healthy(self):
        cs, ns = healthy_pair()
        report, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(report["overall"], "ok")
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "ok")
        self.assertEqual(g["vpn_health"]["state"], "ok")
        self.assertEqual(gd.exit_code(report), 0)

    def test_attached_by_name_and_short_id(self):
        for ref in ("vpn-gateway", VPN_ID[:12], VPN_ID[:20]):
            cs, ns = healthy_pair()
            cs[1]["mode"] = "container:" + ref
            report, _ = run(policy(), snapshot(cs, ns))
            self.assertEqual(report["overall"], "ok", ref)

    def test_compose_service_reference(self):
        cs, ns = healthy_pair()
        cs[0].update(compose_project="example", compose_service="vpn")
        cs[1].update(compose_project="example", compose_service="app", mode="service:vpn")
        # Same service name in another project must not confuse the lookup.
        cs.append(container("other-gateway", OTHER_ID, "bridge", project="other", service="vpn"))
        report, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "ok")

    def test_compose_service_pointing_elsewhere_is_drift(self):
        cs, ns = healthy_pair()
        cs[0].update(compose_project="example", compose_service="vpn")
        cs.append(container("other-gateway", OTHER_ID, "bridge", project="example", service="plain"))
        cs[1].update(compose_project="example", compose_service="app", mode="service:plain")
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "alert")


class AttachmentDriftTests(unittest.TestCase):
    """A dependent that left its VPN container's network is reported."""

    def test_moved_to_bridge_or_host(self):
        for mode in ("bridge", "host", "none", "some-network"):
            cs, ns = healthy_pair()
            cs[1]["mode"] = mode
            ns["protected-app"] = ("net:[200]", "-")
            report, g = run(policy(), snapshot(cs, ns))
            self.assertEqual(g["dependents"][0]["attachment"]["state"], "alert", mode)
            self.assertEqual(gd.exit_code(report), 1)

    def test_drift_while_stopped_is_only_a_warning(self):
        cs, ns = healthy_pair()
        cs[1].update(mode="bridge", status="exited", running=False)
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "warning")

    def test_attached_to_another_container(self):
        cs, ns = healthy_pair()
        cs.append(container("other-gateway", OTHER_ID, "bridge"))
        cs[1]["mode"] = "container:" + OTHER_ID
        _, g = run(policy(), snapshot(cs, ns))
        att = g["dependents"][0]["attachment"]
        self.assertEqual(att["state"], "alert")
        self.assertEqual(att["drift"], "other_container")

    def test_stale_id_after_vpn_recreate(self):
        # The VPN container was recreated with a new id; the dependent still names the old id.
        cs, ns = healthy_pair()
        cs[1]["mode"] = "container:" + VPN_OLD_ID
        _, g = run(policy(), snapshot(cs, ns))
        att = g["dependents"][0]["attachment"]
        self.assertEqual(att["state"], "alert")
        self.assertEqual(att["drift"], "stale_reference")

    def test_recreated_vpn_same_name_but_old_namespace(self):
        # Mode refers to the VPN by name (resolves to the new container), but the
        # running dependent is still in the previous namespace.
        cs, ns = healthy_pair()
        cs[1]["mode"] = "container:vpn-gateway"
        ns["protected-app"] = ("net:[999]", "-")
        _, g = run(policy(), snapshot(cs, ns))
        att = g["dependents"][0]["attachment"]
        self.assertEqual(att["state"], "alert")
        self.assertEqual(att["drift"], "stale_namespace")

    def test_namespace_unreadable_is_couldnt_check(self):
        cs, ns = healthy_pair()
        del ns["protected-app"]
        report, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "couldnt_check")
        self.assertEqual(gd.exit_code(report), 2)


class HealthTests(unittest.TestCase):
    """VPN container down or unhealthy while a dependent runs."""

    def test_vpn_stopped_while_dependent_runs_alerts_immediately(self):
        cs, ns = healthy_pair()
        cs[0].update(status="exited", running=False, health=None)
        report, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "alert")

    def test_vpn_missing_while_dependent_runs(self):
        cs, ns = healthy_pair()
        cs[1]["mode"] = "container:vpn-gateway"
        cs = cs[1:]
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "alert")

    def test_unhealthy_needs_two_consecutive_runs(self):
        cs, ns = healthy_pair()
        cs[0]["health"] = "unhealthy"
        state = {}
        _, g1 = run(policy(), snapshot(cs, ns), state)
        self.assertEqual(g1["vpn_health"]["state"], "warning")
        _, g2 = run(policy(), snapshot(cs, ns), state)
        self.assertEqual(g2["vpn_health"]["state"], "alert")
        # Recovery clears the streak.
        cs[0]["health"] = "healthy"
        _, g3 = run(policy(), snapshot(cs, ns), state)
        self.assertEqual(g3["vpn_health"]["state"], "ok")
        self.assertEqual(state.get("health_streak", {}), {})

    def test_restarting_is_debounced(self):
        cs, ns = healthy_pair()
        cs[0].update(status="restarting", restarting=True)
        state = {}
        _, g1 = run(policy(), snapshot(cs, ns), state)
        _, g2 = run(policy(), snapshot(cs, ns), state)
        self.assertEqual(g1["vpn_health"]["state"], "warning")
        self.assertEqual(g2["vpn_health"]["state"], "alert")

    def test_missing_tunnel_interface(self):
        cs, ns = healthy_pair()
        ns["vpn-gateway"] = ("net:[100]", "-")
        ns["protected-app"] = ("net:[100]", "-")
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "alert")

    def test_tunnel_listing_unreadable_is_couldnt_check(self):
        cs, ns = healthy_pair()
        ns["vpn-gateway"] = ("net:[100]", "?")
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "couldnt_check")

    def test_tunnel_check_can_be_disabled(self):
        cs, ns = healthy_pair()
        ns["vpn-gateway"] = ("net:[100]", "-")
        _, g = run(policy(group={"require_tunnel": False}), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "ok")

    def test_no_healthcheck_configured_is_ok(self):
        cs, ns = healthy_pair()
        cs[0]["health"] = None
        _, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(g["vpn_health"]["state"], "ok")


class StoppedGroupTests(unittest.TestCase):
    """Intentionally stopped groups stay quiet."""

    def test_whole_group_stopped_is_quiet(self):
        cs = [container("vpn-gateway", VPN_ID, "bridge", status="created"),
              container("protected-app", APP_ID, "container:" + VPN_ID, status="created")]
        report, g = run(policy(), snapshot(cs, {}))
        self.assertEqual(g["vpn_health"]["state"], "not_applicable")
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "ok")
        self.assertEqual(report["overall"], "ok")
        self.assertEqual(g["note"], "whole group stopped")

    def test_dependent_stopped_and_vpn_running(self):
        cs, ns = healthy_pair()
        cs[1].update(status="exited", running=False)
        report, g = run(policy(), snapshot(cs, ns))
        self.assertEqual(report["overall"], "ok")

    def test_missing_protected_container_is_couldnt_check(self):
        cs, ns = healthy_pair()
        report, g = run(policy(), snapshot(cs[:1], ns))
        self.assertEqual(g["dependents"][0]["attachment"]["state"], "couldnt_check")
        self.assertEqual(report["overall"], "couldnt_check")


class UntrustedDataTests(unittest.TestCase):
    """Partial, stale or failed collection is couldn't check, never healthy."""

    def assert_all_couldnt_check(self, report):
        self.assertEqual(report["overall"], "couldnt_check")
        self.assertEqual(gd.exit_code(report), 2)
        for g in report["groups"]:
            self.assertEqual(g["vpn_health"]["state"], "couldnt_check")
            for d in g["dependents"]:
                self.assertEqual(d["attachment"]["state"], "couldnt_check")

    def test_truncated_snapshot(self):
        cs, ns = healthy_pair()
        self.assert_all_couldnt_check(run(policy(), snapshot(cs, ns, end=False))[0])

    def test_cut_off_mid_record(self):
        cs, ns = healthy_pair()
        text = snapshot(cs, ns)
        cut = text[: text.index('"protected-app"') + 5]
        self.assert_all_couldnt_check(run(policy(), cut)[0])

    def test_count_mismatch(self):
        cs, ns = healthy_pair()
        self.assert_all_couldnt_check(run(policy(), snapshot(cs[:1], ns, count=2))[0])

    def test_docker_permission_denied(self):
        text = snapshot([], {}, docker="error docker-ps-failed")
        self.assert_all_couldnt_check(run(policy(), text)[0])

    def test_missing_tool(self):
        text = snapshot([], {}, docker="error missing-tool-jq")
        self.assert_all_couldnt_check(run(policy(), text)[0])

    def test_stale_snapshot(self):
        cs, ns = healthy_pair()
        self.assert_all_couldnt_check(run(policy(), snapshot(cs, ns, collected=NOW - 3600))[0])

    def test_empty_or_foreign_output(self):
        for text in ("", "ssh: connect to host failed\n", "#GOOSEDOWN-COLLECT v2\n"):
            self.assert_all_couldnt_check(run(policy(), text)[0])

    def test_no_source(self):
        report = gd.evaluate(policy(), None, {}, now=NOW, source_problem="SSH connection failed")
        self.assert_all_couldnt_check(report)

    def test_unusable_run_does_not_advance_confirmations(self):
        cs, ns = healthy_pair()
        cs[0]["health"] = "unhealthy"
        state = {}
        run(policy(), snapshot(cs, ns), state)
        run(policy(), snapshot(cs, ns, end=False), state)   # couldn't check in between
        _, g = run(policy(), snapshot(cs, ns), state)
        self.assertEqual(g["vpn_health"]["state"], "alert")


class CommandLineTests(unittest.TestCase):
    """End-to-end through main(), including exit codes and state file writes."""

    def test_cli_roundtrip_and_state(self):
        cs, ns = healthy_pair()
        cs[0]["health"] = "unhealthy"
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "policy.json")
            snap_path = os.path.join(tmp, "snap.txt")
            state_path = os.path.join(tmp, "state.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump({"version": 1, "groups": [{"name": "example-group", "vpn": "vpn-gateway",
                                                     "dependents": ["protected-app"]}]}, fh)
            with open(snap_path, "w", encoding="utf-8") as fh:
                fh.write(snapshot(cs, ns))
            args = ["--config", cfg_path, "--snapshot", snap_path, "--state", state_path, "--now", str(NOW)]
            self.assertEqual(gd.main(args), 0)   # first unhealthy sample: warning only
            self.assertEqual(gd.main(args), 1)   # second: alert
            with open(snap_path, "w", encoding="utf-8") as fh:
                fh.write(snapshot(cs, ns, end=False))
            self.assertEqual(gd.main(args), 2)   # truncated: couldn't check

    def test_cli_bad_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "policy.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(gd.main(["--config", cfg_path, "--snapshot", "-"]), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
