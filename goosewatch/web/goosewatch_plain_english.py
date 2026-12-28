#!/usr/bin/env python3
"""
===============================================================================
File: goosewatch_plain_english.py
Project: GooseWatch - Rattle UniFi Honeypot & Security Analyzer

Purpose:
  The English shown for an event: a one-line summary, why it was flagged, what
  the target service is, and what to check next.

  This file holds wording only. Which reason, service category, and action apply
  is decided by the verified scorer (honeypot-audit --explain, reached through
  goosewatch_explain.py), so the text cannot disagree with the risk level.

Inputs:  an event row and its explain_events() result, or a rollup pattern name.
Outputs: plain dicts and strings. The page escapes them before display.

Standard library only; no network, file, or database access.
===============================================================================
"""
from __future__ import annotations

from typing import Any

# What a service is, and why unexpected traffic to it matters. Exact ports first,
# then the scorer's service category for every other port.
PORT_NOTES = {
    21: "File transfer with an unencrypted login.",
    22: "Remote command line. A login here gives control of the machine.",
    23: "Old remote command line with no encryption, a common target on cameras and routers.",
    53: "Looks up names on the network. Most devices should only ask your own DNS server.",
    80: "Unencrypted web page, often a device's settings page.",
    123: "Sets the clock. Usually harmless.",
    443: "Encrypted web page or app.",
    445: "Windows and NAS file sharing. Ransomware spreads through it.",
    1883: "Smart-home messages, usually without encryption.",
    1900: "Device discovery for media and smart-home gear. Usually harmless.",
    2375: "Docker control without a login. Anyone who reaches it can control the host.",
    3389: "Windows remote desktop. A login here gives control of the machine.",
    5353: "Device discovery for printers, speakers and phones. Usually harmless.",
    5900: "Remote screen sharing, often with a weak password or none.",
    6379: "In-memory database that often has no password.",
}
CATEGORY_NOTES = {
    "remote_admin": "Used to control a machine from another one. Only your own computers should need it.",
    "file_sharing": "Used to share files. Only devices that use the share should connect.",
    "database": "Holds an app's data. Usually only that app's own server should connect.",
    "web": "A web page or app, often a device's settings page.",
    "dns": "Looks up names on the network.",
    "iot_messaging": "Used by smart-home devices to report to their hub.",
    "container_api": "Controls containers. Anyone who reaches it can often control the host.",
    "other": "Not a port GooseWatch knows. Check which program on the target uses it.",
    "no_port": "",
}

# reason name -> (badge label, tone, explanation). Tones: danger, warn, info, ok.
REASON_TEXT = {
    "routine_activity": ("Routine", "ok", "No risk factor applies to this event."),
    "known_noise": ("Known noise", "ok", "It matches something already marked as expected, which lowers the score."),
    "honeypot_touch": ("Honeypot", "danger", "It contacted a honeypot, a decoy that nothing on the network should normally use."),
    "ips_high_severity": ("Serious intrusion alert", "danger", "The gateway's intrusion detection rated this as high severity."),
    "ips_alert": ("Intrusion alert", "warn", "The gateway's intrusion detection recognized a suspicious pattern."),
    "port_sweep": ("Port sweep", "danger", "The source tried at least 5 ports within 10 minutes, which is how scanners look for a way in."),
    "cross_vlan_lateral": ("Crossed VLANs to a sensitive port", "danger", "It went from one VLAN to another on a port that can give control or data, a sign of possible lateral movement."),
    "cross_vlan": ("Crossed VLANs", "warn", "It went from one VLAN to another. Devices are usually kept apart on purpose."),
    "sensitive_port": ("Sensitive port", "warn", "The port is used for remote access, file sharing, databases or containers."),
    "wan_inbound": ("From the internet", "warn", "It came from outside your network."),
    "unknown_device": ("Unknown device", "warn", "The source is not in the list of known devices."),
    "repeated_activity": ("Repeated", "info", "This source had 10 or more events in the 24 hours before this one."),
    "many_ports": ("Many ports", "info", "This source tried 5 or more ports in the 24 hours before this one."),
    "unexplained_verdict": ("Not explained", "info", "The stored risk level and flags do not match, so GooseWatch does not guess a reason. Read the raw details below."),
}

_RULE_STEP = "If this is expected, create a suppression rule for it below."
# action name -> (heading, steps)
ACTION_TEXT = {
    "no_action": ("Nothing to check", ["The risk is low."]),
    "ignore_known_noise": ("Nothing to do", ["This is already marked as expected."]),
    "verify_device_owner": ("Find out whose device this is", [
        "Look up the address or MAC in your router's client list.",
        "If it is yours, give it a name there so it is recognized next time.", _RULE_STEP]),
    "check_vlan_firewall": ("Check the rule between these VLANs", [
        "Decide whether this device should reach that VLAN at all.",
        "If not, make sure a firewall rule blocks it.", _RULE_STEP]),
    "investigate_lateral_probe": ("Look into this device", [
        "Check what the source is and what was running on it at this time.",
        "Use \"Filter by this source\" to see what else it tried.", _RULE_STEP]),
    "urgent_containment": ("Act on this now", [
        "Find the source device. If you can't explain this traffic, take it off the network.",
        "Use \"Filter by this source\" to see what else it tried.",
        "Change passwords for any service it may have logged in to."]),
    "check_wan_exposure": ("Check what the internet can reach", [
        "Look for a port forward or UPnP rule to this port, and remove it if you don't need it.",
        "If the service must be public, keep it updated and use a strong login."]),
    "review_ips_alert": ("Read the intrusion alert", [
        "Look up the signature name in the raw details.",
        "Check whether the device runs the software it is about.", _RULE_STEP]),
}
# Isolating a device on the network does not help against an address on the internet.
URGENT_WAN = ("Act on this now", [
    "Check that the target can't be reached from the internet: look for a port forward or UPnP rule to it.",
    "Use \"Filter by this source\" to see what else this address tried.",
    "Block the address at the gateway if it keeps coming back."])

# incident pattern name (honeypot-audit --rollup) -> (label, what it means)
PATTERN_TEXT = {
    "single_hit": ("Single event", "One event, with nothing else from this source around it."),
    "repeated_probe": ("Repeated tries", "The same source kept trying a few ports or targets."),
    "port_sweep": ("Port sweep", "One source tried 5 or more ports, looking for a way in."),
    "host_sweep": ("Host sweep", "One source tried 5 or more targets, looking for a way in."),
    "cross_vlan_lateral": ("Crossed VLANs to a sensitive port", "A device reached for another VLAN on a port that can give control or data."),
    "wan_scanner_burst": ("Internet scan", "An internet address tried many ports or targets, or the same one many times within an hour."),
}


def port_label(port: int, protocol: str, names: dict[int, str]) -> str:
    """Return "SSH (22/tcp)", "port 4444/tcp", or "" when no port was recorded."""
    if not port:
        return ""
    number = f"{port}/{protocol.lower()}" if protocol else str(port)
    return f"{names[port]} ({number})" if names.get(port) else f"port {number}"


def source_label(ev: dict[str, Any]) -> str:
    """Name the source as a sentence would start: device name, unknown device, or internet address."""
    ip = ev.get("src_ip") or ev.get("src_mac") or "an unknown address"
    name = ev.get("src_name") or ev.get("src_hostname") or ""
    if ev.get("wan_inbound"):
        return f"Internet address {ip}"
    vlan = f" on VLAN {ev['src_vlan']}" if ev.get("src_vlan") else ""
    if ev.get("unknown_device") or not name:
        return f"{'Unknown device' if ev.get('unknown_device') else 'Device'} {ip}{vlan}"
    return f"{name}{vlan}"


def summary_line(ev: dict[str, Any], names: dict[int, str]) -> str:
    """Say who did what to which target. The facts come from the event's own columns."""
    service = port_label(int(ev.get("dst_port") or 0), ev.get("protocol") or "", names)
    target = ev.get("dst_name") or ev.get("dst_ip") or "an unrecorded target"
    if ev.get("dst_vlan") and ev.get("src_vlan") and ev["dst_vlan"] != ev["src_vlan"]:
        target += f" on VLAN {ev['dst_vlan']}"
    kind = ev.get("kind")
    if kind == "honeypot":
        action = f"tried {service} on the honeypot {target}" if service else f"contacted the honeypot {target}"
    elif kind == "ips":
        action = f"set off an intrusion alert on the way to {target}" + (f", {service}" if service else "")
    elif kind == "firewall":
        action = f"set off a firewall event for {target}" + (f", {service}" if service else "")
    else:
        action = f"was blocked from reaching {target}" + (f", {service}" if service else "")
    return f"{source_label(ev)} {action}."


def describe(ev: dict[str, Any], result: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
    """Turn one explain_events() result into the text the dashboard shows."""
    reasons = [result["primary_reason"], *result["contributing_reasons"]]
    action = result["suggested_action"]
    title, steps = ACTION_TEXT[action]
    if action == "urgent_containment" and (ev.get("wan_inbound") or "wan_inbound" in reasons):
        title, steps = URGENT_WAN
    port = int(ev.get("dst_port") or 0)
    category = result["service_category"]
    return {
        "summary": summary_line(ev, names),
        "reasons": [
            {"code": code, "label": REASON_TEXT[code][0], "tone": REASON_TEXT[code][1], "text": REASON_TEXT[code][2]}
            for code in reasons
        ],
        "service": {
            "category": category,
            "label": port_label(port, ev.get("protocol") or "", names),
            "note": (PORT_NOTES.get(port) or CATEGORY_NOTES[category]) if port else "",
        },
        "action": {"code": action, "title": title, "steps": steps},
        "consistent": bool(result["verdict_consistent"]),
    }
