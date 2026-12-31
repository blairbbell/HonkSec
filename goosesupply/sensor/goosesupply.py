#!/usr/bin/env python3
"""
===============================================================================
File: goosesupply.py
Project: GooseSupply (HonkSec Plugin #4 — Container Supply-Chain Auditor)
Purpose:
  Strictly passive, read-only, state-baselined container supply-chain and
  image integrity auditor. Inspects Docker containers (running + stopped)
  either locally or on a remote Docker host over SSH using plain POSIX bash
  + 'docker inspect' (zero Python required on the Docker host).

  Detects:
    - Pinned SHA256 image digest / Image ID changes
    - ENTRYPOINT or CMD drift
    - Exposed / published port drift
    - Environment variable KEY drift (NEVER reads, stores, or logs values!)
    - Registry / repository origin drift or untrusted registries
    - Mutable ':latest' / untagged image references without digest pin
    - Non-root -> root (UID 0) user drift

  All drift candidates are classified by the formally verified #![total]
  Rattle core binary ('goosesupply-audit --classify') and posted alongside
  a live tool heartbeat to GooseWatch Commander (POST /api/ingest).

Configuration (environment variables or CLI flags):
  GOOSEWATCH_INGEST_URL          (default: http://127.0.0.1:8095/api/ingest)
  GOOSESUPPLY_DOCKER_SSH         (optional: e.g. user@192.0.2.33; empty = local docker)
  GOOSESUPPLY_HOST_IP            (default: 127.0.0.1)
  GOOSESUPPLY_HOST_LABEL         (default: docker-host)
  GOOSESUPPLY_RATTLE_BIN         (default: goosesupply-audit)
  GOOSESUPPLY_STATE_PATH         (default: ~/.local/share/goosesupply/state.json)
  GOOSESUPPLY_TRUSTED_REGISTRIES (comma-separated list of trusted registries)
  GOOSESUPPLY_UPDATE_WINDOW      (optional: 1/0 override for maintenance window)
  HONKSEC_FLIGHTSCHOOL_RECORDS_DIR (optional: FlightSchool run records; containers of
                                  registered test runs are then left out of the audit)
===============================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

# Optional shared FlightSchool run recognizer (off unless HONKSEC_FLIGHTSCHOOL_RECORDS_DIR is set).
_REPO_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)
try:
    from honksec_common.flightschool_runs import drop_registered_containers as _drop_fs_containers
except Exception:
    _drop_fs_containers = None

TOOL_ID = "goosesupply"
DISPLAY_NAME = "GooseSupply"
VERSION = "1.0.0"
DESCRIPTION = "Formally verified container supply-chain & image integrity auditor (Rattle)"

DEFAULT_TRUSTED_REGISTRIES = (
    "docker.io,registry-1.docker.io,registry.hub.docker.com,ghcr.io,lscr.io,"
    "quay.io,gcr.io,registry.k8s.io,mcr.microsoft.com,public.ecr.aws,registry.gitlab.com"
)

# Plain POSIX bash probe (requires only docker CLI; no Python on Docker host)
DOCKER_PROBE_SCRIPT = r"""
set -u
echo "===IMAGES_DIGESTS==="
docker images --digests --no-trunc --format '{{.ID}}	{{.Repository}}	{{.Tag}}	{{.Digest}}' 2>/dev/null || true
echo "===CONTAINERS_INSPECT==="
ids=$(docker ps -a -q 2>/dev/null || true)
if [ -n "$ids" ]; then
  docker inspect $ids 2>/dev/null || echo "[]"
else
  echo "[]"
fi
echo "===END==="
"""


def sha256_text(text: str) -> str:
    """Return lowercase hex SHA256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run_cmd(
    args: list[str], stdin_text: str | None = None, timeout: int = 45
) -> tuple[int, str, str]:
    """Run a subprocess with timeout and return (returncode, stdout, stderr)."""
    proc = subprocess.run(
        args,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_on_docker_host(
    ssh_target: str, cmd: str, stdin_text: str | None = None, timeout: int = 45
) -> tuple[int, str, str]:
    """Run a strictly read-only command locally or over non-interactive SSH."""
    if ssh_target:
        args = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=10",
            ssh_target,
            cmd,
        ]
        return run_cmd(args, stdin_text=stdin_text, timeout=timeout)
    return run_cmd(["bash", "-c", cmd], stdin_text=stdin_text, timeout=timeout)


def load_state(state_path: Path) -> dict[str, Any]:
    """Load persisted baseline JSON state, returning an empty dict if missing."""
    if not state_path.exists():
        return {}
    try:
        return json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[goosesupply] warn: could not read state {state_path}: {exc}", file=sys.stderr)
        return {}


def save_state(state_path: Path, state: dict[str, Any]) -> None:
    """Atomically write baseline JSON state to state_path."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, state_path)


def save_baseline(
    state_path: Path, state: dict[str, Any], containers: dict[str, dict[str, Any]], now_ms: int
) -> None:
    """Save the container baseline that the next run compares against."""
    save_state(
        state_path,
        {
            "initialized_at_ms": state.get("initialized_at_ms") or now_ms,
            "updated_at_ms": now_ms,
            "containers": containers,
        },
    )


def is_known_update_window(override_flag: str = "") -> bool:
    """Return True if an explicit maintenance/updater window override is active."""
    val = (override_flag or os.environ.get("GOOSESUPPLY_UPDATE_WINDOW", "")).strip().lower()
    return val in {"1", "true", "yes"}


def parse_image_ref(image_ref: str) -> tuple[str, str, bool]:
    """Parse a Docker image reference into (registry, repository, unpinned_latest)."""
    ref = (image_ref or "").strip()
    if not ref:
        return ("unknown", "unknown", True)

    has_digest_pin = "@sha256:" in ref
    base = ref.split("@", 1)[0]
    parts = base.split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts[0].lower()
        repo_and_tag = "/".join(parts[1:])
    else:
        registry = "docker.io"
        repo_and_tag = base if "/" in base else f"library/{base}"

    last_slash = repo_and_tag.rfind("/")
    colon_idx = repo_and_tag.rfind(":")
    if colon_idx > last_slash:
        repo = repo_and_tag[:colon_idx].lower()
        tag = repo_and_tag[colon_idx + 1 :].strip().lower()
    else:
        repo = repo_and_tag.lower()
        tag = ""

    unpinned_latest = (not has_digest_pin) and (tag in {"", "latest"})
    return (registry, repo, unpinned_latest)


def is_root_user(user_str: str) -> bool:
    """Return True if a Docker Config.User string resolves to root / UID 0."""
    u = (user_str or "").strip().lower()
    if u in {"", "0", "root"}:
        return True
    return u.split(":", 1)[0] in {"0", "root"}


def collect_container_snapshot(ssh_target: str) -> dict[str, dict[str, Any]] | None:
    """Inspect all Docker containers (running + stopped), extracting metadata & env KEY names only."""
    rc, stdout, stderr = run_on_docker_host(
        ssh_target, "bash -s", stdin_text=DOCKER_PROBE_SCRIPT, timeout=45
    )
    if rc != 0:
        print(f"[goosesupply] error: docker probe failed (rc={rc}): {stderr.strip()}", file=sys.stderr)
        return None

    mode = None
    digest_lines: list[str] = []
    inspect_lines: list[str] = []
    for line in stdout.splitlines():
        if line == "===IMAGES_DIGESTS===": mode = "digests"; continue
        if line == "===CONTAINERS_INSPECT===": mode = "inspect"; continue
        if line == "===END===": break
        if mode == "digests": digest_lines.append(line)
        elif mode == "inspect": inspect_lines.append(line)

    repo_digests_by_id: dict[str, str] = {}
    for line in digest_lines:
        parts = line.split("\t")
        if len(parts) >= 4:
            img_id, digest = parts[0].strip(), parts[3].strip()
            if img_id and digest and digest != "<none>":
                repo_digests_by_id.setdefault(img_id, digest)

    raw_json = "\n".join(inspect_lines).strip()
    if not raw_json:
        return {}
    try:
        objs = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        print(f"[goosesupply] error: docker inspect JSON parse failed: {exc}", file=sys.stderr)
        return None

    containers: dict[str, dict[str, Any]] = {}
    for obj in objs:
        if not isinstance(obj, dict): continue
        name = str(obj.get("Name") or "").lstrip("/").strip()
        if not name: continue
        cfg = obj.get("Config") or {}
        host_cfg = obj.get("HostConfig") or {}
        state_obj = obj.get("State") or {}

        image_ref = str(cfg.get("Image") or "").strip()
        image_id = str(obj.get("Image") or "").strip()
        registry, repo, unpinned_latest = parse_image_ref(image_ref)

        ep_raw = cfg.get("Entrypoint")
        entrypoint = [str(x) for x in ep_raw] if isinstance(ep_raw, list) else ([str(ep_raw)] if ep_raw else [])
        cmd_raw = cfg.get("Cmd")
        cmd = [str(x) for x in cmd_raw] if isinstance(cmd_raw, list) else ([str(cmd_raw)] if cmd_raw else [])

        exposed_set: set[str] = set()
        if isinstance(cfg.get("ExposedPorts"), dict):
            exposed_set.update(str(k) for k in cfg["ExposedPorts"].keys())
        if isinstance(host_cfg.get("PortBindings"), dict):
            for cport, bindings in host_cfg["PortBindings"].items():
                if isinstance(bindings, list) and bindings:
                    for b in bindings:
                        if isinstance(b, dict):
                            hp = str(b.get("HostPort") or "")
                            exposed_set.add(f"{cport}->{hp}" if hp else str(cport))
                else:
                    exposed_set.add(str(cport))
        exposed_ports = sorted(exposed_set)

        # SECURITY: Extract ONLY environment variable KEY names — NEVER values!
        env_keys = sorted(
            {
                str(entry).split("=", 1)[0].strip()
                for entry in (cfg.get("Env") or [])
                if isinstance(entry, str) and entry.strip()
            }
        )
        env_keys_sha256 = sha256_text("\n".join(env_keys))

        user_str = str(cfg.get("User") or "").strip()
        containers[name] = {
            "container_id": str(obj.get("Id") or "").lower(),
            "image_ref": image_ref,
            "image_id": image_id,
            "repo_digest": repo_digests_by_id.get(image_id, ""),
            "registry": registry,
            "repo": repo,
            "unpinned_latest": unpinned_latest,
            "entrypoint": entrypoint,
            "cmd": cmd,
            "exposed_ports": exposed_ports,
            "env_keys": env_keys,
            "env_keys_sha256": env_keys_sha256,
            "user": user_str,
            "is_root_user": is_root_user(user_str),
            "running": bool(state_obj.get("Running", False)),
            "status": str(state_obj.get("Status") or "unknown").strip(),
        }
    return containers


def classify_via_rattle(
    candidates: list[dict[str, Any]], rattle_bin: str, ssh_target: str
) -> dict[str, tuple[int, str, int, str, int, int]]:
    """Classify candidate records through the verified Rattle 'goosesupply-audit --classify' binary."""
    if not candidates:
        return {}
    tsv_lines = [
        "\t".join(
            [
                c["id"],
                "1" if c["digest_changed"] else "0",
                "1" if c["entrypoint_cmd_drift"] else "0",
                "1" if c["exposed_ports_drift"] else "0",
                "1" if c["env_keys_drift"] else "0",
                "1" if c["registry_origin_drift"] else "0",
                "1" if c["unpinned_latest_tag"] else "0",
                "1" if c["root_user_drift"] else "0",
                "1" if c["known_update_window"] else "0",
                str(max(0, min(65535, int(c["changed_fields"])))),
                str(max(0, min(65535, int(c["exposed_port_count"])))),
            ]
        )
        for c in candidates
    ]
    tsv_payload = "\n".join(tsv_lines) + "\n"
    if ssh_target:
        rc, stdout, stderr = run_on_docker_host(
            ssh_target, f"{rattle_bin} --classify", stdin_text=tsv_payload, timeout=35
        )
    else:
        rc, stdout, stderr = run_cmd([rattle_bin, "--classify"], stdin_text=tsv_payload, timeout=35)
    if rc != 0:
        raise RuntimeError(f"goosesupply-audit failed (rc={rc}): {stderr.strip()}")

    verdicts: dict[str, tuple[int, str, int, str, int, int]] = {}
    for line in stdout.splitlines():
        cols = line.strip().split("\t")
        if len(cols) != 7:
            continue
        ev_id, risk_s, label, mask_s, csv_s, sig_s, act_s = cols
        verdicts[ev_id] = (
            int(risk_s),
            label.strip().upper(),
            int(mask_s),
            csv_s.strip(),
            int(sig_s),
            int(act_s),
        )
    return verdicts


def push_to_goosewatch(
    ingest_url: str, events: list[dict[str, Any]], metadata: dict[str, Any]
) -> dict[str, Any]:
    """POST tool heartbeat + classified events to GooseWatch Commander (/api/ingest)."""
    payload = {
        "tool_id": TOOL_ID,
        "display_name": DISPLAY_NAME,
        "version": VERSION,
        "description": DESCRIPTION,
        "metadata": metadata,
        "events": events,
    }
    req = urllib.request.Request(
        ingest_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_baseline_candidates(
    curr: dict[str, dict[str, Any]], now_ms: int, host_ip: str, host_label: str
) -> list[dict[str, Any]]:
    """Create initial baseline inventory and posture candidates without alert spam."""
    total = len(curr)
    running = sum(1 for c in curr.values() if c["running"])
    stopped = total - running
    registries = sorted({c["registry"] for c in curr.values()})
    unpinned = sorted(name for name, c in curr.items() if c["unpinned_latest"])
    pinned = total - len(unpinned)

    candidates: list[dict[str, Any]] = [
        {
            "id": f"goosesupply:baseline:inventory:{now_ms // 60000}",
            "ts_ms": now_ms,
            "kind": "supply",
            "event_key": "supply_baseline_established",
            "title": f"GooseSupply baseline established ({total} containers pinned)",
            "message": (
                f"Captured SHA256 image digests, ENTRYPOINT/CMD, ports, and env key manifests "
                f"for {total} containers ({running} running, {stopped} stopped) across "
                f"{len(registries)} registries. Digest/version-pinned: {pinned}; "
                f"mutable :latest/untagged: {len(unpinned)}."
            ),
            "src_ip": host_ip,
            "src_name": host_label,
            "dst_ip": host_ip,
            "digest_changed": False,
            "entrypoint_cmd_drift": False,
            "exposed_ports_drift": False,
            "env_keys_drift": False,
            "registry_origin_drift": False,
            "unpinned_latest_tag": False,
            "root_user_drift": False,
            "known_update_window": False,
            "changed_fields": 0,
            "exposed_port_count": 0,
            "details": {
                "containers_total": total,
                "containers_running": running,
                "containers_stopped": stopped,
                "registries": registries,
                "pinned_count": pinned,
                "unpinned_latest_count": len(unpinned),
            },
        }
    ]
    if unpinned:
        preview = ", ".join(unpinned[:10])
        suffix = f" (+{len(unpinned) - 10} more)" if len(unpinned) > 10 else ""
        candidates.append(
            {
                "id": f"goosesupply:baseline:unpinned-latest:{now_ms // 60000}",
                "ts_ms": now_ms,
                "kind": "supply",
                "event_key": "supply_unpinned_latest_posture",
                "title": f"Supply-chain posture: {len(unpinned)}/{total} containers use mutable :latest tags",
                "message": (
                    f"{len(unpinned)} containers reference mutable ':latest' or untagged images "
                    f"without an @sha256 digest pin ({preview}{suffix}). Live image SHA256 digests "
                    f"are now baselined in GooseSupply to detect unexpected upstream drift."
                ),
                "src_ip": host_ip,
                "src_name": host_label,
                "dst_ip": host_ip,
                "digest_changed": False,
                "entrypoint_cmd_drift": False,
                "exposed_ports_drift": False,
                "env_keys_drift": False,
                "registry_origin_drift": False,
                "unpinned_latest_tag": True,
                "root_user_drift": False,
                "known_update_window": False,
                "changed_fields": 0,
                "exposed_port_count": 0,
                "details": {"unpinned_count": len(unpinned), "sample_containers": unpinned[:15]},
            }
        )
    return candidates


def build_drift_candidates(
    prev: dict[str, dict[str, Any]],
    curr: dict[str, dict[str, Any]],
    now_ms: int,
    update_win: bool,
    host_ip: str,
    trusted_registries: set[str],
) -> list[dict[str, Any]]:
    """Compare previous vs current container baselines and build supply-chain drift candidates."""
    candidates: list[dict[str, Any]] = []
    bucket = now_ms // 60000

    for name in sorted(curr.keys()):
        c = curr[name]
        p = prev.get(name)
        if p is None:
            untrusted_reg = c["registry"] not in trusted_registries
            candidates.append(
                {
                    "id": f"goosesupply:new:{name}:{bucket}",
                    "ts_ms": now_ms,
                    "kind": "supply",
                    "event_key": "supply_container_added",
                    "title": f"New container baselined: {name} ({c['image_ref']})",
                    "message": (
                        f"Container '{name}' appeared with image '{c['image_ref']}' "
                        f"(registry={c['registry']}, digest={c['image_id'][:19]}, running={c['running']})."
                    ),
                    "src_ip": host_ip,
                    "src_name": name,
                    "dst_ip": host_ip,
                    "digest_changed": False,
                    "entrypoint_cmd_drift": False,
                    "exposed_ports_drift": False,
                    "env_keys_drift": False,
                    "registry_origin_drift": untrusted_reg,
                    "unpinned_latest_tag": bool(c["unpinned_latest"]),
                    "root_user_drift": False,
                    "known_update_window": update_win,
                    "changed_fields": 1,
                    "exposed_port_count": len(c["exposed_ports"]),
                    "details": {
                        "container": name,
                        "image_ref": c["image_ref"],
                        "image_id": c["image_id"],
                        "registry": c["registry"],
                        "untrusted_registry": untrusted_reg,
                    },
                }
            )
            continue

        digest_changed = c["image_id"] != p.get("image_id")
        entrypoint_drift = (c["entrypoint"] != p.get("entrypoint")) or (c["cmd"] != p.get("cmd"))
        ports_drift = c["exposed_ports"] != p.get("exposed_ports")
        env_drift = c["env_keys_sha256"] != p.get("env_keys_sha256")
        registry_drift = (c["registry"] != p.get("registry")) or (c["repo"] != p.get("repo"))
        root_drift = (not bool(p.get("is_root_user"))) and bool(c["is_root_user"])

        if not any([digest_changed, entrypoint_drift, ports_drift, env_drift, registry_drift, root_drift]):
            continue

        changes: list[str] = []
        changed_fields = 0
        if digest_changed:
            changes.append(f"digest {str(p.get('image_id', ''))[:19]} -> {c['image_id'][:19]}")
            changed_fields += 1
        if registry_drift:
            changes.append(f"origin {p.get('registry')}/{p.get('repo')} -> {c['registry']}/{c['repo']}")
            changed_fields += 1
        if entrypoint_drift:
            changes.append("ENTRYPOINT/CMD changed")
            changed_fields += 1
        if ports_drift:
            old_p, new_p = set(p.get("exposed_ports") or []), set(c["exposed_ports"])
            added_p, removed_p = sorted(new_p - old_p), sorted(old_p - new_p)
            changes.append(f"ports +{added_p} -{removed_p}")
            changed_fields += max(1, len(added_p) + len(removed_p))
        if env_drift:
            old_k, new_k = set(p.get("env_keys") or []), set(c["env_keys"])
            added_k, removed_k = sorted(new_k - old_k), sorted(old_k - new_k)
            changes.append(f"env_keys +{added_k[:8]} -{removed_k[:8]}")
            changed_fields += max(1, len(added_k) + len(removed_k))
        if root_drift:
            changes.append(f"user '{p.get('user')}' -> '{c['user'] or 'root'}'")
            changed_fields += 1

        candidates.append(
            {
                "id": f"goosesupply:drift:{name}:{bucket}",
                "ts_ms": now_ms,
                "kind": "supply",
                "event_key": "supply_image_drift",
                "title": f"Supply-chain drift on container {name}",
                "message": f"Container '{name}' ({c['image_ref']}) drifted: " + "; ".join(changes),
                "src_ip": host_ip,
                "src_name": name,
                "dst_ip": host_ip,
                "digest_changed": digest_changed,
                "entrypoint_cmd_drift": entrypoint_drift,
                "exposed_ports_drift": ports_drift,
                "env_keys_drift": env_drift,
                "registry_origin_drift": registry_drift,
                "unpinned_latest_tag": bool(c["unpinned_latest"]),
                "root_user_drift": root_drift,
                "known_update_window": update_win,
                "changed_fields": changed_fields,
                "exposed_port_count": len(c["exposed_ports"]),
                "details": {
                    "container": name,
                    "image_ref": c["image_ref"],
                    "prev_image_id": p.get("image_id"),
                    "curr_image_id": c["image_id"],
                    "changes": changes,
                },
            }
        )
    return candidates


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments with environment-variable defaults."""
    ap = argparse.ArgumentParser(description="GooseSupply passive container supply-chain auditor")
    ap.add_argument(
        "--ingest-url",
        default=os.environ.get("GOOSEWATCH_INGEST_URL", "http://127.0.0.1:8095/api/ingest"),
        help="GooseWatch Commander /api/ingest URL",
    )
    ap.add_argument(
        "--docker-ssh",
        default=os.environ.get("GOOSESUPPLY_DOCKER_SSH", ""),
        help="Optional SSH target for remote Docker host (e.g. user@192.0.2.33)",
    )
    ap.add_argument(
        "--host-ip",
        default=os.environ.get("GOOSESUPPLY_HOST_IP", "127.0.0.1"),
        help="IP address recorded for container host events",
    )
    ap.add_argument(
        "--host-label",
        default=os.environ.get("GOOSESUPPLY_HOST_LABEL", "docker-host"),
        help="Friendly label for container host",
    )
    ap.add_argument(
        "--rattle-bin",
        default=os.environ.get("GOOSESUPPLY_RATTLE_BIN", "goosesupply-audit"),
        help="Path to verified goosesupply-audit binary",
    )
    ap.add_argument(
        "--state-path",
        default=os.environ.get(
            "GOOSESUPPLY_STATE_PATH",
            str(Path.home() / ".local" / "share" / "goosesupply" / "state.json"),
        ),
        help="Path to local baseline JSON state file",
    )
    ap.add_argument("--dry-run", action="store_true", help="Classify and print summary without POSTing or updating the baseline")
    return ap.parse_args()


def main() -> int:
    """Run one passive GooseSupply audit cycle."""
    args = parse_args()
    now_ms = int(time.time() * 1000)
    state_path = Path(args.state_path)
    trusted = {
        r.strip().lower()
        for r in os.environ.get("GOOSESUPPLY_TRUSTED_REGISTRIES", DEFAULT_TRUSTED_REGISTRIES).split(",")
        if r.strip()
    }

    state = load_state(state_path)
    prev_containers: dict[str, dict[str, Any]] = state.get("containers") or {}
    curr_containers = collect_container_snapshot(args.docker_ssh)
    if curr_containers is None:
        return 1
    # Containers of registered FlightSchool runs come and go. They are recognized by the container ID
    # in the runner's record, never by name or label. The time is read again because a test may have
    # started since now_ms.
    test_containers = (
        _drop_fs_containers(curr_containers, int(time.time() * 1000)) if _drop_fs_containers is not None else []
    )

    first_run = len(prev_containers) == 0
    update_win = is_known_update_window()
    candidates = (
        build_baseline_candidates(curr_containers, now_ms, args.host_ip, args.host_label)
        if first_run
        else build_drift_candidates(
            prev_containers, curr_containers, now_ms, update_win, args.host_ip, trusted
        )
    )

    # The first run only records the baseline, so save it before anything can fail.
    if first_run and not args.dry_run:
        save_baseline(state_path, state, curr_containers, now_ms)

    verdicts = classify_via_rattle(candidates, args.rattle_bin, args.docker_ssh) if candidates else {}
    ingest_events: list[dict[str, Any]] = []
    for c in candidates:
        v = verdicts.get(c["id"])
        if not v:
            continue
        risk_code, risk_label, flags_mask, flags_csv, signals, actionable = v
        ingest_events.append(
            {
                "id": c["id"],
                "ts_ms": c["ts_ms"],
                "kind": c["kind"],
                "event_key": c["event_key"],
                "title": c["title"],
                "message": c["message"],
                "src_ip": c["src_ip"],
                "src_mac": "",
                "src_name": c["src_name"],
                "dst_ip": c["dst_ip"],
                "risk_code": risk_code,
                "risk_label": risk_label,
                "flags_mask": flags_mask,
                "flags_csv": flags_csv,
                "actionable": actionable,
                "raw_json": json.dumps(
                    {
                        "signals": signals,
                        "rattle_core": "goosesupply-audit",
                        "rattle_version": VERSION,
                        **c["details"],
                    }
                ),
            }
        )

    total = len(curr_containers)
    running = sum(1 for c in curr_containers.values() if c["running"])
    unpinned_cnt = sum(1 for c in curr_containers.values() if c["unpinned_latest"])
    metadata = {
        "rattle_core": "goosesupply-audit",
        "containers_total": total,
        "containers_running": running,
        "containers_stopped": total - running,
        "flightschool_containers_skipped": len(test_containers),
        "unpinned_latest_count": unpinned_cnt,
        "registries_count": len({c["registry"] for c in curr_containers.values()}),
        "first_run": first_run,
        "update_window": update_win,
        "events_emitted": len(ingest_events),
    }

    if args.dry_run:
        print(json.dumps({"metadata": metadata, "events": ingest_events}, indent=2))
        return 0

    resp = push_to_goosewatch(args.ingest_url, ingest_events, metadata)
    # Save the new baseline only now that GooseWatch has the alerts, so a run that could not
    # send them reports the same drift again. A container without a verdict was not reported,
    # so it keeps its old baseline too.
    unreported = {
        c["details"]["container"] for c in candidates if "container" in c["details"] and c["id"] not in verdicts
    }
    baseline = {name: c for name, c in curr_containers.items() if name not in unreported}
    baseline.update((name, prev_containers[name]) for name in unreported if name in prev_containers)
    save_baseline(state_path, state, baseline, now_ms)
    print(
        f"[goosesupply] ok: containers={total} (running={running}, stopped={total - running}, "
        f"unpinned_latest={unpinned_cnt}) first_run={first_run} events={len(ingest_events)} resp={resp}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
