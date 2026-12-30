"""
===============================================================================
File: honksec_common/plugin_settings.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Lets a plugin show how it is configured, without showing anything private.

  A plugin lists the settings it wants to show. Nothing else is ever read or
  reported. A setting is one of two kinds:
    - an ordinary one, reported with its value, its default and where the value
      came from. Only numbers, on/off values and a choice from a fixed list are
      possible, so an address, path or other free text cannot be reported;
    - a sensitive one, reported only as configured or not.

  The same checks run twice: in the plugin before sending, and in GooseWatch on
  whatever arrives.

Declaring a setting (a plain dict, so a plugin needs no import to do it):
  name       environment variable, such as "DEMO_WINDOW_MIN"
  label      what it does, in a few words
  value      the value the plugin is using now
  default    the value it would use if nothing was set
  minimum, maximum   optional limits for the dashboard's preview
  choices    allowed words, for a setting that is a choice
  flag       True if the value came from a command-line flag
  sensitive  True to report only whether it is configured
===============================================================================
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from typing import Any, Optional

from .sensor_health import redact

SOURCES = ("default", "environment", "flag")
MAX_SETTINGS = 40
MAX_LABEL_CHARS = 120

_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
_CHOICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
# A setting whose name says that it holds one of these is treated as sensitive, even if the
# plugin forgot to say so. It costs little to hide one too many.
_PRIVATE_PARTS = re.compile(r"PASS|PWD|SECRET|TOKEN|KEY|CRED|AUTH|COOKIE|SESSION")
_PRIVATE_WORDS = {"URL", "URI", "HOST", "HOSTS", "IP", "IPS", "MAC", "MACS", "PATH", "DIR", "FILE", "DB",
                  "PREFIX", "PIN", "USER", "CMD"}  # fmt: skip


def _is_private(name: str) -> bool:
    """True if a setting's name says that its value should not be shown."""
    return bool(_PRIVATE_PARTS.search(name)) or not _PRIVATE_WORDS.isdisjoint(name.split("_"))


def _is_number(value: Any) -> bool:
    """True for a finite number that JSON and a browser can both hold exactly enough."""
    # The comparison is also False for NaN and infinity. math.isfinite() would raise OverflowError
    # for a whole number that is too large for a float.
    return isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) < 2**53


def _clean_one(raw: Any) -> Optional[dict[str, Any]]:
    """Return one setting with known fields only, or None if it is not usable."""
    if not isinstance(raw, Mapping):
        return None
    name = raw.get("name")
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        return None
    label = redact(raw.get("label"), MAX_LABEL_CHARS)
    if raw.get("sensitive") or _is_private(name):
        return {"name": name, "label": label, "sensitive": True, "configured": raw.get("configured") is True}

    value, default, source = raw.get("value"), raw.get("default"), raw.get("source")
    cleaned: dict[str, Any] = {"name": name, "label": label, "sensitive": False, "value": value, "default": default,
                               "source": source if source in SOURCES else ""}  # fmt: skip
    choices = raw.get("choices")
    if isinstance(choices, (list, tuple)) and choices:
        # The words go through redact() too, so a long random word is refused.
        if len(choices) > 20 or not all(isinstance(c, str) and _CHOICE_RE.fullmatch(c) and redact(c) == c for c in choices):
            return None
        if value not in choices or default not in choices:
            return None
        return {**cleaned, "kind": "choice", "choices": list(choices)}
    if isinstance(value, bool) and isinstance(default, bool):
        return {**cleaned, "kind": "bool"}
    if not _is_number(value) or not _is_number(default):
        return None
    cleaned["kind"] = "int" if isinstance(default, int) else "number"
    for limit in ("minimum", "maximum"):
        if _is_number(raw.get(limit)):
            cleaned[limit] = raw[limit]
    return cleaned


def clean_settings(value: Any) -> list[dict[str, Any]]:
    """Return the usable settings of a report, each name once. Anything unexpected is left out."""
    if not isinstance(value, (list, tuple)):
        return []
    cleaned: dict[str, dict[str, Any]] = {}
    for raw in value[:MAX_SETTINGS]:
        setting = _clean_one(raw)
        if setting:
            cleaned.setdefault(setting["name"], setting)
    return list(cleaned.values())


def report_settings(
    declared: Iterable[Mapping[str, Any]], environ: Optional[Mapping[str, str]] = None
) -> list[dict[str, Any]]:
    """
    Turn a plugin's declared settings into what it sends to GooseWatch.

    The value of a sensitive setting is dropped here and never leaves the plugin.
    """
    env = os.environ if environ is None else environ
    reported = []
    for setting in declared:
        is_set = bool(env.get(str(setting.get("name")), "").strip())
        source = "flag" if setting.get("flag") else ("environment" if is_set else "default")
        reported.append({**setting, "source": source, "configured": source != "default"})
    return clean_settings(reported)
