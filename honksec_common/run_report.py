"""
===============================================================================
File: honksec_common/run_report.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Lets a plugin say how a run went, in two places: in the metadata it sends to
  GooseWatch, and in the local health database (sensor_health). One object
  stands for one run:

    run = RunReport("demo", engine="rattle", settings=SETTINGS)
    run.problem("the second log could not be read")      # as often as needed
    push(events, {**metadata, **run.metadata()})
    run.record()                                         # after delivery
  and, when an exception ends the run:
    run.failed(exc, lambda metadata: push([], metadata))

Things to know:
  - Reporting is best-effort. No method raises, so it can never stop detection
    or the delivery of an alert.
  - Error text never contains a command line, and the values of the settings that
    are declared sensitive are taken out of it, on top of the usual cleaning.
  - GooseWatch does not count a report of a failed run as a heartbeat. Update
    GooseWatch before the plugins: an older one does not know the difference.
===============================================================================
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.error
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Optional

from . import plugin_settings, sensor_health

MAX_PROBLEMS = 5  # more than this are counted, not listed


def describe_error(error: Any) -> str:
    """Describe an exception without the command line or file name that Python adds to its text."""
    if isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
        command = error.cmd[0] if isinstance(error.cmd, (list, tuple)) and error.cmd else "command"
        program = os.path.basename(str(command).split(" ")[0])
        if isinstance(error, subprocess.TimeoutExpired):
            return f"{program} took longer than {error.timeout:g} s"
        return f"{program} failed (exit code {error.returncode})"
    if isinstance(error, OSError) and error.strerror and not isinstance(error, urllib.error.URLError):
        return f"{type(error).__name__}: {error.strerror}"
    return f"{type(error).__name__}: {error}" if isinstance(error, BaseException) else str(error)


def _could_not_connect(error: BaseException) -> bool:
    """True if GooseWatch could not be reached at all, so sending again would only take time."""
    return isinstance(error, TimeoutError) or (
        isinstance(error, urllib.error.URLError) and not isinstance(error, urllib.error.HTTPError)
    )


class RunReport:
    """How one run of a plugin went. `rows` is the number of things it scored or checked."""

    def __init__(self, plugin: str, *, engine: str = "python", settings: Iterable[Mapping[str, Any]] = ()) -> None:
        """Start the clock. engine is one of sensor_health.ENGINES; settings as in plugin_settings."""
        self.plugin = plugin
        self.engine = engine
        self.rows = 0
        self.problems: list[str] = []
        self._settings = list(settings)
        self._started = time.monotonic()

    def problem(self, text: Any) -> None:
        """Note that a part of the run did not work. The run then counts as degraded."""
        self.problems.append(describe_error(text))

    def metadata(self, error: Optional[BaseException] = None) -> dict[str, Any]:
        """Return the keys to add to the plugin's metadata, or nothing if that fails."""
        try:
            return {
                "run_summary": self._summary(error),
                "plugin_settings": plugin_settings.report_settings(self._settings),
            }
        except Exception as exc:
            self._warn("could not describe the run", exc)
            return {}

    def record(self, error: Optional[BaseException] = None) -> None:
        """Store the result in the local health database."""
        try:
            result = self._summary(error)
            sensor_health.record_heartbeat(
                self.plugin, result["status"], engine=self.engine, rows_processed=result["rows_processed"] or 0,
                duration_ms=result["duration_ms"] or 0, error=result["error"],
            )  # fmt: skip
        except Exception as exc:
            self._warn("could not record sensor health", exc)

    def failed(self, error: BaseException, send: Callable[[dict[str, Any]], Any]) -> None:
        """Report a run that an exception ended. send() gets the metadata and posts it without events."""
        self.record(error)
        if _could_not_connect(error):
            return
        metadata = self.metadata(error)
        try:
            if metadata:
                send(metadata)
        except Exception as exc:
            self._warn("could not report the failed run", exc)

    def _summary(self, error: Optional[BaseException]) -> dict[str, Any]:
        """Build the checked run summary."""
        problems = list(self.problems)
        if error is not None:
            problems.insert(0, describe_error(error))
        text = "; ".join(problems[:MAX_PROBLEMS])
        if len(problems) > MAX_PROBLEMS:
            text += f"; and {len(problems) - MAX_PROBLEMS} more"
        summary = sensor_health.clean_run_summary({
            "status": "error" if error is not None else ("degraded" if problems else "ok"),
            "engine": self.engine,
            "rows_processed": int(self.rows),
            "duration_ms": int((time.monotonic() - self._started) * 1000),
            "error": self._without_private_values(text),
        })
        assert summary is not None  # a dict always gives a summary
        return summary

    def _without_private_values(self, text: str) -> str:
        """Take the values of sensitive settings out of a text, such as the user@host of an SSH command."""
        hidden = set()
        for setting in self._settings:
            if setting.get("sensitive"):
                value = str(setting.get("value") or "")
                hidden.update((value, value.rpartition("@")[2]))
        for value in sorted(hidden, key=len, reverse=True):
            if len(value) >= 4:  # a shorter one would match ordinary words
                text = text.replace(value, "[hidden]")
        return text

    def _warn(self, what: str, error: BaseException) -> None:
        """Say on stderr that reporting failed; the plugin carries on."""
        print(f"[{self.plugin}] warn: {what}: {self._without_private_values(describe_error(error))}", file=sys.stderr)
