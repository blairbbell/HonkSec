"""
===============================================================================
File: honksec_common/clock_skew.py
Project: HonkSec (homelab security toolkit)
Purpose:
  One shared limit for how far a timestamp may lie in the future before it is
  no longer trusted.

  Clocks on different hosts differ by a little, so a report up to
  FUTURE_SKEW_MS ahead of the local clock still counts as current. A report
  further ahead cannot be trusted: its age is unknown, so it is treated as
  stale or unknown, never as fresh, online, or usable to quiet an alert.

  The same limit is proved in GooseWatch's Rattle core
  (goosewatch/rattle/core/src/lib.rt, freshness(): ahead_ms > 60000 is
  FRESHNESS_FUTURE). honksec-status and BirdBrain's verdict reader use this
  constant. A parity test (honksec_common/tests/test_clock_skew.py) checks that
  the Rattle limit and this value agree.
===============================================================================
"""

from __future__ import annotations

# Milliseconds a timestamp may be ahead of now and still be trusted (60 seconds).
FUTURE_SKEW_MS = 60_000
