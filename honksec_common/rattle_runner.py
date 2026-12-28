"""
===============================================================================
File: honksec_common/rattle_runner.py
Project: HonkSec (homelab security toolkit)
Purpose:
  Runs a compiled Rattle scorer once for a whole batch: tab-separated rows in on
  stdin, one answer per row back on stdout. Replaces the subprocess and TSV code
  that each plugin has its own copy of.

How it works:
  - One process per call, however many rows there are. No rows, no process.
  - Rows are numbered here, and the numbers are sent as the scorer's first
    column (event_id, ip, entity, ...). Do not add an id to your rows. Ids with
    tabs or repeated ids can therefore never mix up two answers.
  - Answers come back in the order of the input. An input or output row that
    does not fit its columns becomes None and is listed in `rejected`; the
    other rows are still answered.
  - If the scorer is missing, too slow, fails, or gives no usable answer, the
    whole batch goes to the plugin's Python fallback, and the result says so.
    Without a fallback, ScorerUnavailable is raised. One batch never mixes
    answers from both.

A rejected row was not judged. Never read None as "harmless".

Security: no shell is used. Rows go to stdin, never on the command line.
===============================================================================
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, NamedTuple, Optional, Sequence, Union

ENGINE_RATTLE = "rattle"
ENGINE_FALLBACK = "fallback"
DEFAULT_TIMEOUT_SEC = 30.0

# What a bad row may raise in the caller's write, read and fallback functions.
ROW_ERRORS = (ValueError, TypeError, LookupError, AttributeError, ArithmeticError)

Row = tuple[Any, ...]


class ScorerUnavailable(RuntimeError):
    """The scorer could not answer the batch and there is no fallback. The message says why."""


class Rejected(NamedTuple):
    """One input row without an answer."""

    row: int  # position in the input, from 0
    reason: str


@dataclass(frozen=True)
class RattleResult:
    """The answers to one batch, and how they were made."""

    rows: list[Any]  # one per input row, in order; None for a rejected row
    engine: str  # ENGINE_RATTLE or ENGINE_FALLBACK
    duration_ms: int
    rows_in: int
    rows_out: int  # rows with an answer
    rejected: list[Rejected]
    error: str  # why the fallback answered, or ""


# ---------------------------------------------------------------------------
# Column checks, for input and output
# ---------------------------------------------------------------------------
def flag(value: Any) -> int:
    """A yes/no column, sent as 1 or 0. Accepts booleans, 0, 1, "0" and "1"."""
    if str(value) in ("1", "True"):
        return 1
    if str(value) in ("0", "False"):
        return 0
    raise ValueError(f"{value!r} is not 0 or 1")


def whole_number(low: int = 0, high: int = 2**32 - 1) -> Callable[[Any], int]:
    """A whole number from low to high. Anything else is rejected, not cut to fit."""

    def check(value: Any) -> int:
        number = int(value)
        if isinstance(value, float) and number != value:
            raise ValueError(f"{value!r} is not a whole number")
        if not low <= number <= high:
            raise ValueError(f"{number} is not between {low} and {high}")
        return number

    return check


def one_of(*allowed: str) -> Callable[[Any], str]:
    """One of a fixed set of words."""

    def check(value: Any) -> str:
        if str(value) not in allowed:
            raise ValueError(f"{value!r} is not one of {', '.join(allowed)}")
        return str(value)

    return check


def columns(*checks: Callable[[Any], Any]) -> Callable[[Sequence[Any]], Row]:
    """Build a row check: exactly one value per check, each passed through its check."""

    def check_row(row: Sequence[Any]) -> Row:
        values = list(row)
        if len(values) != len(checks):
            raise ValueError(f"{len(values)} columns instead of {len(checks)}")
        checked = []
        for number, (check, value) in enumerate(zip(checks, values), 1):
            try:
                checked.append(check(value))
            except ROW_ERRORS as exc:
                raise ValueError(f"column {number}: {exc}") from None
        return tuple(checked)

    return check_row


# ---------------------------------------------------------------------------
# Running the scorer
# ---------------------------------------------------------------------------
def _encode(number: Optional[int], row: Row) -> bytes:
    """Build one input line. Raises ValueError for text that would break the format."""
    cells = [str(int(value)) if isinstance(value, bool) else str(value) for value in row]
    if any(char in cell for cell in cells for char in "\t\r\n"):
        raise ValueError("a value contains a tab or a line break")
    if number is not None:
        cells.insert(0, str(number))
    return "\t".join(cells).encode("utf-8") + b"\n"


def _find(command: Union[str, Sequence[str]]) -> list[str]:
    """Return the command with its program resolved, or raise ScorerUnavailable."""
    parts = [command] if isinstance(command, str) else [str(part) for part in command]
    if not parts or not parts[0].strip():
        raise ScorerUnavailable("no scorer is configured")
    program = shutil.which(parts[0].strip())
    if not program:
        raise ScorerUnavailable(f"{parts[0]} was not found or cannot be run")
    return [program, *parts[1:]]


def _run(command: list[str], data: bytes, timeout_sec: float) -> list[list[str]]:
    """Send the batch to one process and return the columns of each output line."""
    try:
        proc = subprocess.run(command, input=data, capture_output=True, timeout=timeout_sec, check=False)
    except subprocess.TimeoutExpired:
        raise ScorerUnavailable(f"the scorer took longer than {timeout_sec:g} s") from None
    except OSError as exc:
        raise ScorerUnavailable(f"the scorer could not be run: {exc.strerror or exc}") from None
    if proc.returncode != 0:
        lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        detail = f": {lines[-1][:200]}" if lines else ""
        raise ScorerUnavailable(f"the scorer failed with exit code {proc.returncode}{detail}")
    try:
        text = proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ScorerUnavailable("the scorer's answer is not UTF-8 text") from None
    return [line.rstrip("\r").split("\t") for line in text.split("\n") if line.strip()]


def _collect(
    lines: list[list[str]], sent: list[int], read: Callable[[list[str]], Any], number_rows: bool
) -> tuple[dict[int, Any], dict[int, str]]:
    """Match output lines to the rows that were sent. Returns answers and problems by row."""
    if not number_rows:
        if len(lines) != len(sent):
            raise ScorerUnavailable(f"the scorer gave {len(lines)} answers for {len(sent)} rows")
        lines = [[str(index), *cols] for index, cols in zip(sent, lines)]
    answers: dict[int, Any] = {}
    problems = dict.fromkeys(sent, "the scorer gave no answer for this row")
    names = {str(index): index for index in sent}
    seen: set[int] = set()
    for cols in lines:
        index = names.get(cols[0])
        if index is None:
            raise ScorerUnavailable("the scorer answered for a row that was not sent")
        if index in seen:
            raise ScorerUnavailable("the scorer answered twice for one row")
        seen.add(index)
        try:
            answers[index] = read(cols[1:])
            del problems[index]
        except ROW_ERRORS as exc:
            problems[index] = f"unexpected answer: {exc}"
    if sent and not answers:
        raise ScorerUnavailable(f"the scorer answered no row; row {sent[0]}: {problems[sent[0]]}")
    return answers, problems


def run_batch(
    command: Union[str, Sequence[str]],
    items: Iterable[Any],
    *,
    write: Callable[[Any], Sequence[Any]],
    read: Callable[[list[str]], Any],
    fallback: Optional[Callable[[Row], Any]] = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    all_or_nothing: bool = False,
    number_rows: bool = True,
) -> RattleResult:
    """
    Score every item with one scorer process.

    command         Path or name of the program, or a list with its arguments, such as
                    ["/usr/local/bin/gooseedge-audit", "--classify"] or an ssh command.
                    An empty path means that no scorer is configured.
    write           Turns an item into its input columns, without the id column.
                    columns(...) builds one that checks each value.
    read            Turns an answer's text columns, without the id column, into the
                    result for that row. columns(...) works here too.
    fallback        Python version of the scorer: takes the columns that `write` made
                    and returns what `read` would return.
    timeout_sec     Longest time the whole batch may take.
    all_or_nothing  True: one missing or unexpected answer sends the whole batch to
                    the fallback instead of rejecting that row.
    number_rows     False for a scorer without an id column (pelicanbrief-audit). It
                    has to give exactly one answer per row, in order.

    `write`, `read` and `fallback` reject a row by raising ValueError, TypeError,
    KeyError or a similar error. Without a fallback, a missing scorer raises
    ScorerUnavailable even for an empty batch, so it is noticed on a quiet day.
    """
    started = time.monotonic()
    items = list(items)
    rows: dict[int, Row] = {}
    lines: list[bytes] = []
    problems: dict[int, str] = {}
    for index, item in enumerate(items):
        try:
            row = tuple(write(item))
            lines.append(_encode(index if number_rows else None, row))
            rows[index] = row
        except ROW_ERRORS as exc:
            problems[index] = f"invalid input: {exc}"

    engine, error = ENGINE_RATTLE, ""
    try:
        program = _find(command)
        output = _run(program, b"".join(lines), timeout_sec) if rows else []
        answers, unanswered = _collect(output, list(rows), read, number_rows)
        if all_or_nothing and unanswered:
            raise ScorerUnavailable(next(iter(unanswered.values())))
        problems.update(unanswered)
    except ScorerUnavailable as exc:
        if fallback is None:
            raise
        engine, error, answers = ENGINE_FALLBACK, str(exc), {}
        for index, row in rows.items():
            try:
                answers[index] = fallback(row)
            except ROW_ERRORS as row_exc:
                problems[index] = f"the fallback could not answer: {row_exc}"

    return RattleResult(
        rows=[answers.get(index) for index in range(len(items))],
        engine=engine,
        duration_ms=int((time.monotonic() - started) * 1000),
        rows_in=len(items),
        rows_out=len(answers),
        rejected=[Rejected(index, problems[index][:300]) for index in sorted(problems)],
        error=error,
    )
