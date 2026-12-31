#!/usr/bin/env python3
# =============================================================================
# privacy_scan.py - Keep personal and restricted information out of HonkSec.
# =============================================================================
# Purpose:
#   Scan every Git-tracked file in the current working tree and, with --base,
#   every line added by the current change relative to that base. Old history is
#   not scanned. Findings cause a nonzero exit so CI blocks the merge.
#
# Detected:
#   - Private, shared (CGNAT) and link-local IPv4 addresses.
#   - MAC addresses other than obvious documentation placeholders.
#   - Email addresses other than noreply and example.com addresses.
#   - Formatted North American and international telephone numbers.
#   - Restricted words and two-word phrases.
#
# Restricted terms:
#   Only salted SHA-256 hashes are stored here. The public salt keeps the plain
#   words out of this repository; it is not a secret and cannot prevent someone
#   from guessing a common word. Logs never print the matched value.
#
# Adding a restricted term (run locally by the repository owner):
#   python3 .github/privacy_scan.py --hash
#   Enter one word or a two-word phrase at the hidden prompt. The helper prints
#   only the hash. Add that hash to BLOCKED_HASHES below. Do not commit the term
#   itself or put it in a command line, where it could remain in shell history.
#
# Exceptions:
#   .github/privacy-allowlist.txt lists exact, file-specific exceptions for
#   addresses and contact details. Every entry needs a justification comment.
#   Both that file and this script are owned by the repository owner through
#   .github/CODEOWNERS. Restricted terms cannot be allowlisted.
#
# Creating an allowlist exception:
#   python3 .github/privacy_scan.py --allow-entry
#   Answer the prompts with the exact file path, category, value and reason.
#   Review the printed entry before adding it to the allowlist.
#
# Usage:
#   python3 .github/privacy_scan.py
#   python3 .github/privacy_scan.py --base origin/main
#   python3 .github/privacy_scan.py --self-test
#
# Exit codes: 0 = clean, 1 = findings, 2 = scanner or configuration error.
# Dependencies: Python 3.9+ standard library and Git.
# =============================================================================

from __future__ import annotations

import argparse
import ast
import contextlib
import functools
import getpass
import hashlib
import io
import ipaddress
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# Fixed public salt used for every hash in this scanner. If this changes, all
# stored hashes must be regenerated.
SALT = "honksec-public-privacy-v1-6f3a91c8d2"

# Salted SHA-256 hashes of normalized lowercase words and two-word phrases.
BLOCKED_HASHES = {
    "0061fd44a0ac7690b79ef8dadcb47a4ac392cf89555f882798f054075f6917cf",
    "0f650038c2fc4d7dccf207382a30c9a2e0b75c4dc785f0f78c0cc215896ec26c",
    "126f4748338f4c3d78df5db20e0f9639441c2613fe945b319e63de6f47a2832b",
    "199cadbdc95d18eab11af9ae9b0a25769fb96ba77e6261e85ad95f9d3060e74b",
    "1e07d0d3ece1c7c2825d474d76dea031c1e44b81b6b5458effb081a341705258",
    "22e6976e015647a7e69f990fefdf0be1aa41396a65ba6821766f521ef7879aac",
    "34a00a80cc6811ad4f0b7220f7c9a18d3464c332a8637a0e5e3cdeec6eae994d",
    "3649625f7e63a873fd23e462619a94cb275c5cd2f0717c1232f287c54d6b1318",
    "4398bb0e29d33af77a25eac76a470272c415035a048522ad5989ce017ac229d9",
    "4b4e084c7f865519b12bb3c856c416029cd0ccc9602f9f022a077a3bc3770409",
    "5790bf878131faf4bd1867237d95b6b13791c1eb58ddeadcad92c532cca8a40c",
    "5b1176590e2701e8b5fd2b90045b8e041def9af944b2a489aa49396654d0527f",
    "5e251212f2ba2af9fe3219c5bbc978a89e4db64e7e514c8c123c7d7e842a7036",
    "5ff40f81516083944b1b1e352dc7a7ed7d34e2d151ea4f3b5fb1d99b1412c703",
    "632947c44b6efdf57c4b0fb12e23068de4f1db4e229093389179ac20d99dfc20",
    "668dcc9145a6a9a450dfbe906bb74ae1c844f3625e07679782c2d22417d2aea3",
    "688fb277b9072b1978acb0b4bbe11728aefe35578dcee242672b7f949ab32fad",
    "6897f1da9ca38fcba522051ab349ff522b5eb70540ae79e7a742943b7f59b2be",
    "8aa2e5c6c50e7d35af7cd14cb9fc82ee7a07cfd29e869565ce79ac3a188398c1",
    "951e9a5ea72c9d8bcb768925ca7e152e6d1de9506e729a48373839b8208b5d0f",
    "99e91f2edadaa49b6da8cd9c4eeaf00620ececb97b9326e5eb55f5cad6907ef0",
    "a87a64fc9ec6502ec449e301e2a60f7cdece96b40943e60111f45f6ea353e017",
    "ab86e80bcb1a17df0fea19c02c0df466ea0c6038e87cbf3d855b0a4bab6b148e",
    "abc5b2266be98a82c3e001c12a534cf07387e5280731e860aa02b82cc525e9fa",
    "d58b3a582efa76c8a57b2e6fd56b279bd2e336cfeebf23c1577d8e3fa82a9a5b",
    "e35121440b3894e7dfaf15216985fba27707ad25d38c0c6df58edc0d21745ad2",
    "e572592f4faac5b3799544a9ca26397028a9cd3d32bdabefe16386c10867a5ca",
    "f712a05ad20665dfd2366283dfc11a1241c4e2e4c24bf7dbf0e7563259c177da",
}

ALLOWLIST = ".github/privacy-allowlist.txt"

# Ranges that commonly identify home, private, overlay or link-local networks.
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
    )
)

# RFC 5737 documentation ranges and loopback/unspecified addresses are safe.
# They do not overlap the blocked ranges above; they are listed explicitly to
# document the policy.
SAFE_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "127.0.0.1/32",
        "0.0.0.0/32",
    )
)

# Match dotted quads, including those before a CIDR suffix, port or final period.
IPV4_RE = re.compile(
    r"(?<![0-9.])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?![0-9]|\.[0-9])"
)

# Colon-, hyphen- and Cisco-style MAC addresses. Backreferences keep separators
# consistent within one address.
MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:"
    r"[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}"
    r")(?![0-9A-Fa-f])"
)

# Obvious synthetic MAC patterns already used for documentation and tests.
PLACEHOLDER_MACS = tuple(
    re.compile(p)
    for p in (
        r"([0-9a-f]{2})\1{5}",          # all octets identical, e.g. zero/broadcast
        r"010203040506",
        r"aabbccddee[0-9a-f]{2}",       # sequential aa:bb:cc:dd:ee:xx examples
        r"0200000000[0-9a-f]{2}",       # locally administered 02:00:00 test devices
        r"02000000[23]0[0-9a-f]{2}",    # locally administered test-device series
        r"020000aabbcc",                # locally administered sequential example
        r"aa00000000[0-9a-f]{2}",       # synthetic aa:00 test devices
    )
)

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+)@"
    r"([A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*"
    r"\.([A-Za-z]{2,24}))(?![A-Za-z0-9\-])"
)

# Require telephone-like punctuation or a leading +, so plain timestamps and
# numeric identifiers are not treated as phone numbers.
PHONE_RE = re.compile(
    r"(?<![\w.])(?:"
    r"(?:\+?1[ .\-]?)?(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}"
    r"|\+\d{1,3}(?:[ .\-]?\d{2,4}){2,5}"
    r")(?![\w]|\.\d)"
)

# Unicode letters and digits; underscores and punctuation separate words.
WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)

# Split lower-to-upper and acronym-to-word transitions in CamelCase identifiers.
CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+|[^\W\d_A-Za-z]+")

# Categories whose specific values may be exempted by the allowlist.
ALLOWABLE = {"private IPv4 address", "MAC address", "email address", "phone number"}


@dataclass(frozen=True, order=True)
class Finding:
    """One detected issue. The matched value is kept out of log output."""

    path: str
    line: int
    category: str
    digest: str = ""


def digest(value: str) -> str:
    """Return the salted SHA-256 of a normalized value."""
    return hashlib.sha256((SALT + "\0" + value).encode("utf-8")).hexdigest()


@functools.lru_cache(maxsize=200000)
def cached_digest(value: str) -> str:
    """Cache hashes because source files repeat the same words many times."""
    return digest(value)


def words(text: str) -> list[str]:
    """Normalize text and split it into lowercase words."""
    return WORD_RE.findall(unicodedata.normalize("NFKC", text).lower())


def term_candidates(text: str) -> set[str]:
    """Build single words and adjacent two-word phrases from a piece of text."""
    normalized = unicodedata.normalize("NFKC", text)
    tokens = WORD_RE.findall(normalized.lower())
    result = set(tokens)
    # Adjacent words form phrases regardless of whether spaces, hyphens,
    # underscores or dots separate them.
    result.update(a + " " + b for a, b in zip(tokens, tokens[1:]))

    # Also inspect CamelCase identifiers, retaining the original whole words.
    split: list[str] = []
    for token in WORD_RE.findall(normalized):
        parts = CAMEL_RE.findall(token)
        if parts and "".join(parts) == token:
            split.extend(p.lower() for p in parts)
        else:
            split.append(token.lower())
    result.update(split)
    result.update(a + " " + b for a, b in zip(split, split[1:]))
    return result


def normalize_term(term: str) -> str:
    """Validate and normalize a term entered into the local hash helper."""
    tokens = words(term)
    if not 1 <= len(tokens) <= 2:
        raise ValueError("enter exactly one word or a two-word phrase")
    return " ".join(tokens)


def git(root: Path, *args: str, check: bool = True) -> bytes:
    """Run Git without a shell and return its raw standard output."""
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and proc.returncode != 0:
        # Avoid echoing arbitrary Git output into public CI logs.
        raise RuntimeError("git " + args[0] + " failed")
    return proc.stdout


def is_placeholder_mac(value: str) -> bool:
    """Return whether a MAC address is an obvious synthetic placeholder."""
    compact = re.sub(r"[^0-9a-f]", "", value.lower())
    return any(p.fullmatch(compact) for p in PLACEHOLDER_MACS)


def allowed_email(local: str, domain: str) -> bool:
    """Allow noreply addresses and the reserved example.com domain."""
    local, domain = local.lower(), domain.lower()
    if domain == "example.com" or domain.endswith(".example.com"):
        return True
    if domain == "users.noreply.github.com":
        return True
    return local in {"noreply", "no-reply", "no_reply", "donotreply"}


def scan_line(path: str, number: int, text: str, blocked: set[str] | None = None) -> list[Finding]:
    """Find all policy violations in one line of text."""
    blocked = BLOCKED_HASHES if blocked is None else blocked
    findings: list[Finding] = []
    normalized = unicodedata.normalize("NFKC", text)

    def add(category: str, value: str) -> None:
        """Record a finding using a hash instead of retaining a raw value."""
        findings.append(Finding(path, number, category, cached_digest(value.lower())))

    for match in IPV4_RE.finditer(normalized):
        candidate = match.group(1)
        octets = [int(part) for part in candidate.split(".")]
        if any(part > 255 for part in octets):
            continue
        address = ipaddress.IPv4Address(".".join(str(part) for part in octets))
        if any(address in net for net in SAFE_NETWORKS):
            continue
        if any(address in net for net in PRIVATE_NETWORKS):
            add("private IPv4 address", str(address))

    for match in MAC_RE.finditer(normalized):
        value = match.group(0)
        if not is_placeholder_mac(value):
            compact = re.sub(r"[^0-9a-f]", "", value.lower())
            add("MAC address", compact)

    for match in EMAIL_RE.finditer(normalized):
        if not allowed_email(match.group(1), match.group(2)):
            add("email address", match.group(0))

    for match in PHONE_RE.finditer(normalized):
        digits = re.sub(r"\D", "", match.group(0))
        if 10 <= len(digits) <= 15:
            add("phone number", digits)

    for candidate in term_candidates(normalized):
        value_hash = cached_digest(candidate)
        if value_hash in blocked:
            findings.append(Finding(path, number, "blocked term", value_hash))

    return findings


def decode_file(data: bytes) -> list[tuple[int, str]]:
    """Decode text, or extract readable metadata strings from binary files."""
    # Recognize UTF-16 files with a byte-order mark before treating NULs as
    # evidence of binary data.
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
        return list(enumerate(text.split("\n"), 1))

    if b"\0" in data:
        # Compressed binary assets such as images contain random bytes. Scan
        # only readable runs of characters to reduce accidental matches, while
        # still checking embedded metadata and appended text.
        result = []
        for number, line in enumerate(data.split(b"\n"), 1):
            runs = re.findall(rb"[\x20-\x7e]{4,}", line)
            if runs:
                # Each run is independent; scanning them together is harmless
                # for normal metadata and preserves the binary line number.
                for run in runs:
                    result.append((number, run.decode("ascii")))
        return result

    return list(enumerate(data.decode("utf-8", errors="replace").split("\n"), 1))


def adjacent_phrase(
    path: str, number: int, previous: str, current: str, blocked: set[str] | None = None
) -> list[Finding]:
    """Detect a restricted two-word phrase split across two consecutive lines."""
    blocked = BLOCKED_HASHES if blocked is None else blocked
    left, right = words(previous), words(current)
    if left and right:
        # The phrase begins with the last word of the previous line.
        value_hash = cached_digest(left[-1] + " " + right[0])
        if value_hash in blocked:
            return [Finding(path, number, "blocked term", value_hash)]
    return []


def load_allowlist(root: Path) -> set[tuple[str, str, str]]:
    """Load justified, file-specific exceptions; reject malformed entries."""
    path = root / ALLOWLIST
    if path.is_symlink():
        raise ValueError("allowlist must not be a symbolic link")
    if not path.exists():
        raise ValueError("allowlist is missing")
    entries: set[tuple[str, str, str]] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        # Format: <file path> | <category> | <salted SHA-256> # <justification>
        body, separator, comment = line.partition(" # ")
        fields = [field.strip() for field in body.split(" | ")]
        if (
            not separator
            or not comment.strip()
            or len(fields) != 3
            or not fields[0]
            or fields[1] not in ALLOWABLE
            or not re.fullmatch(r"[0-9a-f]{64}", fields[2])
            or any(c in fields[0] for c in "*?[]")
        ):
            raise ValueError(
                f"{ALLOWLIST}:{number}: invalid allowlist entry or missing justification comment"
            )
        entries.add((fields[0], fields[1], fields[2]))
    return entries


def scan_tree(root: Path) -> list[Finding]:
    """Scan all tracked files as they currently exist in the working tree."""
    findings: list[Finding] = []
    tracked = git(root, "ls-files", "-z").decode("utf-8", errors="surrogateescape").split("\0")
    for name in sorted(set(filter(None, tracked))):
        path = root / name
        # File and directory names can themselves disclose information.
        findings.extend(scan_line(name, 0, name))
        if path.is_symlink():
            # Inspect the stored link text; never follow links outside the tree.
            data = os.fsencode(os.readlink(path))
        elif path.is_file():
            data = path.read_bytes()
        elif not path.exists():
            # A tracked file deleted locally is no longer part of the new tree.
            continue
        else:
            # Fail closed for unsupported entries such as submodules.
            raise RuntimeError("unsupported tracked entry; cannot scan its contents")

        previous = ""
        for number, line in decode_file(data):
            findings.extend(scan_line(name, number, line))
            findings.extend(adjacent_phrase(name, number, previous, line))
            previous = line
    return findings


def parse_diff_path(raw: str) -> str:
    """Decode a path from a unified-diff header."""
    raw = raw.rstrip("\n")
    # Git appends a tab to some header paths containing spaces.
    if raw.endswith("\t"):
        raw = raw[:-1]
    if raw.startswith('"') and raw.endswith('"'):
        # Git quotes unusual paths with C-style escapes.
        decoded = ast.literal_eval("b" + raw)
        value = decoded.decode("utf-8", errors="replace")
    else:
        value = raw
    if value.startswith("b/"):
        return value[2:]
    return value


def scan_diff(root: Path, base: str) -> list[Finding]:
    """Scan added lines between the merge base and the current working tree."""
    base_commit = git(root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}")
    base_id = base_commit.decode().strip()
    merge_base = git(root, "merge-base", base_id, "HEAD").decode().strip()
    diff = git(
        root,
        "-c",
        "diff.suppressBlankEmpty=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-renames",
        "--text",
        "--unified=1",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        merge_base,
        "--",
    ).decode("utf-8", errors="replace")

    findings: list[Finding] = []
    binary_cache: dict[str, bool] = {}
    path = ""
    number = 0
    in_hunk = False
    remaining_old = remaining_new = 0
    previous = ""
    previous_added = False

    for line in diff.split("\n"):
        if in_hunk and (remaining_old > 0 or remaining_new > 0):
            # Use hunk lengths so added content beginning with "++" cannot be
            # mistaken for a file header.
            if line.startswith("+"):
                content = line[1:]
                # Apply the same readable-string extraction to binary additions
                # as to binary files in the full working tree.
                if path not in binary_cache:
                    current = root / path
                    binary_cache[path] = False
                    if path and current.is_file() and not current.is_symlink():
                        data = current.read_bytes()
                        binary_cache[path] = b"\0" in data and not data.startswith((b"\xff\xfe", b"\xfe\xff"))
                if binary_cache[path]:
                    for run in re.findall(r"[\x20-\x7e]{4,}", content):
                        findings.extend(scan_line(path, number, run))
                else:
                    findings.extend(scan_line(path, number, content))
                    findings.extend(adjacent_phrase(path, number, previous, content))
                previous = line[1:]
                previous_added = True
                number += 1
                remaining_new -= 1
                continue
            if line.startswith("-"):
                remaining_old -= 1
                continue
            if line.startswith(" "):
                if previous_added:
                    findings.extend(adjacent_phrase(path, number, previous, line[1:]))
                previous = line[1:]
                previous_added = False
                number += 1
                remaining_old -= 1
                remaining_new -= 1
                continue
            if line.startswith("\\"):
                continue

        if line.startswith("diff --git "):
            in_hunk = False
            path = ""
        elif line.startswith("+++ ") and not in_hunk:
            path = parse_diff_path(line[4:])
        elif line.startswith("@@ "):
            match = re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not match:
                raise RuntimeError("could not parse diff hunk")
            remaining_old = int(match.group(1)) if match.group(1) is not None else 1
            number = int(match.group(2))
            remaining_new = int(match.group(3)) if match.group(3) is not None else 1
            in_hunk = True
            previous = ""
            previous_added = False

    if in_hunk and (remaining_old > 0 or remaining_new > 0):
        raise RuntimeError("truncated diff")
    return findings


def run_scan(root: Path, base: str | None = None) -> list[Finding]:
    """Scan the tree and optional diff, remove duplicates and apply exceptions."""
    allow = load_allowlist(root)
    findings = scan_tree(root)
    if base:
        findings.extend(scan_diff(root, base))
    return sorted(
        {
            f
            for f in findings
            if f.category not in ALLOWABLE or (f.path, f.category, f.digest) not in allow
        }
    )


def report(findings: list[Finding]) -> None:
    """Print locations and categories only, never the sensitive matched text."""
    for f in findings:
        path = f.path
        # Do not leak restricted information through a file name, and prevent
        # unusual names from injecting extra log lines or CI commands.
        if scan_line("", 0, path):
            path = "<redacted path>"
        path = "".join(c if c.isprintable() else "?" for c in path)
        if path.startswith("::"):
            path = "./" + path
        location = f"{path}:{f.line}" if f.line else f"{path} (file name)"
        print(f"{location}: {f.category}")
    if findings:
        print(f"Privacy scan failed: {len(findings)} finding(s).")
    else:
        print("Privacy scan passed.")


def prompt(message: str) -> str:
    """Display a helper prompt on stderr and read the user's response."""
    print(message, end="", file=sys.stderr, flush=True)
    return input()


def allow_entry() -> int:
    """Interactively create one justified allowlist entry without writing it."""
    path = prompt("Exact repository file path: ").strip()
    print("Categories: " + ", ".join(sorted(ALLOWABLE)))
    category = prompt("Category: ").strip()
    value = getpass.getpass("Value: ") if sys.stdin.isatty() else sys.stdin.readline().strip()
    reason = prompt("Justification: ").strip()
    if category not in ALLOWABLE or not path or not reason:
        raise ValueError("a file path, allowable category and justification are required")
    matches = [f for f in scan_line(path, 1, value) if f.category == category]
    if len(matches) != 1:
        raise ValueError("value must contain exactly one finding of the selected category")
    print(f"{path} | {category} | {matches[0].digest} # {reason}")
    return 0


def self_test() -> int:
    """Run isolated tests using synthetic data and a synthetic restricted term."""
    # Build sensitive-looking samples at runtime so this script stays clean.
    private = ".".join(["192", "168", "77", "9"])
    email = "person" + "@" + "mail.test"
    mac = ":".join(["3c", "22", "fb", "91", "42", "17"])
    phone = "-".join(["313", "867", "5309"])
    phrase = "synthetic restrictedphrase"
    blocked = {digest("syntheticterm"), digest(phrase)}

    def categories(text: str) -> set[str]:
        """Return categories detected in a synthetic test line."""
        return {f.category for f in scan_line("sample.txt", 1, text, blocked)}

    bad = {
        private: "private IPv4 address",
        ".".join(["10", "1", "2", "3"]) + "/24": "private IPv4 address",
        ".".join(["172", "31", "255", "255"]): "private IPv4 address",
        ".".join(["100", "64", "0", "1"]): "private IPv4 address",
        ".".join(["169", "254", "1", "1"]): "private IPv4 address",
        email: "email address",
        mac: "MAC address",
        phone: "phone number",
        "SyntheticTerm": "blocked term",
        "Synthetic restrictedphrase": "blocked term",
    }
    for sample, expected in bad.items():
        if expected not in categories(sample):
            raise AssertionError("self-test did not detect " + expected)

    clean = [
        "192.0.2.1 198.51.100.2 203.0.113.3 127.0.0.1 0.0.0.0",
        "user" + "@" + "example.com",
        "123+user" + "@" + "users.noreply.github.com",
        "aa:bb:cc:dd:ee:ff",
        "ordinary documentation and a date 2026-12-31",
    ]
    for sample in clean:
        if categories(sample):
            raise AssertionError("self-test rejected a clean sample")

    # Exercise Git integration in a disposable repository.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        git(root, "init", "-q")
        (root / ".github").mkdir()
        (root / ALLOWLIST).write_text("# No exceptions.\n", encoding="utf-8")
        sample_file = root / "sample.txt"
        sample_file.write_text("clean documentation\n", encoding="utf-8")
        git(root, "add", ".")
        git(
            root,
            "-c", "user.name=Privacy Test",
            "-c", "user.email=noreply@example.com",
            "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null",
            "commit", "-qm", "initial",
        )
        if run_scan(root, "HEAD"):
            raise AssertionError("clean repository did not pass")

        sample_file.write_text("clean documentation\n++" + private + "\n" + email + "\n", encoding="utf-8")
        found = run_scan(root, "HEAD")
        expected_findings = {
            ("sample.txt", 2, "private IPv4 address"),
            ("sample.txt", 3, "email address"),
        }
        if not expected_findings <= {(f.path, f.line, f.category) for f in scan_diff(root, "HEAD")}:
            raise AssertionError("added-line scan missed findings")

        # Confirm reports redact values, including restricted terms.
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            report(found + scan_line("sample.txt", 4, "syntheticterm", blocked))
        if any(value in output.getvalue() for value in (private, email, "syntheticterm")):
            raise AssertionError("report exposed a matched value")

        entry = f"sample.txt | private IPv4 address | {digest(private)}"
        (root / ALLOWLIST).write_text(entry + "\n", encoding="utf-8")
        try:
            load_allowlist(root)
        except ValueError:
            pass
        else:
            raise AssertionError("allowlist entry without justification was accepted")

        (root / ALLOWLIST).write_text(
            entry + " # Synthetic fixture used by the scanner self-test.\n", encoding="utf-8"
        )
        sample_file.write_text(private + "\n", encoding="utf-8")
        if run_scan(root, "HEAD"):
            raise AssertionError("justified allowlist entry was not applied")
        (root / "other.txt").write_text(private + "\n", encoding="utf-8")
        git(root, "add", "other.txt")
        if not run_scan(root, "HEAD"):
            raise AssertionError("allowlist entry applied to a different file")

    print("Privacy scan self-test passed.")
    return 0


def main() -> int:
    """Parse command-line arguments and run the requested operation."""
    parser = argparse.ArgumentParser(description="Scan the current repository for private information.")
    parser.add_argument("--base", help="also scan lines added since this base revision")
    parser.add_argument("--root", default=".", help="repository root (default: current directory)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--hash", action="store_true", help="prompt locally for a term and print its hash")
    mode.add_argument("--allow-entry", action="store_true", help="create one justified allowlist entry")
    mode.add_argument("--self-test", action="store_true", help="run built-in synthetic tests")
    args = parser.parse_args()

    try:
        if args.hash:
            # Hidden terminal input avoids putting the term in shell history.
            if sys.stdin.isatty():
                term = getpass.getpass("Term to block: ")
            else:
                term = sys.stdin.readline()
            print(digest(normalize_term(term)))
            return 0
        if args.allow_entry:
            return allow_entry()
        if args.self_test:
            return self_test()

        root = Path(args.root).resolve()
        findings = run_scan(root, args.base)
        report(findings)
        return 1 if findings else 0
    except (OSError, RuntimeError, ValueError, AssertionError) as exc:
        print(f"Privacy scan error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
