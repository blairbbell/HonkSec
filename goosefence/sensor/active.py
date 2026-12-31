#!/usr/bin/env python3
"""
===============================================================================
File: active.py
Project: HonkSec / GooseFence - the one place that can open a test connection
Purpose:
  Opens a single plain TCP connection and closes it at once. No data is sent,
  nothing is read, nothing is retried and no name is looked up.

  This file decides nothing. goosefence.py calls connect_once() only after the
  verified core has answered SEND for that exact probe, and only in the probe
  command. Keeping the call here makes it easy to see, and to test, that
  listening and replaying cannot reach it.
===============================================================================
"""
from __future__ import annotations

import errno
import ipaddress
import socket


def _tcp_socket(address: str) -> socket.socket:
    """A TCP socket for the address family of a literal IP address."""
    family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
    return socket.socket(family, socket.SOCK_STREAM)


def can_bind(source: str) -> bool:
    """True if the address belongs to this machine. Binding sends no packet."""
    try:
        with _tcp_socket(source) as sock:
            sock.bind((source, 0))
        return True
    except OSError:
        return False


def connect_once(source: str, target: str, port: int, timeout: float) -> str:
    """Open one TCP connection from source, close it, and name the outcome.

    The operating system may repeat the opening packet within the timeout, as it does for
    every connection. ERROR stands for local trouble that says nothing about the path."""
    try:
        with _tcp_socket(target) as sock:
            sock.settimeout(timeout)
            sock.bind((source, 0))
            sock.connect((target, port))
        return "CONNECTED"
    except TimeoutError:
        return "TIMED_OUT"
    except ConnectionRefusedError:
        return "REFUSED"
    except OSError as exc:
        return "UNREACHABLE" if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH) else "ERROR"
