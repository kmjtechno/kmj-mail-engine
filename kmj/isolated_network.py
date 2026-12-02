"""Fail-closed Linux network-namespace preflight for destructive synthetic mail tests.

The fixture must run outside the init netns, with only loopback interfaces
and routes. This is a safety check, not permission to use production accounts.
"""
import os
from pathlib import Path
import sys


def isolated_snapshot(netns, init_netns, devices, ipv4_routes, ipv6_routes):
    """Validate read-only /proc evidence without attempting a network call."""
    if netns == init_netns:
        return False
    lines = devices.splitlines()
    if len(lines) < 3:
        return False
    interfaces = set()
    for line in lines[2:]:
        if not line.strip():
            continue
        if ":" not in line:
            return False
        name = line.split(":", 1)[0].strip()
        if not name or name in interfaces:
            return False
        interfaces.add(name)
    if interfaces != {"lo"}:
        return False
    routes = ipv4_routes.splitlines()
    if not routes or not routes[0].split() or routes[0].split()[0] != "Iface":
        return False
    for row in routes[1:]:
        if row.strip():
            columns = row.split()
            if len(columns) < 2 or columns[0] != "lo":
                return False
    for row in ipv6_routes.splitlines():
        if row.strip():
            columns = row.split()
            if len(columns) < 10 or columns[-1] != "lo":
                return False
    return True


def require_isolated_network():
    """Reject root, host network namespace, non-loopback routes or IO failure.

    Read only Linux /proc. Network access must not start before this call.
    """
    if sys.platform != "linux" or os.geteuid() == 0:
        raise ValueError("isolated network namespace required")
    try:
        own = os.stat("/proc/self/ns/net")
        init = os.stat("/proc/1/ns/net")
        netns = (own.st_dev, own.st_ino)
        init_netns = (init.st_dev, init.st_ino)
        devices = Path("/proc/net/dev").read_text(encoding="ascii")
        ipv4_routes = Path("/proc/net/route").read_text(encoding="ascii")
        ipv6_routes = Path("/proc/net/ipv6_route").read_text(encoding="ascii")
        if not isolated_snapshot(netns, init_netns, devices, ipv4_routes, ipv6_routes):
            raise ValueError("isolated network namespace required")
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("isolated network namespace required") from None
