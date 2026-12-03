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


def require_isolated_network(*, host_netns_fd=None):
    """Reject root, host netns, non-loopback routes and unreadable evidence.

    Default: compare with /proc/1/ns/net. A non-root process can be denied
    access to PID 1's namespace even inside a valid new network namespace.
    For a trusted root-run fixture launcher ONLY, host_netns_fd is an already
    opened read-only namespace descriptor inherited while privileges drop.
    It must originate from the original network namespace, opened by the
    trusted launcher BEFORE unshare and privilege drop. No untrusted environment override exists.
    """
    if sys.platform != "linux" or os.geteuid() == 0:
        raise ValueError("isolated network namespace required")
    try:
        own = os.stat("/proc/self/ns/net")
        if host_netns_fd is None:
            init = os.stat("/proc/1/ns/net")
        else:
            # A caller-supplied regular file or a descriptor for this same
            # namespace is not proof. Validate the Linux nsfs descriptor.
            if type(host_netns_fd) is not int or not 3 <= host_netns_fd <= 63:
                raise ValueError("invalid namespace witness descriptor")
            init = os.fstat(host_netns_fd)
            if os.readlink(f"/proc/self/fd/{host_netns_fd}") != f"net:[{init.st_ino}]":
                raise ValueError("invalid namespace witness type")
        netns = (own.st_dev, own.st_ino)
        init_netns = (init.st_dev, init.st_ino)
        devices = Path("/proc/net/dev").read_text(encoding="ascii")
        ipv4_routes = Path("/proc/net/route").read_text(encoding="ascii")
        ipv6_routes = Path("/proc/net/ipv6_route").read_text(encoding="ascii")
        if not isolated_snapshot(netns, init_netns, devices, ipv4_routes, ipv6_routes):
            raise ValueError("isolated network namespace required")
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("isolated network namespace required") from None
