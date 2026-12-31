"""Collect connections (nettop) and process identity (ps, codesign). No root needed."""
import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass

FLOW = re.compile(r"^(tcp|udp)([46]) (.+)<->(.+)$")


@dataclass(frozen=True)
class Flow:
    pid: int
    name: str
    proto: str
    laddr: str
    lport: int      # 0 = wildcard
    raddr: str      # "*" = wildcard
    rport: int
    state: str
    bytes_in: int
    bytes_out: int

    @property
    def key(self):
        return (self.pid, self.proto, self.laddr, self.lport, self.raddr, self.rport)


@dataclass(frozen=True)
class Process:
    path: str
    parent: str
    signature: str  # apple | developer | adhoc | unsigned | unknown
    signer: str


def _endpoint(text, version):
    # nettop writes IPv4 as addr:port and IPv6 as addr.port
    addr, _, port = text.rpartition(":" if version == "4" else ".")
    addr = addr.split("%")[0]
    if addr != "*":
        ip = ipaddress.ip_address(addr)
        addr = str(getattr(ip, "ipv4_mapped", None) or ip)
    return addr, int(port) if port.isdigit() else 0


def parse_nettop(text):
    flows, name, pid = [], "", None
    for line in text.splitlines()[1:]:
        cols = line.split(",")
        if len(cols) < 6:
            continue
        # A process name may itself contain commas; every row has 21 columns.
        extra = len(cols) - 21
        if extra > 0:
            cols[1:2 + extra] = [",".join(cols[1:2 + extra])]
        m = FLOW.match(cols[1])
        if not m:
            name, _, p = cols[1].rpartition(".")
            pid = int(p) if p.isdigit() else None
            continue
        if pid is None:
            continue
        proto, version, local, remote = m.groups()
        try:
            laddr, lport = _endpoint(local, version)
            raddr, rport = _endpoint(remote, version)
        except ValueError:
            continue
        flows.append(Flow(pid, name, proto, laddr, lport, raddr, rport, cols[3],
                          int(cols[4] or 0), int(cols[5] or 0)))
    return flows


def snapshot():
    r = subprocess.run(["/usr/bin/nettop", "-L", "1", "-n", "-x"],
                       capture_output=True, text=True, errors="replace", timeout=30)
    if r.returncode != 0 or not r.stdout.startswith("time,"):
        raise RuntimeError(f"nettop failed (exit {r.returncode}): {r.stderr.strip()[:200]}")
    return parse_nettop(r.stdout)


def parse_codesign(text):
    if "not signed at all" in text:
        return "unsigned", ""
    if "Signature=adhoc" in text:
        return "adhoc", ""
    authorities = re.findall(r"^Authority=(.+)$", text, re.M)
    if not authorities:
        return "unknown", ""
    signer = authorities[0]
    return ("apple" if signer in ("Software Signing", "macOS Software Signing")
            else "developer"), signer


class ProcessTable:
    """Looks up a pid's executable, parent and code signature, with caching."""

    def __init__(self):
        self._procs = {}
        self._signatures = {}

    def refresh(self):
        out = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,comm="],
                             capture_output=True, text=True, errors="replace", timeout=30).stdout
        self._procs = {}
        for line in out.splitlines():
            parts = line.split(None, 2)
            if len(parts) == 3:
                self._procs[int(parts[0])] = (int(parts[1]), parts[2])

    def all(self):
        """pid -> (parent pid, executable path)"""
        return dict(self._procs)

    def path(self, pid, fallback):
        return self._procs.get(pid, (0, fallback))[1]

    def signature(self, path):
        try:
            key = (path, os.stat(path).st_mtime_ns)
        except OSError:
            return "unknown", ""
        if key not in self._signatures:
            try:
                r = subprocess.run(["/usr/bin/codesign", "-dv", "--verbose=2", path],
                                   capture_output=True, text=True, errors="replace", timeout=15)
                self._signatures[key] = parse_codesign(r.stderr)
            except subprocess.TimeoutExpired:
                return "unknown", ""
        return self._signatures[key]

    def lookup(self, pid, fallback):
        ppid, path = self._procs.get(pid, (0, fallback))
        parent = self._procs.get(ppid, (0, ""))[1]
        return Process(path, parent, *self.signature(path))
