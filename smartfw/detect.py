"""Cheap deterministic scoring that decides which activity is worth showing to the AI."""
import ipaddress
import logging
import re
import time
from collections import defaultdict, deque

log = logging.getLogger("smartfw")

COMMON_PORTS = {22, 53, 80, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5223, 5228, 8080, 8443}
# Telnet, IRC, Tor, and defaults of common remote shells and crypto miners
RISKY_PORTS = {23, 1337, 3333, 4444, 5555, 6666, 6667, 7777, 9001, 9050, 14444, 31337}
RISKY_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/",
              "/private/var/folders/", "/Users/Shared/")
SHELL_TOOLS = {"bash", "sh", "zsh", "nc", "ncat", "socat", "osascript", "telnet"}
SCRIPT_TOOLS = {"curl", "wget", "perl", "ruby", "php"}
WINDOW = 60


def app_key(path):
    """Identity that survives updates: version numbers and UUIDs are collapsed."""
    path = re.sub(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", "*", path)
    return re.sub(r"\d+(\.\d+)+", "*", path)


def scope(addr):
    """public | private | ignore"""
    if addr == "*":
        return "ignore"
    ip = ipaddress.ip_address(addr)
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified \
            or addr == "255.255.255.255":
        return "ignore"
    return "public" if ip.is_global else "private"


def program_risk(proc):
    out = []
    if proc.path.startswith(RISKY_DIRS) or "/Downloads/" in proc.path:
        out.append((3, "program runs from a temporary or download folder"))
    elif "/." in proc.path and "/.local/" not in proc.path:
        out.append((1, "program runs from a hidden folder"))
    if proc.signature == "unsigned":
        out.append((2, "program is not code-signed"))
    elif proc.signature == "adhoc":
        out.append((1, "program has only an ad-hoc signature"))
    tool = proc.path.rsplit("/", 1)[-1]
    if tool in SHELL_TOOLS:
        out.append((2, f"{tool} rarely makes direct connections"))
    elif tool in SCRIPT_TOOLS:
        out.append((1, f"{tool} is a scripting or transfer tool"))
    return out


class Detector:
    def __init__(self, cfg, store, processes, own_pid=0):
        self.cfg, self.store, self.processes, self.own_pid = cfg, store, processes, own_pid
        self.known_flows = set()
        self.uploads_reported = set()
        self.recent = defaultdict(deque)        # app -> (ts, addr, port)
        self.app_events = defaultdict(deque)    # app -> ts of raised events
        if store.get("learning_started") is None:
            store.set("learning_started", time.time())
        self.learning_until = float(store.get("learning_started")) + cfg.learning_minutes * 60

    def observe(self, flows, now=None):
        """Process one snapshot and return the ids of newly recorded events."""
        now = now or time.time()
        flows = [f for f in flows if f.pid != self.own_pid]
        fresh = [f for f in flows if f.key not in self.known_flows]
        self.known_flows = {f.key for f in flows}
        self.uploads_reported &= self.known_flows
        listeners = {(f.pid, f.lport) for f in flows if f.state == "Listen"}
        if fresh:
            self.processes.refresh()
        ids = []
        self.store.run("BEGIN")
        try:
            for f in fresh:
                if f.state == "Listen":
                    ids.append(self._listener(f, now))
                elif scope(f.raddr) != "ignore":
                    if f.proto == "tcp" and (f.pid, f.lport) in listeners:
                        ids.append(self._inbound(f, now))
                    else:
                        ids.append(self._outbound(f, now))
            for f in flows:
                ids.append(self._upload(f, now))
        finally:
            self.store.run("COMMIT")
        return [i for i in ids if i]

    def _listener(self, f, now):
        if f.laddr != "*" and scope(f.laddr) == "ignore":
            return None     # loopback only: not reachable from the network
        proc = self.processes.lookup(f.pid, f.name)
        port = "ephemeral" if f.lport >= 49152 else f.lport
        new = self.store.mark_seen("listener", f"{app_key(proc.path)}|{port}")
        if not new or now < self.learning_until:
            return None
        base = 1 if proc.signature == "apple" else 3
        return self._raise(f, proc, "listener", now, [
            (base, f"started accepting network connections on port {f.lport}"),
            *program_risk(proc)])

    def _inbound(self, f, now):
        if scope(f.raddr) != "public":
            return None
        proc = self.processes.lookup(f.pid, f.name)
        return self._raise(f, proc, "inbound", now, [
            (4, f"a public internet address connected in to local port {f.lport}"),
            *program_risk(proc)])

    def _outbound(self, f, now):
        proc = self.processes.lookup(f.pid, f.name)
        app = app_key(proc.path)
        public = scope(f.raddr) == "public"
        reasons = []
        kind = "outbound"
        if public:
            learning = now < self.learning_until
            new_app = self.store.mark_seen("app", app)
            new_port = self.store.mark_seen("app_port", f"{app}|{f.proto}|{f.rport}")
            if new_app and not learning:
                reasons.append((2, "first time this program has contacted the internet"))
            if f.rport in RISKY_PORTS:
                reasons.append((4, f"port {f.rport} is often used by remote shells, Tor, IRC or miners"))
            elif f.rport not in COMMON_PORTS:
                reasons.append((1, f"uncommon destination port {f.rport}"))
                if new_port and not learning:
                    reasons.append((1, "first time this program has used this port"))
            reasons += program_risk(proc)
        if sweep := self._sweep(app, f, public, now):
            kind, reason = sweep
            reasons.append(reason)
        return self._raise(f, proc, kind, now, reasons)

    def _sweep(self, app, f, public, now):
        recent = self.recent[app]
        while recent and recent[0][0] < now - WINDOW:
            recent.popleft()
        if public and f.rport in (80, 443):
            return None     # browsers legitimately contact many web hosts at once
        recent.append((now, f.raddr, f.rport))
        ports = {p for _, a, p in recent if a == f.raddr}
        if len(ports) >= self.cfg.scan_ports:
            return "portscan", (5, f"tried {len(ports)} different ports on {f.raddr} within a minute")
        hosts = {a for _, a, p in recent if p == f.rport}
        if len(hosts) >= self.cfg.sweep_hosts:
            return "sweep", (5, f"contacted {len(hosts)} hosts on port {f.rport} within a minute")
        return None

    def _upload(self, f, now):
        if f.bytes_out < self.cfg.upload_mb * 1_000_000 or f.bytes_out < 5 * f.bytes_in \
                or f.key in self.uploads_reported or scope(f.raddr) != "public":
            return None
        self.uploads_reported.add(f.key)
        proc = self.processes.lookup(f.pid, f.name)
        return self._raise(f, proc, "upload", now, [
            (3, f"sent {f.bytes_out // 1_000_000} MB while receiving {f.bytes_in // 1_000_000} MB"),
            *program_risk(proc)])

    def _raise(self, f, proc, kind, now, reasons):
        score = sum(s for s, _ in reasons)
        if score < self.cfg.report_score:
            return None
        app = app_key(proc.path)
        if self.store.is_muted(app, f.raddr, f.rport or f.lport):
            return None
        # Sweeps and uploads repeat per app; everything else is per destination.
        target = "" if kind in ("sweep", "upload") else f.raddr
        port = f.lport if kind in ("listener", "inbound") else f.rport
        dedupe = f"{app}|{kind}|{target}|{port}"
        if self.store.one("SELECT 1 FROM events WHERE dedupe=? AND ts>?", dedupe, now - 86400):
            return None
        raised = self.app_events[app]
        while raised and raised[0] < now - 3600:
            raised.popleft()
        if len(raised) >= self.cfg.max_events_per_app_hour:
            log.warning("event limit reached for %s; not recording %s to %s:%s",
                        app, kind, f.raddr, f.rport)
            return None
        raised.append(now)
        data = {
            "kind": kind, "program": proc.path, "pid": f.pid, "parent": proc.parent,
            "signature": proc.signature, "signer": proc.signer, "proto": f.proto,
            "remote_addr": f.raddr, "remote_port": f.rport, "local_port": f.lport,
            "bytes_in": f.bytes_in, "bytes_out": f.bytes_out,
            "signals": [r for _, r in reasons]}
        log.info("event score=%d %s %s -> %s:%s", score, kind, proc.path, f.raddr, f.rport)
        return self.store.add_event(now, dedupe, app, score, data)
