"""Block filters, enforced by macOS's built-in packet filter (pf).

Rules go in the anchor com.apple/smartfw. The stock /etc/pf.conf already evaluates
com.apple/*, so no system file has to be edited.
"""
import ipaddress
import re
import subprocess
import tempfile

ANCHOR = "com.apple/smartfw"
PFCTL = "/sbin/pfctl"


class PfError(Exception):
    pass


def protected_addresses():
    """The gateway, DNS servers and own addresses: blocking these would cut you off."""
    def out(*cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    text = "\n".join(re.findall(r"gateway: (\S+)", out("/sbin/route", "-n", "get", "default")))
    text += "\n" + "\n".join(re.findall(r"nameserver\[\d+\] : (\S+)", out("/usr/sbin/scutil", "--dns")))
    text += "\n" + "\n".join(re.findall(r"\binet6? (\S+)", out("/sbin/ifconfig")))
    found = set()
    for item in text.split():
        try:
            found.add(str(ipaddress.ip_address(item.split("%")[0])))
        except ValueError:
            pass
    return found


def make_filter(event, block, protected=(), never_block=()):
    """Turn a requested scope into a concrete filter, or None if it is not allowed."""
    if block == "local_port":
        if event["kind"] not in ("listener", "inbound") or not event["local_port"]:
            return None
        return {"kind": block, "proto": event["proto"], "addr": "", "port": event["local_port"]}
    if event["kind"] == "sweep" or event["remote_addr"] == "*":
        return None     # one address out of many: blocking it would achieve nothing
    ip = ipaddress.ip_address(event["remote_addr"])
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified \
            or str(ip) in protected \
            or any(ip in ipaddress.ip_network(n, strict=False) for n in never_block):
        return None
    if block == "remote_host" or event["kind"] in ("inbound", "portscan"):
        return {"kind": "remote_host", "proto": "", "addr": str(ip), "port": 0}
    return {"kind": block, "proto": event["proto"], "addr": str(ip), "port": event["remote_port"]}


def describe(f):
    if f["kind"] == "local_port":
        return f"incoming {f['proto']} connections to local port {f['port']}"
    if f["kind"] == "remote_host":
        return f"all traffic with {f['addr']}"
    return f"{f['proto']} traffic to {f['addr']} port {f['port']}"


def render(filters):
    lines = []
    for f in filters:
        if f["proto"] not in ("tcp", "udp", ""):
            raise PfError(f"bad protocol {f['proto']!r}")
        port = int(f["port"])
        if f["kind"] == "local_port":
            lines.append(f"block drop in quick proto {f['proto']} from any to any port {port}")
            continue
        addr = ipaddress.ip_address(f["addr"])      # raises on anything but a plain address
        if f["kind"] == "remote_host":
            lines += [f"block drop quick from any to {addr}", f"block drop quick from {addr} to any"]
        else:
            lines.append(f"block drop out quick proto {f['proto']} from any to {addr} port {port}")
    return "".join(line + "\n" for line in lines)


def _run(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise PfError(f"{' '.join(cmd)}: {r.stderr.strip()[-400:]}")
    return r.stdout + r.stderr


def check(rules):
    with tempfile.NamedTemporaryFile("w", suffix=".pf") as t:
        t.write(rules)
        t.flush()
        _run([PFCTL, "-n", "-f", t.name])


def apply(filters):
    """Replace the anchor's rules with exactly these filters. Prompts for sudo."""
    filters = list(filters)
    rules = render(filters)
    check(rules)
    with tempfile.NamedTemporaryFile("w", suffix=".pf") as t:
        t.write(rules)
        t.flush()
        _run(["/usr/bin/sudo", PFCTL, "-a", ANCHOR, "-f", t.name])
    if filters:
        if "Status: Enabled" not in _run(["/usr/bin/sudo", PFCTL, "-s", "info"]):
            _run(["/usr/bin/sudo", PFCTL, "-E"])
        for addr in {f["addr"] for f in filters if f["addr"]}:
            # Drop state for connections that are already open to a blocked address.
            everything = "::/0" if ":" in addr else "0.0.0.0/0"
            _run(["/usr/bin/sudo", PFCTL, "-k", everything, "-k", addr])


def live_rules():
    return _run(["/usr/bin/sudo", PFCTL, "-a", ANCHOR, "-s", "rules"])
