"""Block filters, enforced by macOS's built-in packet filter (pf).

Changes go through libexec/smartfw-pf, a small root-owned helper that keeps the list of blocks
and restores it after a restart.
"""
import ipaddress
import plistlib
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SUDO = "/usr/bin/sudo"
HELPER_SOURCE = Path(__file__).resolve().parent.parent / "libexec" / "smartfw-pf"
HELPER = Path("/Library/PrivilegedHelperTools/smartfw-pf")
BLOCKS = Path("/Library/Application Support/smartfw/blocks")
SUDOERS = Path("/etc/sudoers.d/smartfw")
DAEMON_LABEL = "local.smartfw.restore"
DAEMON = Path(f"/Library/LaunchDaemons/{DAEMON_LABEL}.plist")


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


def spec(f):
    """The block as arguments for the helper, which validates them again."""
    if f["kind"] == "local_port":
        return ["local_port", f["proto"], str(f["port"])]
    if f["kind"] == "remote_host":
        return ["remote_host", f["addr"]]
    return ["remote_host_port", f["proto"], f["addr"], str(f["port"])]


def _run(cmd, stdin=subprocess.DEVNULL):
    r = subprocess.run(cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise PfError(r.stderr.strip()[-400:] or f"{cmd[0]} failed (exit {r.returncode})")
    return r.stdout


def installed():
    """no | outdated | yes"""
    if not HELPER.exists():
        return "no"
    return "yes" if HELPER.read_bytes() == HELPER_SOURCE.read_bytes() else "outdated"


def _need_helper():
    if not HELPER.exists():
        raise PfError("blocking is not set up yet. Run: smartfw enable-blocking")


def add(f):
    """Block now and after every restart. Needs no password, so the agent can do it."""
    _need_helper()
    _run([SUDO, "-n", str(HELPER), "add", *spec(f)])


def _with_password(*args):
    """Runs without a password if the user allowed that, otherwise asks on the terminal."""
    _need_helper()
    try:
        _run([SUDO, "-n", str(HELPER), *args])
    except PfError as e:
        if "password is required" not in str(e):
            raise
        if not sys.stdin.isatty():
            raise PfError("removing blocks needs your password, so run this in Terminal on your Mac. "
                          "To allow it from Slack: smartfw enable-blocking --allow-slack-unblock") from e
        _run([SUDO, str(HELPER), *args], stdin=None)


def remove(f):
    _with_password("remove", *spec(f))


def clear():
    _with_password("clear")


def live_rules():
    _need_helper()
    return _run([SUDO, "-n", str(HELPER), "list"])


def saved_blocks():
    try:
        return set(BLOCKS.read_text().splitlines())
    except OSError:
        return set()


def enable(user, allow_remove=False):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user):
        raise PfError(f"unsupported user name {user!r}")
    allowed = ["add *", "list"] + (["remove *", "clear"] if allow_remove else [])
    sudoers = ("# Installed by smartfw. What its agent may do to its own firewall blocks.\n"
               f"{user} ALL=(root) NOPASSWD: {', '.join(f'{HELPER} {a}' for a in allowed)}\n")
    daemon = plistlib.dumps({
        # Repeats, because other software can reload pf and drop the rules.
        "Label": DAEMON_LABEL, "ProgramArguments": [str(HELPER), "restore"],
        "RunAtLoad": True, "StartInterval": 120})
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "sudoers").write_text(sudoers)
        (Path(d) / "daemon").write_bytes(daemon)
        _run(["/usr/sbin/visudo", "-c", "-f", f"{d}/sudoers"])
        own = [SUDO, "/usr/bin/install", "-o", "root", "-g", "wheel", "-m"]
        _run([*own, "755", str(HELPER_SOURCE), str(HELPER)], stdin=None)
        _run([*own, "440", f"{d}/sudoers", str(SUDOERS)], stdin=None)
        _run([*own, "644", f"{d}/daemon", str(DAEMON)], stdin=None)
    subprocess.run([SUDO, "/bin/launchctl", "bootout", f"system/{DAEMON_LABEL}"], capture_output=True)
    for attempt in range(10):       # bootout finishes asynchronously
        try:
            _run([SUDO, "/bin/launchctl", "bootstrap", "system", str(DAEMON)])
            return
        except PfError:
            if attempt == 9:
                raise
            time.sleep(0.5)


def disable():
    clear()
    subprocess.run([SUDO, "/bin/launchctl", "bootout", f"system/{DAEMON_LABEL}"], capture_output=True)
    _run([SUDO, "/bin/rm", "-f", str(DAEMON), str(SUDOERS), str(HELPER)], stdin=None)


def _reachable(addr, port):
    try:
        socket.create_connection((addr, port), timeout=4).close()
        return True
    except OSError:
        return False


def prove():
    """Really block a public example site for a few seconds, and check that it takes effect."""
    try:
        addr = socket.getaddrinfo("example.com", 80, socket.AF_INET)[0][4][0]
    except OSError as e:
        raise PfError("cannot check blocking without an internet connection") from e
    f = {"kind": "remote_host_port", "proto": "tcp", "addr": addr, "port": 80}
    if " ".join(spec(f)) in saved_blocks():
        raise PfError("example.com is already blocked, so it cannot be used for the check")
    if not _reachable(addr, 80):
        raise PfError("example.com cannot be reached, so blocking cannot be checked")
    try:
        add(f)
        blocked = not _reachable(addr, 80)
    finally:
        remove(f)
    if not blocked:
        raise PfError("the block was loaded but traffic still got through (a VPN or proxy, or a "
                      "changed /etc/pf.conf, can cause this)")
    if not _reachable(addr, 80):
        raise PfError("example.com is still unreachable after the block was removed")
