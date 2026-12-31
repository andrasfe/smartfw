"""Read-only facts about this Mac for the chatbot: health, programs, crashes, and a short list of
harmless commands for everything else.

The model writes the commands, and text it has read may come from an attacker, so three things keep
them harmless: only the commands and arguments in COMMANDS are accepted, there is no shell, and they
run in a sandbox that cannot write files, use the internet or signal other programs. The few that
macOS refuses to run in a sandbox (UNSANDBOXED) only accept arguments that read. Nothing here returns
the contents of the owner's files, or program arguments, which can contain passwords.
"""
import json
import logging
import os
import re
import shlex
import subprocess
import threading
import time
from collections import Counter, deque
from pathlib import Path

log = logging.getLogger("smartfw")
TIMEOUT = 45
MAX_LINE = 400
HEAD, TAIL = 2800, 2600         # characters kept from the start and end of long output
SANDBOX = ('(version 1)(allow default)(deny file-write*)(allow file-write* (literal "/dev/null"))'
           '(deny network-outbound (remote ip))(deny network-bind (local ip))(deny signal)')
UNSANDBOXED = {"ps", "log", "launchctl"}
REPORT_DIRS = (Path("~/Library/Logs/DiagnosticReports").expanduser(), Path("/Library/Logs/DiagnosticReports"))

_PATH = r"[/~][^\n]*"
_DISK = r"/[^\n]*|disk\d+(s\d+)*"
# name: (program, what each argument must look like; the last pattern covers all further arguments)
COMMANDS = {
    "codesign": ("/usr/bin/codesign", [r"-dv{1,4}|--verify", _PATH]),
    "csrutil": ("/usr/bin/csrutil", ["status"]),
    "date": ("/bin/date", []),
    "defaults": ("/usr/bin/defaults", [
        "read", r"(/Library/Preferences/)?com\.apple\.[\w.-]+|NSGlobalDomain|-g", r"\w[\w. -]*"]),
    "df": ("/bin/df", [r"-[Hhikl]+|" + _PATH]),
    "diskutil": ("/usr/sbin/diskutil", [
        "list|info|apfs", r"list|listSnapshots|-all|internal|external|physical|virtual|" + _DISK]),
    "du": ("/usr/bin/du", [r"-[hxsckm]*(d\d)?|\d|" + _PATH]),
    "fdesetup": ("/usr/bin/fdesetup", ["status"]),
    "file": ("/usr/bin/file", [_PATH]),
    "id": ("/usr/bin/id", []),
    "ifconfig": ("/sbin/ifconfig", [r"-[al]|[a-z]+\d+"]),
    "ioreg": ("/usr/sbin/ioreg", [r"-[a-z]+|\w+"]),
    "kmutil": ("/usr/bin/kmutil", ["showloaded"]),
    "last": ("/usr/bin/last", [r"-\d+|\w+"]),
    "launchctl": ("/bin/launchctl", ["list", r"[A-Za-z][\w.-]+"]),
    "log": ("/usr/bin/log", ["show", "--last", r"\d{1,3}m|\d{1,2}h|[1-7]d",
                             r"--style|compact|--info|--predicate|[^-/~][^\n]*"]),
    "lpstat": ("/usr/bin/lpstat", [r"-[aprt]"]),
    "ls": ("/bin/ls", [r"-[1AaRSTdhlrt]+|" + _PATH]),
    "lsof": ("/usr/sbin/lsof", [r"-[nPa]+|-i(TCP|UDP)?(:\d+)?|-sTCP:LISTEN|-[pc]|[\w.,]+|" + _PATH]),
    "mdfind": ("/usr/bin/mdfind", [r"-onlyin|-name|-count|[^-][^\n]*"]),
    "mdls": ("/usr/bin/mdls", [r"-name|kMD\w+|" + _PATH]),
    "memory_pressure": ("/usr/bin/memory_pressure", ["-Q"]),
    "netstat": ("/usr/sbin/netstat", [r"-[abgilmnrsv]+|-[fpI]|inet6?|tcp|udp|[a-z]+\d+"]),
    "networksetup": ("/usr/sbin/networksetup", [r"-(get|list)\w+", r"\w[\w .()/-]*"]),
    "pkgutil": ("/usr/sbin/pkgutil", [r"--pkgs|--pkg-info", r"\w[\w.-]*"]),
    "pmset": ("/usr/bin/pmset", ["-g", "assertions|batt|cap|custom|live|log|ps|sched|stats|systemstate|therm"]),
    "profiles": ("/usr/bin/profiles", ["status", "-type", "enrollment"]),
    "scutil": ("/usr/sbin/scutil", [r"--dns|--proxy|--nwi|--get", "ComputerName|LocalHostName|HostName"]),
    "socketfilterfw": ("/usr/libexec/ApplicationFirewall/socketfilterfw", [r"--get\w+|--listapps"]),
    "softwareupdate": ("/usr/sbin/softwareupdate", ["--history"]),
    "spctl": ("/usr/sbin/spctl", ["--status"]),
    "stat": ("/usr/bin/stat", ["-x", _PATH]),
    "sw_vers": ("/usr/bin/sw_vers", []),
    "sysctl": ("/usr/sbin/sysctl", [r"-n|[a-z][\w.]*"]),
    "system_profiler": ("/usr/sbin/system_profiler", [r"SP\w+DataType|-listDataTypes|-detailLevel|mini|basic"]),
    "tmutil": ("/usr/bin/tmutil", ["status|destinationinfo|listbackups|latestbackup|listlocalsnapshots", "/"]),
    "uname": ("/usr/bin/uname", [r"-[amnprsv]+"]),
    "uptime": ("/usr/bin/uptime", []),
    "vm_stat": ("/usr/bin/vm_stat", []),
    "who": ("/usr/bin/who", []),
}
NEEDS = {"defaults": 2, "log": 3, "launchctl": 1, "memory_pressure": 1, "ls": 1, "du": 1, "system_profiler": 1,
         "sysctl": 1, "networksetup": 1}    # fewer arguments would wait, change something or list everything


def check(command):
    """The argument list for a command the model asked for. Raises ValueError unless it is allowed."""
    words = shlex.split(str(command))
    name = words[0].rsplit("/", 1)[-1] if words else ""
    if name not in COMMANDS:
        raise ValueError(f"{name!r} is not available. Available: {', '.join(COMMANDS)}")
    program, patterns = COMMANDS[name]
    args = words[1:]
    for n, arg in enumerate(args):
        if not patterns or not re.fullmatch(patterns[min(n, len(patterns) - 1)], arg):
            raise ValueError(f"argument {arg!r} is not allowed for {name} (no pipes, wildcards or changes)")
    if len(args) < NEEDS.get(name, 0):
        raise ValueError(f"{name} needs more arguments")
    return name, [program, *(os.path.expanduser(a) if a.startswith("~") else a for a in args)]


def _env():
    home = os.path.expanduser("~")
    return {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"}


def _size(line):
    """The size at the start of a line from du, in whatever unit it used."""
    m = re.match(r"\s*([\d.]+)([BKMGTP]?)\t", line)
    return float(m[1]) * 1024 ** "BKMGTP".index(m[2] or "B") if m else -1


def run(command, contains="", timeout=TIMEOUT):
    """Runs one allowed command. Long output keeps its start and end; `contains` filters lines first.
    Folder sizes come biggest first."""
    name, argv = check(command)
    log.info("mac command: %s", shlex.join([name, *argv[1:]]))
    if name not in UNSANDBOXED:
        argv = ["/usr/bin/sandbox-exec", "-p", SANDBOX, *argv]
    wanted = [w.strip().lower() for w in str(contains).split("|") if w.strip()]
    head, tail, size, total, matched = [], deque(), [0, 0], 0, 0
    late = threading.Event()
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors="replace", env=_env(), cwd="/")
    timer = threading.Timer(timeout, lambda: (late.set(), p.kill()))
    timer.start()
    try:
        # Read as it comes: a system log can be far too big to hold.
        for line in sorted(p.stdout, key=_size, reverse=True) if name == "du" else p.stdout:
            total += 1
            if wanted and not any(w in line.lower() for w in wanted):
                continue
            matched += 1
            line = line.rstrip()[:MAX_LINE]
            if not tail and size[0] + len(line) < HEAD:
                head.append(line)
                size[0] += len(line) + 1
                continue
            tail.append(line)
            size[1] += len(line) + 1
            while size[1] > TAIL:
                size[1] -= len(tail.popleft()) + 1
        code = p.wait()
    finally:
        timer.cancel()
        p.kill()
        p.stdout.close()
        p.wait()
    skipped = matched - len(head) - len(tail)
    out = head + ([f"... [{skipped} lines left out; use contains to filter]"] if skipped else []) + list(tail)
    if late.is_set():
        out.append(f"[stopped after {timeout} seconds, so this is incomplete]")
    elif code:
        out.append(f"[exit code {code}]")
    if wanted:
        out.append(f"[{matched} of {total} lines match]")
    return "\n".join(out) or "[no output]"


def _read(*argv):
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=20, env=_env())
    return r.stdout.strip()


# ---- programs

def _app(path):
    """/Applications/X.app/Contents/... belongs to X, so that helpers count towards their app."""
    m = re.search(r"/([^/]+)\.app/", path + "/")
    return m[1] if m else path.rsplit("/", 1)[-1]


def parse_ps(text):
    out = []
    for line in text.splitlines():
        f = line.split(None, 6)
        if len(f) == 7:
            out.append({"pid": int(f[0]), "parent": int(f[1]), "cpu": float(f[2].replace(",", ".")),
                        "mb": int(f[3]) // 1024, "running_for": f[4], "user": f[5], "path": f[6]})
    return out


def processes(sort="cpu", name="", limit=10):
    if sort not in ("cpu", "memory"):
        raise ValueError("sort must be cpu or memory")
    key = "cpu" if sort == "cpu" else "mb"
    limit = max(1, min(int(limit), 25))
    # comm, not args: arguments can contain passwords.
    procs = parse_ps(_read("/bin/ps", "-axo", "pid=,ppid=,pcpu=,rss=,etime=,user=,comm="))
    note = "cpu is percent of one core; memory counts shared parts more than once"
    if name:
        found = [p for p in procs if str(name).lower() in p["path"].lower() or str(name) == str(p["pid"])]
        found.sort(key=lambda p: -p[key])
        return {"matching": len(found), "total_cpu": round(sum(p["cpu"] for p in found), 1),
                "total_mb": sum(p["mb"] for p in found), "note": note,
                "processes": [{**p, "path": p["path"][-120:]} for p in found[:limit]]}
    apps = {}
    for p in procs:
        a = apps.setdefault(_app(p["path"]), {"processes": 0, "cpu": 0.0, "mb": 0})
        a["processes"] += 1
        a["cpu"] += p["cpu"]
        a["mb"] += p["mb"]
    ranked = sorted(apps.items(), key=lambda kv: -kv[1][key])[:limit]
    return {"running_processes": len(procs), "note": note,
            "top": [{"program": n, **a, "cpu": round(a["cpu"], 1)} for n, a in ranked]}


# ---- crashes

KINDS = {"309": "crash", "109": "crash", "210": "kernel panic", "298": "low memory", "202": "too much CPU",
         "385": "low memory", "228": "hang", "288": "hang"}


def _report(path):
    with path.open(errors="replace") as f:
        first = f.readline(5000)
        try:
            head = json.loads(first)
        except ValueError:
            head = {}
        kind = KINDS.get(str(head.get("bug_type")), "report")
        out = {"program": str(head.get("app_name") or head.get("name") or path.name.split("-20")[0].split("_20")[0])[:80],
               "kind": "kernel panic" if path.suffix == ".panic" else kind,
               "time": time.strftime("%Y-%m-%d %H:%M", time.localtime(path.stat().st_mtime))}
        if kind == "crash":
            try:
                body = json.loads(f.read(20_000_000))
                exc, end = body.get("exception") or {}, body.get("termination") or {}
                libs = [i.get("path") or "" for i in body.get("usedImages") or []]
                out.update(path=body.get("procPath"), started_by=body.get("parentProc"),
                           on_behalf_of=body.get("responsibleProc"),
                           # Often says what an unknown program is.
                           libraries=[x.rsplit("/", 1)[-1] for x in libs if x and x != body.get("procPath")
                                      and not x.startswith(("/usr/lib/", "/System/"))][:8],
                           cause=" / ".join(str(x) for x in (
                               exc.get("type"), exc.get("signal"), end.get("indicator")) if x)[:200])
            except (ValueError, AttributeError):
                pass
    return out


def crashes(name="", days=7, details=6):
    since = time.time() - max(1, int(days)) * 86400
    files, unreadable = [], []
    for d in REPORT_DIRS:
        try:
            files += [(p.stat().st_mtime, p) for p in d.iterdir()
                      if p.suffix in (".ips", ".panic", ".diag", ".spin", ".hang", ".crash")]
        except OSError:
            unreadable.append(str(d))
    counts, latest = Counter(), []
    for ts, p in sorted(files, reverse=True):
        if ts < since:
            break
        label = re.split(r"[-_]20\d\d-", p.name)[0]
        if str(name).lower() not in label.lower():
            continue
        counts[label] += 1
        if len(latest) < details and counts[label] <= (details if name else 1):
            try:
                latest.append(_report(p))
            except OSError:
                unreadable.append(p.name)
    return {"days": int(days), "reports": sum(counts.values()), "by_program": dict(counts.most_common(15)),
            "latest": latest, **({"could_not_read": unreadable[:5]} if unreadable else {})}


# ---- overview

def _updates():
    import plistlib
    d = plistlib.loads(Path("/Library/Preferences/com.apple.SoftwareUpdate.plist").read_bytes())
    return {"waiting": [f"{u.get('Display Name')} {u.get('Display Version', '')}".strip()
                        for u in d.get("RecommendedUpdates", [])][:8],
            "last_checked": str(d.get("LastSuccessfulDate", "unknown"))}


def _disk():
    # The Data volume, because "/" is the small read-only system volume.
    s = os.statvfs("/System/Volumes/Data")
    total, free = s.f_blocks * s.f_frsize, s.f_bavail * s.f_frsize
    return {"total_gb": round(total / 1e9), "free_gb": round(free / 1e9), "free_percent": round(100 * free / total)}


def _boot():
    boot = int(re.search(r"sec = (\d+)", _read("/usr/sbin/sysctl", "-n", "kern.boottime"))[1])
    return {"since": time.strftime("%Y-%m-%d %H:%M", time.localtime(boot)),
            "days": round((time.time() - boot) / 86400, 1)}


def _memory():
    free = re.search(r"free percentage: (\d+)%", _read("/usr/bin/memory_pressure", "-Q"))
    return {"total_gb": round(int(_read("/usr/sbin/sysctl", "-n", "hw.memsize")) / 2**30),
            "free_percent": int(free[1]) if free else "unknown",
            "swap": _read("/usr/sbin/sysctl", "-n", "vm.swapusage")}


def _crash_counts():
    c = crashes(details=0)
    return {"reports": c["reports"], "by_program": c["by_program"]}


def health():
    def machine():
        return {"model": _read("/usr/sbin/sysctl", "-n", "hw.model"),
                "chip": _read("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"), "cores": os.cpu_count(),
                "macos": _read("/usr/bin/sw_vers", "-productVersion")}
    parts = {
        "machine": machine,
        "running": _boot,
        "load_average_1_5_15_min": lambda: [round(x, 1) for x in os.getloadavg()],
        "memory": _memory,
        "disk": _disk,
        "power": lambda: _read("/usr/bin/pmset", "-g", "batt"),
        "heat": lambda: _read("/usr/bin/pmset", "-g", "therm"),
        "busiest": lambda: processes("cpu", limit=5)["top"],
        "most_memory": lambda: processes("memory", limit=5)["top"],
        "crash_reports_7_days": _crash_counts,
        "updates": _updates,
        "backup": lambda: _read("/usr/bin/tmutil", "destinationinfo")[:300],
        "security": lambda: [_read(*c) for c in (
            ("/usr/bin/fdesetup", "status"), ("/usr/bin/csrutil", "status"),
            ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"))]
        + ["Gatekeeper " + _read("/usr/sbin/spctl", "--status")],
    }
    out = {}
    for name, part in parts.items():
        try:
            out[name] = part()
        except Exception as e:      # one missing fact must not cost the others
            out[name] = f"unavailable ({type(e).__name__})"
    return out
