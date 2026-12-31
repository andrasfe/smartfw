"""Tells the owner when the Mac itself has a problem, using fixed rules and no AI.

Each problem has a key, such as "disk" or "cpu:/usr/bin/java". It is reported once when it starts, not
again while it lasts, and not again within a day if it comes and goes. `quiet` silences a key for good.
"""
import logging
import re
import time

from . import mac, notify, slackbot

log = logging.getLogger("smartfw")
CHECK_SECONDS = 300
CRASH_SECONDS = 3600
REPEAT_SECONDS = 86400
BUSY = 0.9              # share of one core that counts as stuck
CRASHES_PER_DAY = 3
HEAT = {1: "moderate", 2: "heavy", 3: "critical", 4: "critical"}


def seconds(text):
    """The seconds in ps's [days-][hours:]minutes:seconds."""
    days, _, rest = text.rpartition("-")
    total = 0.0
    for part in rest.replace(",", ".").split(":"):
        total = total * 60 + float(part)
    return total + int(days or 0) * 86400


def cpu_times():
    """{(pid, path): (seconds since start, CPU seconds used)}"""
    out = {}
    for line in mac._read("/bin/ps", "-axo", "pid=,etime=,time=,comm=").splitlines():
        f = line.split(None, 3)
        if len(f) == 4:
            out[int(f[0]), f[3]] = seconds(f[1]), seconds(f[2])
    return out


def pressure():
    return int(mac._read("/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"))


def heat():
    return int(mac._read("/usr/bin/notifyutil", "-g", "com.apple.system.thermalpressurelevel").split()[-1])


def crashing(now):
    """Apps and parts of macOS that crash repeatedly. Leaves out command-line programs, which are
    often the owner's own tests. Also kernel panics."""
    counts, newest = {}, {}
    for d in mac.REPORT_DIRS:
        try:
            files = [(p.stat().st_mtime, p) for p in d.iterdir() if p.suffix in (".ips", ".panic", ".crash")]
        except OSError:
            continue
        for ts, p in files:
            if ts > now - 86400:
                name = re.split(r"[-_]20\d\d-", p.name)[0]
                counts[name] = counts.get(name, 0) + 1
                newest[name] = max(newest.get(name, (0, p)), (ts, p))
    out = []
    for name in sorted(counts, key=counts.get, reverse=True)[:60]:
        panic = name.lower().startswith("panic") or newest[name][1].suffix == ".panic"
        if not panic and counts[name] < CRASHES_PER_DAY:
            continue
        try:
            r = mac._report(newest[name][1])
        except OSError:
            continue
        path = r.get("path") or ""
        if panic or (r["kind"] == "crash" and (".app/" in path or path.startswith(("/System/", "/usr/libexec/")))):
            out.append((name, counts[name], panic, r))
    return out


class Watcher:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.last = {}          # (pid, path) -> CPU seconds at the previous check
        self.last_ts = 0.0
        self.busy_since = {}
        self.strained = {}      # "memory" or "heat" -> since when
        self.next_crash_check = 0.0

    def check(self, now=None):
        now = now or time.time()
        parts = [self.disk, self.memory, self.heat, self.cpu]
        if now >= self.next_crash_check:
            parts.append(self.crashes)
            self.next_crash_check = now + CRASH_SECONDS
        for part in parts:
            try:
                part(now)
            except Exception:       # one failing check must not stop the others
                log.exception("health check failed: %s", part.__name__)

    # ---- the rules

    def disk(self, now):
        d = mac._disk()
        for key, limit, title in (("disk", self.cfg.health_disk_gb, "The disk is getting full"),
                                  ("disk-critical", self.cfg.health_disk_gb / 5, "The disk is almost full")):
            if d["free_gb"] < limit:
                self.problem(now, key, title, f"{d['free_gb']} GB of {d['total_gb']} GB is free. "
                             "Ask me what is taking up the space.")
            elif d["free_gb"] > limit * 1.1:    # a margin, so that it does not flap
                self.over(key)

    def _lasting(self, now, name, bad):
        """Whether it has been bad for two checks in a row, or None right after it turns bad."""
        if not bad:
            self.strained.pop(name, None)
            return False
        return True if now - self.strained.setdefault(name, now) >= CHECK_SECONDS * 0.9 else None

    def memory(self, now):
        state = self._lasting(now, "memory", pressure() >= 2)
        if state:
            top = ", ".join(f"{p['program']} {p['mb'] / 1024:.1f} GB" for p in mac.processes("memory", limit=3)["top"])
            self.problem(now, "memory", "The Mac is short of memory",
                         f"It will feel slow. Using the most: {top}. Quitting one of them helps.")
        elif state is False:
            self.over("memory")

    def heat(self, now):
        level = heat()
        state = self._lasting(now, "heat", level >= 2)
        if state:
            top = ", ".join(p["program"] for p in mac.processes("cpu", limit=3)["top"])
            self.problem(now, "heat", "The Mac is running hot",
                         f"Heat pressure is {HEAT.get(level, 'high')}, so macOS is slowing it down. Busiest: {top}.")
        elif state is False:
            self.over("heat")

    def cpu(self, now):
        times, elapsed = cpu_times(), now - self.last_ts
        need = self.cfg.health_cpu_minutes * 60
        busy, stuck = set(), {}
        for (pid, path), (age, used) in times.items():
            before = self.last.get((pid, path))
            if before is None or not 0 < elapsed < CHECK_SECONDS * 3:   # new, or the Mac was asleep
                self.busy_since.pop((pid, path), None)
                continue
            if (used - before) / elapsed < BUSY:
                self.busy_since.pop((pid, path), None)
                continue
            since = self.busy_since.setdefault((pid, path), now - elapsed)
            busy.add(path)
            # Busy for long enough while watched, or on average for its whole life.
            if now - since >= need or (age >= need and used / age >= BUSY):
                stuck[path] = pid, age
        if 0 < elapsed < CHECK_SECONDS * 3:
            for r in self.store.rows("SELECT key FROM health WHERE state='open' AND key LIKE 'cpu:%'"):
                if r["key"][4:] not in busy:
                    self.over(r["key"])
        self.last, self.last_ts = {k: v[1] for k, v in times.items()}, now
        self.busy_since = {k: v for k, v in self.busy_since.items() if k in times}
        for path, (pid, age) in stuck.items():
            self.problem(now, f"cpu:{path}", f"{path.rsplit('/', 1)[-1]} is keeping a CPU core fully busy",
                         self._describe(path, pid, age))

    def _describe(self, path, pid, age):
        folder = [x[1:] for x in mac._read("/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn").splitlines()
                  if x.startswith("n/") and x != "n/"]
        ran = f"{age / 86400:.0f} days" if age >= 172800 else f"{age / 3600:.0f} hours"
        return (f"It has been at it for at least {self.cfg.health_cpu_minutes:.0f} minutes and may be stuck. "
                f"Program: {path} (process {pid}, started {ran} ago" + (f", working in {folder[0]}" if folder else "")
                + f"). If you don't need it, quit it in Activity Monitor or run: kill {pid}")

    def crashes(self, now):
        found = crashing(now)
        for name, count, panic, r in found:
            if panic:
                self.problem(now, "panic", "The Mac crashed and restarted",
                             f"macOS recorded a kernel panic at {r['time']}. Once can be chance; if it repeats, "
                             "install updates and unplug accessories.")
            else:
                self.problem(now, f"crash:{name}", f"{name} keeps crashing",
                             f"{count} times in 24 hours, last at {r['time']}. Cause: {r.get('cause') or 'unknown'}. "
                             "Updating or reinstalling it often helps.")
        still = {"panic" if panic else f"crash:{name}" for name, _, panic, _ in found}
        for r in self.store.rows("SELECT key FROM health WHERE state='open' AND (key='panic' OR key LIKE 'crash:%')"):
            if r["key"] not in still:
                self.over(r["key"])

    # ---- reporting

    def problem(self, now, key, title, detail):
        row = self.store.one("SELECT * FROM health WHERE key=?", key)
        if row and row["state"] == "quiet":
            return
        if row is None:
            self.store.run("INSERT INTO health(key,state,alerted) VALUES(?,'over',0)", key)
            row = self.store.one("SELECT * FROM health WHERE key=?", key)
        if row["state"] == "over":
            self.store.run("UPDATE health SET state='open', since=? WHERE id=?", now, row["id"])
            log.info("health problem %d: %s", row["id"], title)
        self.store.run("UPDATE health SET title=?, detail=? WHERE id=?", title, detail, row["id"])
        reported = row["state"] == "open" and row["alerted"] >= row["since"]
        if reported or now - row["alerted"] < REPEAT_SECONDS:
            return
        self.store.run("UPDATE health SET alerted=? WHERE id=?", now, row["id"])
        self.store.queue_alert(alert(row["id"], title, detail))

    def over(self, key):
        if self.store.run("UPDATE health SET state='over' WHERE key=? AND state='open'", key).rowcount:
            log.info("health problem over: %s", key)


def alert(number, title, detail):
    payload = notify.notice(f"🩺 {title}\n{detail}")
    payload["blocks"] += [
        {**notify._mrkdwn(f"Stop these: `{notify.command('quiet %d' % number)}`"), "block_id": f"typed-h{number}"},
        {"type": "actions", "block_id": f"buttons-h{number}", "elements": [slackbot.button(
            "Don't tell me again", f"quiet {number}", confirm=f"Never report this again? {title}")]}]
    payload["text"] = notify._escape(payload["text"])
    return payload


def watch(cfg, make_store, stop):
    watcher = Watcher(cfg, make_store())
    while True:
        watcher.check()
        if stop.wait(CHECK_SECONDS):
            return
