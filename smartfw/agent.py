"""The background agent: one thread watches, one thread analyses and alerts."""
import json
import logging
import os
import socket
import threading
import time

from . import llm, notify, pf, slackbot
from .collect import ProcessTable, snapshot
from .detect import Detector, scope
from .store import Store

log = logging.getLogger("smartfw")


def reverse_dns(addresses, timeout=4):
    names = {}

    def look(addr):
        try:
            names[addr] = socket.gethostbyaddr(addr)[0]
        except OSError:
            pass
    threads = [threading.Thread(target=look, args=(a,), daemon=True) for a in addresses]
    for t in threads:
        t.start()
    deadline = time.time() + timeout
    for t in threads:
        t.join(max(0, deadline - time.time()))
    return dict(names)


class Analyst:
    def __init__(self, cfg, store, analyse=llm.analyse, protected=pf.protected_addresses,
                 resolve=reverse_dns, block=pf.add, blocking=pf.installed):
        self.cfg, self.store = cfg, store
        self.analyse, self.protected, self.resolve = analyse, protected, resolve
        self.block, self.blocking = block, blocking
        self.failures = 0
        self.retry_at = 0.0

    def due(self, now):
        row = self.store.one("SELECT count(*) n, min(ts) oldest, max(score) top "
                             "FROM events WHERE status='pending'")
        if not row["n"] or now < self.retry_at:
            return False
        return (row["n"] >= self.cfg.batch_max or row["top"] >= self.cfg.urgent_score
                or now - row["oldest"] >= self.cfg.batch_seconds)

    def run_batch(self):
        rows = self.store.rows("SELECT * FROM events WHERE status='pending' "
                               "ORDER BY score DESC, id LIMIT ?", self.cfg.batch_max)
        events = [{"event_id": r["id"], **json.loads(r["data"])} for r in rows]
        names = self.resolve({e["remote_addr"] for e in events if scope(e["remote_addr"]) != "ignore"})
        for e in events:
            e["hostname"] = names.get(e["remote_addr"], "")
        scores = {r["id"]: r["score"] for r in rows}
        try:
            result = self.analyse(self.cfg, events)
        except (llm.LLMUnavailable, llm.LLMBadOutput) as e:
            self._failed(events, rows, scores, e)
            return
        if self.failures >= 3:
            self.store.queue_alert(notify.notice("smartfw: AI analysis is working again."))
        self.failures, self.retry_at = 0, 0.0
        self._record(events, scores, result)

    def _failed(self, events, rows, scores, error):
        self.failures += 1
        self.retry_at = time.time() + min(600, 30 * 2 ** (self.failures - 1))
        log.warning("analysis failed (%d in a row): %s", self.failures, error)
        if self.failures == 3:
            self.store.queue_alert(notify.notice(
                f"smartfw: AI analysis has failed 3 times and will keep retrying. "
                f"Urgent events are still sent, without AI review. Last error: {str(error)[:300]}"))
        # Do not let an AI outage hide the strongest signals.
        urgent = [e for e in events if scores[e["event_id"]] >= self.cfg.urgent_score]
        bad_output = isinstance(error, llm.LLMBadOutput)
        for r in rows:
            if r["score"] >= self.cfg.urgent_score or (bad_output and r["attempts"] >= 2):
                self._finish(r["id"], "unassessed", None, "AI analysis failed")
            elif bad_output:
                self.store.run("UPDATE events SET attempts=attempts+1 WHERE id=?", r["id"])
        if urgent:
            self.store.queue_alert(notify.alert(
                "Unusual network activity (not AI-reviewed)", "AI analysis was not available.",
                [(e, "unassessed", None, "Signals: " + "; ".join(e["signals"]), []) for e in urgent]))

    def _finish(self, event_id, verdict, confidence, reason):
        self.store.run("UPDATE events SET status='done', verdict=?, confidence=?, reason=? WHERE id=?",
                       verdict, confidence, reason, event_id)

    def _record(self, events, scores, result):
        protected = self.protected() if result["filters"] else set()
        items = []
        for e in events:
            eid = e["event_id"]
            a = result["assessments"].get(eid)
            if a is None:
                a = {"verdict": "unassessed", "confidence": None,
                     "reason": "The AI skipped this event. Signals: " + "; ".join(e["signals"])}
            self._finish(eid, a["verdict"], a["confidence"], a["reason"])
            log.info("event %d: %s (%s) %s", eid, a["verdict"], a["confidence"], a["reason"])
            if a["verdict"] == "benign" or \
                    (a["verdict"] == "unassessed" and scores[eid] < self.cfg.urgent_score):
                continue
            filters = []
            if a["verdict"] != "unassessed":
                for f in result["filters"]:
                    if f["event_id"] == eid and \
                            (made := self._propose(e, f, protected, a, scores[eid])):
                        filters.append(made)
            items.append((e, a["verdict"], a["confidence"], a["reason"], filters))
        if items:
            worst = "Malicious" if any(i[1] == "malicious" for i in items) else "Suspicious"
            self.store.queue_alert(notify.alert(f"{worst} network activity", result["summary"], items))

    def _propose(self, event, request, protected, assessment, score):
        f = pf.make_filter(event, request["block"], protected, self.cfg.never_block)
        if f is None:
            log.info("filter %s for event %d not allowed", request["block"], event["event_id"])
            return None
        same = self.store.one(
            "SELECT id, status FROM filters WHERE kind=? AND proto=? AND addr=? AND port=? "
            "AND status IN ('proposed','active')", f["kind"], f["proto"], f["addr"], f["port"])
        if same:
            f.update(id=same["id"], state="active" if same["status"] == "active" else "proposed")
        else:
            f.update(state="proposed", id=self.store.run(
                "INSERT INTO filters(ts,event_id,kind,proto,addr,port,reason) VALUES(?,?,?,?,?,?,?)",
                time.time(), event["event_id"], f["kind"], f["proto"], f["addr"], f["port"],
                request["reason"]).lastrowid)
        if f["state"] == "proposed" and self._may_auto_block(assessment, score):
            self._auto_block(f)
        return f

    def _may_auto_block(self, assessment, score):
        """The AI alone is not enough: by default the fixed rules must agree it is urgent."""
        if self.cfg.auto_block == "off" or self.blocking() == "no":
            return False
        if self.cfg.auto_block == "malicious" and not (
                assessment["verdict"] == "malicious" and assessment["confidence"] == "high"
                and score >= self.cfg.urgent_score):
            return False
        recent = self.store.one("SELECT count(*) n FROM filters WHERE auto=1 AND ts>?",
                                time.time() - 3600)["n"]
        return recent < self.cfg.auto_block_max_hour

    def _auto_block(self, f):
        try:
            self.block(f)
        except pf.PfError as e:
            log.error("automatic block %d failed: %s", f["id"], e)
            f["error"] = str(e)
            return
        self.store.run("UPDATE filters SET status='active', auto=1, ts=? WHERE id=?",
                       time.time(), f["id"])
        f["state"] = "blocked"
        log.info("blocked %s (filter %d)", pf.describe(f), f["id"])


def _analysis_loop(cfg, stop):
    store = Store()
    analyst = Analyst(cfg, store)
    next_delivery = 0.0
    while not stop.wait(1):
        try:
            if analyst.due(time.time()):
                analyst.run_batch()
                next_delivery = 0.0
            if time.time() >= next_delivery:
                notify.deliver(store)
                next_delivery = time.time() + 30
        except Exception:
            log.exception("analysis loop error")
            stop.wait(30)


def run(cfg):
    store = Store()
    detector = Detector(cfg, store, ProcessTable(), own_pid=os.getpid())
    stop = threading.Event()
    worker = threading.Thread(target=_analysis_loop, args=(cfg, stop), daemon=True)
    worker.start()
    threading.Thread(target=slackbot.listen, args=(Store, stop), daemon=True).start()
    left = (detector.learning_until - time.time()) / 60
    log.info("watching%s", f"; learning what is normal for {left:.0f} more min" if left > 0 else "")
    errors = 0
    try:
        while True:
            started = time.time()
            try:
                detector.observe(snapshot())
                store.set("heartbeat", time.time())
                errors = 0
            except Exception:
                errors += 1
                log.exception("monitoring error")
                if errors == 10:
                    store.queue_alert(notify.notice(
                        "smartfw: network monitoring keeps failing, so activity is NOT being watched. "
                        "See ~/Library/Logs/smartfw.log"))
            time.sleep(max(0.2, cfg.poll_seconds - (time.time() - started)))
    except KeyboardInterrupt:
        stop.set()
        log.info("stopped")
