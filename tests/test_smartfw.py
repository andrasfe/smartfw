import json
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from smartfw import agent, cli, config, investigate, llm, notify, pf
from smartfw.collect import Flow, Process, parse_codesign, parse_nettop
from smartfw.detect import Detector, app_key, scope
from smartfw.store import Store

TAIL = "," * 14
HEADER = "time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,rtt_avg,rcvsize,tx_win,tc_class,tc_mgt,cc_algo,P,C,R,W,arch,\n"
PUBLIC = "93.184.215.14"


def row(name, iface="", state="", i="", o=""):
    return f"20:53:11.7,{name},{iface},{state},{i},{o}{TAIL},\n"


def flow(pid=10, raddr=PUBLIC, rport=443, lport=50000, state="Established", i=0, o=0, laddr="192.168.1.5"):
    return Flow(pid, "x", "tcp", laddr, lport, raddr, rport, state, i, o)


class FakeProcesses:
    def __init__(self, **kw):
        self.proc = Process(**{"path": "/Applications/A.app/A", "parent": "/sbin/launchd",
                               "signature": "developer", "signer": "Dev", **kw})

    def refresh(self):
        pass

    def lookup(self, pid, fallback):
        return self.proc


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.store = Store(Path(d.name) / "t.db")
        self.addCleanup(self.store.db.close)
        self.cfg = config.Config(learning_minutes=0)

    def detector(self, **kw):
        return Detector(self.cfg, self.store, FakeProcesses(**kw))

    def event(self, **kw):
        return {"kind": "outbound", "program": "/tmp/x", "pid": 1, "parent": "/bin/sh",
                "signature": "unsigned", "signer": "", "proto": "tcp", "remote_addr": PUBLIC,
                "remote_port": 4444, "local_port": 50000, "bytes_in": 0, "bytes_out": 0,
                "signals": ["s"], **kw}


class CollectTests(unittest.TestCase):
    def test_parse(self):
        text = HEADER + row("My, App.v2.77", i="1", o="2") \
            + row(f"tcp4 192.168.1.5:50000<->{PUBLIC}:443", "en0", "Established", "10", "20") \
            + row("tcp6 fe80::1%en0.62746<->fe80::2%en0.57262", "en0", "Established", "1", "2") \
            + row("tcp6 ::ffff:10.0.0.1.80<->*.*", "en0", "Listen") \
            + row("udp4 *:*<->*:*") + "garbage\n"
        f = parse_nettop(text)
        self.assertEqual(len(f), 4)
        self.assertEqual((f[0].name, f[0].pid, f[0].raddr, f[0].rport, f[0].bytes_out),
                         ("My, App.v2", 77, PUBLIC, 443, 20))
        self.assertEqual((f[1].laddr, f[1].lport, f[1].rport), ("fe80::1", 62746, 57262))
        self.assertEqual((f[2].laddr, f[2].lport, f[2].raddr), ("10.0.0.1", 80, "*"))

    def test_codesign(self):
        self.assertEqual(parse_codesign("x: code object is not signed at all")[0], "unsigned")
        self.assertEqual(parse_codesign("Signature=adhoc\n")[0], "adhoc")
        self.assertEqual(parse_codesign("Authority=macOS Software Signing\n")[0], "apple")
        self.assertEqual(parse_codesign("Authority=Developer ID Application: X (Y)\n")[0], "developer")


class DetectTests(Base):
    def test_ordinary_signed_app_is_quiet(self):
        self.assertEqual(self.detector().observe([flow()]), [])

    def test_shell_from_tmp_is_reported_once(self):
        d = self.detector(path="/private/tmp/x", signature="unsigned")
        self.assertEqual(len(d.observe([flow(rport=4444)])), 1)
        self.assertEqual(d.observe([flow(rport=4444)]), [])
        self.assertEqual(d.observe([flow(rport=4444, lport=50001)]), [])

    def test_learning_suppresses_newness_but_not_danger(self):
        self.cfg.learning_minutes = 60
        d = self.detector(signature="adhoc")
        self.assertEqual(d.observe([flow()]), [])
        self.assertEqual(len(d.observe([flow(rport=31337)])), 1)

    def test_new_listener_and_loopback_listener(self):
        d = self.detector()
        self.assertEqual(d.observe([flow(raddr="*", rport=0, laddr="127.0.0.1", lport=99, state="Listen")]), [])
        self.assertEqual(len(d.observe([flow(raddr="*", rport=0, laddr="*", lport=8000, state="Listen")])), 1)

    def test_inbound_from_internet(self):
        listener = flow(raddr="*", rport=0, laddr="*", lport=8000, state="Listen")
        self.store.mark_seen("listener", "/Applications/A.app/A|8000")
        ids = self.detector().observe([listener, flow(lport=8000, rport=55555)])
        self.assertEqual(json.loads(self.store.one("SELECT data FROM events WHERE id=?", ids[0])["data"])["kind"], "inbound")

    def test_lan_sweep_and_port_scan(self):
        self.assertEqual(len(self.detector().observe(
            [flow(raddr=f"192.168.1.{n}", rport=445, lport=50000 + n) for n in range(20, 60)])), 1)
        self.assertGreaterEqual(len(self.detector(path="/b").observe(
            [flow(raddr="192.168.1.9", rport=n, lport=50000 + n) for n in range(1, 17)])), 1)

    def test_web_fanout_is_quiet(self):
        self.assertEqual(self.detector().observe([flow(raddr=f"93.184.215.{n}", lport=50000 + n) for n in range(90)]), [])

    def test_upload(self):
        d = self.detector()
        self.assertEqual(d.observe([flow(o=1000)]), [])
        self.assertEqual(len(d.observe([flow(o=200_000_000)])), 1)
        self.assertEqual(d.observe([flow(o=300_000_000)]), [])

    def test_mute_and_app_limit(self):
        d = self.detector(path="/tmp/m", signature="unsigned")
        many = [flow(raddr=f"93.184.215.{n}", rport=4444, lport=50000 + n) for n in range(20)]
        self.assertEqual(len(d.observe(many)), self.cfg.max_events_per_app_hour)
        self.store.run("INSERT INTO mutes VALUES('/tmp/n','',0)")
        self.assertEqual(self.detector(path="/tmp/n", signature="unsigned").observe([flow(rport=4444)]), [])

    def test_helpers(self):
        self.assertEqual(app_key("/x/2.1.3/node"), app_key("/x/2.1.10/node"))
        self.assertEqual([scope(a) for a in ("*", "127.0.0.1", "fe80::1", "10.0.0.1", "8.8.8.8", "224.0.0.251")],
                         ["ignore", "ignore", "ignore", "private", "public", "ignore"])


class PfTests(Base):
    def test_scopes(self):
        e = self.event()
        self.assertEqual(pf.make_filter(e, "remote_host_port")["port"], 4444)
        self.assertIsNone(pf.make_filter(e, "local_port"))
        self.assertIsNone(pf.make_filter(e, "remote_host", protected={PUBLIC}))
        self.assertIsNone(pf.make_filter(e, "remote_host", never_block=["93.184.0.0/16"]))
        self.assertIsNone(pf.make_filter({**e, "kind": "sweep"}, "remote_host"))
        self.assertIsNone(pf.make_filter({**e, "remote_addr": "127.0.0.1"}, "remote_host"))
        self.assertEqual(pf.make_filter({**e, "kind": "inbound"}, "remote_host_port")["kind"], "remote_host")

    def test_protected_includes_own_addresses(self):
        self.assertIn("127.0.0.1", pf.protected_addresses())

    def test_failed_approval_changes_nothing(self):
        self.store.run("INSERT INTO filters(kind,proto,addr,port) VALUES('remote_host','',?,0)", PUBLIC)
        args = mock.Mock(id=[1])
        with mock.patch.object(cli, "Store", return_value=self.store), mock.patch("builtins.print"):
            with mock.patch.object(pf, "add", side_effect=pf.PfError("no")), self.assertRaises(pf.PfError):
                cli.cmd_approve(args, self.cfg)
            self.assertEqual(self.store.one("SELECT status FROM filters")["status"], "proposed")
            with mock.patch.object(pf, "add") as add:
                cli.cmd_approve(args, self.cfg)
        self.assertEqual(add.call_count, 1)
        self.assertEqual(self.store.one("SELECT status FROM filters")["status"], "active")

    def test_unblock_mutes_so_it_is_not_blocked_again(self):
        self.store.add_event(1, "d", "/tmp/x", 9, self.event())
        self.store.run("INSERT INTO filters(event_id,kind,proto,addr,port,status) "
                       "VALUES(1,'remote_host','',?,0,'active')", PUBLIC)
        with mock.patch.object(cli, "Store", return_value=self.store), mock.patch.object(pf, "remove"), \
                mock.patch("builtins.print"):
            cli.cmd_unblock(mock.Mock(id=[1]), self.cfg)
        self.assertTrue(self.store.is_muted("/tmp/x", PUBLIC, 4444))


class HelperTests(unittest.TestCase):
    """The privileged helper, unprivileged: a stand-in pfctl that still checks syntax for real."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        fake = self.dir / "pfctl"
        fake.write_text(f"""#!/bin/sh
echo "$*" >> {self.dir}/calls
case "$1" in
  -n) exec /sbin/pfctl "$@" ;;
  -a) [ ! -e {self.dir}/fail ] && cp "$4" {self.dir}/live ;;
esac
""")
        fake.chmod(0o755)
        text = pf.HELPER_SOURCE.read_text()
        for old, new in (("PFCTL=/sbin/pfctl", f"PFCTL={fake}"),
                         ('DIR="/Library/Application Support/smartfw"', f'DIR="{self.dir}/state dir"'),
                         ("MAX_BLOCKS=500", "MAX_BLOCKS=4")):
            self.assertEqual(text.count(old), 1)
            text = text.replace(old, new)
        self.helper = self.dir / "helper"
        self.helper.write_text(text)
        self.helper.chmod(0o755)

    def call(self, *args):
        return subprocess.run([self.helper, *args], capture_output=True, text=True)

    def live(self):
        return (self.dir / "live").read_text()

    def saved(self):
        return (self.dir / "state dir" / "blocks").read_text().splitlines()

    def test_add_remove_restore_clear(self):
        specs = [pf.spec(f) for f in (
            {"kind": "remote_host", "proto": "", "addr": PUBLIC, "port": 0},
            {"kind": "remote_host_port", "proto": "udp", "addr": "2001:db8::1", "port": 53},
            {"kind": "local_port", "proto": "tcp", "addr": "", "port": 8000})]
        for s in [*specs, specs[0]]:
            r = self.call("add", *s)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.saved(), [" ".join(s) for s in specs])
        self.assertEqual(self.live().count("\n"), 4)
        self.assertIn("-E", (self.dir / "calls").read_text().split("\n"))
        self.assertEqual(self.call("remove", *specs[0]).returncode, 0)
        self.assertNotIn(PUBLIC, self.live())
        (self.dir / "live").unlink()
        self.assertEqual(self.call("restore").returncode, 0)
        self.assertEqual(self.live().count("\n"), 2)
        self.assertEqual(self.call("clear").returncode, 0)
        self.assertEqual((self.live(), self.saved()), ("", []))

    def test_hostile_arguments_refused(self):
        for bad in (["remote_host"], ["remote_host", "any"], ["remote_host", "1.2.3.4\npass all"],
                    ["remote_host", "1.2.3.4 port 1"], ["remote_host", "1.2.3"], ["remote_host", "1.2.3.4.5"],
                    ["remote_host", "0.0.0.0"], ["remote_host", "0.0.0.0/0"], ["remote_host", "127.0.0.1"],
                    ["remote_host", "::"], ["remote_host", "::1"], ["remote_host", "$(id)"], ["remote_host", "-F"],
                    ["remote_host", "999.1.1.1"], ["remote_host", "abcd"], ["remote_host", PUBLIC, "x"],
                    ["remote_host_port", "tcp\n", PUBLIC, "80"], ["remote_host_port", "all", PUBLIC, "80"],
                    ["remote_host_port", "tcp", PUBLIC, "0"], ["remote_host_port", "tcp", PUBLIC, "65536"],
                    ["remote_host_port", "tcp", PUBLIC, "80\n81"], ["local_port", "tcp", "1:65535"], []):
            with self.subTest(bad):
                self.assertNotEqual(self.call("add", *bad).returncode, 0)
        self.assertFalse((self.dir / "live").exists())

    def test_failure_keeps_saved_blocks_and_limit(self):
        self.call("add", "remote_host", PUBLIC)
        (self.dir / "fail").touch()
        self.assertNotEqual(self.call("add", "remote_host", "93.184.215.15").returncode, 0)
        self.assertEqual(self.saved(), [f"remote_host {PUBLIC}"])
        (self.dir / "fail").unlink()
        codes = [self.call("add", "local_port", "tcp", str(p)).returncode for p in range(1, 6)]
        self.assertEqual([c == 0 for c in codes], [True, True, True, False, False])


class AnalystTests(Base):
    def analyst(self, reply, blocking="no", block=None):
        def analyse(cfg, events):
            if isinstance(reply, Exception):
                raise reply
            return llm.parse(json.dumps(reply), {e["event_id"] for e in events})
        return agent.Analyst(self.cfg, self.store, analyse, protected=set, resolve=lambda a: {},
                             block=block or mock.Mock(), blocking=lambda: blocking)

    def add(self, score=9, **kw):
        return self.store.add_event(1, "d", "/tmp/x", score, self.event(**kw))

    def reply(self, verdict, eid=1, filters=()):
        return {"assessments": [{"event_id": eid, "verdict": verdict, "confidence": "high", "reason": "r"}],
                "filters": [{"event_id": i, "block": b, "reason": "f"} for i, b in filters], "summary": "s"}

    def alerts(self):
        return [json.loads(r["payload"]) for r in self.store.rows("SELECT payload FROM outbox")]

    def test_suspicious_creates_filter_and_alert(self):
        self.add()
        self.analyst(self.reply("malicious", filters=[(1, "remote_host_port"), (99, "remote_host")])).run_batch()
        self.assertEqual([r["addr"] for r in self.store.rows("SELECT addr FROM filters")], [PUBLIC])
        self.assertIn("approve 1", json.dumps(self.alerts()[0]))

    def auto(self, verdict="malicious", confidence="high", score=9, blocking="yes", block=None):
        """Run one flagged event; return (was blocked, alert text)."""
        self.store.run("DELETE FROM filters"), self.store.run("DELETE FROM outbox")
        eid = self.add(score=score)
        reply = self.reply(verdict, eid, [(eid, "remote_host_port")])
        reply["assessments"][0]["confidence"] = confidence
        self.analyst(reply, blocking, block).run_batch()
        row = self.store.one("SELECT status, auto FROM filters")
        return (row["status"], row["auto"]) == ("active", 1), json.dumps(self.alerts()[0])

    def test_auto_block_needs_ai_and_rules_to_agree(self):
        blocked, alert = self.auto()
        self.assertTrue(blocked)
        self.assertIn("Blocked automatically", alert)
        self.assertIn("unblock", alert)
        for kw in ({"verdict": "suspicious"}, {"confidence": "medium"}, {"score": 4}, {"blocking": "no"}):
            with self.subTest(kw):
                blocked, alert = self.auto(**kw)
                self.assertFalse(blocked)
                self.assertIn("approve", alert)
        self.cfg.auto_block = "off"
        self.assertFalse(self.auto()[0])
        self.cfg.auto_block = "suspicious"
        self.assertTrue(self.auto(verdict="suspicious", confidence="low", score=3)[0])

    def test_auto_block_failure_is_reported_and_rate_is_limited(self):
        blocked, alert = self.auto(block=mock.Mock(side_effect=pf.PfError("pf broke")))
        self.assertFalse(blocked)
        self.assertIn("pf broke", alert)
        self.cfg.auto_block_max_hour = 1
        self.store.run("DELETE FROM filters")
        for addr in (PUBLIC, "93.184.215.15"):
            eid = self.add(remote_addr=addr)
            self.analyst(self.reply("malicious", eid, [(eid, "remote_host")]), "yes").run_batch()
        self.assertEqual([r["status"] for r in self.store.rows("SELECT status FROM filters ORDER BY id")],
                         ["active", "proposed"])

    def test_benign_is_silent_even_with_filter(self):
        self.add()
        self.analyst(self.reply("benign", filters=[(1, "remote_host")])).run_batch()
        self.assertEqual((self.alerts(), self.store.rows("SELECT * FROM filters")), ([], []))

    def test_skipped_urgent_event_still_alerts(self):
        self.add(), self.add()
        self.analyst(self.reply("benign")).run_batch()
        self.assertEqual(len(self.alerts()), 1)

    def test_outage_alerts_urgent_and_keeps_rest(self):
        self.add(score=9), self.add(score=3)
        a = self.analyst(llm.LLMUnavailable("down"))
        a.run_batch()
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual([r["id"] for r in self.store.rows("SELECT id FROM events WHERE status='pending'")], [2])
        self.assertFalse(a.due(__import__("time").time()))
        a.run_batch(), a.run_batch()
        self.assertEqual(len(self.alerts()), 2)     # plus one outage notice

    def test_bad_output_gives_up_eventually(self):
        self.add(score=3)
        a = self.analyst(llm.LLMBadOutput("junk"))
        for _ in range(3):
            a.run_batch()
        self.assertEqual(self.store.one("SELECT status FROM events")["status"], "done")

    def test_parse_rejects_junk(self):
        for junk in ("", "hello", "{}", '{"assessments":[],"filters":[],"summary":""}'):
            with self.assertRaises(llm.LLMBadOutput):
                llm.parse(junk, {1})
        llm.parse("<think>{x}</think>" + json.dumps(self.reply("benign")), {1})


class ModelTests(unittest.TestCase):
    def pick(self, loaded=(), **kw):
        data = [{"id": i, "type": "llm", "state": "loaded" if i in loaded else "not-loaded"} for i in "abc"]
        with mock.patch.object(llm, "_request", return_value={"data": data}):
            return llm.pick_model(config.Config(**kw))

    def test_choice(self):
        self.assertEqual(self.pick(loaded="b", llm_fallback_model="a"), ("b", False))
        self.assertEqual(self.pick(llm_fallback_model="a"), ("a", True))
        self.assertEqual(self.pick(loaded="b", llm_model="c"), ("c", True))
        for kw in ({}, {"llm_model": "zz"}):
            with self.assertRaises(llm.LLMUnavailable):
                self.pick(**kw)


class InvestigateTests(Base):
    def test_event_prompt_and_command(self):
        eid = self.store.add_event(1, "d", "/tmp/x", 9, self.event(program="/tmp/{rules}x"))
        self.store.run("INSERT INTO filters(event_id,kind,proto,addr,port) VALUES(?,'remote_host','',?,0)", eid, PUBLIC)
        prompt = investigate.event_prompt(self.store, eid)
        self.assertIn("/tmp/{rules}x", prompt)
        self.assertIn(f"all traffic with {PUBLIC}", prompt)
        with mock.patch.object(investigate.shutil, "which", return_value="/bin/ls"):
            command = investigate.claude_command(prompt, "n")
        self.assertEqual(command[:4], ["/bin/ls", prompt, "--permission-mode", "manual"])
        with self.assertRaises(SystemExit):
            investigate.event_prompt(self.store, 999)

    def test_alert_with_many_events_fits_slack_limit(self):
        f = {"id": 1, "kind": "remote_host", "proto": "", "addr": PUBLIC, "port": 0, "state": "proposed"}
        items = [({**self.event(), "event_id": n}, "suspicious", "low", "r", [f]) for n in range(20)]
        blocks = notify.alert("T", "s", items)["blocks"]
        self.assertLessEqual(len(blocks), 49)
        self.assertIn("12 more", blocks[-1]["text"]["text"])


class StoreTests(unittest.TestCase):
    def test_database_from_first_version_is_upgraded(self):
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(Path(d) / "t.db")
            db.execute("CREATE TABLE filters(id INTEGER PRIMARY KEY, ts REAL, event_id INTEGER, kind TEXT, "
                       "proto TEXT, addr TEXT, port INTEGER, reason TEXT, status TEXT)")
            db.close()
            for _ in range(2):
                s = Store(Path(d) / "t.db")
                self.assertEqual(s.rows("SELECT auto FROM filters"), [])
                s.db.close()


class NotifyTests(Base):
    def test_delivery_retry_and_escaping(self):
        got, status = [], [500]

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status[0])
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_port}/"
        e = {**self.event(program="/tmp/<!channel>`x"), "event_id": 1}
        self.store.queue_alert(notify.alert("T", "s", [(e, "malicious", "high", "r", [])]))
        with mock.patch.object(notify, "desktop") as desk:
            notify.deliver(self.store, lambda: url)
            notify.deliver(self.store, lambda: url)
            self.assertEqual(desk.call_count, 1)
            status[0] = 200
            notify.deliver(self.store, lambda: url)
            notify.deliver(self.store, lambda: url)
        self.assertEqual(len(got), 3)
        self.assertNotIn("<!channel>", json.dumps(got))


class ConfigTests(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml") as t:
            t.write(text)
            t.flush()
            return config.load(Path(t.name))

    def test_config(self):
        self.assertEqual(self.load("poll_seconds = 5").poll_seconds, 5)
        self.assertEqual(self.load("learning_minutes = 0").learning_minutes, 0)
        for bad in ("nope = 1", "poll_seconds = 'x'", "poll_seconds = 0", "x =", "auto_block = 'yes'", "never_block = ['zz']",
                    "llm_url = 'http://example.com'"):
            with self.assertRaises(config.ConfigError):
                self.load(bad)
        self.load("llm_url = 'http://example.com'\nallow_remote_llm = true")


if __name__ == "__main__":
    unittest.main()
