import base64
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from smartfw import agent, chat, cli, config, health, investigate, llm, mac, notify, pf, slackbot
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
        def analyse(cfg, events, notes):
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
        self.assertIn("13 more", blocks[-1]["text"]["text"])


class FakeSlack:
    """A real WebSocket server on loopback that plays a list of frames, then records replies."""

    def __init__(self, frames):
        self.frames, self.received = frames, []
        self.server = socket.create_server(("127.0.0.1", 0))
        self.url = f"ws://127.0.0.1:{self.server.getsockname()[1]}/link?ticket=1"
        threading.Thread(target=self.serve, daemon=True).start()

    @staticmethod
    def frame(text, opcode=1, final=True):
        data = text.encode()
        size = bytes([len(data)]) if len(data) < 126 else b"\x7e" + len(data).to_bytes(2, "big")
        return bytes([(0x80 if final else 0) | opcode]) + size + data

    def serve(self):
        c, _ = self.server.accept()
        f = c.makefile("rb")
        headers = list(iter(f.readline, b"\r\n"))
        key = next(h.split(b": ")[1].strip() for h in headers if b"-Key" in h)
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        for part in self.frames:
            c.sendall(part)
        while head := f.read(2):
            mask = f.read(4)
            self.received.append((head[0] & 15, bytes(
                b ^ mask[i % 4] for i, b in enumerate(f.read(head[1] & 0x7F))).decode()))
        c.close()
        self.server.close()


class SlackControlTests(Base):
    def setUp(self):
        super().setUp()
        self.calls, self.ran = [], []
        self.store.set("slack_control", json.dumps({"user": "U1", "channel": "C1"}))

    def listener(self, worked=True, **kw):
        def call(method, token, **body):
            self.calls.append((method, body))
            return {"ok": True, "url": kw.get("url")}

        def run(command):
            self.ran.append(command)
            return worked, "output <!here>"
        return slackbot.Listener(self.store, "b", "a", call=call, run=run)

    def say(self, text, user="U1", channel="C1", **kw):
        self.listener().handle("events_api", {"event": {
            "type": "message", "user": user, "channel": channel, "text": text, **kw}})

    def test_socket_session(self):
        F = FakeSlack.frame
        event = json.dumps({"type": "events_api", "envelope_id": "e1", "payload": {
            "event_id": "x", "event": {"type": "message", "user": "U1", "channel": "C1", "text": "status"}}})
        srv = FakeSlack([F(json.dumps({"type": "hello"})), F("hi", 9), F(event[:40], 1, False),
                         F(event[40:], 0), F(event), F(json.dumps({"type": "disconnect"}))])
        self.listener(url=srv.url).session(lambda: False)
        for _ in range(100):
            if len(srv.received) == 3:
                break
            threading.Event().wait(0.01)
        self.assertEqual(srv.received, [(10, "hi")] + [(1, '{"envelope_id": "e1"}')] * 2)
        self.assertEqual(self.store.get("slack_connected"), "0")
        self.assertEqual(self.ran, [["status"]])        # the resent copy is not run again
        self.assertNotIn("<!here>", json.dumps(self.calls))

    def test_unencrypted_remote_refused(self):
        with self.assertRaises(slackbot.SlackError):
            slackbot.WebSocket("ws://example.com/")

    def test_only_paired_user_and_channel(self):
        self.say("approve 1", user="U2"), self.say("approve 1", channel="C2")
        self.say("approve 1", bot_id="B1"), self.say("approve 1", subtype="message_changed")
        self.assertEqual((self.ran, self.calls), ([], []))
        self.say("approve 1")
        self.assertEqual(self.ran, [["approve", "1"]])
        self.store.set("slack_control", "null")
        self.say("approve 1")
        self.assertEqual(len(self.ran), 1)

    def test_command_parsing(self):
        good = {"Status": ["status"], "`~/smartfw/bin/smartfw approve 7`": ["approve", "7"],
                "reject #7 8": ["reject", "7", "8"], "events": ["events"], "off": ["off"],
                "quiet 4": ["quiet", "4"], "health": ["health"]}
        for text, want in good.items():
            self.assertEqual(slackbot.parse_command(text), want)
        for text in ("", "approve", "approve x", "approve 1; rm", "approve --help", "mute 1 2", "run",
                     "enable-blocking", "uninstall", "slack-control", "investigate 1", "off now", "approve ٣"):
            self.assertIsNone(slackbot.parse_command(text), text)

    def test_pairing(self):
        self.store.set("slack_control", "null")
        code = slackbot.start_pairing(self.store)
        wrong = f"{(int(code) + 1) % 10**6:06d}"
        self.say(f"pair {wrong}")
        self.assertIsNone(slackbot.paired(self.store))
        self.say(f"pair {code}", user="U9", channel="C9")
        self.assertEqual(slackbot.paired(self.store), {"user": "U9", "channel": "C9"})
        self.say(f"pair {code}", user="U2")             # a code works once
        self.assertEqual(slackbot.paired(self.store)["user"], "U9")
        code = slackbot.start_pairing(self.store)
        for _ in range(5):
            self.say("pair " + f"{(int(code) + 1) % 10**6:06d}")
        self.say(f"pair {code}", user="U2")             # too many wrong guesses
        self.assertEqual(slackbot.paired(self.store)["user"], "U9")

    def test_buttons(self):
        f = {"id": 7, "kind": "remote_host", "proto": "", "addr": PUBLIC, "port": 0, "state": "proposed"}
        full = notify.alert("T", "s", [({**self.event(), "event_id": 3}, "suspicious", "low", "r", [f])])
        message = {"ts": "1.2", "text": "t", **notify.route(full, True)}
        self.assertNotIn("bin/smartfw", json.dumps(message))
        self.assertNotIn("actions", json.dumps(notify.route(full, False)))
        actions = message["blocks"][-1]
        click = {"type": "block_actions", "user": {"id": "U1"}, "channel": {"id": "C1"}, "message": message,
                 "actions": [{"block_id": actions["block_id"], "value": actions["elements"][0]["value"]}]}
        self.listener().handle("interactive", {**click, "user": {"id": "U2"}})
        self.assertEqual(self.ran, [])
        self.listener().handle("interactive", click)
        self.assertEqual(self.ran, [["approve", "7"]])
        method, body = self.calls[-1]
        self.assertEqual((method, body["ts"]), ("chat.update", "1.2"))
        self.assertEqual([e["value"] for e in body["blocks"][-1]["elements"]], ["mute 3"])
        self.listener(worked=False).handle("interactive", click)
        self.assertEqual(self.calls[-1][0], "chat.postMessage")

    def test_unblock_without_terminal_explains(self):
        with mock.patch.object(pf, "_need_helper"), \
                mock.patch.object(pf, "_run", side_effect=pf.PfError("sudo: a password is required")), \
                mock.patch.object(pf.sys, "stdin", mock.Mock(isatty=lambda: False)), \
                self.assertRaisesRegex(pf.PfError, "allow-slack-unblock"):
            pf.clear()


class ChatTests(Base):
    def setUp(self):
        super().setUp()
        self.sent, self.script = [], []
        self.eid = self.store.add_event(1, "d", "/tmp/x", 9, self.event())

    def chat(self, *script, window=100_000):
        self.script = list(script)

        def complete(cfg, messages, tools, tool_choice, max_tokens):
            self.sent.append((json.loads(json.dumps(messages)), tool_choice))
            step = self.script.pop(0) if self.script else {"content": "ok"}
            if isinstance(step, Exception):
                raise step
            return step, 0
        return chat.Chat(self.cfg, self.store, complete, lambda cfg: window)

    @staticmethod
    def use(name, **args):
        return {"content": "", "tool_calls": [{"id": "c", "type": "function", "function": {
            "name": name, "arguments": json.dumps(args)}}]}

    def test_tool_result_is_used_but_not_kept(self):
        c = self.chat(self.use("search_events", text="tmp"), {"content": "<think>x</think>Found it"})
        self.assertEqual(c.answer("q", conv="a")[0], "Found it")
        self.assertIn(PUBLIC, self.sent[1][0][-1]["content"])
        c.answer("again", conv="a")
        history = self.sent[2][0]
        self.assertEqual([m["role"] for m in history], ["system", "user", "assistant", "user"])
        self.assertNotIn(PUBLIC, json.dumps(history))

    def test_tools_all_work_and_bad_calls_are_harmless(self):
        box = chat.Toolbox(self.cfg, self.store)
        self.store.add_note("n")
        for name, args in (("search_events", {"text": "TMP", "hours": 0}), ("event_details", {"event_id": 1}),
                           ("activity_summary", {"hours": 9**6}), ("list_blocks", {}),
                           ("search_chat", {"text": "x"}), ("search_chat", {"text": ""}),
                           ("program_info", {"program": "/tmp/x"}), ("live_connections", {}),
                           ("mac_health", {}), ("mac_processes", {"sort": "memory"}), ("mac_crashes", {}),
                           ("mac_command", {"command": "uptime"})):
            self.assertNotIn('"error"', box.call(name, json.dumps(args))[:9], name)
        for name, args in (("nope", "{}"), ("call", "{}"), ("__init__", "{}"), ("search_events", "[1]"),
                           ("search_events", "{bad"), ("event_details", '{"event_id":"x"}'),
                           ("event_details", "{}"), ("lookup_address", '{"address":"a;b"}'),
                           ("program_info", '{"program":"/etc/passwd"}'), ("offer_action", '{"action":"off","number":1}'),
                           ("offer_action", '{"action":"approve","number":99}'),
                           ("mac_command", '{"command":"rm /tmp/x"}'), ("mac_command", '{"command":"ls \'"}'),
                           ("offer_block", '{"event_id":1,"block":"local_port"}')):
            self.assertIn("error", box.call(name, args)[:9], name)
        self.assertEqual(box.buttons, {})

    def test_answer_written_alongside_an_offer_is_kept(self):
        looking = {**self.use("list_blocks"), "content": "Let me look."}
        offer = {**self.use("offer_action", action="mute", number=1), "content": "Main answer."}
        self.assertEqual(self.chat(looking, offer, {"content": "Press it."}).answer("q", conv="a")[0],
                         "Main answer.\n\nPress it.")

    def test_offers_change_nothing_until_pressed(self):
        c = self.chat(self.use("offer_block", event_id=1, block="remote_host"),
                      self.use("offer_note", note="x is mine"), {"content": "Press it"})
        with mock.patch.object(pf, "protected_addresses", return_value=set()):
            _, buttons, _ = c.answer("block it", conv="a")
        self.assertEqual([b["value"] for b in buttons], ["approve 1", "keep 1"])
        self.assertEqual(self.store.one("SELECT status FROM filters")["status"], "proposed")
        self.assertEqual(self.store.notes_text(), "")
        for b in buttons:
            self.assertIsNotNone(slackbot.parse_command(b["value"]))

    def test_alert_thread_brings_its_event(self):
        self.store.queue_alert({"text": "a", "blocks": []}, [self.eid])
        with mock.patch.object(notify, "desktop"):
            notify.deliver(self.store, lambda s: lambda p: {"ok": True, "ts": "9.9"})
        self.chat().answer("what is this?", thread="9.9")
        self.assertIn('"remote_addr": "' + PUBLIC, self.sent[0][0][-1]["content"])
        self.chat().answer("what is this?")
        self.assertNotIn('"remote_addr"', self.sent[1][0][-1]["content"])

    def test_conversations(self):
        c = self.chat()
        _, _, row = c.answer("apples")
        first = c.conversation()
        self.assertEqual(c.conversation(now=chat.time.time() + 3600), first)
        self.assertNotEqual(c.conversation(now=chat.time.time() + 7 * 3600), first)
        self.store.run("UPDATE chat SET slack_ts='5.5' WHERE id=?", row)
        c.answer("follow-up", thread="5.5")
        self.assertIn("apples", json.dumps(self.sent[-1][0]))
        c.answer("unrelated", thread="6.6")
        self.assertNotIn("apples", json.dumps(self.sent[-1][0]))

    def test_long_conversation_is_condensed_and_stays_in_budget(self):
        self.cfg.chat_context_tokens = 9000
        c = self.chat()
        for n in range(12):
            c.answer(f"question {n} " + "word " * 300, conv="a")
        self.script = [{"content": "SUMMARY of early talk"}]
        self.assertTrue(c.compact("a"))
        self.script = []
        self.assertFalse(c.compact("a"))
        c.answer("next", conv="a")
        messages = self.sent[-1][0]
        self.assertIn("SUMMARY of early talk", messages[0]["content"])
        self.assertIn("question 11", json.dumps(messages))
        self.assertNotIn("question 0 ", json.dumps(messages))
        for messages, _ in self.sent:
            self.assertLess(sum(c._tokens(m) for m in messages), 9000)

    def test_old_tool_results_are_cleared_and_loop_ends(self):
        self.cfg.chat_context_tokens = 5500
        c = self.chat(*[self.use("search_events")] * 20)
        with mock.patch.object(chat.Toolbox, "call", return_value="z" * 6000):
            text, _, _ = c.answer("q", conv="a")
        self.assertIn("another way", text)
        self.assertEqual((len(self.sent), self.sent[-1][1]), (chat.MAX_ROUNDS, "none"))
        self.assertIn(chat.CLEARED, json.dumps(self.sent[-1][0]))

    def test_overflow_retries_smaller(self):
        self.assertEqual(self.chat(llm.ContextOverflow("x"), {"content": "ok"}).answer("q", conv="a")[0], "ok")

    def test_notes_reach_triage(self):
        self.store.add_note("nc is my backup script")
        got = []
        agent.Analyst(self.cfg, self.store, lambda c, e, n: got.append(n) or {
            "assessments": {}, "filters": [], "summary": ""}, set, lambda a: {}, blocking=lambda: "no").run_batch()
        self.assertEqual(got, ["- nc is my backup script"])

    def test_slack_round_trip(self):
        calls, done = [], threading.Event()

        def call(method, token, **body):
            calls.append((method, body))
            if method == "chat.update":
                done.set()
            return {"ts": "7.7"}
        path = self.store.one("PRAGMA database_list")["file"]
        worker = slackbot.ChatWorker(self.cfg, lambda: Store(path), "b", call, lambda s: chat.Chat(
            self.cfg, s, lambda *a: ({"content": "**Hi** <!channel> [x](http://evil)"}, 0), lambda c: 9000))
        self.addCleanup(worker.close)
        self.store.set("slack_control", json.dumps({"user": "U1", "channel": "C1"}))
        lis = slackbot.Listener(self.store, "b", "a", call=call, run=lambda c: (True, "ran"), ask=worker.ask)

        def say(text, user="U1"):
            lis.handle("events_api", {"event": {"type": "message", "user": user, "channel": "C1", "text": text}})
        say("hello?", user="U2"), say("remember nc &amp; <http://a.b|a.b> are mine"), say("status")
        self.assertEqual(self.store.notes_text(), "- nc & a.b are mine")
        self.assertEqual(len(calls), 2)
        say("what is up?")
        self.assertTrue(done.wait(5))
        self.assertEqual(calls[-1][1]["blocks"][0]["text"]["text"], "*Hi* &lt;!channel&gt; x (http://evil)")


class MacTests(unittest.TestCase):
    def test_only_harmless_commands_are_accepted(self):
        for ok in ("uptime", "ls -lt /Applications", "du -xhd1 ~/Library", "/usr/bin/sw_vers", "last -5 reboot",
                   "defaults read com.apple.dock autohide", "diskutil apfs list", "sysctl -n hw.memsize",
                   "log show --last 5m --predicate 'process == \"kernel\"'", "networksetup -getinfo Wi-Fi",
                   "mdfind -onlyin /Applications 'kMDItemFSSize > 5'", "system_profiler SPUSBDataType"):
            self.assertTrue(mac.check(ok)[1][0].startswith("/"), ok)
        for bad in ("", "rm -rf /tmp/x", "bash -c id", "ls", "ls relative", "defaults write com.apple.dock a b",
                    "defaults read", "defaults read /Users/me/secret", "defaults delete com.apple.dock",
                    "diskutil eraseDisk APFS x disk2", "diskutil apfs deleteVolume disk3s1", "sysctl -w a=1",
                    "sysctl kern.x=1", "pmset sleepnow", "pmset -g pslog", "launchctl bootout system/x",
                    "launchctl print system", "log erase", "log stream", "log show", "networksetup -setdnsservers Wi-Fi 1.1.1.1",
                    "scutil --set HostName x", "tmutil delete /x", "csrutil disable", "fdesetup disable",
                    "spctl --master-disable", "softwareupdate -i -a", "ifconfig en0 down", "codesign -s - /x",
                    "socketfilterfw --setglobalstate off", "kmutil load", "ps -E", "cat /etc/hosts", "date 0101",
                    "pkgutil --forget x", "mdfind -live x", "file -C /x", "networksetup", "uptime\nid"):
            with self.assertRaises(ValueError, msg=bad):
                mac.check(bad)

    def test_run_filters_shortens_and_times_out(self):
        self.assertIn("macOS", mac.run("sw_vers", "productname"))
        self.assertNotIn("BuildVersion", mac.run("sw_vers", "productname"))
        text = mac.run("sysctl kern hw net vm")
        self.assertLess(len(text), 6000)
        self.assertIn("lines left out", text)
        self.assertIn("stopped after", mac.run("du /System", timeout=0.2))

    def test_folder_sizes_come_biggest_first(self):
        self.assertEqual(sorted(["9K\ta", "1.5G\tb", "du: denied", "20M\tc"], key=mac._size, reverse=True),
                         ["1.5G\tb", "20M\tc", "9K\ta", "du: denied"])

    def test_sandbox_blocks_writing_and_network(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(mac.COMMANDS, {
                "touch": ("/usr/bin/touch", [".*"]), "nc": ("/usr/bin/nc", [".*"])}):
            self.assertIn("not permitted", mac.run(f"touch {d}/x"))
            self.assertEqual(os.listdir(d), [])
            with socket.create_server(("127.0.0.1", 0)) as s:
                self.assertIn("exit code", mac.run(f"nc -z 127.0.0.1 {s.getsockname()[1]}"))

    def test_processes(self):
        text = ("  10 1 50.0 2048 01:00 me /Applications/A B.app/Contents/MacOS/A B\n"
                "  11 10 30.5 1024 01:00 me /Applications/A B.app/Contents/Frameworks/H.app/Contents/MacOS/H\n"
                "  12 1 60,0 9000 1-02:00:00 root /usr/bin/x\n")
        with mock.patch.object(mac, "_read", return_value=text):
            top = mac.processes()["top"]
            self.assertEqual((top[0]["program"], top[0]["cpu"], top[0]["processes"]), ("A B", 80.5, 2))
            self.assertEqual(mac.processes("memory")["top"][0]["program"], "x")
            self.assertEqual(mac.processes(name="a b.app")["matching"], 2)
        self.assertRaises(ValueError, mac.processes, "args")

    def test_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "My-App-2026-12-30-084509.ips").write_text(
                '{"app_name":"My-App","bug_type":"309"}\n{"procPath":"/x","exception":{"type":"EXC","signal":"SIGSEGV"},'
                '"usedImages":[{"path":"/x"},{"path":"/usr/lib/a"},{"path":"/opt/libcob.4.dylib"},{}]}')
            (Path(d) / "junk-2026-12-30-084509.ips").write_text("not json")
            old = Path(d) / "old-2020-12-30-084509.ips"
            old.write_text("{}")
            os.utime(old, (1, 1))
            with mock.patch.object(mac, "REPORT_DIRS", (Path(d), Path(d) / "missing")):
                got = mac.crashes()
                self.assertEqual(got["by_program"], {"My-App": 1, "junk": 1})
                self.assertEqual(mac.crashes("my-app")["latest"][0]["cause"], "EXC / SIGSEGV")
                self.assertEqual(mac.crashes("my-app")["latest"][0]["libraries"], ["libcob.4.dylib"])
                self.assertTrue(got["could_not_read"])

    def test_health_survives_a_failing_part(self):
        with mock.patch.object(mac, "_disk", side_effect=OSError):
            h = mac.health()
        self.assertIn("unavailable", h["disk"])
        self.assertGreater(h["memory"]["total_gb"], 0)


class HealthTests(Base):
    def setUp(self):
        super().setUp()
        self.free, self.level, self.hot, self.procs, self.found = 500, 1, 0, {}, []
        for name, fake in (("pressure", lambda: self.level), ("heat", lambda: self.hot),
                           ("cpu_times", lambda: self.procs), ("crashing", lambda now: self.found)):
            self.patch(health, name, fake)
        self.patch(mac, "_disk", lambda: {"free_gb": self.free, "total_gb": 1000, "free_percent": 1})
        self.patch(mac, "_read", lambda *a: "")
        self.watcher, self.now = health.Watcher(self.cfg, self.store), 1e9

    def patch(self, target, name, fake):
        p = mock.patch.object(target, name, fake)
        p.start()
        self.addCleanup(p.stop)

    def step(self, times=1, seconds=300, **busy):
        """Checks, with each program using that share of a core since the last check."""
        for _ in range(times):
            self.now += seconds
            for name, share in busy.items():
                age, used = self.procs.get((1, "/bin/" + name), (0, 0))
                self.procs = {**self.procs, (1, "/bin/" + name): (age + seconds, used + share * seconds)}
            self.watcher.check(self.now)
        return [json.loads(r["payload"])["text"] for r in self.store.rows("SELECT payload FROM outbox ORDER BY id")]

    def state(self):
        return {r["key"]: r["state"] for r in self.store.rows("SELECT key, state FROM health")}

    def test_healthy_mac_is_silent(self):
        self.assertEqual(self.step(30, app=0.5), [])

    def test_disk_is_reported_once_and_again_only_after_a_day(self):
        self.free = 40
        self.assertEqual(len(self.step(5)), 1)
        self.free = 52      # inside the margin
        self.step()
        self.assertEqual(self.state()["disk"], "open")
        self.free = 100
        self.step()
        self.assertEqual(self.state()["disk"], "over")
        self.free = 40
        self.assertEqual(len(self.step(5)), 1)
        self.assertEqual(len(self.step(1, 86400)), 2)   # it lasted, so the held-back report is sent
        self.free = 9
        self.assertIn("almost full", self.step()[-1])

    def test_quiet_and_watch(self):
        self.free = 40
        self.step()
        self.store.run("UPDATE health SET state='quiet'")
        self.assertEqual(len(self.step(3, 90000)), 1)
        self.store.run("UPDATE health SET state='over', alerted=0")
        self.assertEqual(len(self.step()), 2)

    def test_memory_and_heat_must_last(self):
        self.level = self.hot = 2
        self.assertEqual(self.step(), [])
        self.level = self.hot = 0
        self.assertEqual(self.step(), [])
        self.level = self.hot = 2
        self.assertEqual(len(self.step(2)), 2)

    def test_stuck_program(self):
        self.assertEqual(self.step(3, build=0.2), [])
        self.assertEqual(self.step(11, build=1.0), [])
        self.assertIn("build is keeping", self.step(1, build=1.0)[0])
        self.step(1, build=0.1)
        self.assertEqual(self.state(), {"cpu:/bin/build": "over"})

    def test_program_stuck_before_smartfw_started_and_restart(self):
        self.procs = {(1, "/bin/java"): (9e5, 9e5)}
        self.assertEqual(self.step(1, java=1.0), [])
        self.assertEqual(len(self.step(1, java=1.0)), 1)
        self.watcher = health.Watcher(self.cfg, self.store)
        self.assertEqual(len(self.step(3, java=1.0)), 1)
        self.assertEqual(self.state(), {"cpu:/bin/java": "open"})

    def test_sleep_does_not_count_as_busy(self):
        self.step(11, build=1.0)
        self.assertEqual(self.step(1, 40000, build=0.0), [])
        self.assertEqual(self.step(5, build=1.0), [])

    def test_crashes(self):
        self.found = [("App", 4, False, {"time": "t", "cause": "c"}), ("panic-full", 1, True, {"time": "t"})]
        self.assertEqual(len(self.step(20)), 2)
        self.found = []
        self.step(12)
        self.assertEqual(set(self.state().values()), {"over"})

    def test_which_crashes_count(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(mac, "REPORT_DIRS", (Path(d),)):
            for name, path, n in (("App", "/Applications/App.app/Contents/MacOS/App", 3), ("Few", "/Applications/F.app/F", 2),
                                  ("mytest", "/private/tmp/mytest", 9)):
                for i in range(n):
                    (Path(d) / f"{name}-2026-12-30-08450{i}.ips").write_text(
                        '{"bug_type":"309"}\n' + json.dumps({"procPath": path}))
            (Path(d) / "panic-full-2026-12-30-084509.0002.panic").write_text("{}")
            self.assertEqual({c[0] for c in REAL_CRASHING(health.time.time())}, {"App", "panic-full"})

    def test_one_failing_check_does_not_stop_the_rest(self):
        self.free = 40
        with mock.patch.object(health, "cpu_times", side_effect=OSError), self.assertLogs("smartfw", "ERROR"):
            self.assertEqual(len(self.step()), 1)

    def test_time_format(self):
        self.assertEqual([health.seconds(t) for t in ("00:05", "37687:18.92", "16-18:17:47")],
                         [5, 2261238.92, 1448267])

    def test_alert_button_and_thread(self):
        self.free = 40
        self.step()
        sent = []
        with mock.patch.object(notify, "desktop"):
            notify.deliver(self.store, lambda s: lambda p: sent.append(notify.route(p, True)) or {"ts": "9.9"})
        button = sent[0]["blocks"][-1]["elements"][0]
        self.assertEqual(slackbot.parse_command(button["value"]), ["quiet", "1"])
        asked = []
        chat.Chat(self.cfg, self.store, lambda c, m, *a: asked.append(m) or ({"content": "ok"}, 0),
                  lambda c: 90000).answer("what should I do?", thread="9.9")
        self.assertIn("40 GB of 1000 GB", asked[0][-1]["content"])


REAL_CRASHING = health.crashing


class StoreTests(unittest.TestCase):
    def test_database_from_first_version_is_upgraded(self):
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(Path(d) / "t.db")
            db.execute("CREATE TABLE filters(id INTEGER PRIMARY KEY, ts REAL, event_id INTEGER, kind TEXT, "
                       "proto TEXT, addr TEXT, port INTEGER, reason TEXT, status TEXT)")
            db.execute("CREATE TABLE outbox(id INTEGER PRIMARY KEY, ts REAL, payload TEXT, sent INTEGER)")
            db.close()
            for _ in range(2):
                s = Store(Path(d) / "t.db")
                self.assertEqual(s.rows("SELECT auto FROM filters") + s.rows("SELECT slack_ts, events FROM outbox"), [])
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
        self.store.queue_alert(notify.alert("T", "<!channel>", [(e, "malicious", "high", "r", [])]))
        with mock.patch.object(notify, "desktop") as desk:
            notify.deliver(self.store, lambda store: lambda p: notify.post_slack(url, notify.route(p, False)))
            notify.deliver(self.store, lambda store: lambda p: notify.post_slack(url, notify.route(p, False)))
            self.assertEqual(desk.call_count, 1)
            status[0] = 200
            notify.deliver(self.store, lambda store: lambda p: notify.post_slack(url, notify.route(p, False)))
            notify.deliver(self.store, lambda store: lambda p: notify.post_slack(url, notify.route(p, False)))
        self.assertEqual(len(got), 3)
        parsed = [m["text"] for m in got] + [b["text"]["text"] for m in got for b in m["blocks"]
                                             if b.get("text", {}).get("type") == "mrkdwn"]
        self.assertNotIn("<!channel>", json.dumps(parsed))     # Slack shows plain_text literally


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
