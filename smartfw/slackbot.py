"""Control from Slack: buttons on alerts, and commands or questions in the paired private channel.

Uses Slack's Socket Mode: this Mac opens an outgoing connection, so nothing listens for
incoming ones. Only the paired user in the paired channel is obeyed. A message is one of COMMANDS
with numeric arguments, a note to save, or a question for the chatbot, which cannot act by itself.
"""
import base64
import hashlib
import html
import json
import logging
import os
import queue
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from collections import deque
from urllib.parse import urlparse

from .config import APP_TOKEN, BOT_TOKEN, LAUNCHER, secret
from .llm import LLMBadOutput, LLMUnavailable

log = logging.getLogger("smartfw")
API = "https://slack.com/api/"
PAIR_SECONDS = 600

# name -> (fewest, most) numeric arguments
COMMANDS = {"status": (0, 0), "events": (0, 1), "filters": (0, 0), "approve": (1, 10),
            "reject": (1, 10), "unblock": (1, 10), "mute": (1, 1), "off": (0, 0),
            "health": (0, 0), "quiet": (1, 1), "watch": (1, 1), "notes": (0, 0), "keep": (1, 1), "forget": (1, 1)}
HELP = """status       is everything working?
events 5     the last 5 events
filters      proposed and active blocks
approve 7    apply block 7
reject 7     decline block 7
unblock 7    remove block 7
off          remove all blocks
mute 12      ignore the program behind event 12
health       problems with the Mac itself
quiet 4      never report health problem 4 again
watch 4      report health problem 4 again
remember ... save a note about your setup
notes        your saved notes
forget 3     delete note 3"""


class SlackError(Exception):
    pass


def api(method, token, **body):
    req = urllib.request.Request(API + method, data=json.dumps(body).encode(), headers={
        "Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            reply = json.load(r)
    except (OSError, ValueError) as e:
        raise SlackError(f"{method}: {type(e).__name__}") from e
    if not reply.get("ok"):
        raise SlackError(f"{method}: {reply.get('error', 'unknown error')}")
    return reply


# ---- pairing

def paired(store):
    """{'user', 'channel'} once pairing is done, else None."""
    return json.loads(store.get("slack_control", "null"))


def start_pairing(store):
    code = f"{secrets.randbelow(10**6):06d}"
    store.set("slack_pairing", json.dumps({"code": code, "until": time.time() + PAIR_SECONDS, "tries": 5}))
    return code


def try_pairing(store, code, user, channel):
    p = json.loads(store.get("slack_pairing", "null"))
    if not p or time.time() > p["until"] or p["tries"] <= 0:
        return False
    if not secrets.compare_digest(p["code"], code):
        store.set("slack_pairing", json.dumps({**p, "tries": p["tries"] - 1}))
        return False
    store.set("slack_pairing", "null")
    store.set("slack_control", json.dumps({"user": user, "channel": channel}))
    return True


# ---- a minimal WebSocket client (RFC 6455)

class WebSocket:
    def __init__(self, url, timeout=30):
        u = urlparse(url)
        if u.scheme != "wss" and u.hostname != "127.0.0.1":
            raise SlackError("refusing an unencrypted connection")
        port = u.port or 443
        try:
            self.sock = socket.create_connection((u.hostname, port), timeout=timeout)
            if u.scheme == "wss":
                self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=u.hostname)
            self.buf = b""
            key = base64.b64encode(os.urandom(16)).decode()
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\n"
                               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                               "Sec-WebSocket-Version: 13\r\n\r\n").encode())
            while b"\r\n\r\n" not in self.buf:
                if len(self.buf) > 65536:
                    raise SlackError("bad WebSocket handshake")
                self._fill()
        except OSError as e:
            raise SlackError(f"cannot connect: {type(e).__name__}") from e
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if b" 101 " not in head.split(b"\r\n")[0] + b" " or accept.encode() not in head:
            raise SlackError("bad WebSocket handshake")

    def _fill(self):
        data = self.sock.recv(65536)
        if not data:
            raise SlackError("connection closed")
        self.buf += data

    def _send(self, opcode, data):
        n = len(data)
        size = bytes([0x80 | n]) if n < 126 else \
            b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.sock.sendall(bytes([0x80 | opcode]) + size + mask
                          + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _frame(self):
        """One complete frame from the buffer, or None if more data is needed."""
        if len(self.buf) < 2:
            return None
        n, pos = self.buf[1] & 0x7F, 2
        if n >= 126:
            width = 2 if n == 126 else 8
            if len(self.buf) < 2 + width:
                return None
            n, pos = int.from_bytes(self.buf[2:2 + width], "big"), 2 + width
        if n > 4_000_000:
            raise SlackError("oversized frame")
        if len(self.buf) < pos + n:
            return None
        first, data = self.buf[0], self.buf[pos:pos + n]
        self.buf = self.buf[pos + n:]
        return first >> 7, first & 0x0F, data

    def receive(self):
        """The next text message. Notices a dead connection, e.g. after sleep, and raises."""
        message, pinged = b"", False
        while True:
            try:
                while (frame := self._frame()) is None:
                    self._fill()
                final, opcode, data = frame
                pinged = False
                if opcode == 8:
                    raise SlackError("connection closed")
                if opcode == 9:
                    self._send(10, data)
                elif opcode in (0, 1, 2):
                    message += data
                    if final:
                        return message.decode(errors="replace")
            except TimeoutError as e:
                if pinged:
                    raise SlackError("connection lost") from e
                pinged = True
                self._ping()
            except OSError as e:
                raise SlackError(f"connection lost: {type(e).__name__}") from e

    def _ping(self):
        try:
            self._send(9, b"")
        except OSError as e:
            raise SlackError("connection lost") from e

    def send(self, text):
        try:
            self._send(1, text.encode())
        except OSError as e:
            raise SlackError(f"connection lost: {type(e).__name__}") from e

    def close(self):
        self.sock.close()


# ---- commands

def parse_command(text):
    """[name, number, ...] if this is exactly one allowed command, else None."""
    words = re.sub(r"[`*_]", "", text).strip().lower().split()
    if words and words[0].rsplit("/", 1)[-1] == "smartfw":
        words = words[1:]
    if not words or words[0] not in COMMANDS:
        return None
    args = [w.lstrip("#") for w in words[1:]]
    low, high = COMMANDS[words[0]]
    if not low <= len(args) <= high or not all(re.fullmatch(r"[0-9]{1,9}", a) for a in args):
        return None
    return [words[0], *args]


def run_command(command):
    """Run it as the normal command line would; returns (worked, output)."""
    if command[0] == "events":
        command = ["events", "-n", str(min(int((command[1:] or ["5"])[0]), 20))]
    try:
        r = subprocess.run([sys.executable, str(LAUNCHER), *command], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return False, "That took too long and was stopped."
    return r.returncode == 0, (r.stdout + r.stderr).strip() or "Done."


def escape(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def code_block(text):
    text = text if len(text) <= 2700 else text[:2700] + "\n..."
    text = escape(text).replace("```", "'''")
    return {"type": "section", "text": {"type": "mrkdwn", "text": f"```{text}```", "verbatim": True}}


def button(label, value, style=None, confirm=None):
    b = {"type": "button", "action_id": value.replace(" ", "-"), "value": value,
         "text": {"type": "plain_text", "text": label[:75]}}
    if style:
        b["style"] = style
    if confirm:
        b["confirm"] = {"title": {"type": "plain_text", "text": "Are you sure?"},
                        "text": {"type": "plain_text", "text": confirm[:300]},
                        "confirm": {"type": "plain_text", "text": "Yes"},
                        "deny": {"type": "plain_text", "text": "Cancel"}}
    return b


def without_button(blocks, clicked, result):
    """The alert with the used buttons replaced by the outcome."""
    target = clicked["value"].split()[-1]
    spent = {"approve", "reject"} if clicked["value"].split()[0] in ("approve", "reject") \
        else {clicked["value"].split()[0]}
    out = []
    for b in blocks:
        if b.get("block_id") != clicked["block_id"]:
            out.append(b)
            continue
        left = [e for e in b["elements"]
                if not (e["value"].split()[0] in spent and e["value"].split()[-1] == target)]
        out.append(code_block(result))
        if left:
            out.append({**b, "elements": left})
    return out[:50]


def plain_text(text):
    """What the user typed, without Slack's link markup and escaping."""
    text = re.sub(r"<([^<>|]+)\|([^<>]+)>", r"\2", text)
    return html.unescape(re.sub(r"<([^<>]+)>", r"\1", text)).strip()


def answer_blocks(text, buttons=()):
    """The model's answer in Slack's formatting. Links are never clickable and nothing is mentioned."""
    text = escape(text)
    text = re.sub(r"\[([^\]\n]+)\]\(([^)\s]+)\)", r"\1 (\2)", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"*\1*", text)
    text = re.sub(r"^#+ +(.+)$", r"*\1*", text, flags=re.M)
    text = re.sub(r"^( *)[-*] ", r"\1• ", text, flags=re.M)
    parts = []
    while text and len(parts) < 4:
        cut = len(text) if len(text) <= 2900 else max(text.rfind("\n", 0, 2900), 1500)
        parts.append(text[:cut])
        text = text[cut:]
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": p, "verbatim": True}} for p in parts]
    if buttons:
        blocks.append({"type": "actions", "block_id": "buttons-chat", "elements": list(buttons)})
    return blocks


class ChatWorker:
    """Answers questions on its own thread, so the Slack connection never waits for the model."""

    def __init__(self, cfg, make_store, bot_token, call=api, make_chat=None):
        self.cfg, self.make_store, self.bot, self.call = cfg, make_store, bot_token, call
        self.make_chat = make_chat
        self.queue = queue.Queue(maxsize=5)
        threading.Thread(target=self._loop, daemon=True).start()

    def ask(self, channel, text, thread):
        try:
            self.queue.put_nowait((channel, text, thread))
            return True
        except queue.Full:
            return False

    def close(self):
        self.queue.put(None)

    def _loop(self):
        store = self.make_store()
        store.run("DELETE FROM chat WHERE ts<?", time.time() - 90 * 86400)
        if self.make_chat:
            chat = self.make_chat(store)
        else:
            from .chat import Chat      # chat imports this module
            chat = Chat(self.cfg, store)
        while (job := self.queue.get()) is not None:
            try:
                self._answer(store, chat, *job)
            except Exception:       # one bad question must not end the chat
                log.exception("chat error")

    def _answer(self, store, chat, channel, text, thread):
        extra = {"thread_ts": thread} if thread else {}
        ts = self.call("chat.postMessage", self.bot, channel=channel, text="Looking into it…", **extra)["ts"]
        row = None
        try:
            answer, buttons, row = chat.answer(text, thread)
        except (LLMUnavailable, LLMBadOutput) as e:
            log.warning("chat failed: %s", e)
            answer, buttons = f"My local AI is not available: {str(e)[:200]}\n\nCommands still work: type help.", []
        except Exception:
            log.exception("chat error")
            answer, buttons = "Something went wrong while answering. The log has the details.", []
        self.call("chat.update", self.bot, channel=channel, ts=ts, text=escape(answer[:200]),
                  blocks=answer_blocks(answer, buttons))
        if row:
            store.run("UPDATE chat SET slack_ts=? WHERE id=?", ts, row)
            try:
                chat.compact(store.one("SELECT conv FROM chat WHERE id=?", row)["conv"])
            except (LLMUnavailable, LLMBadOutput) as e:
                log.warning("could not condense the conversation: %s", e)


class Listener:
    def __init__(self, store, bot_token, app_token, call=api, run=run_command, connect=WebSocket, ask=None):
        self.ask = ask
        self.store, self.bot, self.app = store, bot_token, app_token
        self.call, self.run, self.connect = call, run, connect
        self.handled = deque(maxlen=200)

    def session(self, stop):
        """One connection, until Slack recycles it (normal, every few hours) or it breaks."""
        ws = self.connect(self.call("apps.connections.open", self.app)["url"])
        try:
            while not stop():
                msg = json.loads(ws.receive())
                if msg.get("type") == "hello":
                    self.store.set("slack_connected", 1)
                if msg.get("type") == "disconnect":
                    return
                if "envelope_id" not in msg:
                    continue
                # Slack resends anything not acknowledged within 3 seconds.
                ws.send(json.dumps({"envelope_id": msg["envelope_id"]}))
                try:
                    self.handle(msg.get("type"), msg.get("payload") or {})
                except (SlackError, KeyError, TypeError, ValueError, IndexError) as e:
                    log.error("Slack message not handled: %s: %s", type(e).__name__, e)
        finally:
            self.store.set("slack_connected", 0)
            ws.close()

    def handle(self, kind, payload):
        if kind == "events_api":
            event = payload["event"]
            if (seen := payload.get("event_id")) in self.handled:
                return
            if seen:
                self.handled.append(seen)
            if event.get("type") == "message" and not event.get("subtype") and not event.get("bot_id"):
                self.message(event)
        elif kind == "interactive" and payload.get("type") == "block_actions":
            self.button(payload)

    def allowed(self, user, channel):
        who = paired(self.store)
        if who and who["user"] == user and who["channel"] == channel:
            return True
        log.warning("ignored a Slack request from an unpaired user or channel")
        return False

    def say(self, channel, text, thread=None):
        extra = {"thread_ts": thread} if thread else {}
        self.call("chat.postMessage", self.bot, channel=channel, text=escape(text[:200]),
                  blocks=[code_block(text)], **extra)

    def message(self, event):
        user, channel, text = event["user"], event["channel"], event.get("text", "")
        if m := re.fullmatch(r"\W*pair\s+([0-9]{6})\W*", text.lower()):
            if try_pairing(self.store, m[1], user, channel):
                self.say(channel, "Paired. Only you can control smartfw, and only in this channel.\n\n" + HELP)
            return
        if not self.allowed(user, channel):
            return
        text, thread = plain_text(text), event.get("thread_ts")
        command = parse_command(text)
        if command:
            log.info("from Slack: %s", " ".join(command))
            _, reply = self.run(command)
        elif m := re.fullmatch(r"remember:?\s+(.+)", text, re.I | re.S):
            # Saved exactly as the owner typed it, without the model in between.
            self.store.add_note(m[1])
            reply = "Noted. I will use this when judging events and answering questions."
        elif text.lower() == "help":
            reply = HELP + ("\n\nOr just ask a question." if self.ask else "")
        elif self.ask and text:
            if self.ask(channel, text, thread):
                return
            reply = "I still have several questions to answer. Please ask again in a moment."
        else:
            reply = "I only know these commands:\n\n" + HELP
        self.say(channel, reply, thread)

    def button(self, payload):
        channel, message = payload["channel"]["id"], payload["message"]
        if not self.allowed(payload["user"]["id"], channel):
            return
        clicked = payload["actions"][0]
        command = parse_command(clicked.get("value", ""))
        if not command:
            return
        log.info("from Slack button: %s", " ".join(command))
        worked, reply = self.run(command)
        if worked:
            self.call("chat.update", self.bot, channel=channel, ts=message["ts"],
                      text=message.get("text", "smartfw"),
                      blocks=without_button(message["blocks"], clicked, reply))
        else:
            self.say(channel, reply)


def listen(cfg, make_store, stop):
    """Stay connected for as long as control is set up. Runs in the agent."""
    store, failures, worker = make_store(), 0, None
    while not stop.is_set():
        bot, app = (secret(BOT_TOKEN), secret(APP_TOKEN)) if paired(store) else ("", "")
        if not (bot and app):
            stop.wait(5)
            continue
        started = time.time()
        if worker is None and cfg.chat:
            worker = ChatWorker(cfg, make_store, bot)
        try:
            Listener(store, bot, app, ask=worker and worker.ask).session(stop.is_set)
            failures = 0
        except Exception as e:      # keep trying whatever happens: this is a background thread
            failures = 1 if time.time() - started > 300 else failures + 1
            log.warning("Slack control disconnected: %s", e if isinstance(e, SlackError) else type(e).__name__)
            stop.wait(min(300, 5 * 2 ** min(failures, 6)))
