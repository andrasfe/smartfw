"""Slack alerts through an incoming webhook, with a desktop notification as fallback."""
import html
import json
import logging
import subprocess
import time
import urllib.request
from pathlib import Path

from . import slackbot
from .config import BOT_TOKEN, LAUNCHER, WEBHOOK, secret
from .pf import describe

log = logging.getLogger("smartfw")
ICONS = {"malicious": "🔴", "suspicious": "🟠", "unassessed": "⚪"}


def command(args):
    path = str(LAUNCHER).replace(str(Path.home()), "~", 1)
    return f"{path} {args}"


def _escape(text):
    return slackbot.escape(text).replace("`", "'")


def _mrkdwn(text):
    # verbatim stops Slack turning attacker-controlled names into links or mentions
    return {"type": "section", "text": {"type": "mrkdwn", "text": text[:2900], "verbatim": True}}


def _plain(text):
    return {"type": "section", "text": {"type": "plain_text", "text": text[:2900], "emoji": False}}


def endpoint(event):
    if event["kind"] == "listener":
        return f"listening on port {event['local_port']}/{event['proto']}"
    host = f" ({event['hostname']})" if event.get("hostname") else ""
    arrow = "from" if event["kind"] == "inbound" else "to"
    port = event["local_port"] if event["kind"] == "inbound" else event["remote_port"]
    return f"{arrow} {event['remote_addr']}{host}, port {port}/{event['proto']}"


def _button(label, value, style=None, confirm=None):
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


def alert(title, summary, items):
    """items: (event, verdict, confidence, reason, filters).

    Holds both buttons and typed commands; route() keeps the kind that will work.
    """
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}}]
    if summary:
        blocks.append(_plain(summary))
    for event, verdict, confidence, reason, filters in items[:7]:
        eid = event["event_id"]
        name = event["program"].rsplit("/", 1)[-1]
        sure = f" ({confidence} confidence)" if confidence else ""
        blocks.append({"type": "divider"})
        blocks.append(_mrkdwn(
            f"{ICONS.get(verdict, '⚪')} *{verdict.capitalize()}*{sure} · event {eid}\n"
            f"`{_escape(name)}` (pid {event['pid']}) {_escape(endpoint(event))}\n"
            f"`{_escape(event['program'])}` · signature: {_escape(event['signature'])}"))
        blocks.append(_plain(reason))
        lines, commands, buttons = [], [], []
        for f in filters[:3]:
            what, fid = describe(f), f["id"]
            if f["state"] in ("blocked", "active"):
                word = "Blocked automatically" if f["state"] == "blocked" else "Already blocked"
                lines.append(f"🛡 *{word}:* {_escape(what)} (block {fid})")
                commands.append(f"Undo: `{command('unblock %d' % fid)}`")
                buttons.append(_button(f"Unblock {fid}", f"unblock {fid}", confirm=f"Allow {what} again?"))
                continue
            if f.get("error"):
                lines.append(f"⚠️ Automatic block failed: {_escape(f['error'])}")
            lines.append(f"*Block {_escape(what)}?* (block {fid})")
            commands += [f"Approve: `{command('approve %d' % fid)}`", f"Reject: `{command('reject %d' % fid)}`"]
            buttons += [_button(f"Block ({fid})", f"approve {fid}", "danger"),
                        _button(f"Don't block ({fid})", f"reject {fid}")]
        if lines:
            blocks.append(_mrkdwn("\n".join(lines)))
        commands.append(f"Ask Claude: `{command('investigate %d' % eid)}`")
        buttons.append(_button("Mute program", f"mute {eid}",
                               confirm=f"Never report {name} again, whatever it does?"))
        blocks.append({**_mrkdwn("\n".join(commands)), "block_id": f"typed-{eid}"})
        blocks.append({"type": "actions", "block_id": f"buttons-{eid}", "elements": buttons})
    if len(items) > 7:
        blocks.append(_plain(f"{len(items) - 7} more: see the events command"))
    return {"text": _escape(f"{title}: {summary}"[:300]), "blocks": blocks}


def route(payload, buttons):
    unwanted = "typed-" if buttons else "buttons-"
    return {**payload, "blocks": [b for b in payload["blocks"]
                                  if not b.get("block_id", "").startswith(unwanted)]}


def sender(store):
    """How to reach Slack: as the paired bot, else by webhook, else None."""
    who = slackbot.paired(store)
    if who and (token := secret(BOT_TOKEN)):
        return lambda p: slackbot.api("chat.postMessage", token, channel=who["channel"], **route(p, True))
    if url := secret(WEBHOOK):
        return lambda p: post_slack(url, route(p, False))
    return None


def notice(text):
    return {"text": text, "blocks": [_plain(text)]}


def post_slack(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()


def desktop(text):
    # Passed as an argument, never spliced into the script.
    script = ("on run argv\ndisplay notification (item 1 of argv) "
              "with title \"smartfw\" sound name \"Basso\"\nend run")
    subprocess.run(["/usr/bin/osascript", "-e", script, text[:200]], capture_output=True, timeout=15)


def deliver(store, make_sender=sender):
    """Send queued alerts. Unsent ones stay queued and are retried."""
    pending = store.rows("SELECT * FROM outbox WHERE sent=0 ORDER BY id LIMIT 20")
    if not pending:
        return
    send = make_sender(store)
    for row in pending:
        payload = json.loads(row["payload"])
        try:
            if not send:
                raise slackbot.SlackError("Slack is not set up")
            send(payload)
        except Exception as e:      # network, HTTP or setup problem: fall back to the desktop
            # Other exceptions may quote the webhook URL, which is a secret.
            log.warning("Slack alert %d not delivered: %s", row["id"],
                        e if isinstance(e, slackbot.SlackError) else type(e).__name__)
            if store.get("desktop_shown", "0") < f"{row['id']:012d}":
                desktop(html.unescape(payload["text"]))
                store.set("desktop_shown", f"{row['id']:012d}")
            if time.time() - row["ts"] > 86400:
                store.run("UPDATE outbox SET sent=-1 WHERE id=?", row["id"])
            continue
        store.run("UPDATE outbox SET sent=1 WHERE id=?", row["id"])
