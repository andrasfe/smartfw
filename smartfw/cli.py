"""Command line."""
import argparse
import getpass
import json
import logging
import os
import plistlib
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import agent, chat, config, investigate, llm, notify, pf, slackbot
from .store import Store

LABEL = "local.smartfw.agent"
PLIST = Path(f"~/Library/LaunchAgents/{LABEL}.plist").expanduser()
LOG = Path("~/Library/Logs/smartfw.log").expanduser()


def cmd_run(args, cfg):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    agent.run(cfg)


def cmd_status(args, cfg):
    s = Store()
    beat = float(s.get("heartbeat", 0))
    age = time.time() - beat
    print("Agent:     " + ("running" if age < 60 else
                           f"NOT running (last seen {time.ctime(beat)})" if beat else "never started"))
    if start := s.get("learning_started"):
        left = float(start) + cfg.learning_minutes * 60 - time.time()
        print("Baseline:  " + (f"learning, {left / 60:.0f} min left" if left > 0 else "learned"))
    try:
        model, on_demand = llm.pick_model(cfg)
        print(f"LM Studio: ready ({model}{', loads when needed' if on_demand else ''})")
    except llm.LLMUnavailable as e:
        print(f"LM Studio: NOT available: {e}")
    print("Slack:     " + ("set up" if notify.sender(s) else "NOT set up (run: smartfw slack)"))
    if slackbot.paired(s):
        live = age < 60 and s.get("slack_connected") == "1"
        print("           control from Slack: " + ("connected" if live else "NOT connected (see the log)"))
    n = {r["status"]: r["n"] for r in s.rows("SELECT status, count(*) n FROM filters GROUP BY status")}
    waiting = s.one("SELECT count(*) n FROM events WHERE status='pending'")["n"]
    unsent = s.one("SELECT count(*) n FROM outbox WHERE sent=0")["n"]
    print(f"Events:    {waiting} waiting for analysis; {unsent} alert(s) not yet sent to Slack")
    print(f"Filters:   {n.get('active', 0)} active, {n.get('proposed', 0)} waiting for your decision")
    state = pf.installed()
    if state == "no":
        print("Blocking:  NOT set up, alerts only (run: smartfw enable-blocking)")
        return
    print("Blocking:  " + ("set up, automatic for: " + cfg.auto_block if state == "yes" else
                           "helper is OUTDATED (run: smartfw enable-blocking)"))
    saved = pf.saved_blocks()
    if missing := [f for f in _active(s) if " ".join(pf.spec(f)) not in saved]:
        print(f"WARNING:   not in force: filter(s) {', '.join(str(f['id']) for f in missing)}")
    try:
        if saved and not pf.live_rules().strip():
            print("WARNING:   blocks are saved but not loaded; they are reloaded every 2 minutes")
    except pf.PfError as e:
        print(f"WARNING:   cannot read the loaded blocks: {e}")


def cmd_events(args, cfg):
    rows = Store().rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", args.limit)
    if not rows:
        print("No events yet.")
    for r in reversed(rows):
        e = json.loads(r["data"])
        print(f"#{r['id']} {time.strftime('%m-%d %H:%M', time.localtime(r['ts']))} "
              f"score {r['score']} [{r['verdict'] or r['status']}] {e['program']} {notify.endpoint(e)}")
        print(f"    {r['reason'] or '; '.join(e['signals'])}")


def cmd_filters(args, cfg):
    rows = Store().rows("SELECT * FROM filters" + ("" if args.all else
                        " WHERE status IN ('proposed','active')") + " ORDER BY id")
    for r in rows:
        print(f"{r['id']:>4} {r['status']:<9} block {pf.describe(r)}  (event {r['event_id']}: {r['reason']})")
    if not rows:
        print("No filters.")


def _filter(store, fid, *statuses):
    row = store.one("SELECT * FROM filters WHERE id=?", fid)
    if row is None or row["status"] not in statuses:
        raise SystemExit(f"Filter {fid} is {row['status'] if row else 'unknown'}; expected {' or '.join(statuses)}.")
    return row


def _active(store):
    return store.rows("SELECT * FROM filters WHERE status='active' ORDER BY id")


def cmd_approve(args, cfg):
    s = Store()
    for f in [_filter(s, i, "proposed", "rejected", "removed") for i in dict.fromkeys(args.id)]:
        pf.add(f)       # raises, leaving the database unchanged, unless pf accepted it
        s.run("UPDATE filters SET status='active', auto=0 WHERE id=?", f["id"])
        print(f"Blocked {pf.describe(f)}")


def cmd_reject(args, cfg):
    s = Store()
    for i in args.id:
        f = _filter(s, i, "proposed")
        s.run("UPDATE filters SET status='rejected' WHERE id=?", i)
        s.mute_event(f["event_id"])
        print(f"Rejected {i}. This program will not be reported again for this destination.")


def cmd_unblock(args, cfg):
    s = Store()
    for i in args.id:
        f = _filter(s, i, "active")
        pf.remove(f)
        s.run("UPDATE filters SET status='removed' WHERE id=?", i)
        s.mute_event(f["event_id"])     # otherwise it could be blocked again automatically
        print(f"Unblocked {pf.describe(f)}. This program will not be reported again for this destination.")


def cmd_off(args, cfg):
    s = Store()
    pf.clear()
    s.run("UPDATE filters SET status='removed' WHERE status='active'")
    print("All smartfw blocks removed. New ones can still be added automatically; "
          "to stop that, run: smartfw disable-blocking")


def cmd_enable_blocking(args, cfg):
    print("Installing the firewall helper. macOS will ask for your password.")
    pf.enable(getpass.getuser(), args.allow_slack_unblock)
    print("Installed. Checking that it really blocks (example.com, for a few seconds) ...")
    pf.prove()
    print(f"Blocking works. Automatic blocking: {cfg.auto_block}")


def cmd_check_blocking(args, cfg):
    pf.prove()
    print("Blocking works.")


def cmd_disable_blocking(args, cfg):
    pf.disable()
    Store().run("UPDATE filters SET status='removed' WHERE status='active'")
    print("All blocks and the firewall helper are removed. smartfw now only alerts.")


def cmd_investigate(args, cfg):
    if args.event_id is None:
        prompt, name = investigate.HEALTH.format(rules=investigate.RULES), "smartfw health"
    else:
        prompt, name = investigate.event_prompt(Store(), args.event_id), f"smartfw event {args.event_id}"
    command = investigate.claude_command(prompt, name)
    print("Opening Claude Code. The event details go to Anthropic, unlike the local AI's analysis.", flush=True)
    os.chdir(config.LAUNCHER.parent.parent)
    os.execv(command[0], command)


def cmd_ask(args, cfg):
    s = Store()
    c = chat.Chat(cfg, s)
    text, buttons, _ = c.answer(" ".join(args.question), conv="terminal")
    print(text)
    for b in buttons:
        print(f"  -> {b['text']['text']}: smartfw {b['value']}")
    c.compact("terminal")


def cmd_notes(args, cfg):
    rows = Store().rows("SELECT * FROM notes WHERE status='saved' ORDER BY id")
    print("\n".join(f"{r['id']:>3}  {r['text']}" for r in rows) or "No notes.")


def cmd_remember(args, cfg):
    Store().add_note(" ".join(args.note))
    print("Noted.")


def cmd_keep(args, cfg):
    s = Store()
    if not s.run("UPDATE notes SET status='saved' WHERE id=? AND status='offered'", args.id).rowcount:
        raise SystemExit(f"There is no offered note {args.id}.")
    print("Saved: " + s.one("SELECT text FROM notes WHERE id=?", args.id)["text"])


def cmd_forget(args, cfg):
    if not Store().run("DELETE FROM notes WHERE id=?", args.id).rowcount:
        raise SystemExit(f"There is no note {args.id}.")
    print("Forgotten.")


def cmd_mute(args, cfg):
    s = Store()
    ev = s.one("SELECT app FROM events WHERE id=?", args.event_id)
    if ev is None:
        raise SystemExit(f"No event {args.event_id}.")
    s.run("INSERT OR IGNORE INTO mutes VALUES(?,'',0)", ev["app"])
    print(f"Ignoring everything from {ev['app']}")


def cmd_health(args, cfg):
    rows = Store().rows("SELECT * FROM health WHERE state!='over' ORDER BY id")
    current = [r for r in rows if r["state"] == "open"]
    if not cfg.health:
        print("Health alerts are turned off in the settings.")
    elif not current:
        print("No problems found with this Mac.")
    for r in current:
        print(f"#{r['id']} {r['title']} (since {time.strftime('%m-%d %H:%M', time.localtime(r['since']))})\n   {r['detail']}")
    if quiet := [f"#{r['id']} {r['title']}" for r in rows if r["state"] == "quiet"]:
        print("Not reported, as you asked: " + "; ".join(quiet))


def _set_health(number, state):
    s = Store()
    if not s.run("UPDATE health SET state=?, alerted=0 WHERE id=?", state, number).rowcount:
        raise SystemExit(f"No health problem {number}.")
    return s.one("SELECT title FROM health WHERE id=?", number)["title"]


def cmd_quiet(args, cfg):
    print(f"Will not report this again: {_set_health(args.id, 'quiet')}. Undo: watch {args.id}")


def cmd_watch(args, cfg):
    print(f"Will report this again if it happens: {_set_health(args.id, 'over')}")


def cmd_slack(args, cfg):
    url = getpass.getpass("Slack incoming webhook URL (hidden): ").strip()
    if not url.startswith("https://hooks.slack.com/"):
        raise SystemExit("That is not a Slack webhook URL (https://hooks.slack.com/...).")
    try:
        notify.post_slack(url, notify.notice("smartfw is connected. Alerts will arrive here."))
    except OSError as e:
        raise SystemExit(f"Slack refused the message, so nothing was saved: {e}")
    config.save_secret(config.WEBHOOK, url)
    print("Saved to your Keychain. A test message is in Slack.")


def _token(prompt, prefix):
    value = getpass.getpass(prompt).strip()
    if not value.startswith(prefix):
        raise SystemExit(f"That is not the right token: it should start with {prefix}")
    return value


def cmd_slack_control(args, cfg):
    s = Store()
    if args.off:
        s.set("slack_control", "null")
        print("Control from Slack is off. Alerts continue through the webhook.")
        return
    print("See 'Control from Slack' in README.md for where to find these. Input is hidden.")
    bot = _token("Bot token (xoxb-...): ", "xoxb-")
    slackbot.api("auth.test", bot)
    app = _token("App-level token (xapp-...): ", "xapp-")
    slackbot.api("apps.connections.open", app)
    config.save_secret(config.BOT_TOKEN, bot)
    config.save_secret(config.APP_TOKEN, app)
    s.set("slack_control", "null")
    code = slackbot.start_pairing(s)
    print(f"\nTokens work. In your private smartfw channel in Slack, send these two messages:\n\n"
          f"    /invite @smartfw\n    pair {code}\n\nWaiting (up to 10 minutes) ...", flush=True)

    def serve():
        mine = Store()
        while not slackbot.paired(mine):
            try:
                slackbot.Listener(mine, bot, app).session(lambda: slackbot.paired(mine))
            except slackbot.SlackError as e:
                print(f"  reconnecting: {e}", flush=True)
                time.sleep(3)
    threading.Thread(target=serve, daemon=True).start()
    until = time.time() + slackbot.PAIR_SECONDS
    while time.time() < until:
        if slackbot.paired(s):
            time.sleep(3)       # let the confirmation reach Slack
            if PLIST.exists():  # the agent may still be using earlier tokens
                subprocess.run(["/bin/launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LABEL}"],
                               capture_output=True)
            print("Paired. Try sending: status")
            return
        time.sleep(1)
    raise SystemExit("Nobody sent the code in time. Run this again for a new one.")


def cmd_test(args, cfg):
    """A made-up reverse shell through the real AI and Slack, using a throwaway database."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with tempfile.TemporaryDirectory() as d:
        s = Store(Path(d) / "test.db")
        for score, data in (
            (12, {"kind": "outbound", "program": "/private/tmp/.cache/updater", "pid": 4242,
                  "parent": "/bin/bash", "signature": "unsigned", "signer": "", "proto": "tcp",
                  "remote_addr": "203.0.113.66", "remote_port": 4444, "local_port": 51000,
                  "bytes_in": 900, "bytes_out": 48000,
                  "signals": ["program runs from a temporary or download folder",
                              "program is not code-signed",
                              "port 4444 is often used by remote shells, Tor, IRC or miners"]}),
            (3, {"kind": "outbound", "program": "/opt/homebrew/bin/git-lfs", "pid": 4243,
                 "parent": "/opt/homebrew/bin/git", "signature": "adhoc", "signer": "", "proto": "tcp",
                 "remote_addr": "140.82.112.3", "remote_port": 443, "local_port": 51001,
                 "bytes_in": 90000, "bytes_out": 2000,
                 "signals": ["first time this program has contacted the internet",
                             "program has only an ad-hoc signature"]})):
            s.add_event(time.time(), str(score), data["program"], score, data)
        model, on_demand = llm.pick_model(cfg)
        print(f"Asking {model}{' (loading it first)' if on_demand else ''} ...")
        started = time.time()
        agent.Analyst(cfg, s, blocking=lambda: "no").run_batch()     # never really block
        print(f"Analysis took {time.time() - started:.0f}s")
        for f in s.rows("SELECT * FROM filters"):
            print(f"AI asked to block {pf.describe(f)}: {f['reason']}")
        row = s.one("SELECT payload FROM outbox ORDER BY id DESC")
        if row is None:
            raise SystemExit("FAILED: no alert was produced for an obvious reverse shell.")
        payload = json.loads(row["payload"])
        payload["text"] = "[TEST] " + payload["text"]
        payload["blocks"].insert(0, notify._plain("TEST: made-up activity. Real alerts also have buttons or commands."))
        payload = notify.route(payload, False)      # buttons would act on real blocks
        payload["blocks"] = [b for b in payload["blocks"] if not b.get("block_id", "").startswith("typed-")]
        if send := notify.sender(Store()):
            send(payload)
            print("Test alert sent to Slack.")
        else:
            print("Slack is not set up, so the alert was not sent. Run: smartfw slack")


def cmd_install(args, cfg):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps({
        "Label": LABEL, "ProgramArguments": [sys.executable, str(config.LAUNCHER), "run"],
        "RunAtLoad": True, "KeepAlive": True, "ProcessType": "Background",
        "StandardOutPath": str(LOG), "StandardErrorPath": str(LOG)}))
    domain = f"gui/{os.getuid()}"
    subprocess.run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"], capture_output=True)
    for _ in range(10):     # bootout finishes asynchronously
        r = subprocess.run(["/bin/launchctl", "bootstrap", domain, str(PLIST)],
                           capture_output=True, text=True)
        if r.returncode == 0:
            print(f"Running, and will start at login. Log: {LOG}")
            return
        time.sleep(0.5)
    raise SystemExit(f"launchctl failed: {r.stderr.strip()}")


def cmd_uninstall(args, cfg):
    subprocess.run(["/bin/launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True)
    PLIST.unlink(missing_ok=True)
    print("Agent stopped and removed. Existing blocks stay. To remove them: smartfw disable-blocking")


def main(argv=None):
    p = argparse.ArgumentParser(prog="smartfw", description="AI-assisted network watcher for macOS")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, text):
        c = sub.add_parser(name, help=text)
        c.set_defaults(fn=fn)
        return c
    add("slack", cmd_slack, "connect Slack (stores the webhook in your Keychain)")
    add("slack-control", cmd_slack_control, "control smartfw from Slack").add_argument(
        "--off", action="store_true", help="stop accepting commands from Slack")
    add("test", cmd_test, "send made-up suspicious activity through the AI and Slack")
    add("install", cmd_install, "run in the background from now on")
    add("uninstall", cmd_uninstall, "stop running in the background")
    add("run", cmd_run, "run in this terminal")
    add("status", cmd_status, "show health")
    add("events", cmd_events, "list recent events").add_argument("-n", "--limit", type=int, default=20)
    add("ask", cmd_ask, "ask the chatbot a question").add_argument("question", nargs="+")
    add("remember", cmd_remember, "save a note about your setup").add_argument("note", nargs="+")
    add("notes", cmd_notes, "list your notes")
    add("keep", cmd_keep, "save a note the chatbot offered").add_argument("id", type=int)
    add("forget", cmd_forget, "delete a note").add_argument("id", type=int)
    add("investigate", cmd_investigate, "look into an event, or smartfw itself, with Claude Code").add_argument(
        "event_id", type=int, nargs="?")
    add("filters", cmd_filters, "list proposed and active blocks").add_argument("--all", action="store_true")
    add("approve", cmd_approve, "apply proposed blocks").add_argument("id", type=int, nargs="+")
    add("reject", cmd_reject, "decline proposed blocks").add_argument("id", type=int, nargs="+")
    add("unblock", cmd_unblock, "remove active blocks (asks for your password)").add_argument("id", type=int, nargs="+")
    add("enable-blocking", cmd_enable_blocking, "allow blocking, including automatic (asks for your password)").add_argument(
        "--allow-slack-unblock", action="store_true", help="also let blocks be removed without your password")
    add("check-blocking", cmd_check_blocking, "prove that blocking works, using example.com")
    add("disable-blocking", cmd_disable_blocking, "remove all blocks and go back to alerts only")
    add("off", cmd_off, "remove all blocks")
    add("mute", cmd_mute, "ignore the program behind an event").add_argument("event_id", type=int)
    add("health", cmd_health, "list problems with the Mac itself")
    add("quiet", cmd_quiet, "never report a health problem again").add_argument("id", type=int)
    add("watch", cmd_watch, "report a silenced health problem again").add_argument("id", type=int)
    args = p.parse_args(argv)
    if os.geteuid() == 0:
        raise SystemExit("Run smartfw as yourself, without sudo. It asks for your password when it needs it.")
    try:
        return args.fn(args, config.load())
    except (config.ConfigError, pf.PfError, llm.LLMUnavailable, slackbot.SlackError) as e:
        raise SystemExit(f"Error: {e}")
