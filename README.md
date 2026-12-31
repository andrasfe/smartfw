# smartfw

A network watcher for macOS. It spots unusual connections, has a local model in
[LM Studio](https://lmstudio.ai) judge them, alerts you in Slack, and blocks the malicious ones.

    nettop (every 2s) -> scoring rules -> batches -> LM Studio -> pf block -> Slack alert

Needs macOS and Python 3.11+. No packages to install.

## Setup

1. In LM Studio, load a model and start the local server (port 1234).
2. In Slack, create an [incoming webhook](https://api.slack.com/messaging/webhooks) and copy its URL.
3. Run:

       ./bin/smartfw slack      # paste the webhook; it is stored in your Keychain
       ./bin/smartfw test       # made-up reverse shell -> AI -> Slack
       ./bin/smartfw install    # run in the background, now and at login
       ./bin/smartfw enable-blocking   # optional; without it, smartfw only alerts

For the first hour it learns which programs, ports and listeners are normal. Clearly risky
activity is still reported during that time. Anything already on the Mac then counts as normal.

## Automatic blocking

After `enable-blocking`, an address or port is blocked without asking only when the AI calls the
event malicious with high confidence **and** the scoring rules rate it urgent. Slack tells you,
with the command to undo it. Everything else the AI flags waits for your `approve` or `reject`.
At most 10 automatic blocks are made per hour. Blocks come back after a restart.

`auto_block` in the settings can be `"malicious"` (default), `"suspicious"` (block everything the
AI flags; expect it to break things now and then) or `"off"`.

## Control from Slack

Adds buttons to alerts, and lets you type `status`, `events`, `filters`, `approve 7`, `reject 7`,
`unblock 7`, `mute 12` or `off` in the channel. The channel must be private.

1. At [api.slack.com/apps](https://api.slack.com/apps), open your app, then **App Manifest**.
   Replace everything with the contents of `slack-manifest.json` and save.
2. **Install App**: reinstall to your workspace, choosing the same channel. Copy the
   **Bot User OAuth Token** (`xoxb-`).
3. **Basic Information > App-Level Tokens**: generate one with the scope `connections:write`.
   Copy it (`xapp-`).
4. Run `./bin/smartfw slack-control`, paste both, and send the two messages it shows in Slack.

### Asking questions

Anything that is not a command is answered by the local model: "anything odd today?", "what is
using the most data?", or, in an alert's thread, "what is this?". It also answers questions about
the Mac itself: "how is my Mac doing?", "why is it slow?", "what is filling the disk?", "what keeps
crashing?", "which Bluetooth devices are connected?". `./bin/smartfw ask "..."` does the
same in Terminal. The model can only look things up and offer buttons; nothing changes until you
press one. Questions and answers pass through Slack, but the thinking happens on your Mac.

For the Mac it can only read (`smartfw/mac.py`). It picks from a fixed list of commands whose arguments
are checked; there is no shell, and nearly all run in a sandbox that cannot write files or reach the
network. It sees file names and sizes, not file contents or program arguments. Its answers go to
Slack, so they can include names of files, apps and devices. macOS keeps some folders (Mail, Messages)
closed to it.

`remember node on port 9229 is my dev server` saves a note. Notes guide both the answers and how
future events are judged. Only you can save them, because automatic memory could be poisoned by
text an attacker puts in a file or host name.

How it keeps the model's context small (`smartfw/chat.py`): facts are looked up when needed and
dropped after the answer, each thread is its own conversation, and older turns are condensed into a
summary. `chat = false` in the settings turns the chatbot off.

Only your Slack user, in that channel, is obeyed. Removing blocks from Slack also needs
`./bin/smartfw enable-blocking --allow-slack-unblock`, because it means blocks can be removed
without your password, including by other software running as you. `slack-control --off` undoes
the pairing.

## Health alerts

Every 5 minutes fixed rules, not the AI, check the Mac itself. You get one message when:

- less than 50 GB of disk is free, and again below 10 GB;
- memory runs short, or heat makes macOS slow the Mac down;
- one program fills a CPU core for an hour;
- an app or a part of macOS crashes 3 times in a day, or the whole Mac crashes.

Press **Don't tell me again** to silence one, or reply in its thread to ask about it. Settings:
`health_disk_gb`, `health_cpu_minutes`, and `health = false` to turn this off.

## Daily use

| Command | Effect |
|---|---|
| `smartfw status` | Is everything working? |
| `smartfw events` | Recent events with the AI's verdicts |
| `smartfw investigate 12` | Look into event 12 with Claude Code on this Mac |
| `smartfw investigate` | Find out what is wrong with smartfw itself |
| `smartfw filters` | Proposed and active blocks |
| `smartfw approve 7` | Apply block 7 |
| `smartfw reject 7` | Decline it, and stop reporting that program and destination |
| `smartfw unblock 7` / `smartfw off` | Remove one block / all blocks (asks for your password) |
| `smartfw check-blocking` | Prove that blocking works, using example.com |
| `smartfw disable-blocking` | Remove all blocks and the helper; alerts only |
| `smartfw mute 12` | Ignore the program behind event 12 |
| `smartfw health` | Problems with the Mac itself |
| `smartfw quiet 4` / `smartfw watch 4` | Stop / resume reporting health problem 4 |
| `smartfw uninstall` | Stop running in the background |

## What gets sent to the AI

Shell tools and unsigned programs on the network, programs in temporary or download folders,
risky ports (remote shells, Tor, IRC, miners), first-time programs, ports and listeners, incoming
connections from the internet, network sweeps, port scans, and large uploads.

## Limits

- **Blocking follows detection.** Expect 10 to 60 seconds between a connection and its block.
- **A block does not stop or remove the program.** Malware can switch to another address.
- **Blocks are by address and port, for the whole Mac.** pf cannot block a single program.
- **It takes a snapshot every 2 seconds**, so shorter connections can be missed.
- **It sees who talks to whom, not content.** Malware using HTTPS from a trusted, signed program
  will look normal.

## Safety and privacy

- The agent runs without root. Blocking goes through a small root-owned helper
  (`libexec/smartfw-pf`) that accepts only plain addresses and ports. A sudoers rule lets your
  account *add* blocks without a password; removing them needs it. So other software running as
  you could add unwanted blocks, but not lift any.
- The AI can only name an observed event and a scope. It never supplies an address, and your
  gateway, DNS servers and own addresses cannot be proposed.
- Activity goes only to LM Studio on this Mac; a non-local `llm_url` is refused unless you allow it.
  Alerts, which include program paths and addresses, go to Slack. Looking up host names sends the
  flagged addresses to your DNS server.
- `smartfw investigate` is the exception: it sends the event, and what Claude reads while looking
  into it, to Anthropic. It runs only when you start it, and Claude asks before changing anything.
- If the AI is down, urgent events are still sent, marked as not reviewed. If Slack is down,
  alerts are retried for a day and shown as desktop notifications.

## Settings

Optional, in `~/.config/smartfw/config.toml`. All settings are in `smartfw/config.py`. For example:

    llm_fallback_model = "qwen/qwen4-35b-a3b"
    learning_minutes = 240
    report_score = 4                    # default 3; higher is quieter
    never_block = ["192.168.0.0/16"]

By default smartfw uses whichever model is loaded. LM Studio unloads idle models, so set
`llm_fallback_model`: it is loaded only when nothing else is, and unloaded after 10 idle minutes.
Without it, analysis waits until you load a model. `llm_model` always uses that one model.

Run `install` again after changing settings. Tests: `python3 -m unittest discover -s tests`
