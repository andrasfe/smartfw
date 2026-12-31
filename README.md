# smartfw

A network watcher for macOS. It spots unusual connections, has a local model in
[LM Studio](https://lmstudio.ai) judge them, alerts you in Slack, and blocks what you approve.

    nettop (every 2s) -> scoring rules -> batches -> LM Studio -> Slack alert -> you approve -> pf block

Needs macOS and Python 3.11+. No packages to install.

## Setup

1. In LM Studio, load a model and start the local server (port 1234).
2. In Slack, create an [incoming webhook](https://api.slack.com/messaging/webhooks) and copy its URL.
3. Run:

       ./bin/smartfw slack      # paste the webhook; it is stored in your Keychain
       ./bin/smartfw test       # made-up reverse shell -> AI -> Slack
       ./bin/smartfw install    # run in the background, now and at login

For the first hour it learns which programs, ports and listeners are normal. Clearly risky
activity is still reported during that time. Anything already on the Mac then counts as normal.

## Daily use

| Command | Effect |
|---|---|
| `smartfw status` | Is everything working? |
| `smartfw events` | Recent events with the AI's verdicts |
| `smartfw filters` | Proposed and active blocks |
| `smartfw approve 7` | Apply block 7 (asks for sudo) |
| `smartfw reject 7` | Decline it, and stop reporting that program and destination |
| `smartfw unblock 7` / `smartfw off` | Remove one block / all blocks |
| `smartfw apply` | Reload blocks after a restart |
| `smartfw mute 12` | Ignore the program behind event 12 |
| `smartfw uninstall` | Stop running in the background |

## What gets sent to the AI

Shell tools and unsigned programs on the network, programs in temporary or download folders,
risky ports (remote shells, Tor, IRC, miners), first-time programs, ports and listeners, incoming
connections from the internet, network sweeps, port scans, and large uploads.

## Limits

- **It alerts; it does not block by itself.** Nothing is blocked until you run `approve`.
- **Blocks are by address and port, for the whole Mac.** pf cannot block a single program.
- **It takes a snapshot every 2 seconds**, so shorter connections can be missed.
- **It sees who talks to whom, not content.** Malware using HTTPS from a trusted, signed program
  will look normal.
- **Blocks are lost at restart.** Slack reminds you to run `smartfw apply`.

## Safety and privacy

- The agent runs without root. Only commands that change blocks use sudo.
- The AI can only name an observed event and a scope. It never supplies an address, and your
  gateway, DNS servers and own addresses cannot be proposed.
- Activity goes only to LM Studio on this Mac; a non-local `llm_url` is refused unless you allow it.
  Alerts, which include program paths and addresses, go to Slack. Looking up host names sends the
  flagged addresses to your DNS server.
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
