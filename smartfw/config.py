"""Settings: defaults below, overridden by ~/.config/smartfw/config.toml."""
import getpass
import ipaddress
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlparse

CONFIG_PATH = Path("~/.config/smartfw/config.toml").expanduser()
DATA_DIR = Path("~/Library/Application Support/smartfw").expanduser()
LAUNCHER = Path(__file__).resolve().parent.parent / "bin" / "smartfw"
# Credentials live in the Keychain, not in the config file. These are their item names.
WEBHOOK = "smartfw-slack-webhook"
BOT_TOKEN = "smartfw-slack-bot-token"
APP_TOKEN = "smartfw-slack-app-token"


class ConfigError(Exception):
    pass


@dataclass
class Config:
    poll_seconds: float = 2.0
    learning_minutes: float = 60.0
    # Detection
    report_score: int = 3        # events at or above this go to the AI
    urgent_score: int = 5        # skip the batch wait; alert even if the AI is down
    sweep_hosts: int = 25        # distinct hosts in 60s that count as a sweep
    scan_ports: int = 15         # distinct ports on one host in 60s
    upload_mb: int = 100
    max_events_per_app_hour: int = 10
    # Batching
    batch_seconds: float = 60.0
    batch_max: int = 20
    # LM Studio
    llm_url: str = "http://localhost:1234"
    llm_model: str = ""          # empty: whichever model is loaded
    llm_fallback_model: str = "" # loaded on demand, only when no model is loaded
    llm_fallback_ttl: int = 600  # seconds idle before LM Studio unloads it again
    llm_timeout: float = 300.0
    llm_max_tokens: int = 8000
    allow_remote_llm: bool = False
    # Blocking without asking: "malicious" (the AI is highly confident and the event is urgent),
    # "suspicious" (everything the AI flags; expect wrong blocks) or "off"
    auto_block: str = "malicious"
    auto_block_max_hour: int = 10
    # Problems with the Mac itself
    health: bool = True
    health_disk_gb: float = 50          # tell me below this much free space, and again below a fifth of it
    health_cpu_minutes: float = 60      # tell me when a program fills a CPU core for this long
    # Chatbot in Slack
    chat: bool = True
    chat_context_tokens: int = 24000    # most to send per question; more is slower
    chat_idle_hours: float = 6.0        # quiet time after which the channel starts a new conversation
    # Never offered as block targets, in addition to your gateway and DNS servers
    never_block: list = field(default_factory=list)


def load(path=CONFIG_PATH):
    raw = {}
    if path.exists():
        try:
            raw = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"{path}: {e}") from e
    known = {f.name: f for f in fields(Config)}
    if unknown := set(raw) - set(known):
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(sorted(unknown))}")
    cfg = Config(**raw)
    for name in known:
        default, value = getattr(Config(), name), getattr(cfg, name)
        numeric = isinstance(default, (int, float)) and not isinstance(default, bool)
        ok = (isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0) \
            if numeric and name != "learning_minutes" else \
            (isinstance(value, (int, float)) and value >= 0) if numeric else \
            isinstance(value, type(default))
        if not ok:
            raise ConfigError(f"{path}: bad value for {name}: {value!r}")
    if cfg.auto_block not in ("off", "malicious", "suspicious"):
        raise ConfigError(f"{path}: auto_block must be off, malicious or suspicious")
    try:
        for net in cfg.never_block:
            ipaddress.ip_network(net, strict=False)
    except ValueError as e:
        raise ConfigError(f"{path}: never_block: {e}") from e
    host = urlparse(cfg.llm_url).hostname
    if host not in ("localhost", "127.0.0.1", "::1") and not cfg.allow_remote_llm:
        raise ConfigError(
            f"llm_url points at {host}, so your network activity would leave this Mac. "
            "Set allow_remote_llm = true if that is intended.")
    return cfg


def secret(service):
    if value := os.environ.get(service.upper().replace("-", "_")):
        return value.strip()
    r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", service, "-w"],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def save_secret(service, value):
    if not re.fullmatch(r"[A-Za-z0-9:/._-]+", value):
        raise ConfigError("that contains characters a Slack credential never has")
    # Fed through stdin so the secret does not appear in the process list.
    command = f'add-generic-password -U -a "{getpass.getuser()}" -s "{service}" -w "{value}"\n'
    r = subprocess.run(["/usr/bin/security", "-i"], input=command, capture_output=True, text=True)
    if secret(service) != value:
        raise ConfigError(f"could not save to the Keychain: {r.stderr.strip()}")

