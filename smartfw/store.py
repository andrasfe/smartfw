"""SQLite state. Each thread or command opens its own Store."""
import json
import sqlite3
import time

from .config import DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS seen(kind TEXT, key TEXT, ts REAL, PRIMARY KEY(kind, key));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, dedupe TEXT, app TEXT, score INTEGER,
  data TEXT, status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0,
  verdict TEXT, confidence TEXT, reason TEXT);
CREATE INDEX IF NOT EXISTS events_dedupe ON events(dedupe, ts);
CREATE INDEX IF NOT EXISTS events_status ON events(status);
CREATE TABLE IF NOT EXISTS filters(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, event_id INTEGER, kind TEXT, proto TEXT,
  addr TEXT, port INTEGER, reason TEXT, status TEXT DEFAULT 'proposed',
  auto INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS mutes(app TEXT, addr TEXT, port INTEGER, UNIQUE(app, addr, port));
CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, payload TEXT, sent INTEGER DEFAULT 0,
  events TEXT, slack_ts TEXT);
CREATE TABLE IF NOT EXISTS health(
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, title TEXT, detail TEXT, state TEXT,
  since REAL, alerted REAL);
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, text TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS chat(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, conv TEXT, role TEXT, content TEXT, slack_ts TEXT);
CREATE INDEX IF NOT EXISTS chat_conv ON chat(conv, id);
CREATE TABLE IF NOT EXISTS chat_summaries(conv TEXT PRIMARY KEY, text TEXT, upto INTEGER);
"""


class Store:
    def __init__(self, path=None):
        if path is None:
            DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = DATA_DIR / "state.db"
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        for table, column in (("filters", "auto INTEGER DEFAULT 0"), ("outbox", "events TEXT"),
                              ("outbox", "slack_ts TEXT")):     # added after the first version
            if column.split()[0] not in {r["name"] for r in self.rows(f"PRAGMA table_info({table})")}:
                self.run(f"ALTER TABLE {table} ADD COLUMN {column}")

    def rows(self, sql, *args):
        return self.db.execute(sql, args).fetchall()

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def run(self, sql, *args):
        return self.db.execute(sql, args)

    def get(self, key, default=None):
        row = self.one("SELECT value FROM meta WHERE key=?", key)
        return row["value"] if row else default

    def set(self, key, value):
        self.run("INSERT OR REPLACE INTO meta VALUES(?,?)", key, str(value))

    def mark_seen(self, kind, key):
        """Record a sighting; True if it is the first one."""
        return self.run("INSERT OR IGNORE INTO seen VALUES(?,?,?)",
                        kind, key, time.time()).rowcount == 1

    def is_muted(self, app, addr, port):
        return self.one(
            "SELECT 1 FROM mutes WHERE app=? AND (addr='' OR (addr=? AND port=?))",
            app, addr, port) is not None

    def mute_event(self, event_id):
        """Stop reporting this event's program for this event's destination."""
        ev = self.one("SELECT app, data FROM events WHERE id=?", event_id)
        e = json.loads(ev["data"])
        self.run("INSERT OR IGNORE INTO mutes VALUES(?,?,?)", ev["app"], e["remote_addr"],
                 e["remote_port"] or e["local_port"])

    def add_event(self, now, dedupe, app, score, data):
        return self.run("INSERT INTO events(ts,dedupe,app,score,data) VALUES(?,?,?,?,?)",
                        now, dedupe, app, score, json.dumps(data)).lastrowid

    def queue_alert(self, payload, event_ids=()):
        self.run("INSERT INTO outbox(ts,payload,events) VALUES(?,?,?)", time.time(),
                 json.dumps(payload), json.dumps(list(event_ids)))

    def propose_filter(self, event_id, f, reason):
        """Returns (id, status), reusing an identical filter that is already proposed or active."""
        same = self.one("SELECT id, status FROM filters WHERE kind=? AND proto=? AND addr=? AND port=? "
                        "AND status IN ('proposed','active')", f["kind"], f["proto"], f["addr"], f["port"])
        if same:
            return same["id"], same["status"]
        return self.run("INSERT INTO filters(ts,event_id,kind,proto,addr,port,reason) VALUES(?,?,?,?,?,?,?)",
                        time.time(), event_id, f["kind"], f["proto"], f["addr"], f["port"],
                        reason).lastrowid, "proposed"

    def add_note(self, text, status="saved"):
        text = " ".join(str(text).split())[:250]
        if not text:
            raise ValueError("empty note")
        return self.run("INSERT INTO notes(ts,text,status) VALUES(?,?,?)", time.time(), text, status).lastrowid

    def notes_text(self):
        return "\n".join(f"- {r['text']}" for r in self.rows(
            "SELECT text FROM notes WHERE status='saved' ORDER BY id DESC LIMIT 40"))
