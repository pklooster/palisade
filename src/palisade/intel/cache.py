"""SQLite-backed normalized intel cache.

Schema (v1):
  advisories(id PRIMARY KEY, ecosystem, package, severity, summary, json, modified)
  aliases(alias, advisory_id, PRIMARY KEY (alias))
  affected(advisory_id, introduced, fixed, last_affected)
  kev(cve_id PRIMARY KEY, date_added, vendor, product, name, json)
  scorecard(repo PRIMARY KEY, score, json, fetched)
  feed_state(name PRIMARY KEY, etag, last_modified, last_synced)

All datetimes stored as ISO-8601 strings (UTC). All `json` columns store the
full normalized record so we round-trip without lossy schema migrations.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from packaging.version import InvalidVersion, Version

from palisade.intel.normalize import advisory_to_dict, dict_to_advisory
from palisade.models import Advisory

SCHEMA_VERSION = 1
SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);

CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package   TEXT NOT NULL,
    severity  TEXT NOT NULL,
    summary   TEXT,
    json      TEXT NOT NULL,
    modified  TEXT,
    source    TEXT,
    withdrawn INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_adv_pkg ON advisories(ecosystem, package);

CREATE TABLE IF NOT EXISTS aliases (
    alias       TEXT PRIMARY KEY,
    advisory_id TEXT NOT NULL,
    FOREIGN KEY(advisory_id) REFERENCES advisories(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS affected (
    advisory_id   TEXT NOT NULL,
    introduced    TEXT,
    fixed         TEXT,
    last_affected TEXT,
    FOREIGN KEY(advisory_id) REFERENCES advisories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_affected_advisory ON affected(advisory_id);

CREATE TABLE IF NOT EXISTS kev (
    cve_id     TEXT PRIMARY KEY,
    date_added TEXT,
    vendor     TEXT,
    product    TEXT,
    name       TEXT,
    json       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scorecard (
    repo    TEXT PRIMARY KEY,
    score   REAL,
    json    TEXT NOT NULL,
    fetched TEXT
);

CREATE TABLE IF NOT EXISTS feed_state (
    name          TEXT PRIMARY KEY,
    etag          TEXT,
    last_modified TEXT,
    last_synced   TEXT
);
"""


class IntelCache:
    def __init__(self, cache_dir: Path) -> None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.path = cache_dir / "intel.db"
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(SCHEMA)
        cur.execute("SELECT version FROM schema_version LIMIT 1")
        row = cur.fetchone()
        if row is None:
            cur.execute("INSERT INTO schema_version(version) VALUES (?)", (SCHEMA_VERSION,))
        self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    # ---- advisory ops --------------------------------------------------

    def upsert_advisory(self, adv: Advisory) -> bool:
        """Insert or update. Returns True if newly inserted, False if updated."""
        payload = json.dumps(advisory_to_dict(adv), default=str, sort_keys=True)
        modified = adv.modified.isoformat() if adv.modified else None
        existing = self._conn.execute(
            "SELECT modified FROM advisories WHERE id = ?", (adv.id,)
        ).fetchone()
        is_new = existing is None
        sev_value = adv.severity if isinstance(adv.severity, str) else adv.severity.value
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO advisories"
                " (id, ecosystem, package, severity, summary, json, modified, source, withdrawn)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    adv.id,
                    adv.ecosystem,
                    adv.package,
                    sev_value,
                    adv.summary,
                    payload,
                    modified,
                    adv.source,
                    int(adv.withdrawn),
                ),
            )
            conn.execute("DELETE FROM aliases WHERE advisory_id = ?", (adv.id,))
            conn.execute("DELETE FROM affected WHERE advisory_id = ?", (adv.id,))
            for alias in {*adv.aliases, adv.id}:
                conn.execute(
                    "INSERT OR REPLACE INTO aliases (alias, advisory_id) VALUES (?, ?)",
                    (alias, adv.id),
                )
            for r in adv.affected:
                conn.execute(
                    "INSERT INTO affected"
                    " (advisory_id, introduced, fixed, last_affected) VALUES (?, ?, ?, ?)",
                    (adv.id, r.introduced, r.fixed, r.last_affected),
                )
        return is_new

    def find_advisories(
        self, ecosystem: str, package: str, version: str | None = None
    ) -> list[Advisory]:
        rows = self._conn.execute(
            "SELECT json FROM advisories"
            " WHERE ecosystem = ? AND lower(package) = lower(?) AND withdrawn = 0",
            (ecosystem, package),
        ).fetchall()
        results: list[Advisory] = []
        for row in rows:
            adv = dict_to_advisory(json.loads(row["json"]))
            if version is None or _version_in_ranges(version, adv):
                results.append(adv)
        return results

    def get_advisory(self, identifier: str) -> Advisory | None:
        row = self._conn.execute(
            "SELECT a.json FROM advisories a JOIN aliases x ON x.advisory_id = a.id"
            " WHERE x.alias = ? LIMIT 1",
            (identifier,),
        ).fetchone()
        if row is None:
            return None
        return dict_to_advisory(json.loads(row["json"]))

    # ---- KEV ops -------------------------------------------------------

    def upsert_kev(self, entry: dict) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kev (cve_id, date_added, vendor, product, name, json)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    entry["cveID"],
                    entry.get("dateAdded"),
                    entry.get("vendorProject"),
                    entry.get("product"),
                    entry.get("vulnerabilityName"),
                    json.dumps(entry),
                ),
            )

    def is_kev(self, cve_id: str) -> bool:
        return (
            self._conn.execute("SELECT 1 FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
            is not None
        )

    # ---- scorecard ops -------------------------------------------------

    def upsert_scorecard(self, repo: str, score: float, payload: dict) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scorecard (repo, score, json, fetched) VALUES (?, ?, ?, ?)",
                (repo, score, json.dumps(payload), datetime.now(UTC).isoformat()),
            )

    def scorecard_for(self, repo: str) -> dict | None:
        row = self._conn.execute("SELECT json FROM scorecard WHERE repo = ?", (repo,)).fetchone()
        return json.loads(row["json"]) if row else None

    # ---- feed state ----------------------------------------------------

    def feed_state(self, name: str) -> dict[str, str | None]:
        row = self._conn.execute(
            "SELECT etag, last_modified, last_synced FROM feed_state WHERE name = ?", (name,)
        ).fetchone()
        return {
            "etag": row["etag"] if row else None,
            "last_modified": row["last_modified"] if row else None,
            "last_synced": row["last_synced"] if row else None,
        }

    def set_feed_state(
        self, name: str, etag: str | None = None, last_modified: str | None = None
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO feed_state (name, etag, last_modified, last_synced)"
                " VALUES (?, ?, ?, ?)",
                (name, etag, last_modified, datetime.now(UTC).isoformat()),
            )

    # ---- read-only view ------------------------------------------------

    def lookup(self) -> IntelLookup:
        return IntelLookup(self)


class IntelLookup:
    """Read-only cache view passed to scanners. Scanners never write."""

    def __init__(self, cache: IntelCache) -> None:
        self._cache = cache

    def find_advisories(
        self, ecosystem: str, package: str, version: str | None = None
    ) -> list[Advisory]:
        return self._cache.find_advisories(ecosystem, package, version)

    def is_kev(self, cve_id: str) -> bool:
        return self._cache.is_kev(cve_id)

    def scorecard_for(self, repo: str) -> dict | None:
        return self._cache.scorecard_for(repo)


def _version_in_ranges(version: str, adv: Advisory) -> bool:
    """Return True if `version` falls inside any of `adv.affected` ranges."""
    if not adv.affected:
        return True
    try:
        v = Version(_clean_version(version))
    except InvalidVersion:
        return True  # fail open — better to over-report than miss
    for r in adv.affected:
        intro = _safe_version(r.introduced)
        fixed = _safe_version(r.fixed)
        last = _safe_version(r.last_affected)
        if intro is not None and v < intro:
            continue
        if fixed is not None and v >= fixed:
            continue
        if last is not None and v > last:
            continue
        return True
    return False


def _safe_version(s: str | None) -> Version | None:
    if not s or s == "0":
        return None
    try:
        return Version(_clean_version(s))
    except InvalidVersion:
        return None


def _clean_version(s: str) -> str:
    s = s.lstrip("vV=^~")
    return s.split("+", 1)[0]
