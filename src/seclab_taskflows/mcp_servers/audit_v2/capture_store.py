# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Append-only record of every command run in the reproduction container.

A reproduction's evidence has to be output the pipeline captured, not text a
model typed. So the tool server that executes a command writes the command,
its exit code and its output here at execution time, and the finding ledger
accepts a reproduction only by reference to these records.

This module is the whole interface. Any container backend, whether the local
Docker CLI or a remote HTTP shell, satisfies it by producing the same rows,
either by calling `CaptureStore.append` or by writing the SQLite table
described below directly.

Store
    One SQLite file, ``reproduction_captures.db``, in the run's capture
    directory (``AUDIT_V2_CAPTURE_DIR``, by default the run's data directory).
    It must not be reachable from inside the reproduction container.

Table ``capture`` (one row per executed command, never updated or deleted)
    ``seq``              INTEGER PRIMARY KEY AUTOINCREMENT, write order
    ``capture_id``       TEXT UNIQUE, ``cap-`` + 32 random hex characters
    ``schema_version``   INTEGER, currently 1
    ``repo``             TEXT, ``owner/repo`` in lowercase
    ``finding_id``       INTEGER, the finding the command was run for
    ``target``           TEXT, ``audited_commit`` or ``latest_release``
    ``backend``          TEXT, which executor produced the row, e.g. ``docker-cli``
    ``command``          TEXT, exactly what was executed
    ``workdir``          TEXT
    ``exit_code``        INTEGER, NULL when the command timed out
    ``timed_out``        INTEGER, 0 or 1
    ``stdout``/``stderr`` TEXT, bounded with `bound_stream`
    ``stdout_omitted``/``stderr_omitted`` INTEGER, characters dropped (0 if none)
    ``stdout_gap_start``/``stdout_gap_end`` and the ``stderr_`` pair: INTEGER
                         span of the truncation marker in the stored text,
                         NULL when nothing was dropped
    ``started_at``/``finished_at`` TEXT, ISO 8601 UTC
    ``prev_digest``      TEXT, ``digest`` of the previous row, "" for the first
    ``digest``           TEXT, see `record_digest`

Integrity
    Triggers refuse UPDATE and DELETE. Each row's ``digest`` covers every other
    column including ``prev_digest``, so a row edited after it was written, or
    a row inserted, removed or reordered before it, is detected when the
    ledger reads it. The ledger only accepts capture ids it finds here with a
    valid chain. This guards against a model forging or editing evidence and
    against accidents; it is not a defence against someone who can write to
    the data directory, which is why the store must live outside the
    container's mounts.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

__all__ = [
    "CAPTURE_DB_FILENAME",
    "MAX_STREAM_CHARS",
    "CaptureIntegrityError",
    "CaptureStore",
    "bound_stream",
    "record_digest",
]

SCHEMA_VERSION = 1
CAPTURE_DB_FILENAME = "reproduction_captures.db"
# Per stream. Most reproduction output is a few lines; what matters past this
# is usually the beginning (what ran) and the end (how it ended).
MAX_STREAM_CHARS = 16_000

_COLUMNS = (
    "capture_id",
    "schema_version",
    "repo",
    "finding_id",
    "target",
    "backend",
    "command",
    "workdir",
    "exit_code",
    "timed_out",
    "stdout",
    "stdout_omitted",
    "stdout_gap_start",
    "stdout_gap_end",
    "stderr",
    "stderr_omitted",
    "stderr_gap_start",
    "stderr_gap_end",
    "started_at",
    "finished_at",
    "prev_digest",
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS capture (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL,
    repo TEXT NOT NULL,
    finding_id INTEGER,
    target TEXT NOT NULL,
    backend TEXT NOT NULL,
    command TEXT NOT NULL,
    workdir TEXT NOT NULL,
    exit_code INTEGER,
    timed_out INTEGER NOT NULL,
    stdout TEXT NOT NULL,
    stdout_omitted INTEGER NOT NULL,
    stdout_gap_start INTEGER,
    stdout_gap_end INTEGER,
    stderr TEXT NOT NULL,
    stderr_omitted INTEGER NOT NULL,
    stderr_gap_start INTEGER,
    stderr_gap_end INTEGER,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    prev_digest TEXT NOT NULL,
    digest TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS capture_is_append_only_update
BEFORE UPDATE ON capture BEGIN SELECT RAISE(ABORT, 'captures are append-only'); END;
CREATE TRIGGER IF NOT EXISTS capture_is_append_only_delete
BEFORE DELETE ON capture BEGIN SELECT RAISE(ABORT, 'captures are append-only'); END;
"""


_INSERT = """
INSERT INTO capture (
    capture_id, schema_version, repo, finding_id, target, backend, command, workdir,
    exit_code, timed_out, stdout, stdout_omitted, stdout_gap_start, stdout_gap_end,
    stderr, stderr_omitted, stderr_gap_start, stderr_gap_end, started_at, finished_at,
    prev_digest, digest
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


class CaptureIntegrityError(RuntimeError):
    """A capture row, or the chain leading to it, does not verify."""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def bound_stream(text: str, limit: int = MAX_STREAM_CHARS):
    """Bound one output stream for storage.

    Returns ``(stored, omitted, gap_start, gap_end)``. When *text* is longer
    than *limit*, the head and tail are kept around a marker that says how
    much was dropped, and the marker's span is returned so nothing can be
    quoted across it. Otherwise *text* is stored unchanged.
    """
    text = text or ""
    if len(text) <= limit:
        return text, 0, None, None
    head = limit * 3 // 4
    tail = limit - head
    omitted = len(text) - head - tail
    marker = f"\n[capture truncated: {omitted} characters omitted]\n"
    return text[:head] + marker + text[-tail:], omitted, head, head + len(marker)


def record_digest(record: dict) -> str:
    """SHA-256 over every column but ``seq`` and ``digest``, as canonical JSON."""
    payload = json.dumps(
        {column: record.get(column) for column in _COLUMNS},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class CaptureStore:
    """The capture table in *store_dir*. Writers append; the ledger reads."""

    def __init__(self, store_dir, read_only: bool = False):
        self.path = Path(store_dir) / CAPTURE_DB_FILENAME
        self.read_only = read_only
        if not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            conn = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=30)
        else:
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def append(
        self,
        *,
        repo: str,
        finding_id: int | None,
        target: str,
        backend: str,
        command: str,
        workdir: str,
        exit_code: int | None,
        timed_out: bool,
        stdout: str,
        stderr: str,
        started_at: str,
        finished_at: str,
    ) -> dict:
        """Bound the streams, chain the row to the last one, and write it."""
        if self.read_only:
            msg = "this capture store was opened read-only"
            raise PermissionError(msg)
        out, out_omitted, out_start, out_end = bound_stream(stdout)
        err, err_omitted, err_start, err_end = bound_stream(stderr)
        record = {
            "capture_id": f"cap-{secrets.token_hex(16)}",
            "schema_version": SCHEMA_VERSION,
            "repo": repo,
            "finding_id": finding_id,
            "target": target,
            "backend": backend,
            "command": command,
            "workdir": workdir,
            "exit_code": exit_code,
            "timed_out": 1 if timed_out else 0,
            "stdout": out,
            "stdout_omitted": out_omitted,
            "stdout_gap_start": out_start,
            "stdout_gap_end": out_end,
            "stderr": err,
            "stderr_omitted": err_omitted,
            "stderr_gap_start": err_start,
            "stderr_gap_end": err_end,
            "started_at": started_at,
            "finished_at": finished_at,
        }
        with closing(self._connect()) as conn:
            # IMMEDIATE takes the write lock before reading the chain head, so
            # two writers cannot both chain onto the same row.
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute("SELECT digest FROM capture ORDER BY seq DESC LIMIT 1").fetchone()
                record["prev_digest"] = last["digest"] if last else ""
                record["digest"] = record_digest(record)
                conn.execute(_INSERT, [record[c] for c in (*_COLUMNS, "digest")])
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return record

    def get(self, capture_ids) -> dict[str, dict]:
        """Verified rows for *capture_ids*, keyed by id. Unknown ids are absent.

        The whole chain up to the latest requested row is checked, so a row
        that was edited, or a gap or insertion before it, raises
        `CaptureIntegrityError` rather than returning a row that only looks
        right.
        """
        wanted = set(capture_ids)
        if not wanted or not self.path.exists():
            return {}
        found: dict[str, dict] = {}
        with closing(self._connect()) as conn:
            previous = ""
            for row in conn.execute("SELECT * FROM capture ORDER BY seq"):
                record = dict(row)
                if record["prev_digest"] != previous or record_digest(record) != record["digest"]:
                    msg = f"capture store integrity check failed at row {record['seq']}"
                    raise CaptureIntegrityError(msg)
                previous = record["digest"]
                if record["capture_id"] in wanted:
                    found[record["capture_id"]] = record
                    if len(found) == len(wanted):
                        break
        return found
