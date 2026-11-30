"""SQLite storage for validated Apple Find GPS fixes."""

from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
import sqlite3
from typing import NamedTuple

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class Fix(NamedTuple):
    """One fix from a validated Apple report."""

    tracker_id: bytes
    time_us: int
    latitude: float
    longitude: float
    accuracy: float
    floor: int | None
    state: str


def microseconds(value: datetime) -> int:
    elapsed = value - _EPOCH
    return (elapsed.days * 86400 + elapsed.seconds) * 1_000_000 + elapsed.microseconds


def write_fixes(path: Path, fixes: list[Fix], cutoff: int | None) -> None:
    if not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode = WAL")
        with db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS fixes (
                    tracker_id BLOB NOT NULL,
                    time_us INTEGER NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    accuracy REAL NOT NULL,
                    floor INTEGER,
                    state TEXT NOT NULL,
                    PRIMARY KEY (tracker_id, time_us)
                ) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS ix_fixes_time ON fixes (time_us);
            """)
            db.executemany(
                """INSERT INTO fixes VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (tracker_id, time_us) DO UPDATE SET
                     latitude = excluded.latitude, longitude = excluded.longitude,
                     accuracy = excluded.accuracy, floor = excluded.floor,
                     state = excluded.state""",
                fixes,
            )
            if cutoff is not None:
                db.execute("DELETE FROM fixes WHERE time_us < ?", (cutoff,))


def pin_backup_files(path: Path) -> sqlite3.Connection | None:
    """Checkpoint what we can and keep SQLite's WAL files alive during backup."""
    if not path.is_file():
        return None
    db = sqlite3.connect(path, check_same_thread=False)
    try:
        db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
    except sqlite3.Error:
        db.close()
        raise
    return db


def read_fixes(path: Path, trackers: dict[str, bytes], start: datetime, end: datetime) -> dict:
    if not path.is_file():
        return {}
    result = {}
    start_us, end_us = microseconds(start), microseconds(end)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        for entity_id, tracker_id in trackers.items():
            rows = db.execute(
                """SELECT time_us, latitude, longitude, accuracy, floor, state FROM fixes
                   WHERE tracker_id = ? AND time_us >= ? AND time_us < ? ORDER BY time_us""",
                (tracker_id, start_us, end_us),
            )
            records = []
            for time_us, latitude, longitude, accuracy, floor, state in rows:
                attrs = {
                    "latitude": latitude,
                    "longitude": longitude,
                    "gps_accuracy": accuracy,
                    "last_seen": (_EPOCH + timedelta(microseconds=time_us)).isoformat(),
                }
                if floor is not None:
                    attrs["floor"] = floor
                records.append({"lu": time_us / 1_000_000, "s": state, "a": attrs})
            if records:
                result[entity_id] = records
    return result
