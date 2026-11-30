from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3
from types import SimpleNamespace

import pytest

from custom_components.apple_find import CONF_HISTORY_ENABLED, CONF_HISTORY_KEEP_DAYS, DOMAIN, history_keep_days
from custom_components.apple_find.location_history_store import (
    Fix, microseconds, pin_backup_files, read_fixes, write_fixes,
)


def test_location_history_upserts_and_reads_only_requested_fixes(tmp_path):
    path = tmp_path / "private" / "location-history.sqlite3"
    start = datetime(2026, 11, 27, tzinfo=timezone.utc)
    moment = start + timedelta(seconds=1, microseconds=3)
    end = start + timedelta(seconds=2)
    fix = Fix(b"primary", microseconds(moment), 10.5, 20.5, 7.25, 2, "not_home")
    write_fixes(path, [fix, fix._replace(time_us=microseconds(end))], None)
    write_fixes(path, [fix._replace(latitude=10.75), fix._replace(tracker_id=b"other")], None)

    track = read_fixes(path, {"device_tracker.renamed": b"primary"}, start, end)
    assert list(track) == ["device_tracker.renamed"]
    assert track["device_tracker.renamed"] == [{
        "lu": moment.timestamp(),
        "s": "not_home",
        "a": {
            "latitude": 10.75,
            "longitude": 20.5,
            "gps_accuracy": 7.25,
            "last_seen": moment.isoformat(),
            "floor": 2,
        },
    }]
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("keep_days", [30, 720])
def test_location_history_purges_only_expired_rows(tmp_path, keep_days):
    path = tmp_path / "location-history.sqlite3"
    now = datetime(2026, 11, 30, tzinfo=timezone.utc)
    cutoff = now - timedelta(days=keep_days)
    fix = Fix(b"tracker", microseconds(cutoff), 10.0, 20.0, 1.0, None, "home")
    trackers = {"device_tracker.tracker": b"tracker"}

    assert read_fixes(path, trackers, cutoff, now) == {}
    write_fixes(path, [fix, fix._replace(time_us=fix.time_us - 1)], microseconds(cutoff))
    rows = read_fixes(path, trackers, cutoff - timedelta(days=1), now)["device_tracker.tracker"]
    assert [row["a"]["last_seen"] for row in rows] == [cutoff.isoformat()]
    assert "floor" not in rows[0]["a"]


def test_location_history_requires_opt_in_with_valid_account_retention():
    account = SimpleNamespace(data={"kind": "devices"}, options={})
    manual = SimpleNamespace(data={}, options={CONF_HISTORY_ENABLED: True, CONF_HISTORY_KEEP_DAYS: 60})
    hass = SimpleNamespace(config_entries=SimpleNamespace(
        async_entries=lambda domain: [manual, account] if domain == DOMAIN else [],
    ))
    assert history_keep_days(hass) is None
    account.options[CONF_HISTORY_KEEP_DAYS] = 1000
    assert history_keep_days(hass) is None
    account.options[CONF_HISTORY_ENABLED] = True
    assert history_keep_days(hass) == 1000
    account.options[CONF_HISTORY_KEEP_DAYS] = 0
    assert history_keep_days(hass) is None
    hass.config_entries.async_entries = lambda domain: [manual]
    assert history_keep_days(hass) == 60


def test_location_history_backup_keeps_wal_when_other_connections_close(tmp_path):
    path = tmp_path / "location-history.sqlite3"
    wal = path.with_name(path.name + "-wal")
    shm = path.with_name(path.name + "-shm")
    assert pin_backup_files(path) is None
    fix = Fix(b"tracker", 1, 10.0, 20.0, 1.0, None, "home")
    write_fixes(path, [fix], None)

    with closing(sqlite3.connect(path)) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT count(*) FROM fixes").fetchone() == (1,)
        write_fixes(path, [fix._replace(time_us=2)], None)
        backup = pin_backup_files(path)
        assert backup is not None
        assert wal.stat().st_size > 32
    with closing(backup):
        assert wal.exists() and shm.exists()
        assert backup.execute("SELECT count(*) FROM fixes").fetchone() == (2,)
    assert not wal.exists()
