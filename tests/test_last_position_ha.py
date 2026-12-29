"""Check HA tracker state from saved fixes after the freshness window."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("homeassistant")
from custom_components.apple_find import device_tracker
from custom_components.apple_find.devices import DevicesCoordinator


def test_saved_device_me_and_contact_keep_original_sample(tmp_path):
    when = datetime.now(timezone.utc) - timedelta(days=30)
    report = {"target_id": "device:one", "timestamp": when.isoformat(),
              "latitude": 1, "longitude": 2, "accuracy": 5}
    path = tmp_path / "devices.json"
    path.write_text(json.dumps({"schema_version": 1, "devices": [
        {"target_id": "device:one", "name": "Phone", "position": report},
    ]}))
    devices = SimpleNamespace(path=path, items=False, max_age=900, last_update_success=True)
    devices.data = DevicesCoordinator.read_snapshot(devices)
    phone = devices.data["device:one"]
    path = tmp_path / "contact.json"
    path.write_text(json.dumps({"schema_version": 1, "positions": [report | {"target_id": "friend:one"}]}))
    contact = device_tracker.read_positions(path, {"friend:one"})["friend:one"]
    people = SimpleNamespace(last_update_success=True, max_age=7200, data={
        "contact:one": ("One", contact, "one"), "me": (None, phone.position, "device:one"),
    })
    for tracker in (
        device_tracker.NativeDeviceTracker(devices, "device:one", phone),
        device_tracker.OwnLocationTracker(people, "me", None),
        device_tracker.SharedContactTracker(people, "contact:one", "One"),
    ):
        assert tracker.force_update is False
        assert tracker.available
        assert (tracker.latitude, tracker.longitude) == (1, 2)
        assert tracker.extra_state_attributes["last_seen"] == when.isoformat()
        assert tracker.extra_state_attributes["position_stale"] is True

    me = device_tracker.OwnLocationTracker(people, "me", None)
    original = me.extra_state_attributes
    later = when + timedelta(seconds=5)
    people.data["me"] = (None, replace(phone.position, timestamp=later), "device:one")
    assert me.extra_state_attributes == {**original, "last_seen": later.isoformat()}

    with pytest.raises(ValueError):
        device_tracker.read_positions(path, {"friend:other"})
    for invalid in ({"latitude": 91}, {"timestamp": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}):
        path.write_text(json.dumps({"schema_version": 1, "positions": [report | invalid]}))
        with pytest.raises(ValueError):
            device_tracker.read_positions(path, {"device:one"})
