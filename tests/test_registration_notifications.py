from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from custom_components.apple_find.registration_notifications import WINDOW, completed_device_names


def test_login_window_lists_automatically_registered_devices_once():
    start = datetime(2026, 11, 30, 11, 2, tzinfo=timezone.utc)
    end = start + WINDOW

    def row(entity_id, minutes, name, *, platform="apple_find", group="family", device=None, modified=None):
        return SimpleNamespace(
            id=entity_id, entity_id=entity_id, unique_id=entity_id, platform=platform, name=name, device_id=device,
            config_subentry_id=group, created_at=start + timedelta(minutes=minutes),
            modified_at=start + timedelta(minutes=minutes if modified is None else modified),
        )

    entities = [
        row("device_tracker.old", -1, "Old", modified=2),
        row("device_tracker.restored", -4, "Restored", modified=1),
        row("device_tracker.phone", 0, "Phone", device="phone"),
        row("device_tracker.phone_duplicate", 1, "Phone", device="phone"),
        row("button.phone_play_sound", 2, "Play Sound"),
        row("device_tracker.friend", 4.9, "Friend", group="contacts"),
        row("device_tracker.tag", 3.5, "Tag", group="items"),
        row("device_tracker.late", 5, "Late"),
        row("device_tracker.other", 3, "Other", platform="mqtt"),
    ]
    assert completed_device_names(
        entities, start, end, {"items": start + timedelta(minutes=3)}, {"device_tracker.old"},
        lambda entity: entity.name,
    ) == ["Friend", "Phone", "Restored"]
