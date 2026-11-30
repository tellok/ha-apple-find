from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from custom_components.apple_find.registration_notifications import completed_batches, window_start


def test_completed_windows_exclude_old_updated_and_unrelated_entities():
    start = datetime(2026, 11, 30, 11, 0, tzinfo=timezone.utc)
    since = start + timedelta(minutes=2)
    end = start + timedelta(minutes=10)

    def row(entity_id, minutes, platform="apple_find"):
        return SimpleNamespace(entity_id=entity_id, platform=platform,
                               created_at=start + timedelta(minutes=minutes), modified_at=end)

    entities = [row("device_tracker.existing_friend", 1), row("device_tracker.phone", 2),
                row("button.phone_play_sound", 4.9), row("device_tracker.shared_friend", 5),
                row("device_tracker.next_batch", 10), row("device_tracker.other", 6, "mqtt")]
    assert completed_batches(entities, since, end) == [
        (start, ["device_tracker.phone", "button.phone_play_sound"]),
        (start + timedelta(minutes=5), ["device_tracker.shared_friend"]),
    ]
    assert completed_batches(entities, end, end + timedelta(minutes=5)) == [
        (end, ["device_tracker.next_batch"])
    ]
    assert completed_batches(entities, end + timedelta(minutes=5), end + timedelta(minutes=10)) == []
    assert window_start(end + timedelta(seconds=2)) == end
