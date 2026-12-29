"""Exercise the real HA Bluetooth callback index and tracker zone logic, without a radio."""

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

pytest.importorskip("homeassistant")
from bleak.backends.device import BLEDevice
from homeassistant.components import bluetooth, zone
from homeassistant.components.bluetooth import api
from homeassistant.components.bluetooth.manager import HomeAssistantBluetoothManager
from homeassistant.components.bluetooth.match import IntegrationMatcher
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import EntityPlatformState

from custom_components.apple_find import device_tracker, item_bluetooth
from custom_components.apple_find.devices import NativeDevice
from custom_components.apple_find.protocol import Position

ADDRESS = "C0:11:22:33:44:55"
KEY = bytes.fromhex("801122334455") + bytes(range(22))
CANDIDATES = {ADDRESS: ("item:one", KEY)}


def test_passive_items(tmp_path, monkeypatch):
    async def run():
        hass = HomeAssistant(str(tmp_path))
        hass.states.async_set("zone.home", "0", {"radius": 100, "latitude": 10, "longitude": 10})
        hass.data[zone.DATA_ZONE_ENTITY_IDS] = ["zone.home"]
        clock = datetime.now(timezone.utc)
        monkeypatch.setattr(item_bluetooth.dt_util, "utcnow", lambda: clock)
        monkeypatch.setattr(bluetooth, "MONOTONIC_TIME", lambda: clock.timestamp())
        monkeypatch.setattr(zone, "async_is_improved_presence_detection_enabled", lambda _: False, raising=False)
        matcher = IntegrationMatcher([])
        matcher.async_setup()
        manager = HomeAssistantBluetoothManager(hass, matcher, Mock(), Mock(), None)
        monkeypatch.setattr(api, "_get_manager", lambda _: manager)
        scanners = []
        monkeypatch.setattr(bluetooth, "async_current_scanners", lambda _: scanners)
        local = SimpleNamespace(source="board", scanning=True)
        remote = Mock(spec=bluetooth.BaseHaRemoteScanner, source="proxy", scanning=True)

        def packet(source="board", age=0, status=32):
            return bluetooth.BluetoothServiceInfoBleak(
                "tag", ADDRESS, -72, {76: bytes([18, 2, status, 2])}, {}, [], source,
                BLEDevice(ADDRESS, "tag", {}), None, False, clock.timestamp() - age, None,
            )

        tasks, cleanup = [], []
        entry = SimpleNamespace(entry_id="test", async_on_unload=cleanup.append,
                                async_create_background_task=lambda h, coro, n: tasks.append(coro))
        position = Position("item:one", 20, 20, 5, clock - timedelta(hours=7))
        device = NativeDevice("Bag", position, False)
        items = SimpleNamespace(data={"item:one": device}, path=tmp_path / "native-items.json",
                                last_update_success=True, items=True, async_add_listener=Mock())
        build = Mock(side_effect=lambda *args: CANDIDATES.copy())
        monkeypatch.setattr(item_bluetooth, "build_candidates", build)
        observer = item_bluetooth.ItemBluetooth(hass, entry, items)
        await tasks.pop()
        tracker = device_tracker.ItemTracker(items, "item:one", device, observer)
        tracker.hass = hass
        tracker.entity_id = "device_tracker.bag"
        tracker.platform = Mock(platform_name="apple_find")
        tracker._platform_state = EntityPlatformState.ADDED
        await tracker.async_added_to_hass()
        tracker.async_write_ha_state()
        state = lambda: hass.states.get(tracker.entity_id)
        assert state().state == "not_home"
        assert state().attributes["latitude"] == 20
        build.assert_not_called()

        hass.config.components.add("bluetooth")
        await observer.refresh(clock)
        build.assert_not_called()
        scanners.append(local)
        manager.scanner_adv_received(packet(age=3))
        await observer.refresh(clock)
        assert len(observer.unsub) == 2
        assert state().state == "not_home"  # pre-subscription cache
        clock += timedelta(seconds=5)
        manager.scanner_adv_received(packet())  # same payload can be deduplicated
        await observer.refresh(clock)
        assert state().state == "home"
        assert state().attributes["in_zones"] == ["zone.home"]
        assert state().attributes["location_source"] == "bluetooth"
        assert state().attributes["bluetooth_rssi"] == -72
        assert state().attributes["source_type"] == "bluetooth_le"
        assert state().attributes["cloud_last_seen"] == position.timestamp.isoformat()
        seen_at = clock.isoformat()
        assert state().attributes["last_seen"] == seen_at
        assert "latitude" not in state().attributes
        assert tracker._position is None
        assert tracker._archived_position is None

        # A delayed off-site sample still belongs to GPS history, while
        # the live entity stays home and never acquires those old coordinates.
        archived = Mock(return_value=True)
        monkeypatch.setattr(device_tracker, "async_record_position", archived)
        delayed = replace(position, timestamp=clock - timedelta(minutes=5))
        items.data["item:one"] = replace(device, position=delayed)
        tracker._handle_coordinator_update()
        archived.assert_called_once_with(hass, tracker.unique_id, delayed, "not_home")
        assert state().state == "home"
        assert "latitude" not in state().attributes
        clock += timedelta(minutes=1)
        await observer.refresh(clock)
        assert state().state == "home"
        assert state().attributes["bluetooth_last_seen"] == (clock - timedelta(minutes=1)).isoformat()
        # A final packet inside the write throttle must still be published
        # when the tag goes silent, with its reception time, not the tick time.
        manager.scanner_adv_received(packet())
        await observer.refresh(clock)
        clock += timedelta(seconds=10)
        manager.scanner_adv_received(packet())
        seen_at = clock.isoformat()
        await observer.refresh(clock)
        clock += timedelta(minutes=1)
        await observer.refresh(clock)
        assert state().attributes["last_seen"] == seen_at
        clock += timedelta(hours=2)
        await observer.refresh(clock)
        assert state().state == "home"
        assert state().attributes["last_seen"] == seen_at
        assert state().attributes["cloud_last_seen"] == delayed.timestamp.isoformat()
        assert state().attributes["location_source"] == "bluetooth"
        items.data["item:one"] = replace(device, position=replace(position, timestamp=clock))
        tracker._handle_coordinator_update()
        assert state().state == "not_home"
        assert state().attributes["location_source"] == "cloud"
        assert state().attributes["latitude"] == 20
        assert state().attributes["last_seen"] == clock.isoformat()

        scanners.clear()
        await observer.refresh(clock)
        assert not observer.unsub and not observer.candidates
        assert state().attributes["bluetooth_last_seen"] == seen_at
        assert state().attributes["location_source"] == "cloud"
        scanners.append(remote)
        await observer.refresh(clock)
        clock += timedelta(minutes=5)
        manager.scanner_adv_received(packet("proxy", status=33))
        assert "bluetooth_last_seen" in state().attributes
        assert state().state == "home"  # first packet, no local adapter or home fix
        assert state().attributes["location_source"] == "bluetooth"
        scanners.append(local)
        await observer.refresh(clock)
        manager.scanner_adv_received(packet("board", status=33))
        await observer.refresh(clock)
        assert state().state == "home"
        clock += timedelta(minutes=2)
        manager.scanner_adv_received(packet("proxy", status=34))
        await observer.refresh(clock)
        latest = clock.isoformat()
        assert state().attributes["bluetooth_last_seen"] == latest
        remote.scanning = False
        clock += timedelta(seconds=65)
        await observer.refresh(clock)
        assert state().attributes["bluetooth_last_seen"] == latest
        scanners.remove(remote)
        await observer.refresh(clock)
        assert state().attributes["bluetooth_last_seen"] == latest
        assert observer.observation("item:one")[1]
        remote = Mock(spec=bluetooth.BaseHaRemoteScanner, source="proxy", scanning=True)
        scanners.append(remote)
        scanners.remove(local)
        await observer.refresh(clock)
        assert state().state == "home"
        scanners.clear()
        await observer.refresh(clock)
        assert state().state == "home"
        assert state().attributes["bluetooth_last_seen"] == latest
        scanners.append(remote)
        await observer.refresh(clock)
        clock += timedelta(minutes=1)
        manager.scanner_adv_received(packet("proxy", status=36))
        await observer.refresh(clock)
        assert state().state == "home"
        assert state().attributes["bluetooth_last_seen"] == clock.isoformat()
        # Restart with only a proxy. Ignore cached sightings until a fresh packet arrives.
        restarted = item_bluetooth.ItemBluetooth(hass, entry, items)
        await tasks.pop()
        assert restarted.observation("item:one") == (None, False)
        clock += timedelta(seconds=5)
        restarted._observe(packet("proxy"))
        assert restarted.observation("item:one")[1]
        restarted.stop()
        # A newer away fix applies to the item without disabling its receiver.
        items.data["item:one"] = replace(device, position=replace(position, timestamp=clock))
        await observer.refresh(clock)
        tracker._handle_coordinator_update()
        assert state().state == "not_home"
        clock += timedelta(minutes=2)
        manager.scanner_adv_received(packet("proxy", status=37))
        await observer.refresh(clock)
        assert state().state == "home"
        delayed_time = clock - timedelta(seconds=30)
        clock += timedelta(minutes=15)
        manager.scanner_adv_received(packet("proxy", status=35))
        items.data["item:one"] = replace(device, position=replace(
            position, latitude=10, longitude=10, timestamp=delayed_time,
        ))
        await observer.refresh(clock)
        assert state().attributes["location_source"] == "bluetooth"
        assert observer.watched
        seen_at = clock.isoformat()
        clock += timedelta(minutes=21)
        await observer.refresh(clock)
        assert state().state == "home"  # the last cloud position also says home
        assert state().attributes["location_source"] == "bluetooth"
        assert state().attributes["last_seen"] == seen_at
        items.data = {}
        await observer.refresh(clock)
        assert not observer.candidates and not observer.watched and not observer.seen
        for remove in reversed(cleanup):
            remove()
        assert observer.stopped and not observer.unsub

    asyncio.run(run())


def test_item_without_cloud_report_never_archives_an_inferred_home(monkeypatch):
    now = datetime.now(timezone.utc)
    device = NativeDevice("Tag", None, False)
    items = SimpleNamespace(data={"tag": device}, last_update_success=True, items=True)
    observer = SimpleNamespace(observation=lambda target: (item_bluetooth.Sighting(now, -61), True))
    tracker = device_tracker.ItemTracker(items, "tag", device, observer)
    tracker._select_source(now + timedelta(hours=3))
    assert tracker.available
    assert tracker.in_zones == ["zone.home"]
    assert tracker.latitude is tracker.longitude is None
    assert tracker.extra_state_attributes == {
        "supports_play_sound": False, "bluetooth_last_seen": now.isoformat(),
        "bluetooth_rssi": -61, "location_source": "bluetooth", "last_seen": now.isoformat(),
    }
    archived = Mock()
    monkeypatch.setattr(device_tracker, "async_record_position", archived)
    monkeypatch.setattr(device_tracker.CoordinatorEntity, "_async_write_ha_state", lambda self: None)
    tracker._async_write_ha_state()
    archived.assert_not_called()
