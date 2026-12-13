"""Expose verified Apple Find My People location snapshots as GPS trackers.

HA's Recorder can retain position attributes whenever the tracker state updates.
Locations are loaded from verified snapshots for the corresponding share.
"""
from datetime import timedelta
import json
import logging

from homeassistant.components import zone
from homeassistant.components.device_tracker import TrackerEntity, SourceType
from homeassistant.const import STATE_HOME, STATE_NOT_HOME
from homeassistant.core import callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity, UpdateFailed,
)
from homeassistant.util import dt as dt_util, slugify

from . import DEVICES_ID, DOMAIN, contact_snapshot_path, workspace_path
from .groups import CONTACTS, DEVICES, group_id
from .item_bluetooth import GRACE, ItemBluetooth
from .location_history import async_record_position
from .polling import retention_seconds
from .protocol import Position
from .runtime import async_get_runtime
from .snapshots import SnapshotCoordinator

LOGGER = logging.getLogger(__name__)
OWN_LOCATION = "me"


def read_positions(path, targets, max_age):
    with path.open("rb") as stream:
        content = stream.read(1024 * 1024 + 1)
    if len(content) > 1024 * 1024:
        raise ValueError("Snapshot too large")
    snapshot = json.loads(content)
    if snapshot.get("schema_version") != 1:
        raise ValueError("Unsupported snapshot schema")
    positions = {}
    for value in snapshot["positions"]:
        target = value["target_id"]
        if target not in targets or target in positions:
            raise ValueError("Unexpected or duplicate target")
        positions[target] = Position.from_snapshot(
            value, target_id=target, now=dt_util.utcnow(), max_age=max_age,
        )
    return positions


async def async_prepare_contacts(hass, entry):
    runtime = await async_get_runtime(hass)
    directory = workspace_path(hass) / "state" / "contacts"

    def read_contacts(contacts, max_age):
        data = {}
        missing = rejected = 0
        for contact in contacts:
            target_id = "friend:" + contact.handles[0]
            try:
                limit = retention_seconds(entry, contact.target, max_age)
                position = read_positions(directory / contact.snapshot_name, {target_id}, limit).get(target_id)
            except FileNotFoundError:
                missing += 1
                position = None
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                rejected += 1
                position = None
            data[contact.target] = (contact.name, position, contact.handles[0])
        return data, missing, rejected

    async def update():
        manual = {
            candidate.data["target_id"].removeprefix("friend:")
            for candidate in hass.config_entries.async_entries(DOMAIN)
            if candidate.data.get("kind") != "devices" and "target_id" in candidate.data
        }
        contacts, own_device, max_age = await runtime.async_contacts()
        data, missing, rejected = await hass.async_add_executor_job(
            read_contacts, [contact for contact in contacts if manual.isdisjoint(contact.handles)], max_age,
        )
        devices = entry.runtime_data
        matches = [
            (key, device.position) for key, device in (devices.data or {}).items()
            if own_device and devices.last_update_success and device.discovery_key == own_device
        ]
        own_target, own_position = matches[0] if len(matches) == 1 else (None, None)
        previous = coordinator.data or {}
        located = {target: position for target, (_, position, _) in data.items() if position is not None}
        LOGGER.debug(
            "Apple Find contact trackers refreshed (contacts: %d, with location: %d, new or changed "
            "positions: %d, missing snapshots: %d, rejected snapshots: %d, max age: %s s, Me located: %s)",
            len(data), len(located), sum(target not in previous or previous[target][1] != position
                                         for target, position in located.items()),
            missing, rejected, max_age, own_position is not None,
        )
        coordinator.max_age = max_age
        coordinator.async_schedule_deadlines(
            position.timestamp + timedelta(seconds=limit, microseconds=1)
            for target, position in located.items() for limit in (max_age, retention_seconds(entry, target, max_age))
        )
        data[OWN_LOCATION] = (None, own_position, own_target)
        return data

    coordinator = SnapshotCoordinator(
        hass, LOGGER, name="Apple Find shared contacts", update_method=update, config_entry=entry,
        accepts_snapshot=lambda path: path is None or path.parent == directory,
    )
    entry.async_on_unload(entry.runtime_data.async_add_listener(coordinator.async_snapshot_changed))

    await coordinator.async_refresh()
    return coordinator


def async_setup_contacts(hass, entry, async_add_entities):
    coordinator = entry.runtime_data.contacts
    subentry_id = group_id(entry, CONTACTS)
    registry = dr.async_get(hass)
    registered = set()

    @callback
    def discover():
        entities = []
        for target, (name, _, handle) in (coordinator.data or {}).items():
            if target not in registered:
                registered.add(target)
                tracker = OwnLocationTracker if target == OWN_LOCATION else SharedContactTracker
                entities.append(tracker(coordinator, target, name, None if target == OWN_LOCATION else handle))
            elif name:
                device = registry.async_get_device_by_identifier((DOMAIN, target), entry.entry_id)
                if device is not None and device.name != name:
                    registry.async_update_device(device.id, name=name)
        if entities:
            LOGGER.debug("Registering %d Apple Find contact trackers", len(entities))
            async_add_entities(entities, config_subentry_id=subentry_id)

    entry.async_on_unload(coordinator.async_add_listener(discover))
    discover()


async def async_setup_entry(hass, entry, async_add_entities):
    config = entry.data
    if config.get("kind") == "devices":
        from .devices import DevicesCoordinator
        from .groups import ITEMS

        coordinator = entry.runtime_data
        coordinator.async_discover(
            entry, async_add_entities, lambda target, device: NativeDeviceTracker(coordinator, target, device),
            subentry_id=group_id(entry, DEVICES),
        )
        items = DevicesCoordinator(hass, entry, items=True)
        await items.async_refresh()
        bluetooth = ItemBluetooth(hass, entry, items)
        items.async_discover(
            entry, async_add_entities, lambda target, item: ItemTracker(items, target, item, bluetooth),
            subentry_id=group_id(entry, ITEMS),
        )
        async_setup_contacts(hass, entry, async_add_entities)
        return
    path = contact_snapshot_path(hass, config["snapshot_path"])
    if not path.is_absolute():
        raise ValueError("snapshot_path must be absolute")
    targets = {config["target_id"]: config["name"]}
    if not targets:
        raise ValueError("At least one explicit target is required")

    async def update():
        try:
            result = await hass.async_add_executor_job(read_positions, path, targets, retention_seconds(entry, config["target_id"], config["max_age"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            # Avoid leaking file content or coordinates in logs.
            LOGGER.debug("Apple Find selected contact snapshot could not be read (%s)", type(error).__name__)
            raise UpdateFailed("Location snapshot missing, stale, or invalid") from None
        previous = coordinator.data or {}
        if any(k in previous and p.timestamp < previous[k].timestamp for k, p in result.items()):
            raise UpdateFailed("Location timestamp moved backwards")
        LOGGER.debug("Apple Find selected contact snapshot read (with location: %d, changed: %s)",
                     len(result), result != previous)
        coordinator.max_age = config["max_age"]
        coordinator.async_schedule_deadlines(
            position.timestamp + timedelta(seconds=limit, microseconds=1)
            for target, position in result.items()
            for limit in (coordinator.max_age, retention_seconds(entry, target, coordinator.max_age))
        )
        return result

    coordinator = SnapshotCoordinator(
        hass, LOGGER, name="Apple Find My selected targets", update_method=update, config_entry=entry,
        accepts_snapshot=lambda changed: changed == path,
    )
    entry.runtime_data = coordinator
    await coordinator.async_refresh()
    async_add_entities([SelectedTracker(coordinator, target, name) for target, name in targets.items()])


class SelectedTracker(CoordinatorEntity, TrackerEntity):
    def __init__(self, coordinator, target, name):
        super().__init__(coordinator)
        self.target = target
        if name is not None:
            self._attr_name = name
        # This registry key predates the domain rename.
        self._attr_unique_id = "apple_findmy_people:" + target
        self._archived_position = None
        if target.startswith("friend:"):
            from .controls import contact_device_info
            self._attr_device_info = contact_device_info(target, name)

    @callback
    def _async_write_ha_state(self):
        super()._async_write_ha_state()
        position = self._archive_position
        if (
            position is not None and self.available and position != self._archived_position
            and async_record_position(self.hass, self.unique_id, position, self._fix_state(position))
        ):
            self._archived_position = position

    @property
    def _archive_position(self):
        return self._position

    def _fix_state(self, position):
        return self.state

    @property
    def available(self):
        return super().available and self._position is not None

    @property
    def _position(self):
        return (self.coordinator.data or {}).get(self.target)

    @property
    def source_type(self):
        return SourceType.GPS

    @property
    def latitude(self):
        position = self._position
        return position.latitude if position else None

    @property
    def longitude(self):
        position = self._position
        return position.longitude if position else None

    @property
    def location_accuracy(self):
        position = self._position
        return int(round(position.accuracy)) if position else 0

    @property
    def extra_state_attributes(self):
        position = self._position
        if position is None:
            return {}
        attributes = {"last_seen": position.timestamp.isoformat(), **position.altitude_attributes}
        if self.target != OWN_LOCATION and not getattr(self.coordinator, "items", False):
            attributes["position_stale"] = (dt_util.utcnow() - position.timestamp).total_seconds() > self.coordinator.max_age
        if position.floor is not None:
            attributes["floor"] = position.floor
        return attributes


class SharedContactTracker(SelectedTracker):
    def __init__(self, coordinator, target, name, handle=None):
        super().__init__(coordinator, target, name)
        if handle and (object_id := slugify(handle.removeprefix("tel:"))):
            # HA uses this suggestion for new entries and restores existing IDs by unique ID.
            self.entity_id = f"device_tracker.{object_id}"
        # The integration page expands registry rows, so give each contact a
        # logical service row alongside its existing tracker.
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, target)},
            entry_type=DeviceEntryType.SERVICE,
            name=name or "Me",
            translation_key="me" if target == OWN_LOCATION else None,
        )

    @callback
    def _handle_coordinator_update(self):
        if contact := (self.coordinator.data or {}).get(self.target):
            if contact[0] is not None:
                self._attr_name = contact[0]
        super()._handle_coordinator_update()

    @property
    def _position(self):
        contact = (self.coordinator.data or {}).get(self.target)
        return contact[1] if contact else None


class OwnLocationTracker(SharedContactTracker):
    _attr_has_entity_name = True
    _attr_translation_key = "me"
    _attr_suggested_object_id = "apple_find_me"


class NativeDeviceTracker(SelectedTracker):
    _attr_has_entity_name = True
    _attr_name = None

    def __init__(self, coordinator, target, device):
        super().__init__(coordinator, target, None)
        self._attr_unique_id = DEVICES_ID + ":" + target
        self._attr_device_info = device.device_info(target)

    @property
    def available(self):
        if self.coordinator.items:
            return self.coordinator.last_update_success and self.target in (self.coordinator.data or {})
        return super().available

    @property
    def _position(self):
        device = (self.coordinator.data or {}).get(self.target)
        return device.position if device else None

    @property
    def extra_state_attributes(self):
        device = (self.coordinator.data or {}).get(self.target)
        attrs = super().extra_state_attributes
        if device is None or not self.coordinator.items:
            return attrs
        return {**device.attributes, **attrs, "supports_play_sound": device.play_sound}


class ItemTracker(NativeDeviceTracker):
    """Report Bluetooth zone presence without synthesizing GPS or archive fixes."""

    def __init__(self, coordinator, target, device, bluetooth):
        super().__init__(coordinator, target, device)
        self._bluetooth = bluetooth
        self._sighting = None
        self._source = "cloud"

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        self.async_on_remove(self._bluetooth.listen(self.target, self._bluetooth_changed))
        self._select_source(dt_util.utcnow())

    @callback
    def _select_source(self, now, *, throttle=False):
        sighting, home = self._bluetooth.observation(self.target)
        cloud = super()._position
        source = "cloud"
        if home and (cloud is None or sighting.timestamp > cloud.timestamp):
            # Silence is not evidence of departure. Never replay an older away
            # fix as a new departure once the home observation expires.
            if now - sighting.timestamp <= GRACE:
                source = "bluetooth"
            elif cloud is None or not self._bluetooth.cloud_at_home(cloud):
                source = None
        if (throttle and source == self._source and self._sighting and sighting
                and abs(sighting.timestamp - self._sighting.timestamp) < timedelta(minutes=1)):
            return False  # Limit writes for continuously advertising items.
        changed = (self._source, self._sighting) != (source, sighting)
        self._source, self._sighting = source, sighting
        return changed

    @callback
    def _bluetooth_changed(self, now):
        if self._select_source(now, throttle=True):
            self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self):
        self._select_source(dt_util.utcnow())
        super()._handle_coordinator_update()

    @property
    def _position(self):
        return super()._position if self._source == "cloud" else None

    @property
    def _archive_position(self):
        # A delayed network fix is still a genuine historical sample even
        # when Bluetooth is newer. Never label that point with the BLE state.
        return super()._position

    def _fix_state(self, position):
        if self._source == "cloud":
            return self.state
        active = zone.async_active_zone(self.hass, position.latitude, position.longitude, position.accuracy)
        if active is None:
            return STATE_NOT_HOME
        return STATE_HOME if active.entity_id == zone.ENTITY_ID_HOME else active.name

    @property
    def in_zones(self):
        return ["zone.home"] if self._source == "bluetooth" else None

    @property
    def source_type(self):
        return SourceType.BLUETOOTH_LE if self._source == "bluetooth" else SourceType.GPS

    @property
    def extra_state_attributes(self):
        attrs = super().extra_state_attributes
        if cloud := super()._position:
            attrs["last_seen"] = attrs["cloud_last_seen"] = cloud.timestamp.isoformat()
        if self._sighting:
            attrs["bluetooth_last_seen"] = self._sighting.timestamp.isoformat()
            attrs["bluetooth_rssi"] = self._sighting.rssi
        if self._source == "bluetooth" or (self._source == "cloud" and cloud is not None):
            attrs["location_source"] = self._source
        return attrs
