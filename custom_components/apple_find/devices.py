"""Shared Home Assistant discovery for native devices."""

from dataclasses import dataclass, field
import json
import logging

from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import UpdateFailed
from homeassistant.util import dt as dt_util

from . import DOMAIN, workspace_path
from .protocol import Position
from .snapshots import SnapshotCoordinator

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class NativeDevice:
    name: str
    position: Position | None
    play_sound: bool
    discovery_key: str | None = None
    attributes: dict = field(default_factory=dict)
    battery_level: int | None = None

    def device_info(self, target):
        return DeviceInfo(identifiers={(DOMAIN, target)}, name=self.name, manufacturer="Apple")


class DevicesCoordinator(SnapshotCoordinator):
    def __init__(self, hass, entry, *, items=False):
        self.items = items
        self.path = workspace_path(hass) / "state" / ("native-items.json" if items else "native-devices.json")
        self.max_age = 7 * 24 * 60 * 60 if items else 900
        super().__init__(hass, LOGGER, config_entry=entry, name="Apple Find Items" if items else "Apple Find Devices",
                         accepts_snapshot=lambda path: path == self.path)

    def read_snapshot(self):
        try:
            snapshot = json.loads(self.path.read_text())
        except FileNotFoundError:
            if self.data is None:
                return {}  # First discovery is still pending.
            raise
        if snapshot.get("schema_version") != 1:
            raise ValueError("Unsupported device snapshot")
        if self.items:
            from .backend.native_authorization import account_dsid

            if str(snapshot["dsid"]) != account_dsid(self.path.parent):
                return {}
        now = dt_util.utcnow()
        devices = {}
        rejected = 0
        for row in snapshot["devices"]:
            target = row["target_id"]
            position = None
            if isinstance(report := row.get("position"), dict):
                try:
                    position = Position.from_snapshot(report, target_id=target, now=now, max_age=self.max_age)
                except (TypeError, ValueError, KeyError):
                    rejected += 1
            battery = row.get("battery_level")
            devices[target] = NativeDevice(
                row["name"], position, row.get("play_sound") is True, row.get("discovery_key"),
                attributes=row.get("attributes", {}) if self.items else {},
                battery_level=battery if type(battery) is int and 0 <= battery <= 100 else None,
            )
        LOGGER.debug("Apple Find device snapshot read (devices: %d, with usable location: %d, "
                     "rejected locations: %d)", len(devices),
                     sum(device.position is not None for device in devices.values()), rejected)
        return devices

    async def _async_update_data(self):
        try:
            devices = await self.hass.async_add_executor_job(self.read_snapshot)
            self.async_schedule_position_expiry((device.position for device in devices.values()), self.max_age)
            return devices
        except (OSError, ValueError, KeyError, TypeError) as error:
            LOGGER.debug("Apple Find device snapshot could not be read (%s)", type(error).__name__)
            raise UpdateFailed("Native device snapshot unavailable") from None

    @callback
    def async_discover(self, entry, async_add_entities, build_entity, *, subentry_id):
        registered = set()

        @callback
        def discover():
            entities = []
            for target, device in (self.data or {}).items():
                if target not in registered and (entity := build_entity(target, device)) is not None:
                    registered.add(target)
                    entities.append(entity)
            if entities:
                LOGGER.debug("Registering %d Apple Find device entities", len(entities))
                async_add_entities(entities, config_subentry_id=subentry_id)

        entry.async_on_unload(self.async_add_listener(discover))
        discover()
