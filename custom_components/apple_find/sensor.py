"""Expose battery levels reported by Find My Devices."""

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import PERCENTAGE
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import DEVICES_ID
from .groups import DEVICES, group_id


async def async_setup_entry(hass, entry, async_add_entities):
    coordinator = entry.runtime_data
    coordinator.async_discover(
        entry, async_add_entities,
        lambda target, device: (
            BatterySensor(coordinator, target, device) if device.battery_level is not None else None
        ),
        subentry_id=group_id(entry, DEVICES),
    )


class BatterySensor(CoordinatorEntity, SensorEntity):
    _attr_has_entity_name = True
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator, target, device):
        super().__init__(coordinator)
        self.target = target
        self._attr_unique_id = f"{DEVICES_ID}:{target}:battery"
        self._attr_device_info = device.device_info(target)

    @property
    def native_value(self) -> int | None:
        device = (self.coordinator.data or {}).get(self.target)
        return device.battery_level if device is not None else None

    @property
    def available(self) -> bool:
        return super().available and self.native_value is not None
