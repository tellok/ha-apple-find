"""Discover per-target controls alongside the tracker for the same device or share."""

import math

from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.event import async_track_state_change_event

from . import DOMAIN
from .groups import CONTACTS, DEVICES, group_id
from .polling import CONF_WORK_ZONES


def contact_device_info(target, name):
    return DeviceInfo(identifiers={(DOMAIN, target)}, entry_type=DeviceEntryType.SERVICE,
                      name=name or "Me", translation_key="me" if target == "me" else None)


def discover_controls(entry, add_entities, build):
    if entry.data.get("kind") != "devices":
        target = entry.data["target_id"]
        add_entities([build(target, contact_device_info(target, entry.data["name"]), None)])
        return
    devices = entry.runtime_data
    devices.async_discover(entry, add_entities,
                           lambda key, row: build(key, row.device_info(key), devices),
                           subentry_id=group_id(entry, DEVICES))
    devices.contacts.async_discover(
        entry, add_entities, lambda key, row: build(key, contact_device_info(key, row[0]), devices.contacts),
        subentry_id=group_id(entry, CONTACTS),
    )


class TargetControl(Entity):
    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(self, entry, target, device_info, coordinator):
        self.entry = entry
        self.target = target
        self.coordinator = coordinator
        self._attr_device_info = device_info
        self._attr_unique_id = f"{target}:{self._attr_translation_key}"

    @property
    def resolved_target(self):
        if self.target == "me":
            row = (self.coordinator.data or {}).get("me")
            return row[2] if row else None
        return self.target

    def require_target(self):
        if (target := self.resolved_target) is None:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key="refresh_unavailable")
        return target

    @property
    def available(self):
        return (self.resolved_target is not None
                and (self.coordinator is None or self.target in (self.coordinator.data or {})))

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        if self.coordinator is not None:
            self.async_on_remove(self.coordinator.async_add_listener(self.async_write_ha_state))


async def async_watch_zones(hass, entry, runtime):
    unsubscribe = None
    watched = ()

    async def changed(event=None):
        zones = []
        for zone_id in watched:
            if (state := hass.states.get(zone_id)) is None:
                continue
            try:
                zone = tuple(float(state.attributes[field]) for field in ("latitude", "longitude", "radius"))
                if all(map(math.isfinite, zone)) and -90 <= zone[0] <= 90 and -180 <= zone[1] <= 180 and zone[2] >= 0:
                    zones.append(zone)
            except (KeyError, TypeError, ValueError):
                continue
        await runtime.async_zones_changed(tuple(zones))

    async def bind(_hass, current):
        nonlocal unsubscribe, watched
        selected = tuple(dict.fromkeys(["zone.home", *current.options.get(CONF_WORK_ZONES, ["zone.work"])]))
        if selected != watched:
            if unsubscribe:
                unsubscribe()
            watched = selected
            unsubscribe = async_track_state_change_event(hass, watched, changed)
            await changed()

    @callback
    def unload():
        if unsubscribe:
            unsubscribe()

    entry.async_on_unload(unload)
    entry.async_on_unload(entry.add_update_listener(bind))
    await bind(hass, entry)
