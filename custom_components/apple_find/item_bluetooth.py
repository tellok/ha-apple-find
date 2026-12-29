"""Optional, passive Home Assistant Bluetooth observations for Find My items."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging

from homeassistant.components import zone
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.util import dt as dt_util

from .backend.item_bluetooth import DULT_SERVICE, build_candidates, match_item

LOGGER = logging.getLogger(__name__)
REFRESH_KEYS = timedelta(hours=1)


@dataclass(frozen=True)
class Sighting:
    timestamp: datetime
    rssi: int


class ItemBluetooth:
    """One passive observer per item catalog. Never modify the cloud snapshot."""

    def __init__(self, hass, entry, items):
        self.hass = hass
        self.items = items
        self.candidates = {}
        self.targets = set()
        self.scanners = {}
        self.last_home = {}
        self.seen = {}
        self.listeners = {}
        self.unsub = []
        self.watched = {}
        self.next_keys = None
        self.busy = False
        self.stopped = False
        entry.async_on_unload(self.stop)
        entry.async_on_unload(async_track_time_interval(hass, self.refresh, timedelta(seconds=15)))
        entry.async_create_background_task(hass, self.refresh(dt_util.utcnow()), "Apple Find item Bluetooth")

    @callback
    def stop(self):
        self.stopped = True
        self.reset()
        self.last_home.clear()

    @callback
    def reset(self):
        for remove in self.unsub:
            remove()
        self.unsub.clear()
        for _, remove in self.watched.values():
            remove()
        self.watched.clear()
        self.candidates.clear()
        self.targets.clear()
        self.scanners.clear()
        self.next_keys = None
        self.seen.clear()

    @callback
    def listen(self, target, notify):
        self.listeners[target] = notify
        return lambda: self.listeners.pop(target, None)

    @callback
    def observation(self, target):
        """All registered HA adapters and proxies are assumed to be at home."""
        latest = self.last_home.get(target)
        home = self.hass.states.get(zone.ENTITY_ID_HOME)
        return latest, bool(latest and home and home.state != STATE_UNAVAILABLE)

    @callback
    def _observe(self, info):
        if (info.source not in self.scanners
                or (target := match_item(self.candidates, info)) is None
                or target not in (self.items.data or {})):
            return
        age = self.bluetooth.MONOTONIC_TIME() - info.time
        # No startup replay, no sightings from a previous HA run, and never
        # advance presence by reading the same packet out of HA's cache.
        if not 0 <= age <= 30 or info.time <= self.started:
            return
        sources = self.seen.setdefault(target, {})
        previous = sources.get(info.source)
        timestamp = dt_util.utcnow() - timedelta(seconds=age)
        if previous and timestamp <= previous.timestamp + timedelta(seconds=1):
            return
        sighting = sources[info.source] = Sighting(timestamp, info.rssi)
        # A receiver disconnect or a delayed packet must not move time backwards.
        latest = self.last_home.get(target)
        if not latest or timestamp > latest.timestamp:
            self.last_home[target] = sighting
        # HA normally selects one receiver for each address. Once identified,
        # hear repeats on every receiver, even for an unchanged advertisement.
        watch = self.watched.get(target)
        if not watch or watch[0] != info.address:
            if watch:
                watch[1]()
            self.watched[target] = (info.address, self.bluetooth.async_register_advertisement_callback(
                self.hass, self._observe, info.address,
            ))

    @callback
    def _changed(self, info, change):
        if info.address.upper() not in self.candidates:
            return
        self._observe(info)
        self._publish()

    @callback
    def _publish(self):
        now = dt_util.utcnow()
        for notify in list(self.listeners.values()):
            notify(now)

    async def refresh(self, _now):
        """Recheck the scanner list, including late setup and disconnected proxies."""
        if self.busy or self.stopped:
            return
        if not self.unsub and (not self.items.data or "bluetooth" not in self.hass.config.components):
            return
        self.busy = True
        try:
            await self._refresh()
        except Exception as error:
            # Optional Bluetooth must not stop the cloud collector or tracker.
            LOGGER.debug("Apple Find Bluetooth unavailable (%s)", type(error).__name__)
            self.reset()
        finally:
            self.busy = False
        if not self.stopped:
            self._publish()

    async def _refresh(self):
        targets = set(self.items.data or {})
        if self.items.last_update_success:
            self.last_home = {k: v for k, v in self.last_home.items() if k in targets}
        if not targets or not self.items.last_update_success or "bluetooth" not in self.hass.config.components:
            self.reset()
            return
        from homeassistant.components import bluetooth

        # HA temporarily clears scanning during a BLE connection. A registered
        # receiver can still deliver real advertisements during that period.
        scanners = {s.source: s for s in bluetooth.async_current_scanners(self.hass)}
        if not scanners:
            self.reset()
            return
        self.bluetooth = bluetooth
        # Drop per-connection duplicates, keeping the latest sighting per item.
        for source, old in self.scanners.items():
            if scanners.get(source) is not old:
                for sources in self.seen.values():
                    sources.pop(source, None)
        self.scanners = scanners
        self.seen = {
            target: {k: s for k, s in sources.items() if k in scanners}
            for target, sources in self.seen.items() if target in targets
        }
        for target in self.watched.keys() - targets:
            self.watched.pop(target)[1]()
        now = dt_util.utcnow()
        if self.next_keys is None or targets != self.targets or now >= self.next_keys:
            start = bluetooth.MONOTONIC_TIME()
            candidates = await self.hass.async_add_executor_job(
                build_candidates, self.items.path.parent, targets, now,
            )
            if self.stopped or targets != set(self.items.data or {}):
                return
            if not candidates:
                self.reset()
                return
            self.targets = targets
            self.candidates = candidates
            self.next_keys = now + REFRESH_KEYS
            if not self.unsub:
                self.started = start
                for matcher in ({"manufacturer_id": 0x004C, "manufacturer_data_start": [0x12]},
                                {"service_data_uuid": DULT_SERVICE}):
                    self.unsub.append(bluetooth.async_register_callback(
                        self.hass, self._changed, {**matcher, "connectable": False},
                        bluetooth.BluetoothScanningMode.PASSIVE, replay=bluetooth.BluetoothCallbackReplay.DISABLED,
                    ))
        # The change callback skips identical packets. The manager still updates
        # their original reception times, even for passive-only receivers.
        for info in bluetooth.async_discovered_service_info(self.hass, connectable=False):
            self._observe(info)
