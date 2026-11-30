"""Store validated Apple Find GPS fixes separately from HA Recorder."""

from asyncio import Lock
from collections import deque
from datetime import timedelta
from hashlib import sha256
import logging
import sqlite3

import voluptuous as vol

from homeassistant.auth.permissions import filter_entity_ids_by_permission
from homeassistant.auth.permissions.const import POLICY_READ
from homeassistant.components import websocket_api
from homeassistant.components.websocket_api import messages
from homeassistant.const import EVENT_HOMEASSISTANT_FINAL_WRITE, STATE_UNKNOWN
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv, entity_registry as er
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.json import json_bytes
from homeassistant.util import dt as dt_util

from . import DOMAIN, history_keep_days, workspace_path
from .location_history_store import Fix, microseconds, pin_backup_files, read_fixes, write_fixes

_LOGGER = logging.getLogger(__name__)
_HISTORY_KEY = f"{DOMAIN}_location_history"
_COMMAND = f"{DOMAIN}/location_history"
_UNAVAILABLE = "apple_find_archive_unavailable"
_DATABASE_ERRORS = (OSError, sqlite3.Error)
_FLUSH = timedelta(seconds=15)


class LocationHistory:
    """Batch archive writes off the event loop."""

    def __init__(self, hass):
        self.hass = hass
        self.path = workspace_path(hass) / "state" / "location-history.sqlite3"
        self._pending = deque(maxlen=20_000)
        self._lock = Lock()
        self._next_purge = None
        self._last_keep_days = None
        self._disabled = False
        self._backup_active = False
        self._backup_connection = None
        self._unsubscribe = async_track_time_interval(
            hass, self.async_flush, _FLUSH, cancel_on_shutdown=False,
        )
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_FINAL_WRITE, self.async_finish)

    @callback
    def async_add(self, tracker_id, position, state) -> bool:
        if self._disabled or history_keep_days(self.hass) is None:
            return False
        self._pending.append(Fix(
            _tracker_key(tracker_id), microseconds(position.timestamp), position.latitude,
            position.longitude, position.accuracy, position.floor, state or STATE_UNKNOWN,
        ))
        return True

    async def async_flush(self, _event=None) -> None:
        async with self._lock:
            if not self._disabled and not self._backup_active:
                await self._async_write_pending()

    @callback
    def _async_disable(self, operation: str, error: OSError | sqlite3.Error) -> None:
        if self._disabled:
            return
        self._disabled = True
        self._pending.clear()
        _LOGGER.warning(
            "Apple Find SQLite location history disabled until Home Assistant restarts "
            "because %s failed (%s). Live tracking continues",
            operation,
            getattr(error, "sqlite_errorname", None) or type(error).__name__,
        )

    async def _async_write_pending(self) -> None:
        now = dt_util.utcnow()
        keep_days = history_keep_days(self.hass)
        if keep_days is None:
            self._pending.clear()
            self._last_keep_days = None
            return
        purge = keep_days != self._last_keep_days or self._next_purge is None or now >= self._next_purge
        if not self._pending and not purge:
            return
        fixes = list(self._pending)
        self._pending.clear()
        cutoff = microseconds(_history_cutoff(now, keep_days)) if purge else None
        try:
            if fixes or await self.hass.async_add_executor_job(self.path.is_file):
                await self.hass.async_add_executor_job(write_fixes, self.path, fixes, cutoff)
        except _DATABASE_ERRORS as error:
            self._async_disable("writing", error)
            return
        if purge:
            self._last_keep_days = keep_days
            self._next_purge = now + timedelta(days=1)

    async def async_read_response(self, message_id, trackers, start, end):
        """Return an encoded reply, or None when the archive is disabled."""
        async with self._lock:
            if history_keep_days(self.hass) is None:
                return json_bytes(messages.result_message(message_id, {}))
            if self._disabled:
                return None
            try:
                return await self.hass.async_add_executor_job(
                    _read_response, message_id, self.path, trackers, start, end,
                )
            except _DATABASE_ERRORS as error:
                self._async_disable("reading", error)
                return None

    async def async_prepare_backup(self) -> None:
        """Flush queued fixes and hold the archive steady while HA copies it."""
        async with self._lock:
            if self._disabled or self._backup_active or history_keep_days(self.hass) is None:
                return
            await self._async_write_pending()
            if self._disabled:
                return
            try:
                self._backup_connection = await self.hass.async_add_executor_job(pin_backup_files, self.path)
            except _DATABASE_ERRORS as error:
                self._async_disable("preparing the backup", error)
                return
            self._backup_active = True

    async def async_resume_after_backup(self) -> None:
        """Release the backup connection before resuming archive writes."""
        async with self._lock:
            try:
                if self._backup_connection is not None:
                    await self.hass.async_add_executor_job(self._backup_connection.close)
            except _DATABASE_ERRORS as error:
                self._async_disable("closing the backup connection", error)
            finally:
                self._backup_connection = None
                self._backup_active = False

    async def async_finish(self, _event) -> None:
        self._unsubscribe()
        await self.async_resume_after_backup()
        await self.async_flush()


@callback
def async_setup_location_history(hass) -> None:
    """Register the local location history provider once."""
    hass.data[_HISTORY_KEY] = LocationHistory(hass)
    websocket_api.async_register_command(hass, websocket_location_history)


@callback
def async_record_position(hass, tracker_id, position, state) -> bool:
    """Queue an Apple Find tracker fix from the integration's normal update path."""
    history = hass.data.get(_HISTORY_KEY)
    return history is not None and history.async_add(tracker_id, position, state)


@callback
def async_get_location_history(hass) -> LocationHistory | None:
    """Return the archive runtime if Apple Find has been set up."""
    return hass.data.get(_HISTORY_KEY)


@websocket_api.websocket_command({
    vol.Required("type"): _COMMAND,
    vol.Required("entity_ids"): [cv.entity_id],
    vol.Required("start_time"): cv.datetime,
    vol.Required("end_time"): cv.datetime,
})
@websocket_api.async_response
async def websocket_location_history(hass, connection, msg) -> None:
    """Read archived fixes with Home Assistant's entity permissions."""
    start, end = msg["start_time"], msg["end_time"]
    if start.tzinfo is None or end.tzinfo is None:
        connection.send_error(msg["id"], "invalid_period", "Timestamps must include a UTC offset")
        return
    keep_days = history_keep_days(hass)
    if keep_days is None:
        connection.send_result(msg["id"], {})
        return
    start = max(start, _history_cutoff(dt_util.utcnow(), keep_days))
    if start >= end:
        connection.send_result(msg["id"], {})
        return
    registry = er.async_get(hass)
    trackers = {}
    for entity_id in filter_entity_ids_by_permission(connection.user, msg["entity_ids"], POLICY_READ):
        if (entry := registry.async_get(entity_id)) and entry.platform == DOMAIN and entry.domain == "device_tracker":
            trackers[entity_id] = _tracker_key(entry.unique_id)
    if not trackers:
        connection.send_result(msg["id"], {})
        return
    history = hass.data[_HISTORY_KEY]
    response = await history.async_read_response(msg["id"], trackers, start, end)
    if response is None:
        connection.send_error(msg["id"], _UNAVAILABLE, "Apple Find location archive is unavailable")
    else:
        connection.send_message(response)


def _tracker_key(unique_id: str) -> bytes:
    return sha256(unique_id.encode()).digest()


def _history_cutoff(now, keep_days):
    # Keep very large configured values within datetime's representable range.
    return now - timedelta(days=min(keep_days, now.toordinal() - 1))


def _read_response(message_id, path, trackers, start, end):
    return json_bytes(messages.result_message(message_id, read_fixes(path, trackers, start, end)))
