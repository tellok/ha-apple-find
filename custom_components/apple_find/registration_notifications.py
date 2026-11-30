"""Summarize each fresh Apple sign-in's automatic discovery once."""

from datetime import timedelta
from html import escape
import re

from . import DOMAIN

WINDOW = timedelta(minutes=5)
NOTIFICATIONS = (DOMAIN, "discovery_notifications")
SOURCES = {"devices", "contacts", "items"}


def completed_device_names(entities, start, end, cutoffs, existing, name_for):
    """Collect one display name per newly registered device tracker."""
    names = {}
    for entity in entities:
        cutoff = cutoffs.get(entity.config_subentry_id, end)
        if entity.platform != DOMAIN or not entity.entity_id.startswith("device_tracker."):
            continue
        if entity.id in existing or entity.unique_id == "apple_findmy_people:me":
            continue
        # HA restores deleted registrations with their original creation time.
        registered = entity.created_at if entity.created_at >= start else entity.modified_at
        if not start <= registered < cutoff:
            continue
        names[entity.device_id or entity.entity_id] = name_for(entity)
    return sorted(names.values(), key=str.casefold)


def escaped_name(name):
    return re.sub(r"([\\`*_{}\[\]()#!|~])", r"\\\1", escape(" ".join(name.splitlines())))


class DiscoveryNotifications:
    def __init__(self, hass, store):
        self.hass = hass
        self.store = store
        self.pending = None
        self.cancel_timer = None

    async def async_start(self):
        saved = await self.store.async_load()
        if isinstance(saved, dict) and {"entry_id", "start", "manual", "outcomes", "existing", "expected"} <= saved.keys():
            self.pending = saved
            self.schedule()

    async def async_begin(self, entry, *, items_configured):
        from homeassistant.helpers import entity_registry as er
        from homeassistant.util import dt as dt_util

        if self.pending is not None and self.pending["entry_id"] == entry.entry_id:
            return
        registry = er.async_get(self.hass)
        existing = er.async_entries_for_config_entry(registry, entry.entry_id)
        self.pending = {
            "entry_id": entry.entry_id,
            "start": dt_util.utcnow().isoformat(),
            "manual": {},
            "outcomes": {},
            "existing": [entity.id for entity in existing],
            "expected": ["devices", "contacts", "items"] if items_configured else ["devices", "contacts"],
        }
        await self.store.async_save(self.pending)
        self.schedule()

    def schedule(self):
        from homeassistant.helpers.event import async_track_point_in_utc_time
        from homeassistant.util import dt as dt_util

        if self.cancel_timer:
            self.cancel_timer()
        end = dt_util.parse_datetime(self.pending["start"]) + WINDOW
        if end <= dt_util.utcnow():
            self.cancel_timer = None
            self.hass.async_create_task(self.async_report())
        else:
            self.cancel_timer = async_track_point_in_utc_time(self.hass, self.async_report, end)

    def record(self, source, failed):
        if self.pending is None or source not in SOURCES or source in self.pending["manual"]:
            return
        outcomes = self.pending["outcomes"]
        if outcomes.get(source) != failed:
            outcomes[source] = failed
            self.store.async_delay_save(lambda: self.pending, 1)

    def exclude(self, entry, source):
        from homeassistant.util import dt as dt_util

        pending = self.pending
        if pending is None or pending["entry_id"] != entry.entry_id or source in pending["manual"]:
            return
        pending["manual"][source] = dt_util.utcnow().isoformat()
        pending["outcomes"].pop(source, None)
        self.store.async_delay_save(lambda: self.pending, 1)

    async def async_discard(self, entry_id):
        if self.pending is None or self.pending["entry_id"] != entry_id:
            return
        self.pending = None
        if self.cancel_timer:
            self.cancel_timer()
            self.cancel_timer = None
        await self.store.async_save(None)

    async def async_report(self, _now=None):
        from homeassistant.components import persistent_notification
        from homeassistant.helpers import device_registry as dr, entity_registry as er
        from homeassistant.helpers.translation import async_get_translations
        from homeassistant.util import dt as dt_util

        pending = self.pending
        if pending is None:
            return
        translations = await async_get_translations(self.hass, self.hass.config.language, "common", [DOMAIN])
        if self.pending is not pending:
            return
        entry = self.hass.config_entries.async_get_entry(pending["entry_id"])
        await self.async_discard(pending["entry_id"])
        if entry is None:
            return

        start = dt_util.parse_datetime(pending["start"])
        end = start + WINDOW
        cutoffs = {
            group.subentry_id: min(end, dt_util.parse_datetime(pending["manual"][group.unique_id]))
            for group in entry.subentries.values() if group.unique_id in pending["manual"]
        }
        devices = dr.async_get(self.hass)
        registry = er.async_get(self.hass)

        def name_for(entity):
            device = devices.async_get(entity.device_id) if entity.device_id else None
            state = self.hass.states.get(entity.entity_id)
            if device and (name := device.name_by_user or device.name):
                return name
            return (state.name if state else None) or entity.name or entity.original_name or entity.entity_id

        names = completed_device_names(er.async_entries_for_config_entry(registry, entry.entry_id),
                                       start, end, cutoffs, set(pending["existing"]), name_for)
        prefix = f"component.{DOMAIN}.common"
        lines = []
        if names:
            lines = [f"**{translations[f'{prefix}.registration_completed']}**", ""]
            lines.extend(f"- {escaped_name(name)}" for name in names)
        outcomes = pending["outcomes"]
        if outcomes.get("contacts") is False:
            if lines:
                lines.append("")
            lines.append(translations[f"{prefix}.friends_registration_success"])
        if not lines and any(outcomes.get(source) is False for source in ("devices", "items")):
            lines.append(translations[f"{prefix}.discovery_completed"])
        failed_sources = {source for source, failed in outcomes.items() if failed}
        unfinished = set(pending["expected"]) - outcomes.keys() - pending["manual"].keys()
        for failure in sorted(failed_sources | unfinished):
            if lines:
                lines.append("")
            lines.append(translations[f"{prefix}.discovery_failed_{failure}"])
        if lines:
            persistent_notification.async_create(
                self.hass, "\n".join(lines), title=f"Apple Find · {translations[f'{prefix}.discovery_result']}",
                notification_id=f"apple_find_discovery_{entry.entry_id}",
            )


async def async_setup_registration_notifications(hass):
    from homeassistant.helpers.storage import Store

    service = DiscoveryNotifications(hass, Store(hass, 1, f"{DOMAIN}.registration_notifications", atomic_writes=True))
    hass.data[NOTIFICATIONS] = service
    await service.async_start()
    return service


def record_discovery_result(hass, source, failed):
    if service := hass.data.get(NOTIFICATIONS):
        service.record(source, failed)


def exclude_manual_discovery(hass, entry, source):
    if service := hass.data.get(NOTIFICATIONS):
        service.exclude(entry, source)
