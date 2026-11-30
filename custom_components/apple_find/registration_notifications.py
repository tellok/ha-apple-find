"""Report new registry entries in five-minute batches after Apple sign-in."""

import asyncio
from collections import defaultdict
from datetime import timedelta
from html import escape
import re

from . import DOMAIN

WINDOW = timedelta(minutes=5)


def window_start(instant):
    return instant.replace(minute=instant.minute - instant.minute % 5, second=0, microsecond=0)


def completed_batches(entities, since, until):
    """Only creations in closed windows count; updates to an existing row do not."""
    batches = defaultdict(list)
    for entity in entities:
        if entity.platform == DOMAIN and since <= entity.created_at < until:
            batches[window_start(entity.created_at)].append(entity.entity_id)
    return sorted(batches.items())


async def async_setup_registration_notifications(hass):
    from homeassistant.components import persistent_notification
    from homeassistant.helpers import entity_registry as er
    from homeassistant.helpers.event import async_track_utc_time_change
    from homeassistant.helpers.storage import Store
    from homeassistant.helpers.translation import async_get_translations
    from homeassistant.util import dt as dt_util

    store = Store(hass, 1, f"{DOMAIN}.registration_notifications", atomic_writes=True)
    saved = await store.async_load()
    if saved is None:
        # Start before forwarding platforms. Existing installations keep their history.
        since = dt_util.utcnow()
        await store.async_save(since.isoformat())
    else:
        since = dt_util.parse_datetime(saved)
    registry = er.async_get(hass)
    lock = asyncio.Lock()

    async def report(now):
        nonlocal since
        async with lock:
            until = window_start(now)
            if until <= since:
                return
            entities = (
                entity for entry in hass.config_entries.async_entries(DOMAIN)
                for entity in er.async_entries_for_config_entry(registry, entry.entry_id)
            )
            batches = completed_batches(entities, since, until)
            if batches:
                translations = await async_get_translations(hass, hass.config.language, "common", [DOMAIN])
                title = translations[f"component.{DOMAIN}.common.registration_completed"]
                for start, entity_ids in batches:
                    end = start + WINDOW
                    lines = [f"{dt_util.as_local(start):%Y-%m-%d %H:%M} – {dt_util.as_local(end):%H:%M}", ""]
                    for entity_id in sorted(entity_ids):
                        state = hass.states.get(entity_id)
                        name = state.name if state else entity_id
                        # Names may contain user-supplied Markdown or line breaks.
                        label = re.sub(r"([\\`*_{}\[\]()#!|~])", r"\\\1", escape(" ".join(name.splitlines())))
                        lines.append(f"- {label} (`{entity_id}`)" if name != entity_id else f"- `{entity_id}`")
                    persistent_notification.async_create(
                        hass, "\n".join(lines), title=f"Apple Find · {title}",
                        notification_id=f"apple_find_registered_{int(start.timestamp())}",
                    )
                await store.async_save(until.isoformat())
            since = until

    async_track_utc_time_change(hass, report, minute=range(0, 60, 5), second=0)
    await report(dt_util.utcnow())
