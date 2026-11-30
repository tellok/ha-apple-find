"""Native Apple Find My for Home Assistant."""

import logging
from pathlib import Path
from time import monotonic

DOMAIN = "apple_find"
FRESH_LOGIN = "discovery_after_login"
DEVICES_ID = "apple_findmy_native_devices"
LOGGER = logging.getLogger(__name__)


def workspace_path(hass):
    return Path(hass.config.path(".findmy-people-headless"))


def _platforms(entry):
    from homeassistant.const import Platform

    if entry.data.get("kind") == "devices":
        return [Platform.DEVICE_TRACKER, Platform.BUTTON]
    return [Platform.DEVICE_TRACKER]


async def _async_remove_legacy_contacts_password(hass, entry):
    from homeassistant.helpers import device_registry as dr

    from .backend.icloud_contacts import CONF_CONTACT_NAMES, CONF_CONTACTS_PASSWORD
    from .backend.native_authorization import account_dsid

    if CONF_CONTACTS_PASSWORD not in entry.options:
        return

    dsid = None
    if entry.data.get("kind") == "devices" and CONF_CONTACT_NAMES not in entry.options:
        try:
            dsid = await hass.async_add_executor_job(account_dsid, workspace_path(hass) / "state")
        except OSError:
            LOGGER.debug("Apple Find could not read the account ID while migrating contact names")

    options = dict(entry.options)
    options.pop(CONF_CONTACTS_PASSWORD, None)
    if dsid and CONF_CONTACT_NAMES not in options:
        registry = dr.async_get(hass)
        # Preserve the contact names the previous release already displayed.
        names = {
            target: device.name
            for device in dr.async_entries_for_config_entry(registry, entry.entry_id)
            if device.name
            for domain, target in device.identifiers
            if domain == DOMAIN and target.startswith("contact:")
        }
        if names:
            options[CONF_CONTACT_NAMES] = {"dsid": dsid, "names": names}
    hass.config_entries.async_update_entry(entry, options=options)


async def async_setup_entry(hass, entry):
    from homeassistant.exceptions import ConfigEntryNotReady

    from .authorization import (
        enroll_optional_people,
        notify_item_setup,
        setup_authorization_monitor,
        start_registration_notifications,
    )
    from .runtime import async_get_runtime

    await _async_remove_legacy_contacts_password(hass, entry)

    started = monotonic()
    kind = "account" if entry.data.get("kind") == "devices" else "manual contact"
    LOGGER.debug("Setting up Apple Find %s entry", kind)
    try:
        runtime = await async_get_runtime(hass)
    except RuntimeError as error:
        raise ConfigEntryNotReady(str(error)) from None

    fresh_login = entry.data.get(FRESH_LOGIN, False)
    notifications = await start_registration_notifications(hass)
    if fresh_login:
        from .backend.item_state import read_items

        items = await hass.async_add_executor_job(read_items, workspace_path(hass) / "state")
        await notifications.async_begin(entry, items_configured=bool(items))
        data = dict(entry.data)
        data.pop(FRESH_LOGIN)
        hass.config_entries.async_update_entry(entry, data=data)

    if entry.data.get("kind") == "devices":
        from .devices import DevicesCoordinator
        from .groups import async_setup_groups

        await async_setup_groups(hass, entry)
        entry.runtime_data = DevicesCoordinator(hass, entry)
        await entry.runtime_data.async_refresh()
    await hass.config_entries.async_forward_entry_setups(entry, _platforms(entry))
    await runtime.async_entry_changed(entry.entry_id, dict(entry.data), entry.options)
    if entry.data.get("kind") == "devices":
        entry.async_on_unload(entry.add_update_listener(_async_update_settings))
        entry.async_create_background_task(
            hass, enroll_optional_people(hass, runtime),
            "Apple Find Friends registration",
        )
        if fresh_login:
            entry.async_create_background_task(hass, notify_item_setup(hass), "Apple Find item setup notice")
    await setup_authorization_monitor(hass, entry)
    LOGGER.info("Apple Find %s entry ready in %.2fs", kind, monotonic() - started)
    return True


async def _async_update_settings(hass, entry):
    from .runtime import async_get_runtime

    runtime = await async_get_runtime(hass)
    await runtime.async_entry_changed(entry.entry_id, dict(entry.data), entry.options)


async def async_unload_entry(hass, entry):
    from .runtime import async_get_runtime

    if not await hass.config_entries.async_unload_platforms(entry, _platforms(entry)):
        LOGGER.warning("Apple Find platform unload failed")
        return False
    runtime = await async_get_runtime(hass)
    await runtime.async_entry_changed(entry.entry_id, None)
    LOGGER.debug("Apple Find entry unloaded")
    return True


async def async_remove_entry(hass, entry):
    from homeassistant.components import persistent_notification

    from .registration_notifications import NOTIFICATIONS

    if service := hass.data.get(NOTIFICATIONS):
        await service.async_discard(entry.entry_id)
    persistent_notification.async_dismiss(hass, f"apple_find_discovery_{entry.entry_id}")
    persistent_notification.async_dismiss(hass, f"apple_find_friends_{entry.entry_id}")

    if entry.data.get("kind") == "devices":
        from .authorization import ITEM_SETUP_NOTIFICATION, require_sign_in_after_removal, state_path

        persistent_notification.async_dismiss(hass, ITEM_SETUP_NOTIFICATION)
        await hass.async_add_executor_job(require_sign_in_after_removal, state_path(hass))
        runtime = hass.data.get((DOMAIN, "runtime"))
        if runtime is not None:
            await runtime.async_forget_items()
        else:
            state = workspace_path(hass) / "state"
            for name in ("item-keys.json", "native-items.json", "reauth-items.json"):
                await hass.async_add_executor_job((state / name).unlink, True)
