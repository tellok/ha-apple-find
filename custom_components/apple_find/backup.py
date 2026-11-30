"""Prepare Apple Find's location archive for Home Assistant backups."""

from .location_history import async_get_location_history


async def async_pre_backup(hass) -> None:
    """Flush and pause archive writes before the configuration is copied."""
    if history := async_get_location_history(hass):
        await history.async_prepare_backup()


async def async_post_backup(hass) -> None:
    """Resume archive writes after the backup finishes."""
    if history := async_get_location_history(hass):
        await history.async_resume_after_backup()
