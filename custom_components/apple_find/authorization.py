"""Shared Home Assistant setup and reauthentication for the native collectors."""
from datetime import timedelta
import json

import voluptuous as vol
from homeassistant.components import persistent_notification
from homeassistant.core import callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType
from homeassistant.helpers.singleton import singleton
from homeassistant.helpers.translation import async_get_translations

from . import DOMAIN, workspace_path
from .registration_notifications import async_setup_registration_notifications
from .runtime import async_get_runtime

start_registration_notifications = singleton((DOMAIN, "registration_notifications"))(async_setup_registration_notifications)

NOTIFICATION = "apple_findmy_native_reauth"
FRIEND_REGISTRATION_ISSUE = "https://github.com/tellok/ha-apple-find/issues/14"
SECRET = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def state_path(hass):
    return workspace_path(hass) / "state"


async def authorization_request(hass, action, **fields):
    try:
        runtime = await async_get_runtime(hass)
        return await runtime.async_authorize({"action": action, **fields})
    except RuntimeError:
        return {"status": "collector_unavailable"}


def authorization_required(directory):
    try:
        generation = (directory / "account.json").stat().st_mtime_ns
    except OSError:
        generation = None
    for source in ("people", "devices", "contacts"):
        try:
            marker = json.loads((directory / f"reauth-{source}.json").read_text())
            if marker["generation"] == generation:
                return True
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return False


async def enroll_optional_people(hass, entry, runtime, *, retry=False):
    status = await runtime.async_enroll_people(retry=retry)
    notification_id = f"apple_find_friends_{entry.entry_id}"
    if status in ("ready", "registered"):
        persistent_notification.async_dismiss(hass, notification_id)
        if status == "registered":
            await runtime.async_entry_changed(entry.entry_id, dict(entry.data), entry.options)
    elif status == "enrollment_failed":
        translations = await async_get_translations(hass, hass.config.language, "common", [DOMAIN])
        message = translations[f"component.{DOMAIN}.common.friends_registration"].format(issue_url=FRIEND_REGISTRATION_ISSUE)
        persistent_notification.async_create(
            hass, message, title="Apple Find", notification_id=notification_id,
        )
    return status


async def setup_authorization_monitor(hass, entry):
    async def check(_now=None):
        entries = sorted(hass.config_entries.async_entries(DOMAIN), key=lambda candidate: candidate.data.get("kind") != "devices")
        primary = next((candidate for candidate in entries if not candidate.disabled_by), None)
        if primary is not entry:
            return
        if await hass.async_add_executor_job(authorization_required, state_path(hass)):
            translations = await async_get_translations(hass, hass.config.language, "common", [DOMAIN])
            persistent_notification.async_create(
                hass,
                translations[f"component.{DOMAIN}.common.reauth_notification_message"],
                title=translations[f"component.{DOMAIN}.common.reauth_notification_title"],
                notification_id=NOTIFICATION,
            )
            entry.async_start_reauth(hass)
        else:
            persistent_notification.async_dismiss(hass, NOTIFICATION)

    entry.async_on_unload(async_track_time_interval(hass, check, timedelta(seconds=30)))
    await check()


class AppleAuthorizationFlow:
    """HA config flow for the shared native Apple session."""

    authorization_session = None

    @callback
    def async_remove(self):
        super().async_remove()
        if self.authorization_session is not None:
            self.hass.async_create_task(authorization_request(
                self.hass, "cancel", session=self.authorization_session,
            ))
            self.authorization_session = None

    async def async_step_reauth(self, entry_data):
        return await self.async_step_apple_login()

    async def async_step_reconfigure(self, user_input=None):
        return await self.async_step_apple_login(user_input)

    async def async_step_apple_login(self, user_input=None):
        errors = {}
        if user_input is not None:
            result = await authorization_request(
                self.hass, "login", username=user_input["username"].strip().lower(),
                password=user_input["password"],
            )
            status = result["status"]
            if status == "authorized":
                return await self._authorization_finished()
            if status == "verification_required":
                self.authorization_session = result["session"]
                return await self.async_step_apple_verification()
            errors["base"] = status
        return self._show_login(errors)

    def _show_login(self, errors):
        return self.async_show_form(step_id="apple_login", errors=errors, data_schema=vol.Schema({
            vol.Required("username"): str,
            vol.Required("password"): SECRET,
        }))

    async def async_step_apple_verification(self, user_input=None):
        errors = {}
        if user_input is not None:
            resend = user_input.get("resend", False)
            code = user_input.get("code", "").strip()
            if not resend and not (len(code) == 6 and code.isascii() and code.isdigit()):
                errors["base"] = "code_format"
            else:
                result = await authorization_request(
                    self.hass, "resend" if resend else "verify",
                    session=self.authorization_session, **({} if resend else {"code": code}),
                )
                status = result["status"]
                if status == "authorized":
                    return await self._authorization_finished()
                if status not in ("verification_required", "invalid_code"):
                    self.authorization_session = None
                    return self._show_login({"base": status})
                if status == "invalid_code":
                    errors["base"] = status
        return self.async_show_form(step_id="apple_verification", errors=errors, data_schema=vol.Schema({
            vol.Optional("code"): SECRET,
            vol.Optional("resend", default=False): bool,
        }))

    async def _authorization_finished(self):
        self.authorization_session = None
        persistent_notification.async_dismiss(self.hass, NOTIFICATION)
        if self.source == "reauth":
            return self.async_update_reload_and_abort(self._get_reauth_entry())
        if self.source == "reconfigure":
            return self.async_update_reload_and_abort(self._get_reconfigure_entry())
        return await self._authorized_setup()
