"""Set up native Find My contacts and devices using one Apple account."""

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers.selector import BooleanSelector, NumberSelector, NumberSelectorConfig, NumberSelectorMode

from . import CONF_HISTORY_ENABLED, CONF_HISTORY_KEEP_DAYS, DEFAULT_HISTORY_KEEP_DAYS, DEVICES_ID, DOMAIN, history_config_entry
from .authorization import FRIEND_REGISTRATION_ISSUE, SECRET, AppleAuthorizationFlow, authorization_request, state_path
from .backend.icloud_contacts import CONF_CONTACT_NAMES, CONF_CONTACTS_PASSWORD
from .runtime import async_get_runtime

PASSWORD_GUIDE_URL = (
    "https://github.com/tellok/ha-apple-find/blob/main/docs/icloud-app-specific-password.md"
)
LOCATION_HISTORY_CARD_URL = "https://github.com/tellok/ha-location-history-card"


class ContactsForm:
    async def _people_registered(self):
        from .backend.native_authorization import people_registered

        return await self.hass.async_add_executor_job(people_registered, state_path(self.hass))

    async def _contacts_form_result(self, user_input):
        password = user_input.get(CONF_CONTACTS_PASSWORD, "").strip()
        if not password:
            return {}, {}
        try:
            runtime = await async_get_runtime(self.hass)
            matches, error = await runtime.async_match_contact_names(password)
        except RuntimeError:
            return {}, {"base": "contacts_unavailable"}
        if error:
            return {}, {"base": error}
        return {CONF_CONTACT_NAMES: matches}, {}

    def _show_contacts_form(self, errors, user_input):
        schema = vol.Schema({vol.Optional(CONF_CONTACTS_PASSWORD): SECRET})
        if errors:
            # Refill the password field only in the failed form for this flow.
            schema = self.add_suggested_values_to_schema(schema, user_input)
        return self.async_show_form(
            step_id="icloud_contacts",
            errors=errors,
            data_schema=schema,
            description_placeholders={"password_guide_url": PASSWORD_GUIDE_URL},
        )


class FindMyConfigFlow(AppleAuthorizationFlow, ContactsForm, config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DEVICES_ID)
        self._abort_if_unique_id_configured()
        status = (await authorization_request(self.hass, "status"))["status"]
        if status != "authorized":
            return await self.async_step_apple_login()
        return await self._authorized_setup()

    async def _authorized_setup(self):
        self._abort_if_unique_id_configured()
        if not await self._people_registered():
            return await self.async_step_icloud_contacts({})
        return await self.async_step_icloud_contacts()

    async def async_step_icloud_contacts(self, user_input=None):
        errors = {}
        if user_input is not None:
            options, errors = await self._contacts_form_result(user_input)
            if not errors:
                self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title="Apple Find",
                    data={"kind": "devices"},
                    options=options,
                    description="contacts_matching_saved" if options else None,
                )
        return self._show_contacts_form(errors, user_input)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return AppleFindOptionsFlow()


class AppleFindOptionsFlow(ContactsForm, config_entries.OptionsFlow):
    _friend_retry_task = None

    @callback
    def async_remove(self):
        super().async_remove()
        if self._friend_retry_task is not None:
            self._friend_retry_task.cancel()

    async def _friend_location_step(self):
        return "friend_locations_completed" if await self._people_registered() else "friend_locations"

    async def async_step_init(self, user_input=None):
        menu = ["icloud_contacts", await self._friend_location_step()]
        if self.config_entry is history_config_entry(self.hass):
            menu.append("location_history")
        return self.async_show_menu(step_id="init", menu_options=menu)

    async def async_step_location_history(self, user_input=None):
        options = self.config_entry.options
        errors = {}
        if user_input is not None:
            enabled = user_input[CONF_HISTORY_ENABLED]
            days = user_input.get(CONF_HISTORY_KEEP_DAYS)
            valid_days = days is not None and days >= 1 and days % 1 == 0
            if not enabled or valid_days:
                new_options = {**options, CONF_HISTORY_ENABLED: enabled}
                if valid_days:
                    new_options[CONF_HISTORY_KEEP_DAYS] = int(days)
                return self.async_create_entry(title="", data=new_options)
            errors[CONF_HISTORY_KEEP_DAYS] = "invalid_history_keep_days"
        return self.async_show_form(
            step_id="location_history",
            data_schema=self.add_suggested_values_to_schema(
                vol.Schema({
                    vol.Required(CONF_HISTORY_ENABLED, default=options.get(CONF_HISTORY_ENABLED) is True):
                        BooleanSelector(),
                    vol.Optional(CONF_HISTORY_KEEP_DAYS): NumberSelector(
                        NumberSelectorConfig(min=1, step=1, mode=NumberSelectorMode.BOX),
                    ),
                }),
                {
                    CONF_HISTORY_ENABLED: options.get(CONF_HISTORY_ENABLED, False),
                    CONF_HISTORY_KEEP_DAYS: options.get(CONF_HISTORY_KEEP_DAYS, DEFAULT_HISTORY_KEEP_DAYS),
                    **(user_input or {}),
                },
            ),
            errors=errors,
            description_placeholders={"location_history_card_url": LOCATION_HISTORY_CARD_URL},
        )

    async def async_step_icloud_contacts(self, user_input=None):
        errors = {}
        if user_input is not None:
            options, errors = await self._contacts_form_result(user_input)
            if not errors:
                entry = self.config_entry
                current = dict(entry.options)
                current.pop(CONF_CONTACTS_PASSWORD, None)
                if not options:
                    return self.async_create_entry(title="", data=current)
                self.hass.config_entries.async_update_entry(entry, options={**current, **options})
                return self.async_abort(reason="contacts_matching_saved")
        return self._show_contacts_form(errors, user_input)

    async def async_step_friend_locations(self, user_input=None):
        return self._show_friend_locations(await self._friend_location_step())

    def _show_friend_locations(self, step_id):
        return self.async_show_menu(
            step_id=step_id,
            menu_options=["retry_friend_locations"],
            description_placeholders={"issue_url": FRIEND_REGISTRATION_ISSUE},
        )

    async def async_step_friend_locations_completed(self, user_input=None):
        return await self.async_step_friend_locations(user_input)

    async def async_step_friend_locations_failed(self, user_input=None):
        return self._show_friend_locations("friend_locations_failed")

    async def async_step_retry_friend_locations(self, user_input=None):
        if self._friend_retry_task is None:
            self._friend_retry_task = self.hass.async_create_task(self._retry_friend_locations())
        if not self._friend_retry_task.done():
            return self.async_show_progress(
                step_id="retry_friend_locations",
                progress_action="friend_registration",
                progress_task=self._friend_retry_task,
            )
        status = self._friend_retry_task.result()
        self._friend_retry_task = None
        return self.async_show_progress_done(
            next_step_id="friend_locations_completed" if status in ("ready", "registered") else "friend_locations_failed",
        )

    async def _retry_friend_locations(self):
        try:
            runtime = await async_get_runtime(self.hass)
            return await runtime.async_enroll_people(retry=True)
        except RuntimeError:
            return "enrollment_failed"
