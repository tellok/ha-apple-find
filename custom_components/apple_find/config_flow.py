"""Set up native Find My contacts and devices using one Apple account."""

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.components import persistent_notification
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    BooleanSelector,
    EntitySelector,
    EntitySelectorConfig,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
)

from . import (
    CONF_HISTORY_ENABLED,
    CONF_HISTORY_KEEP_DAYS,
    DEFAULT_HISTORY_KEEP_DAYS,
    DEVICES_ID,
    DOMAIN,
    FRESH_LOGIN,
    history_config_entry,
)
from .authorization import (
    FRIEND_REGISTRATION_ISSUE,
    ITEM_SETUP_NOTIFICATION,
    SECRET,
    SIGN_IN_AFTER_REMOVAL,
    AppleAuthorizationFlow,
    authorization_request,
    state_path,
)
from .backend.icloud_contacts import CONF_CONTACT_NAMES, CONF_CONTACTS_PASSWORD
from .registration_notifications import exclude_manual_discovery
from .polling import CONF_WORK_ZONES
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
    _fresh_login = False

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DEVICES_ID)
        self._abort_if_unique_id_configured()
        unlink_marker = state_path(self.hass) / SIGN_IN_AFTER_REMOVAL
        if await self.hass.async_add_executor_job(unlink_marker.is_file):
            return await self.async_step_apple_login()
        status = (await authorization_request(self.hass, "status"))["status"]
        if status != "authorized":
            return await self.async_step_apple_login()
        return await self._authorized_setup()

    async def _authorized_setup(self, *, fresh_login=False):
        self._fresh_login = fresh_login
        self._abort_if_unique_id_configured()
        if not await self._people_registered():
            return await self.async_step_icloud_contacts({})
        return await self.async_step_icloud_contacts()

    async def async_step_icloud_contacts(self, user_input=None):
        errors = {}
        if user_input is not None:
            options, errors = await self._contacts_form_result(user_input)
            if not errors:
                if self._fresh_login:
                    unlink_marker = state_path(self.hass) / SIGN_IN_AFTER_REMOVAL
                    await self.hass.async_add_executor_job(unlink_marker.unlink, True)
                self._abort_if_unique_id_configured()
                data = {"kind": "devices"}
                if self._fresh_login:
                    data[FRESH_LOGIN] = True
                return self.async_create_entry(
                    title="Apple Find",
                    data=data,
                    options=options,
                    description="contacts_matching_saved" if options else None,
                )
        return self._show_contacts_form(errors, user_input)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return AppleFindOptionsFlow()


class AppleFindOptionsFlow(ContactsForm, config_entries.OptionsFlow):
    _item_session = None
    _item_devices = ()
    _friend_retry_task = None

    @callback
    def async_remove(self):
        super().async_remove()
        if self._friend_retry_task is not None:
            self._friend_retry_task.cancel()
        if self._item_session:
            self.hass.async_create_task(self._item_request("cancel"))

    async def _friend_location_step(self):
        return "friend_locations_completed" if await self._people_registered() else "friend_locations"

    async def async_step_init(self, user_input=None):
        from .backend.item_state import read_items

        menu = ["icloud_contacts", await self._friend_location_step()]
        if self.config_entry.data.get("kind") == "devices":
            configured = await self.hass.async_add_executor_job(read_items, state_path(self.hass))
            menu.append("items_configured" if configured else "items")
        if self.config_entry is history_config_entry(self.hass):
            menu.extend(("work_zones", "location_history"))
        return self.async_show_menu(step_id="init", menu_options=menu)

    async def async_step_work_zones(self, user_input=None):
        options = self.config_entry.options
        if user_input is not None:
            return self.async_create_entry(title="", data={**options, CONF_WORK_ZONES: user_input.get(CONF_WORK_ZONES, [])})
        default = ["zone.work"] if self.hass.states.get("zone.work") else []
        schema = vol.Schema({vol.Optional(CONF_WORK_ZONES): EntitySelector(EntitySelectorConfig(domain="zone", multiple=True))})
        return self.async_show_form(step_id="work_zones", data_schema=self.add_suggested_values_to_schema(
            schema, {CONF_WORK_ZONES: options.get(CONF_WORK_ZONES, default)}))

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
            exclude_manual_discovery(self.hass, self.config_entry, "contacts")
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

    async def _item_request(self, action, **fields):
        try:
            runtime = await async_get_runtime(self.hass)
            return await runtime.async_item_authorization(action, {"session": self._item_session, **fields})
        except RuntimeError:
            return {"status": "items_unavailable"}

    async def async_step_items_configured(self, user_input=None):
        return self.async_show_menu(step_id="items_configured", menu_options=["items"])

    async def async_step_items(self, user_input=None):
        if user_input is not None:
            result = await self._item_request("start")
            if result["status"] == "unlock":
                return await self._show_item_devices(result)
            if result["status"] == "confirm":
                return await self.async_step_items_confirm()
            return self._show_item_intro(result["status"])
        return self._show_item_intro()

    def _show_item_intro(self, error=None):
        return self.async_show_form(step_id="items", errors={"base": error} if error else {})

    async def async_step_items_confirm(self, user_input=None):
        error = None
        if user_input is not None:
            result = await self._item_request("confirm", password=user_input["password"])
            status = result["status"]
            if status == "verify":
                self._item_session = result["session"]
                return await self.async_step_items_verify()
            if status == "unlock":
                return await self._show_item_devices(result)
            error = status
        return self.async_show_form(
            step_id="items_confirm", errors={"base": error} if error else {},
            data_schema=vol.Schema({vol.Required("password"): SECRET}),
        )

    async def async_step_items_verify(self, user_input=None):
        error = None
        if user_input is not None:
            code = user_input["code"].strip().replace(" ", "")
            if len(code) == 6 and code.isascii() and code.isdecimal():
                result = await self._item_request("verify", code=code)
                if result["status"] == "unlock":
                    return await self._show_item_devices(result)
                error = result["status"]
                if error != "items_invalid_code":
                    return self._show_item_intro(error)
            else:
                error = "items_invalid_code"
        return self.async_show_form(
            step_id="items_verify", errors={"code": error} if error else {},
            data_schema=vol.Schema({vol.Required("code"): SECRET}),
        )

    async def _show_item_devices(self, result):
        self._item_session = result["session"]
        self._item_devices = result["devices"]
        return await self.async_step_items_unlock()

    async def async_step_items_unlock(self, user_input=None):
        error = None
        if user_input is not None:
            exclude_manual_discovery(self.hass, self.config_entry, "items")
            result = await self._item_request("unlock", device=user_input["device"], passcode=user_input["passcode"])
            status = result["status"]
            if status == "configured":
                self._item_session = None
                persistent_notification.async_dismiss(self.hass, ITEM_SETUP_NOTIFICATION)
                return self.async_abort(reason="items_saved")
            if status != "items_invalid_device":
                self._item_session = None
                return self._show_item_intro(status)
            error = status
        device = vol.Required("device", default=self._item_devices[0]["value"]) if len(self._item_devices) == 1 else vol.Required("device")
        errors = {"device": error} if error else {}
        if len(self._item_devices) > 1:
            errors["base"] = "items_try_another_device"
        return self.async_show_form(
            step_id="items_unlock", errors=errors,
            data_schema=vol.Schema({
                device: SelectSelector(SelectSelectorConfig(options=self._item_devices)),
                vol.Required("passcode"): SECRET,
            }),
        )
