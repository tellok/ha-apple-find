"""Own the native Find My clients for every entry in this HA instance."""

import argparse
import asyncio
from contextlib import suppress
from dataclasses import replace
import logging
from time import monotonic

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.exceptions import HomeAssistantError

from . import DOMAIN, async_prepare_workspace, contact_snapshot_path, workspace_path
from .backend import environment as backend_environment
from .polling import CONF_INTERVALS
from .snapshots import notify_snapshot_changed

LOGGER = logging.getLogger(__name__)
CONTACT_DISCOVERY_SECONDS = 300


class NativeRuntime:
    """Run the native clients on one Core thread with their own asyncio loop.

    The existing protocol code uses synchronous filesystem operations for
    session, key, and snapshot files. Keeping it off HA's loop also allows one
    provider and one APNs key-delivery flow to be shared by all entries.
    """

    def __init__(self, hass):
        self.hass = hass
        self.workspace = workspace_path(hass)
        self.ready = hass.loop.create_future()
        self.entries = {}
        self.contacts = ()
        self.zones = ()
        self.own_device = None
        self.contact_position_ttl = 300
        self.contact_generation = None
        self.contact_dsid = None
        self.collectors = {}
        self.authorization_tasks = set()

    async def async_start(self):
        self.future = self.hass.loop.run_in_executor(None, self._run)
        unsubscribe = self.hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, self.async_stop)
        try:
            await asyncio.shield(self.ready)
        except RuntimeError:
            unsubscribe()
            raise

    def _run(self):
        try:
            asyncio.run(self._main())
        except Exception as error:
            self.hass.loop.call_soon_threadsafe(
                self._failed, type(error).__name__, backend_environment.failure_origin(error)
            )

    def _failed(self, error_type, origin):
        if not self.ready.done():
            LOGGER.warning("Apple Find runtime setup failed (%s)", origin)
            self.ready.set_exception(RuntimeError(f"Find My runtime setup failed ({error_type})"))
        else:
            LOGGER.error("Find My runtime stopped (%s)", origin)

    async def _main(self):
        backend_environment.environment = backend_environment.Environment.for_core(self.workspace)
        from .backend import native_devices, native_people, people_keys
        from .backend.emulated_anisette import EmulatedMacAnisette
        from .backend.location_updates import LocationUpdates
        from .backend.native_authorization import AuthorizationBridge

        self.native_people = native_people
        self.people_keys = people_keys
        self.native_devices = native_devices
        self.loop = asyncio.get_running_loop()
        self.stop = asyncio.Event()
        self.entry_lock = asyncio.Lock()
        self.enrollment_lock = asyncio.Lock()
        self.state = backend_environment.environment.state
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.provider = EmulatedMacAnisette.from_json() if (
            backend_environment.environment.adi / "identity.json"
        ).is_file() else None
        self.updates = LocationUpdates(self.provider, self._snapshot_changed, self._discovery_outcome)
        self.provision_lock = asyncio.Lock()
        self.authorization = AuthorizationBridge(workspace=backend_environment.environment, provider=self.provider)
        self.item_authorization = None
        LOGGER.info("Apple Find runtime started (Apple identity ready: %s)", self.provider is not None)
        self.hass.loop.call_soon_threadsafe(self.ready.set_result, None)
        await self.stop.wait()

        tasks = [task for _, task in self.collectors.values()] + list(self.authorization_tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.authorization.discard()
        if self.item_authorization is not None:
            await self.item_authorization.close()
        if self.provider is not None:
            await self.provider.close()
        LOGGER.info("Apple Find runtime shut down")

    async def async_stop(self, _event):
        try:
            await asyncio.shield(self.ready)
        except RuntimeError:
            return
        if not self.future.done():
            self.loop.call_soon_threadsafe(self.stop.set)
            await self.future

    async def _call(self, method, *args):
        await asyncio.shield(self.ready)
        if self.future.done():
            raise RuntimeError("Find My runtime has stopped")
        return await asyncio.wrap_future(
            asyncio.run_coroutine_threadsafe(method(*args), self.loop)
        )

    async def async_entry_changed(self, entry_id, data, options=None):
        await self._call(self._entry_changed, entry_id, data, options)

    async def _entry_changed(self, entry_id, data, options):
        from .backend.icloud_contacts import CONF_CONTACT_NAMES
        async with self.entry_lock:
            previous = self.entries.get(entry_id)
            names = (options or {}).get(CONF_CONTACT_NAMES)
            if data is None:
                self.entries.pop(entry_id, None)
            else:
                self.entries[entry_id] = {**data, CONF_CONTACT_NAMES: names,
                                          CONF_INTERVALS: dict((options or {}).get(CONF_INTERVALS, {}))}
            self.updates.account_changed()
            self._configure_polling()

            changed_entry = data if data is not None else previous
            if changed_entry is not None and (
                changed_entry.get("kind") != "devices" or names != (previous or {}).get(CONF_CONTACT_NAMES)
            ):
                self._snapshot_changed()

            if self.provider is None:
                LOGGER.debug("Waiting for Apple authorization before starting collectors")
                return

            devices = any(entry.get("kind") == "devices" for entry in self.entries.values())
            await self._sync_friend_collectors(devices)
            await self._set_collector("items", devices and (self.state / "item-keys.json").is_file(), self._collect_items)
            await self._set_collector(
                "devices", devices,
                lambda: self.updates.run(self.updates.devices),
            )

    async def _sync_friend_collectors(self, devices):
        from .backend.native_authorization import people_http_ready, people_registered, saved_push

        friends = people_registered(self.state)
        http_ready = friends or people_http_ready(self.state)
        discover = bool(self.entries and http_ready)
        await self._set_collector("contacts", discover, self._discover_contacts)
        if not discover:
            self.contact_generation = None
            self.contacts = ()
            self.own_device = None
        if http_ready and self.entries:
            self._sync_people()
        else:
            self.updates.set_shares({})
        await self._set_collector("people", bool(self.updates.shares), lambda: self.updates.run(self.updates.people))
        push_mode = None
        if friends and self.entries:
            push_mode = "household"
        elif devices and (identity := saved_push(self.state)) and identity.get("token"):
            push_mode = "devices"
        await self._set_collector(
            "push", push_mode,
            lambda: self.people_keys.watch_keys(self.updates.shares.values(), asyncio.Event(),
                                                updates=self.updates, devices_only=push_mode == "devices"),
        )

    def _configure_polling(self):
        intervals = {}
        for entry in self.entries.values():
            if "target_id" in entry and "poll_seconds" in entry:
                intervals[entry["target_id"]] = entry["poll_seconds"]
            intervals.update(entry.get(CONF_INTERVALS, {}))
        self.updates.configure(intervals, self.zones)

    async def async_zones_changed(self, zones):
        await self._call(self._zones_changed, zones)

    async def _zones_changed(self, zones):
        self.zones = zones
        self._configure_polling()

    async def async_refresh_target(self, target):
        from .backend.location_updates import RefreshError
        try:
            await self._call(self.updates.refresh, target)
        except RefreshError as error:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key=str(error)) from None

    async def async_item_authorization(self, action, fields):
        return await self._call(self._authorize_items, action, fields)

    async def _authorize_items(self, action, fields):
        from .backend import native_items

        task = asyncio.current_task()
        self.authorization_tasks.add(task)
        try:
            if not any(entry.get("kind") == "devices" for entry in self.entries.values()):
                return {"status": "items_login_required"}
            if self.item_authorization is None:
                self.item_authorization = native_items.ItemAuthorization(self.state)
            result = await self.item_authorization.request(self.provider, action, **fields)
            if result["status"] == "configured":
                async with self.entry_lock:
                    await self._set_collector("items", None, None)
                    if any(entry.get("kind") == "devices" for entry in self.entries.values()):
                        await self._set_collector("items", True, self._collect_items)
            return result
        finally:
            self.authorization_tasks.discard(task)

    async def async_forget_items(self):
        await self._call(self._forget_items)

    async def _forget_items(self):
        if self.item_authorization is not None:
            async with self.item_authorization.lock:
                await self.item_authorization.close()
        for name in ("item-keys.json", "native-items.json", "reauth-items.json"):
            (self.state / name).unlink(missing_ok=True)

    def _discovery_outcome(self, source, failed):
        from .registration_notifications import record_discovery_result

        self.hass.loop.call_soon_threadsafe(record_discovery_result, self.hass, source, failed)

    async def _collect_items(self):
        from .backend.native_items import collect

        await collect(
            self.state, self.provider, self._snapshot_changed,
            on_outcome=lambda failed: self._discovery_outcome("items", failed),
        )

    async def async_enroll_people(self, *, retry=False):
        return await self._call(self._enroll_people, retry)

    async def _enroll_people(self, retry):
        async with self.enrollment_lock:
            if self.provider is None:
                return "login_required"
            try:
                status = await self.authorization.enroll_people(retry=retry)
            except Exception as error:
                LOGGER.warning("Optional Find My Friends registration failed (%s)", backend_environment.failure_origin(error))
                return "enrollment_failed"
            if status == "registered":
                async with self.entry_lock:
                    # Existing collectors may still hold the previous receiver in memory.
                    await self._set_collector("push", None, None)
                    devices = any(entry.get("kind") == "devices" for entry in self.entries.values())
                    await self._sync_friend_collectors(devices)
            return status

    def _sync_people(self):
        from .backend.apple_probe import account_generation
        have_roster = self.contact_generation is not None and self.contact_generation == account_generation()
        contacts = self.contacts if have_roster else ()
        shares = {}
        manual = {}
        for entry in self.entries.values():
            if entry.get("kind") != "devices":
                target = entry["target_id"]
                handle = target.removeprefix("friend:")
                manual[handle] = (target, contact_snapshot_path(self.hass, entry["snapshot_path"]), entry.get("max_age", 300))
        discovered = {alias: contact for contact in contacts for alias in contact.handles}
        selected = [(target, handle, path, discovered[handle].relationship_id if handle in discovered else None, age)
                    for handle, (target, path, age) in manual.items() if not have_roster or handle in discovered]
        if any(entry.get("kind") == "devices" for entry in self.entries.values()):
            selected.extend((contact.target, contact.handles[0], self.state / "contacts" / contact.snapshot_name,
                             contact.relationship_id, self.contact_position_ttl)
                            for contact in contacts if manual.keys().isdisjoint(contact.handles))
        for target, handle, path, relationship, age in selected:
            previous = self.updates.shares.get(target)
            if (previous and previous.args.snapshot == path and previous.args.target == handle
                    and relationship in (None, previous.args.relationship_id)):
                previous.args.max_age = age
                shares[target] = previous
            else:
                shares[target] = self.native_people.PollTarget(argparse.Namespace(
                    target=handle, snapshot=path, relationship_id=relationship, max_age=age, provider=self.provider,
                ))
        self.updates.set_shares(shares)

    def _snapshot_changed(self, path=None):
        notify_snapshot_changed(self.hass, path)

    async def async_contacts(self):
        return await self._call(self._contacts)

    async def _contacts(self):
        from .backend.apple_probe import account_generation
        from .backend.icloud_contacts import CONF_CONTACT_NAMES

        if self.contact_generation != account_generation():
            return (), None, self.contact_position_ttl
        saved = next(
            (entry.get(CONF_CONTACT_NAMES) for entry in self.entries.values() if entry.get("kind") == "devices"),
            None,
        )
        contacts = self.contacts
        if self.contact_dsid is not None and saved and saved["dsid"] == self.contact_dsid:
            names = saved["names"]
            contacts = tuple(
                replace(contact, name=names[contact.target]) if contact.target in names else contact
                for contact in contacts
            )
        return contacts, self.own_device, self.contact_position_ttl

    async def async_match_contact_names(self, password):
        """Return names for current Find My shares after a single address book read."""
        return await self._call(self._match_contact_names, password, self.hass.config.country)

    async def _match_contact_names(self, password, region):
        from aiohttp import ClientError
        from defusedxml.common import DefusedXmlException
        from xml.etree.ElementTree import ParseError

        from .backend.apple_probe import account_generation
        from .backend.icloud_contacts import ContactsAuthError, fetch_index, match_name
        from .backend.native_authorization import account_dsid

        generation = account_generation()
        if self.provider is None or generation is None:
            return None, "contacts_unavailable"

        try:
            dsid = account_dsid(self.state)
            contacts, _, _ = await self.native_people.discover_contacts(self.provider)
            if dsid is None or generation != account_generation():
                return None, "contacts_unavailable"
            index = await fetch_index(self.state / "account.json", password, region)
        except ContactsAuthError:
            return None, "contacts_invalid_auth"
        except (ClientError, DefusedXmlException, OSError, ParseError, ValueError, KeyError, TypeError, RuntimeError) as error:
            LOGGER.debug("iCloud Contacts name matching failed (%s)", type(error).__name__)
            return None, "contacts_unavailable"
        if generation != account_generation():
            return None, "contacts_unavailable"
        names = {
            contact.target: name
            for contact in contacts
            if (name := match_name(contact.handles, index, region))
        }
        return {"dsid": dsid, "names": names}, None

    async def _discover_contacts(self):
        from aiohttp import ClientError

        from .backend.apple_probe import account_generation, mark_reauth
        from .backend.native_authorization import account_dsid
        from .backend.native_people import AppleRequestError

        last_failure = None
        while True:
            generation = account_generation()
            delay = CONTACT_DISCOVERY_SECONDS
            started = monotonic()
            failure = None
            try:
                dsid = self.contact_dsid if generation == self.contact_generation else account_dsid(self.state)
                contacts, own_device, position_ttl = await self.native_people.discover_contacts(self.provider)
            except AppleRequestError as error:
                if error.status == 401:
                    mark_reauth("contacts", generation, required=True)
                if error.status == 429:
                    delay = 2700
                failure = f"Apple status {error.status}"
            except (ClientError, OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
                failure = backend_environment.failure_origin(error)
            else:
                if last_failure is not None:
                    LOGGER.info("Find My contact discovery recovered")
                LOGGER.debug(
                    "Find My contact discovery completed (contacts: %d, "
                    "own location device selected: %s, position TTL: %ss, elapsed: %.2fs)",
                    len(contacts), own_device is not None, position_ttl, monotonic() - started,
                )
                async with self.entry_lock:
                    if generation == account_generation():
                        self.updates.account_changed()
                        changed = (contacts, own_device, position_ttl, generation) != (
                            self.contacts, self.own_device, self.contact_position_ttl, self.contact_generation,
                        )
                        self.contacts = contacts
                        self.own_device = own_device
                        self.contact_position_ttl = position_ttl
                        self.contact_generation = generation
                        self.contact_dsid = dsid
                        if changed:
                            self._snapshot_changed()
                        self._sync_people()
                        await self._set_collector("people", bool(self.updates.shares),
                                                  lambda: self.updates.run(self.updates.people))
                    else:
                        LOGGER.debug("Discarded contact discovery result after Apple session changed")
                mark_reauth("contacts", generation, required=False)
            if failure is not None:
                LOGGER.log(
                    logging.WARNING if failure != last_failure else logging.DEBUG,
                    "Find My contact discovery failed (%s), retry in %ss", failure, delay,
                )
            if generation == account_generation():
                self._discovery_outcome("contacts", failure is not None)
            last_failure = failure
            for remaining in range(0, delay, 15):
                await asyncio.sleep(min(15, delay - remaining))
                if account_generation() != generation:
                    break

    async def _set_collector(self, name, settings, collect):
        current = self.collectors.get(name)
        if current is not None:
            previous, task = current
            if previous == settings:
                return
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
            self.collectors.pop(name, None)
            LOGGER.debug("Apple Find %s collector stopped", name)
        if settings:
            self.collectors[name] = settings, asyncio.create_task(self._retry(name, collect))
            LOGGER.debug("Apple Find %s collector started", name)

    async def _retry(self, name, collect):
        while True:
            try:
                await collect()
            except Exception as error:
                LOGGER.warning("Find My %s client stopped unexpectedly (%s), retry in 60s",
                               name, backend_environment.failure_origin(error))
            await asyncio.sleep(60)

    async def async_play_sound(self, target):
        error = await self._call(self._play_sound, target)
        if error:
            LOGGER.warning("Find My Play Sound failed (%s)", error)
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key=error)
        LOGGER.info("Find My Play Sound accepted by Apple")

    async def _play_sound(self, target):
        from aiohttp import ClientError

        from .backend.apple_probe import PROXY, VerifiedHttpSession, account_generation, mark_reauth
        from .backend.native_people import AppleRequestError

        if self.provider is None:
            return "sound_reauth"
        generation = account_generation()
        http = None
        try:
            LOGGER.debug("Sending Find My Play Sound request")
            http = VerifiedHttpSession(PROXY, persist_cookies=False)
            await self.native_devices.play_sound(self.provider, http, target)
        except self.native_devices.SoundTargetUnavailable:
            return "sound_target_unavailable"
        except AppleRequestError as error:
            LOGGER.debug("Find My Play Sound rejected (status: %s)", error.status)
            if error.status == 401:
                mark_reauth("devices", generation, required=True)
                return "sound_reauth"
            return "sound_rejected"
        except (ClientError, OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            LOGGER.debug("Find My Play Sound request failed (%s)", type(error).__name__)
            return "sound_request_failed"
        finally:
            if http is not None:
                await http.close()
        return None

    async def async_authorize(self, request):
        return await self._call(self._authorize, request)

    async def _authorize(self, request):
        task = asyncio.current_task()
        action = request.get("action")
        started = monotonic()
        self.authorization_tasks.add(task)
        try:
            if self.provider is None:
                if action == "status":
                    return {"status": "login_required"}
                if action == "login":
                    from .backend.emulated_anisette import EmulatedMacAnisette

                    async with self.provision_lock:
                        if self.provider is None:
                            LOGGER.debug("Provisioning Apple Find identity")
                            self.provider = await EmulatedMacAnisette.provision()
                            self.authorization.provider = self.provider
                            self.updates.provider = self.provider
                            LOGGER.debug("Apple Find identity provisioned")
            result = await self.authorization.handle(request)
            if action in ("login", "verify", "resend"):
                status = result["status"]
                LOGGER.debug("Apple Find %s completed with %s in %.2fs", action, status, monotonic() - started)
                if status == "authorized":
                    async with self.entry_lock:
                        self.updates.account_changed()
                        self.contacts = ()
                        self.own_device = None
                        await self._sync_friend_collectors(any(e.get("kind") == "devices" for e in self.entries.values()))
                    self._snapshot_changed()
                    LOGGER.info("Apple Find authorization completed")
                elif status not in ("verification_required", "invalid_code"):
                    LOGGER.warning("Apple Find authorization failed (%s)", status)
            return result
        except Exception as error:
            LOGGER.warning("Find My authorization failed (%s)", backend_environment.failure_origin(error))
            return {"status": "authorization_failed"}
        finally:
            self.authorization_tasks.discard(task)


async def async_get_runtime(hass):
    await async_prepare_workspace(hass)
    key = (DOMAIN, "runtime")
    runtime = hass.data.get(key)
    if runtime is None:
        runtime = hass.data[key] = NativeRuntime(hass)
        try:
            await runtime.async_start()
        except RuntimeError:
            hass.data.pop(key, None)
            raise
    else:
        await asyncio.shield(runtime.ready)
    return runtime
