"""Drive HA's location collectors, manual refreshes and both FMIP push routes."""

import asyncio
import base64
from collections import deque
from datetime import datetime, timezone
import json
import logging
from time import monotonic

from aiohttp import ClientError

from ..polling import BATCH_WINDOW, PollSchedule
from ..protocol import Position
from . import native_devices as devices, native_people as people
from .apple_probe import PROXY, VerifiedHttpSession, account_generation, mark_reauth, save_private
from .environment import log_diagnostic
from .ids_receiver import DEVICE_FMIP_TOPIC, PEOPLE_FMIP_TOPIC
from .native_authorization import account_dsid

LOGGER = logging.getLogger(__name__)
CATALOG = "device:catalog"
MANUAL_TIMEOUT_SECONDS = 75
DEVICE_READBACK_SECONDS = range(10, MANUAL_TIMEOUT_SECONDS, 10)
# Each People shallow fetch asks Apple to start location updates.
PEOPLE_READBACK_SECONDS = (12, 30, 60)
REQUEST_ERRORS = (ClientError, OSError, ValueError, KeyError, TypeError, RuntimeError, TimeoutError)


class RefreshError(RuntimeError):
    """The error key is safe to display to the user."""


class LocationUpdates:
    def __init__(self, provider, snapshot_changed, discovery_outcome):
        self.provider = provider
        self.snapshot_changed = snapshot_changed
        self.discovery_outcome = discovery_outcome
        self.devices = PollSchedule()
        self.people = PollSchedule()
        self.locks = {self.devices: asyncio.Lock(), self.people: asyncio.Lock()}
        self.shares = {}
        self.refreshes = {}
        self.signals = {}
        self.taps = []
        self.last_tap_read = None
        self.seen_taps = deque(maxlen=128)
        self.device_push_retry = 0.0
        self.next_token_refresh = 0.0
        self.token = None
        self.session = devices.DeviceSession()
        self.rows = {}
        self.generation = account_generation()

    def configure(self, intervals, zones):
        for plan in self.locks:
            plan.configure(intervals, zones)

    def connection(self, identity, generation, *, people_ready=True):
        if generation != account_generation():
            return
        token = None
        if identity:
            account = json.loads((people.NATIVE / "account.json").read_text())
            if account["ids"]["devid"].casefold() == identity["device_id"].casefold():
                token = base64.b64decode(identity["token"], validate=True).hex().upper()
        if token != self.token:
            self.device_push_retry = 0.0
            self.token = token
            self.taps.clear()
            self.last_tap_read = None
            self.seen_taps.clear()
            self.session.context = None
            if token:
                # Register the current receiver with the device service immediately.
                self.devices.hint(self.devices.targets)
        for plan, valid in ((self.devices, bool(token) and monotonic() >= self.device_push_retry), (self.people, bool(identity and people_ready))):
            plan.connected = valid
            plan.wake.set()

    def account_changed(self):
        generation = account_generation()
        if generation == self.generation:
            return
        self.generation = generation
        self.next_token_refresh = 0.0
        self.rows.clear()
        self.session = devices.DeviceSession()
        self.connection(None, generation)
        self.shares.clear()
        self.people.sync(())
        self.devices.sync((CATALOG,))
        for plan in self.locks:
            plan.retry_at = 0
        for event in self.signals.values():
            event.set()

    def set_shares(self, shares):
        # The courier iterates a live view of this dictionary across discoveries.
        for target in self.shares.keys() - shares.keys():
            if event := self.signals.get(target):
                event.set()
        self.shares.clear()
        self.shares.update(shares)
        self.people.sync(self.shares)
        for target in self.shares:
            self.people.targets[target].push_supported = self._share_key(target) is not None

    def _share_key(self, target):
        share = self.shares.get(target)
        if not share:
            return None
        try:
            key = people.read_share_key(share.args.target)
        except (OSError, ValueError, TypeError):
            return None
        if (key and share.args.relationship_id and key.get("fm_id") == share.args.relationship_id
                and isinstance(key.get("advertised"), bytes) and isinstance(key.get("private_key"), bytes)):
            return key
        return None

    def _publish_people(self, packages, keys):
        received = set()
        if not isinstance(packages, list):
            return received
        advertised = {p["id"] for p in packages if isinstance(p, dict) and isinstance(p.get("id"), str)}
        if not advertised:
            return received
        for target in keys:
            share = self.shares.get(target)
            try:
                key = self._share_key(target)
                if key is None or base64.b64encode(key["advertised"]).decode() not in advertised:
                    continue
                reports = people.decrypt_locations(packages, key, share.args.relationship_id)
                position = people.publish_reports(share.args.target, share.args.snapshot, reports,
                                                  share.args.max_age, self.snapshot_changed)
            except (OSError, ValueError, KeyError, TypeError):
                LOGGER.debug("Ignoring invalid People report or share key")
                continue
            if position is not None:
                self.observe(self.people, target, position)
                if (datetime.now(timezone.utc) - position.timestamp).total_seconds() <= people.FRESH_LOCATION_SECONDS:
                    received.add(target)
                    share.needs_refresh = False
        return received

    def observe(self, plan, target, position):
        max_age = devices.MAX_AGE if plan is self.devices else people.FRESH_LOCATION_SECONDS
        if (datetime.now(timezone.utc) - position.timestamp).total_seconds() <= max_age:
            plan.observe(target, position)
        if event := self.signals.get(target):
            event.set()

    def notification(self, topic, packet, generation):
        if generation != self.generation or generation != account_generation():
            return "old_session"
        if topic == PEOPLE_FMIP_TOPIC:
            payload = packet.get("findmyws")
            if isinstance(payload, dict):
                self._publish_people(payload.get("locationPayload"), self.shares)
            return "people_fmip"
        context = packet.get("serverContext")
        if (topic == DEVICE_FMIP_TOPIC and self.token and isinstance(context, dict)
                and context.get("tapSendContext") == "fmipAppRefresh" and isinstance(context.get("tapSendTS"), str)):
            stamp = context["tapSendTS"]
            if stamp not in self.seen_taps:
                self.seen_taps.append(stamp)
                self.taps.append(packet)
                del self.taps[:-128]
                # A device notification carries a refresh context, not a fix.
                # Read the first one immediately and coalesce bursts between reads.
                delay = (0 if self.last_tap_read is None else
                         max(0, self.last_tap_read + BATCH_WINDOW - monotonic()))
                self.devices.hint(self.devices.targets, delay)
            return "device_refresh_hint"
        return "fmip_ignored"

    async def _read_people(self, targets, generation):
        client = people.PeopleClient(None, provider=self.provider)
        try:
            batch = []
            for target in sorted(targets):
                share = self.shares.get(target)
                if share is None:
                    continue
                share.refresh_requested = False
                if share.args.relationship_id is None:
                    # Legacy hand-selected contacts must first match an accepted share.
                    client.target = share.args.target
                    await client.friends("initClient")
                    if generation != account_generation() or self.shares.get(target) is not share:
                        continue
                    share.args.relationship_id = client.selected
                key = self._share_key(target)
                self.people.targets[target].push_supported = key is not None
                if key is None:
                    share.needs_refresh = True
                    continue
                advertised = base64.b64encode(key["advertised"]).decode()
                request = client.fetch_request(share.args.relationship_id, advertised)
                batch.append((target, request))
            return await self._fetch_shares(client, batch, generation) if batch else False
        finally:
            await client.close()

    async def _fetch_shares(self, client, batch, generation):
        if generation != account_generation():
            return False
        body = {**batch[0][1], "fetch": [request["fetch"][0] for _, request in batch]}
        try:
            data, _ = await client.request_fetch(body)
        except people.AppleRequestError as error:
            if error.status not in (400, 413, 422):
                raise
            if len(batch) == 1:
                target, _ = batch[0]
                if state := self.people.targets.get(target):
                    state.retry_at = monotonic() + 300
                LOGGER.debug("Apple rejected a single shared location request (status %s)", error.status)
                return False
            # Preserve valid shares when Apple rejects a group or imposes a size limit.
            mid = len(batch) // 2
            first = await self._fetch_shares(client, batch[:mid], generation)
            second = await self._fetch_shares(client, batch[mid:], generation)
            return first or second
        if generation != account_generation():
            return False
        selected = {target for target, _ in batch}
        fresh = self._publish_people(data.get("locationPayload"), selected)
        for target in selected - fresh:
            if (share := self.shares.get(target)) is not None:
                share.needs_refresh = True
        return True

    def _restore_devices(self):
        try:
            snapshot = json.loads(devices.OUTPUT.read_text())
            if snapshot.get("dsid") and snapshot["dsid"] == account_dsid(devices.OUTPUT.parent):
                now = datetime.now(timezone.utc)
                for row in snapshot["devices"]:
                    target = row["target_id"]
                    if "position" in row:
                        try:
                            Position.from_snapshot(row["position"], target_id=target, now=now, max_age=None)
                        except (KeyError, TypeError, ValueError, AttributeError):
                            del row["position"]
                    self.rows[target] = row
        except (OSError, KeyError, ValueError, TypeError):
            pass

    async def _read_devices(self, targets, generation, *, locate=None, readback=False):
        started = monotonic()
        http = VerifiedHttpSession(PROXY, persist_cookies=False)
        try:
            taps = []
            if locate is None:
                taps, self.taps = self.taps, []
                if taps:
                    self.last_tap_read = started
            token = self.token if monotonic() >= self.device_push_retry else None
            if locate is not None and locate not in self.session.identifiers:
                await self.session.read(self.provider, http, generation, token)
                if locate not in self.session.identifiers:
                    return False
            family_locate = locate is not None and locate in self.session.family_targets
            selection = None
            if token is None and locate is None and len(targets) == 1:
                candidate = next(iter(targets))
                if candidate in self.session.identifiers:
                    selection = candidate
            partial = self.session.context is not None or locate is not None or selection is not None
            try:
                content = await self.session.read(self.provider, http, generation, token, target=locate,
                                                  selection=selection, taps=taps)
            except people.AppleRequestError as error:
                if not token or locate or error.status not in (400, 403, 404, 410, 422):
                    raise
                content = await self.session.read(self.provider, http, generation, None)
                partial = False
                self.device_push_retry = monotonic() + 1800
                token = None
            if token == self.token or self.device_push_retry > monotonic():
                self.devices.connected = bool(token)
        finally:
            await http.close()
        if generation != account_generation():
            return False
        listed = self.session.identifiers
        initial = CATALOG in targets
        newly_listed = listed.keys() - self.devices.targets.keys()
        self.devices.sync(listed or (CATALOG,))
        now = datetime.now(timezone.utc)
        previous = self.rows
        rows = {key: row for key, row in previous.items() if key in listed}
        changed = other_changed = family_changed = 0
        observed = {}
        for device in content:
            if not isinstance(device, dict) or not isinstance(device.get("id"), str) or not device["id"]:
                continue
            target = devices.device_target(device["id"])
            old = rows.get(target, {})
            if partial and "locationEnabled" not in device and old.get("position") and device.get("location"):
                device = {**device, "locationEnabled": True}
            row, = devices.device_snapshot([device], [old] if old else [], now)["devices"]
            if partial:
                for field, source in (("battery_level", "batteryLevel"), ("discovery_key", "deviceDiscoveryId"),
                                      ("play_sound", "features")):
                    if (field in old and source not in device
                            and not (field == "battery_level" and device.get("batteryStatus") == "Unknown")):
                        row[field] = old[field]
            state = self.devices.targets[target]
            if locate is None:
                state.last_passive_read = started
            if device.get("locationEnabled") is False:
                state.locate_base = None
                state.locate_not_before = None
                state.approaching.clear()
                state.position = None
            old_position = old.get("position")
            report = row.get("position")
            if (old_position and device.get("locationEnabled") is not False
                    and (not report or report["timestamp"] < old_position["timestamp"])):
                row["position"] = old_position
                if "discovery_key" in old:
                    row["discovery_key"] = old["discovery_key"]
            if report and row["position"] is report:
                position = Position.from_snapshot(report, target_id=target, now=now, max_age=devices.MAX_AGE)
                observed[target] = position
                if old_position is None or old_position["timestamp"] != report["timestamp"]:
                    changed += 1
                    if target in self.session.family_targets:
                        family_changed += 1
                    if target not in targets and not initial:
                        other_changed += 1
            # A restored fix can already be overdue. A cached reply must never
            # move the retry deadline backwards after a locate request.
            if row.get("position") and (state.locate_base is None or target in observed):
                position = observed.get(target) or Position.from_snapshot(
                    row["position"], target_id=target, now=now, max_age=None,
                )
                sampled = monotonic() - (now - position.timestamp).total_seconds()
                if state.locate_base is None or sampled > state.locate_base:
                    state.locate_base = sampled
            elif device.get("locationEnabled") is True and state.locate_base is None:
                state.locate_base = monotonic()
            rows[target] = row
        self.devices.started(self.devices.targets if initial else newly_listed)
        if self.taps or (self.token != token and monotonic() >= self.device_push_retry):
            self.devices.hint(self.devices.targets, BATCH_WINDOW)
        if rows != previous or initial:
            save_private(devices.OUTPUT, {"schema_version": 1, "dsid": account_dsid(devices.OUTPUT.parent),
                                          "devices": list(rows.values())})
            self.snapshot_changed(devices.OUTPUT)
        self.rows = rows
        for target, position in observed.items():
            self.observe(self.devices, target, position)
        if family_locate:
            self.devices.defer_family_locates(
                self.session.family_targets - {locate}, started + DEVICE_READBACK_SECONDS[0],
            )
        log_diagnostic(json.dumps({"stage": "device_poll", "targets": len(targets), "listed": len(content),
                                   "located": sum("position" in r for r in rows.values()), "report_time_changed": changed,
                                   "family_locate": family_locate, "family_reports_changed": family_changed,
                                   "other_reports_changed": other_changed, "readback": readback,
                                   "should_locate": locate is not None, "tap_count": len(taps),
                                   "elapsed_ms": round((monotonic() - started) * 1000)}))
        return True

    async def read(self, plan, targets, *, locate=None, readback_due=None):
        async with self.locks[plan]:
            generation = account_generation()
            if generation != self.generation or monotonic() < plan.retry_at:
                return False
            service = "devices" if plan is self.devices else "people"
            try:
                if plan is self.devices:
                    # A passive response can cover several simultaneous readbacks.
                    # Check under the session lock, and only count devices actually returned.
                    if readback_due is not None:
                        target, = targets
                        state = plan.targets.get(target)
                        if state is None:
                            return False
                        if state.last_passive_read is not None and state.last_passive_read >= readback_due - BATCH_WINDOW:
                            return True
                    if locate is not None and locate in plan.targets:
                        plan.targets[locate].locate_base = monotonic()
                        plan.targets[locate].locate_not_before = None
                    result = await self._read_devices(targets, generation, locate=locate,
                                                      readback=readback_due is not None)
                else:
                    started = monotonic()
                    result = await self._read_people(targets, generation)
                    log_diagnostic(json.dumps({"stage": "people_poll", "targets": len(targets),
                                               "result": "completed" if result else "waiting_for_share_key",
                                               "elapsed_ms": round((monotonic() - started) * 1000)}))
                if generation == account_generation():
                    mark_reauth(service, generation, required=False)
                    if plan is self.devices:
                        self.discovery_outcome(service, False)
                return result
            except REQUEST_ERRORS as error:
                if generation != account_generation():
                    return False
                status = getattr(error, "status", None)
                delay = 2700 if status in (401, 429) else 300
                plan.retry_at = monotonic() + delay
                if status == 401:
                    recovered = False
                    if plan is self.people and monotonic() >= self.next_token_refresh:
                        self.next_token_refresh = monotonic() + 2700
                        try:
                            recovered = await people.refresh_session_tokens(self.provider) == 0
                        except (OSError, RuntimeError):
                            LOGGER.debug("Apple Find could not refresh the People session")
                        if recovered:
                            delay = 0
                            plan.retry_at = 0
                            plan.hint(targets)
                    mark_reauth(service, generation, required=not recovered)
                if plan is self.devices:
                    self.discovery_outcome(service, True)
                LOGGER.warning("Apple Find %s refresh failed (%s, status %s), retry in %ss",
                               service, type(error).__name__, status, delay)
                return False

    async def _poll(self, plan, batch):
        # Consume pending push data first. A new sample can cancel a due locate.
        if not await self.read(plan, batch) or plan is not self.devices:
            return
        for target in sorted(batch):
            state = plan.targets.get(target)
            if state is None or (deadline := plan.locate_deadline(target)) is None or deadline > monotonic():
                continue
            if target in self.refreshes:
                state.locate_base = monotonic()
                continue
            # Serialize only the initial request. The next device may already
            # have a fresh sample in this reply. Keep push processing live while waiting.
            sent = asyncio.Event()
            self._start_refresh(plan, target, sent)
            await sent.wait()
            if plan.retry_at > monotonic():
                break

    async def run(self, plan):
        if plan is self.devices:
            self._restore_devices()
            plan.sync((CATALOG,))
        else:
            plan.sync(self.shares)
        try:
            while True:
                batch = await plan.next_batch()
                if account_generation() != self.generation:
                    self.account_changed()
                    continue
                await self._poll(plan, batch)
        finally:
            pending = [task for key, task in self.refreshes.items()
                       if key.startswith("device:") == (plan is self.devices)]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            plan.sync(())
            plan.retry_at = 0
            if plan is self.devices:
                self.rows.clear()
                self.session = devices.DeviceSession()
                self.taps.clear()
                self.last_tap_read = None
                self.seen_taps.clear()

    async def refresh(self, target):
        plan = self.devices if target.startswith("device:") else self.people
        if target not in plan.targets or monotonic() < max(plan.retry_at, plan.targets[target].retry_at):
            raise RefreshError("refresh_unavailable")
        return await asyncio.shield(self._start_refresh(plan, target))

    def _start_refresh(self, plan, target, sent=None):
        if target not in self.refreshes:
            task = asyncio.create_task(self._refresh(plan, target, sent))
            self.refreshes[target] = task

            def finished(done):
                if sent is not None:
                    sent.set()
                if not done.cancelled() and (error := done.exception()) is not None:
                    if isinstance(error, RefreshError):
                        LOGGER.debug("Apple Find refresh ended (%s)", error)
                    else:
                        LOGGER.error("Apple Find refresh failed (%s)", type(error).__name__)

            task.add_done_callback(finished)
        return self.refreshes[target]

    async def _refresh(self, plan, target, sent):
        generation = account_generation()
        started = monotonic()
        requested = datetime.now(timezone.utc)
        prior = plan.targets[target].position if target in plan.targets else None
        event = self.signals[target] = asyncio.Event()

        def fresh():
            if target not in plan.targets or generation != account_generation():
                raise RefreshError("refresh_unavailable")
            fix = plan.targets[target].position
            return fix and fix.timestamp >= requested and (prior is None or fix.timestamp > prior.timestamp)

        try:
            # The first device request can locate just the selected device. All
            # readbacks use passive device reads or a bounded People shallow fetch.
            async with asyncio.timeout(MANUAL_TIMEOUT_SECONDS):
                if target not in plan.targets:
                    raise RefreshError("refresh_unavailable")
                plan.started((target,))
                if not await self.read(plan, {target}, locate=target if plan is self.devices else None) and not fresh():
                    raise RefreshError("refresh_unavailable")
                if sent is not None:
                    sent.set()
                offsets = DEVICE_READBACK_SECONDS if plan is self.devices else PEOPLE_READBACK_SECONDS
                for offset in offsets:
                    due = started + offset
                    if due <= monotonic():
                        # A previous request ran through this scheduled check.
                        continue
                    while not fresh() and (remaining := due - monotonic()) > 0:
                        event.clear()
                        try:
                            await asyncio.wait_for(event.wait(), remaining)
                        except TimeoutError:
                            break
                    if fresh():
                        return
                    readback = due if plan is self.devices else None
                    if not await self.read(plan, {target}, readback_due=readback) and not fresh():
                        raise RefreshError("refresh_unavailable")
                while not fresh():
                    event.clear()
                    await event.wait()
                return
        except TimeoutError:
            pass
        finally:
            self.refreshes.pop(target, None)
            self.signals.pop(target, None)
        raise RefreshError("refresh_no_new_location")
