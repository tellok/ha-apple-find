"""Authorize Find My Items and publish locations without IDS or APNs."""

import asyncio
from datetime import datetime, timezone
from enum import Enum, auto
import json
import logging
from time import time
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from .apple_probe import account_generation, mark_reauth, save_private
from .environment import failure_origin
from .item_attributes import item_attributes, read_accessory_catalog, report_attributes
from .item_state import item_target, read_items
from .item_reports import latest_item_reports
from .item_findmy import AsyncAppleAccount, BaseAnisetteProvider, DeviceIdentity, FindMyAccessory, LoginState
from .item_findmy.errors import InvalidCredentialsError, UnauthorizedError
from .item_findmy.icloud import AsyncFindMyClient
from .item_findmy.keychain.escrow import EscrowError
from .item_findmy.keychain.recovery import RecoveryError
from .item_findmy.keychain.session import KeychainSessionError

LOGGER = logging.getLogger(__name__)
# The upstream library can log account names and identifiers.
UPSTREAM_LOGGER = logging.getLogger(f"{__package__}.item_findmy")
UPSTREAM_LOGGER.addHandler(logging.NullHandler())
UPSTREAM_LOGGER.propagate = False

POLL_SECONDS = 300
FLOW_SECONDS = 240
MAX_CACHED_ACCESSORIES = 64


class _PollAction(Enum):
    EXIT = auto()
    IMMEDIATE_RETRY = auto()
    SLEEP = auto()


class ItemAnisette(BaseAnisetteProvider):
    """Keep requests on the existing Apple Find installation identity."""

    def __init__(self, provider):
        self.provider = provider
        model, os_info, *_ = provider.client.strip("<>").split("> <")
        os_name, version, build = os_info.split(";")
        super().__init__(serial=provider.identity["serial"], identity=DeviceIdentity(
            model, os_name, version, build, "1404.0.5", "22.3.0",
        ))

    @property
    def otp(self):
        return self.provider.otp

    @property
    def machine(self):
        return self.provider.machine

    async def get_headers(self, user_id, device_id, serial="0", with_client_info=False):
        return await self.provider.get_headers(user_id, device_id, serial, with_client_info)

    async def close(self):
        # The shared provider belongs to NativeRuntime.
        pass

    def to_json(self):
        return self.provider.to_json()

    @classmethod
    def from_json(cls, *args, **kwargs):
        raise NotImplementedError("The provider is managed by NativeRuntime")


class ItemAccount(AsyncAppleAccount):
    """Authenticate for escrow without replacing the main MobileMe session."""

    def __init__(self, provider, state):
        super().__init__(ItemAnisette(provider), state_info=state, timeout=25)
        self.mobileme = self._login_state_data.copy()
        self.pet = None

    @property
    def device_uuid(self):
        # CloudKit needs a UUID. Keep the saved ADI identity for Anisette and
        # account authentication, and derive a stable UUID for CloudKit only.
        try:
            return str(UUID(self._devid)).upper()
        except ValueError:
            return str(uuid5(NAMESPACE_URL, f"apple-find:cloudkit:{self._devid}")).upper()

    async def _login_mobileme(self):
        # Trusted-device verification calls this hook after the SRP replay. Keep
        # its fresh PET for escrow and retain the existing MobileMe credentials.
        token = self._login_state_data.get("idms_pet")
        if not token:
            raise UnauthorizedError("Apple did not issue an escrow credential")
        return self.set_escrow_proof(token, self._login_state_data.get("adsid"))

    def set_escrow_proof(self, token, adsid):
        self.pet = token
        self.mobileme["adsid"] = adsid
        return self._set_login_state(LoginState.LOGGED_IN, self.mobileme)

    async def prepare(self, password):
        # The fork clears account metadata on a transition from LOGGED_IN to
        # REQUIRE_2FA. Start a new proof handshake with the saved session aside.
        self._set_login_state(LoginState.LOGGED_OUT)
        result = await self._gsa_authenticate(password=password)
        if result == LoginState.REQUIRE_2FA:
            await self.td_2fa_request()
            return False
        if result != LoginState.AUTHENTICATED:
            raise UnauthorizedError("Apple did not authorize escrow")
        await self._login_mobileme()
        return True

    async def request_pet(self):
        if self.pet:
            token, self.pet = self.pet, None
            return token
        return await super().request_pet()

    def forget_password(self):
        self._password = self.pet = None


class ItemAuthorization:
    """One short-lived account confirmation and device passcode flow."""

    def __init__(self, state):
        self.state = state
        self.lock = asyncio.Lock()
        self.session = self.account = self.client = self.expiry = None
        self.records = ()

    async def close(self):
        if self.expiry:
            self.expiry.cancel()
        self.expiry = self.session = None
        self.records = ()
        if self.client:
            await self.client.close()
            self.client = None
        if self.account:
            self.account.forget_password()
            await self.account.close()
            self.account = None

    async def expire(self, session):
        async with self.lock:
            if session == self.session:
                await self.close()

    async def request(self, provider, action, session=None, **data):
        async with self.lock:
            try:
                if action in ("start", "confirm"):
                    await self.close()
                    if provider is None or account_generation() is None:
                        return {"status": "items_login_required"}
                    saved = json.loads((self.state / "account.json").read_text())
                    self.generation = account_generation()
                    self.account = ItemAccount(provider, saved)
                    self.session = uuid4().hex
                    session = self.session
                    self.expiry = asyncio.get_running_loop().call_later(
                        FLOW_SECONDS, lambda: asyncio.create_task(self.expire(session)),
                    )
                    if action == "start":
                        return await self.use_recent_login()
                    if not await self.account.prepare(data["password"]):
                        return self.result("verify")
                    return await self.recovery_options()
                if self.session is None or session != self.session:
                    return {"status": "items_expired"}
                if action == "cancel":
                    await self.close()
                    return {"status": "cancelled"}
                if self.generation != account_generation():
                    await self.close()
                    return {"status": "items_expired"}
                if action == "verify":
                    try:
                        await self.account.td_2fa_submit(data["code"])
                    except (InvalidCredentialsError, UnauthorizedError):
                        return self.result("items_invalid_code")
                    return await self.recovery_options()
                if action == "unlock":
                    return await self.unlock(data["device"], data["passcode"])
            except (InvalidCredentialsError, UnauthorizedError):
                await self.close()
                return {"status": "items_invalid_auth"}
            except asyncio.CancelledError:
                await self.close()
                raise
            except Exception as error:
                LOGGER.warning("Apple Find item authorization failed (%s, %s)", action, failure_origin(error))
                await self.close()
                return {"status": "items_unavailable"}
            return {"status": "items_expired"}

    def result(self, status, **data):
        return {"status": status, "session": self.session, **data}

    async def use_recent_login(self):
        """Try the existing short-lived proof before asking for account confirmation."""
        try:
            proof_path = self.state / "ids-bootstrap.json"
            # Leave time for the user to select a device and enter its passcode.
            if time() - proof_path.stat().st_mtime > FLOW_SECONDS / 2:
                await self.close()
                return {"status": "confirm"}
            proof = json.loads(proof_path.read_text())
            if not proof.get("idms_pet") or not proof.get("adsid"):
                await self.close()
                return {"status": "confirm"}
            self.account.set_escrow_proof(proof["idms_pet"], proof["adsid"])
            return await self.recovery_options()
        except (OSError, ValueError, KeyError, UnauthorizedError, EscrowError):
            await self.close()
            return {"status": "confirm"}

    async def recovery_options(self):
        self.client = await AsyncFindMyClient.open(self.account)
        self.records = (await self.client.recovery_options()).recoverable
        self.account.forget_password()
        if self.generation != account_generation():
            await self.close()
            return {"status": "items_expired"}
        if not self.records:
            await self.close()
            return {"status": "items_no_recovery_device"}
        devices = []
        for index, record in enumerate(self.records):
            name = record.device_name or record.device_model or "Apple device"
            detail = record.serial[-4:] if record.serial else str(index + 1)
            devices.append({"value": str(index), "label": f"{name} ({detail})"})
        return self.result("unlock", devices=devices)

    async def unlock(self, device, passcode):
        if device not in {str(index) for index in range(len(self.records))}:
            return self.result("items_invalid_device")
        try:
            keys = await self.client.unlock(self.records[int(device)], passcode)
        except RecoveryError as error:
            LOGGER.warning("Apple Find item recovery exchange failed (%s)", failure_origin(error))
            await self.close()
            return {"status": "items_unlock_failed"}
        except KeychainSessionError as error:
            LOGGER.warning("Apple Find item keychain recovery failed (%s)", failure_origin(error))
            await self.close()
            return {"status": "items_recovery_failed"}
        self.account.forget_password()
        if not keys:
            LOGGER.warning("Apple Find item keychain recovery returned no readable keys")
            await self.close()
            return {"status": "items_no_keychain_keys"}
        try:
            items, metadata = await read_accessory_catalog(self.client)
        except Exception as error:
            LOGGER.warning("Apple Find item records could not be read (%s)", failure_origin(error))
            await self.close()
            return {"status": "items_records_failed"}
        if self.generation != account_generation():
            await self.close()
            return {"status": "items_expired"}
        if not items:
            await self.close()
            return {"status": "items_no_accessories"}
        save_private(self.state / "item-keys.json", {
            "dsid": self.account.dsid,
            "items": items,
            "metadata": metadata,
        })
        await self.close()
        return {"status": "configured"}


async def collect(state, provider, changed, *, on_outcome=None):
    """Publish the catalog first, then add the latest reports when available."""
    slots, scope = [], None
    try:
        while True:
            action, slots, scope = await _poll_once(state, provider, changed, on_outcome, slots, scope)
            if action is _PollAction.EXIT:
                return
            if action is _PollAction.SLEEP:
                await asyncio.sleep(POLL_SECONDS)
    finally:
        slots.clear()


async def _poll_once(state, provider, changed, on_outcome, slots, cached_scope):
    """Return only the accessory instances eligible for the next poll."""
    stored = read_items(state)
    if stored is None:
        return _PollAction.EXIT, [], None

    generation = account_generation()
    account_data = json.loads((state / "account.json").read_text())
    dsid = stored["dsid"]
    try:
        account_dsid = str(account_data["login"]["data"]["dsid"])
    except (KeyError, TypeError):
        account_dsid = None
    if account_dsid is not None and account_dsid != str(dsid):
        return _PollAction.IMMEDIATE_RETRY, [], None

    scope = (generation, account_dsid) if generation is not None and account_dsid is not None else None
    if scope is None or scope != cached_scope:
        slots.clear()

    path = state / "native-items.json"
    account = ItemAccount(provider, account_data)
    try:
        try:
            previous = json.loads(path.read_text())
        except (OSError, ValueError):
            previous = {}
        previous_items = {row["target_id"]: row for row in previous.get("devices", [])
                          if previous.get("dsid") == dsid}
        metadata = stored.get("metadata", {})
        saved_sweep = stored.get("sweep", {})
        sweep = {}
        catalog = []
        accessories = []
        for index, mapping in enumerate(stored["items"]):
            if index < len(slots) and mapping == slots[index][0]:
                accessory = slots[index][1]
            else:
                accessory = FindMyAccessory.from_json(mapping)
            target = item_target(dsid, accessory.identifier)
            if isinstance(saved_sweep, dict) and type(saved_sweep.get(target)) is int:
                sweep[target] = saved_sweep[target]
            last = previous_items.get(target, {})
            attributes = item_attributes(
                mapping, metadata.get(accessory.identifier, {}), last.get("attributes", {}),
            )
            row = {"target_id": target, "name": accessory.name or accessory.model or "Find My item",
                   "position": last.get("position"), "attributes": attributes}
            catalog.append(row)
            accessories.append((accessory, row))

        publish_failed = False

        def publish():
            nonlocal previous, publish_failed
            current = read_items(state) if generation == account_generation() else None
            if current is None or str(current["dsid"]) != str(dsid):
                publish_failed = True
                return False
            snapshot = {"schema_version": 1, "dsid": dsid, "devices": [dict(row) for row in catalog]}
            if snapshot != previous:
                save_private(path, snapshot)
                previous = snapshot
                changed(path)
            return True

        if not publish():
            return _PollAction.IMMEDIATE_RETRY, [], None
        try:
            async for accessory, row, report in latest_item_reports(account, accessories, sweep=sweep):
                old = row["position"]
                if not old or report.timestamp >= datetime.fromisoformat(old["timestamp"]):
                    row["position"] = {
                        "target_id": row["target_id"], "latitude": report.latitude,
                        "longitude": report.longitude, "accuracy": report.horizontal_accuracy,
                        "timestamp": report.timestamp.astimezone(timezone.utc).isoformat(),
                    }
                    row["attributes"] = item_attributes(
                        accessory.to_json(),
                        metadata.get(accessory.identifier, {}), report_attributes(report),
                    )
                    if not publish():
                        break
        except UnauthorizedError:
            mark_reauth("items", generation, required=True)
            if on_outcome is not None and generation == account_generation():
                on_outcome(True)
        except Exception as error:
            LOGGER.debug("Apple Find item location query failed (%s)", failure_origin(error))
            if on_outcome is not None and generation == account_generation():
                on_outcome(True)
        else:
            mark_reauth("items", generation, required=False)
            if on_outcome is not None and generation == account_generation():
                on_outcome(False)

        if not publish():
            return _PollAction.SLEEP, [], None
        aligned = [item.to_json() for item, _ in accessories]
        updated = {**stored, "items": aligned}
        if sweep:
            updated["sweep"] = sweep
        else:
            updated.pop("sweep", None)
        if updated != stored:
            if read_items(state) != stored:
                return _PollAction.SLEEP, [], None
            save_private(state / "item-keys.json", updated)

        if scope is None or publish_failed:
            return _PollAction.SLEEP, [], None
        return _PollAction.SLEEP, [
            (mapping, accessory)
            for mapping, (accessory, _) in zip(
                aligned[:MAX_CACHED_ACCESSORIES], accessories[:MAX_CACHED_ACCESSORIES], strict=True,
            )
        ], scope
    finally:
        await account.close()
