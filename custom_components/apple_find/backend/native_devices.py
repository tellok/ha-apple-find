"""Read location reports from the native Find My Devices service on Linux."""
import argparse
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
import time

from aiohttp import ClientError

from .environment import log_diagnostic
from .apple_probe import PRIVATE, PROXY, VerifiedHttpSession, account_generation, mark_reauth, save_private
from .native_people import AppleRequestError, apple_url
from .emulated_anisette import EmulatedMacAnisette
from ..protocol import DEVICE_FRESH_SECONDS, Position, device_discovery_key

OUTPUT = PRIVATE / "native-devices.json"
MAX_AGE = DEVICE_FRESH_SECONDS


def device_target(identifier):
    return "device:" + sha256(identifier.encode()).hexdigest()


def supports_sound(device):
    features = device.get("features")
    return isinstance(features, dict) and features.get("SND") is True


def device_snapshot(devices, previous, now):
    catalog = {item["target_id"]: {"target_id": item["target_id"], "name": item["name"]}
               for item in previous}
    for device in devices:
        identifier = device.get("id")
        if not isinstance(identifier, str) or not identifier:
            continue
        target = device_target(identifier)
        sound = supports_sound(device)
        name = device.get("name") or device.get("deviceDisplayName") or catalog.get(target, {}).get("name") or "Apple device"
        catalog[target] = {"target_id": target, "name": name, "play_sound": sound}
        battery = device.get("batteryLevel")
        if device.get("batteryStatus") != "Unknown" and type(battery) in (int, float) and 0 <= battery <= 1:
            catalog[target]["battery_level"] = round(battery * 100)
        if device.get("fmlyShare") is False and (discovery_key := device_discovery_key(device.get("deviceDiscoveryId"))):
            catalog[target]["discovery_key"] = discovery_key
        location = device.get("location")
        if not device.get("locationEnabled") or not isinstance(location, dict) or location.get("isOld"):
            continue
        try:
            stamp = location["timeStamp"]
            if type(stamp) not in (int, float):
                continue
            report_time = datetime.fromtimestamp(stamp / 1000, tz=timezone.utc)
            position = {"target_id": target, "latitude": location["latitude"],
                        "longitude": location["longitude"], "accuracy": location["horizontalAccuracy"],
                        "timestamp": report_time.isoformat()}
            floor = location.get("floorLevel")
            if type(floor) is int:
                position["floor"] = floor
            verified = Position.from_snapshot(
                {**position, "altitude": location.get("altitude"),
                 "vertical_accuracy": location.get("verticalAccuracy")},
                target_id=target, now=now, max_age=MAX_AGE,
            )
        except (KeyError, ValueError, TypeError, OSError, OverflowError):
            continue
        catalog[target]["position"] = position | verified.altitude_attributes
    return {"schema_version": 1, "devices": list(catalog.values())}


async def prepare_device_session(state, provider, http):
    """Resolve the device endpoint on demand for a signed-in account."""
    login = state["login"]["data"]
    mobileme = login["mobileme_data"]
    locator = "com.apple.Dataclass.DeviceLocator"
    if mobileme.get(locator, {}).get("appHostname"):
        return
    headers = await provider.get_headers(state["ids"]["uid"], state["ids"]["devid"])
    headers["X-MMe-Client-Info"] = provider.client
    for host in ("setup.icloud.com", "setup.icloud.com.cn"):
        response = await http.get(f"https://{host}/setup/get_account_settings", headers=headers,
                                  auth=(str(login["dsid"]), mobileme["tokens"]["mmeAuthToken"]))
        if response.status_code == 429:
            raise AppleRequestError("Device settings rate limited", 429)
        if response.ok:
            settings = response.plist().get("com.apple.mobileme", {}).get(locator, {})
            if settings.get("appHostname"):
                apple_url(f"https://{settings['appHostname']}")
                mobileme[locator] = settings
                return
    raise ValueError("Apple did not provide a device locator endpoint")


async def _device_credentials(provider, http):
    state = json.loads((PRIVATE / "account.json").read_text())
    login = state["login"]["data"]
    mobileme = login["mobileme_data"]
    dsid = str(int(login["dsid"]))
    device_id = state["ids"]["devid"]
    locator = "com.apple.Dataclass.DeviceLocator"
    host = mobileme.get(locator, {}).get("appHostname")
    if not host:
        # The sign-in response may contain only the token. Cache the endpoint separately
        # so discovering it does not change the account generation during polling.
        cache = PRIVATE / "device-service.json"
        generation = account_generation()
        try:
            service = json.loads(cache.read_text())
            if service["dsid"] == dsid and service["generation"] == generation:
                host = service["host"]
        except (OSError, KeyError, ValueError, TypeError):
            pass
        if not host:
            await prepare_device_session(state, provider, http)
            host = mobileme[locator]["appHostname"]
            save_private(cache, {"dsid": dsid, "generation": generation, "host": host})
    url = apple_url(f"https://{host}/fmipservice/device/{dsid}")
    headers = await provider.get_headers(state["ids"]["uid"], device_id)
    headers.update({"X-MMe-Client-Info": provider.client, "X-Apple-Realm-Support": "1.0",
                    "X-Apple-Find-API-Ver": "3.0", "X-Apple-AuthScheme": "Forever",
                    "User-Agent": "FindMy/310.3.1 CFNetwork/1408.0.4 Darwin/22.5.0",
                    "Accept": "application/json"})
    context = {"appName": "FindMy", "appVersion": "7.0", "deviceClass": "Mac",
               "productType": provider._model, "osVersion": provider._os,
               "deviceUDID": device_id.upper(),
               "fmly": True, "push": False, "shouldLocate": True, "selectedDevice": "all"}
    return url, (dsid, mobileme["tokens"]["mmeFMIPAppToken"]), headers, context


async def _request(http, credentials, route, body):
    url, auth, headers, _ = credentials
    reply = await http.post(f"{url}/{route}", auth=auth, headers=headers, json=body)
    if not reply.ok:
        raise AppleRequestError("Native Devices request rejected", reply.status_code)
    payload = reply.json() if reply._content else {}
    if not isinstance(payload, dict):
        raise ValueError("Invalid native Devices response")
    for result in (payload, payload.get("commandResponse")):
        if not isinstance(result, dict):
            continue
        status = result.get("statusCode", result.get("status"))
        if status is not None and str(status) != "200":
            code = int(status) if str(status).isdecimal() else None
            raise AppleRequestError("Native Devices request rejected", code)
    return payload


async def _init_client(http, credentials, *, locate):
    context = credentials[3] | {"shouldLocate": locate}
    payload = await _request(http, credentials, "initClient", {
        "clientContext": context, "serverContext": {},
    })
    if not isinstance(payload.get("content"), list):
        raise ValueError("Invalid native Devices response")
    return payload


async def fetch_devices(provider, http):
    credentials = await _device_credentials(provider, http)
    return (await _init_client(http, credentials, locate=True))["content"]


class DeviceSession:
    """Keep the native refresh context and raw device IDs on the collector loop."""

    def __init__(self):
        self.identity = None
        self.context = None
        self.identifiers = {}
        self.family_targets = set()

    async def read(self, provider, http, generation, token, *, target=None, selection=None, taps=()):
        credentials = await _device_credentials(provider, http)
        if generation != account_generation():
            raise RuntimeError("Apple account changed")
        identity = (generation, token)
        if identity != self.identity:
            if not self.identity or generation != self.identity[0]:
                self.identifiers.clear()
                self.family_targets.clear()
            self.context = None
            self.identity = identity
        # A long-lived refreshClient session can keep serving cached family
        # locations. Start a selected, non-push request without disturbing the
        # APNs session that receives the resulting updates.
        family_locate = target is not None and target in self.family_targets
        server_context = None if family_locate else self.context
        context = dict(credentials[3], shouldLocate=target is not None, push=bool(token) and not family_locate)
        if token and not family_locate:
            context["apsToken"] = token
            context.pop("selectedDevice", None)
        selected = target or selection
        if selected is not None:
            if selected not in self.identifiers:
                raise ValueError("Device no longer listed")
            context["selectedDevice"] = self.identifiers[selected]
        route = "refreshClient" if server_context is not None else "initClient"
        body = {"clientContext": context, "serverContext": server_context or {}}
        if taps and route == "refreshClient":
            body["tapContext"] = list(taps)
        try:
            payload = await _request(http, credentials, route, body)
        except AppleRequestError:
            if not family_locate:
                self.context = None
            raise
        if generation != account_generation():
            raise RuntimeError("Apple account changed")
        devices = payload.get("content", [] if route == "refreshClient" else None)
        if not isinstance(devices, list):
            raise ValueError("Invalid native Devices response")
        if not family_locate and isinstance(payload.get("serverContext"), dict):
            self.context = payload["serverContext"]
        if route == "initClient" and selected is None:
            self.identifiers.clear()
            self.family_targets.clear()
        for device in devices:
            if not isinstance(device, dict) or not isinstance(device.get("id"), str) or not device["id"]:
                continue
            key = device_target(device["id"])
            self.identifiers[key] = device["id"]
            if device.get("fmlyShare") is True:
                self.family_targets.add(key)
            elif device.get("fmlyShare") is False:
                self.family_targets.discard(key)
        return devices


class SoundTargetUnavailable(RuntimeError):
    """The current account did not advertise sound for the selected device."""


async def play_sound(provider, http, target):
    credentials = await _device_credentials(provider, http)
    devices = await _init_client(http, credentials, locate=False)
    matches = [
        device for device in devices["content"] if isinstance(device.get("id"), str)
        and device_target(device["id"]) == target
    ]
    if len(matches) != 1 or not supports_sound(matches[0]):
        raise SoundTargetUnavailable
    identifier = matches[0]["id"]
    await _request(http, credentials, "playSound", {
        "device": identifier,
        "subject": "Find My",
        "clientContext": credentials[3] | {"shouldLocate": False, "selectedDevice": identifier},
        "serverContext": devices.get("serverContext") or {},
    })


async def run(interval, *, provider=None, on_snapshot_changed=None, on_outcome=None):
    owns_provider = provider is None
    provider = provider or EmulatedMacAnisette.from_json()
    http = VerifiedHttpSession(PROXY, persist_cookies=False)
    try:
        previous = json.loads(OUTPUT.read_text())["devices"] if OUTPUT.is_file() else []
        failures = 0
        published = None
        while True:
            started = time.monotonic()
            generation = account_generation()
            try:
                devices = await fetch_devices(provider, http)
                fetched = time.monotonic()
                snapshot = device_snapshot(devices, previous, datetime.now(timezone.utc))
                save_private(OUTPUT, snapshot)
                if on_snapshot_changed is not None and (snapshot != published or failures):
                    on_snapshot_changed(OUTPUT)
                    published = snapshot
                prior_stamps = {
                    row["target_id"]: row["position"].get("timestamp")
                    for row in previous if isinstance(row.get("position"), dict)
                }
                previous = snapshot["devices"]
                located = [row for row in previous if "position" in row]
                mark_reauth("devices", generation, required=False)
                log_diagnostic(json.dumps({
                    "stage": "device_poll", "listed": len(devices), "discovered": len(previous),
                    "located": len(located),
                    "report_time_changed": sum(prior_stamps.get(row["target_id"]) != row["position"]["timestamp"]
                                               for row in located),
                    "play_sound_available": sum(row.get("play_sound") is True for row in previous),
                    "fetch_ms": round((fetched - started) * 1000),
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                }), flush=True)
                if failures:
                    log_diagnostic(json.dumps({"stage": "device_poll", "result": "recovered",
                                               "previous_failures": failures}), level=logging.INFO)
                    failures = 0
                if on_outcome is not None and generation == account_generation():
                    on_outcome(False)
                delay = interval
            except (AppleRequestError, ClientError, OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
                if interval is None:
                    raise
                if on_outcome is not None and generation == account_generation():
                    on_outcome(True)
                failures += 1
                status = getattr(error, "status", None)
                if status == 401:
                    mark_reauth("devices", generation, required=True)
                delay = max(interval, 1800 if status in (401, 429) else 300)
                log_diagnostic(json.dumps({
                    "stage": "device_poll", "error_type": type(error).__name__,
                    "http_status": status, "retry_seconds": delay, "consecutive_failures": failures,
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                }), flush=True, level=logging.DEBUG if status == 401 else logging.WARNING)
            if interval is None:
                return
            while (remaining := started + delay - time.monotonic()) > 0:
                await asyncio.sleep(min(15, remaining))
                if generation != account_generation():
                    break
    finally:
        await http.close()
        if owns_provider:
            await provider.close()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--poll-interval", type=int, choices=range(60, 3601), metavar="60..3600")
    asyncio.run(run(parser.parse_args().poll_interval))
