from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


def test_discovery_is_stable_and_missing_locations_become_unavailable(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from native_devices import device_snapshot

    now = datetime(2026, 11, 16, tzinfo=timezone.utc)
    location = {"timeStamp": now.timestamp() * 1000, "latitude": 20.0,
                "longitude": 110.0, "horizontalAccuracy": 10.0,
                "altitude": 0.0, "verticalAccuracy": 6.5}
    phone = {"id": "phone-id", "name": "iPhone", "locationEnabled": True, "location": location}
    tablet = {"id": "tablet-id", "name": "iPad", "locationEnabled": True, "location": None}

    first = device_snapshot([phone, tablet], [], now)["devices"]
    assert len(first) == 2 and "position" in first[0] and "position" not in first[1]
    assert first[0]["position"]["altitude"] == 0.0
    assert first[0]["position"]["vertical_accuracy"] == 6.5

    tablet_with_location = tablet | {"location": location | {"verticalAccuracy": 0.0}}
    second = device_snapshot([phone, phone, tablet_with_location], first, now)["devices"]
    assert len(second) == 2 and second[0]["target_id"] == first[0]["target_id"]
    assert "altitude" not in second[1]["position"] and "vertical_accuracy" not in second[1]["position"]

    later = device_snapshot([phone, tablet], second, now + timedelta(minutes=16))["devices"]
    assert [device["target_id"] for device in later] == [device["target_id"] for device in second]
    assert all("position" not in device for device in later)


@pytest.mark.parametrize("battery_update", [
    {}, {"batteryLevel": 0.0, "batteryStatus": "Unknown"}, {"batteryLevel": True},
    {"batteryLevel": -1}, {"batteryLevel": 1.01}, {"batteryLevel": float("nan")},
])
def test_device_battery_is_independent_of_location_and_clears_when_unreported(battery_update):
    from custom_components.apple_find.backend.native_devices import device_snapshot

    now = datetime(2026, 11, 16, tzinfo=timezone.utc)
    phone = {"id": "phone-id", "name": "iPhone", "locationEnabled": False}
    charged = phone | {"batteryLevel": 0.674, "batteryStatus": "NotCharging"}
    first = device_snapshot([charged], [], now)["devices"]
    assert first[0]["battery_level"] == 67
    assert "position" not in first[0]

    depleted = phone | {"batteryLevel": 0, "batteryStatus": "NotCharging"}
    second = device_snapshot([depleted], first, now)["devices"]
    assert second[0]["battery_level"] == 0

    unavailable, = device_snapshot([phone | battery_update], second, now)["devices"]
    assert "battery_level" not in unavailable


def test_sound_capability_survives_a_missing_location():
    from custom_components.apple_find.backend.native_devices import device_snapshot, device_target

    now = datetime(2026, 11, 16, tzinfo=timezone.utc)
    previous = [{"target_id": device_target("phone-id"), "name": "iPhone"}]
    listed = [{"id": "phone-id", "features": {"SND": True}}]
    snapshot = device_snapshot(listed, previous, now)["devices"]
    assert snapshot == [previous[0] | {"play_sound": True}]


def test_device_poll_diagnostics_distinguish_new_and_repeated_reports(monkeypatch, tmp_path):
    import asyncio
    import json
    from unittest.mock import AsyncMock

    from custom_components.apple_find.backend import native_devices

    now = datetime.now(timezone.utc)
    phone = {"id": "private-device-id", "name": "private-name", "locationEnabled": True,
             "location": {"timeStamp": now.timestamp() * 1000, "latitude": 12.345678,
                          "longitude": 90.123456, "horizontalAccuracy": 5}}
    newer_phone = phone | {"location": phone["location"] | {"timeStamp": (now.timestamp() + 1) * 1000}}
    monkeypatch.setattr(native_devices, "fetch_devices", AsyncMock(
        side_effect=([phone], [phone], [newer_phone], asyncio.CancelledError),
    ))
    monkeypatch.setattr(native_devices, "VerifiedHttpSession", lambda *args, **kwargs: AsyncMock())
    monkeypatch.setattr(native_devices, "account_generation", lambda: "test")
    monkeypatch.setattr(native_devices, "mark_reauth", lambda *args, **kwargs: None)
    monkeypatch.setattr(native_devices, "OUTPUT", tmp_path / "snapshot.json")
    messages = []
    monkeypatch.setattr(native_devices, "log_diagnostic", lambda message, **_: messages.append(message))

    published = []

    def snapshot_changed(path):
        published.append(json.loads(path.read_text())["devices"][0]["position"]["timestamp"])

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(native_devices.run(0, provider=object(), on_snapshot_changed=snapshot_changed))
    polls = [json.loads(message) for message in messages]
    assert [poll["report_time_changed"] for poll in polls] == [1, 0, 1]
    assert len(published) == 2 and published[0] < published[1]
    assert all(poll["listed"] == poll["located"] == 1 for poll in polls)
    assert all(0 <= poll["fetch_ms"] <= poll["elapsed_ms"] for poll in polls)
    assert all(private not in message for private in ("private-device-id", "private-name", "12.345678", "90.123456")
               for message in messages)


def test_play_sound_addresses_only_the_currently_supported_device(monkeypatch):
    import asyncio
    import json
    from unittest.mock import AsyncMock

    import pytest
    from findmy.util.http import HttpResponse

    from custom_components.apple_find.backend import native_devices

    async def exercise():
        other = {"id": "other-id", "name": "iPhone", "features": {"SND": True}}
        phone = {"id": "phone-id", "name": "iPhone", "features": {"SND": True}}
        init = {"statusCode": "200", "content": [other, phone], "serverContext": {"version": 3}}
        credentials = ("https://example.apple.com/fmipservice/device/123", ("123", "token"), {}, {})
        monkeypatch.setattr(native_devices, "_device_credentials", AsyncMock(return_value=credentials))
        provider = object()

        def http_with(*responses):
            http = AsyncMock()
            http.post.side_effect = [HttpResponse(200, json.dumps(response).encode()) for response in responses]
            return http

        target = native_devices.device_target(phone["id"])
        http = http_with(init, {"statusCode": "200"})
        await native_devices.play_sound(provider, http, target)
        init_call, sound_call = http.post.await_args_list
        assert init_call.args[0].endswith("/initClient")
        assert init_call.kwargs["json"]["clientContext"]["shouldLocate"] is False
        assert sound_call.args[0].endswith("/playSound")
        assert sound_call.kwargs["json"]["device"] == phone["id"]
        assert sound_call.kwargs["json"]["serverContext"] == init["serverContext"]

        http = http_with(init | {"content": [other, phone | {"features": {"SND": False}}]})
        with pytest.raises(native_devices.SoundTargetUnavailable):
            await native_devices.play_sound(provider, http, target)
        assert http.post.await_count == 1

        http = http_with(init, {"statusCode": "403"})
        with pytest.raises(native_devices.AppleRequestError) as error:
            await native_devices.play_sound(provider, http, target)
        assert error.value.status == 403
        assert http.post.await_count == 2

    asyncio.run(exercise())


def test_family_device_query_uses_sign_in_identity_without_push_registration(tmp_path, monkeypatch):
    import asyncio
    import json
    import plistlib
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from findmy.util.http import HttpResponse
    from custom_components.apple_find.backend import native_devices as devices

    monkeypatch.setattr(devices, "PRIVATE", tmp_path)
    state = {"ids": {"uid": "user", "devid": "device-id"}, "login": {"data": {
        "dsid": "42", "mobileme_data": {"tokens": {"mmeFMIPAppToken": "fmip", "mmeAuthToken": "settings"}}
    }}}
    settings = {"com.apple.mobileme": {"com.apple.Dataclass.DeviceLocator": {"appHostname": "example.icloud.com"}}}
    provider = SimpleNamespace(get_headers=AsyncMock(return_value={}), client="client", _model="Mac", _os="test")
    http = AsyncMock()
    http.get.return_value = HttpResponse(200, plistlib.dumps(settings))
    family_device = {"id": "relative-device", "fmlyShare": True, "location": None}
    http.post.return_value = HttpResponse(200, json.dumps({"content": [family_device]}).encode())

    async def run():
        await devices.prepare_device_session(state, provider, http)
        (tmp_path / "account.json").write_text(json.dumps(state))
        assert await devices.fetch_devices(provider, http) == [family_device]
        context = http.post.await_args.kwargs["json"]["clientContext"]
        assert context["fmly"] and context["deviceUDID"] == "DEVICE-ID"
        assert "apsToken" not in context
        assert http.post.await_args.kwargs["auth"] == ("42", "fmip")
        await devices.prepare_device_session(state, provider, http)
        http.get.assert_awaited_once()

        # Existing installations may have signed in before the locator was saved.
        del state["login"]["data"]["mobileme_data"]["com.apple.Dataclass.DeviceLocator"]
        account = tmp_path / "account.json"
        account.write_text(json.dumps(state))
        generation = account.stat().st_mtime_ns
        http.get.reset_mock()
        assert await devices.fetch_devices(provider, http) == [family_device]
        assert await devices.fetch_devices(provider, http) == [family_device]
        http.get.assert_awaited_once()
        assert account.stat().st_mtime_ns == generation

    asyncio.run(run())
