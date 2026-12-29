"""Exercise the HA collector against delayed, missing, duplicate and encrypted reports."""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF

from custom_components.apple_find import polling
from custom_components.apple_find.backend import location_updates as updates, native_devices, native_people
from custom_components.apple_find.backend.ids_receiver import DEVICE_FMIP_TOPIC, PEOPLE_FMIP_TOPIC
from custom_components.apple_find.protocol import Position, public_bytes


def fix(when, latitude=0, accuracy=10):
    return Position("selected", latitude, 0, accuracy, when)


def test_approach_uses_source_time_and_falls_back_on_arrival_or_retreat():
    plan = polling.PollSchedule()
    plan.sync(["phone", "quick"])
    plan.configure({"quick": 5}, ((0, 0, 100),))
    stamp = datetime.now(timezone.utc)
    for key in plan.targets:
        plan.observe(key, fix(stamp, 0.02))
        plan.observe(key, fix(stamp + timedelta(seconds=1), 0.006))
    assert [plan.interval(key) for key in plan.targets] == [60, 20]
    plan.observe("phone", fix(stamp, 0))
    assert plan.interval("phone") == 60
    plan.connected = True
    assert [plan.interval(key) for key in plan.targets] == [240, 240]
    plan.connected = False
    plan.observe("phone", fix(stamp + timedelta(seconds=2), 0.0061))
    assert plan.interval("phone") == 60
    plan.observe("phone", fix(stamp + timedelta(seconds=3), 0.008))
    assert plan.interval("phone") == 600
    plan.observe("phone", fix(stamp + timedelta(seconds=4), 0.005))
    plan.observe("phone", fix(stamp + timedelta(seconds=5), 0.0001))
    assert plan.interval("phone") == 600


def test_debounce_follows_actual_deadlines_and_never_shortens_backoff():
    plan = polling.PollSchedule()
    plan.sync(["a", "b", "c"])
    plan.configure({"a": 20, "b": 22, "c": 80}, ())
    for target in plan.targets.values():
        target.last_poll = 100
    assert plan.deadlines(119) == ({"a", "b"}, 3)
    assert plan.deadlines(122) == ({"a", "b"}, 0)
    plan.targets["a"].last_poll = plan.targets["b"].last_poll = 122
    assert plan.deadlines(122) == ({"a", "b"}, 22)
    plan.retry_at = 300
    plan.targets["c"].hint_due = 1
    assert plan.deadlines(122) == ({"a", "b", "c"}, 178)


@pytest.fixture
def collector(tmp_path, monkeypatch):
    monkeypatch.setattr(updates, "account_generation", lambda: 9)
    monkeypatch.setattr(native_devices, "account_generation", lambda: 9)
    monkeypatch.setattr(native_people, "NATIVE", tmp_path)
    monkeypatch.setattr(native_devices, "OUTPUT", tmp_path / "devices.json")
    monkeypatch.setattr(updates, "mark_reauth", Mock())
    monkeypatch.setattr(updates, "VerifiedHttpSession", lambda *a, **kw: AsyncMock())
    (tmp_path / "account.json").write_text(json.dumps({"ids": {"devid": "same"}, "login": {"data": {"dsid": "1"}}}))
    return updates.LocationUpdates(None, Mock(), Mock())


def test_device_notifications_batch_full_taps_and_keep_server_context(collector, monkeypatch):
    requests = []
    device = {"id": "unit", "name": "Phone", "batteryLevel": 0.5, "locationEnabled": True}
    target = native_devices.device_target(device["id"])
    seed = {"deviceUDID": "SAME", "selectedDevice": "all", "push": False, "shouldLocate": True}
    monkeypatch.setattr(native_devices, "_device_credentials", AsyncMock(return_value=("url", (), {}, seed)))

    async def post(http, credentials, route, body):
        requests.append((route, body))
        return {"content": [device], "serverContext": {"sequence": len(requests)}}

    monkeypatch.setattr(native_devices, "_request", post)

    async def run():
        collector.devices.sync((updates.CATALOG,))
        collector.connection({"token": "YQ==", "device_id": "same"}, 9)
        assert collector.devices.connected and collector.people.connected
        await collector.read(collector.devices, {updates.CATALOG})
        taps = [{"serverContext": {"tapSendContext": "fmipAppRefresh", "tapSendTS": str(i)}} for i in (1, 2)]
        for tap in (taps[0], taps[0], taps[1]):
            assert collector.notification(DEVICE_FMIP_TOPIC, tap, 9) == "device_refresh_hint"
        assert len(requests) == 1
        await collector.read(collector.devices, {target})
        assert requests[1] == ("refreshClient", {"clientContext": {"deviceUDID": "SAME", "push": True,
                                  "shouldLocate": False, "apsToken": "61"}, "serverContext": {"sequence": 1},
                                  "tapContext": taps})
        collector.connection(None, 9)
        assert not collector.devices.connected and not collector.people.connected
        await collector.read(collector.devices, {target})
        assert requests[-1][1]["clientContext"] == {**seed, "selectedDevice": "unit", "shouldLocate": False}
        assert collector.rows[target]["battery_level"] == 50

    asyncio.run(run())


def test_people_fmip_authenticates_relationship_and_never_overwrites_newer_http(collector, tmp_path):
    key = ec.generate_private_key(ec.SECP224R1())
    sender = ec.generate_private_key(ec.SECP224R1())
    point = public_bytes(sender.public_key())
    material = X963KDF(algorithm=hashes.SHA256(), length=32, sharedinfo=point).derive(sender.exchange(ec.ECDH(), key.public_key()))
    target = "contact:one"
    handle = "test@example.invalid"
    native_people.save_share_key(handle, {"fm_id": "one", "advertised": b"id",
                                 "private_key": public_bytes(key.public_key()) + key.private_numbers().private_value.to_bytes(28, "big")})
    output = tmp_path / "share.json"
    share = native_people.PollTarget(SimpleNamespace(relationship_id="one", target=handle, snapshot=output, max_age=300))
    collector.set_shares({target: share})
    stamp = int(datetime.now(timezone.utc).timestamp() * 1000)

    def packages(relationship, ms, advertised=b"id", corrupt=False):
        plain = {"latitude": 1, "longitude": 2, "accuracy": 8, "findMyId": relationship}
        blob = point + AESGCM(material[:16]).encrypt(material[16:], json.dumps(plain).encode(), None)
        return [{"id": base64.b64encode(advertised).decode(), "locationInfo": [
            {"locationTs": ms, "location": base64.b64encode(blob[:-1] if corrupt else blob).decode()}]}]

    def push(package, generation=9):
        collector.notification(PEOPLE_FMIP_TOPIC, {"findmyws": {"locationPayload": package}}, generation)

    for package in (packages("other", stamp), packages("one", stamp, b"other"), packages("one", stamp, corrupt=True)):
        push(package)
    push(packages("one", stamp), 8)
    assert not output.exists()
    push(packages("one", stamp))
    assert collector.people.targets[target].position.latitude == 1
    collector._publish_people(packages("one", stamp + 1000), {target})
    push(packages("one", stamp))
    push(packages("one", stamp + 1000))
    assert collector.snapshot_changed.call_count == 2
    saved, = json.loads(output.read_text())["positions"]
    assert datetime.fromisoformat(saved["timestamp"]).timestamp() == (stamp + 1000) / 1000


@pytest.mark.parametrize("source", ["readback", "push", "late_push", "timeout"])
def test_button_coalesces_presses_returns_on_new_source_time_and_stops(collector, monkeypatch, source):
    target = "device:unit"
    collector.devices.sync((target,))
    prior = fix(datetime.now(timezone.utc) - timedelta(seconds=60))
    collector.observe(collector.devices, target, prior)
    monkeypatch.setattr(updates, "DEVICE_READBACK_SECONDS", (0.02, 0.04))
    monkeypatch.setattr(updates, "MANUAL_TIMEOUT_SECONDS", 0.1)
    calls = []

    async def read(plan, keys, *, locate=None, readback_due=None):
        assert keys == {target}
        calls.append(locate)
        collector.observe(plan, target, prior)
        if (source == "push" and len(calls) == 1) or (source == "late_push" and len(calls) == 3):
            loop = asyncio.get_running_loop()
            loop.call_soon(lambda: collector.observe(plan, target, fix(datetime.now(timezone.utc))))
        if source == "readback" and len(calls) == 2:
            collector.observe(plan, target, fix(datetime.now(timezone.utc)))
        return True

    collector.read = read

    async def run():
        result = await asyncio.gather(collector.refresh(target), collector.refresh(target), return_exceptions=True)
        if source == "timeout":
            assert all(isinstance(err, updates.RefreshError) and str(err) == "refresh_no_new_location" for err in result)
        else:
            assert result == [None, None]
        assert calls == [target] + [None] * {"push": 0, "readback": 1, "late_push": 2, "timeout": 2}[source]
        assert not collector.refreshes and not collector.signals

    asyncio.run(run())


@pytest.mark.parametrize(("target", "ready_after", "initial_duration", "expected_reads"), [
    ("device:unit", 35, 0, [0, 10, 20, 30, 40]),
    ("device:unit", 65, 0, [0, 10, 20, 30, 40, 50, 60, 70]),
    ("device:unit", 35, 26, [0, 30, 40]),
    ("contact:one", 35, 0, [0, 12, 30, 60]),
])
def test_manual_refresh_reads_new_fix_on_next_scheduled_check(
    collector, monkeypatch, target, ready_after, initial_duration, expected_reads
):
    plan = collector.devices if target.startswith("device:") else collector.people
    plan.sync((target,))
    elapsed = 0
    read_times = []
    wait_for = asyncio.wait_for

    async def advance_to_readback(awaitable, timeout):
        nonlocal elapsed
        elapsed += timeout
        return await wait_for(awaitable, timeout=0)

    async def read(selected_plan, keys, *, locate=None, readback_due=None):
        nonlocal elapsed
        assert selected_plan is plan and keys == {target}
        assert locate == (target if plan is collector.devices and not read_times else None)
        read_times.append(elapsed)
        if len(read_times) == 1:
            elapsed += initial_duration
        if elapsed >= ready_after:
            collector.observe(plan, target, fix(datetime.now(timezone.utc)))
        return True

    monkeypatch.setattr(updates, "monotonic", lambda: elapsed)
    monkeypatch.setattr(asyncio, "wait_for", advance_to_readback)
    monkeypatch.setattr(collector, "read", read)
    asyncio.run(collector.refresh(target))
    assert read_times == expected_reads


def test_device_service_rejecting_push_keeps_passive_fallback(collector, monkeypatch):
    collector.devices.sync((updates.CATALOG,))
    collector.connection({"token": "YQ==", "device_id": "SAME"}, 9)
    collector.session.read = AsyncMock(side_effect=[native_people.AppleRequestError("rejected", 403), []])
    assert asyncio.run(collector.read(collector.devices, {updates.CATALOG}))
    assert [call.args[3] for call in collector.session.read.await_args_list] == ["61", None]
    assert collector.people.connected and not collector.devices.connected
    assert collector.devices.interval(updates.CATALOG) == 600


def test_devices_only_registration_uses_its_own_topic_and_leaves_people_on_fallback(collector, monkeypatch, tmp_path):
    from custom_components.apple_find.backend import ids_receiver, native_authorization

    identity = {"device_id": "same", "token": "YQ=="}
    (tmp_path / "apns-identity.json").write_text(json.dumps(identity))
    (tmp_path / "findmy-settings.json").write_text(json.dumps({"dsid": 1, "config": {"settings": True}}))
    assert native_authorization.people_http_ready(tmp_path)
    monkeypatch.setattr(ids_receiver, "PRIVATE", tmp_path)
    receiver = ids_receiver.Receiver(None, None, "mailto:me@example.invalid", devices_only=True)
    assert list(receiver.topics_by_hash.values()) == [DEVICE_FMIP_TOPIC]
    collector.connection(receiver.push, 9, people_ready=False)
    assert collector.devices.connected and not collector.people.connected
    (tmp_path / "apns-identity.json").unlink()
    assert not native_authorization.people_http_ready(tmp_path)


def test_shallow_batch_only_includes_selected_verified_shares(collector, monkeypatch, tmp_path):
    bodies = []
    targets = {}
    for n in range(3):
        handle = f"{n}@example.invalid"
        native_people.save_share_key(handle, {"fm_id": str(n) if n < 2 else "other", "advertised": bytes([n]),
                                               "private_key": bytes(85)})
        targets[str(n)] = native_people.PollTarget(SimpleNamespace(target=handle, relationship_id=str(n), max_age=300))
    collector.set_shares(targets)
    assert not collector.people.targets["2"].push_supported
    build = native_people.PeopleClient.fetch_request

    class Client:
        def __init__(self, handle, provider):
            self.push = {"token": "YQ==", "device_id": "client"}
        fetch_request = build
        close = AsyncMock()

        async def request_fetch(self, body):
            bodies.append(body)
            return {"locationPayload": []}, {}

    monkeypatch.setattr(native_people, "PeopleClient", Client)
    assert asyncio.run(collector.read(collector.people, set(targets)))
    assert len(bodies) == 1
    assert [(r["fmId"], r["mode"], r["intent"]) for r in bodies[0]["fetch"]] == [
        ("0", "shallow", "startLocationUpdates"), ("1", "shallow", "startLocationUpdates"),
    ]


def test_stale_device_reply_cannot_reverse_position_but_can_update_battery(collector):
    stamp = datetime.now(timezone.utc)
    target = native_devices.device_target("unit")
    row = {"id": "unit", "name": "Phone", "locationEnabled": True, "batteryLevel": .6,
           "location": {"timeStamp": stamp.timestamp() * 1000, "latitude": 1, "longitude": 2, "horizontalAccuracy": 5}}
    older = row | {"batteryLevel": .65, "location": row["location"] | {"timeStamp": (stamp.timestamp() - 30) * 1000}}
    collector.session.identifiers = {target: "unit"}
    collector.session.read = AsyncMock(side_effect=([row], [older]))
    collector.devices.sync({updates.CATALOG})
    async def run():
        await collector.read(collector.devices, {updates.CATALOG})
        original = collector.rows[target]["position"]
        await collector.read(collector.devices, {target})
        assert collector.rows[target]["position"] == original
        assert collector.rows[target]["battery_level"] == 65
    asyncio.run(run())


def test_rejected_batch_preserves_other_shares_and_defers_only_invalid_one(collector):
    collector.people.sync(("one", "two"))
    seen = []
    async def fetch(body):
        shares = [row["fmId"] for row in body["fetch"]]
        seen.append(shares)
        if "two" in shares:
            raise native_people.AppleRequestError("invalid", 400)
        return {"locationPayload": []}, {}

    batch = [(key, {"clientContext": {}, "fetch": [{"fmId": key}]}) for key in ("one", "two")]
    client = SimpleNamespace(request_fetch=fetch)
    assert asyncio.run(collector._fetch_shares(client, batch, 9))
    assert seen == [["one", "two"], ["one"], ["two"]]
    assert collector.people.retry_at == collector.people.targets["one"].retry_at == 0
    assert collector.people.targets["two"].retry_at > 0


def test_hint_during_initial_device_query_survives_catalog_discovery(collector):
    target = native_devices.device_target("unit")
    collector.devices.sync((updates.CATALOG,))
    collector.connection({"device_id": "same", "token": "YQ=="}, 9)
    tap = {"serverContext": {"tapSendContext": "fmipAppRefresh", "tapSendTS": "t"}}

    async def read(*args, **kwargs):
        collector.notification(DEVICE_FMIP_TOPIC, tap, 9)
        collector.session.identifiers[target] = "unit"
        return [{"id": "unit", "name": "Phone"}]

    collector.session.read = read
    assert asyncio.run(collector.read(collector.devices, {updates.CATALOG}))
    assert collector.devices.targets[target].hint_due is not None
    assert collector.taps == [tap]


def test_me_can_resolve_its_refresh_control_before_the_first_position():
    own = {"id": "phone", "name": "Phone", "fmlyShare": False, "deviceDiscoveryId": "discovered"}
    family = own | {"id": "family", "fmlyShare": True}
    first, second = native_devices.device_snapshot([own, family], [], datetime.now(timezone.utc))["devices"]
    assert first["discovery_key"] == native_devices.device_discovery_key("discovered")
    assert "position" not in first and "discovery_key" not in second


@pytest.mark.parametrize("connected", [True, False])
def test_device_locate_uses_fix_age_and_saved_interval_even_with_hints(collector, connected):
    plan = collector.devices
    phone, tablet = (native_devices.device_target(key) for key in ("phone", "tablet"))
    plan.configure({phone: 20, tablet: 600}, ())
    collector.session.identifiers = {phone: "phone", tablet: "tablet"}
    if connected:
        collector.connection({"device_id": "same", "token": "YQ=="}, 9)
    stamp = datetime.now(timezone.utc).timestamp() - 30
    location = {"timeStamp": stamp * 1000, "latitude": 1, "longitude": 2, "horizontalAccuracy": 5}
    rows = [{"id": key, "locationEnabled": True, "location": location} for key in ("phone", "tablet")]
    collector.session.read = AsyncMock(return_value=rows)

    async def run():
        await collector._poll(plan, {updates.CATALOG})
        assert plan.connected == connected
        assert plan.deadlines(updates.monotonic())[0] == {phone}
        plan.started([phone, tablet])
        await collector._poll(plan, {phone, tablet})
        assert [call.kwargs["target"] for call in collector.session.read.call_args_list] == [None, None, phone]
        assert phone in collector.refreshes
        plan.started([phone])
        await collector._poll(plan, {phone})
        assert collector.session.read.call_count == 4
        assert collector.session.read.call_args.kwargs["target"] is None
        assert 18 < plan.deadlines(updates.monotonic())[1] <= 20
        # A fresh report arriving at the deadline cancels the active request.
        plan.targets[phone].locate_base -= 30
        location["timeStamp"] = datetime.now(timezone.utc).timestamp() * 1000
        await collector._poll(plan, {phone})
        assert collector.session.read.call_count == 5
        assert plan.locate_deadline(phone) > updates.monotonic() + 18

    asyncio.run(run())


def test_restored_device_fix_survives_silence_but_not_disabled_location(collector):
    target = native_devices.device_target("phone")
    stamp = datetime.now(timezone.utc) - timedelta(days=3)
    position = {"target_id": target, "timestamp": stamp.isoformat(), "latitude": 1, "longitude": 2, "accuracy": 5}
    native_devices.OUTPUT.write_text(json.dumps({"schema_version": 1, "dsid": "1", "devices": [
        {"target_id": target, "name": "Phone", "position": position},
    ]}))
    collector._restore_devices()
    collector.session.identifiers = {target: "phone"}
    collector.session.read = AsyncMock(return_value=[{"id": "phone", "locationEnabled": True}])

    async def run():
        await collector._poll(collector.devices, {updates.CATALOG})
        assert collector.devices.locate_deadline(target) < updates.monotonic()
        await collector._poll(collector.devices, {target})
        assert collector.session.read.call_args.kwargs["target"] == target
        assert collector.rows[target]["position"] == position
        collector.session.read.return_value = [{"id": "phone", "locationEnabled": False}]
        await collector._poll(collector.devices, {target})
        assert "position" not in collector.rows[target]
        assert collector.devices.locate_deadline(target) is None

    asyncio.run(run())


def device_report(key, stamp):
    return {"id": key, "name": key, "locationEnabled": True, "fmlyShare": key != "own",
            "location": {"timeStamp": stamp.timestamp() * 1000, "latitude": 1, "longitude": 2,
                         "horizontalAccuracy": 5}}


@pytest.mark.parametrize("push", [True, False])
def test_scheduled_refresh_consumes_delayed_family_report_and_shares_button(collector, monkeypatch, push):
    plan = collector.devices
    own, family = [native_devices.device_target(key) for key in ("own", "family")]
    collector.session.identifiers = {own: "own", family: "family"}
    if push:
        collector.connection({"device_id": "same", "token": "YQ=="}, 9)
    old = datetime.now(timezone.utc) - timedelta(seconds=650)
    calls = []
    elapsed = 0
    wait = asyncio.wait_for

    async def advance(awaitable, timeout):
        nonlocal elapsed
        elapsed += timeout
        return await wait(awaitable, timeout=0)

    async def reply(*args, target=None, **kwargs):
        calls.append((elapsed, target))
        when = datetime.now(timezone.utc) if elapsed >= 65 else old
        return [device_report("own", old), device_report("family", when)]

    monkeypatch.setattr(updates, "monotonic", lambda: elapsed)
    monkeypatch.setattr(asyncio, "wait_for", advance)
    collector.session.read = reply

    async def run():
        await collector._poll(plan, {updates.CATALOG})
        await collector._poll(plan, {family})
        assert family in collector.refreshes
        await collector.refresh(family)
        assert calls == [(0, None), (0, None), (0, family)] + [(n, None) for n in range(10, 71, 10)]
        assert plan.targets[family].position.timestamp > old
        assert collector.rows[family]["position"]["timestamp"] == plan.targets[family].position.timestamp.isoformat()
        assert not collector.refreshes and not collector.signals

    asyncio.run(run())


def test_other_device_fix_cancels_second_locate_and_survives_older_replies(collector):
    plan = collector.devices
    keys = sorted(native_devices.device_target(k) for k in ("first", "second"))
    collector.session.identifiers = {native_devices.device_target(k): k for k in ("first", "second")}
    first, second = keys
    old = datetime.now(timezone.utc) - timedelta(seconds=650)
    calls = []

    async def reply(*args, target=None, **kwargs):
        calls.append(target)
        stamp = datetime.now(timezone.utc) if target == first else old
        return [device_report(k, stamp) for k in ("first", "second")]

    collector.session.read = reply

    async def run():
        await collector._poll(plan, {updates.CATALOG})
        await collector._poll(plan, set(keys))
        assert calls == [None, None, first]
        assert plan.targets[second].position.timestamp > old
        saved = collector.rows[second]["position"]
        assert saved in [r["position"] for r in json.loads(native_devices.OUTPUT.read_text())["devices"]]
        await collector.read(plan, {first})
        assert collector.rows[second]["position"] == saved
        assert plan.locate_deadline(second) > updates.monotonic() + 590

    asyncio.run(run())


def test_passive_readback_only_coalesces_returned_devices(collector):
    plan = collector.devices
    own, family = [native_devices.device_target(k) for k in ("own", "family")]
    collector.session.identifiers = {own: "own", family: "family"}
    plan.sync(collector.session.identifiers)
    old = datetime.now(timezone.utc) - timedelta(seconds=80)
    own_row, family_row = device_report("own", old), device_report("family", old)
    collector.session.read = AsyncMock(side_effect=[[own_row], [own_row, family_row]])

    async def run():
        due = updates.monotonic()
        await collector.read(plan, {own}, readback_due=due)
        await collector.read(plan, {family}, readback_due=due)
        await collector.read(plan, {own}, readback_due=due)
        assert collector.session.read.await_count == 2
        assert set(collector.rows) == {own, family}

    asyncio.run(run())


def test_automatic_timeout_retains_fix_and_does_not_block_other_polls(collector, monkeypatch):
    plan = collector.devices
    target = native_devices.device_target("family")
    collector.session.identifiers = {target: "family"}
    old = datetime.now(timezone.utc) - timedelta(seconds=650)
    collector.session.read = AsyncMock(return_value=[device_report("family", old)])
    monkeypatch.setattr(updates, "DEVICE_READBACK_SECONDS", (.01, .02))
    monkeypatch.setattr(updates, "BATCH_WINDOW", 0)
    monkeypatch.setattr(updates, "MANUAL_TIMEOUT_SECONDS", .08)

    async def run():
        await collector._poll(plan, {updates.CATALOG})
        await collector._poll(plan, {target})
        task = collector.refreshes[target]
        await collector._poll(plan, {target})
        assert not task.done()
        with pytest.raises(updates.RefreshError, match="refresh_no_new_location"):
            await task
        calls = [c.kwargs["target"] for c in collector.session.read.call_args_list]
        assert calls == [None, None, target, None, None, None]
        assert plan.targets[target].position.timestamp == old
        assert not collector.refreshes and not collector.signals

    asyncio.run(run())


@pytest.mark.parametrize("token", ["61", None])
def test_family_locate_uses_fresh_selected_session_and_preserves_readback_context(collector, monkeypatch, token):
    """A repeated refreshClient can keep returning a cached Family Sharing fix."""
    requests = []
    own = native_devices.device_target("own")
    family = native_devices.device_target("family")
    old = datetime.now(timezone.utc) - timedelta(seconds=650)
    rows = [device_report("own", old), device_report("family", old)]
    seed = {"deviceUDID": "SAME", "fmly": True, "selectedDevice": "all", "push": False, "shouldLocate": True}
    monkeypatch.setattr(native_devices, "_device_credentials", AsyncMock(return_value=("url", (), {}, seed)))

    async def post(http, credentials, route, body):
        requests.append((route, body))
        if len(requests) == 2:
            return {"content": [{"id": "family", "batteryLevel": .6}], "serverContext": {"sequence": 2}}
        if len(requests) == 3:
            return {"content": rows, "serverContext": {"isolated": True}}
        return {"content": rows, "serverContext": {"sequence": len(requests)}}

    monkeypatch.setattr(native_devices, "_request", post)

    async def run():
        session = collector.session
        await session.read(None, None, 9, token)
        # A partial update may omit the Family Sharing marker.
        await session.read(None, None, 9, token, selection=family)
        await session.read(None, None, 9, token, target=family)
        assert requests[2] == ("initClient", {"clientContext": seed | {"selectedDevice": "family"},
                                               "serverContext": {}})
        assert set(session.identifiers) == {own, family}
        await session.read(None, None, 9, token, taps=[{"tap": 1}])
        route, body = requests[3]
        assert route == "refreshClient"
        assert body["serverContext"] == {"sequence": 2}
        assert body["tapContext"] == [{"tap": 1}]
        assert body["clientContext"]["shouldLocate"] is False
        assert body["clientContext"].get("apsToken") == token
        await session.read(None, None, 9, token, target=own)
        assert requests[4][0] == "refreshClient"
        assert requests[4][1]["clientContext"]["selectedDevice"] == "own"
        assert requests[4][1]["clientContext"]["shouldLocate"] is True

    asyncio.run(run())


@pytest.mark.parametrize("push", [True, False])
def test_family_poll_reads_delayed_group_fixes_without_duplicate_locates(collector, monkeypatch, push):
    """Exercise the scheduler, native request route, repeated fix and readback together."""
    plan = collector.devices
    if push:
        collector.connection({"device_id": "same", "token": "YQ=="}, 9)
    seed = {"fmly": True, "selectedDevice": "all", "push": False, "shouldLocate": True}
    monkeypatch.setattr(native_devices, "_device_credentials", AsyncMock(return_value=("url", (), {}, seed)))
    keys = sorted(native_devices.device_target(k) for k in ("one", "two"))
    old = datetime.now(timezone.utc) - timedelta(seconds=650)
    messages = []
    monkeypatch.setattr(updates, "log_diagnostic", lambda msg: messages.append(json.loads(msg)))
    requested = []
    now = 1000
    wait = asyncio.wait_for
    first_check = asyncio.Event()

    async def advance(awaitable, timeout):
        nonlocal now
        # Keep time fixed while the scheduler considers the rest of this batch.
        await first_check.wait()
        now += timeout
        return await wait(awaitable, timeout=0)

    async def post(http, credentials, route, body):
        context = body["clientContext"]
        if context["shouldLocate"]:
            assert route == "initClient" and body["serverContext"] == {}
            assert context["push"] is False and "apsToken" not in context
            requested.append(native_devices.device_target(context["selectedDevice"]))
        elif requested:
            assert route == "refreshClient" and body["serverContext"] == {"active": True}
        stamp = datetime.now(timezone.utc) if requested and now >= 1010 else old
        return {"content": [device_report(k, stamp) for k in ("one", "two")],
                "serverContext": {"active": not context["shouldLocate"]}}

    monkeypatch.setattr(updates, "monotonic", lambda: now)
    monkeypatch.setattr(polling, "monotonic", lambda: now)
    monkeypatch.setattr(asyncio, "wait_for", advance)
    monkeypatch.setattr(native_devices, "_request", post)

    async def run():
        await collector._poll(plan, {updates.CATALOG})
        await collector._poll(plan, set(keys))
        assert requested == [keys[0]]
        assert plan.locate_deadline(keys[1]) == 1010
        first_check.set()
        await collector.refreshes[keys[0]]
        assert now == 1010
        assert all(plan.locate_deadline(k) > 1600 for k in keys)
        assert all(plan.targets[k].position.timestamp > old for k in keys)
        assert sum(m["family_locate"] for m in messages) == 1
        assert messages[-1]["readback"] and messages[-1]["family_reports_changed"] == 2
        assert messages[-1]["other_reports_changed"] == 1
        assert not collector.refreshes

    asyncio.run(run())


def test_family_deferral_cannot_starve_an_unanswered_target_or_delay_hints(monkeypatch):
    plan = polling.PollSchedule()
    plan.sync(["late", "slow", "unlocated"])
    plan.configure({"slow": 3600}, ())
    for state in plan.targets.values():
        state.last_poll = 1000
    plan.targets["late"].locate_base = 400
    plan.targets["slow"].locate_base = 400
    plan.defer_family_locates(plan.targets, 1010)
    plan.defer_family_locates(plan.targets, 1019)
    assert plan.locate_deadline("late") == 1010
    assert plan.locate_deadline("slow") == 4000
    assert plan.locate_deadline("unlocated") is None
    monkeypatch.setattr(polling, "monotonic", lambda: 1001)
    plan.hint(["late"])
    assert plan.deadlines(1001) == ({"late"}, 0)
    plan.started(["late"])
    assert plan.deadlines(1010) == ({"late"}, 0)
    plan.retry_at = 1100
    assert plan.deadlines(1010) == ({"late"}, 90)


def test_family_locate_error_does_not_replace_push_session_or_leak_across_accounts(collector, monkeypatch):
    old = datetime.now(timezone.utc)
    key = native_devices.device_target("family")
    monkeypatch.setattr(native_devices, "_device_credentials", AsyncMock(return_value=("url", (), {}, {})))
    reply = {"content": [device_report("family", old)], "serverContext": {"cursor": 1}}
    post = AsyncMock(side_effect=[
        reply, native_people.AppleRequestError("busy", 429),
        {"content": [{"id": "family", "fmlyShare": False}]}, reply,
    ])
    monkeypatch.setattr(native_devices, "_request", post)

    async def run():
        session = collector.session
        await session.read(None, None, 9, "61")
        with pytest.raises(native_people.AppleRequestError):
            await session.read(None, None, 9, "61", target=key)
        assert session.context == {"cursor": 1}
        await session.read(None, None, 9, "61")
        assert key not in session.family_targets
        await session.read(None, None, 9, "61")
        assert key in session.family_targets
        monkeypatch.setattr(native_devices, "account_generation", lambda: 10)
        with pytest.raises(ValueError, match="no longer listed"):
            await session.read(None, None, 10, "61", target=key)
        assert not session.family_targets and not session.identifiers
        assert post.await_count == 4

    asyncio.run(run())


def test_device_push_reads_first_hint_immediately_and_batches_bursts(collector, monkeypatch):
    now = 100
    monkeypatch.setattr(polling, "monotonic", lambda: now)
    monkeypatch.setattr(updates, "monotonic", lambda: now)
    collector.token = "token"
    collector.devices.sync(["phone"])
    collector.devices.started(["phone"])

    def notify(stamp):
        packet = {"serverContext": {"tapSendContext": "fmipAppRefresh", "tapSendTS": stamp}}
        collector.notification(DEVICE_FMIP_TOPIC, packet, 9)
        return collector.devices.deadlines(now)[1]

    assert notify("first") == 0
    collector.devices.started(["phone"])
    collector.last_tap_read = now
    now += 1
    assert notify("second") == polling.BATCH_WINDOW - 1
    assert notify("second") == polling.BATCH_WINDOW - 1
    assert len(collector.taps) == 2
    collector.devices.retry_at = now + 60
    assert notify("third") == 60
