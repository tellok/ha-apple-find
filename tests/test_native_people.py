"""Synthetic tests; do not import native frameworks or read account state."""
import asyncio
from argparse import Namespace
import base64
import hashlib
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest


def module(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import native_people
    return native_people


def test_polling_uses_independent_state_for_each_family_member(monkeypatch, tmp_path):
    native = module(monkeypatch)
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps(["mailto:First@example.invalid", "tel:+12345678901"]))
    args = Namespace(target=None, targets_file=targets, snapshot=None)
    first, second = native.poll_targets(args)
    assert first.args.target == "first@example.invalid"
    assert second.args.target == "tel:+12345678901"

    async def collect(args, *, refresh_key):
        assert not refresh_key
        return args.target == second.args.target

    monkeypatch.setattr(native, "collect_once", collect)
    monkeypatch.setattr(native.time, "monotonic", lambda: 1000)
    assert asyncio.run(native.poll_target(first, 60)) == 0
    assert asyncio.run(native.poll_target(second, 60)) == 0
    assert first.needs_refresh and first.due == 1300
    assert not second.needs_refresh and second.due == 1060


def test_response_persists_only_exact_selected_relationship_and_location(monkeypatch, tmp_path):
    native = module(monkeypatch)
    monkeypatch.setattr(native, "NATIVE", tmp_path)
    client = native.PeopleClient.__new__(native.PeopleClient)
    client.target = "target@example.com"
    client.state = {"account": {"username": "synthetic@example.com"}}
    client.provider = SimpleNamespace(_os="test", _model="test")
    client.push = {"device_id": "test-device", "token": "YQ=="}
    client.base, client.dsid = "https://test.icloud.com/", "test-dsid"
    client.tokens = {"mmeFMFAppToken": "synthetic"}
    client.context, client.data_context, client.model, client.selected = {}, {}, "1", None
    fixture = {"following": [
        {"id": "other-id", "invitationAcceptedHandles": ["someone@example.com"]},
        {"id": "selected-id", "invitationAcceptedHandles": ["mailto:" + client.target]},
    ], "locations": [{"id": "other-id", "location": {"do_not_save": "other-location"}},
                     {"id": "selected-id", "location": {"selected_field": "synthetic-location"}}]}

    selections = []

    async def post(*args, **kwargs):
        selections.append(kwargs["json"]["clientContext"])
        return native.HttpResponse(200, json.dumps(fixture).encode())

    async def headers():
        return {}

    client.http, client.headers = SimpleNamespace(post=post), headers
    asyncio.run(client.friends("initClient"))
    asyncio.run(client.friends("minCallback/refreshClient"))
    asyncio.run(client.friends("minCallback/selFriend/refreshClient"))
    assert all("selectedHandlesMap" not in c for c in selections[:2])
    assert selections[2]["selectedHandlesMap"] == {client.target: selections[2]["currentTime"]}
    assert all(c["callerIdHandle"] == c["signedInAs"] == "synthetic@example.com" for c in selections)
    assert all("selectedFriend" not in c for c in selections)
    assert client.selected == "selected-id"
    saved = "".join(p.read_text() for p in tmp_path.iterdir())
    assert "other-location" not in saved and "someone@example.com" not in saved
    assert "synthetic-location" in saved


@pytest.mark.parametrize("url", ["http://gateway.icloud.com/fetch", "https://icloud.com.evil.test/fetch", "https://gateway.icloud.com:8443/fetch"])
def test_credentials_are_never_forwarded_to_non_apple_endpoint(monkeypatch, url):
    with pytest.raises(ValueError):
        module(monkeypatch).apple_url(url)


def test_application_ack_rejects_unselected_sender(monkeypatch):
    module(monkeypatch)
    from ids_receiver import Receiver
    receiver = Receiver.__new__(Receiver)
    receiver.target_uri = "mailto:target@example.com"
    with pytest.raises(ValueError, match="selected sender"):
        asyncio.run(receiver.acknowledge_verified({"sP": "mailto:other@example.com"}, {"identities": []}, "com.apple.private.alloy.fmd"))


@pytest.mark.parametrize(("key", "stage", "mode", "intent"), [
    (None, "distribute_keys", "proactive", "distributeKeys"),
    ({"advertised": b"private-advertised-id"}, "fetch_location", "shallow", "startLocationUpdates"),
])
def test_people_gateway_log_records_mode_and_body_status(monkeypatch, tmp_path, caplog, key, stage, mode, intent):
    native = module(monkeypatch)
    from custom_components.apple_find.backend import environment

    monkeypatch.setattr(environment, "environment", environment.Environment.for_core(tmp_path))
    monkeypatch.setattr(native, "NATIVE", tmp_path)
    client = native.PeopleClient.__new__(native.PeopleClient)
    client.settings = {"config": {"com.apple.Dataclass.SearchParty": {
        "findmyservice_gateway_url": "https://test.icloud.com",
    }}}
    client.selected, client.dsid = "private-share-id", "private-dsid"
    client.tokens = {"searchPartyToken": "private-account-token"}
    client.push = {"device_id": "private-device-id", "token": "YQ=="}

    async def post(*args, **kwargs):
        request = kwargs["json"]["fetch"][0]
        assert (request["mode"], request["intent"]) == (mode, intent)
        return native.HttpResponse(200, b'{"statusCode":"206","message":"private-detail"}')

    async def headers():
        return {}

    client.http, client.headers = SimpleNamespace(post=post), headers
    with caplog.at_level(logging.DEBUG, logger="custom_components.apple_find"):
        with pytest.raises(native.AppleRequestError) as exc:
            asyncio.run(client.fetch(key))
    assert exc.value.status == 206
    record, = [json.loads(row.message) for row in caplog.records
               if row.levelno == logging.DEBUG and row.name == "custom_components.apple_find.backend"]
    assert (record["stage"], record["mode"], record["intent"], record["http_status"],
            record["status_code"], record["accepted"]) == (stage, mode, intent, 200, 206, False)
    assert "private-" not in caplog.text


def test_receiver_logs_filter_and_distinguishes_notification_routes(monkeypatch, tmp_path, caplog):
    module(monkeypatch)
    from custom_components.apple_find.backend import environment
    import ids_receiver
    import plistlib

    monkeypatch.setattr(environment, "environment", environment.Environment.for_core(tmp_path))
    monkeypatch.setattr(ids_receiver, "PRIVATE", tmp_path)
    token = b"private-push-token"
    (tmp_path / "apns-identity.json").write_text(json.dumps({"token": base64.b64encode(token).decode()}))
    (tmp_path / "ids-registration.json").write_text("{}")
    events = []
    writes = []

    def searchparty_hint(received_at, payload_size):
        assert received_at.utcoffset().total_seconds() == 0
        events.append(("hint", payload_size))

    receiver = ids_receiver.Receiver(None, "mailto:target@example.invalid", "mailto:me@example.invalid",
                                     on_searchparty_notification=searchparty_hint)
    receiver.selected_push_tokens = {b"sender-push-token"}
    topics = {name: digest for digest, name in ids_receiver.TOPICS_BY_HASH.items()}
    topic = topics["com.apple.private.alloy.fmd"]
    lookup_reply = {"c": 97, "U": b"private-request-id", "b": b"private-directory-data"}
    reply_bytes = plistlib.dumps(lookup_reply, fmt=plistlib.FMT_BINARY)
    payload = {"c": 242, "E": "pair-ec", "sP": "tel:+12345678901", "t": b"sender-push-token"}
    large_payload = b'{"private-field":"' + b"x" * 8192 + b'"}'
    ids_payload = plistlib.dumps({"c": 10})
    key_delivery_payload = plistlib.dumps(payload)
    unknown_payload = b"unrelated-private-payload"
    unknown_hash = b"\x12" * 20
    native_hash = hashlib.sha1(b"com.apple.mobileme.fmip").digest()
    frames = iter([
        (0x0A, [(2, topics["com.apple.private.ids"]), (3, ids_payload), (4, b"msg1")]),
        (0x0A, [(2, topics["com.apple.icloud.searchparty"]), (3, b"opaque\x00\xff"), (4, b"msg2")]),
        (0x0A, [(2, topic), (3, key_delivery_payload), (4, b"msg3")]),
        (0x0A, [(2, topic), (3, reply_bytes), (4, b"msg4")]),
        (0x0A, [(2, unknown_hash), (3, unknown_payload), (4, b"msg5")]),
        (0x0A, [(2, native_hash), (3, large_payload), (4, b"msg6")]),
    ])

    async def read_frame(_):
        result = next(frames, None)
        if result is None:
            raise asyncio.CancelledError
        return result

    async def drain():
        events.append(writes[-1][0])

    async def wait_closed():
        pass

    async def connect(*args, **kwargs):
        return None, SimpleNamespace(write=writes.append, drain=drain, close=lambda: None, wait_closed=wait_closed)

    async def run():
        future = asyncio.get_running_loop().create_future()
        receiver.pending[lookup_reply["U"]] = future
        await receiver.start()
        try:
            with pytest.raises(asyncio.CancelledError):
                await receiver.task
            assert future.result() == lookup_reply
        finally:
            await receiver.close()

    monkeypatch.setattr(ids_receiver, "connect", connect)
    monkeypatch.setattr(ids_receiver, "read_frame", read_frame)
    with caplog.at_level(logging.DEBUG, logger="custom_components.apple_find"):
        asyncio.run(run())
    assert receiver.notifications.get_nowait() == (topic, payload)
    assert receiver.notifications.empty()
    assert events == [9, 11, 11, ("hint", len(b"opaque\x00\xff")), 11, 11, 11, 11]
    assert writes[1] == ids_receiver.frame(9, [(1, token), *[(2, digest) for digest in topics.values()]])
    assert receiver.counters["undecoded_notifications"] == 2
    assert receiver.counters["selected_sender"] == 0
    assert receiver.counters["selected_token"] == 1
    assert receiver.unsolicited == {"com.apple.private.ids:10": 1, "com.apple.private.alloy.fmd:242": 1}

    filter_record, *notifications = [json.loads(row.message) for row in caplog.records
                                     if row.levelno == logging.DEBUG and row.name == "custom_components.apple_find.backend"]
    assert filter_record["stage"] == "apns_filter" and filter_record["result"] == "sent"
    assert filter_record["topics"] == list(topics) and filter_record["ids_service_topics"] == ids_receiver.TOPICS
    assert filter_record["sent_at"].endswith("+00:00")
    assert [row["result"] for row in notifications] == [
        "unsolicited", "searchparty", "key_delivery_queued", "ids_reply", "undecodable", "undecodable",
    ]
    reply_record, unknown_record, native_record = notifications[3:]
    assert reply_record["topic_hash"] == topic.hex() and reply_record["in_filter"]
    assert reply_record["ids_command"] == 97
    assert reply_record["payload_bytes"] == len(reply_bytes) and reply_record["payload_format"] == "binary_plist"
    assert unknown_record["topic"] == "unknown" and unknown_record["topic_hash"] == unknown_hash.hex()
    assert native_record["topic"] == "com.apple.mobileme.fmip" and native_record["in_filter"]
    assert native_record["payload_format"] == "json" and native_record["payload_bytes"] == len(large_payload)
    assert all(row["stage"] == "apns_notification" and row["received_at"].endswith("+00:00") for row in notifications)
    assert all("message_id" not in row and "payload_base64" not in row for row in notifications)
    for private in (token, reply_bytes, key_delivery_payload, unknown_payload, large_payload):
        assert base64.b64encode(private).decode() not in caplog.text
    assert "private-" not in caplog.text and "tel:+12345678901" not in caplog.text


def test_courier_disconnect_interrupts_key_wait(monkeypatch):
    module(monkeypatch)
    import ids_receiver

    async def run():
        receiver = ids_receiver.Receiver.__new__(ids_receiver.Receiver)
        receiver.notifications = asyncio.Queue()
        receiver.courier_error = "IncompleteReadError"
        receiver.task = asyncio.create_task(asyncio.sleep(0))
        with pytest.raises(ids_receiver.CourierDisconnected, match="IncompleteReadError"):
            await asyncio.wait_for(receiver.next_notification(300), 1)

    asyncio.run(run())


def test_key_request_refreshes_the_share_with_courier_already_online(monkeypatch, tmp_path):
    native = module(monkeypatch)
    monkeypatch.setattr(native, "NATIVE", tmp_path)
    events = []

    class Client:
        def __init__(self, target):
            self.target = target
            self.state = {"account": {"username": "owner@example.invalid"}}
            self.http = None
            self.selected = None

        async def friends(self, route):
            assert self.push == {"current": True}
            events.append(route)
            self.selected = "share"

        async def fetch(self):
            events.append("distribute")

        async def close(self):
            pass

    class Receiver:
        push = {"current": True}
        counters = {}
        unsolicited = {}

        def __init__(self, *args):
            pass

        async def start(self):
            events.append("courier")

        async def lookup_selected(self, _):
            events.append("directory")
            return {}

        async def next_notification(self, _):
            raise TimeoutError

        async def close(self):
            pass

    monkeypatch.setattr(native, "PeopleClient", Client)
    monkeypatch.setattr(native, "Receiver", Receiver)
    args = Namespace(target="member@example.invalid", self_uri=None, snapshot=None,
                     keys=True, check_receiver=False, wait=1)
    assert asyncio.run(native.collect_once(args)) is False
    assert events == ["courier", "directory", "initClient", "minCallback/refreshClient",
                      "minCallback/selFriend/refreshClient", "distribute"]


def test_discovery_only_lists_accepted_incoming_shares_and_deduplicates_aliases(monkeypatch):
    native = module(monkeypatch)
    contacts, = native.shared_contacts({
        "following": [
            {"id": "same-person", "invitationAcceptedHandles": ["mailto:Friend@example.invalid", "+12345678901"],
             "optedNotToShare": True},
            {"id": "same-person", "invitationAcceptedHandles": ["friend@example.invalid", "tel:+12345678901"]},
            {"id": "pending", "invitationFromHandles": ["pending@example.invalid"]},
            {"id": "event-only", "invitationAcceptedHandles": ["event@example.invalid"], "onlyInEvent": True},
        ],
        "followers": [{"id": "outgoing", "invitationAcceptedHandles": ["outgoing@example.invalid"]}],
    })
    assert contacts.handles == ("friend@example.invalid", "tel:+12345678901")
    assert contacts.name == "friend@example.invalid"
    renamed, = native.shared_contacts({"following": [
        {"id": "same-person", "invitationAcceptedHandles": ["new@example.invalid"], "displayName": "Other name"},
    ]})
    assert renamed.target == contacts.target
    assert renamed.snapshot_name != contacts.snapshot_name
    assert renamed.name == "Other name"
    assert native.shared_contacts({"following": []}) == ()
    with pytest.raises(ValueError, match="following list"):
        native.shared_contacts({"followers": []})


def test_selected_relationship_must_match_when_alias_is_reused(monkeypatch, tmp_path):
    native = module(monkeypatch)
    monkeypatch.setattr(native, "NATIVE", tmp_path)
    client = native.PeopleClient.__new__(native.PeopleClient)
    client.target = "tel:+12345678901"
    client.selected = "stale"
    client.relationship_id = "original-share"

    async def friends_request(route):
        return {"following": [
            {"id": "other-share", "invitationAcceptedHandles": ["tel:+12345678901"]},
            {"id": "original-share", "invitationAcceptedHandles": ["+12345678901"]},
        ], "locations": [
            {"id": "other-share", "location": {"other": True}},
            {"id": "original-share", "location": {"expected": True}},
        ]}, {}

    client.context = client.data_context = {}
    client._friends_request = friends_request
    assert asyncio.run(client.friends("initClient")) == [
        {"id": "original-share", "location": {"expected": True}},
    ]
    client.relationship_id = "revoked-share"
    assert asyncio.run(client.friends("initClient")) == []
    assert client.selected is None


def test_me_uses_apple_selected_device_and_only_matches_owned_location(monkeypatch):
    native = module(monkeypatch)
    from custom_components.apple_find.backend.native_devices import device_snapshot

    payload = {"myInfo": {"deviceId": "requesting-client", "meDeviceId": "selected"},
               "devices": [{"id": "selected", "idsDeviceId": "MATCH-ID"},
                           {"id": "requesting-client", "idsDeviceId": "client-id"}]}
    identifier = native.own_location_device(payload)
    assert identifier
    assert native.own_location_device(payload | {"devices": []}) is None

    now = native.datetime.now(native.timezone.utc)
    phone = {"deviceDiscoveryId": "match-id", "name": "Same name", "locationEnabled": True,
             "location": {"timeStamp": now.timestamp()*1000, "latitude": 1,
                          "longitude": 2, "horizontalAccuracy": 10}}
    devices = [phone | {"id": "owned", "fmlyShare": False},
               phone | {"id": "family", "fmlyShare": True}]
    owned, family = device_snapshot(devices, [], now)["devices"]
    assert owned["discovery_key"] == identifier
    assert "discovery_key" not in family


def test_older_report_within_apple_ttl_is_shown_while_refresh_remains_due(monkeypatch, tmp_path):
    native = module(monkeypatch)
    from datetime import timedelta

    now = native.datetime.now(native.timezone.utc)
    timestamp = now - timedelta(minutes=13)
    epoch = native.datetime(2001, 1, 1, tzinfo=native.timezone.utc)
    report = {"plaintext": {
        "timestamp": (timestamp - epoch).total_seconds(),
        "latitude": 10, "longitude": 20, "accuracy": 15,
        "altitude": 48.5, "verticalAccuracy": 9.25,
    }}
    client = native.PeopleClient.__new__(native.PeopleClient)
    client.target = "friend@example.invalid"

    async def fetch(_):
        return [report]

    client.fetch = fetch
    expires = native.contact_position_ttl({"config": {"locationTTL": 7200000}})
    assert expires == 7200
    assert native.contact_position_ttl({"config": {"locationTTL": "malformed"}}) == 300
    path = tmp_path / "person.json"
    assert asyncio.run(client.position({}, path, max_age=expires)) is False
    location, = json.loads(path.read_text())["positions"]
    assert native.datetime.fromisoformat(location["timestamp"]) == timestamp
    assert location["altitude"] == 48.5 and location["vertical_accuracy"] == 9.25
