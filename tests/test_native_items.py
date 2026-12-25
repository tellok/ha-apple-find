import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

from custom_components.apple_find.backend import native_items as items
from custom_components.apple_find.backend.item_state import read_items


def test_item_authorization_keeps_only_account_bound_accessory_data(tmp_path, monkeypatch):
    async def run():
        state = {"login": {"data": {"dsid": "123"}}}
        (tmp_path / "account.json").write_text(json.dumps(state))
        monkeypatch.setattr(items, "account_generation", lambda: 1)
        authorization = items.ItemAuthorization(tmp_path)
        authorization.session = "example"
        authorization.generation = 1
        selected_record = object()
        authorization.records = (selected_record,)
        authorization.account = SimpleNamespace(dsid="123", forget_password=lambda: None, close=AsyncMock())
        client = SimpleNamespace(unlock=AsyncMock(return_value=[object()]), close=AsyncMock())
        catalog = AsyncMock(return_value=([{"identifier": "example-tag"}], {"example-tag": {"battery_level": 1}}))
        monkeypatch.setattr(items, "read_accessory_catalog", catalog)
        authorization.client = client

        invalid = await authorization.request(None, "unlock", "example", device="7", passcode="012345")
        assert invalid["status"] == "items_invalid_device"
        client.unlock.assert_not_awaited()

        configured = await authorization.request(None, "unlock", "example", device="0", passcode="012345")
        assert configured == {"status": "configured"}
        client.unlock.assert_awaited_once_with(selected_record, "012345")
        assert read_items(tmp_path) == {
            "dsid": "123", "items": [{"identifier": "example-tag"}],
            "metadata": {"example-tag": {"battery_level": 1}},
        }
        assert (tmp_path / "item-keys.json").stat().st_mode & 0o777 == 0o600
        assert authorization.session is None

        state["login"]["data"]["dsid"] = "456"
        (tmp_path / "account.json").write_text(json.dumps(state))
        assert read_items(tmp_path) is None

    asyncio.run(run())


def test_cloudkit_uuid_leaves_the_saved_adi_identity_intact():
    from uuid import UUID

    legacy_id = "A" * 25
    first = SimpleNamespace(_devid=legacy_id)
    second = SimpleNamespace(_devid="B" * 25)
    convert = items.ItemAccount.device_uuid.fget

    derived = convert(first)
    assert str(UUID(derived)).upper() == derived
    assert convert(first) == derived
    assert convert(second) != derived
    assert first._devid == legacy_id
    assert convert(SimpleNamespace(_devid=derived)) == derived


def test_item_authorization_reports_no_keys_after_successful_recovery(tmp_path, monkeypatch):
    async def run():
        monkeypatch.setattr(items, "account_generation", lambda: 1)
        authorization = items.ItemAuthorization(tmp_path)
        authorization.session = "example"
        authorization.generation = 1
        authorization.records = (object(),)
        authorization.account = SimpleNamespace(forget_password=lambda: None, close=AsyncMock())
        client = SimpleNamespace(unlock=AsyncMock(return_value=[]), close=AsyncMock())
        catalog = AsyncMock()
        monkeypatch.setattr(items, "read_accessory_catalog", catalog)
        authorization.client = client

        result = await authorization.request(None, "unlock", "example", device="0", passcode="012345")

        assert result == {"status": "items_no_keychain_keys"}
        catalog.assert_not_awaited()
        assert not (tmp_path / "item-keys.json").exists()
        assert authorization.session is None

    asyncio.run(run())


def test_item_poll_publishes_a_location_before_the_next_search(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from pytest import raises

    async def run():
        account_state = {"login": {"data": {"dsid": "123"}}}
        (tmp_path / "account.json").write_text(json.dumps(account_state))
        monkeypatch.setattr(items, "account_generation", lambda: 1)
        monkeypatch.setattr(items, "mark_reauth", lambda *args, **kwargs: None)
        mappings = [{"identifier": "older"}, {"identifier": "recent"}]
        items.save_private(tmp_path / "item-keys.json", {"dsid": "123", "items": mappings})

        def accessory(mapping):
            identifier = mapping["identifier"]
            return SimpleNamespace(
                identifier=identifier, name=identifier, model=None, to_json=lambda: mapping,
                get_min_index=lambda timestamp: 0,
                get_max_index=lambda timestamp: 20 if identifier == "older" else 2,
            )

        async def reports(account, accessories, *, sweep):
            tag, row = accessories[1]
            yield tag, row, SimpleNamespace(latitude=10, longitude=20, horizontal_accuracy=5,
                                            timestamp=datetime.now(timezone.utc), confidence=2, status=31)
            snapshot = json.loads((tmp_path / "native-items.json").read_text())
            assert [row["position"] is not None for row in snapshot["devices"]] == [False, True]
            assert snapshot["devices"][1]["attributes"]["report_status"] == 31
            raise asyncio.CancelledError

        monkeypatch.setattr(items, "FindMyAccessory", SimpleNamespace(from_json=accessory))
        monkeypatch.setattr(items, "latest_item_reports", reports)
        account = SimpleNamespace(close=AsyncMock())
        monkeypatch.setattr(items, "ItemAccount", lambda *args: account)
        changes = []
        with raises(asyncio.CancelledError):
            await items.collect(tmp_path, None, changes.append)
        assert changes == [tmp_path / "native-items.json"] * 2
        account.close.assert_awaited_once()

    asyncio.run(run())


def test_queries_multiple_accessories_per_request_and_continues_after_timeout():
    from datetime import datetime, timedelta, timezone

    from custom_components.apple_find.backend.item_reports import KeyPairType, latest_item_reports

    async def run():
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        accessories = []
        for target in ("a", "b", "c", "d", "e"):
            def keys(index, target=target):
                return [SimpleNamespace(hashed_adv_key_b64=f"{target}:{index}", key_type=KeyPairType.PRIMARY)]

            tag = SimpleNamespace(
                get_max_index=lambda _: 2, get_min_index=lambda _: 1, keys_at=keys,
                update_alignment=lambda *args: None,
            )
            accessories.append((tag, {"target_id": target}))

        def report(target, minutes):
            return SimpleNamespace(
                hashed_adv_key_b64=f"{target}:2", timestamp=now - timedelta(minutes=minutes),
                latitude=10, longitude=20, decrypt=lambda key: None,
            )

        fetch = AsyncMock(side_effect=[TimeoutError(), [report("d", 2), report("d", 1), report("e", 3)]])
        account = SimpleNamespace(fetch_raw_reports=fetch)
        found = []
        try:
            async for _, row, location in latest_item_reports(account, accessories, sweep={}, now=now):
                found.append((row["target_id"], location.timestamp))
        except TimeoutError:
            pass
        else:
            raise AssertionError("Expected the failed batch to be reported")

        assert [len(call.args[0]) for call in fetch.await_args_list] == [3, 2]
        assert found == [("d", now - timedelta(minutes=1)), ("e", now - timedelta(minutes=3))]

    asyncio.run(run())


def _search_fixture(high, low, broadcasting, *, sweep=None, timeout_at=None):
    from datetime import datetime, timezone

    from custom_components.apple_find.backend.item_reports import KeyPairType

    now = datetime(2026, 12, 18, tzinfo=timezone.utc)
    if sweep is None:
        sweep = {}
    aligned = []
    tag = SimpleNamespace(
        get_max_index=lambda _: high, get_min_index=lambda _: low,
        keys_at=lambda index: [SimpleNamespace(hashed_adv_key_b64=f"k{index}", key_type=KeyPairType.PRIMARY)],
        update_alignment=lambda _, index: aligned.append(index),
    )
    requested = []

    async def fetch(batches):
        hashes = [key for primary, secondary in batches for key in primary + secondary]
        requested.append(len(hashes))
        if timeout_at in hashes:
            raise TimeoutError
        return [
            SimpleNamespace(hashed_adv_key_b64=key, timestamp=now, latitude=10, longitude=20, decrypt=lambda _: None)
            for key in hashes if key in broadcasting
        ]

    def scan():
        from custom_components.apple_find.backend.item_reports import latest_item_reports

        async def run():
            account = SimpleNamespace(fetch_raw_reports=fetch)
            results = latest_item_reports(account, [(tag, {"target_id": "tag"})], sweep=sweep, now=now)
            return [row["target_id"] async for _, row, _ in results]

        requested.clear()
        return asyncio.run(run())

    return scan, requested, aligned


def test_item_search_window_is_bounded_when_the_last_sighting_is_old():
    from custom_components.apple_find.backend import item_reports

    # Last seen years ago: the worst-case window reaches back to the sighting.
    scan, requested, aligned = _search_fixture(high=250_000, low=0, broadcasting={"k249000"})

    assert scan() == ["tag"]
    assert aligned == [249_000]
    assert sum(requested) <= item_reports.MAX_WINDOW_INDICES


def test_sweep_finds_an_item_whose_key_counter_paused_while_it_was_off():
    from custom_components.apple_find.backend import item_reports

    # Switched off for years, the counter resumes just above the last sighting.
    scan, requested, aligned = _search_fixture(high=250_000, low=0, broadcasting={"k3000"})

    for scans in range(1, 20):
        found = scan()
        assert sum(requested) <= item_reports.MAX_WINDOW_INDICES + item_reports.SWEEP_INDICES
        if found:
            break

    assert found == ["tag"] and aligned == [3000]
    assert scans == 3000 // item_reports.SWEEP_INDICES + 1


def test_sweep_wraps_even_when_the_recent_window_moves():
    from custom_components.apple_find.backend import item_reports

    sweep = {}
    high = item_reports.MAX_WINDOW_INDICES + item_reports.SWEEP_INDICES
    for offset, expected in enumerate([item_reports.SWEEP_INDICES, 0]):
        scan, _, _ = _search_fixture(high + offset, 0, set(), sweep=sweep)
        assert scan() == []
        assert sweep == {"tag": expected}

    scan, _, _ = _search_fixture(high + 2, 0, {"k1"}, sweep=sweep)
    assert scan() == ["tag"]
    assert sweep == {}


def test_recent_primary_match_clears_sweep_without_searching_history():
    from custom_components.apple_find.backend import item_reports

    sweep = {"tag": 672}
    scan, requested, _ = _search_fixture(5000, 0, {"k4990"}, sweep=sweep)
    assert scan() == ["tag"]
    assert sum(requested) <= item_reports.MAX_WINDOW_INDICES
    assert sweep == {}


def test_failed_sweep_retries_the_same_range():
    from pytest import raises

    for failed_key in ("k1343", "k1000", "k672"):
        sweep = {"tag": 672}
        scan, _, _ = _search_fixture(5000, 0, set(), sweep=sweep, timeout_at=failed_key)
        with raises(TimeoutError):
            scan()
        assert sweep == {"tag": 672}
        retry, _, aligned = _search_fixture(5000, 0, {"k672"}, sweep=sweep)
        assert retry() == ["tag"]
        assert aligned == [672]


def test_sweep_survives_collector_restart_and_drops_removed_items(tmp_path, monkeypatch):
    from pytest import raises

    from custom_components.apple_find.backend.item_reports import KeyPairType
    from custom_components.apple_find.backend.item_state import item_target

    target = item_target("123", "old")
    (tmp_path / "account.json").write_text(json.dumps({"login": {"data": {"dsid": "123"}}}))
    mapping = {"identifier": "old"}
    path = tmp_path / "item-keys.json"
    items.save_private(path, {"dsid": "123", "items": [mapping], "sweep": {"removed": 123}})
    tag = SimpleNamespace(
        identifier="old", name="old", model=None, to_json=lambda: mapping,
        get_min_index=lambda _: 0, get_max_index=lambda _: 5000,
        keys_at=lambda i: [SimpleNamespace(hashed_adv_key_b64=str(i), key_type=KeyPairType.PRIMARY)],
    )
    account = SimpleNamespace(close=AsyncMock(), fetch_raw_reports=AsyncMock(return_value=[]))
    monkeypatch.setattr(items, "account_generation", lambda: 1)
    monkeypatch.setattr(items, "mark_reauth", lambda *args, **kwargs: None)
    monkeypatch.setattr(items, "FindMyAccessory", SimpleNamespace(from_json=lambda _: tag))
    monkeypatch.setattr(items, "ItemAccount", lambda *args: account)
    monkeypatch.setattr(items, "asyncio", SimpleNamespace(
        sleep=AsyncMock(side_effect=asyncio.CancelledError), CancelledError=asyncio.CancelledError,
    ))
    for expected in (672, 1344):
        with raises(asyncio.CancelledError):
            asyncio.run(items.collect(tmp_path, None, lambda _: None))
        assert read_items(tmp_path)["sweep"] == {target: expected}
        assert path.stat().st_mode & 0o777 == 0o600
        assert "sweep" not in (tmp_path / "native-items.json").read_text()


def test_item_catalog_keeps_metadata_but_excludes_key_material(monkeypatch):
    from custom_components.apple_find.backend import item_attributes as attrs

    async def run():
        client = SimpleNamespace(
            zone_keys=AsyncMock(return_value="zone-keys"),
            records=AsyncMock(return_value="records"),
            store=SimpleNamespace(zone_record_defaults=AsyncMock(return_value="defaults")),
        )
        group = SimpleNamespace(
            beacon=SimpleNamespace(
                name="tag",
                values={"batteryLevel": 1, "productId": 4, "systemVersion": "2.0",
                        "stableIdentifier": "device-serial", "privateKey": b"private"},
            ),
            naming=SimpleNamespace(values={"emoji": "🎒", "roleId": 1, "sharedSecret": "secret"}),
        )
        mapping = {"identifier": "tag", "name": "Bag", "alignment_index": 0, "master_key": "secret"}
        decrypt = lambda records, keys, default_master_keys: (records, keys, default_master_keys)
        monkeypatch.setattr(attrs, "decrypt_records", decrypt)
        monkeypatch.setattr(attrs, "group_records", lambda _: [group])
        monkeypatch.setattr(attrs, "accessories_from_records", lambda _: [SimpleNamespace(
            identifier="tag", to_json=lambda: mapping,
        )])
        catalog, metadata = await attrs.read_accessory_catalog(client)
        client.store.zone_record_defaults.assert_awaited_once_with("zone-keys")
        assert attrs.item_attributes(catalog[0], metadata["tag"], {"report_confidence": 3}) == {
            "identifier": "tag", "name": "Bag", "alignment_index": 0, "battery_level": 1,
            "product_id": 4, "software_version": "2.0", "stable_identifier": "device-serial",
            "emoji": "🎒", "role_id": 1, "report_confidence": 3,
        }

    asyncio.run(run())
