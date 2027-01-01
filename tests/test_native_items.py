import asyncio
import json
from datetime import datetime, timedelta, timezone
from sys import getsizeof
from types import SimpleNamespace
from unittest.mock import AsyncMock
from weakref import ref

import pytest

from custom_components.apple_find.backend import item_reports
from custom_components.apple_find.backend import native_items as items
from custom_components.apple_find.backend.item_findmy import FindMyAccessory, KeyPairType
from custom_components.apple_find.backend.item_state import read_items


class _SearchTag:
    def __init__(self, high, low, prefix="k", identifier="tag"):
        self.high, self.low = high, low
        self.prefix = prefix
        self.identifier = self.name = identifier
        self.model = None
        self.prepared = []
        self.aligned = []

    def get_max_index(self, _):
        return self.high

    def get_min_index(self, _):
        return self.low

    def update_alignment(self, _, index):
        self.aligned.append(index)

    def prepare_recent_window(self, high):
        self.prepared.append(high)

    def lookup_hashes_in_range(self, start, end, *, is_sweep=False, span_targets=None, span_anchors=None):
        return (
            {index: f"{self.prefix}{index}" for index in range(start, end + 1)},
            {index: f"{self.prefix}secondary:{index}" for index in range(start // 96 + 1, end // 96 + 3)},
        )

    def keypair_for(self, key_type, key_index, *, is_sweep=False, span_anchors=None):
        return SimpleNamespace(key_type=key_type)


def _expected_request(start, end, prefix):
    """Replay the old per-primary-index rule to check the complete request."""
    primary, secondary = set(), set()
    for index in range(end, start - 1, -1):
        primary.add(f"{prefix}{index}")
        for offset in (1, 2):
            secondary.add(f"{prefix}secondary:{index // 96 + offset}")
    return sorted(primary), sorted(secondary)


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
        accessories = [
            (_SearchTag(2, 1, prefix=f"{target}:"), {"target_id": target})
            for target in ("a", "b", "c", "d", "e")
        ]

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
        assert [call.args[0] for call in fetch.await_args_list] == [
            [_expected_request(1, 2, f"{target}:") for target in targets]
            for targets in ("abc", "de")
        ]
        assert all(tag.prepared == [2] for tag, _ in accessories)
        assert found == [("d", now - timedelta(minutes=1)), ("e", now - timedelta(minutes=3))]

    asyncio.run(run())


def _search_fixture(high, low, broadcasting, *, sweep=None, timeout_at=None):
    from datetime import datetime, timezone

    from custom_components.apple_find.backend.item_reports import KeyPairType

    now = datetime(2026, 12, 18, tzinfo=timezone.utc)
    if sweep is None:
        sweep = {}
    tag = _SearchTag(high, low)
    requested = []
    requests = []

    async def fetch(batches):
        assert len(batches) == 1
        primary, secondary = batches[0]
        requests.append(batches[0])
        requested.append(len(primary))
        hashes = primary + secondary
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
        requests.clear()
        tag.prepared.clear()
        top = max(low, high - 1344 + 1)
        begin = sweep.get("tag", low)
        if type(begin) is not int or not low <= begin < top:
            begin = low
        sweep_end = min(begin + 672, top) - 1
        expected = []
        for lower, upper in ((top, high), (begin, sweep_end)):
            for page_end in range(upper, lower - 1, -140):
                expected.append(_expected_request(max(lower, page_end - 139), page_end, "k"))
                if broadcasting.intersection(expected[-1][0]) or timeout_at in expected[-1][0]:
                    break
            else:
                continue
            break
        try:
            return asyncio.run(run())
        finally:
            assert requests == expected
            assert sum(len(a) + len(b) for a, b in requests) == sum(len(a) + len(b) for a, b in expected)
            assert tag.prepared == [high]

    return scan, requested, tag.aligned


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
    tag = _SearchTag(5000, 0, prefix="", identifier="old")
    tag.to_json = lambda: mapping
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
    assert tag.prepared == [5000, 5000]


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


_NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def _synthetic_accessory(identifier="synthetic", *, same_seeds=False, variant=1):
    return FindMyAccessory(
        identifier=identifier, paired_at=_NOW, master_key=bytes([variant]) * 28,
        skn=b"n" * 32, sks=(b"n" if same_seeds else b"s") * 32,
    )


@pytest.mark.parametrize(("generator", "capacity"), [("_primary_gen", 1536), ("_secondary_gen", 64)])
def test_full_hash_cache_stays_bounded_under_lru_churn(generator, capacity):
    gen = getattr(_synthetic_accessory(), generator)
    expected = {}
    for index in range(capacity):
        hashed = f"synthetic-{index}"
        gen._store_hash(index, hashed)
        expected[index] = hashed
    full_bytes = getsizeof(gen._hash_cache)

    for index in range(capacity, 3 * capacity):
        # Refresh the oldest entry so the next eviction must skip it.
        old = next(iter(expected))
        existing = expected.pop(old)
        assert gen._cached_hash(old, is_sweep=False) == existing
        expected[old] = existing
        victim = next(iter(expected))
        del expected[victim]
        hashed = f"synthetic-{index}"
        gen._store_hash(index, hashed)
        expected[index] = hashed
        assert len(gen._hash_cache) == capacity
        assert gen._cached_hash(victim, is_sweep=False) is None
        assert getsizeof(gen._hash_cache) <= full_bytes

    assert list(gen._hash_cache.items()) == list(expected.items())


def _legacy_page(tag, start, end):
    primary, secondary, owners = set(), set(), {}
    for index in range(end, start - 1, -1):
        for key in tag.keys_at(index):
            hashed = key.hashed_adv_key_b64
            (primary if key.key_type == KeyPairType.PRIMARY else secondary).add(hashed)
            owners[hashed] = (key, index)
    return (sorted(primary), sorted(secondary)), owners


def _assert_page_matches_legacy(search, control):
    end = search.next_index
    start = max(search.earliest_index, end - 139)
    expected_request, expected = _legacy_page(control, start, end)
    request, owners = search.next_keys()
    assert request == expected_request
    assert owners.keys() == expected.keys()
    for hashed, (key_type, key_index, index) in owners.items():
        expected_key, expected_index = expected[hashed]
        assert (key_type, index) == (expected_key.key_type, expected_index)
        actual = search.accessory.keypair_for(
            key_type, key_index, is_sweep=search.is_sweep, span_anchors=search._span_anchors,
        )
        assert actual.adv_key_bytes == expected_key.adv_key_bytes
    return owners


@pytest.mark.parametrize("high", [1, 95, 96, 139, 140, 235])
def test_page_matches_legacy_requests_and_ownership_with_identical_seeds(high):
    tag, control = (_synthetic_accessory(same_seeds=True) for _ in range(2))
    tag.prepare_recent_window(high)
    search = item_reports.ItemSearch(tag, {"target_id": "tag"}, high, 0)
    while search.next_index >= 0:
        owners = _assert_page_matches_legacy(search, control)
        if high == 1:
            hashed = control._primary_key_at(1).hashed_adv_key_b64
            assert owners[hashed] == (KeyPairType.SECONDARY, 1, 0)


def _fine_caches(tag):
    return [dict(gen._sk_caches[0]) for gen in (tag._primary_gen, tag._secondary_gen)]


def test_sweep_recovers_matches_without_polluting_recent_or_sharing_anchors():
    for variant in (1, 2):
        tag, control = (_synthetic_accessory(variant=variant) for _ in range(2))
        tag.prepare_recent_window(6000)
        tag.lookup_hashes_in_range(5861, 6000)
        before = _fine_caches(tag)
        recent_hashes = tag._primary_gen._hash_cache.copy()
        search = item_reports.ItemSearch(tag, {"target_id": "tag"}, 1171, 500, next_sweep=0)
        while search.next_index >= 500:
            _assert_page_matches_legacy(search, control)
        assert len(search._span_targets) == 4
        assert len(search._span_anchors) <= 4
        assert _fine_caches(tag) == before
        assert tag._primary_gen._hash_cache == recent_hashes

        # Primary anchor 1 must not be visible to the secondary generator.
        search = item_reports.ItemSearch(tag, {"target_id": "tag"}, 672, 1, next_sweep=0)
        while search.next_index >= 1:
            _assert_page_matches_legacy(search, control)
        assert 1 in search._span_anchors
        assert _fine_caches(tag) == before


def test_recent_window_downshift_and_lower_match_keep_new_fine_caches():
    tag, control = (_synthetic_accessory() for _ in range(2))
    tag.prepare_recent_window(6000)
    tag.lookup_hashes_in_range(5861, 6000)
    coarse = dict(tag._primary_gen._sk_caches[1])
    tag.prepare_recent_window(2200)
    assert tag._primary_gen._sk_caches[1] == coarse
    assert all(index <= 2200 for index in tag._primary_gen._hash_cache)

    search = item_reports.ItemSearch(tag, {"target_id": "tag"}, 2200, 500)
    _assert_page_matches_legacy(search, control)
    fine = dict(tag._primary_gen._sk_caches[0])
    assert any(ind > 2100 for ind in fine)
    tag.keypair_for(KeyPairType.PRIMARY, 2100)
    while search.next_index >= 500:
        _assert_page_matches_legacy(search, control)
    assert tag._primary_gen._recent_window_end == 2200
    assert all(tag._primary_gen._sk_caches[0][ind] == sk for ind, sk in fine.items())
    tag.prepare_recent_window(2155)
    assert tag._primary_gen._sk_caches[0] == {
        ind: sk for ind, sk in tag._primary_gen._sk_caches[0].items() if ind <= 2155
    }
    assert all(index <= 2155 for index in tag._primary_gen._hash_cache)


def test_direct_bluetooth_ranges_and_coarse_cache_dilution(monkeypatch):
    tag, control = (_synthetic_accessory() for _ in range(2))
    for index in (6000, 6066, 6067):
        assert tag.keys_at(index) == control.keys_at(index)
    assert set(tag.keys_between(5856, 6048)) == set(control.keys_between(5856, 6048))
    for gen in (tag._primary_gen, tag._secondary_gen):
        assert gen._recent_window_end is None

    from custom_components.apple_find.backend.item_findmy.accessory import _CacheTier

    gen = tag._primary_gen
    monkeypatch.setattr(gen, "_tier1", _CacheTier(interval=672, max_size=10))
    gen._get_sk(30_000)
    assert gen._tier1_interval > gen._tier1.interval
    assert len(gen._sk_caches[1]) <= gen._tier1.max_size
    for index in (500, 2200, 29_670):
        anchor, _ = gen._find_best_cached_sk(index)
        assert 0 <= index - anchor < gen._tier1_interval
        assert tag.keys_at(index) == control.keys_at(index)


def test_same_hash_reports_resolve_once_per_owner_and_keep_first_valid_tie(monkeypatch):
    from cryptography.exceptions import InvalidTag

    tag_a, tag_b = (_synthetic_accessory(identifier) for identifier in ("one", "two"))
    hashed = tag_a._primary_key_at(0).hashed_adv_key_b64
    decrypts, resolutions = [], []

    for tag in (tag_a, tag_b):
        keypair_for = tag.keypair_for

        def counted(*args, keypair_for=keypair_for, identifier=tag.identifier, **kwargs):
            resolutions.append(identifier)
            return keypair_for(*args, **kwargs)

        monkeypatch.setattr(tag, "keypair_for", counted)

    def report(timestamp, latitude, *, invalid=False):
        def decrypt(key):
            assert key.hashed_adv_key_b64 == hashed
            decrypts.append(key)
            if invalid:
                raise InvalidTag
        return SimpleNamespace(
            hashed_adv_key_b64=hashed, timestamp=timestamp, latitude=latitude, longitude=12, decrypt=decrypt,
        )

    replies = [
        report(_NOW, 1, invalid=True),
        report(_NOW + timedelta(minutes=2), 2),
        report(_NOW, 91),
        report(_NOW - timedelta(seconds=1), 3),
        report(_NOW, 4),
        report(_NOW, 5),
    ]

    async def run():
        fetch = AsyncMock(return_value=replies)
        matches = [
            (row["target_id"], location.latitude)
            async for _, row, location in item_reports.latest_item_reports(
                SimpleNamespace(fetch_raw_reports=fetch),
                [(tag, {"target_id": tag.identifier}) for tag in (tag_a, tag_b)],
                sweep={}, now=_NOW,
            )
        ]
        assert matches == [("one", 4), ("two", 4)]
        fetch.assert_awaited_once()

    asyncio.run(run())
    assert resolutions == ["one", "two"]
    assert len(decrypts) == len(replies) * 2
    assert all(key is decrypts[0] for key in decrypts[::2])
    assert all(key is decrypts[1] for key in decrypts[1::2])


@pytest.mark.parametrize("change", [
    "stable", "account", "generation", "unknown", "delete", "repair", "external_alignment",
])
def test_collector_cache_is_scoped_and_releases_invalidated_slots(tmp_path, monkeypatch, change):
    mappings = [_synthetic_accessory(identifier).to_json() for identifier in ("one", "two")]
    account_path = tmp_path / "account.json"
    keys_path = tmp_path / "item-keys.json"
    generation = 1
    dsid = "first"
    references = []
    accounts = []

    def write_files():
        items.save_private(account_path, {"login": {"data": {"dsid": dsid}}})
        items.save_private(keys_path, {"dsid": dsid, "items": mappings})

    async def reports(account, accessories, *, sweep):
        references.append([ref(tag) for tag, _ in accessories])
        assert all(tag.identifier == mapping["identifier"] for (tag, _), mapping in zip(
            accessories, mappings, strict=True,
        ))
        if len(references) == 2:
            assert (references[0][0]() is accessories[0][0]) == (
                change in {"stable", "delete", "repair", "external_alignment"}
            )
            if change == "stable":
                assert references[0][1]() is accessories[1][0]
            elif change != "delete":
                assert references[0][1]() is not accessories[1][0]
        return
        yield

    async def sleep(delay):
        nonlocal generation, dsid
        assert delay == 300
        if len(references) == 2:
            if change != "stable":
                assert references[0][1]() is None
            raise asyncio.CancelledError
        if change == "account":
            dsid = "second"
        elif change == "generation":
            generation += 1
        elif change == "unknown":
            generation = None
        elif change == "delete":
            mappings.pop()
        elif change == "repair":
            mappings[1] = _synthetic_accessory("two", variant=2).to_json()
            mappings[1]["paired_at"] = (_NOW + timedelta(days=1)).isoformat()
        elif change == "external_alignment":
            mappings[1] = {**mappings[1], "alignment_index": 10}
        write_files()

    def make_account(_, account_data):
        account = SimpleNamespace(dsid=account_data["login"]["data"]["dsid"], close=AsyncMock())
        accounts.append(account)
        return account

    write_files()
    monkeypatch.setattr(items, "account_generation", lambda: generation)
    monkeypatch.setattr(items, "ItemAccount", make_account)
    monkeypatch.setattr(items, "mark_reauth", lambda *args, **kwargs: None)
    monkeypatch.setattr(items, "latest_item_reports", reports)
    monkeypatch.setattr(items, "asyncio", SimpleNamespace(sleep=sleep))

    async def run():
        with pytest.raises(asyncio.CancelledError):
            await items.collect(tmp_path, None, lambda _: None)

    asyncio.run(run())
    assert len(references) == len(accounts) == 2
    assert all(reference() is None for row in references for reference in row)
    for account in accounts:
        account.close.assert_awaited_once()
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in (
        keys_path, tmp_path / "native-items.json",
    ))


@pytest.mark.parametrize("outcome", ["saved", "conflict", "expired", "write_error"])
def test_alignment_is_reusable_only_after_valid_publication_and_write(tmp_path, monkeypatch, caplog, outcome):
    tag = _synthetic_accessory()
    stored = {"dsid": "same", "items": [tag.to_json()]}
    path = tmp_path / "item-keys.json"
    items.save_private(tmp_path / "account.json", {"login": {"data": {"dsid": "same"}}})
    items.save_private(path, stored)
    save = items.save_private
    account = SimpleNamespace(close=AsyncMock())
    generation = 1
    resolutions = []

    def write(path, data):
        if path.name == "item-keys.json" and outcome == "write_error":
            raise OSError("synthetic write failure")
        save(path, data)

    async def reports(_, accessories, *, sweep):
        nonlocal generation
        tag, row = accessories[0]
        resolutions.append(ref(tag))
        tag.update_alignment(_NOW + timedelta(minutes=15), 1)
        yield tag, row, SimpleNamespace(
            timestamp=_NOW + timedelta(minutes=15), latitude=10, longitude=20,
            horizontal_accuracy=5, status=1, confidence=2,
        )
        if outcome == "conflict":
            save(path, {**stored, "items": [{**stored["items"][0], "name": "Edited elsewhere"}]})
        elif outcome == "expired":
            generation += 1

    monkeypatch.setattr(items, "account_generation", lambda: generation)
    monkeypatch.setattr(items, "ItemAccount", lambda *_: account)
    monkeypatch.setattr(items, "mark_reauth", lambda *args, **kwargs: None)
    monkeypatch.setattr(items, "latest_item_reports", reports)
    monkeypatch.setattr(items, "save_private", write)
    caplog.set_level("DEBUG")

    async def run():
        if outcome == "write_error":
            with pytest.raises(OSError, match="synthetic write failure"):
                await items._poll_once(tmp_path, None, lambda _: None, None, [], None)
            assert read_items(tmp_path) == stored
            return
        action, slots, scope = await items._poll_once(tmp_path, None, lambda _: None, None, [], None)
        assert action is items._PollAction.SLEEP
        if outcome == "saved":
            assert slots[0][0] == read_items(tmp_path)["items"][0]
            assert slots[0][0]["alignment_index"] == 1
            await items._poll_once(tmp_path, None, lambda _: None, None, slots, scope)
            assert resolutions[0]() is resolutions[1]() is slots[0][1]
        else:
            assert slots == [] and scope is None
            if outcome == "conflict":
                assert read_items(tmp_path)["items"][0]["name"] == "Edited elsewhere"
            assert read_items(tmp_path)["items"][0]["alignment_index"] == 0

    asyncio.run(run())
    assert account.close.await_count == (2 if outcome == "saved" else 1)
    assert path.stat().st_mode & 0o777 == 0o600
    snapshot = (tmp_path / "native-items.json").read_text()
    assert "master_key" not in snapshot
    for field in ("master_key", "skn", "sks"):
        assert stored["items"][0][field] not in snapshot
        assert stored["items"][0][field] not in caplog.text


def test_account_catalog_mismatch_retries_without_queries_or_publication(tmp_path, monkeypatch):
    stored = {"dsid": "old", "items": [_synthetic_accessory().to_json()]}
    items.save_private(tmp_path / "account.json", {"login": {"data": {"dsid": "new"}}})
    monkeypatch.setattr(items, "account_generation", lambda: 1)
    monkeypatch.setattr(items, "read_items", lambda _: stored)
    account = AsyncMock()
    monkeypatch.setattr(items, "ItemAccount", account)
    changed = AsyncMock()

    action, slots, scope = asyncio.run(items._poll_once(tmp_path, None, changed, None, [], None))
    assert action is items._PollAction.IMMEDIATE_RETRY
    assert slots == [] and scope is None
    account.assert_not_called()
    changed.assert_not_called()
    assert not (tmp_path / "native-items.json").exists()


def test_duplicate_slots_are_distinct_and_items_over_cap_are_still_queried(tmp_path, monkeypatch):
    mapping = _synthetic_accessory().to_json()
    items.save_private(tmp_path / "account.json", {"login": {"data": {"dsid": "same"}}})
    items.save_private(tmp_path / "item-keys.json", {"dsid": "same", "items": [mapping] * 65})
    monkeypatch.setattr(items, "account_generation", lambda: 1)
    monkeypatch.setattr(items, "ItemAccount", lambda *_: SimpleNamespace(close=AsyncMock()))
    monkeypatch.setattr(items, "mark_reauth", lambda *args, **kwargs: None)
    rounds = []

    async def reports(_, accessories, *, sweep):
        assert len(accessories) == len({id(tag) for tag, _ in accessories}) == 65
        rounds.append([ref(tag) for tag, _ in accessories])
        return
        yield

    monkeypatch.setattr(items, "latest_item_reports", reports)

    async def run():
        _, slots, scope = await items._poll_once(tmp_path, None, lambda _: None, None, [], None)
        assert len(slots) == 64
        assert rounds[0][-1]() is None
        await items._poll_once(tmp_path, None, lambda _: None, None, slots, scope)
        assert all(old() is new() is slot[1] for old, new, slot in zip(
            rounds[0][:64], rounds[1][:64], slots, strict=True,
        ))
        assert rounds[1][-1]() is None

    asyncio.run(run())
    assert len(json.loads((tmp_path / "native-items.json").read_text())["devices"]) == 65
