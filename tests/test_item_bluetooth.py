"""Offline checks for account-scoped Find My Bluetooth recognition."""

from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

from custom_components.apple_find.backend.item_bluetooth import DULT_SERVICE, build_candidates, match_item
from custom_components.apple_find.backend.item_findmy import FindMyAccessory, KeyPairType
from custom_components.apple_find.backend.item_state import item_target


def test_rolling_bluetooth_keys_are_scoped_and_read_only(tmp_path):
    now = datetime.now(timezone.utc)
    item = FindMyAccessory(
        master_key=b"x" * 28, skn=b"n" * 32, sks=b"s" * 32,
        paired_at=now - timedelta(days=64), identifier="bag",
        alignment_index=6000, alignment_date=now - timedelta(hours=16),
    )
    target = item_target("123", "bag")
    catalog = tmp_path / "item-keys.json"
    raw = json.dumps({"dsid": "123", "items": [{"identifier": "broken"}, item.to_json()]})
    catalog.write_text(raw)
    assert not build_candidates(tmp_path, {target}, now)
    (tmp_path / "account.json").write_text(json.dumps({"login": {"data": {"dsid": "123"}}}))
    assert not build_candidates(tmp_path, {item_target("456", "bag")}, now)
    candidates = build_candidates(tmp_path, {target, item_target("123", "broken")}, now)
    assert 0 < len(candidates) < 205
    later = build_candidates(tmp_path, {target}, now + timedelta(days=4))
    for index in (6000, 6066, 6067):
        for key in item.keys_at(index):
            info = SimpleNamespace(address=key.mac_address.lower(), manufacturer_data={76: key.of_data()},
                                   service_data={})
            assert match_item(candidates, info) == target
            info.manufacturer_data = {76: bytes([18, 2, 32, key.adv_key_bytes[0] >> 6])}
            assert match_item(candidates, info) == target
            if key.key_type == KeyPairType.PRIMARY:
                assert key.mac_address.upper() not in later
    assert catalog.read_text() == raw
    (tmp_path / "account.json").write_text(json.dumps({"login": {"data": {"dsid": "456"}}}))
    assert not build_candidates(tmp_path, {target}, now)


def test_packet_must_match_the_available_public_key_bits():
    address = "C0:11:22:33:44:55"
    key = bytes.fromhex("801122334455") + bytes(range(22))
    candidates = {address: ("owned", key)}

    def match(data=b"", service=b"", mac=address):
        info = SimpleNamespace(address=mac, manufacturer_data={76: data}, service_data={DULT_SERVICE: service})
        return match_item(candidates, info)

    near = bytes([18, 2, 32, 2])
    separated = bytes([18, 25, 32]) + key[6:] + bytes([2, 0])
    assert match(near) == match(separated) == "owned"
    for invalid in (near[:-1], near + b'0', near[:3] + b'\x03', separated[:-1],
                    separated[:3] + b'\x99' + separated[4:], separated[:-2] + b'\x00\x00',
                    bytes([16, 2, 32, 2]), b"", b"\x12"):
        assert match(invalid) is None
    assert match(near, mac="C1:11:22:33:44:55") is None
    assert match(service=b"\x01\x01\x10\x03") == "owned"
    assert match(service=b"\x02\x01\x10\x03") is None
    assert match(service=b"\x01") is None
    info = SimpleNamespace(address=address, manufacturer_data={76: near}, service_data={},
                           raw=b"\x07\xff\x4c\x00" + near)
    assert match_item(candidates, info) == "owned"
    info.raw = b"\x04\x09Tag"  # name-only packet, previously merged data
    assert match_item(candidates, info) is None
    candidates[address] = None  # ambiguous shortened address
    assert match(near) is None
