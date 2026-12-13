"""Match passive Bluetooth advertisements to account-owned Find My accessories."""

import logging

from .item_state import item_target, read_items

LOGGER = logging.getLogger(__name__)
DULT_SERVICE = "0000fcb2-0000-1000-8000-00805f9b34fb"
# At most one rollover every 15 minutes. Cover clock drift and slower rollovers
# without enumerating the entire pairing history of a long-offline accessory.
LOOK_BEHIND = 144
LOOK_AHEAD = 48


def build_candidates(state, targets, now):
    """Run in an executor. Only public material leaves this function."""
    from .item_findmy import FindMyAccessory

    stored = read_items(state)
    candidates = {}
    if not stored:
        return candidates
    for mapping in stored["items"]:
        try:
            target = item_target(stored["dsid"], mapping["identifier"])
            if target not in targets:
                continue
            accessory = FindMyAccessory.from_json(mapping)
            latest = accessory.get_max_index(now)
            for _, key in accessory.keys_between(max(0, latest - LOOK_BEHIND), latest + LOOK_AHEAD):
                address = key.mac_address.upper()
                candidate = (target, key.adv_key_bytes)
                # A shortened address must never decide between two items.
                if candidates.setdefault(address, candidate) != candidate:
                    candidates[address] = None
        except (AssertionError, KeyError, TypeError, ValueError, OverflowError) as error:
            LOGGER.debug("Skipping unusable Apple Find Bluetooth keys (%s)", type(error).__name__)
    return candidates


def match_item(candidates, info):
    """Check both the rotating address and all key bits available in the packet."""
    candidate = candidates.get(info.address.upper())
    if not candidate:
        return None
    target, key = candidate
    data = info.manufacturer_data.get(0x004C, b"")
    # HA merges manufacturer/service data across packets. A scan response
    # carrying only a name must not refresh an earlier Find My sighting.
    raw = getattr(info, "raw", None)
    if raw and b"\xff\x4c\x00" + data not in raw:
        data = b""
    if data.startswith(b"\x12"):
        # Nearby carries just the two bits replaced by the static address flag.
        if len(data) == 4 and data[1] == 2 and data[3] == key[0] >> 6:
            return target
        # Separated also carries the rest of the public key, followed by a hint.
        if (len(data) == 27 and data[1] == 25 and data[3:25] == key[6:]
                and data[25] == key[0] >> 6):
            return target
        return None
    # Some accessories switch to the DULT location-enabled advertisement.
    # Only the Apple network ID and the 46 address bits are available here.
    dult = info.service_data.get(DULT_SERVICE, b"")
    if len(dult) == 4 and dult[0] == 1 and (not raw or b"\x16\xb2\xfc" + dult in raw):
        return target
    return None
