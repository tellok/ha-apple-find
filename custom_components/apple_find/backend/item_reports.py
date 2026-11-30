"""Batch rolling Find My keys and deliver each accessory's latest report."""

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from struct import error as StructError

from cryptography.exceptions import InvalidTag

from .item_findmy import FindMyAccessory, KeyPairType
from .item_findmy.errors import EmptyResponseError

REPORT_WINDOW = timedelta(days=7)
ITEMS_PER_REQUEST = 3
INDICES_PER_ITEM = 140
REQUEST_TIMEOUT = 45
MAX_CONSECUTIVE_FAILURES = 2


@dataclass
class ItemSearch:
    accessory: FindMyAccessory
    target: dict
    next_index: int
    earliest_index: int

    def next_keys(self):
        keys = {}
        primary, secondary = set(), set()
        stop = max(self.earliest_index - 1, self.next_index - INDICES_PER_ITEM)
        for index in range(self.next_index, stop, -1):
            for key in self.accessory.keys_at(index):
                hashed = key.hashed_adv_key_b64
                keys[hashed] = (key, index)
                (secondary if key.key_type == KeyPairType.SECONDARY else primary).add(hashed)
        self.next_index = stop
        return (sorted(primary), sorted(secondary)), keys


async def latest_item_reports(account, accessories, *, now=None):
    """Interleave key ranges so an old accessory cannot hold up the other targets."""
    now = now or datetime.now(timezone.utc)
    earliest = now - REPORT_WINDOW
    pending = deque()
    for accessory, target in accessories:
        high = accessory.get_max_index(now)
        low = max(0, accessory.get_min_index(earliest))
        if high >= low:
            pending.append(ItemSearch(accessory, target, high, low))

    failure = None
    consecutive_failures = 0
    while pending:
        batch = [pending.popleft() for _ in range(min(ITEMS_PER_REQUEST, len(pending)))]
        requested = []
        owners = defaultdict(list)
        found = {}
        for search in batch:
            request, keys = search.next_keys()
            if request[0] or request[1]:
                requested.append(request)
            for hashed, (key, index) in keys.items():
                owners[hashed].append((search, key, index))
        if not requested:
            continue
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                reports = await account.fetch_raw_reports(requested)
        except (EmptyResponseError, TimeoutError) as error:
            failure = error
            consecutive_failures += 1
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                break
            continue
        consecutive_failures = 0

        for report in reports:
            for search, key, index in owners.get(report.hashed_adv_key_b64, ()):
                try:
                    report.decrypt(key)
                    if not (earliest <= report.timestamp <= now + timedelta(minutes=1)):
                        continue
                    if not -90 <= report.latitude <= 90 or not -180 <= report.longitude <= 180:
                        continue
                except (InvalidTag, ValueError, OverflowError, StructError):
                    continue
                target = search.target["target_id"]
                best = found.get(target)
                if best is None or report.timestamp > best[0].timestamp:
                    found[target] = (report, index, key.key_type)
        for search in batch:
            best = found.get(search.target["target_id"])
            if best:
                report, index, key_type = best
                # A secondary key's range can start before this batch.
                # A primary match gives an exact index for safely re-aligning.
                if key_type == KeyPairType.PRIMARY:
                    search.accessory.update_alignment(report.timestamp, index)
                yield search.accessory, search.target, report
            elif search.next_index >= search.earliest_index:
                pending.append(search)
    if failure is not None:
        raise failure
