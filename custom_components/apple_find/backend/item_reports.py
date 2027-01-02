"""Batch rolling Find My keys and deliver each accessory's latest report."""

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from struct import error as StructError

from cryptography.exceptions import InvalidTag

from .item_findmy import FindMyAccessory, KeyPairType
from .item_findmy.accessory import PRIMARY_INDICES_PER_SECONDARY
from .item_findmy.errors import EmptyResponseError

REPORT_WINDOW = timedelta(days=7)
ITEMS_PER_REQUEST = 3
INDICES_PER_ITEM = 140
REQUEST_TIMEOUT = 45
MAX_CONSECUTIVE_FAILURES = 2
# Items not seen for long (or never) have a worst-case window back to their last sighting,
# up to years of keys. Each scan searches the newest two weeks, then sweeps one older week
# upward from the last sighting, where a device that was switched off resumes broadcasting.
MAX_WINDOW_INDICES = 1344
SWEEP_INDICES = 672


@dataclass
class ItemSearch:
    accessory: FindMyAccessory
    target: dict
    next_index: int
    earliest_index: int
    next_sweep: int | None = None
    _span_targets: set[int] | None = field(init=False, default=None)
    _span_anchors: dict[int, bytes] | None = field(init=False, default=None)

    @property
    def is_sweep(self) -> bool:
        return self.next_sweep is not None

    def __post_init__(self):
        if self.is_sweep:
            self._span_targets = {
                max(self.earliest_index, end - INDICES_PER_ITEM + 1)
                for end in range(self.next_index - INDICES_PER_ITEM, self.earliest_index - 1, -INDICES_PER_ITEM)
            }
            self._span_anchors = {}

    def next_keys(self):
        end = self.next_index
        stop = max(self.earliest_index - 1, self.next_index - INDICES_PER_ITEM)
        start = max(0, stop + 1)
        if start > end:
            self.next_index = stop
            return ([], []), {}

        primary_hashes, secondary_hashes = self.accessory.lookup_hashes_in_range(
            start, end, is_sweep=self.is_sweep, span_targets=self._span_targets,
            span_anchors=self._span_anchors,
        )
        keys = {}
        primary, secondary = set(), set()
        for index in range(end, start - 1, -1):
            sec_index = index // PRIMARY_INDICES_PER_SECONDARY + 1
            main = primary_hashes[index]
            secondary_one = secondary_hashes[sec_index]
            secondary_two = secondary_hashes[sec_index + 1]
            # Match keys_at's per-index set, then let lower primary indices
            # overwrite ownership just as they did in the descending scan.
            keys[main] = (KeyPairType.PRIMARY, index, index)
            primary.add(main)
            if secondary_one != main:
                keys[secondary_one] = (KeyPairType.SECONDARY, sec_index, index)
                secondary.add(secondary_one)
            if secondary_two != main and secondary_two != secondary_one:
                keys[secondary_two] = (KeyPairType.SECONDARY, sec_index + 1, index)
                secondary.add(secondary_two)
        self.next_index = stop
        return (sorted(primary), sorted(secondary)), keys


async def latest_item_reports(
    account, accessories: list[tuple[FindMyAccessory, dict]], *, sweep, now=None,
):
    """Interleave FindMyAccessory ranges so an old item cannot hold up other targets."""
    now = now or datetime.now(timezone.utc)
    earliest = now - REPORT_WINDOW
    recent, sweeps = [], []
    for accessory, target in accessories:
        high = accessory.get_max_index(now)
        low = max(0, accessory.get_min_index(earliest))
        top = max(low, high - MAX_WINDOW_INDICES + 1)
        if high >= top:
            accessory.prepare_recent_window(high)
            recent.append(ItemSearch(accessory, target, high, top))
        if low < top:
            begin = sweep.get(target["target_id"], low)
            if type(begin) is not int or not low <= begin < top:
                begin = low
            end = min(begin + SWEEP_INDICES, top)
            # Wrap now, before the recent window moves forward on the next poll.
            sweeps.append(ItemSearch(accessory, target, end - 1, begin, low if end == top else end))
        else:
            sweep.pop(target["target_id"], None)

    found = set()
    async for accessory, target, report in _search(account, recent, earliest, now, sweep):
        found.add(target["target_id"])
        yield accessory, target, report
    pending = [search for search in sweeps if search.target["target_id"] not in found]
    async for result in _search(account, pending, earliest, now, sweep):
        yield result


def _match_reports(reports, owners, earliest, now):
    found = {}
    resolved_keys = {}
    latest = now + timedelta(minutes=1)
    for report in reports:
        for search, key_type, key_index, index in owners.get(report.hashed_adv_key_b64, ()):
            owner = (id(search.accessory), key_type, key_index)
            key = resolved_keys.get(owner)
            if key is None:
                key = search.accessory.keypair_for(
                    key_type, key_index, is_sweep=search.is_sweep, span_anchors=search._span_anchors,
                )
                resolved_keys[owner] = key
            try:
                report.decrypt(key)
                if not (earliest <= report.timestamp <= latest):
                    continue
                if not -90 <= report.latitude <= 90 or not -180 <= report.longitude <= 180:
                    continue
            except (InvalidTag, ValueError, OverflowError, StructError):
                continue
            target = search.target["target_id"]
            best = found.get(target)
            if best is None or report.timestamp > best[0].timestamp:
                found[target] = (report, index, key_type)
    return found


async def _search(account, searches, earliest, now, sweep):
    pending = deque(searches)
    failure = None
    consecutive_failures = 0
    while pending:
        batch = [pending.popleft() for _ in range(min(ITEMS_PER_REQUEST, len(pending)))]
        requested = []
        owners = defaultdict(list)
        for search in batch:
            request, keys = search.next_keys()
            if request[0] or request[1]:
                requested.append(request)
            for hashed, key in keys.items():
                owners[hashed].append((search, *key))
        del keys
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

        found = _match_reports(reports, owners, earliest, now)
        del reports, owners
        for search in batch:
            target_id = search.target["target_id"]
            best = found.get(target_id)
            if best:
                report, index, key_type = best
                # A secondary key's range can start before this batch.
                # A primary match gives an exact index for safely re-aligning.
                if key_type == KeyPairType.PRIMARY:
                    search.accessory.update_alignment(report.timestamp, index)
                    sweep.pop(target_id, None)
                yield search.accessory, search.target, report
                del report
            elif search.next_index >= search.earliest_index:
                pending.append(search)
            elif search.next_sweep is not None:
                # Only the last successful page commits this target's progress.
                sweep[target_id] = search.next_sweep
        del found, best
    if failure is not None:
        raise failure
