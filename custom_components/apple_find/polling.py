"""Per-target deadlines and approach detection, owned by the native event loop."""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from time import monotonic

from .protocol import Position

DEFAULT_INTERVAL = 600
MIN_INTERVAL = 20
MAX_INTERVAL = 86400
PUSH_INTERVAL = 240
BATCH_WINDOW = 3
APPROACH_METERS = 1000
CONF_INTERVALS = "poll_intervals"
CONF_WORK_ZONES = "work_zones"


def poll_interval(value):
    try:
        return max(MIN_INTERVAL, min(MAX_INTERVAL, int(value)))
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_INTERVAL


def configured_interval(entry, target):
    default = entry.data.get("poll_seconds", DEFAULT_INTERVAL) if target == entry.data.get("target_id") else DEFAULT_INTERVAL
    return poll_interval(entry.options.get(CONF_INTERVALS, {}).get(target, default))


def boundary_distance(position, zone):
    latitude, longitude, radius = zone
    lat, lon = map(math.radians, (position.latitude, position.longitude))
    zlat, zlon = map(math.radians, (latitude, longitude))
    half_chord = math.sin((lat - zlat) / 2) ** 2 + math.cos(lat) * math.cos(zlat) * math.sin((lon - zlon) / 2) ** 2
    return max(0, 12742000 * math.asin(math.sqrt(min(1, half_chord))) - radius)


@dataclass
class Target:
    last_poll: float | None = None
    last_passive_read: float | None = None
    # Monotonic time of the latest fix or active request. Passive reads never reset it.
    locate_base: float | None = None
    locate_not_before: float | None = None
    position: Position | None = None
    push_supported: bool = True
    approaching: set[tuple[float, float, float]] = field(default_factory=set)
    hint_due: float | None = None
    retry_at: float = 0


class PollSchedule:
    def __init__(self):
        self.targets = {}
        self.configured = {}
        self.zones = ()
        self.connected = False
        self.retry_at = 0.0
        self.wake = asyncio.Event()

    def sync(self, targets):
        self.targets = {key: self.targets.get(key) or Target() for key in targets}
        self.wake.set()

    def configure(self, intervals, zones):
        self.configured = intervals
        if self.zones != zones:
            self.zones = zones
            for target in self.targets.values():
                target.approaching.clear()
        self.wake.set()

    def observe(self, key, position):
        target = self.targets.get(key)
        if target is None or target.position and position.timestamp <= target.position.timestamp:
            return
        before = target.position
        target.position = position
        for zone in self.zones:
            distance = boundary_distance(position, zone)
            if distance == 0 or distance > APPROACH_METERS:
                target.approaching.discard(zone)
            elif before is not None:
                delta = boundary_distance(before, zone) - distance
                tolerance = max(20, before.accuracy, position.accuracy)
                if delta > tolerance:
                    target.approaching.add(zone)
                elif delta < -tolerance:
                    target.approaching.discard(zone)
        if any(boundary_distance(position, zone) == 0 for zone in self.zones):
            target.approaching.clear()
        self.wake.set()

    def interval(self, key):
        if self.connected and self.targets[key].push_supported:
            return PUSH_INTERVAL
        configured = poll_interval(self.configured.get(key, DEFAULT_INTERVAL))
        target = self.targets[key]
        if target.approaching and (datetime.now(timezone.utc) - target.position.timestamp).total_seconds() <= DEFAULT_INTERVAL:
            return min(60, configured)
        return configured

    def locate_deadline(self, key):
        state = self.targets[key]
        if state.locate_base is None:
            return None
        due = state.locate_base + poll_interval(self.configured.get(key, DEFAULT_INTERVAL))
        return max(due, state.locate_not_before) if state.locate_not_before is not None else due

    def defer_family_locates(self, keys, until):
        """Give one family request time to return other fixes, at most once per deadline."""
        for key in keys:
            if key not in self.targets or (due := self.locate_deadline(key)) is None or due >= until:
                continue
            state = self.targets[key]
            if state.locate_not_before is None or state.locate_not_before < due:
                state.locate_not_before = until
        self.wake.set()

    def hint(self, keys, delay=0):
        due = monotonic() + delay
        for key in keys:
            if (target := self.targets.get(key)) is not None and (target.hint_due is None or due < target.hint_due):
                target.hint_due = due
        self.wake.set()

    def deadlines(self, now):
        times = {}
        for key, target in self.targets.items():
            due = now if target.last_poll is None else target.last_poll + self.interval(key)
            if (locate := self.locate_deadline(key)) is not None:
                due = min(due, locate)
            if target.hint_due is not None:
                due = min(due, target.hint_due)
            times[key] = max(due, self.retry_at, target.retry_at)
        if not times:
            return set(), None
        first = min(times.values())
        group = {key for key, due in times.items() if due <= first + BATCH_WINDOW}
        return group, max(times[key] for key in group) - now

    def started(self, keys):
        now = monotonic()
        for key in keys:
            if (target := self.targets.get(key)) is not None:
                target.last_poll = now
                target.hint_due = None

    async def next_batch(self):
        while True:
            self.wake.clear()
            group, delay = self.deadlines(monotonic())
            if delay is not None and delay <= 0:
                self.started(group)
                return group
            try:
                await asyncio.wait_for(self.wake.wait(), delay)
            except TimeoutError:
                pass
