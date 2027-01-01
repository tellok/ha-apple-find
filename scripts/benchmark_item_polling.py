#!/usr/bin/env python3
"""Offline synthetic benchmark for item polling (plan v1.3.3).

Run in a network-disabled environment with the project's test dependencies.
See --help. Evidence contains aggregate counts and mismatch locations only.
"""

import argparse
import asyncio
from collections import Counter, OrderedDict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import gc
from hashlib import sha256
import importlib
import importlib.metadata
import json
import logging
import os
from pathlib import Path
import platform
import resource
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
from types import SimpleNamespace
from unittest.mock import patch
import weakref


BASELINE_SHA = "4e7cd8ce97bc81fde4a4e9542b767aafc3df0852"
T0 = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
POLL_SCENARIOS = ("s1", "s2", "s3a", "s3b")
MEMORY_SCENARIOS = ("s_mix6", "s4a_cap", "s4a_steady", "s4b", "s4c")
INVALIDATIONS = ("account", "delete", "repair", "align_ext", "reauth")
MIB = 1024**2
CAPS = {"primary": (384, 260, 1536), "secondary": (64, 64, 64)}
REVISIT = (500, 2200, 175500, 406700)
PACKAGE = "custom_components.apple_find.backend"
SCRIPT = Path(__file__).resolve()
COUNT_FIELDS = (
    "from_json_calls", "sk_kdf_calls", "diversify_kdf_calls", "ec_derive_calls",
    "cache_hash_hits", "cache_hash_misses", "cache_sk_exact_hits", "cache_sk_anchor_hits",
    "cache_sk_inserts", "cache_sk_skips", "cache_sk_evictions",
    "keypair_resolve_calls", "batch_keypair_reuses",
)


class CheckFailed(Exception):
    """An error code safe to include in an evidence file."""


def check(condition, code):
    if not condition:
        raise CheckFailed(code)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_json(path, *, default=None):
    if default is not None and not path.exists():
        return default
    return json.loads(path.read_text())


@dataclass(frozen=True)
class Item:
    age: int
    behavior: str
    identifier: int

    def mapping(self, *, variant="initial", timestamp=T0):
        paired_at = T0 - timedelta(seconds=self.age * 900)
        alignment_date, alignment_index = {
            "unseen": (paired_at, 0),
            "downshift": (paired_at, 0),
            "empty": (T0 - timedelta(days=2), self.age - 192),
            "online": (T0 - timedelta(minutes=30), self.age - 2),
            "daily": (T0, self.age),
        }[self.behavior]
        if variant == "repair":
            paired_at = timestamp - timedelta(minutes=30)
            alignment_date, alignment_index = paired_at, 0

        def material(label, length):
            return sha256(f"benchmark-v1:{self.identifier}:{variant}:{label}".encode()).digest()[:length].hex()

        return {
            "type": "accessory",
            "master_key": material("master", 28),
            "skn": material("primary", 32),
            "sks": material("secondary", 32),
            "paired_at": paired_at.isoformat(),
            "alignment_date": alignment_date.isoformat(),
            "alignment_index": alignment_index,
            "name": f"Synthetic {self.identifier}",
            "identifier": f"synthetic-{self.identifier}",
            "model": None,
            "group_identifier": None,
            "serial_number": None,
        }


def workload(scenario):
    ages = (8640, 35040, 70080)
    online = [(age, "online") for age in ages]
    absent = [(35040, "empty"), (35040, "unseen"), (70080, "unseen")]
    configurations = {
        "s1": (1, 300, online + absent),
        "s2": (11, 300, online),
        "s3a": (11, 300, absent),
        "s3b": (11, 300, [(70080, "downshift")]),
        "s_mix6": (11, 300, online + absent),
        "s4a_cap": (71, 86400, [(400000, "daily")]),
        "s4a_steady": (40, 86400, [(8640, "daily")]),
        "s4b": (5, 300, online * 16 + [(35040, "empty")] * 16
                + [(8640, "online")] * 12 + [(8640, "empty")] * 4),
        "s4c": (2, 300, online[:2]),
    }
    rounds, step, entries = configurations[scenario]
    return rounds, step, [Item(age, behavior, index) for index, (age, behavior) in enumerate(entries)]


@dataclass
class FrozenClock:
    step: int
    round: int = 0

    @property
    def now(self):
        return T0 + timedelta(seconds=self.step * self.round)


def report_schedule(item, rounds, step):
    if item.behavior == "daily":
        for number in range(rounds):
            yield item.age + 96 * number, T0 + timedelta(seconds=step * number), 0
    elif item.behavior == "downshift":
        for bucket in range(1, 4):
            yield 2199 + bucket, T0 + timedelta(minutes=15 * bucket), 0
    elif item.behavior == "online":
        for bucket in range((rounds - 1) * step // 900 + 1):
            start = T0 + timedelta(minutes=15 * bucket)
            if item.identifier == 0:
                # First latest report must win the equal-timestamp tie.
                yield item.age + bucket, start, 1
                yield item.age + bucket, start - timedelta(seconds=30), 2
                yield item.age + bucket, start, 3
            else:
                yield item.age + bucket, start, 0


def precompute(accessory_type, items, rounds, step):
    """Prepare only synthetic report ciphertexts, before timing or heap tracing."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    eph_counter = 0
    reports = {}
    for item in items:
        accessory = accessory_type.from_json(item.mapping())
        for index, timestamp, variant in report_schedule(item, rounds, step):
            key = accessory._primary_key_at(index)
            eph_counter += 1
            ephemeral = ec.derive_private_key(eph_counter, ec.SECP224R1())
            point = ephemeral.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            material = sha256(key.dh_exchange(ephemeral.public_key()) + b"\0\0\0\1" + point).digest()
            plaintext = struct.pack(">iiBB", 120000000 + variant, 340000000 + item.identifier, 10, 0)
            header = struct.pack(">IB", int(timestamp.timestamp()) - 86400 * 11323, 1)
            ciphertext = header + point + AESGCM(material[:16]).encrypt(material[16:], plaintext, None)
            reports.setdefault(key.hashed_adv_key_b64, []).append(
                (timestamp, ciphertext, key.hashed_adv_key_bytes)
            )
    return reports


class ObservedDict(dict):
    """Count actual SK mutations, including re-location and dilution deletes."""

    def __init__(self, initial, counters, container):
        super().__init__(initial)
        self.counters, self.container = counters, container

    def __setitem__(self, key, value):
        self.counters["cache_sk_inserts"] += key not in self
        super().__setitem__(key, value)

    def __delitem__(self, key):
        super().__delitem__(key)
        self.evicted(1)

    def pop(self, key, *default):
        existed = key in self
        value = super().pop(key, *default)
        self.evicted(existed)
        return value

    def clear(self):
        self.evicted(len(self))
        super().clear()

    def evicted(self, count):
        self.counters["cache_sk_evictions"] += count
        self.counters[f"{self.container}_evict"] += count


class ObservedHashes(OrderedDict):
    """Observe cache accesses and actual evictions from the LRU."""

    def __init__(self, initial, counters, container):
        self.counters, self.container = counters, container
        super().__init__(initial)

    def get(self, key, default=None):
        value = super().get(key, default)
        self.counters["cache_hash_hits" if value is not None else "cache_hash_misses"] += 1
        return value

    def popitem(self, last=True):
        item = super().popitem(last=last)
        self.counters[f"{self.container}_evict"] += 1
        return item


def module(name, root):
    loaded = importlib.import_module(f"{PACKAGE}.{name}")
    expected = root.joinpath(*PACKAGE.split("."), *name.split(".")).with_suffix(".py")
    check(Path(loaded.__file__).resolve() == expected, f"wrong_module_root:{name}")
    return loaded


@dataclass
class Observer:
    """Per-round observation. Request signatures and state never leave the worker raw."""

    counters: Counter
    requests: list
    publications: list
    windows: list
    methods: list
    outcomes: list
    weak: dict
    recovered: set
    slots: int | None = None

    @classmethod
    def create(cls):
        return cls(Counter(), [], [], [], [], [], {}, set())

    def reset(self):
        self.counters.clear()
        self.requests.clear()
        self.publications.clear()
        self.windows.clear()
        self.methods.clear()
        self.outcomes.clear()
        self.recovered.clear()


@contextmanager
def observe_counts(hooks, native, crypto, ec, reports, generator, observer, *, skim=False):
    counts = observer.counters
    accessory_type = native.FindMyAccessory
    restore = accessory_type.from_json

    def from_json(cls, mapping):
        accessory = restore(mapping)
        counts["from_json_calls"] += 1
        counts["constructed_overflow" if int(mapping["identifier"].split("-")[-1]) >= 64
               else "constructed_first64"] += 1
        observer.weak[mapping["identifier"]] = weakref.ref(accessory)
        if not skim:
            for name in CAPS:
                gen = getattr(accessory, f"_{name}_gen")
                gen._sk_caches = [
                    ObservedDict(cache, counts, f"{name}_tier{tier}")
                    for tier, cache in enumerate(gen._sk_caches)
                ]
                if hasattr(gen, "_hash_cache"):
                    gen._hash_cache = ObservedHashes(gen._hash_cache, counts, f"{name}_hash")
        return accessory

    hooks.enter_context(patch.object(accessory_type, "from_json", classmethod(from_json)))
    if skim:
        yield
        return

    kdf = crypto.x963_kdf
    derive = ec.derive_private_key
    find = generator._find_best_cached_sk
    get_sk = generator._get_sk
    decrypt = reports.LocationReport.decrypt
    resolve = getattr(accessory_type, "keypair_for", None)

    def x963_kdf(value, info, length):
        if (info, length) == (b"update", 32):
            counts["sk_kdf_calls"] += 1
        elif (info, length) == (b"diversify", 72):
            counts["diversify_kdf_calls"] += 1
        return kdf(value, info, length)

    def derive_key(*args, **kwargs):
        counts["ec_derive_calls"] += 1
        return derive(*args, **kwargs)

    def best_sk(gen, ind, *args, **kwargs):
        best_ind, sk = find(gen, ind, *args, **kwargs)
        if best_ind == ind and best_ind > 0:
            counts["cache_sk_exact_hits"] += 1
        elif best_ind > 0:
            counts["cache_sk_anchor_hits"] += 1
        return best_ind, sk

    def cached_sk(gen, ind, *args, **kwargs):
        if not hasattr(gen, "_hash_cache") and any(ind in cache for cache in gen._sk_caches):
            counts["cache_sk_exact_hits"] += 1
        return get_sk(gen, ind, *args, **kwargs)

    def resolve_key(accessory, *args, **kwargs):
        key = resolve(accessory, *args, **kwargs)
        counts["keypair_resolve_calls"] += 1
        return key

    def decrypt_report(report, key):
        if resolve is not None:
            identity = id(key)
            counts["batch_keypair_reuses"] += identity in observer.recovered
            observer.recovered.add(identity)
        return decrypt(report, key)

    for owner, name, replacement in (
        (crypto, "x963_kdf", x963_kdf), (ec, "derive_private_key", derive_key),
        (generator, "_find_best_cached_sk", best_sk), (generator, "_get_sk", cached_sk),
        (reports.LocationReport, "decrypt", decrypt_report),
    ):
        hooks.enter_context(patch.object(owner, name, replacement))
    if resolve is not None:
        hooks.enter_context(patch.object(accessory_type, "keypair_for", resolve_key))
        dilute = generator._dilute_tier1
        store0 = generator._store_tier0
        store1 = generator._store_tier1

        def dilute_tier(gen):
            old_interval = gen._tier1_interval
            dilute(gen)
            check(gen._tier1_interval == old_interval * 2, "incorrect_tier1_dilution")
            counts[f"{gen.key_type.name.lower()}_tier1_dilute"] += 1

        def store_tier0(gen, index, sk):
            inserted = counts["cache_sk_inserts"]
            store0(gen, index, sk)
            counts["cache_sk_skips"] += counts["cache_sk_inserts"] == inserted

        def store_tier1(gen, index, sk):
            inserted = counts["cache_sk_inserts"]
            store1(gen, index, sk)
            counts["cache_sk_skips"] += counts["cache_sk_inserts"] == inserted

        for name, replacement in (
            ("_dilute_tier1", dilute_tier), ("_store_tier0", store_tier0), ("_store_tier1", store_tier1),
        ):
            hooks.enter_context(patch.object(generator, name, replacement))
    else:
        update = generator._update_caches

        def update_caches(gen, index, sk):
            inserted = counts["cache_sk_inserts"]
            update(gen, index, sk)
            eligible = sum(index % tier.interval == 0 for tier in gen._CACHE_TIERS)
            counts["cache_sk_skips"] += eligible - (counts["cache_sk_inserts"] - inserted)

        hooks.enter_context(patch.object(generator, "_update_caches", update_caches))
    yield


def file_signature(state, name):
    path = state / name
    return digest(read_json(path)) if path.exists() else None


def round_snapshot(state, observer, clock, native, mode):
    entry = {"now_r": clock.now.isoformat()}
    if mode not in ("verify", "cap", "heap"):
        return entry
    entry["counts"] = dict(observer.counters)
    if mode == "heap":
        return entry
    saved = read_json(state / "item-keys.json")
    published = read_json(state / "native-items.json", default={})
    for name in ("item-keys.json", "native-items.json"):
        check((state / name).stat().st_mode & 0o777 == 0o600, f"state_permissions:{name}")
    entry.update(
        requests=list(observer.requests),
        publications=list(observer.publications),
        windows=list(observer.windows),
        pages=list(observer.methods),
        outcomes=list(observer.outcomes),
        catalog_size=len(published.get("devices", [])),
        located=sum(row["position"] is not None for row in published.get("devices", [])),
        native_items=file_signature(state, "native-items.json"),
        item_keys=digest(saved),
        alignments=[row["alignment_index"] for row in saved["items"]],
        sweep=[
            saved.get("sweep", {}).get(native.item_target(saved["dsid"], row["identifier"]))
            for row in saved["items"]
        ],
    )
    return entry


def cache_sizes(accessory):
    sizes = {}
    for name, (tier0, tier1, hashes) in CAPS.items():
        gen = getattr(accessory, f"_{name}_gen")
        sizes.update({
            f"{name}_tier0": (len(gen._sk_caches[0]), tier0),
            f"{name}_tier1": (len(gen._sk_caches[1]), tier1),
            f"{name}_hash": (len(gen._hash_cache), hashes),
        })
    return sizes


def choose_candidate(root):
    sys.path.insert(0, str(root))
    native = module("native_items", root)
    reports = module("item_reports", root)
    probe = module("apple_probe", root)
    accessory = module("item_findmy.accessory", root)
    report_types = module("item_findmy.reports.reports", root)
    return native, reports, probe, accessory, report_types


class WallClockForbidden(datetime):
    @classmethod
    def now(cls, tz=None):
        raise CheckFailed("system_clock_used")


def invalidate(state, case, now, items, save):
    path = state / "item-keys.json"
    stored = read_json(path)
    if case == "account":
        stored["dsid"] = "2"
        save(state / "account.json", {"login": {"data": {"dsid": "2"}}})
    elif case == "delete":
        stored["items"].pop(0)
    elif case == "repair":
        stored["items"][0] = items[0].mapping(variant="repair", timestamp=now)
    elif case == "align_ext":
        stored["items"][0]["alignment_date"] = now.isoformat()
    elif case == "reauth":
        save(state / "account.json", {"login": {"data": {"dsid": "1"}}})
    save(path, stored)


async def run_workload(root, scenario, mode, state, case, candidate):
    from cryptography.hazmat.primitives.asymmetric import ec

    native, reports, probe, accessory_module, report_types = choose_candidate(root)
    check(probe.PRIVATE.resolve() == state, "incorrect_private_state")
    check(native.POLL_SECONDS == 300 and reports.REQUEST_TIMEOUT == 45, "poll_or_timeout_changed")
    rounds, step, items = workload(scenario)
    clock = FrozenClock(step)
    observer = Observer.create()
    series = []
    old_refs = []
    capacities = {}
    cap_counts = Counter()
    revisits = {}
    dsid = "1"
    native.save_private(state / "account.json", {"login": {"data": {"dsid": dsid}}})
    native.save_private(state / "item-keys.json", {
        "dsid": dsid, "items": [item.mapping() for item in items],
    })
    check(native.account_generation() is not None, "generation_unavailable")
    report_index = precompute(native.FindMyAccessory, items, rounds, step)
    fixture_sha = digest({
        key: [(timestamp.isoformat(), sha256(ciphertext).hexdigest()) for timestamp, ciphertext, _ in rows]
        for key, rows in report_index.items()
    })
    bounded = scenario == "s4a_cap" and mode == "cap"
    observe = mode in ("verify", "cap")
    measure = mode == "timing"
    watch_weak = mode in ("verify", "cap") or (mode == "heap" and scenario == "s4c")
    sleep = asyncio.sleep
    latest_reports = reports.latest_item_reports
    poll_once = getattr(native, "_poll_once", None)

    async def observe_slots(*args, **kwargs):
        action, slots, scope = await poll_once(*args, **kwargs)
        observer.slots = len(slots)
        return action, slots, scope

    class OfflineAccount:
        def __init__(self, provider, data):
            check(data["login"]["data"]["dsid"] in ("1", "2"), "non_synthetic_account")

        async def fetch_raw_reports(self, requested):
            if observe:
                observer.requests.append({
                    "digest": digest(requested),
                    "sizes": [[len(primary), len(secondary)] for primary, secondary in requested],
                })
                observer.recovered.clear()
            available = dict.fromkeys(
                key for groups in requested for group in groups for key in group if key in report_index
            )
            return [
                report_types.LocationReport(ciphertext, hashed)
                for key in available
                for timestamp, ciphertext, hashed in report_index[key]
                if clock.now - reports.REPORT_WINDOW <= timestamp <= clock.now
            ]

        async def close(self):
            pass

    async def frozen_latest(account, accessories, *, sweep):
        if observe:
            observer.windows[:] = [
                [tag.get_min_index(clock.now - reports.REPORT_WINDOW), tag.get_max_index(clock.now)]
                for tag, _ in accessories
            ]
        async for observation in latest_reports(account, accessories, sweep=sweep, now=clock.now):
            yield observation

    def profile_publish(frame, event, value):
        if event == "return" and frame.f_code.co_name == "publish" and frame.f_globals is native.__dict__:
            local = frame.f_locals
            observer.publications.append(digest([value, local.get("catalog"), local.get("previous")]))

    next_keys = reports.ItemSearch.next_keys

    def observed_next_keys(search):
        end = search.next_index
        stage = "recent" if search.next_sweep is None else "sweep"
        payload, keys = next_keys(search)
        observer.methods.append([stage, search.next_index + 1, end])
        return payload, keys

    class EndOfSample(asyncio.CancelledError):
        pass

    start = None

    async def advance(delay, result=None):
        nonlocal start
        if delay != native.POLL_SECONDS:
            return await sleep(delay, result)

        elapsed = None
        if measure:
            elapsed = [time.process_time_ns() - start[0], time.perf_counter_ns() - start[1]]
        entry = round_snapshot(state, observer, clock, native, mode)
        if elapsed is not None:
            entry["process_time_ns"], entry["perf_counter_ns"] = elapsed

        if scenario == "s4b" and mode == "verify":
            gc.collect()
            alive = [
                int(identifier.split("-")[-1]) for identifier, ref in observer.weak.items()
                if ref() is not None
            ]
            entry["live_first64"] = sum(index < 64 for index in alive)
            entry["live_overflow"] = sum(index >= 64 for index in alive)
            entry["slots"] = observer.slots

        if bounded:
            accessory = next(iter(observer.weak.values()))()
            check(accessory is not None, "capacity_accessory_unavailable")
            if candidate:
                for name, (length, cap) in cache_sizes(accessory).items():
                    check(length <= cap, f"capacity_exceeded:{name}")
                    capacities[name] = {"len": length, "cap": cap}
                cap_counts.update(observer.counters)
            if clock.round == rounds - 1:
                for index in REVISIT:
                    before = observer.counters["sk_kdf_calls"]
                    primary = accessory._primary_gen
                    if candidate:
                        anchor, _ = primary._find_best_cached_sk(index)
                        check(index - anchor < primary._tier1_interval, f"capacity_revisit_steps:{index}")
                    keys = sorted((k.key_type.name, k.hashed_adv_key_b64) for k in accessory.keys_at(index))
                    steps = observer.counters["sk_kdf_calls"] - before
                    revisits[str(index)] = {"digest": digest(keys), "steps": steps}
                    if candidate:
                        check(steps < primary._tier1_interval, f"capacity_revisit_kdf:{index}")
                        revisits[str(index)].update(anchor_distance=index - anchor,
                                                   effective_interval=primary._tier1_interval)

        if scenario == "s4a_steady" and candidate and observe and clock.round == 19:
            accessory = next(iter(observer.weak.values()))()
            check(accessory is not None, "steady_accessory_unavailable")
            sizes = cache_sizes(accessory)
            check(sizes["primary_hash"] == (1536, 1536)
                  and sizes["primary_tier0"] == (384, 384), "steady_warmup_not_full")

        if mode == "heap":
            gc.collect()
            entry["live_heap_bytes"] = tracemalloc.get_traced_memory()[0]

        series.append(entry)
        if case and clock.round == 0:
            old_refs.extend(
                ref for index, ref in enumerate(observer.weak.values())
                if case in ("account", "reauth") or index == 0
            )
            check(len(old_refs) == (2 if case in ("account", "reauth") else 1), "invalid_weak_ref_fixture")
            clock.round += 1
            invalidate(state, case, clock.now, items, native.save_private)
            observer.reset()
            if case == "reauth":
                raise EndOfSample
        else:
            clock.round += 1
            if clock.round == rounds:
                raise EndOfSample
            if observe or watch_weak:
                observer.reset()

        if measure:
            start = time.process_time_ns(), time.perf_counter_ns()
        return result

    def outcome(failed):
        if observe:
            observer.outcomes.append(failed)
        check(not failed, "production_query_failed")

    with ExitStack() as hooks:
        hooks.enter_context(patch.object(native, "ItemAccount", OfflineAccount))
        hooks.enter_context(patch.object(native, "latest_item_reports", frozen_latest))
        # Replace only the native_items module binding: asyncio.timeout remains real.
        hooks.enter_context(patch.object(native, "asyncio", SimpleNamespace(
            **{**vars(asyncio), "sleep": advance}
        )))
        if observe:
            hooks.enter_context(patch.object(reports, "datetime", WallClockForbidden))
            hooks.enter_context(patch.object(reports.ItemSearch, "next_keys", observed_next_keys))
            if scenario == "s4b" and poll_once is not None:
                hooks.enter_context(patch.object(native, "_poll_once", observe_slots))
            sys.setprofile(profile_publish)
            hooks.callback(sys.setprofile, None)
        if watch_weak:
            hooks.enter_context(observe_counts(
                hooks, native, accessory_module.crypto, ec, report_types,
                accessory_module._AccessoryKeyGenerator, observer, skim=not observe,
            ))
        if mode == "heap":
            tracemalloc.start()
            hooks.callback(tracemalloc.stop)

        for _ in range(2 if case == "reauth" else 1):
            if measure:
                start = time.process_time_ns(), time.perf_counter_ns()
            try:
                await native.collect(state, None, lambda _: None, on_outcome=outcome)
            except EndOfSample:
                pass
            else:
                raise CheckFailed("collector_ended_before_round_boundary")

    check(len(series) == rounds, "round_count")
    result = {"rounds": series, "fixture_sha256": fixture_sha}
    if old_refs:
        gc.collect()
        result["weak_refs"] = {"observed": len(old_refs), "alive": sum(ref() is not None for ref in old_refs)}
    if bounded:
        for name, data in capacities.items():
            data["evict_count"] = cap_counts[f"{name}_evict"]
            data["dilute_count"] = cap_counts[f"{name}_dilute"]
        result.update(capacities=capacities, revisits=revisits)
    if mode == "rss":
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        unit = "bytes" if sys.platform == "darwin" else "KiB"
        result["peak_rss"] = {"raw": rss, "unit": unit, "mib": rss / (MIB if unit == "bytes" else 1024)}
    return result


def worker(root, scenario, mode, case, candidate):
    with tempfile.TemporaryDirectory(prefix="item-poll-") as temporary:
        state = Path(temporary).resolve()
        os.environ["FINDMY_WORKSPACE"] = str(state)
        os.environ["FINDMY_STATE_DIR"] = str(state)
        logging.disable(logging.CRITICAL)
        result = asyncio.run(run_workload(root, scenario, mode, state, case, candidate))
        result["environment"] = {
            "python_version": platform.python_version(),
            "cryptography_version": importlib.metadata.version("cryptography"),
            "homeassistant_version": importlib.metadata.version("homeassistant"),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "ru_maxrss_unit": "bytes" if sys.platform == "darwin" else "KiB",
        }
        return result


EQUIVALENCE_FIELDS = (
    "now_r", "requests", "publications", "windows", "pages", "outcomes",
    "native_items", "item_keys", "alignments", "sweep",
)


def differences(baseline, candidate):
    result = []
    if baseline["fixture_sha256"] != candidate["fixture_sha256"]:
        result.append({"field": "fixture_sha256"})
    before, after = baseline["rounds"], candidate["rounds"]
    if len(before) != len(after):
        return [*result, {"field": "round_count"}]
    return result + [
        {"round": index, "field": field}
        for index, (left, right) in enumerate(zip(before, after, strict=True))
        for field in EQUIVALENCE_FIELDS
        if left[field] != right[field]
    ]


def expected_load(scenario, result):
    rounds = result["rounds"]
    if scenario == "s3b":
        for index, row in enumerate(rounds):
            expected_cursor = (index + 1) * 672 if index < 3 else None
            expected_alignment = 0 if index < 3 else 2200 + (index - 3) // 3
            check(row["sweep"] == [expected_cursor], f"s3b_cursor:{index}")
            check(row["alignments"] == [expected_alignment], f"s3b_alignment:{index}")
            high = 70080 + index // 3 if index < 4 else expected_alignment
            check(row["windows"][0][1] == high, f"s3b_high:{index}")
            if index == 3:
                check(row["pages"][-1] == ["sweep", 2128, 2267], "s3b_hit_page")
            if index >= 4:
                check(row["pages"] == [["recent", high - 139, high]], f"s3b_first_page:{index}")
    if scenario in ("s4a_cap", "s4a_steady"):
        initial = 400000 if scenario == "s4a_cap" else 8640
        for index, row in enumerate(rounds):
            high = initial + 96 * index
            check(row["pages"] == [["recent", high - 139, high]], f"daily_first_page:{index}")
            check(row["windows"][0][1] == high, f"daily_high:{index}")
    if scenario in ("s1", "s2", "s3a", "s_mix6", "s4b"):
        expected = {"s1": (6, 3), "s2": (3, 3), "s3a": (3, 0), "s_mix6": (6, 3), "s4b": (80, 60)}
        for index, row in enumerate(rounds):
            check((row["catalog_size"], row["located"]) == expected[scenario], f"catalog:{index}")
            if scenario == "s2":
                check(len(row["requests"]) == 1 and len(row["pages"]) == 3, f"s2_first_page:{index}")


def count_sum(result, start, stop=None):
    total = Counter(dict.fromkeys(COUNT_FIELDS, 0))
    for row in result["rounds"][start:stop]:
        total.update(row["counts"])
    total["kdf_calls_total"] = total["sk_kdf_calls"] + total["diversify_kdf_calls"]
    return total


def count_checks(scenario, baseline, candidate):
    start = int(scenario != "s1")
    a, b = (count_sum(result, start) for result in (baseline, candidate))
    gates = {}

    def decrease(metric, maximum, before=a, after=b):
        gates[metric] = before[metric] > 0 and after[metric] <= before[metric] * maximum

    if scenario in ("s2", "s3a", "s3b"):
        gates["from_json_calls"] = b["from_json_calls"] == 0
    if scenario == "s2":
        decrease("kdf_calls_total", 0.02)
        decrease("ec_derive_calls", 0.10)
        gates["batch_keypair_reuses"] = b["batch_keypair_reuses"] > 0
    elif scenario == "s3a":
        decrease("sk_kdf_calls", 0.05)
        decrease("ec_derive_calls", 0.30)
    elif scenario == "s3b":
        before, after = (count_sum(result, 5, 11) for result in (baseline, candidate))
        decrease("sk_kdf_calls", 0.05, before, after)
        hits, misses = after["cache_hash_hits"], after["cache_hash_misses"]
        gates["hash_hit_rate"] = hits + misses > 0 and hits >= 0.95 * (hits + misses)
    elif scenario == "s4b":
        gates.update(
            warm_in_cache=b["constructed_first64"] == 0,
            warm_overflow=b["constructed_overflow"] == 64,
            live_slots=all(row["slots"] == row["live_first64"] == 64 for row in candidate["rounds"]),
            overflow_released=all(row["live_overflow"] == 0 for row in candidate["rounds"]),
        )
    return {"baseline": a, "candidate": b, "warmup_counts": {
        "baseline": count_sum(baseline, 0, 1), "candidate": count_sum(candidate, 0, 1),
    } if start else {}, "gates": gates}


def compare(scenario, baseline, candidate):
    expected_load(scenario, baseline)
    expected_load(scenario, candidate)
    delta = differences(baseline, candidate)
    counts = count_checks(scenario, baseline, candidate)
    return {
        "status": "PASS" if not delta and all(counts["gates"].values()) else "FAIL",
        "equivalence": {"difference_count": len(delta), "locations": delta},
        "counts": counts,
        "runs": {"A": baseline, "B": candidate},
    }


def partition(scenario):
    if scenario == "s1":
        return {"total": slice(0, 1)}
    spans = {"total": slice(1, 11)}
    if scenario == "s3b":
        spans.update(before=slice(1, 3), sweep_hit=slice(3, 4),
                     relocation=slice(4, 5), post=slice(5, 11))
    return spans


def drift(left, right):
    return abs(left - right) / max(left, right)


def timing_block(scenario, runs):
    span = partition(scenario)
    values = {
        name: [sum(row["process_time_ns"] for row in run["rounds"][indices]) for run in runs]
        for name, indices in span.items()
    }
    check(all(value > 0 for times in values.values() for value in times), "invalid_cpu_sample")
    by_version = [(values["total"][0], values["total"][3]), (values["total"][1], values["total"][2])]
    valid = all(
        (abs(left - right) <= 500_000 if max(left, right) < 2_000_000 else drift(left, right) <= 0.15)
        for left, right in by_version
    )
    result = {
        "runs": dict(zip(("A1", "B1", "B2", "A2"), runs, strict=True)),
        "drift": dict(zip(("A", "B"), (drift(*pair) for pair in by_version), strict=True)),
        "valid": valid,
        "ratios": {
            name: statistics.median(times[1:3]) / statistics.median((times[0], times[3]))
            for name, times in values.items()
        },
    }
    if scenario == "s2":
        hot = [[row["process_time_ns"] for row in run["rounds"][span["total"]]] for run in runs]
        result["peak"] = max(hot[1] + hot[2]) / statistics.median(
            (statistics.median(hot[0]), statistics.median(hot[3]))
        )
    return result


def ratio_summary(values):
    q1, _, q3 = statistics.quantiles(values, method="inclusive")
    median = statistics.median(values)
    return {"median": median, "max": max(values), "relative_iqr": (q3 - q1) / median}


def timing_result(scenario, blocks, *, expanded=False):
    valid = [block for block in blocks if block["valid"]]
    if len(valid) < (10 if expanded else 5):
        return {"status": "ENV_NOISY_FAIL", "valid_blocks": len(valid)}
    segments = {
        segment: ratio_summary([block["ratios"][segment] for block in valid])
        for segment in partition(scenario)
    }
    total = segments["total"]
    median, maximum = total["median"], total["max"]
    summary = {"valid_blocks": len(valid), "segments": segments, "expanded": expanded}
    if total["relative_iqr"] > 0.10:
        return {**summary, "status": "ENV_NOISY_FAIL"}

    if scenario == "s1":
        if expanded:
            status = "PASS" if median <= 1.03 and maximum <= 1.08 else "FAIL"
        elif median > 1.05 or maximum > 1.10:
            status = "FAIL"
        elif median <= 1.00 and maximum <= 1.05:
            status = "PASS"
        else:
            status = "UNCERTAIN"
        return {**summary, "status": status}

    if scenario == "s2":
        peaks = [block["peak"] for block in valid]
        summary["peak"] = {"median": statistics.median(peaks), "max": max(peaks)}
        passed = median <= 0.10 and maximum <= 0.15 and max(peaks) < 0.25
    else:
        passed = median <= 0.35 and maximum <= 0.40
        if scenario == "s3b":
            passed &= (segments["relocation"]["median"] <= 1.00
                       and segments["post"]["median"] <= 0.15 and segments["post"]["max"] <= 0.20)
    for version, labels in (("A", ("A1", "A2")), ("B", ("B1", "B2"))):
        samples = [
            row["process_time_ns"]
            for block in valid for label in labels for row in block["runs"][label]["rounds"][1:]
        ]
        summary[version] = {
            "p50_ns": statistics.median(samples),
            "p90_ns": statistics.quantiles(samples, n=10, method="inclusive")[8],
            "max_ns": max(samples),
        }
    return {**summary, "status": "PASS" if passed else "FAIL"}


def capacity_gates(capacities):
    expected = {
        f"{name}_{container}": cap
        for name, limits in CAPS.items()
        for container, cap in zip(("tier0", "tier1", "hash"), limits, strict=True)
    }
    if capacities.keys() != expected.keys():
        return {"all_containers": False}
    return {
        name: row["cap"] == expected[name] and row["len"] <= expected[name]
        and row["dilute_count" if name.endswith("tier1") else "evict_count"] > 0
        for name, row in capacities.items()
    }


def version(root, fallback=None):
    result = fallback
    if git := shutil.which("git"):
        proc = subprocess.run(
            [git, "-C", str(root), "rev-parse", "HEAD"], capture_output=True,
            text=True, check=False,
        )
        if proc.returncode == 0:
            result = proc.stdout.strip()
    check(result is not None and len(result) == 40 and all(c in "0123456789abcdef" for c in result),
          "missing_or_invalid_revision")
    return result


def fingerprints(baseline, candidate):
    files = set()
    for directory in (baseline, candidate):
        files.update(
            file.relative_to(directory)
            for file in (directory / "custom_components" / "apple_find").rglob("*.py")
        )
    files.update(map(Path, ("tests/test_native_items.py", "scripts/benchmark_item_polling.py")))

    def fingerprint(path):
        return sha256(path.read_bytes()).hexdigest() if path.is_file() else None

    return {
        str(path): [before, after]
        for path in sorted(files)
        if (before := fingerprint(baseline / path)) != (after := fingerprint(candidate / path))
    }


def spawn(args, role, mode, case=None):
    root = args.baseline_dir if role == "A" else args.candidate_dir
    command = [
        sys.executable, "-B", str(SCRIPT), "_worker", str(root), args.scenario, mode,
        case or "-", role,
    ]
    proc = subprocess.run(
        command, cwd="/", env={"PATH": os.defpath, "TZ": "UTC", "PYTHONHASHSEED": "0"},
        capture_output=True, text=True, check=False,
    )
    try:
        output = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise CheckFailed(f"worker_output:{role}:{mode}:{proc.returncode}") from None
    if proc.returncode:
        raise CheckFailed(f"worker:{role}:{mode}:{output['error']}")
    return output


def save_evidence(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        json.dump(data, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        temporary = Path(stream.name)
    temporary.replace(path)


def measure_timing(args, evidence):
    # Reuse an explicit verification artifact only for the identical driver and inputs.
    if args.verified:
        verified = read_json(args.verified)
        matching = ("scenario", "baseline_sha", "candidate_sha", "differences", "driver_sha256")
        check(all(verified.get(field) == evidence[field] for field in matching), "verification_input_mismatch")
        verification = verified["verify"]
    else:
        verification = comparison_run(args, evidence)
    evidence["verify"] = verification
    check(verification["status"] == "PASS", "timing_requires_verified_equivalence_and_counts")

    blocks = evidence["blocks"]

    def extend(target, limit):
        while len(blocks) < limit and sum(block["valid"] for block in blocks) < target:
            runs = evidence["in_progress_block"] = []
            for role in ("A", "B", "B", "A"):
                run = spawn(args, role, "timing")
                runs.append(run)
                save_evidence(args.out, evidence)
                check(run["environment"] == verification["runs"]["A"]["environment"],
                      "timing_environment_mismatch")
            blocks.append(timing_block(args.scenario, runs))
            del evidence["in_progress_block"]
            save_evidence(args.out, evidence)

    extend(5, 8)
    summary = timing_result(args.scenario, blocks)
    if summary["status"] == "UNCERTAIN":
        extend(10, 14)
        summary = timing_result(args.scenario, blocks, expanded=True)
    evidence["summary"] = summary
    return summary["status"]


def comparison_run(args, evidence, mode="verify"):
    samples = evidence["samples"]
    for role in ("A", "B"):
        samples[role] = spawn(args, role, mode)
        save_evidence(args.out, evidence)
    check(samples["A"]["environment"] == samples["B"]["environment"], "mismatched_worker_environment")
    return compare(args.scenario, samples["A"], samples["B"])


def memory_runs(args, evidence):
    scenario = args.scenario
    samples = evidence["samples"]
    gates = {}
    evidence["memory"] = {"gates": gates}
    if scenario in ("s_mix6", "s4b", "s4a_steady", "s4a_cap"):
        comparison = comparison_run(args, evidence, "cap" if scenario == "s4a_cap" else "verify")
        evidence["verify"] = comparison
        check(comparison["status"] == "PASS", "memory_requires_equivalence")

    if scenario == "s4a_cap":
        gates.update(capacity_gates(samples["B"]["capacities"]))
        before, after = (samples[role]["revisits"] for role in ("A", "B"))
        gates["revisit_equivalence"] = all(after[key]["digest"] == value["digest"] for key, value in before.items())
    elif scenario == "s4a_steady":
        result = samples["heap"] = spawn(args, "B", "heap")
        heaps = [row["live_heap_bytes"] for row in result["rounds"]]
        growth = statistics.median(heaps[30:40]) - statistics.median(heaps[20:30])
        evidence["memory"]["steady_growth_bytes"] = growth
        gates["steady_growth"] = growth <= 64 * 1024
    elif scenario == "s4c":
        for case in INVALIDATIONS:
            pair = samples[case] = {}
            for role in ("A", "B"):
                pair[role] = spawn(args, role, "heap", case)
                save_evidence(args.out, evidence)
            gates[case] = pair["B"]["weak_refs"]["alive"] == 0
    else:
        modes = ("heap", "rss") if scenario == "s_mix6" else ("rss",)
        for mode in modes:
            mode_samples = samples[mode] = {"A": [], "B": []}
            for role in ("A", "B") * 3:
                mode_samples[role].append(spawn(args, role, mode))
                save_evidence(args.out, evidence)
            metrics = {}
            for role, runs in mode_samples.items():
                values = [
                    run["rounds"][10]["live_heap_bytes"] / MIB if mode == "heap" else run["peak_rss"]["mib"]
                    for run in runs
                ]
                metrics[role] = {"median_mib": statistics.median(values), "max_mib": max(values)}
            delta = metrics["B"]["median_mib"] - metrics["A"]["median_mib"]
            metrics["delta_mib"] = delta
            evidence["memory"][mode] = metrics
            gates[mode] = delta <= (3 if mode == "heap" else 8 if scenario == "s_mix6" else 40)
    return "PASS" if all(gates.values()) else "FAIL"


def check_decisions():
    def run(times):
        return {"rounds": [{"process_time_ns": value * 1_000_000} for value in times]}

    def block(scenario, a, b1, b2):
        return timing_block(scenario, [run(a), run(b1), run(b2), run(a)])

    normal = block("s2", [100] * 11, [8] * 11, [8] * 11)
    masked = block("s2", [100] * 11, [8] + [6] * 9 + [30], [8] * 11)
    boundary = block("s2", [100] * 11, [8] + [6] * 9 + [25], [8] * 11)

    def cold(ratio):
        return block("s1", [100], [ratio], [ratio])

    checks = {
        "s2_pass": timing_result("s2", [normal] * 5)["status"] == "PASS",
        "s2_single_peak_hidden_by_median": timing_result("s2", [masked] * 5)["status"] == "FAIL",
        "s2_only_one_block_over_limit": timing_result("s2", [normal] * 4 + [masked])["status"] == "FAIL",
        "s2_peak_equals_limit": timing_result("s2", [normal] * 4 + [boundary])["status"] == "FAIL",
        "cold_pass": timing_result("s1", [cold(100)] * 5)["status"] == "PASS",
        "cold_uncertain_max": timing_result("s1", [cold(100)] * 4 + [cold(107)])["status"] == "UNCERTAIN",
        "cold_uncertain_median": timing_result("s1", [cold(105)] * 5)["status"] == "UNCERTAIN",
        "cold_expanded_pass": timing_result("s1", [cold(103)] * 9 + [cold(108)], expanded=True)["status"] == "PASS",
        "cold_expanded_fail_median": timing_result("s1", [cold(104)] * 10, expanded=True)["status"] == "FAIL",
        "cold_expanded_fail_max": timing_result("s1", [cold(103)] * 9 + [cold(109)], expanded=True)["status"] == "FAIL",
        "cold_immediate_fail": timing_result("s1", [cold(100)] * 4 + [cold(111)])["status"] == "FAIL",
        "insufficient_blocks": timing_result("s1", [cold(100)] * 4)["status"] == "ENV_NOISY_FAIL",
        "cross_block_noise": timing_result("s1", [cold(85), cold(85), cold(100), cold(105), cold(105)])["status"] == "ENV_NOISY_FAIL",
        "within_block_noise": not block("s1", [100], [85], [101])["valid"],
        "short_block_uses_absolute_drift": block("s1", [1.5], [1.5], [1.0])["valid"],
    }
    capacities = {
        f"{name}_{container}": {"len": limit, "cap": limit, "dilute_count": 1, "evict_count": 1}
        for name, limits in CAPS.items()
        for container, limit in zip(("tier0", "tier1", "hash"), limits, strict=True)
    }
    checks["capacity_pass"] = all(capacity_gates(capacities).values())
    capacities["secondary_tier0"]["evict_count"] = 0
    checks["capacity_missing_eviction"] = not all(capacity_gates(capacities).values())
    return checks


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode, scenarios in (
        ("smoke", (*POLL_SCENARIOS, *MEMORY_SCENARIOS)),
        ("verify", POLL_SCENARIOS),
        ("timing", POLL_SCENARIOS),
        ("memory", MEMORY_SCENARIOS),
    ):
        command = modes.add_parser(mode)
        command.add_argument("--scenario", choices=scenarios, required=True)
        command.add_argument("--baseline-dir", type=lambda value: Path(value).resolve(), required=True)
        if mode != "smoke":
            command.add_argument("--candidate-dir", type=lambda value: Path(value).resolve(), required=True)
            command.add_argument("--candidate-sha", help="Candidate HEAD when mounted without Git metadata")
        command.add_argument("--out", type=lambda value: Path(value).resolve(), required=True)
        if mode == "timing":
            command.add_argument("--blocks", type=int, choices=[5], default=5)
            command.add_argument("--verified", type=Path, help="Reusable verify evidence with matching inputs")
    modes.add_parser("self-check", help="Run offline decision-rule fixtures without loading production modules")
    return parser.parse_args()


def driver(args):
    candidate = getattr(args, "candidate_dir", None)
    check(not any(args.out.is_relative_to(root) for root in (SCRIPT.parent.parent, args.baseline_dir, candidate)
                  if root is not None), "output_must_be_outside_source_trees")
    marker = args.baseline_dir.with_name("baseline.sha")
    baseline = version(args.baseline_dir, marker.read_text().strip() if marker.is_file() else None)
    check(baseline == BASELINE_SHA, "unexpected_baseline_sha")
    evidence = {
        "schema_version": 1,
        "plan_version": "v1.3.3",
        "fixture_version": 1,
        "driver_sha256": sha256(SCRIPT.read_bytes()).hexdigest(),
        "scenario": args.scenario,
        "mode": args.mode,
        "baseline_sha": baseline,
        "candidate_sha": version(candidate, args.candidate_sha) if candidate else None,
        "differences": fingerprints(args.baseline_dir, candidate) if candidate else {},
        "samples": {},
        "blocks": [],
    }
    try:
        if args.mode == "smoke":
            check(args.scenario != "s4c", "use_memory_for_invalidation")
            sample = spawn(args, "A", "verify")
            evidence["samples"]["A"] = sample
            expected_load(args.scenario, sample)
            status = "PASS"
        elif args.mode == "verify":
            evidence["verify"] = comparison_run(args, evidence)
            status = evidence["verify"]["status"]
        elif args.mode == "timing":
            status = measure_timing(args, evidence)
        else:
            status = memory_runs(args, evidence)
        evidence["status"] = status
    except CheckFailed as error:
        evidence.update(status="FAIL", error=str(error))
    save_evidence(args.out, evidence)
    print(evidence["status"])
    return int(evidence["status"] != "PASS")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_worker":
        _, _, root, scenario, mode, case, role = sys.argv
        try:
            result = worker(Path(root), scenario, mode, None if case == "-" else case, role == "B")
        except Exception as error:
            location = error.__traceback__
            while location.tb_next is not None:
                location = location.tb_next
            result = {"error": str(error) if isinstance(error, CheckFailed) else
                      f"{type(error).__name__}:{Path(location.tb_frame.f_code.co_filename).name}:{location.tb_lineno}"}
        print(json.dumps(result))
        return int("error" in result)

    args = parse_args()
    if args.mode == "self-check":
        checks = check_decisions()
        print(json.dumps(checks, indent=2, sort_keys=True))
        return int(not all(checks.values()))
    try:
        return driver(args)
    except CheckFailed as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
