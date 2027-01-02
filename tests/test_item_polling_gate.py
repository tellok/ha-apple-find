from copy import deepcopy
from fractions import Fraction
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

driver = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_item_polling.py"
spec = importlib.util.spec_from_file_location("benchmark_item_polling", driver)
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)


def block(order, a, b):
    a_values = iter(a if isinstance(a, tuple) else (a, a))
    b_values = iter(b if isinstance(b, tuple) else (b, b))
    result = {"order": order, "samples": [
        {"role": role, "hot_cpu_ns": next(a_values if role == "A" else b_values)}
        for role in order
    ]}
    gate.complete_gate_block(result)
    return result


def blocks(b_values):
    return [block(order, 20_000_000, value) for order, value in zip(gate.BLOCK_ORDER, b_values, strict=True)]


def timing(scenario="s2", multiplier=1, cpu=2_000_000):
    length, step, _ = gate.workload(scenario, multiplier)
    return {
        "fixture_sha256": "a" * 64,
        "rounds": [
            {"now_r": gate.FrozenClock(step, index).now.isoformat(),
             "process_time_ns": cpu, "perf_counter_ns": cpu * 2}
            for index in range(length)
        ],
    }


def verify_scenario(scenario, multiplier=1):
    run = timing(scenario, multiplier)
    run["counter_probe"] = {key: 1 for key in [
        *gate.COMPARABLE_COUNTS, "from_json_calls", "cache_hash_hits",
        "cache_hash_misses", "batch_keypair_reuses",
    ]}
    _, _, items = gate.workload(scenario)
    for index, row in enumerate(run["rounds"]):
        high = [item.age + index // 3 for item in items]
        low = [item.age - 672 + (index + 2) // 3 for item in items]
        row.update({
            "catalog_size": len(items), "located": 3,
            "requests": [{"digest": "private-request", "sizes": [3]}],
            "reported": [5 * (1 + index // 3)],
            "pages": [["recent", end - 139, end] for end in high],
            "windows": [list(window) for window in zip(low, high, strict=True)],
            "outcomes": [False], "counts": dict.fromkeys(gate.COUNT_FIELDS, 0),
            "publications": ["private-publication"], "native_items": "private-state",
            "item_keys": "private-keys", "alignments": [0], "sweep": [None],
        })
        row["counts"]["batch_keypair_reuses"] = 1
        if scenario == "s2":
            capacities = {
                f"{name}_{kind}": {"len": cap, "cap": cap, "declared_cap": cap,
                                  "evictions": 1, "dilutions": 0}
                for name, sizes in gate.CAPS.items()
                for kind, cap in zip(("tier0", "tier1", "hash"), sizes, strict=True)
            }
            row["capacities"] = [deepcopy(capacities) for _ in items]
    return run


def test_regression_decisions():
    assert all(gate.check_decisions().values())
    assert gate.gate_timing_summary(blocks([23_000_000] * 6))["status"] == "PASS"
    assert gate.gate_timing_summary(blocks([23_000_001] * 6))["status"] == "REGRESSION"
    assert gate.gate_timing_summary(blocks([26_000_000] * 6))["status"] == "REGRESSION"
    assert gate.gate_timing_summary(blocks([1_000_000] * 6))["status"] == "PASS"
    assert gate.gate_timing_summary(blocks([22_000_000] * 3 + [24_000_000] * 3))["reason"] == (
        "quartiles_cross_threshold"
    )
    assert gate.gate_timing_summary(blocks([18_000_000] * 3 + [22_000_000] * 3))["reason"] == "high_relative_iqr"
    assert gate.gate_timing_summary(blocks([22_000_000] * 6)[:5])["status"] == "INCONCLUSIVE"
    assert gate.gate_timing_summary(blocks([22_000_000] * 6)[:5] + [block("ABBA", 20_000_000, 22_000_000)])[
        "reason"
    ] == "insufficient_balanced_blocks"
    assert block("BAAB", 20_000_000, (850_000, 1_000_000))["valid"]
    assert not block("BAAB", 20_000_000, (800_000, 1_000_000))["valid"]
    assert block("BAAB", (20_000_000, 22_000_000), (24_000_000, 26_000_000))["ratio"] == gate.exact(
        Fraction(25, 21)
    )
    noisy = block("ABBA", 20_000_000, (800_000, 1_000_000))
    assert gate.gate_timing_summary([noisy] * 8)["status"] == "INCONCLUSIVE"
    assert gate.inclusive_quantile(list(map(Fraction, (1, 2, 3, 4, 5, 6))), Fraction(1, 4)) == Fraction(9, 4)

    sample = timing(multiplier=8, cpu=100_000)
    sample["rounds"][0]["process_time_ns"] = 99_000_000
    sample["rounds"][-1]["process_time_ns"] = 1_000_000
    sample["rounds"][-1]["perf_counter_ns"] = 100_000_000
    measured = gate.gate_timing_sample("s2", 8, sample, "B", "a" * 64)
    assert len(measured["rounds"]) == 81
    assert measured["hot_cpu_ns"] == 8_900_000
    assert not measured["fast_candidate"]
    assert gate.gate_timing_sample("s2", 1, timing(cpu=100_000), "B", "a" * 64)["fast_candidate"]


def test_regression_rejects_invalid_verification():
    candidate = verify_scenario("s2")
    baseline = deepcopy(candidate)
    for row in baseline["rounds"][1:]:
        row["counts"].update(from_json_calls=3, sk_kdf_calls=5)
    result = gate.same_generation_counts("s2", baseline, candidate)
    assert result["baseline_invariant_regressed"] == ["from_json_calls"]
    assert all(result["candidate_invariants"].values())
    assert all(result["count_gates"].values())
    both = gate.same_generation_counts("s2", baseline, baseline)
    assert not both["candidate_invariants"]["from_json_calls"]
    assert all(both["count_gates"].values())

    candidate["rounds"][1]["counts"]["ec_derive_calls"] = 1
    assert not gate.same_generation_counts("s2", baseline, candidate)["count_gates"]["ec_derive_calls"]
    old, new = verify_scenario("s1"), verify_scenario("s1")
    new["rounds"][0]["counts"]["sk_kdf_calls"] = 1
    assert not gate.same_generation_counts("s1", old, new)["count_gates"]["sk_kdf_calls"]
    new["rounds"][0]["item_keys"] = "another-output"
    assert gate.differences(old, new) == [{"field": "item_keys", "round": 0}]

    full = verify_scenario("s2", 8)
    evidence = gate.verification_evidence("s2", 8, full, legacy=False, capacity_required=True)
    assert len(evidence["rounds"]) == 81
    assert sum(sum(row["reports"]) for row in evidence["rounds"][1:]) == 5665
    assert "private-" not in json.dumps(evidence)
    for fault in ("counter_probe", "counts", "capacity", "load", "query"):
        invalid = deepcopy(full)
        row = invalid["rounds"][80]
        if fault == "counter_probe":
            del invalid["counter_probe"]["ec_derive_calls"]
        if fault == "counts":
            del row["counts"]["ec_derive_calls"]
        if fault == "capacity":
            row["capacities"][0]["secondary_tier1"]["dilutions"] = 1
        if fault == "load":
            row["reported"] = [5]
        if fault == "query":
            row["outcomes"] = [True]
        with pytest.raises(gate.CheckFailed):
            gate.verification_evidence("s2", 8, invalid, legacy=False, capacity_required=True)


def setup_args(tmp_path):
    out = tmp_path / "reports" / "gate.json"
    out.parent.mkdir(mode=0o700)
    return SimpleNamespace(
        out=out, baseline_dir=tmp_path / "baseline", candidate_dir=tmp_path / "candidate",
        transition_dir=None, baseline_sha="b" * 40, candidate_sha="c" * 40,
        baseline_manifest=tmp_path / "baseline.json", candidate_manifest=tmp_path / "candidate.json",
        transition_manifest=None, environment=tmp_path / "environment.json", image_id="sha256:" + "1" * 64,
    )


def make_snapshot(root, manifest, sha):
    source = Path("custom_components/apple_find/backend/native_items.py")
    (root / source).parent.mkdir(parents=True)
    (root / source).write_bytes(b"synthetic")
    manifest.write_text(json.dumps({"sha": sha, "files": {source.as_posix(): sha256(b"synthetic").hexdigest()}}))


def test_regression_fails_closed(tmp_path, monkeypatch, capsys):
    args = setup_args(tmp_path)
    make_snapshot(args.baseline_dir, args.baseline_manifest, args.baseline_sha)
    make_snapshot(args.candidate_dir, args.candidate_manifest, args.candidate_sha)
    monkeypatch.setattr(gate, "load_policy", lambda: {"status": "uncalibrated"})
    monkeypatch.setattr(gate.os, "getuid", lambda: args.out.parent.stat().st_uid or 1000)
    if args.out.parent.stat().st_uid == 0:
        # Docker's legacy pytest starts as root. The regression runtime itself must reject root.
        monkeypatch.setattr(gate.os, "getuid", lambda: 0)
        with pytest.raises(gate.CheckFailed, match="requires_nonroot"):
            gate.run_regression(args)
        monkeypatch.setattr(gate, "output_directory", lambda _: None)
    assert gate.run_regression(args) == 1
    evidence = gate.read_json(args.out)
    assert evidence["status"] == "POLICY_UNCALIBRATED"
    assert args.out.stat().st_mode & 0o777 == 0o600

    def worker_leaks(*_args, **_kwargs):
        raise RuntimeError("private-worker-secret")

    assert gate.execute_gate(args, "regression", worker_leaks) == 1
    assert gate.read_json(args.out)["status"] == "ERROR"
    assert "private-worker-secret" not in args.out.read_text() + capsys.readouterr().err

    session = gate.GateSession(args, {"environment": {"fingerprint_sha256": "a", "local_image_id": "same"}})
    for timeout in (True, False):
        def failed_worker(command, *, timeout=None):
            if expired:
                raise subprocess.TimeoutExpired(command, timeout, output="private-stdout", stderr="private-stderr")
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                "status": "PASS", "identity": {"fingerprint_sha256": "a", "local_image_id": "other"},
            }))
        expired = timeout
        monkeypatch.setattr(gate, "run_worker_process", failed_worker)
        with pytest.raises(gate.GateFailure) as error:
            session.sample(args.baseline_dir, "s2", "verify", "A", "same-generation", 1)
        assert error.value.status == ("TIMEOUT" if expired else "ENV_UNRECOGNIZED")
        assert "private-" not in str(error.value)

    (args.baseline_dir / "extra.py").write_text("unexpected")
    with pytest.raises(gate.GateFailure) as error:
        gate.checked_snapshot(args.baseline_dir, args.baseline_manifest, args.baseline_sha, "A")
    assert error.value.status == "INVALID_BASELINE"

    bad = timing(cpu=0)
    for cpu in (0, -1, float("nan")):
        bad["rounds"][0]["process_time_ns"] = cpu
        for role, status in (("A", "INVALID_BASELINE"), ("B", "INVALID_CANDIDATE")):
            with pytest.raises(gate.GateFailure) as error:
                gate.gate_timing_sample("s2", 1, bad, role, "a" * 64)
            assert error.value.status == status
    with pytest.raises(gate.GateFailure, match="short_baseline"):
        block("ABBA", 4_999_999, 1_000_000)
    with pytest.raises(gate.CheckFailed, match="timing_fixture_mismatch"):
        gate.gate_timing_sample("s2", 1, timing(), "A", "b" * 64)


def test_drift_replaces_only_invalid_blocks_in_original_direction(tmp_path, monkeypatch):
    args = setup_args(tmp_path)
    session = gate.GateSession(args, {"timing": {}})
    for invalids, expected in (({1}, "PASS"), ({1, 2}, "PASS"), ({1, 2, 3}, "INCONCLUSIVE")):
        def test_block(roots, scenario, multiplier, fixture_sha, result, **options):
            data = block(result["order"], 20_000_000,
                         (800_000, 1_000_000) if result["index"] in invalids else 21_000_000)
            result.update(data)

        monkeypatch.setattr(session, "time_block", test_block)
        assert session.time_scenario((args.baseline_dir, args.candidate_dir), "s2", 1, "a" * 64) == expected
        measured = session.evidence["timing"]["s2"]["blocks"]
        assert [row["replaces"] for row in measured] == [None] * 6 + sorted(invalids)[:2]
        for extra in measured[6:]:
            assert extra["order"] == measured[extra["replaces"] - 1]["order"]
        assert len(measured) <= gate.MAX_BLOCKS


def test_failed_equivalence_or_count_never_starts_timing(tmp_path, monkeypatch):
    args = setup_args(tmp_path)
    for fault, reason in (("output", "equivalence_mismatch"), ("count", "counter_regression")):
        session = gate.GateSession(args, {"verification": {}, "timing": {}})

        def sample(root, scenario, mode, role, profile, multiplier, **options):
            assert mode == "verify"
            run = verify_scenario(scenario)
            if role == "B" and scenario == "s2":
                if fault == "output":
                    run["rounds"][1]["item_keys"] = "altered"
                else:
                    run["rounds"][1]["counts"]["from_json_calls"] = 1
            return run, 10

        monkeypatch.setattr(session, "sample", sample)
        with pytest.raises(gate.GateFailure, match=reason):
            session.run(1)
        assert session.evidence["stage"] == "verify"
        assert session.evidence["scenario"] == "s2"
        assert session.evidence["timing"] == {}


def test_policy_checks_stable_environment_and_current_image_independently(tmp_path, monkeypatch):
    args = setup_args(tmp_path)
    stable = {"requirements_txt_sha256": "first", "dockerfile_sha256": "first", "installed_packages": {"pkg": "2"}}
    expected = {
        "stable_fingerprint": stable, "fingerprint_sha256": "known", "local_image_id": args.image_id,
        "runtime_evidence": {"install_mode": "locked", "platform": "linux", "machine": "x86_64",
                             "cpu_count": 4, "home": "private-home"},
    }
    actual = deepcopy(expected)
    gate.save_evidence(args.environment, expected)
    probe = SimpleNamespace(
        RECIPE_FILES={},
        collect_environment=lambda **_kw: actual,
        verify_environment=lambda reference, current, **_kw: {
            "status": "PASS" if reference == current else "FAIL", "fingerprint_sha256": "known",
        },
    )
    monkeypatch.setattr(gate, "runtime_probe", lambda: probe)
    assert "private" not in json.dumps(gate.check_job_environment(args, {"environment": stable},
                                                                  args.candidate_dir, use_policy=True))
    for key in stable:
        changed = deepcopy(stable)
        changed[key] = "changed"
        with pytest.raises(gate.GateFailure) as error:
            gate.check_job_environment(args, {"environment": changed}, args.candidate_dir, use_policy=True)
        assert error.value.status == "ENV_UNRECOGNIZED"

    current = "sha256:" + "2" * 64
    actual["local_image_id"] = current
    with pytest.raises(gate.GateFailure, match="locked_environment_mismatch"):
        gate.check_job_environment(args, {"environment": stable}, args.candidate_dir, use_policy=True)
    args.image_id = current
    gate.save_evidence(args.environment, actual)
    assert gate.check_job_environment(args, {"environment": stable}, args.candidate_dir, use_policy=True)[
        "local_image_id"
    ] == current
