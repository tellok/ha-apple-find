"""Exercise the host-side item polling CI contract without a Docker dependency."""

from hashlib import sha1, sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import time
from types import SimpleNamespace

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/item_polling_ci.py"
SPEC = importlib.util.spec_from_file_location("item_polling_ci", SCRIPT)
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

BASE = "a" * 40
CANDIDATE = "b" * 40
IMAGE = "sha256:" + "c" * 64
ENVIRONMENT = {"python_version": "3.14.11"}
ENVIRONMENT_SHA = ci.canonical_digest(ENVIRONMENT)
FIXTURE = "d" * 64
START = "2026-12-18T12:00:00+00:00"


@pytest.fixture
def snapshot_fixture(tmp_path, monkeypatch):
    repo = tmp_path / "repository"
    repo.mkdir()
    (repo / "tracked").write_text("dirty checkout")
    (repo / "untracked").write_text("private")

    def install(fault=None):
        object_id = sha1(b"blob 8\0original", usedforsecurity=False).hexdigest()

        def git_call(root, *args, env=None, stdout=None):
            assert root == repo
            if args[0] == "rev-parse":
                assert args == ("rev-parse", "--verify", f"{BASE}^{{commit}}")
                return BASE.encode() + b"\n"
            if args[0] == "ls-tree":
                assert args[-1] == BASE
                mode = "120000" if fault == "symlink" else "100755"
                return f"{mode} blob {object_id}\ttracked\0".encode()
            assert args == ("archive", BASE)
            with tarfile.open(fileobj=stdout, mode="w") as archive:
                if fault != "export-ignore":
                    data = b"modified" if fault == "export-subst" else b"original"
                    info = tarfile.TarInfo("tracked")
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))

        monkeypatch.setattr(ci, "git", git_call)
        return repo

    return install


def test_snapshot_uses_exact_commit_and_preserves_executable(snapshot_fixture, tmp_path):
    repository = snapshot_fixture()
    source = repository / "tracked"
    exported = tmp_path / "exported"
    manifest = ci.snapshot(repository, exported, BASE)
    assert manifest == {"sha": BASE, "files": {"tracked": sha256(b"original").hexdigest()}}
    assert (exported / "tracked").read_text() == "original"
    assert source.read_text() == "dirty checkout"
    assert (exported / "tracked").stat().st_mode & 0o111 == 0o111
    assert sorted(path.name for path in exported.iterdir()) == ["tracked"]


@pytest.mark.parametrize("fault", ["symlink", "export-ignore", "export-subst"])
def test_snapshot_rejects_any_unfaithful_export(snapshot_fixture, tmp_path, fault):
    repository = snapshot_fixture(fault)
    with pytest.raises(ValueError, match="unsafe Git tree|incomplete Git archive|blob mismatch"):
        ci.snapshot(repository, tmp_path / "exported", BASE)


def test_fetch_requests_only_fixed_public_sha(tmp_path, monkeypatch):
    calls = []

    def git_call(repo, *args, env=None):
        calls.append((repo, args, env))
        if args[0] == "rev-parse":
            return ci.PERF_BASE.encode() + b"\n"
        return b""

    monkeypatch.setenv("GITHUB_TOKEN", "unused-private-token")
    monkeypatch.setattr(ci, "git", git_call)
    repo, env = ci.fetch_performance_base(tmp_path)
    assert repo == tmp_path / "public-base"
    assert calls[1] == (repo, ("-c", "credential.helper=", "fetch", "--quiet", "--no-tags", "--depth=1",
                              ci.SOURCE_URL, ci.PERF_BASE), env)
    assert calls[2][1] == ("rev-parse", "--verify", f"{ci.PERF_BASE}^{{commit}}")
    assert env["GIT_TERMINAL_PROMPT"] == "0" and "GITHUB_TOKEN" not in env


def selected_baseline(transition, present=True):
    return {
        "status": "SELECTED", "event": "push", "event_base": BASE, "candidate": CANDIDATE,
        "perf_base": ci.PERF_BASE if transition else BASE,
        "transition_sha": ci.PERF_BASE if transition else None, "perf_base_present": present,
        "source": "push-before", "coverage": "whole-push", "reason": "before-is-ancestor",
        "generation": "old-transition" if transition else "same-generation",
        "generation_reason": "old-five-paths" if transition else "current-ancestor",
    }


def sample(row, role):
    return {"role": role, "rounds": [row for _ in range(11)], "fixture_sha256": FIXTURE,
            "worker_elapsed_ns": 10, "fast_candidate": False, "hot_cpu_ns": 10}


def verification_sample(scenario, profile):
    row = {"now_r": START, "counts": {"sk_kdf_calls": 1}, "reports": [], "load_sha256": FIXTURE,
           "requests": 0, "pages": 0}
    if scenario == "s2" and profile == "same-generation":
        row["capacities"] = []
    return {"rounds": [row] * (1 if scenario == "s1" else 11), "fixture_sha256": FIXTURE,
            "worker_elapsed_ns": 10, "counter_probe": {"sk_kdf_calls": 1}}


def driver_report(metadata, status="PASS", stage="complete"):
    selected = metadata["selection"]
    report = {
        "schema_version": 2, "profile": "regression", "policy_version": "v3",
        "status": status, "stage": stage, "elapsed_ns": 1,
        "driver_sha256": metadata["driver_sha256"], "policy_sha256": metadata["policy_sha256"],
        "snapshots": metadata["snapshots"], "event_base": selected["event_base"],
        "perf_base": selected["perf_base"], "candidate_sha": selected["candidate"],
        "verification": {}, "timing": {}, **metadata["runner"],
    }
    if status != "PASS":
        report["reason"] = "counter_regression"
        return report

    report["source_differences_sha256"] = {"event": "5" * 64, "performance": "7" * 64}
    report["s2_multiplier"] = 1
    report["environment"] = {
        "local_image_id": IMAGE, "stable_fingerprint": ENVIRONMENT, "fingerprint_sha256": ENVIRONMENT_SHA,
        "runtime": {"machine": "x86_64", "cpu_count": 4},
    }
    profiles = ["same-generation"]
    if selected["transition_sha"]:
        profiles.insert(0, "old-transition")
    for profile in profiles:
        report["verification"][profile] = {
            scenario: {
                "status": "PASS", "differences": [],
                "samples": {role: verification_sample(scenario, profile) for role in "AB"},
            } for scenario in ci.SCENARIOS
        }
    ratio = {"numerator": 1, "denominator": 1}
    zero = {"numerator": 0, "denominator": 1}
    for scenario in ci.TIMED:
        report["timing"][scenario] = {
            "blocks": [{"valid": True, "order": order, "index": index, "replaces": None,
                        "drift": {"A": zero, "B": zero}, "ratio": ratio, "change_percent": zero,
                        "samples": [sample({"now_r": START, "process_time_ns": 1, "perf_counter_ns": 1}, role)
                                    for role in order]}
                       for index, order in enumerate(("ABBA", "BAAB") * 3, 1)],
            "summary": {"status": "PASS", "q1": ratio, "median": ratio, "q3": ratio, "relative_iqr": zero,
                        "valid_blocks": {"ABBA": 3, "BAAB": 3}, "reason": "upper_quartile_within_threshold"},
        }
    return report


@pytest.fixture
def simulate(tmp_path, monkeypatch):
    def install(*, transition=False, present=True, fault=None):
        root = tmp_path / "item-polling-run"
        output = tmp_path / "item-polling-upload"
        calls = []
        monkeypatch.setenv("GITHUB_RUN_ID", "13")
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
        monkeypatch.setenv("GITHUB_JOB", "validate")
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "github-summary.md"))

        def command(args, **_kwargs):
            if args[0] == "node":
                assert args[1] == ".github/scripts/item-polling-base.cjs"
                return SimpleNamespace(returncode=0, stdout=json.dumps(selected_baseline(transition, present)).encode())
            assert args[:4] == ["docker", "image", "inspect", "apple-find-tests"]
            return SimpleNamespace(returncode=0, stdout=IMAGE.encode() + b"\n")

        def prepare(repo, root, role, sha, *, env=None):
            if role == "P" and not present:
                assert repo == root / "public-base" and env == {"GIT_TERMINAL_PROMPT": "0"}
            destination = root / role
            (destination / "scripts").mkdir(parents=True)
            (destination / ci.DRIVER).write_text("fixture driver\n")
            (destination / ci.POLICY).write_text('{"s2_multiplier": 1}')
            return {"sha": sha, "manifest_sha256": "f" * 64}

        def docker(_root, image, args, _deadline, *, phase):
            assert image == IMAGE
            calls.append((phase, args))
            if phase == "environment":
                if fault == "environment":
                    return 1
                ci.write_json(root / "reports" / "environment.json", {
                    "local_image_id": IMAGE, "fingerprint_sha256": ENVIRONMENT_SHA,
                    "stable_fingerprint": ENVIRONMENT,
                    "runtime_evidence": {"uid": os.getuid(), "home": "private", "install_mode": "locked"},
                })
                return 0
            if phase == "self_check":
                return int(fault == "self-check")
            metadata = ci.load_json((root / "result.json").read_bytes())
            path = root / "reports" / "regression.json"
            if fault == "timeout":
                report = driver_report(metadata, "RUNNING", "verify")
                del report["reason"]
                del report["elapsed_ns"]
                ci.write_json(path, report)
                raise ci.GateError("TIMEOUT", "regression_container_budget")
            if fault == "missing":
                return 0
            if fault == "nonzero":
                ci.write_json(path, driver_report(metadata, "VERIFICATION_FAILED", "verify"))
                return 1
            report = driver_report(metadata)
            if fault == "incomplete":
                del report["verification"]["same-generation"]["s3b"]
            ci.write_json(path, report)
            if fault == "corrupt":
                path.write_text('{"status":')
            if fault == "permission":
                path.chmod(0o644)
            if fault == "leak":
                report["verification"]["same-generation"]["s1"]["samples"]["A"]["rounds"][0]["requests"] = (
                    "private/customer/path"
                )
                ci.write_json(path, report)
            return int(fault == "mismatch")

        monkeypatch.setattr(ci, "command", command)
        monkeypatch.setattr(ci, "prepare_snapshot", prepare)
        monkeypatch.setattr(ci, "docker_run", docker)
        if not present:
            monkeypatch.setattr(ci, "fetch_performance_base",
                                lambda root: (root / "public-base", {"GIT_TERMINAL_PROMPT": "0"}))
        return root, output, calls

    return install


@pytest.mark.parametrize(("transition", "present"), [(False, True), (True, True), (True, False)])
def test_run_and_collect_bind_exact_selection(simulate, transition, present):
    root, output, calls = simulate(transition=transition, present=present)
    assert ci.run(root) == 0
    assert ci.collect(root, output) == 0
    assert [phase for phase, _ in calls] == ["environment", "self_check", "regression"]
    args = calls[-1][1]
    assert args[args.index("--baseline-sha") + 1] == BASE
    assert args[args.index("--candidate-sha") + 1] == CANDIDATE
    assert ("--transition-dir" in args) == transition
    report = json.loads((output / "regression.json").read_bytes())
    assert report["event_base"] == BASE and report["candidate_sha"] == CANDIDATE
    assert report["perf_base"] == (ci.PERF_BASE if transition else BASE)
    assert ("old-transition" in report["verification"]) == transition
    assert report["environment"]["fingerprint_sha256"] == ENVIRONMENT_SHA
    assert "stable_fingerprint" not in report["environment"]
    result = json.loads((output / "result.json").read_bytes())
    assert result["archived_report_sha256"] == sha256((output / "regression.json").read_bytes()).hexdigest()
    assert {path.name for path in output.iterdir()} == {"regression.json", "result.json", "summary.md"}
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in output.iterdir())


@pytest.mark.parametrize(("fault", "status", "collect_code", "has_report"), [
    ("environment", "ENV_UNRECOGNIZED", 0, False),
    ("self-check", "SELF_CHECK_FAILED", 0, False),
    ("timeout", "TIMEOUT", 0, True),
    ("nonzero", "VERIFICATION_FAILED", 0, True),
    ("missing", "INVALID_EVIDENCE", 1, False),
    ("corrupt", "INVALID_EVIDENCE", 1, False),
    ("mismatch", "INVALID_EVIDENCE", 1, False),
    ("incomplete", "INVALID_EVIDENCE", 1, False),
    ("permission", "INVALID_EVIDENCE", 1, False),
    ("leak", "INVALID_EVIDENCE", 1, False),
])
def test_run_failure_propagates_and_collect_keeps_only_safe_evidence(simulate, fault, status, collect_code,
                                                                   has_report):
    root, output, calls = simulate(fault=fault)
    assert ci.run(root) == 1
    result = json.loads((root / "result.json").read_bytes())
    assert result["status"] == status
    if fault == "mismatch":
        assert result["reason"] == "driver_exit_status_mismatch"
    assert ci.collect(root, output) == collect_code
    assert (output / "regression.json").is_file() == has_report
    assert status in (output / "summary.md").read_text()
    assert f"**{status}**" in (root.parent / "github-summary.md").read_text()
    if fault == "environment":
        assert len(calls) == 1
    if fault == "self-check":
        assert len(calls) == 2


@pytest.mark.parametrize("fault", ["modified", "symlink", "hardlink", "symlink-reports"])
def test_collect_rejects_replaced_report(simulate, fault):
    root, output, _ = simulate()
    assert ci.run(root) == 0
    path = root / "reports" / "regression.json"
    if fault == "modified":
        path.write_text(path.read_text() + "\n")
    elif fault == "symlink-reports":
        directory = path.parent.rename(root / "moved-reports")
        path.parent.symlink_to(directory, target_is_directory=True)
    else:
        moved = path.rename(root / "unrelated.json")
        if fault == "symlink":
            path.symlink_to(moved)
        else:
            os.link(moved, path)
    assert ci.collect(root, output) == 1
    assert not (output / "regression.json").exists()
    assert "INVALID_EVIDENCE" in (output / "summary.md").read_text()


def test_docker_timeout_removes_only_its_own_offline_container(tmp_path, monkeypatch):
    calls = []
    (tmp_path / "P").mkdir()
    monkeypatch.setenv("GITHUB_TOKEN", "unused-private-token")

    def command(args, **kwargs):
        calls.append((args, kwargs))
        if args[1] == "run":
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(ci, "command", command)
    with pytest.raises(ci.GateError, match="regression_container_budget") as caught:
        ci.docker_run(tmp_path, IMAGE, ["python", "-B", ci.DRIVER], time.monotonic() + 1, phase="regression")
    assert caught.value.status == "TIMEOUT"
    args = calls[0][0]
    name = args[args.index("--name") + 1]
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    assert "--pull=never" in args and IMAGE in args
    assert str(tmp_path / "B/scripts") + ":/driver/scripts:ro" in args
    assert str(tmp_path / "P") + ":/p:ro" in args
    assert str(tmp_path / "identity") + ":/identity:ro" in args
    assert not any("GITHUB_TOKEN" in argument for argument in args)
    assert calls[1][0] == ["docker", "rm", "-f", name]
    assert calls[2][0] == ["docker", "container", "ls", "--all", "--filter", f"name=^/{name}$", "--quiet"]


def test_cli_rejects_root_before_creating_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(ci.sys, "argv", [str(SCRIPT), "run"])
    monkeypatch.setattr(ci.os, "getuid", lambda: 0)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    assert ci.main() == 1
    assert list(tmp_path.iterdir()) == []
