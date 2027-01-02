"""Run the offline item polling gate and collect its public evidence."""

import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

PERF_BASE = "5fe5c80111170170799cf32388f3af9888901d3b"
SOURCE_URL = "https://github.com/tellok/ha-apple-find.git"
DRIVER = "scripts/benchmark_item_polling.py"
POLICY = "scripts/item_polling_policy.json"
SCENARIOS = ("s1", "s2", "s3a", "s3b")
TIMED = ("s2", "s3a")
RUN_VARS = {
    "GITHUB_RUN_ID": ("run_id", r"[0-9]+"),
    "GITHUB_RUN_ATTEMPT": ("run_attempt", r"[0-9]+"),
    "GITHUB_JOB": ("job", r"[A-Za-z0-9_-]+"),
    "ImageOS": ("runner_image_os", r"[A-Za-z0-9_.-]+"),
    "ImageVersion": ("runner_image_version", r"[A-Za-z0-9_.-]+"),
    "RUNNER_OS": ("runner_os", r"[A-Za-z0-9_.-]+"),
    "RUNNER_ARCH": ("runner_arch", r"[A-Za-z0-9_.-]+"),
}
STATUSES = {
    "PASS", "INVALID_BASELINE", "INVALID_CANDIDATE", "ENV_UNRECOGNIZED", "TIMEOUT",
    "POLICY_UNCALIBRATED", "WORKER_ERROR", "VERIFICATION_FAILED", "INVALID_EVIDENCE",
    "REGRESSION", "INCONCLUSIVE", "SELF_CHECK_FAILED", "ERROR",
}
RESULT_KEYS = {
    "schema_version", "status", "stage", "reason", "runner", "selection", "snapshots", "image_id",
    "environment_sha256", "driver_sha256", "policy_sha256", "s2_multiplier", "driver_exit_code",
    "report_sha256", "driver_stage", "elapsed_ns",
}


class GateError(Exception):
    def __init__(self, status, reason):
        self.status = status
        self.reason = reason
        super().__init__(reason)


def require(condition, reason, status="INVALID_EVIDENCE"):
    if not condition:
        raise GateError(status, reason)


def matches(value, expression):
    return isinstance(value, str) and re.fullmatch(expression, value) is not None


def is_sha(value):
    return matches(value, r"(?!0{40})[0-9a-f]{40}")


def canonical_digest(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def no_duplicates(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON keys")
    return result


def reject_constant(_value):
    raise ValueError("non-finite JSON constant")


def load_json(data):
    result = json.loads(data, object_pairs_hook=no_duplicates, parse_constant=reject_constant)
    require(isinstance(result, dict), "invalid_json_type")
    return result


def write_private(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def write_json(path, data):
    write_private(path, (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode())


def private_dir(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.getuid(), "unsafe_evidence_directory")


def read_private(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1, "unsafe_evidence_file")
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW)) as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "evidence_file_replaced")
        return stream.read()


def command(args, *, capture=False, timeout=30, stdout=subprocess.DEVNULL, env=None):
    return subprocess.run(
        args, stdout=subprocess.PIPE if capture else stdout,
        stderr=subprocess.DEVNULL, timeout=timeout, check=False, env=env,
    )


def git(repo, *args, env=None, stdout=None):
    result = command(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        capture=stdout is None, stdout=stdout,
        env={**(os.environ if env is None else env), "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"},
    )
    if result.returncode:
        raise ValueError("git command failed")
    return result.stdout


def require_commit(repo, sha, *, env=None):
    if not is_sha(sha) or git(repo, "rev-parse", "--verify", f"{sha}^{{commit}}", env=env).strip() != sha.encode():
        raise ValueError("commit identity mismatch")


def snapshot(repo, destination, sha, *, env=None):
    """Export raw Git blobs, rejecting archive omissions and substitutions."""
    require_commit(repo, sha, env=env)
    entries = {}
    for row in git(repo, "ls-tree", "-rz", "--full-tree", sha, env=env).split(b"\0")[:-1]:
        header, filename = row.split(b"\t", 1)
        mode, kind, oid = header.split()
        name = filename.decode()
        path = PurePosixPath(name)
        if (mode not in {b"100644", b"100755"} or kind != b"blob" or path.is_absolute()
                or path.as_posix() != name or {".git", ".."}.intersection(path.parts)):
            raise ValueError("unsafe Git tree entry")
        entries[name] = (oid, mode)

    destination.mkdir(mode=0o700)
    files = {}
    with tempfile.TemporaryFile(dir=destination.parent) as stream:
        git(repo, "archive", sha, env=env, stdout=stream)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            for member in archive:
                if member.isdir():
                    continue
                if not member.isfile() or member.name not in entries or member.name in files:
                    raise ValueError("unexpected Git archive entry")
                with archive.extractfile(member) as blob:
                    data = blob.read()
                oid = sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest().encode()
                wanted_oid, mode = entries[member.name]
                if oid != wanted_oid:
                    raise ValueError("Git archive blob mismatch")
                path = destination / member.name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                path.chmod(int(mode, 8) & 0o777)
                files[member.name] = sha256(data).hexdigest()
    if files.keys() != entries.keys():
        raise ValueError("incomplete Git archive")
    return {"sha": sha, "files": files}


def prepare_snapshot(repo, root, slot, sha, *, env=None):
    try:
        manifest = snapshot(repo, root / slot, sha, env=env)
        write_json(root / "identity" / f"{slot}.json", manifest)
    except (OSError, ValueError, tarfile.TarError) as error:
        raise GateError("INVALID_CANDIDATE" if slot == "B" else "INVALID_BASELINE",
                        "snapshot_export_failed") from error
    return {"sha": sha, "manifest_sha256": canonical_digest(manifest)}


def fetch_performance_base(root):
    # The fixed public fetch uses a separate object store and no checkout credentials.
    repo = root / "public-base"
    repo.mkdir(mode=0o700)
    env = {
        "PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        git(repo, "init", "--quiet", env=env)
        git(repo, "-c", "credential.helper=", "fetch", "--quiet", "--no-tags", "--depth=1",
            SOURCE_URL, PERF_BASE, env=env)
        require_commit(repo, PERF_BASE, env=env)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise GateError("INVALID_BASELINE", "fixed_performance_base_unavailable") from error
    return repo, env


def select_baseline():
    result = command(["node", ".github/scripts/item-polling-base.cjs"], capture=True, timeout=60)
    require(result.returncode == 0, "baseline_selection_failed", "INVALID_BASELINE")
    try:
        selected = load_json(result.stdout)
    except (ValueError, GateError) as error:
        raise GateError("INVALID_BASELINE", "invalid_baseline_selection") from error
    base, candidate = selected.get("event_base"), selected.get("candidate")
    transition = selected.get("transition_sha")
    require(selected.get("status") == "SELECTED" and is_sha(base) and is_sha(candidate)
            and base != candidate and "transition_sha" in selected
            and selected.get("perf_base") == (transition or base)
            and selected.get("generation") == ("old-transition" if transition else "same-generation")
            and type(selected.get("perf_base_present")) is bool
            and (transition == PERF_BASE != candidate or (transition is None and selected["perf_base_present"])),
            "unexpected_baseline_selection", "INVALID_BASELINE")
    fields = ("event", "source", "coverage", "reason", "generation_reason")
    require(all(matches(selected.get(field), r"[a-z][a-z0-9-]{0,63}") for field in fields),
            "invalid_selection_evidence")
    evidence = {key: selected[key] for key in (*fields, "generation", "event_base", "candidate",
                                               "perf_base", "transition_sha", "perf_base_present")}
    if "push" in selected:
        push = selected["push"]
        require(isinstance(push, dict) and (is_sha(push.get("before")) or push.get("before") == "0" * 40)
                and all(type(push.get(key)) is bool for key in ("created", "forced"))
                and (push.get("default_sha") is None or is_sha(push["default_sha"]))
                and (push.get("fallback_reason") is None
                     or matches(push["fallback_reason"], r"[a-z-]{1,64}")), "invalid_push_evidence")
        evidence["push"] = {key: push.get(key) for key in ("before", "created", "forced",
                                                           "default_sha", "fallback_reason")}
    return evidence


def run_identity():
    return {key: value for variable, (key, pattern) in RUN_VARS.items()
            if matches(value := os.environ.get(variable), pattern) and len(value) <= 80}


def docker_run(root, image, arguments, deadline, *, phase):
    name = f"apple-find-item-polling-{uuid.uuid4().hex}"
    args = ["docker", "run", "--rm", "--pull=never", "--name", name, "--network", "none",
            "--platform", "linux/amd64", "--user", f"{os.getuid()}:{os.getgid()}",
            "--workdir", "/driver", "--env", f"APPLE_FIND_IMAGE_ID={image}",
            "--env", "HOME=/bench-home", "--env", "TMPDIR=/bench-tmp",
            "--env", "TZ=UTC", "--env", "PYTHONHASHSEED=0"]
    identity = run_identity()
    for variable, (key, _) in RUN_VARS.items():
        if key in identity:
            args.extend(["--env", f"{variable}={identity[key]}"])
    mounts = [
        ("A", "/a", "ro"), ("B", "/b", "ro"), ("B/scripts", "/driver/scripts", "ro"),
        ("identity", "/identity", "ro"), ("reports", "/reports", "rw"),
        ("home", "/bench-home", "rw"), ("tmp", "/bench-tmp", "rw"),
    ]
    if (root / "P").is_dir():
        mounts.append(("P", "/p", "ro"))
    for source, target, mode in mounts:
        args.extend(["--volume", f"{root / source}:{target}:{mode}"])
    remaining = deadline - time.monotonic()
    require(remaining > 0, "container_budget", "TIMEOUT")
    try:
        return command([*args, image, *arguments], timeout=remaining).returncode
    except subprocess.TimeoutExpired:
        try:
            command(["docker", "rm", "-f", name], timeout=5)
            running = command(
                ["docker", "container", "ls", "--all", "--filter", f"name=^/{name}$", "--quiet"],
                capture=True, timeout=5,
            )
            require(running.returncode == 0 and not running.stdout.strip(),
                    "container_timeout_cleanup_failed", "TIMEOUT")
        except (OSError, subprocess.TimeoutExpired):
            raise GateError("TIMEOUT", "container_timeout_cleanup_failed") from None
        raise GateError("TIMEOUT", f"{phase}_container_budget") from None


# These fields are emitted by the driver's public report. Private probes, requests,
# state, environments and command output are never copied to the upload directory.
REPORT_KEYS = {
    "schema_version", "policy_version", "profile", "status", "stage", "reason", "elapsed_ns",
    "driver_sha256", "policy_sha256", "s2_multiplier", "verification", "timing", "snapshots",
    "source_differences_sha256", "event_base", "perf_base", "candidate_sha", "environment",
    "generation_profile", "scenario", *(key for key, _ in RUN_VARS.values()),
}
NESTED_KEYS = set("""
    same-generation old-transition s1 s2 s3a s3b A B P ABBA BAAB event performance sha
    manifest_sha256 fingerprint_sha256 local_image_id runtime machine platform cpu_count
    cpu_max memory_max cpu_model samples pending_role differences counts status
    fixture_sha256 counter_probe rounds worker_elapsed_ns now_r reports requests pages
    load_sha256 capacities primary_tier0 primary_tier1 primary_hash secondary_tier0
    secondary_tier1 secondary_hash len cap declared_cap evictions dilutions baseline
    candidate gates warmup_counts baseline_invariant_regressed candidate_invariants count_gates
    from_json_calls sk_kdf_calls diversify_kdf_calls ec_derive_calls cache_hash_hits
    cache_hash_misses cache_sk_exact_hits cache_sk_anchor_hits cache_sk_inserts cache_sk_skips
    cache_sk_evictions keypair_resolve_calls batch_keypair_reuses kdf_calls_total hash_hit_rate
    round field blocks index order replaces valid drift ratio change_percent numerator denominator
    role hot_cpu_ns fast_candidate process_time_ns perf_counter_ns summary reason valid_blocks
    median q1 q3 relative_iqr
""".split())
SAFE_TEXT = r"[A-Za-z0-9 .@()/+_:\-]{1,160}"
VERIFY_ROUND = {"now_r", "counts", "reports", "load_sha256", "requests", "pages"}
TIME_ROUND = {"now_r", "process_time_ns", "perf_counter_ns"}


def check_public_tree(value, field=None):
    if isinstance(value, dict):
        require(value.keys() <= NESTED_KEYS, "unrecognized_report_field")
        for key, item in value.items():
            check_public_tree(item, key)
    elif isinstance(value, list):
        for item in value:
            check_public_tree(item, field)
    elif isinstance(value, str):
        if field == "now_r":
            allowed = matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")
        elif field in {"cpu_model", "platform", "machine", "cpu_max", "memory_max"}:
            allowed = matches(value, SAFE_TEXT)
        elif field == "policy_version":
            allowed = value == "v3"
        elif field == "local_image_id":
            allowed = matches(value, r"sha256:[0-9a-f]{64}")
        elif field in {"event_base", "perf_base", "candidate_sha", "sha"}:
            allowed = is_sha(value)
        elif field is not None and (field.endswith("_sha256") or field in {"event", "performance"}):
            allowed = matches(value, r"[0-9a-f]{64}")
        elif field in {
            "status", "stage", "reason", "profile", "generation_profile", "scenario", "order", "role",
            "pending_role", "field", "baseline_invariant_regressed", *(key for key, _ in RUN_VARS.values()),
        }:
            allowed = matches(value, r"[A-Za-z0-9_.-]{1,80}")
        else:
            allowed = False
        require(allowed, "unsafe_report_value")
    else:
        require(value is None or type(value) in (bool, int), "unsafe_report_value")


def positive_int(value):
    return type(value) is int and value > 0


def exact_value(value):
    return (isinstance(value, dict) and value.keys() == {"numerator", "denominator"}
            and type(value["numerator"]) is int and positive_int(value["denominator"]))


def report_complete(report, metadata):
    selected = metadata["selection"]
    expected_profiles = {"same-generation"} | ({"old-transition"} if selected["transition_sha"] else set())
    verification, timing = report["verification"], report["timing"]
    multiplier = report["s2_multiplier"]
    require(report["stage"] == "complete" and "reason" not in report
            and multiplier == metadata["s2_multiplier"] and type(multiplier) is int
            and set(verification) == expected_profiles and set(timing) == set(TIMED)
            and set(report["source_differences_sha256"]) == {"event", "performance"}
            and all(matches(value, r"[0-9a-f]{64}") for value in report["source_differences_sha256"].values()),
            "incomplete_pass_report")
    for profile, entries in verification.items():
        require(set(entries) == set(SCENARIOS), "incomplete_verification")
        for scenario, entry in entries.items():
            expected = 1 if scenario == "s1" else 11
            if scenario == "s2" and profile == "same-generation":
                expected = 1 + 10 * multiplier
            rounds = VERIFY_ROUND | ({"capacities"} if scenario == "s2" and profile == "same-generation" else set())
            require(entry["status"] == "PASS" and entry["differences"] == []
                    and set(entry["samples"]) == {"A", "B"}
                    and all(len(sample["rounds"]) == expected
                            and set(sample) == {"rounds", "counter_probe", "fixture_sha256", "worker_elapsed_ns"}
                            and sample["counter_probe"] and positive_int(sample["worker_elapsed_ns"])
                            and all(set(row) == rounds for row in sample["rounds"])
                            for sample in entry["samples"].values())
                    and entry["samples"]["A"]["fixture_sha256"] == entry["samples"]["B"]["fixture_sha256"],
                    "incomplete_verification")
    for scenario, entry in timing.items():
        summary = entry["summary"]
        blocks = entry["blocks"]
        fixture = verification["same-generation"][scenario]["samples"]["A"]["fixture_sha256"]
        require(summary["status"] == "PASS" and set(summary) >= {
                    "q1", "median", "q3", "relative_iqr", "valid_blocks", "reason",
                } and summary["valid_blocks"] == {"ABBA": 3, "BAAB": 3}
                and all(exact_value(summary[key]) for key in ("q1", "median", "q3", "relative_iqr"))
                and 6 <= len(blocks) <= 8
                and Counter(block["order"] for block in blocks if block["valid"]) == {"ABBA": 3, "BAAB": 3},
                "incomplete_timing")
        expected = 1 + 10 * (multiplier if scenario == "s2" else 1)
        for index, block in enumerate(blocks, 1):
            samples = block["samples"]
            require(block["index"] == index and type(block["valid"]) is bool and "replaces" in block
                    and exact_value(block["ratio"]) and exact_value(block["change_percent"])
                    and set(block["drift"]) == {"A", "B"} and all(map(exact_value, block["drift"].values()))
                    and "".join(sample["role"] for sample in samples) == block["order"]
                    and block["order"] in ("ABBA", "BAAB")
                    and all(len(sample["rounds"]) == expected
                            and type(sample["fast_candidate"]) is bool and positive_int(sample["worker_elapsed_ns"])
                            and sample["fixture_sha256"] == fixture
                            and all(set(row) == TIME_ROUND and all(positive_int(row[key])
                                        for key in ("process_time_ns", "perf_counter_ns"))
                                    for row in sample["rounds"])
                            and sample["hot_cpu_ns"] == sum(row["process_time_ns"] for row in sample["rounds"][1:])
                            for sample in samples), "incomplete_timing_samples")


def checked_report(root, metadata, *, partial=False):
    private_dir(root / "reports")
    raw = read_private(root / "reports" / "regression.json")
    report = load_json(raw)
    require(report.keys() <= REPORT_KEYS and report.get("schema_version") == 2
            and report.get("policy_version") == "v3" and report.get("profile") == "regression"
            and report.get("driver_sha256") == metadata["driver_sha256"]
            and report.get("policy_sha256", metadata["policy_sha256"]) == metadata["policy_sha256"]
            and all(report.get(key) == value for key, value in metadata["runner"].items())
            and matches(report.get("stage"), r"[a-z_]{1,64}"), "report_identity_mismatch")
    status = report.get("status")
    require(isinstance(status, str) and status in ({"RUNNING"} if partial else STATUSES), "invalid_report_status")
    identity = metadata["selection"]
    expected = {"event_base": identity["event_base"], "perf_base": identity["perf_base"],
                "candidate_sha": identity["candidate"], "snapshots": metadata["snapshots"]}
    for key, value in expected.items():
        if key in report or status == "PASS":
            require(report.get(key) == value, "report_snapshot_mismatch")
    if "environment" in report:
        environment = report["environment"]
        require(isinstance(environment, dict) and set(environment) == {
                    "local_image_id", "fingerprint_sha256", "stable_fingerprint", "runtime",
                } and environment["local_image_id"] == metadata["image_id"]
                and environment["fingerprint_sha256"] == metadata["environment_sha256"]
                and environment["fingerprint_sha256"] == canonical_digest(environment["stable_fingerprint"]),
                "report_environment_mismatch")
        # The stable hash and runtime describe the locked environment. The raw
        # package inventory and recipe remain in the calibrated policy.
        environment.pop("stable_fingerprint")
        require(set(environment["runtime"]) <= {"machine", "platform", "cpu_count", "cpu_max",
                                                "memory_max", "cpu_model"}, "unsafe_runtime_evidence")
    if not partial:
        require(type(report.get("elapsed_ns")) is int and report["elapsed_ns"] > 0
                and (status == "PASS" or matches(report.get("reason"), r"[a-z][a-z0-9_]{0,80}"))
                and isinstance(report.get("verification"), dict) and isinstance(report.get("timing"), dict),
                "incomplete_final_report")
    if status == "PASS":
        require("environment" in report and "policy_sha256" in report, "incomplete_pass_identity")
        report_complete(report, metadata)
    if "reason" in report:
        require(matches(report.get("reason"), r"[a-z][a-z0-9_]{0,80}"), "unsafe_report_reason")
    for key, value in report.items():
        if key in {"environment", "verification", "timing", "snapshots", "source_differences_sha256"}:
            require(isinstance(value, dict), "invalid_report_section")
        check_public_tree(value, key)
    return report, sha256(raw).hexdigest()


def collect_environment(root, image, deadline):
    probe = (
        "python -B /opt/apple-find/environment.py collect --repo-root /b "
        '--image-id "$APPLE_FIND_IMAGE_ID" --require-non-root '
        "--check-writable /reports --check-writable /bench-home --check-writable /bench-tmp "
        "--probe-atomic-0600 /reports --out /reports/environment.json"
    )
    code = docker_run(root, image, ["sh", "-ec", probe], min(deadline, time.monotonic() + 30),
                      phase="environment")
    require(code == 0, "container_environment_failed", "ENV_UNRECOGNIZED")
    path = root / "reports" / "environment.json"
    try:
        environment = load_json(read_private(path))
    except (OSError, ValueError, GateError) as error:
        raise GateError("ENV_UNRECOGNIZED", "invalid_environment_evidence") from error
    runtime = environment.get("runtime_evidence", {})
    digest = environment.get("fingerprint_sha256")
    require(isinstance(runtime, dict) and environment.get("local_image_id") == image
            and runtime.get("uid") == os.getuid()
            and runtime.get("install_mode") == "locked"
            and matches(digest, r"[0-9a-f]{64}")
            and digest == canonical_digest(environment.get("stable_fingerprint")),
            "environment_identity_mismatch", "ENV_UNRECOGNIZED")
    path.rename(root / "identity" / "environment.json")
    return digest


def execute(root, metadata, deadline):
    metadata["stage"] = "selection"
    selected = metadata["selection"] = select_baseline()
    metadata["stage"] = "snapshots"
    repo = Path.cwd()
    snapshots = metadata["snapshots"] = {}
    snapshots["A"] = prepare_snapshot(repo, root, "A", selected["event_base"])
    snapshots["B"] = prepare_snapshot(repo, root, "B", selected["candidate"])
    if selected["transition_sha"]:
        source, env = (repo, None) if selected["perf_base_present"] else fetch_performance_base(root)
        snapshots["P"] = prepare_snapshot(source, root, "P", PERF_BASE, env=env)

    metadata["stage"] = "environment"
    write_json(root / "result.json", metadata)
    build = command(["docker", "image", "inspect", "apple-find-tests", "--format", "{{.Id}}"], capture=True)
    image = build.stdout.decode().strip()
    require(build.returncode == 0 and matches(image, r"sha256:[0-9a-f]{64}"),
            "locked_image_unavailable", "ENV_UNRECOGNIZED")
    metadata["image_id"] = image
    metadata["environment_sha256"] = collect_environment(root, image, deadline)

    metadata["stage"] = "self-check"
    driver = ["python", "-B", f"/driver/{DRIVER}"]
    metadata["driver_sha256"] = sha256((root / "B" / DRIVER).read_bytes()).hexdigest()
    policy = load_json((root / "B" / POLICY).read_bytes())
    metadata["policy_sha256"] = canonical_digest(policy)
    metadata["s2_multiplier"] = policy.get("s2_multiplier")
    code = docker_run(root, image, [*driver, "self-check"], min(deadline, time.monotonic() + 30),
                      phase="self_check")
    require(code == 0, "driver_self_check_failed", "SELF_CHECK_FAILED")

    metadata["stage"] = "regression"
    write_json(root / "result.json", metadata)
    args = [
        *driver, "regression", "--baseline-dir", "/a", "--baseline-manifest", "/identity/A.json",
        "--baseline-sha", selected["event_base"], "--candidate-dir", "/b",
        "--candidate-manifest", "/identity/B.json", "--candidate-sha", selected["candidate"],
        "--environment", "/identity/environment.json", "--image-id", image, "--out", "/reports/regression.json",
    ]
    if selected["transition_sha"]:
        args.extend(["--transition-dir", "/p", "--transition-manifest", "/identity/P.json"])
    code = metadata["driver_exit_code"] = docker_run(root, image, args, deadline, phase="regression")
    report, fingerprint = checked_report(root, metadata)
    require(code == (0 if report["status"] == "PASS" else 1), "driver_exit_status_mismatch")
    metadata.update(status=report["status"], report_sha256=fingerprint, driver_stage=report["stage"])
    if "reason" in report:
        metadata["reason"] = report["reason"]


def run(root):
    started = time.monotonic()
    root.mkdir(mode=0o700)
    private_dir(root)
    for name in ("identity", "reports", "home", "tmp"):
        (root / name).mkdir(mode=0o700)
    metadata = {"schema_version": 1, "status": "RUNNING", "stage": "initialization", "runner": run_identity()}
    write_json(root / "result.json", metadata)
    try:
        require(metadata["runner"].keys() >= {"run_id", "run_attempt", "job"}, "missing_runner_identity")
        execute(root, metadata, started + 13 * 60)
    except GateError as error:
        metadata.update(status=error.status, reason=error.reason)
    except subprocess.TimeoutExpired:
        metadata.update(status="TIMEOUT", reason="host_command_budget")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        metadata.update(status="INVALID_EVIDENCE", reason="invalid_or_missing_gate_data")
    finally:
        metadata["elapsed_ns"] = int((time.monotonic() - started) * 1_000_000_000)
        write_json(root / "result.json", metadata)
    print(f"Item polling gate: {metadata['status']} ({metadata['stage']})")
    return int(metadata["status"] != "PASS")


def collect(root, output):
    output.mkdir(mode=0o700)
    private_dir(output)
    report, result, invalid = None, {}, False
    try:
        private_dir(root)
        result = load_json(read_private(root / "result.json"))
        require(result.keys() <= RESULT_KEYS and result.get("schema_version") == 1 and result.get("status") in STATUSES
                and result.get("runner") == run_identity()
                and positive_int(result.get("elapsed_ns"))
                and matches(result.get("stage"), r"[a-z-]{1,64}")
                and (result["status"] == "PASS" or matches(result.get("reason"), r"[a-z][a-z0-9_]{0,80}")),
                "invalid_run_result")
        if result.get("report_sha256"):
            report, fingerprint = checked_report(root, result)
            require(fingerprint == result["report_sha256"] and report["status"] == result["status"]
                    and report["stage"] == result["driver_stage"]
                    and report.get("reason") == result.get("reason")
                    and result["driver_exit_code"] == (0 if report["status"] == "PASS" else 1),
                    "report_changed_after_run")
        elif result["status"] == "TIMEOUT" and result["stage"] == "regression":
            try:
                report, _ = checked_report(root, result, partial=True)
            except FileNotFoundError:
                pass
        else:
            require(result["stage"] != "regression" and result["status"] != "PASS", "missing_verified_report")
    except (GateError, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        result = {"schema_version": 1, "status": "INVALID_EVIDENCE", "stage": "collect",
                  "reason": error.reason if isinstance(error, GateError) else "invalid_or_missing_gate_data",
                  "runner": run_identity()}
        report, invalid = None, True
    if report is not None:
        report_path = output / "regression.json"
        write_json(report_path, report)
        result["archived_report_sha256"] = sha256(read_private(report_path)).hexdigest()
    write_json(output / "result.json", result)
    detail = result.get("reason")
    summary = f"### Item polling gate\n\n**{result['status']}** · `{result['stage']}`"
    if detail:
        summary += f" · `{detail}`"
    summary += "\n"
    write_private(output / "summary.md", summary.encode())
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary_path, "a", encoding="utf-8") as stream:
            stream.write(summary)
    print(f"Item polling evidence: {result['status']}")
    return int(invalid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "collect"))
    args = parser.parse_args()
    try:
        require(os.getuid() != 0, "runner_requires_nonroot_user")
        temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        root = temp / "item-polling-run"
        if args.command == "run":
            return run(root)
        return collect(root, temp / "item-polling-upload")
    except GateError as error:
        print(f"Item polling gate: {error.reason}", file=sys.stderr)
        return 1
    except (KeyError, OSError):
        print("Item polling gate: unsafe or unavailable runner evidence directory", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
