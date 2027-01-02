#!/usr/bin/env python3
"""Environment fingerprint, dependency lock, and runtime checks for locked CI builds.

Standard-library-only entrypoint (uses `packaging` or `pip._vendor.packaging` only when
verifying PEP 440 requirement specifiers). All mismatch/missing-field failures emit
`error_code: "ENV_UNRECOGNIZED"` and exit non-zero.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = 1
ENV_UNRECOGNIZED = "ENV_UNRECOGNIZED"
TARGET_PLATFORM = "linux/amd64"
LOCKED_BASE_IMAGE_DIGEST = (
    "sha256:8548aabd3961a19911cca28aabb3791b9301a018a99af27e5105b49db1b15b12"
)
LOCKED_BASE_IMAGE = f"python:3.14-slim@{LOCKED_BASE_IMAGE_DIGEST}"
EXTRA_PACKAGES = ("requests", "rich", "unicorn")

DEFAULT_BUILD_MANIFEST_PATH = Path("/opt/apple-find/build-manifest.json")

RECIPE_FILES: dict[str, str] = {
    "dockerfile_sha256": ".github/actions/integration-check/Dockerfile",
    "build_script_sha256": ".github/actions/integration-check/build-locked.sh",
    "environment_script_sha256": ".github/actions/integration-check/environment.py",
    "requirements_txt_sha256": "requirements.txt",
    "requirements_ha_txt_sha256": ".github/actions/integration-check/requirements-ha.txt",
    "requirements_lock_sha256": ".github/actions/integration-check/requirements.lock",
}

REQUIRED_STABLE_FIELDS: tuple[str, ...] = (
    "schema_version",
    "base_image_digest",
    "target_platform",
    "dockerfile_sha256",
    "build_script_sha256",
    "environment_script_sha256",
    "requirements_txt_sha256",
    "requirements_ha_txt_sha256",
    "requirements_lock_sha256",
    "extra_packages",
    "python_version",
    "python_implementation",
    "glibc_version",
    "architecture",
    "installed_packages",
    "installed_packages_sha256",
)

_PINNED_REQ_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)==([^\s;\\]+)$")
_SHA256_HASH_RE = re.compile(r"^--hash=sha256:([0-9a-f]{64})$")
_NORMALIZE_RE = re.compile(r"[-_.]+")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def normalize_package_name(name: str) -> str:
    """Normalize a Python distribution name per PEP 503."""
    return _NORMALIZE_RE.sub("-", name).lower()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_packages_sha256(packages: dict[str, str]) -> str:
    lines = [f"{name}=={packages[name]}" for name in sorted(packages)]
    payload = ("\n".join(lines) + "\n") if lines else ""
    return sha256_bytes(payload.encode("utf-8"))


def compute_fingerprint_sha256(stable_fingerprint: dict[str, Any]) -> str:
    payload = json.dumps(
        stable_fingerprint,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return sha256_bytes(payload.encode("utf-8"))


def write_json_atomic(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            os.chmod(tmp_path, mode)
            json.dump(data, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _load_requirement_class() -> type[Any]:
    try:
        from packaging.requirements import Requirement  # type: ignore[import-not-found]
    except ImportError:
        from pip._vendor.packaging.requirements import Requirement  # type: ignore[import-not-found]
    return Requirement


def _iter_logical_lines(path: Path) -> list[str]:
    """Read requirement file lines, joining backslash continuations and stripping comments."""
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    logical: list[str] = []
    buffer = ""
    for line in raw_lines:
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
        else:
            buffer += stripped
            cleaned = buffer.strip()
            if cleaned and not cleaned.startswith("#"):
                logical.append(cleaned)
            buffer = ""
    if buffer.strip():
        logical.append(buffer.strip())
    return logical


def _strip_inline_comment(line: str) -> str:
    # pip treats ` #` or leading `#` as comment delimiter outside URLs.
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


def parse_direct_requirements(
    requirements_files: list[Path],
    extra_packages: tuple[str, ...] = EXTRA_PACKAGES,
) -> list[str]:
    """Parse direct requirement strings from requirements files plus extra packages."""
    entries: list[str] = []
    for req_file in requirements_files:
        for line in _iter_logical_lines(req_file):
            cleaned = _strip_inline_comment(line)
            if not cleaned:
                continue
            if cleaned.startswith("-"):
                raise ValueError(f"Unsupported option line in {req_file}: {cleaned}")
            entries.append(cleaned)
    for extra in extra_packages:
        entries.append(extra)
    return entries


def validate_lockfile(
    lock_path: Path,
    required_direct_packages: set[str] | None = None,
) -> dict[str, Any]:
    """Validate that a lockfile pins every package to `==` with lowercase SHA-256 hashes only."""
    errors: list[str] = []
    pinned: dict[str, dict[str, Any]] = {}
    if not lock_path.is_file():
        return {"ok": False, "packages": {}, "errors": [f"lockfile_missing:{lock_path}"]}

    for idx, raw_line in enumerate(_iter_logical_lines(lock_path), start=1):
        line = _strip_inline_comment(raw_line)
        if not line:
            continue
        if line.startswith("-"):
            errors.append(f"unsupported_option_line:{idx}:{line}")
            continue
        tokens = line.split()
        spec = tokens[0]
        hash_tokens = tokens[1:]
        match = _PINNED_REQ_RE.match(spec)
        if not match:
            errors.append(f"unpinned_or_invalid_spec:{idx}:{spec}")
            continue
        name = normalize_package_name(match.group(1))
        version = match.group(2)
        if name in pinned:
            errors.append(f"duplicate_lock_entry:{name}")
            continue
        if not hash_tokens:
            errors.append(f"missing_hash:{name}=={version}")
            continue
        hashes: list[str] = []
        bad_hash = False
        for token in hash_tokens:
            hash_match = _SHA256_HASH_RE.match(token)
            if not hash_match:
                errors.append(f"invalid_hash_token:{name}:{token}")
                bad_hash = True
                continue
            hashes.append(hash_match.group(1))
        if not bad_hash and not hashes:
            errors.append(f"missing_hash:{name}=={version}")
            continue
        pinned[name] = {"version": version, "hashes": sorted(set(hashes))}

    if not pinned:
        errors.append("lockfile_empty")

    if required_direct_packages is not None:
        normalized_required = {normalize_package_name(name) for name in required_direct_packages}
        missing_direct = sorted(normalized_required - set(pinned))
        if missing_direct:
            errors.append("missing_direct_packages:" + ",".join(missing_direct))

    return {"ok": not errors, "packages": pinned, "errors": errors}


def collect_installed_packages() -> tuple[dict[str, str], list[str]]:
    """Return (normalized_name -> version, duplicate_package_errors)."""
    packages: dict[str, str] = {}
    duplicates: list[str] = []
    for dist in importlib.metadata.distributions():
        raw_name = dist.metadata.get("Name")
        if not raw_name:
            continue
        name = normalize_package_name(raw_name)
        version = dist.version
        if name in packages and packages[name] != version:
            duplicates.append(f"duplicate_installed:{name}:{packages[name]}!={version}")
            continue
        packages[name] = version
    return dict(sorted(packages.items())), sorted(set(duplicates))


def verify_requirements(
    *,
    requirements_path: Path,
    requirements_ha_path: Path,
    lock_file: Path | None = None,
    extra_packages: tuple[str, ...] = EXTRA_PACKAGES,
    run_pip_check: bool = True,
) -> dict[str, Any]:
    """Verify original requirement inputs, optional lockfile pins/hashes, and `pip check`."""
    errors: list[str] = []
    installed, duplicates = collect_installed_packages()
    errors.extend(duplicates)

    Requirement = _load_requirement_class()
    try:
        entries = parse_direct_requirements([requirements_path, requirements_ha_path], extra_packages)
    except Exception as exc:
        return {
            "status": "FAIL",
            "error_code": ENV_UNRECOGNIZED,
            "errors": [f"requirements_parse_error:{exc}"],
            "checked_direct_count": 0,
            "pip_check_ok": None,
            "lockfile_ok": None,
        }

    required_names: set[str] = set()
    checked_count = 0
    for entry in entries:
        try:
            req = Requirement(entry)
        except Exception as exc:
            errors.append(f"invalid_requirement:{entry}:{exc}")
            continue
        if req.marker is not None and not req.marker.evaluate():
            continue
        checked_count += 1
        norm_name = normalize_package_name(req.name)
        required_names.add(norm_name)
        if norm_name not in installed:
            errors.append(f"missing_requirement:{req.name}")
            continue
        inst_ver = installed[norm_name]
        if req.specifier and not req.specifier.contains(inst_ver, prereleases=True):
            errors.append(f"unsatisfied_requirement:{entry}:installed={inst_ver}")

    lockfile_ok: bool | None = None
    if lock_file is not None:
        lock_result = validate_lockfile(lock_file, required_direct_packages=required_names)
        lockfile_ok = lock_result["ok"]
        errors.extend(lock_result["errors"])
        for name, info in sorted(lock_result["packages"].items()):
            expected_ver = info["version"]
            if name not in installed:
                errors.append(f"missing_locked_package:{name}=={expected_ver}")
            elif installed[name] != expected_ver:
                errors.append(
                    f"locked_version_mismatch:{name}:expected={expected_ver}:actual={installed[name]}"
                )

    pip_check_ok: bool | None = None
    pip_check_output = ""
    if run_pip_check:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "check"],
            capture_output=True,
            text=True,
            check=False,
        )
        pip_check_ok = proc.returncode == 0
        pip_check_output = (proc.stdout + proc.stderr).strip()
        if not pip_check_ok:
            errors.append(f"pip_check_failed:{proc.returncode}:{pip_check_output[:400]}")

    status = "PASS" if not errors else "FAIL"
    return {
        "status": status,
        "error_code": None if not errors else ENV_UNRECOGNIZED,
        "errors": errors,
        "checked_direct_count": checked_count,
        "lockfile_ok": lockfile_ok,
        "pip_check_ok": pip_check_ok,
        "pip_check_output": pip_check_output[:400] if pip_check_output else "",
    }


def _read_recipe_hashes(repo_root: Path) -> dict[str, str | None]:
    hashes: dict[str, str | None] = {}
    for field, rel_path in RECIPE_FILES.items():
        path = repo_root / rel_path
        hashes[field] = sha256_file(path) if path.is_file() else None
    return hashes


def write_build_manifest(
    *,
    out_path: Path,
    base_digest: str,
    target_platform: str,
    file_map: dict[str, Path],
    extra_packages: tuple[str, ...] = EXTRA_PACKAGES,
) -> dict[str, Any]:
    if not _DIGEST_RE.match(base_digest):
        raise ValueError(f"Invalid base digest: {base_digest}")
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "base_image_digest": base_digest,
        "target_platform": target_platform,
        "extra_packages": sorted(normalize_package_name(p) for p in extra_packages),
    }
    for field in RECIPE_FILES:
        if field not in file_map or not file_map[field].is_file():
            raise FileNotFoundError(f"Missing recipe file for {field}")
        manifest[field] = sha256_file(file_map[field])
    write_json_atomic(out_path, manifest, mode=0o644)
    return manifest


def check_runtime_permissions(
    *,
    writable_dirs: tuple[str | Path, ...] = (),
    require_non_root: bool = False,
    probe_atomic_dirs: tuple[str | Path, ...] = (),
) -> dict[str, Any]:
    errors: list[str] = []
    uid = os.getuid() if hasattr(os, "getuid") else None
    gid = os.getgid() if hasattr(os, "getgid") else None
    if require_non_root and uid == 0:
        errors.append("running_as_root")

    def _check_dir(raw_dir: str | Path, probe_atomic: bool) -> None:
        path = Path(raw_dir)
        if not path.exists():
            errors.append(f"dir_missing:{path}")
            return
        if path.is_symlink():
            errors.append(f"dir_is_symlink:{path}")
            return
        if not path.is_dir():
            errors.append(f"not_a_directory:{path}")
            return
        if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
            errors.append(f"dir_not_writable:{path}")
            return
        if probe_atomic:
            probe_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=path,
                    prefix=".env-probe-",
                    delete=False,
                ) as handle:
                    probe_path = Path(handle.name)
                    os.chmod(probe_path, 0o600)
                    handle.write("ok\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                st = os.lstat(probe_path)
                if not stat.S_ISREG(st.st_mode):
                    errors.append(f"atomic_probe_not_regular:{path}")
                if stat.S_IMODE(st.st_mode) != 0o600:
                    errors.append(
                        f"atomic_probe_mode_mismatch:{path}:{oct(stat.S_IMODE(st.st_mode))}"
                    )
                if uid is not None and st.st_uid != uid:
                    errors.append(f"atomic_probe_owner_mismatch:{path}:{st.st_uid}!={uid}")
            except OSError as exc:
                errors.append(f"atomic_probe_failed:{path}:{exc.errno or exc}")
            finally:
                if probe_path is not None:
                    probe_path.unlink(missing_ok=True)

    for directory in writable_dirs:
        _check_dir(directory, probe_atomic=False)
    for directory in probe_atomic_dirs:
        _check_dir(directory, probe_atomic=True)

    return {
        "status": "PASS" if not errors else "FAIL",
        "error_code": None if not errors else ENV_UNRECOGNIZED,
        "uid": uid,
        "gid": gid,
        "errors": errors,
    }


def collect_environment(
    *,
    local_image_id: str | None = None,
    repo_root: Path | None = None,
    build_manifest_path: Path | None = DEFAULT_BUILD_MANIFEST_PATH,
    base_digest: str | None = None,
    target_platform: str | None = None,
    writable_dirs: tuple[str | Path, ...] = (),
    probe_atomic_dirs: tuple[str | Path, ...] = (),
    require_non_root: bool = False,
) -> dict[str, Any]:
    """Collect stable fingerprint plus dynamic runtime evidence."""
    manifest: dict[str, Any] = {}
    if build_manifest_path is not None and build_manifest_path.is_file():
        manifest = read_json(build_manifest_path)

    recipe_from_repo: dict[str, str | None] = {}
    if repo_root is not None:
        recipe_from_repo = _read_recipe_hashes(repo_root)

    recipe_hashes: dict[str, str | None] = {}
    recipe_mismatches: list[str] = []
    for field in RECIPE_FILES:
        manifest_val = manifest.get(field)
        repo_val = recipe_from_repo.get(field) if repo_root is not None else None
        if manifest_val is not None and repo_val is not None and manifest_val != repo_val:
            recipe_mismatches.append(f"recipe_mismatch:{field}")
        recipe_hashes[field] = repo_val if repo_val is not None else manifest_val

    resolved_base_digest = (
        base_digest
        or os.environ.get("APPLE_FIND_BASE_IMAGE_DIGEST")
        or manifest.get("base_image_digest")
    )
    resolved_target_platform = (
        target_platform
        or os.environ.get("APPLE_FIND_TARGET_PLATFORM")
        or manifest.get("target_platform")
        or TARGET_PLATFORM
    )
    resolved_image_id = (
        local_image_id
        or os.environ.get("APPLE_FIND_IMAGE_ID")
        or None
    )

    installed_packages, duplicate_packages = collect_installed_packages()
    glibc_name, glibc_version = platform.libc_ver()

    extra_packages = sorted(
        normalize_package_name(p)
        for p in (manifest.get("extra_packages") or EXTRA_PACKAGES)
    )

    stable_fingerprint: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "base_image_digest": resolved_base_digest,
        "target_platform": resolved_target_platform,
        **recipe_hashes,
        "extra_packages": extra_packages,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "glibc_version": glibc_version if glibc_name.lower() == "glibc" else glibc_name or None,
        "architecture": platform.machine(),
        "installed_packages": installed_packages,
        "installed_packages_sha256": canonical_packages_sha256(installed_packages),
    }

    fingerprint_sha256 = compute_fingerprint_sha256(stable_fingerprint)

    runtime_checks = check_runtime_permissions(
        writable_dirs=writable_dirs,
        require_non_root=require_non_root,
        probe_atomic_dirs=probe_atomic_dirs,
    )

    runtime_evidence: dict[str, Any] = {
        "local_image_id": resolved_image_id,
        "target_platform": resolved_target_platform,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "uid": runtime_checks["uid"],
        "gid": runtime_checks["gid"],
        "home": os.environ.get("HOME"),
        "tmpdir": tempfile.gettempdir(),
        "ru_maxrss_unit": "bytes" if sys.platform == "darwin" else "KiB",
        "install_mode": os.environ.get("APPLE_FIND_INSTALL_MODE"),
        "env_base_image_digest": os.environ.get("APPLE_FIND_BASE_IMAGE_DIGEST"),
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "stable_fingerprint": stable_fingerprint,
        "fingerprint_sha256": fingerprint_sha256,
        "local_image_id": resolved_image_id,
        "runtime_evidence": runtime_evidence,
        "runtime_checks": runtime_checks,
        "recipe_mismatches": recipe_mismatches,
        "duplicate_packages": duplicate_packages,
    }


def _extract_stable_fingerprint(payload: dict[str, Any]) -> dict[str, Any]:
    fp = payload.get("stable_fingerprint")
    if isinstance(fp, dict):
        return fp
    return payload


def _diff_packages(expected_pkgs: dict[str, str], actual_pkgs: dict[str, str]) -> dict[str, Any]:
    added = {k: actual_pkgs[k] for k in sorted(set(actual_pkgs) - set(expected_pkgs))}
    removed = {k: expected_pkgs[k] for k in sorted(set(expected_pkgs) - set(actual_pkgs))}
    changed = {
        k: {"expected": expected_pkgs[k], "actual": actual_pkgs[k]}
        for k in sorted(set(expected_pkgs) & set(actual_pkgs))
        if expected_pkgs[k] != actual_pkgs[k]
    }
    return {"added": added, "removed": removed, "changed": changed}


def verify_environment(
    expected: dict[str, Any],
    actual: dict[str, Any],
    *,
    expected_image_id: str | None = None,
    actual_image_id: str | None = None,
    require_non_root: bool = False,
) -> dict[str, Any]:
    """Verify `actual` matches `expected` stable fingerprint (and optional same-job image ID)."""
    mismatched_fields: list[str] = []
    reasons: list[str] = []
    package_diff: dict[str, Any] = {}

    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return {
            "status": "FAIL",
            "error_code": ENV_UNRECOGNIZED,
            "fingerprint_sha256": None,
            "mismatched_fields": ["payload"],
            "reasons": ["invalid_environment_payload"],
            "package_diff": {},
        }

    exp_fp = _extract_stable_fingerprint(expected)
    act_fp = _extract_stable_fingerprint(actual)

    # Guard against tampered/stale top-level fingerprint_sha256.
    if "fingerprint_sha256" in expected and expected["fingerprint_sha256"] is not None:
        recomputed_exp = compute_fingerprint_sha256(exp_fp)
        if expected["fingerprint_sha256"] != recomputed_exp:
            mismatched_fields.append("expected.fingerprint_sha256")
            reasons.append("expected_fingerprint_sha256_tampered")

    if "fingerprint_sha256" in actual and actual["fingerprint_sha256"] is not None:
        recomputed_act = compute_fingerprint_sha256(act_fp)
        if actual["fingerprint_sha256"] != recomputed_act:
            mismatched_fields.append("actual.fingerprint_sha256")
            reasons.append("actual_fingerprint_sha256_tampered")

    for field in REQUIRED_STABLE_FIELDS:
        if field not in exp_fp or exp_fp[field] in (None, ""):
            mismatched_fields.append(field)
            reasons.append(f"missing_expected_field:{field}")
            continue
        if field not in act_fp or act_fp[field] in (None, ""):
            mismatched_fields.append(field)
            reasons.append(f"missing_actual_field:{field}")
            continue
        if field == "installed_packages":
            if not isinstance(exp_fp[field], dict) or not exp_fp[field]:
                mismatched_fields.append(field)
                reasons.append("invalid_expected_installed_packages")
                continue
            if not isinstance(act_fp[field], dict) or not act_fp[field]:
                mismatched_fields.append(field)
                reasons.append("invalid_actual_installed_packages")
                continue
            if exp_fp[field] != act_fp[field]:
                mismatched_fields.append(field)
                reasons.append("installed_packages_mismatch")
                package_diff = _diff_packages(exp_fp[field], act_fp[field])
            continue
        if field == "extra_packages":
            if not isinstance(exp_fp[field], list) or not isinstance(act_fp[field], list):
                mismatched_fields.append(field)
                reasons.append("invalid_extra_packages_type")
                continue
            if sorted(exp_fp[field]) != sorted(act_fp[field]):
                mismatched_fields.append(field)
                reasons.append("extra_packages_mismatch")
            continue
        if exp_fp[field] != act_fp[field]:
            mismatched_fields.append(field)
            reasons.append(f"field_mismatch:{field}")

    # Verify internal canonical package digest consistency on actual.
    if isinstance(act_fp.get("installed_packages"), dict) and act_fp.get("installed_packages"):
        expected_pkg_sha = canonical_packages_sha256(act_fp["installed_packages"])
        if act_fp.get("installed_packages_sha256") != expected_pkg_sha:
            if "installed_packages_sha256" not in mismatched_fields:
                mismatched_fields.append("installed_packages_sha256")
            reasons.append("actual_installed_packages_sha256_inconsistent")

    for mismatch in actual.get("recipe_mismatches") or []:
        mismatched_fields.append(mismatch)
        reasons.append(mismatch)

    for dup in actual.get("duplicate_packages") or []:
        mismatched_fields.append("installed_packages")
        reasons.append(dup)

    # Same-job local image ID check ONLY when explicitly requested.
    if expected_image_id is not None:
        resolved_actual_id = (
            actual_image_id
            if actual_image_id is not None
            else (
                actual.get("local_image_id")
                or (actual.get("runtime_evidence") or {}).get("local_image_id")
            )
        )
        if not expected_image_id or not resolved_actual_id:
            mismatched_fields.append("local_image_id")
            reasons.append("missing_local_image_id")
        elif expected_image_id != resolved_actual_id:
            mismatched_fields.append("local_image_id")
            reasons.append(
                f"local_image_id_mismatch:expected={expected_image_id}:actual={resolved_actual_id}"
            )

    runtime_checks = actual.get("runtime_checks") or {}
    if runtime_checks.get("status") == "FAIL":
        mismatched_fields.append("runtime_checks")
        reasons.extend(runtime_checks.get("errors") or ["runtime_checks_failed"])

    if require_non_root:
        uid = (actual.get("runtime_evidence") or {}).get("uid")
        if uid is None:
            uid = runtime_checks.get("uid")
        if uid == 0:
            mismatched_fields.append("runtime_evidence.uid")
            reasons.append("running_as_root")

    dedup_fields = list(dict.fromkeys(mismatched_fields))
    dedup_reasons = list(dict.fromkeys(reasons))
    ok = not dedup_reasons
    return {
        "status": "PASS" if ok else "FAIL",
        "error_code": None if ok else ENV_UNRECOGNIZED,
        "fingerprint_sha256": compute_fingerprint_sha256(act_fp) if isinstance(act_fp, dict) else None,
        "mismatched_fields": dedup_fields,
        "reasons": dedup_reasons,
        "package_diff": package_diff,
    }


def _emit(payload: dict[str, Any], out_path: Path | None) -> None:
    if out_path is not None:
        write_json_atomic(out_path, payload, mode=0o600)
    print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Locked CI environment contract tool")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_collect = subparsers.add_parser("collect", help="Collect stable fingerprint and runtime evidence")
    p_collect.add_argument("--repo-root", type=Path, default=None)
    p_collect.add_argument("--build-manifest", type=Path, default=DEFAULT_BUILD_MANIFEST_PATH)
    p_collect.add_argument("--image-id", default=None)
    p_collect.add_argument("--base-digest", default=None)
    p_collect.add_argument("--target-platform", default=None)
    p_collect.add_argument("--check-writable", action="append", default=[])
    p_collect.add_argument("--probe-atomic-0600", action="append", default=[])
    p_collect.add_argument("--require-non-root", action="store_true")
    p_collect.add_argument("--out", type=Path, default=None)

    p_verify = subparsers.add_parser("verify", help="Verify environment against expected fingerprint")
    p_verify.add_argument("--expected", type=Path, required=True)
    p_verify.add_argument("--actual", type=Path, default=None)
    p_verify.add_argument("--repo-root", type=Path, default=None)
    p_verify.add_argument("--build-manifest", type=Path, default=DEFAULT_BUILD_MANIFEST_PATH)
    p_verify.add_argument("--expected-image-id", default=None)
    p_verify.add_argument("--actual-image-id", default=None)
    p_verify.add_argument("--require-non-root", action="store_true")
    p_verify.add_argument("--out", type=Path, default=None)

    p_reqs = subparsers.add_parser("verify-requirements", help="Verify original requirements and pip check")
    p_reqs.add_argument("--requirements", type=Path, default=Path("requirements.txt"))
    p_reqs.add_argument(
        "--requirements-ha",
        type=Path,
        default=Path(".github/actions/integration-check/requirements-ha.txt"),
    )
    p_reqs.add_argument("--lock-file", type=Path, default=None)
    p_reqs.add_argument("--skip-pip-check", action="store_true")
    p_reqs.add_argument("--out", type=Path, default=None)

    p_rt = subparsers.add_parser("check-runtime", help="Verify non-root user and writable dirs")
    p_rt.add_argument("--require-non-root", action="store_true")
    p_rt.add_argument("--writable-dir", action="append", default=[])
    p_rt.add_argument("--probe-atomic-0600", action="append", default=[])
    p_rt.add_argument("--out", type=Path, default=None)

    p_manifest = subparsers.add_parser(
        "write-build-manifest",
        help="Write immutable recipe hash manifest during locked image build",
    )
    p_manifest.add_argument("--out", type=Path, required=True)
    p_manifest.add_argument("--base-digest", required=True)
    p_manifest.add_argument("--target-platform", default=TARGET_PLATFORM)
    p_manifest.add_argument("--dockerfile", type=Path, required=True)
    p_manifest.add_argument("--build-script", type=Path, required=True)
    p_manifest.add_argument("--environment-script", type=Path, required=True)
    p_manifest.add_argument("--requirements", type=Path, required=True)
    p_manifest.add_argument("--requirements-ha", type=Path, required=True)
    p_manifest.add_argument("--requirements-lock", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "collect":
        payload = collect_environment(
            local_image_id=args.image_id,
            repo_root=args.repo_root,
            build_manifest_path=args.build_manifest,
            base_digest=args.base_digest,
            target_platform=args.target_platform,
            writable_dirs=tuple(args.check_writable),
            probe_atomic_dirs=tuple(args.probe_atomic_0600),
            require_non_root=args.require_non_root,
        )
        _emit(payload, args.out)
        if payload["runtime_checks"]["status"] != "PASS" or payload["recipe_mismatches"] or payload["duplicate_packages"]:
            return 1
        return 0

    if args.command == "verify":
        try:
            expected = read_json(args.expected)
        except Exception as exc:
            _emit(
                {
                    "status": "FAIL",
                    "error_code": ENV_UNRECOGNIZED,
                    "fingerprint_sha256": None,
                    "mismatched_fields": ["expected"],
                    "reasons": [f"expected_read_error:{exc}"],
                    "package_diff": {},
                },
                args.out,
            )
            return 1
        if args.actual is not None:
            try:
                actual = read_json(args.actual)
            except Exception as exc:
                _emit(
                    {
                        "status": "FAIL",
                        "error_code": ENV_UNRECOGNIZED,
                        "fingerprint_sha256": None,
                        "mismatched_fields": ["actual"],
                        "reasons": [f"actual_read_error:{exc}"],
                        "package_diff": {},
                    },
                    args.out,
                )
                return 1
        else:
            actual = collect_environment(
                local_image_id=args.actual_image_id,
                repo_root=args.repo_root,
                build_manifest_path=args.build_manifest,
                require_non_root=args.require_non_root,
            )
        result = verify_environment(
            expected,
            actual,
            expected_image_id=args.expected_image_id,
            actual_image_id=args.actual_image_id,
            require_non_root=args.require_non_root,
        )
        _emit(result, args.out)
        return 0 if result["status"] == "PASS" else 1

    if args.command == "verify-requirements":
        result = verify_requirements(
            requirements_path=args.requirements,
            requirements_ha_path=args.requirements_ha,
            lock_file=args.lock_file,
            run_pip_check=not args.skip_pip_check,
        )
        _emit(result, args.out)
        return 0 if result["status"] == "PASS" else 1

    if args.command == "check-runtime":
        result = check_runtime_permissions(
            writable_dirs=tuple(args.writable_dir),
            require_non_root=args.require_non_root,
            probe_atomic_dirs=tuple(args.probe_atomic_0600),
        )
        _emit(result, args.out)
        return 0 if result["status"] == "PASS" else 1

    if args.command == "write-build-manifest":
        manifest = write_build_manifest(
            out_path=args.out,
            base_digest=args.base_digest,
            target_platform=args.target_platform,
            file_map={
                "dockerfile_sha256": args.dockerfile,
                "build_script_sha256": args.build_script,
                "environment_script_sha256": args.environment_script,
                "requirements_txt_sha256": args.requirements,
                "requirements_ha_txt_sha256": args.requirements_ha,
                "requirements_lock_sha256": args.requirements_lock,
            },
        )
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
