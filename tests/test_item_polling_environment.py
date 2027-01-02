"""Unit tests for the locked CI environment contract and dependency lock."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
ENV_SCRIPT = REPO_ROOT / ".github" / "actions" / "integration-check" / "environment.py"
DOCKERFILE = REPO_ROOT / ".github" / "actions" / "integration-check" / "Dockerfile"
BUILD_SCRIPT = REPO_ROOT / ".github" / "actions" / "integration-check" / "build-locked.sh"
REQUIREMENTS_TXT = REPO_ROOT / "requirements.txt"
REQUIREMENTS_HA_TXT = REPO_ROOT / ".github" / "actions" / "integration-check" / "requirements-ha.txt"
REQUIREMENTS_LOCK = REPO_ROOT / ".github" / "actions" / "integration-check" / "requirements.lock"


def _load_env_module():
    spec = importlib.util.spec_from_file_location("apple_find_environment", ENV_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


env_mod = _load_env_module()


def _make_sample_env(
    *,
    local_image_id: str = "sha256:" + "a" * 64,
    uid: int = 1001,
    overrides: dict | None = None,
    package_overrides: dict[str, str] | None = None,
) -> dict:
    packages = {
        "cryptography": "44.0.0",
        "findmy": "0.10.2",
        "homeassistant": "2026.11.0",
        "requests": "2.34.2",
        "rich": "15.0.0",
        "unicorn": "2.1.4",
    }
    if package_overrides:
        packages.update(package_overrides)
    stable = {
        "schema_version": 1,
        "base_image_digest": env_mod.LOCKED_BASE_IMAGE_DIGEST,
        "target_platform": "linux/amd64",
        "dockerfile_sha256": "1" * 64,
        "build_script_sha256": "2" * 64,
        "environment_script_sha256": "3" * 64,
        "requirements_txt_sha256": "4" * 64,
        "requirements_ha_txt_sha256": "5" * 64,
        "requirements_lock_sha256": "6" * 64,
        "extra_packages": ["requests", "rich", "unicorn"],
        "python_version": "3.14.11",
        "python_implementation": "CPython",
        "glibc_version": "2.41",
        "architecture": "x86_64",
        "installed_packages": packages,
        "installed_packages_sha256": env_mod.canonical_packages_sha256(packages),
    }
    if overrides:
        stable.update(overrides)
        if "installed_packages" in overrides and "installed_packages_sha256" not in overrides:
            stable["installed_packages_sha256"] = env_mod.canonical_packages_sha256(
                stable["installed_packages"]
            )
    return {
        "schema_version": 1,
        "stable_fingerprint": stable,
        "fingerprint_sha256": env_mod.compute_fingerprint_sha256(stable),
        "local_image_id": local_image_id,
        "runtime_evidence": {
            "local_image_id": local_image_id,
            "target_platform": "linux/amd64",
            "platform": "Linux-6.8.0-x86_64-with-glibc2.41",
            "machine": "x86_64",
            "cpu_count": 4,
            "uid": uid,
            "gid": uid,
        },
        "runtime_checks": {"status": "PASS", "uid": uid, "gid": uid, "errors": []},
        "recipe_mismatches": [],
        "duplicate_packages": [],
    }


class EnvironmentContractTests(unittest.TestCase):
    def test_cross_job_equivalent_rebuild_accepts_different_local_image_id(self) -> None:
        expected = _make_sample_env(local_image_id="sha256:" + "a" * 64)
        actual = _make_sample_env(local_image_id="sha256:" + "b" * 64)
        actual["runtime_evidence"]["cpu_count"] = 2
        actual["runtime_evidence"]["platform"] = "Linux-6.11.0-x86_64-with-glibc2.41"

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "PASS")
        self.assertIsNone(result["error_code"])
        self.assertEqual(result["mismatched_fields"], [])

    def test_same_job_image_swap_rejected(self) -> None:
        expected_id = "sha256:" + "a" * 64
        swapped_id = "sha256:" + "c" * 64
        expected = _make_sample_env(local_image_id=expected_id)
        actual = _make_sample_env(local_image_id=swapped_id)

        result = env_mod.verify_environment(expected, actual, expected_image_id=expected_id)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("local_image_id", result["mismatched_fields"])

    def test_same_job_missing_image_id_rejected(self) -> None:
        expected_id = "sha256:" + "a" * 64
        expected = _make_sample_env(local_image_id=expected_id)
        actual = _make_sample_env(local_image_id=expected_id)
        actual["local_image_id"] = None
        actual["runtime_evidence"]["local_image_id"] = None

        result = env_mod.verify_environment(expected, actual, expected_image_id=expected_id)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("local_image_id", result["mismatched_fields"])

    def test_package_change_rejected_with_diff(self) -> None:
        expected = _make_sample_env()
        actual = _make_sample_env(package_overrides={"requests": "2.35.0", "extra-pkg": "1.0.0"})

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("installed_packages", result["mismatched_fields"])
        self.assertEqual(
            result["package_diff"]["changed"]["requests"],
            {"expected": "2.34.2", "actual": "2.35.0"},
        )
        self.assertEqual(result["package_diff"]["added"], {"extra-pkg": "1.0.0"})

    def test_recipe_and_requirements_changes_rejected(self) -> None:
        expected = _make_sample_env()
        for field in (
            "base_image_digest",
            "dockerfile_sha256",
            "build_script_sha256",
            "environment_script_sha256",
            "requirements_txt_sha256",
            "requirements_ha_txt_sha256",
            "requirements_lock_sha256",
            "python_version",
            "glibc_version",
            "architecture",
        ):
            with self.subTest(field=field):
                actual = _make_sample_env(overrides={field: "changed-value"})
                result = env_mod.verify_environment(expected, actual)
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
                self.assertIn(field, result["mismatched_fields"])

    def test_missing_required_field_rejected(self) -> None:
        expected = _make_sample_env()
        actual = _make_sample_env()
        del actual["stable_fingerprint"]["glibc_version"]
        actual["fingerprint_sha256"] = env_mod.compute_fingerprint_sha256(
            actual["stable_fingerprint"]
        )

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("glibc_version", result["mismatched_fields"])

    def test_tampered_fingerprint_digest_rejected(self) -> None:
        expected = _make_sample_env()
        actual = _make_sample_env()
        actual["fingerprint_sha256"] = "0" * 64

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("actual.fingerprint_sha256", result["mismatched_fields"])

    def test_inconsistent_recipe_between_repo_and_manifest_rejected(self) -> None:
        expected = _make_sample_env()
        actual = _make_sample_env()
        actual["recipe_mismatches"] = ["recipe_mismatch:dockerfile_sha256"]

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("recipe_mismatch:dockerfile_sha256", result["mismatched_fields"])

    def test_duplicate_installed_packages_rejected(self) -> None:
        expected = _make_sample_env()
        actual = _make_sample_env()
        actual["duplicate_packages"] = ["duplicate_installed:cffi:2.0.0!=1.17.1"]

        result = env_mod.verify_environment(expected, actual)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("installed_packages", result["mismatched_fields"])

    def test_runtime_permissions_reject_root_and_check_atomic_0600(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            with mock.patch.object(env_mod.os, "getuid", return_value=0):
                root_res = env_mod.check_runtime_permissions(
                    require_non_root=True, writable_dirs=(tmp_path,)
                )
            self.assertEqual(root_res["status"], "FAIL")
            self.assertEqual(root_res["error_code"], env_mod.ENV_UNRECOGNIZED)
            self.assertIn("running_as_root", root_res["errors"])

            target_file = tmp_path / "env.json"
            env_mod.write_json_atomic(target_file, {"ok": True}, mode=0o600)
            st = os.lstat(target_file)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

            link_path = tmp_path / "link"
            link_path.symlink_to(tmp_path)
            link_res = env_mod.check_runtime_permissions(writable_dirs=(link_path,))
            self.assertEqual(link_res["status"], "FAIL")
            self.assertEqual(link_res["error_code"], env_mod.ENV_UNRECOGNIZED)
            self.assertTrue(any("dir_is_symlink" in err for err in link_res["errors"]))

            ok_res = env_mod.check_runtime_permissions(
                require_non_root=False, probe_atomic_dirs=(tmp_path,)
            )
            self.assertEqual(ok_res["status"], "PASS")

    def test_verify_environment_rejects_root_when_required(self) -> None:
        expected = _make_sample_env(uid=1001)
        actual = _make_sample_env(uid=0)
        result = env_mod.verify_environment(expected, actual, require_non_root=True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
        self.assertIn("runtime_evidence.uid", result["mismatched_fields"])

    def test_verify_requirements_detects_missing_and_mismatched_versions(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            req = tmp_path / "requirements.txt"
            req_ha = tmp_path / "requirements-ha.txt"
            lock = tmp_path / "requirements.lock"
            req.write_text("alpha==1.0.0\nbeta>=2.0\n", encoding="utf-8")
            req_ha.write_text("gamma==3.0.0\n", encoding="utf-8")
            lock.write_text(
                "\n".join(
                    [
                        f"alpha==1.0.0 --hash=sha256:{'a' * 64}",
                        f"beta==2.1.0 --hash=sha256:{'b' * 64}",
                        f"gamma==3.0.0 --hash=sha256:{'c' * 64}",
                        f"requests==2.34.2 --hash=sha256:{'d' * 64}",
                        f"rich==15.0.0 --hash=sha256:{'e' * 64}",
                        f"unicorn==2.1.4 --hash=sha256:{'f' * 64}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            fake_installed = {
                "alpha": "1.0.0",
                "beta": "1.9.0",  # unsatisfied
                "requests": "2.34.2",
                "rich": "15.0.0",
                "unicorn": "2.1.4",
            }
            with mock.patch.object(
                env_mod, "collect_installed_packages", return_value=(fake_installed, [])
            ):
                result = env_mod.verify_requirements(
                    requirements_path=req,
                    requirements_ha_path=req_ha,
                    lock_file=lock,
                    run_pip_check=False,
                )
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["error_code"], env_mod.ENV_UNRECOGNIZED)
            self.assertTrue(any("unsatisfied_requirement:beta>=2.0" in e for e in result["errors"]))
            self.assertTrue(any("missing_requirement:gamma" in e for e in result["errors"]))

    def test_validate_lockfile_rejects_unpinned_missing_hash_and_options(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "bad.lock"
            bad.write_text(
                "\n".join(
                    [
                        "--extra-index-url https://example.invalid/simple",
                        "foo>=1.0 --hash=sha256:" + "a" * 64,
                        "bar==1.0.0",
                        "baz==2.0.0 --hash=md5:1234",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = env_mod.validate_lockfile(bad)
            self.assertFalse(res["ok"])
            self.assertTrue(any("unsupported_option_line" in e for e in res["errors"]))
            self.assertTrue(any("unpinned_or_invalid_spec" in e for e in res["errors"]))
            self.assertTrue(any("missing_hash:bar==1.0.0" in e for e in res["errors"]))
            self.assertTrue(any("invalid_hash_token:baz" in e for e in res["errors"]))

    def test_repo_lockfile_and_docker_contract(self) -> None:
        self.assertTrue(REQUIREMENTS_LOCK.is_file(), "requirements.lock must exist")
        entries = env_mod.parse_direct_requirements(
            [REQUIREMENTS_TXT, REQUIREMENTS_HA_TXT], env_mod.EXTRA_PACKAGES
        )
        Requirement = env_mod._load_requirement_class()
        direct_names = {
            env_mod.normalize_package_name(Requirement(e).name)
            for e in entries
        }
        lock_res = env_mod.validate_lockfile(
            REQUIREMENTS_LOCK, required_direct_packages=direct_names
        )
        self.assertTrue(lock_res["ok"], f"lockfile errors: {lock_res['errors']}")

        dockerfile_text = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("ARG INSTALL_MODE=default", dockerfile_text)
        self.assertIn(env_mod.LOCKED_BASE_IMAGE_DIGEST, dockerfile_text)
        self.assertIn("--require-hashes", dockerfile_text)
        self.assertIn("/opt/apple-find/environment.py", dockerfile_text)
        self.assertIn(
            "pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/requirements-ha.txt requests unicorn rich",
            dockerfile_text,
        )
        self.assertIn("FROM env-${INSTALL_MODE} AS final", dockerfile_text)

        build_text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("--platform \"$TARGET_PLATFORM\"", build_text)
        self.assertIn("TARGET_PLATFORM=\"linux/amd64\"", build_text)
        self.assertIn("INSTALL_MODE=locked", build_text)
        self.assertIn("IMAGE_TAG=\"apple-find-tests\"", build_text)
        self.assertIn("--user \"${HOST_UID}:${HOST_GID}\"", build_text)
        self.assertIn("--network none", build_text)
        self.assertIn(env_mod.LOCKED_BASE_IMAGE_DIGEST, build_text)

    def test_cli_verify_and_collect_roundtrip(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            manifest_path = tmp_path / "build-manifest.json"
            env_mod.write_build_manifest(
                out_path=manifest_path,
                base_digest=env_mod.LOCKED_BASE_IMAGE_DIGEST,
                target_platform="linux/amd64",
                file_map={
                    "dockerfile_sha256": DOCKERFILE,
                    "build_script_sha256": BUILD_SCRIPT,
                    "environment_script_sha256": ENV_SCRIPT,
                    "requirements_txt_sha256": REQUIREMENTS_TXT,
                    "requirements_ha_txt_sha256": REQUIREMENTS_HA_TXT,
                    "requirements_lock_sha256": REQUIREMENTS_LOCK,
                },
            )
            env_a = tmp_path / "env-a.json"
            env_b = tmp_path / "env-b.json"
            with (
                mock.patch.object(
                    env_mod,
                    "collect_installed_packages",
                    return_value=({"requests": "2.34.2", "rich": "15.0.0", "unicorn": "2.1.4"}, []),
                ),
                mock.patch.object(env_mod.platform, "libc_ver", return_value=("glibc", "2.41")),
            ):
                rc_collect = env_mod.main(
                    [
                        "collect",
                        "--repo-root",
                        str(REPO_ROOT),
                        "--build-manifest",
                        str(manifest_path),
                        "--image-id",
                        "sha256:" + "1" * 64,
                        "--out",
                        str(env_a),
                    ]
                )
            self.assertEqual(rc_collect, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(env_a).st_mode), 0o600)

            data_b = json.loads(env_a.read_text(encoding="utf-8"))
            data_b["local_image_id"] = "sha256:" + "2" * 64
            data_b["runtime_evidence"]["local_image_id"] = "sha256:" + "2" * 64
            env_b.write_text(json.dumps(data_b), encoding="utf-8")

            rc_cross = env_mod.main(["verify", "--expected", str(env_a), "--actual", str(env_b)])
            self.assertEqual(rc_cross, 0)

            rc_same_fail = env_mod.main(
                [
                    "verify",
                    "--expected",
                    str(env_a),
                    "--actual",
                    str(env_b),
                    "--expected-image-id",
                    "sha256:" + "1" * 64,
                ]
            )
            self.assertEqual(rc_same_fail, 1)


if __name__ == "__main__":
    unittest.main()
