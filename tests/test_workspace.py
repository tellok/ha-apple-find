import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from custom_components.apple_find import contact_snapshot_path, workspace


@pytest.mark.parametrize("destination_exists", [False, True])
def test_migration_moves_legacy_files_and_removes_the_old_path(tmp_path, destination_exists):
    legacy = tmp_path / ".findmy-people-headless"
    state = legacy / "state"
    state.mkdir(parents=True)
    account = state / "account.json"
    account.write_text("original", encoding="utf-8")
    os.utime(account, ns=(1700000000123456789, 1700000000123456789))
    account.chmod(0o600)
    (state / "current").symlink_to("account.json")
    original = account.stat()
    destination = tmp_path / "apple_find"
    if destination_exists:
        destination.mkdir()

    assert workspace.prepare_workspace(destination, legacy)
    assert not legacy.exists()
    migrated = destination / "state" / "account.json"
    assert migrated.read_text(encoding="utf-8") == "original"
    assert migrated.stat().st_mtime_ns == original.st_mtime_ns
    assert migrated.stat().st_ino == original.st_ino
    assert migrated.stat().st_mode & 0o777 == 0o600
    assert destination.stat().st_mode & 0o777 == 0o700
    assert (migrated.parent / "current").readlink() == Path("account.json")

    migrated.write_text("new session", encoding="utf-8")
    assert not workspace.prepare_workspace(destination, legacy)
    assert migrated.read_text(encoding="utf-8") == "new session"
    assert not legacy.exists()


def test_new_install_creates_a_private_workspace(tmp_path):
    destination = tmp_path / "apple_find"
    assert not workspace.prepare_workspace(destination, tmp_path / ".findmy-people-headless")
    assert destination.stat().st_mode & 0o777 == 0o700
    assert list(destination.iterdir()) == []


def test_failed_move_leaves_the_legacy_directory_available(tmp_path, monkeypatch):
    legacy = tmp_path / ".findmy-people-headless"
    legacy.mkdir()
    (legacy / "state.json").write_text("original", encoding="utf-8")
    destination = tmp_path / "apple_find"
    destination.mkdir()

    def fail_to_move(_legacy, _destination):
        raise OSError("simulated move failure")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_to_move)
        with pytest.raises(OSError, match="simulated move failure"):
            workspace.prepare_workspace(destination, legacy)

    assert list(destination.iterdir()) == []
    assert (legacy / "state.json").read_text(encoding="utf-8") == "original"
    assert workspace.prepare_workspace(destination, legacy)
    assert not legacy.exists()


def test_migration_keeps_a_destination_populated_before_rename(tmp_path, monkeypatch):
    legacy = tmp_path / ".findmy-people-headless"
    legacy.mkdir()
    (legacy / "old.json").touch()
    destination = tmp_path / "apple_find"
    replace = Path.replace

    def replace_with_concurrent_creation(source, target):
        destination.mkdir()
        (destination / "new.json").touch()
        return replace(source, target)

    monkeypatch.setattr(Path, "replace", replace_with_concurrent_creation)
    assert not workspace.prepare_workspace(destination, legacy)
    assert [file.name for file in destination.iterdir()] == ["new.json"]
    assert (legacy / "old.json").is_file()


def test_manual_contact_snapshots_follow_only_the_migrated_workspace(tmp_path):
    hass = SimpleNamespace(config=SimpleNamespace(path=lambda name: str(tmp_path / name)))
    relative = Path("state/contacts/contact.json")
    legacy = tmp_path / ".findmy-people-headless" / relative
    external = tmp_path / ".findmy-people-headless-other" / relative
    current = tmp_path / "apple_find" / relative

    assert contact_snapshot_path(hass, str(legacy)) == current
    assert contact_snapshot_path(hass, str(current)) == current
    assert contact_snapshot_path(hass, str(external)) == external
