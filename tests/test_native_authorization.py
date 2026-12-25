"""An invalid challenge cannot activate a different account or replace a live session."""
import asyncio
import json

import pytest


def test_failure_origin_identifies_worker_frame_without_private_path(tmp_path):
    from custom_components.apple_find.backend.environment import failure_origin
    from custom_components.apple_find.backend.native_authorization import account_dsid

    not_a_directory = tmp_path / "synthetic-private-account"
    not_a_directory.touch()
    with pytest.raises(NotADirectoryError) as failure:
        account_dsid(not_a_directory)
    origin = failure_origin(ExceptionGroup("private worker detail", [failure.value]))
    assert origin.startswith("NotADirectoryError at custom_components.apple_find.backend.native_authorization.account_dsid:")
    assert origin.rsplit(":", 1)[1].isdecimal()


def test_challenge_keeps_live_credentials_until_verified(monkeypatch, tmp_path):
    monkeypatch.setenv("FINDMY_STATE_DIR", str(tmp_path))
    from scripts import native_authorization as auth

    monkeypatch.setattr(auth, "STATE", tmp_path)
    adi = tmp_path / "adi"
    adi.mkdir()
    monkeypatch.setenv("FINDMY_MAC_ADI_STATE", str(adi))
    active = tmp_path / "account.json"

    def record(dsid, token):
        return {"login": {"data": {"dsid": dsid, "token": token}}}

    active.write_text(json.dumps(record("1", "old")))
    for name in ("apns-identity.json", "ids-registration.json", "ids-message-keys.json"):
        (tmp_path / name).write_text("{}")
    marker = tmp_path / "reauth-people.json"
    marker.write_text("{}")

    async def run():
        bridge = auth.AuthorizationBridge()
        stage = tmp_path / "stage"
        stage.mkdir()
        (stage / "adi").mkdir()
        transitions = iter(["verification_required", "invalid_code", "authenticated"])

        class StagedDirectory:
            name = str(stage)

            def cleanup(self):
                pass

        async def start():
            bridge.directory = StagedDirectory()
            bridge.session = "test-session"
            (stage / "account.json").write_text(json.dumps(record("1", "new")))

        async def exchange(_):
            return next(transitions)

        monkeypatch.setattr(bridge, "start", start)
        monkeypatch.setattr(bridge, "exchange", exchange)
        assert (await bridge.handle({"action": "login", "username": "example", "password": "test"}))["status"] == "verification_required"
        assert (await bridge.handle({"action": "verify", "session": "unrelated"}))["status"] == "session_expired"
        verify = {"action": "verify", "session": "test-session", "code": "123456"}
        assert (await bridge.handle(verify))["status"] == "invalid_code"
        assert json.loads(active.read_text()) == record("1", "old")
        assert marker.exists()
        assert (await bridge.handle(verify))["status"] == "authorized"
        assert json.loads(active.read_text()) == record("1", "new")
        assert not marker.exists()

    asyncio.run(run())


def test_cancel_only_discards_its_own_challenge():
    from scripts.native_authorization import AuthorizationBridge

    async def run():
        bridge = AuthorizationBridge()
        bridge.session = "current"
        assert (await bridge.handle({"action": "cancel", "session": "old"}))["status"] == "session_expired"
        assert bridge.session == "current"
        assert (await bridge.handle({"action": "cancel", "session": "current"}))["status"] == "cancelled"
        assert bridge.session is None
        assert (await bridge.handle({"action": "resend", "session": "current"}))["status"] == "session_expired"

    asyncio.run(run())


@pytest.fixture
def optional_enrollment(tmp_path):
    from types import SimpleNamespace
    from custom_components.apple_find.backend.environment import Environment
    from custom_components.apple_find.backend.native_authorization import AuthorizationBridge

    workspace = Environment.for_core(tmp_path)
    workspace.adi.mkdir(parents=True)
    (workspace.state / "account.json").write_text(json.dumps({"login": {"data": {"dsid": "42"}}}))
    (workspace.state / "client-identity.json").write_text(json.dumps({"devid": "test-device"}))
    return AuthorizationBridge(workspace=workspace, provider=SimpleNamespace(_lock=asyncio.Lock()))


def test_failed_optional_enrollment_is_retryable_without_replacing_device_session(optional_enrollment, monkeypatch):
    from unittest.mock import AsyncMock

    bridge = optional_enrollment
    register = AsyncMock(return_value="enrollment_failed")
    monkeypatch.setattr(bridge, "_register_people", register)
    account = bridge.state / "account.json"
    generation = account.stat().st_mtime_ns

    async def run():
        assert await bridge.enroll_people() == "enrollment_failed"
        assert await bridge.enroll_people() == "previous_failure"
        assert register.await_count == 1
        assert await bridge.enroll_people(retry=True) == "enrollment_failed"
        assert register.await_count == 2
        assert await bridge.handle({"action": "status"}) == {"status": "authorized"}

    asyncio.run(run())
    assert account.stat().st_mtime_ns == generation
    assert not list(bridge.state.glob("pending-people-*"))


def test_optional_enrollment_reuses_existing_registration_and_partial_push(optional_enrollment, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from unittest.mock import AsyncMock
    from custom_components.apple_find.backend.native_authorization import people_registered

    bridge = optional_enrollment
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local-test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    identity = {"key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode(),
                "cert": cert.public_bytes(serialization.Encoding.PEM).decode()}
    push = identity | {"device_id": "test-device", "token": "synthetic"}
    (bridge.state / "apns-identity.json").write_text(json.dumps(push))
    calls = []

    async def register(stage):
        calls.append(stage)
        assert json.loads((stage / "apns-identity.json").read_text()) == push
        for filename, record in {
            "findmy-settings.json": {"dsid": "42", "config": {"test": True}},
            "ids-registration.json": identity | {"uris": ["synthetic"]},
            "ids-message-keys.json": dict.fromkeys(("device", "prekey", "legacy_sign", "legacy_encrypt"), "test"),
            "ids-auth.json": {}, "ids-handles.json": {},
        }.items():
            (stage / filename).write_text(json.dumps(record))
        (stage / "ids-auth-key.pem").write_text("unused")
        return "ready"

    monkeypatch.setattr(bridge, "_register_people", register)
    verify = AsyncMock(return_value=True)
    monkeypatch.setattr(bridge, "_verify_saved_push", verify)
    assert asyncio.run(bridge.enroll_people()) == "registered"
    assert people_registered(bridge.state)
    assert asyncio.run(bridge.enroll_people()) == "ready"
    verify.assert_not_awaited()
    assert asyncio.run(bridge.enroll_people(retry=True)) == "ready"
    verify.assert_awaited_once()
    assert len(calls) == 1

    # A failed verification starts fresh, but a failed enrollment keeps the original IDS pair.
    verify.return_value = False

    async def failed_replacement(stage):
        assert not (stage / "apns-identity.json").exists()
        (stage / "apns-identity.json").write_text(json.dumps(push | {"token": "replacement"}))
        return "enrollment_failed"

    monkeypatch.setattr(bridge, "_register_people", failed_replacement)
    assert asyncio.run(bridge.enroll_people(retry=True)) == "enrollment_failed"
    assert json.loads((bridge.state / "apns-identity.json").read_text()) == push
    assert asyncio.run(bridge.enroll_people()) == "previous_failure"


def test_changed_account_discards_optional_enrollment_result(optional_enrollment, monkeypatch):
    import os

    bridge = optional_enrollment

    async def replace_session(stage):
        account = bridge.state / "account.json"
        generation = account.stat().st_mtime_ns
        os.utime(account, ns=(generation + 1000000, generation + 1000000))
        return "enrollment_failed"

    monkeypatch.setattr(bridge, "_register_people", replace_session)
    assert asyncio.run(bridge.enroll_people()) == "superseded"
    assert not (bridge.state / "people-enrollment-attempt.json").exists()


@pytest.mark.parametrize(("exit_code", "detail"), [
    (14, "apns_probe"), (20, "apns_activation"), (21, "apns_activation_signature_rejected"),
    (22, "apns_courier"), (None, "timed out"),
])
def test_push_enrollment_failure_logs_warning(optional_enrollment, monkeypatch, caplog, exit_code, detail):
    import logging
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    bridge = optional_enrollment
    wait = AsyncMock(return_value=exit_code, side_effect=TimeoutError if exit_code is None else None)
    command = SimpleNamespace(wait=wait, returncode=1 if exit_code is None else exit_code)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=command))
    with caplog.at_level(logging.WARNING):
        assert asyncio.run(bridge._register_people(bridge.state)) == "enrollment_failed"
    assert any(record.levelno == logging.WARNING and detail in record.getMessage()
               for record in caplog.records)


def test_login_finishes_while_device_service_is_unavailable(monkeypatch, tmp_path):
    import io
    import logging
    import sys
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock
    from findmy import LoginState
    from custom_components.apple_find.backend import apple_probe, native_authorization, native_devices

    data = {"account": {"password": "test"}, "login": {"data": {"dsid": "42"}}}
    account = SimpleNamespace(_uid="user", _devid="device", ids_bootstrap={}, close=AsyncMock(),
                              login=AsyncMock(return_value=LoginState.LOGGED_IN), to_json=lambda: data)
    provider = SimpleNamespace(get_headers=AsyncMock(return_value={"X-Mme-Device-Id": "device"}),
                               _mac_provider=SimpleNamespace(identity={"local_user_uuid": "user"}), to_json=dict)
    monkeypatch.setattr(apple_probe, "PRIVATE", tmp_path)
    monkeypatch.setattr(apple_probe, "ResearchAccount", lambda _: account)
    monkeypatch.setattr(apple_probe, "ResearchAnisetteProvider", lambda **_: provider)
    monkeypatch.setattr(apple_probe, "VerifiedHttpSession", Mock())
    discover = AsyncMock(side_effect=ConnectionError)
    monkeypatch.setattr(native_devices, "fetch_devices", discover)
    monkeypatch.setattr(native_devices, "prepare_device_session", discover)
    monkeypatch.setattr(logging, "disable", lambda *_: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"username":"user","password":"test"}\n'))
    # The worker redirects its diagnostic stdout and replies through a duplicate fd.
    response = tmp_path / "response"
    with response.open("w") as stream, monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", stream)
        asyncio.run(native_authorization.worker())
    assert json.loads(response.read_text()) == {"status": "authenticated"}
    assert json.loads((tmp_path / "account.json").read_text())["account"]["password"] is None
    assert not (tmp_path / "native-devices.json").exists()
    discover.assert_not_awaited()


def test_sign_in_failure_logs_only_safe_diagnostics(caplog):
    import logging
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock
    from findmy import LoginState
    from custom_components.apple_find.backend import native_authorization as auth

    account = SimpleNamespace(
        last_stage="mobileme_delegate", login_state=LoginState.AUTHENTICATED,
        _http=SimpleNamespace(last_response_status=200, last_token_headers={"private": "secret"}),
        validation_status={"validation_http": 200, "validation_ec": 0},
        diagnostics=[{"stage": "mobileme_delegate", "delegate_status": -1,
                      "outer_status": "secret", "message": "secret"}],
    )
    failure = auth.sign_in_failure(account, RuntimeError("secret"))
    assert failure == {"origin": "RuntimeError", "stage": "mobileme_delegate", "state": "AUTHENTICATED",
                       "http_status": 200, "validation_http": 200, "validation_ec": 0, "delegate_status": -1}
    bridge = auth.AuthorizationBridge()
    response = json.dumps({"status": "authorization_failed", "failure": failure}).encode()
    bridge.process = SimpleNamespace(stdin=Mock(drain=AsyncMock()), stdout=AsyncMock())
    bridge.process.stdout.readline.return_value = response
    with caplog.at_level(logging.DEBUG, logger=auth.__name__):
        assert asyncio.run(bridge.exchange({"code": "123456"})) == "authorization_failed"
    assert "mobileme_delegate" in caplog.text and "validation_ec" in caplog.text
    assert "secret" not in caplog.text and "123456" not in caplog.text


@pytest.mark.parametrize("outcome", ["success", "pending", "changed_account", "missing_token", "missing_ec"])
def test_worker_handles_one_followup_challenge(monkeypatch, tmp_path, outcome):
    import io
    import logging
    import sys
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from findmy import LocalAnisetteProvider, LoginState
    from custom_components.apple_find.backend import apple_probe as probe, native_authorization as auth

    account = probe.ResearchAccount(LocalAnisetteProvider())
    provider = SimpleNamespace(get_headers=AsyncMock(return_value={"X-Mme-Device-Id": "device"}),
                               _mac_provider=SimpleNamespace(identity={"local_user_uuid": "user"}), to_json=dict)
    prompts, submissions = [], []

    async def login(username, password):
        account._password = password
        return account._set_login_state(LoginState.REQUIRE_2FA, {"adsid": "a", "idms_token": "first"})

    async def prompt():
        prompts.append(account._login_state_data["idms_token"])

    async def validate(url, headers):
        submissions.append(headers["security-code"])
        return SimpleNamespace(ok=True, status_code=200, _content=b"",
                               plist=lambda: {} if outcome == "missing_ec" else {"ec": 0})

    async def replay():
        account.last_stage = "grandslam_complete"
        if len(submissions) == 2 and outcome == "success":
            return account._set_login_state(LoginState.AUTHENTICATED, {"adsid": "a", "idms_pet": "pet"})
        return account._set_login_state(LoginState.REQUIRE_2FA, {
            "adsid": "b" if outcome == "changed_account" else "a",
            "idms_token": "" if outcome == "missing_token" else "second",
        })

    account.login = login
    account.td_2fa_request = prompt
    account.twofactor_headers = AsyncMock(return_value={})
    account._gsa_authenticate = replay
    account._login_mobileme = AsyncMock(return_value=LoginState.LOGGED_IN)
    account.ids_bootstrap = {}
    account.to_json = lambda: {"account": {"password": "test"}}
    monkeypatch.setattr(probe, "PRIVATE", tmp_path)
    monkeypatch.setattr(probe, "ResearchAccount", lambda _: account)
    monkeypatch.setattr(probe, "ResearchAnisetteProvider", lambda **_: provider)
    monkeypatch.setattr(probe, "VerifiedHttpSession", lambda _: SimpleNamespace(get=validate, close=AsyncMock()))
    monkeypatch.setattr(logging, "disable", lambda *_: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(
        '{"username":"user","password":"test"}\n{"action":"verify","code":"123456"}\n'
        '{"action":"verify","code":"654321"}\n'))
    response = tmp_path / "response"
    with response.open("w") as stream, monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", stream)
        asyncio.run(auth.worker())
    replies = [json.loads(line) for line in response.read_text().splitlines()]
    followup = outcome in ("success", "pending")
    assert prompts == (["first", "second"] if followup else ["first"])
    assert submissions == (["123456", "654321"] if followup else ["123456"])
    assert [r["status"] for r in replies[:-1]] == ["verification_required"] * len(prompts)
    if outcome == "success":
        assert replies[-1]["status"] == "authenticated"
        account._login_mobileme.assert_awaited_once()
    else:
        assert replies[-1]["status"] == "authorization_failed"
        assert replies[-1]["failure"]["followup_allowed"] is (not followup)
        account._login_mobileme.assert_not_awaited()
        assert not (tmp_path / "account.json").exists()
