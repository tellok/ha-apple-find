import gzip
import hashlib
import plistlib

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from custom_components.apple_find.enrollment import authenticate_body


def test_ids_csr_has_legacy_signature_and_profile_cn():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    compressed = authenticate_body(key, "synthetic-profile", "synthetic-token")
    xml = gzip.decompress(compressed)
    assert xml.startswith(b"<?xml")
    payload = plistlib.loads(xml)
    csr = x509.load_der_x509_csr(payload["csr"])
    # Modern CSR convenience validation rejects SHA-1 by policy, although the
    # legacy protocol specifically requires it. Check the actual signature.
    key.public_key().verify(csr.signature, csr.tbs_certrequest_bytes, padding.PKCS1v15(), hashes.SHA1())
    assert csr.signature_hash_algorithm.name == "sha1"
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == hashlib.sha1(b"synthetic-profile").hexdigest().upper()
    assert payload["realm-user-id"] == "synthetic-profile"


def test_prepare_people_identifies_failed_push_step(monkeypatch):
    import subprocess
    from unittest.mock import Mock
    import pytest
    from custom_components.apple_find.backend import prepare_people

    monkeypatch.setattr(subprocess, "run", Mock(side_effect=subprocess.CalledProcessError(1, "apns_probe")))
    with pytest.raises(SystemExit) as failure:
        prepare_people.step("apns_probe")
    assert failure.value.code == prepare_people.STEP_EXIT_CODES["apns_probe"]


def test_signature_rejection_survives_enrollment_subprocess(monkeypatch):
    import subprocess
    from unittest.mock import Mock
    import pytest
    from custom_components.apple_find.backend import prepare_people

    monkeypatch.setattr(subprocess, "run", Mock(side_effect=subprocess.CalledProcessError(21, "apns_probe")))
    with pytest.raises(SystemExit) as failure:
        prepare_people.step("apns_probe")
    assert prepare_people.APNS_FAILURES[failure.value.code] == "apns_activation_signature_rejected"


def test_apns_reuses_saved_identity_or_activates_once(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    import pytest
    from custom_components.apple_find.backend import apns_probe, native_authorization

    saved = {"token": "saved"}
    fresh = {"cert": "new"}
    for previous, connect_results, expected_exit in (
        (saved, [None], None),
        (None, [None], None),
        (saved, [ConnectionError, None], None),
        (saved, [ConnectionError, ConnectionError], 22),
    ):
        http = SimpleNamespace(close=AsyncMock())
        activate = AsyncMock(return_value=fresh)
        connect = AsyncMock(side_effect=connect_results)
        monkeypatch.setattr(native_authorization, "saved_push", lambda _: previous)
        monkeypatch.setattr(apns_probe, "VerifiedHttpSession", lambda _: http)
        monkeypatch.setattr(apns_probe, "activate", activate)
        monkeypatch.setattr(apns_probe, "connect", connect)
        if expected_exit is None:
            asyncio.run(apns_probe.main())
        else:
            with pytest.raises(SystemExit) as failure:
                asyncio.run(apns_probe.main())
            assert failure.value.code == expected_exit
        if previous is not None:
            assert connect.await_args_list[0].args == (http, saved)
            assert connect.await_args_list[0].kwargs == {"signed": True}
        if previous is None or len(connect_results) > 1:
            activate.assert_awaited_once_with(http)
            assert connect.await_args.args == (http, fresh)
        else:
            activate.assert_not_awaited()
        assert connect.await_count == len(connect_results)
        http.close.assert_awaited_once()


def test_ids_rejection_replaces_only_a_reused_apns_receiver(monkeypatch, tmp_path):
    import json
    import sys

    import pytest

    from custom_components.apple_find.backend import apple_probe, native_authorization, prepare_people

    monkeypatch.setattr(apple_probe, "PRIVATE", tmp_path)
    monkeypatch.setattr(sys, "argv", ["prepare_people"])
    for filename, payload in {
        "account.json": {"login": {"data": {
            "dsid": "42", "mobileme_data": {"tokens": {"mmeFMFAppToken": "test", "searchPartyToken": "test"}},
        }}},
        "delegates-v2.json": {"delegates": {"com.apple.private.ids": {"status": 0}}},
        "findmy-settings.json": {"dsid": "42"},
    }.items():
        (tmp_path / filename).write_text(json.dumps(payload))
    push_path = tmp_path / "apns-identity.json"

    for courier_reused_saved in (True, False):
        push_path.write_text('{"cert": "saved"}')
        monkeypatch.setattr(native_authorization, "saved_push", lambda _: {"cert": "saved"})
        calls = []

        def step(script, *args):
            calls.append(script)
            if script == "apns_probe":
                if calls.count(script) == 2:
                    assert not push_path.exists()
                    push_path.write_text('{"cert": "fresh"}')
                elif not courier_reused_saved:
                    push_path.write_text('{"cert": "fresh"}')
            if script == "ids_register" and calls.count(script) == 1:
                raise SystemExit(prepare_people.STEP_EXIT_CODES[script])

        monkeypatch.setattr(prepare_people, "step", step)
        if courier_reused_saved:
            prepare_people.main()
            assert calls[-4:] == ["ids_register", "apns_probe", "nac_probe", "ids_register"]
        else:
            with pytest.raises(SystemExit) as error:
                prepare_people.main()
            assert error.value.code == prepare_people.STEP_EXIT_CODES["ids_register"]
            assert calls.count("apns_probe") == 1
