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


def test_missing_push_identity_survives_enrollment_subprocess(monkeypatch):
    import subprocess
    from unittest.mock import Mock
    import pytest
    from custom_components.apple_find.backend import prepare_people

    monkeypatch.setattr(subprocess, "run", Mock(side_effect=subprocess.CalledProcessError(23, "apns_probe")))
    with pytest.raises(SystemExit) as failure:
        prepare_people.step("apns_probe")
    assert prepare_people.APNS_FAILURES[failure.value.code] == "apns_identity_unavailable"


def test_missing_push_identity_stops_before_network(monkeypatch, tmp_path):
    import asyncio
    from unittest.mock import Mock
    import pytest
    from custom_components.apple_find.backend import apns_probe, prepare_people

    monkeypatch.setattr(apns_probe, "PRIVATE", tmp_path)
    http = Mock()
    monkeypatch.setattr(apns_probe, "VerifiedHttpSession", http)
    with pytest.raises(SystemExit) as failure:
        asyncio.run(apns_probe.main())
    assert failure.value.code == prepare_people.APNS_IDENTITY_UNAVAILABLE
    http.assert_not_called()
