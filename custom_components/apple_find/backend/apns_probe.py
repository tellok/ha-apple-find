"""Verify the courier connection for a saved APNs receiver identity."""
import asyncio
import base64
import json
import logging
import os
import plistlib
import secrets
import time
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .environment import log_diagnostic
from .apple_probe import PROXY, PRIVATE, VerifiedHttpSession, save_private


def frame(command, fields):
    payload = b"".join(bytes([tag]) + len(value).to_bytes(2, "big") + value
                       for tag, value in fields)
    return bytes([command]) + len(payload).to_bytes(4, "big") + payload


async def read_frame(reader):
    header = await reader.readexactly(5)
    size = int.from_bytes(header[1:], "big")
    if size > 1024 * 1024:
        raise ValueError("Oversized APNs frame")
    payload = await reader.readexactly(size)
    fields = []
    while payload:
        if len(payload) < 3:
            raise ValueError("Truncated APNs field")
        length = int.from_bytes(payload[1:3], "big")
        if len(payload) < 3 + length:
            raise ValueError("Truncated APNs field value")
        fields.append((payload[0], payload[3:3 + length]))
        payload = payload[3 + length:]
    return header[0], fields


def courier_connect_fields(identity, *, signed):
    fields = [(2, b"\x01"), (5, (0x41 if signed else 0x45).to_bytes(4, "big"))]
    if identity.get("token"):
        fields.insert(0, (1, base64.b64decode(identity["token"])))
    if signed:
        nonce = b"\x00" + (int(time.time()) * 1000).to_bytes(8, "big") + secrets.token_bytes(8)
        certificate = x509.load_pem_x509_certificate(identity["cert"].encode())
        key = serialization.load_pem_private_key(identity["key"].encode(), password=None)
        signature = b"\x01\x01" + key.sign(nonce, padding.PKCS1v15(), hashes.SHA1())
        fields.extend([(12, certificate.public_bytes(serialization.Encoding.DER)), (13, nonce),
                       (14, signature), (16, (9).to_bytes(2, "big"))])
    return fields


async def connect(http, identity, *, keep_open=False, signed=False):
    response = await http.get("https://init.push.apple.com/bag")
    if not response.ok:
        raise RuntimeError("APNs bag rejected")
    bag = response.plist()
    if "bag" in bag:
        bag = plistlib.loads(bag["bag"])
    suffix = bag["APNSCourierHostname"]
    if not suffix.endswith(".push.apple.com"):
        raise ValueError("Unexpected courier host")
    host = f"{secrets.randbelow(int(bag['APNSCourierHostcount'])) + 1}-{suffix}"
    context = VerifiedHttpSession().tls_context
    alpn = "apns-security-v3" if signed else "apns-security-v2"
    if not signed:
        certfile, keyfile = PRIVATE / "apns-cert.pem", PRIVATE / "apns-key.pem"
        for path, content in ((certfile, identity["cert"]), (keyfile, identity["key"])):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(content)
        # The legacy 1024-bit client certificate needs a lower TLS security level.
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.load_cert_chain(certfile, keyfile)
    context.set_alpn_protocols([alpn])
    writer = None
    retained = False
    try:
        # The numbered address is a routing endpoint. Apple's bag advertises
        # the base courier service identity used by its TLS certificate.
        if PROXY:
            proxy = urlparse(PROXY)
            if proxy.scheme != "http" or not proxy.hostname or proxy.username:
                raise ValueError("Courier requires an HTTP CONNECT proxy without embedded credentials")
            reader, writer = await asyncio.wait_for(asyncio.open_connection(proxy.hostname, proxy.port or 80), 15)
            writer.write(f"CONNECT {host}:5223 HTTP/1.1\r\nHost: {host}:5223\r\n\r\n".encode())
            await writer.drain()
            reply = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 20)
            if reply.split(b" ", 2)[1] != b"200":
                raise RuntimeError("Proxy courier tunnel rejected")
            await asyncio.wait_for(writer.start_tls(context, server_hostname=suffix), 20)
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, 5223, ssl=context, server_hostname=suffix), 20
            )
        negotiated = writer.get_extra_info("ssl_object").selected_alpn_protocol()
        if signed and negotiated not in (None, alpn):
            raise RuntimeError("Courier negotiated an unsupported protocol")
        writer.write(frame(7, courier_connect_fields(identity, signed=signed)))
        await writer.drain()
        command, fields = await asyncio.wait_for(read_frame(reader), 20)
        values = dict(fields)
        if command != 8 or values.get(1) != b"\x00":
            raise RuntimeError("Courier connect rejected")
        token = values.get(3) or base64.b64decode(identity.get("token", ""))
        if not token:
            raise RuntimeError("Courier did not issue a token")
        if signed and identity.get("token") and token != base64.b64decode(identity["token"]):
            raise RuntimeError("Signed courier did not retain the registered token")
        identity["token"] = base64.b64encode(token).decode()
        save_private(PRIVATE / "apns-identity.json", identity)
        log_diagnostic(json.dumps({"stage": "apns_courier", "tls_verified": True, "protocol": negotiated,
                          "token_bytes": len(token)}), flush=True)
        if keep_open:
            retained = True
            return reader, writer
    finally:
        if writer is not None and not retained:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


async def main():
    from .native_authorization import saved_push
    from .prepare_people import APNS_IDENTITY_UNAVAILABLE

    identity = saved_push(PRIVATE)
    if identity is None:
        log_diagnostic(json.dumps({"stage": "apns_identity_unavailable"}), flush=True)
        raise SystemExit(APNS_IDENTITY_UNAVAILABLE)
    http = VerifiedHttpSession(PROXY)
    try:
        try:
            await connect(http, identity)
        except Exception as error:
            log_diagnostic(json.dumps({"stage": "apns_courier", "error_type": type(error).__name__}), flush=True)
            raise SystemExit(22) from None
    finally:
        await http.close()


if __name__ == "__main__":

    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    try:
        asyncio.run(main())
    except Exception as exc:
        log_diagnostic(json.dumps({"stage": "apns", "error_type": type(exc).__name__,
                          "ssl_reason": getattr(exc, "reason", None),
                          "verify_message": getattr(exc, "verify_message", None)}), flush=True)
        raise SystemExit(1)
