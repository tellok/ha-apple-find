"""HA's private Unix-socket bridge for native Apple sign-in."""
import asyncio
from datetime import datetime, timezone
from contextlib import suppress
import json
import logging
import os
from pathlib import Path
import secrets
import signal
import shutil
import sys
import tempfile

from .environment import Environment, environment, failure_origin, module_command
from .prepare_people import APNS_FAILURES, STEP_EXIT_CODES

STATE = environment.state
LOGGER = logging.getLogger(__name__)
SOCKET = STATE / "authorization.sock"
SESSION_FILES = ("account.json", "ids-bootstrap.json", "gsa-session.plist",
                 "gsa-header-tokens.json", "auth-cookies.json", "anisette-state.json",
                 "client-identity.json")
REGISTRATION_FILES = ("apns-identity.json", "ids-registration.json", "ids-message-keys.json",
                      "ids-auth.json", "ids-auth-key.pem", "ids-handles.json", "findmy-settings.json")


def account_dsid(directory):
    try:
        return str(json.loads((directory / "account.json").read_text())["login"]["data"]["dsid"])
    except (FileNotFoundError, KeyError, TypeError, ValueError):
        return None


def usable_identity(record):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(record["cert"].encode())
    key = serialization.load_pem_private_key(record["key"].encode(), password=None)
    now = datetime.now(timezone.utc)
    return (cert.not_valid_before_utc <= now < cert.not_valid_after_utc
            and cert.public_key().public_numbers() == key.public_key().public_numbers())


def saved_push(directory):
    try:
        record = json.loads((directory / "apns-identity.json").read_text())
        if record["device_id"] and usable_identity(record):
            return record
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        pass
    return None


def people_http_ready(directory):
    """A saved Friends client can still read shares during a courier outage."""
    try:
        settings = json.loads((directory / "findmy-settings.json").read_text())
        push = json.loads((directory / "apns-identity.json").read_text())
        return (account_dsid(directory) == str(settings["dsid"]) and bool(settings["config"])
                and bool(push["token"]) and bool(push["device_id"]))
    except (OSError, ValueError, TypeError, KeyError):
        return False


def people_registered(directory):
    """Check the files used by collectors, including pre-upgrade registrations."""
    try:
        def read(name):
            return json.loads((directory / name).read_text())

        settings = read("findmy-settings.json")
        if account_dsid(directory) != str(settings["dsid"]) or not settings["config"]:
            return False
        push = saved_push(directory)
        registration = read("ids-registration.json")
        keys = read("ids-message-keys.json")
        return (bool(push and push.get("token") and registration["uris"])
                and all(keys.get(k) for k in ("device", "prekey", "legacy_sign", "legacy_encrypt"))
                and usable_identity(registration))
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        return False


def sign_in_failure(account, error):
    """Keep only shareable diagnostics before the staged session is removed."""
    details = {"origin": failure_origin(error)}
    stage = getattr(account, "last_stage", None)
    if stage in ("request_trusted_device_2fa", "submit_trusted_device_2fa",
                 "grandslam_init", "grandslam_complete", "mobileme_delegate"):
        details["stage"] = stage
    state = getattr(account, "login_state", None)
    if state is not None:
        details["state"] = state.name
    status = getattr(account._http, "last_response_status", None)
    if type(status) is int:
        details["http_status"] = status
    details.update(getattr(account, "validation_status", {}))
    steps = getattr(account, "diagnostics", [])
    if steps and steps[-1].get("stage") == stage:
        for key in ("ec", "outer_status", "delegate_status"):
            value = steps[-1].get(key)
            if type(value) is int:
                details[key] = value
    return details


async def worker():
    """One staged login, with the password kept in this process through 2FA."""
    from findmy import LoginState
    from .apple_probe import (PRIVATE, PROXY, ResearchAccount, ResearchAnisetteProvider,
                             VerificationCodeRejected, VerifiedHttpSession, save_private)

    def reply(status, *, failure=None):
        response = {"status": status}
        if failure:
            response["failure"] = failure
        print(json.dumps(response), file=responses, flush=True)

    responses = os.fdopen(os.dup(sys.stdout.fileno()), "w")
    # Research routines print diagnostics. Keep them out of the IPC channel.
    with open(os.devnull, "w") as devnull:
        os.dup2(devnull.fileno(), sys.stdout.fileno())
    logging.disable(logging.CRITICAL)
    provider = ResearchAnisetteProvider(libs_path=PRIVATE / "anisette-libs.bin")
    account = ResearchAccount(provider)
    account._http = VerifiedHttpSession(PROXY)
    try:
        identity = await provider.get_headers(account._uid, account._devid)
        account._devid = identity["X-Mme-Device-Id"]
        account._uid = provider._mac_provider.identity["local_user_uuid"]
        save_private(PRIVATE / "client-identity.json", {"uid": account._uid, "devid": account._devid})
        request = json.loads(sys.stdin.readline())
        result = await account.login(request["username"], request.pop("password"))
        if result == LoginState.REQUIRE_2FA:
            await account.td_2fa_request()
            reply("verification_required")
            allow_followup = True
            while result == LoginState.REQUIRE_2FA:
                line = await asyncio.to_thread(sys.stdin.readline)
                if not line:
                    return
                request = json.loads(line)
                if request["action"] == "resend":
                    await account.td_2fa_request()
                    reply("verification_required")
                    continue
                try:
                    result = await account.td_2fa_submit(request.pop("code"), allow_followup=allow_followup)
                    if result == LoginState.REQUIRE_2FA:
                        allow_followup = False
                        await account.td_2fa_request()
                        reply("verification_required")
                except VerificationCodeRejected:
                    reply("invalid_code")
        if result != LoginState.LOGGED_IN:
            reply("invalid_auth")
            return
        data = account.to_json()
        data["account"]["password"] = None
        save_private(PRIVATE / "account.json", data)
        save_private(PRIVATE / "ids-bootstrap.json", account.ids_bootstrap)
        save_private(PRIVATE / "anisette-state.json", provider.to_json())
        reply("authenticated")
    except Exception as error:
        reply("invalid_auth" if getattr(account._http, "last_response_status", None) in (401, 403)
              else "authorization_failed", failure=sign_in_failure(account, error))
    finally:
        await account.close()
        responses.close()


class AuthorizationBridge:
    def __init__(self, *, workspace=None, provider=None):
        self.environment = workspace
        self.provider = provider
        self.lock = asyncio.Lock()
        self.process = self.directory = self.session = self.expiry = None

    async def discard(self):
        if self.expiry:
            self.expiry.cancel()
            self.expiry = None
        if self.process is not None:
            if self.process.returncode is None:
                with suppress(ProcessLookupError):
                    self.process.kill()
            await self.process.wait()
            self.process = None
        if self.directory is not None:
            self.directory.cleanup()
            self.directory = None
        self.session = None

    async def expire(self, session):
        async with self.lock:
            if self.session == session:
                LOGGER.debug("Discarding expired Apple sign-in challenge")
                await self.discard()

    @property
    def state(self):
        return self.environment.state if self.environment else STATE

    @property
    def settings(self):
        return self.environment or Environment.from_shell()

    async def start(self):
        await self.discard()
        # Keep checkpoints and failed attempts separate from the active collectors.
        self.directory = tempfile.TemporaryDirectory(dir=self.state, prefix="pending-auth-")
        stage = Path(self.directory.name)
        adi = stage / "adi"
        if self.provider is None:
            shutil.copytree(self.settings.adi, adi)
        else:
            async with self.provider._lock:
                shutil.copytree(self.settings.adi, adi)
        self.session = secrets.token_urlsafe(24)
        session = self.session
        self.expiry = asyncio.get_running_loop().call_later(
            480, lambda: asyncio.create_task(self.expire(session))
        )
        self.process = await asyncio.create_subprocess_exec(
            *module_command("native_authorization", "--worker"),
            env=self.settings.subprocess_env(staged_state=stage),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        )

    async def exchange(self, request):
        self.process.stdin.write(json.dumps(request).encode() + b"\n")
        await self.process.stdin.drain()
        raw = await asyncio.wait_for(self.process.stdout.readline(), 180)
        response = json.loads(raw)
        if failure := response.get("failure"):
            LOGGER.debug("Apple sign-in worker failed (%s)", failure)
        return response["status"]

    async def commit(self):
        stage = Path(self.directory.name)
        current = account_dsid(self.state)
        candidate = account_dsid(stage)
        if candidate is None or current and current != candidate:
            return "account_mismatch"
        # Copy a successful ADI resync from the staged area before publishing the session.
        if self.provider is None:
            self.publish(stage)
        else:
            async with self.provider._lock:
                self.publish(stage)
                await self.provider.close()
        return "authorized"

    async def enroll_people(self, *, retry=False):
        """Stage optional registration independently of the published device session."""
        from .apple_probe import save_private

        account = self.state / "account.json"
        if not account.is_file():
            return "login_required"
        generation = account.stat().st_mtime_ns
        marker = self.state / "people-enrollment-attempt.json"
        try:
            previous = json.loads(marker.read_text())
        except (FileNotFoundError, ValueError):
            previous = None
        if not isinstance(previous, dict) or previous.get("generation") != generation:
            previous = {}
        if not retry and previous.get("status") == "failed":
            return "previous_failure"
        registered = people_registered(self.state)
        if registered:
            if not retry and previous.get("status") == "ready":
                return "ready"
            ready = await self._verify_saved_push()
            if account.stat().st_mtime_ns != generation:
                return "superseded"
            if ready:
                save_private(marker, {"generation": generation, "status": "ready"})
                return "ready"

        with tempfile.TemporaryDirectory(dir=self.state, prefix="pending-people-") as directory:
            stage = Path(directory)
            async with self.provider._lock:
                shutil.copytree(self.settings.adi, stage / "adi")
                for name in SESSION_FILES:
                    if (self.state / name).is_file():
                        shutil.copy2(self.state / name, stage / name)
            if account.stat().st_mtime_ns != generation:
                return "superseded"
            # A complete registration that failed verification needs a fresh receiver.
            previous_push = None if registered else saved_push(self.state)
            identity = json.loads((stage / "client-identity.json").read_text())
            if previous_push and previous_push["device_id"] == identity["devid"]:
                save_private(stage / "apns-identity.json", previous_push)
            status = await self._register_people(stage)
            if account.stat().st_mtime_ns != generation:
                return "superseded"
            if (status != "ready" or not people_registered(stage)
                    or not all((stage / name).is_file() for name in REGISTRATION_FILES)):
                push = saved_push(stage)
                if not registered and push and push["device_id"] == identity["devid"]:
                    save_private(self.state / "apns-identity.json", push)
                save_private(marker, {"generation": generation, "status": "failed"})
                return "enrollment_failed"
            (self.state / "findmy-settings.json").unlink(missing_ok=True)
            for name in REGISTRATION_FILES:
                (stage / name).replace(self.state / name)
            save_private(marker, {"generation": generation, "status": "ready"})
            return "registered"

    async def _verify_saved_push(self):
        from .apns_probe import connect
        from .apple_probe import PROXY, VerifiedHttpSession
        from .environment import failure_origin

        http = VerifiedHttpSession(PROXY, persist_cookies=False)
        try:
            async with asyncio.timeout(65):
                await connect(http, saved_push(self.state), signed=True)
        except Exception as error:
            LOGGER.warning("Saved Apple Find APNs receiver failed (%s)", failure_origin(error))
            return False
        finally:
            await http.close()
        return True

    async def _register_people(self, stage):
        LOGGER.debug("Enrolling Apple Find push and location services")
        command = await asyncio.create_subprocess_exec(
            *module_command("prepare_people"),
            env=self.settings.subprocess_env(staged_state=stage),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, start_new_session=True,
        )
        try:
            exit_code = await asyncio.wait_for(command.wait(), 210)
            if exit_code != 0:
                step = APNS_FAILURES.get(exit_code) or next(
                    (name for name, code in STEP_EXIT_CODES.items() if code == exit_code), "unknown"
                )
                LOGGER.warning("Apple Find enrollment failed at %s (exit code: %d)", step, exit_code)
                return "enrollment_failed"
            LOGGER.debug("Apple Find push and location services enrolled")
        except TimeoutError:
            LOGGER.warning("Apple Find friend registration timed out after 210 seconds")
            return "enrollment_failed"
        finally:
            if command.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(command.pid, signal.SIGKILL)
                await command.wait()
        return "ready"

    def publish(self, stage):
        adi = self.settings.adi
        for path in (stage / "adi").rglob("*"):
            if path.is_file():
                destination = adi / path.relative_to(stage / "adi")
                destination.parent.mkdir(parents=True, exist_ok=True)
                if not destination.is_file() or destination.read_bytes() != path.read_bytes():
                    path.replace(destination)
        for name in SESSION_FILES:
            if name != "account.json" and (stage / name).is_file():
                (stage / name).replace(self.state / name)
        (stage / "account.json").replace(self.state / "account.json")
        for source in ("people", "devices", "contacts", "items"):
            (self.state / f"reauth-{source}.json").unlink(missing_ok=True)

    async def handle(self, request):
        action = request.get("action")
        async with self.lock:
            if action == "status":
                return {"status": "authorized" if account_dsid(self.state) else "login_required"}
            if action == "login":
                if not isinstance(request.get("username"), str) or not isinstance(request.get("password"), str):
                    return {"status": "invalid_auth"}
                await self.start()
            elif action not in ("verify", "resend", "cancel") or self.session is None or request.get("session") != self.session:
                return {"status": "session_expired"}
            if action == "cancel":
                await self.discard()
                return {"status": "cancelled"}
            try:
                status = await self.exchange(request)
                if status in ("verification_required", "invalid_code"):
                    return {"status": status, "session": self.session}
                if status == "authenticated":
                    status = await self.commit()
                return {"status": status}
            finally:
                if "status" not in locals() or status not in ("verification_required", "invalid_code"):
                    await self.discard()

    async def serve(self, reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readline(), 5)
            result = await self.handle(json.loads(raw))
        except Exception as error:
            print(type(error).__name__, flush=True)
            result = {"status": "authorization_failed"}
        try:
            writer.write(json.dumps(result).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


async def main():
    bridge = AuthorizationBridge()
    SOCKET.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(bridge.serve, path=SOCKET, limit=16384)
    SOCKET.chmod(0o600)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(worker() if "--worker" in sys.argv else main())
