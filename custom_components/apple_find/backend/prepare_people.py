"""Enroll the authorized Linux identity and fetch service settings without requesting a location."""

import argparse
import json
import os
import subprocess
import sys

from .environment import module_command


# Expose only the failed command through the process exit status. Its output
# can contain private account data and stays outside the Home Assistant log.
STEP_EXIT_CODES = {
    "nac_probe": 10,
    "people_bootstrap": 11,
    "account_settings": 12,
    "ids_enroll": 13,
    "apns_probe": 14,
    "ids_register": 15,
}


APNS_FAILURES = {
    20: "apns_activation",
    21: "apns_activation_signature_rejected",
    22: "apns_courier",
}


def step(script, *arguments):
    try:
        subprocess.run(module_command(script, *arguments), check=True)
    except subprocess.CalledProcessError as error:
        if script == "apns_probe" and error.returncode in APNS_FAILURES:
            sys.exit(error.returncode)
        sys.exit(STEP_EXIT_CODES[script])


def main():
    from .apple_probe import PRIVATE
    from .native_authorization import saved_push

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", choices=("global", "cn"), default="global")
    args = parser.parse_args()
    login = json.loads((PRIVATE / "account.json").read_text())["login"]["data"]
    if not login.get("dsid") or not login.get("mobileme_data"):
        raise ValueError("Complete Apple login first")

    # Reuse the saved receiver or activate one before enrolling it in IDS.
    previous_push = saved_push(PRIVATE)
    step("apns_probe")
    push_path = PRIVATE / "apns-identity.json"
    reused_push = previous_push is not None and previous_push["cert"] == json.loads(push_path.read_text())["cert"]

    # Use the PET promptly after 2FA and get a fresh validation blob for each registration request.
    step("nac_probe")
    step("people_bootstrap", "--ids-only", "--region", args.region)
    delegates = json.loads((PRIVATE / "delegates-v2.json").read_text())["delegates"]
    if delegates.get("com.apple.private.ids", {}).get("status") != 0:
        raise ValueError("Apple did not issue the IDS delegate")
    step("account_settings")
    settings = json.loads((PRIVATE / "findmy-settings.json").read_text())
    if str(settings.get("dsid")) != str(login["dsid"]):
        raise ValueError("Find My service settings belong to another account")
    tokens = settings.get("tokens", {}) | login["mobileme_data"]["tokens"]
    if not tokens.get("mmeFMFAppToken") or not tokens.get("searchPartyToken"):
        raise ValueError("Apple did not issue both Find My People tokens")
    step("ids_enroll")
    step("nac_probe")
    try:
        step("ids_register")
    except SystemExit as error:
        if not reused_push or error.code != STEP_EXIT_CODES["ids_register"]:
            raise
        # IDS can reject the saved receiver even after the courier accepted it.
        push_path.unlink()
        step("apns_probe")
        step("nac_probe")
        step("ids_register")
    print(json.dumps({"stage": "people_enrollment", "status": "ready_for_selected_share"}))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (KeyError, OSError, ValueError) as error:
        print(json.dumps({"stage": "people_enrollment", "status": "failed", "error": type(error).__name__}))
        raise SystemExit(1) from None
