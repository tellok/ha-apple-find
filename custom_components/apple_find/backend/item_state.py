"""Read account-scoped Find My item configuration."""

import json


def read_items(state):
    from .native_authorization import account_dsid

    try:
        data = json.loads((state / "item-keys.json").read_text())
        if str(data["dsid"]) == account_dsid(state) and isinstance(data["items"], list) and data["items"]:
            return data
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None
