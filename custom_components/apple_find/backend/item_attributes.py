"""Project Find My metadata into Home Assistant without exposing key material."""

from .item_findmy.cloudkit.beacons import accessories_from_records, decrypt_records, group_records

BEACON_ATTRIBUTES = {
    "batteryLevel": "battery_level",
    "vendorId": "vendor_id",
    "productId": "product_id",
    "systemVersion": "software_version",
    "isZeus": "is_zeus",
    "stableIdentifier": "stable_identifier",
}
NAMING_ATTRIBUTES = {"emoji": "emoji", "roleId": "role_id"}
ITEM_FIELDS = ("identifier", "name", "model", "serial_number", "paired_at", "group_identifier",
               "alignment_date", "alignment_index")
REPORT_FIELDS = ("report_confidence", "report_status")


def record_attributes(values, fields):
    return {attribute: values[field] for field, attribute in fields.items()
            if field in values and type(values[field]) in (str, int, float, bool)}


async def read_accessory_catalog(client):
    """Read the same accessory records as FindMy.py, retaining display metadata."""
    zone_keys = await client.zone_keys()
    records = await client.records()
    decrypted = decrypt_records(
        records, zone_keys, default_master_keys=await client.store.zone_record_defaults(zone_keys),
    )
    metadata = {}
    for group in group_records(decrypted):
        attrs = record_attributes(group.beacon.values, BEACON_ATTRIBUTES)
        if group.naming is not None:
            attrs.update(record_attributes(group.naming.values, NAMING_ATTRIBUTES))
        metadata[group.beacon.name] = attrs
    accessories = [item.to_json() for item in accessories_from_records(decrypted) if item.identifier]
    return accessories, {item["identifier"]: metadata.get(item["identifier"], {}) for item in accessories}


def item_attributes(mapping, metadata, previous_report):
    attributes = {field: mapping[field] for field in ITEM_FIELDS if mapping.get(field) is not None}
    allowed = (*BEACON_ATTRIBUTES.values(), *NAMING_ATTRIBUTES.values())
    attributes.update({field: metadata[field] for field in allowed if field in metadata})
    attributes.update({field: previous_report[field] for field in REPORT_FIELDS if field in previous_report})
    return attributes


def report_attributes(report):
    return {"report_confidence": report.confidence, "report_status": report.status}
