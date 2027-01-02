"""Summarize pytest JUnit XML and enforce the required test coverage."""

import argparse
import sys
import xml.etree.ElementTree as ET


REQUIRED_HA_TESTS = {
    "test_passive_items",
    "test_item_without_cloud_report_never_archives_an_inferred_home",
    "test_saved_device_me_and_contact_keep_original_sample",
}
ITEM_MODULE = "tests.test_native_items"
ITEM_GROUPS = {
    "test_full_hash_cache_stays_bounded_under_lru_churn": 2,
    "test_page_matches_legacy_requests_and_ownership_with_identical_seeds": 6,
    "test_collector_cache_is_scoped_and_releases_invalidated_slots": 7,
    "test_alignment_is_reusable_only_after_valid_publication_and_write": 4,
}
REQUIRED_ITEM_TESTS = {
    "test_sweep_survives_collector_restart_and_drops_removed_items",
    "test_same_hash_reports_resolve_once_per_owner_and_keep_first_valid_tie",
    "test_duplicate_slots_are_distinct_and_items_over_cap_are_still_queried",
}
GATE_MODULE = "tests.test_item_polling_gate"
REQUIRED_GATE_TESTS = {
    "test_regression_decisions",
    "test_regression_rejects_invalid_verification",
    "test_regression_fails_closed",
}


def passed(case):
    return all(case.find(tag) is None for tag in ("failure", "error", "skipped"))


def module_instances(cases, module):
    names = set()
    for case in cases:
        if case.get("classname") != module:
            continue
        name = case.get("name")
        if not name or not passed(case):
            raise ValueError(f"Unsuccessful or unnamed test in {module}: {name!r}")
        names.add(name)
    if not names:
        raise ValueError(f"No tests collected in {module}")
    return names


def check_item_groups(names):
    for function, minimum in ITEM_GROUPS.items():
        count = sum(name.startswith(f"{function}[") and name.endswith("]") for name in names)
        if count < minimum:
            raise ValueError(
                f"{ITEM_MODULE}.{function}: expected at least {minimum} passing instances, found {count}"
            )


def check_report(path, *, require_item_polling=False):
    root = ET.parse(path).getroot()
    if root.tag != "testsuites":
        raise ValueError("Expected a pytest testsuites report")
    suites = root.findall("testsuite")
    counts = {
        key: sum(int(suite.get(key, 0)) for suite in suites)
        for key in ("tests", "failures", "errors", "skipped")
    }
    print("Python tests — " + ", ".join(f"{key}: {count}" for key, count in counts.items()))
    cases = [case for suite in suites for case in suite.findall("testcase")]
    if missing := REQUIRED_HA_TESTS - {case.get("name") for case in cases if passed(case)}:
        raise ValueError("Missing or unsuccessful HA tests: " + ", ".join(sorted(missing)))
    print(f"Required Home Assistant tests passed: {len(REQUIRED_HA_TESTS)}")
    if counts["tests"] <= counts["skipped"] or counts["failures"] or counts["errors"]:
        raise ValueError("Python test suite did not pass")

    if require_item_polling:
        items = module_instances(cases, ITEM_MODULE)
        check_item_groups(items)
        if missing := REQUIRED_ITEM_TESTS - items:
            raise ValueError("Missing item polling tests: " + ", ".join(sorted(missing)))
        gate = module_instances(cases, GATE_MODULE)
        if missing := REQUIRED_GATE_TESTS - gate:
            raise ValueError("Missing regression gate tests: " + ", ".join(sorted(missing)))
        print(f"Required item polling tests passed ({len(items)} item and {len(gate)} gate instances)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report")
    parser.add_argument("--require-item-polling", action="store_true")
    args = parser.parse_args(argv)
    try:
        check_report(args.report, require_item_polling=args.require_item_polling)
    except (OSError, ET.ParseError, ValueError) as error:
        print(f"JUnit check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
