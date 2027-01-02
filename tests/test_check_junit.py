import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "check_junit.py"
SPEC = importlib.util.spec_from_file_location("check_junit", SCRIPT)
check_junit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_junit)

HA_TESTS = {
    "tests.test_item_bluetooth_ha": (
        "test_passive_items",
        "test_item_without_cloud_report_never_archives_an_inferred_home",
    ),
    "tests.test_last_position_ha": ("test_saved_device_me_and_contact_keep_original_sample",),
}
ITEM_MODULE = "tests.test_native_items"
ITEM_GROUPS = {
    "test_full_hash_cache_stays_bounded_under_lru_churn": 2,
    "test_page_matches_legacy_requests_and_ownership_with_identical_seeds": 6,
    "test_collector_cache_is_scoped_and_releases_invalidated_slots": 7,
    "test_alignment_is_reusable_only_after_valid_publication_and_write": 4,
}
ITEM_TESTS = (
    "test_sweep_survives_collector_restart_and_drops_removed_items",
    "test_same_hash_reports_resolve_once_per_owner_and_keep_first_valid_tie",
    "test_duplicate_slots_are_distinct_and_items_over_cap_are_still_queried",
)
GATE_MODULE = "tests.test_item_polling_gate"
GATE_TESTS = (
    "test_regression_decisions",
    "test_regression_rejects_invalid_verification",
    "test_regression_fails_closed",
)


def add_case(suite, module, name):
    return ET.SubElement(suite, "testcase", classname=module, name=name)


@pytest.fixture
def suite():
    suite = ET.Element("testsuite")
    for module, names in HA_TESTS.items():
        for name in names:
            add_case(suite, module, name)
    for function, minimum in ITEM_GROUPS.items():
        for index in range(minimum):
            add_case(suite, ITEM_MODULE, f"{function}[case-{index}]")
    for name in ITEM_TESTS:
        add_case(suite, ITEM_MODULE, name)
    for name in GATE_TESTS:
        add_case(suite, GATE_MODULE, name)
    return suite


def run_check(tmp_path, suite, *, require_item_polling=True):
    suite.set("tests", str(len(suite)))
    for tag, key in (("failure", "failures"), ("error", "errors"), ("skipped", "skipped")):
        suite.set(key, str(len(suite.findall(f"testcase/{tag}"))))
    report = tmp_path / "pytest.xml"
    root = ET.Element("testsuites")
    root.append(suite)
    ET.ElementTree(root).write(report, encoding="utf-8")
    args = [str(report)]
    if require_item_polling:
        args.append("--require-item-polling")
    return check_junit.main(args)


def test_accepts_renamed_ids_additional_tests_and_unrelated_skip(tmp_path, suite, capsys):
    for case in suite:
        name = case.get("name")
        if "[" in name:
            case.set("name", name.replace("case-", "new-id-with[brackets]-"))
    add_case(suite, ITEM_MODULE, "test_extra_item_behavior")
    ET.SubElement(add_case(suite, "tests.test_unrelated", "test_optional"), "skipped")
    assert run_check(tmp_path, suite) == 0
    output = capsys.readouterr().out
    assert "skipped: 1" in output
    assert "Required Home Assistant tests passed: 3" in output
    assert "23 item" in output


@pytest.mark.parametrize("function", ITEM_GROUPS)
@pytest.mark.parametrize("change", ["omit group", "omit case", "duplicate", "other module", "bare name"])
def test_rejects_lost_parameter_coverage(tmp_path, suite, capsys, function, change):
    cases = [case for case in suite if case.get("name").startswith(f"{function}[")]
    first, second = cases[:2]
    if change == "omit group":
        for case in cases:
            suite.remove(case)
    elif change == "omit case":
        suite.remove(first)
    elif change == "duplicate":
        first.set("name", second.get("name"))
    elif change == "other module":
        first.set("classname", f"{ITEM_MODULE}_other")
    else:
        first.set("name", function)

    assert run_check(tmp_path, suite) == 1
    assert f"{function}: expected at least {ITEM_GROUPS[function]} passing instances" in capsys.readouterr().err


@pytest.mark.parametrize("name", ITEM_TESTS + GATE_TESTS)
def test_rejects_missing_required_test_from_its_module(tmp_path, suite, capsys, name):
    case = next(case for case in suite if case.get("name") == name)
    case.set("classname", "tests.test_other")
    assert run_check(tmp_path, suite) == 1
    assert name in capsys.readouterr().err


@pytest.mark.parametrize("module", [ITEM_MODULE, GATE_MODULE])
def test_rejects_empty_collection_for_a_required_module(tmp_path, suite, capsys, module):
    for case in list(suite):
        if case.get("classname") == module:
            suite.remove(case)
    assert run_check(tmp_path, suite) == 1
    assert f"No tests collected in {module}" in capsys.readouterr().err


@pytest.mark.parametrize("module", [ITEM_MODULE, GATE_MODULE])
@pytest.mark.parametrize("result", ["skipped", "pytest.xfail", "failure", "error"])
def test_rejects_unsuccessful_case_even_outside_required_groups(tmp_path, suite, capsys, module, result):
    case = add_case(suite, module, "test_new_behavior")
    if result == "pytest.xfail":
        ET.SubElement(case, "skipped", type=result)
    else:
        ET.SubElement(case, result)
    assert run_check(tmp_path, suite) == 1
    expected = "Python test suite did not pass" if result in {"failure", "error"} else module
    assert expected in capsys.readouterr().err


def test_legacy_mode_keeps_ha_requirements_without_item_gate(tmp_path, suite, capsys):
    for case in list(suite):
        if case.get("classname") in {ITEM_MODULE, GATE_MODULE}:
            suite.remove(case)
    assert run_check(tmp_path, suite, require_item_polling=False) == 0
    ET.SubElement(suite[0], "skipped")
    assert run_check(tmp_path, suite, require_item_polling=False) == 1
    assert "Missing or unsuccessful HA tests: test_passive_items" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [None, "<testsuites>", "<unexpected/>", "<testsuites/>",
     '<testsuites><testsuite tests="invalid"/></testsuites>'],
)
def test_rejects_invalid_report(tmp_path, capsys, content):
    report = tmp_path / "pytest.xml"
    if content is not None:
        report.write_text(content, encoding="utf-8")
    assert check_junit.main([str(report)]) == 1
    assert "JUnit check failed:" in capsys.readouterr().err
