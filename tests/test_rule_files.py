"""User rule files (--rules), --list-rules and --explain."""

import json
from pathlib import Path

import pytest

from exposure_triage.cli import main
from exposure_triage.rules import (
    RuleFileError,
    effective_rules,
    load_rules_files,
)

FIXTURES = Path(__file__).parent / "fixtures"
NMAP = str(FIXTURES / "nmap-scan.xml")

CUSTOM_RULE = {
    "id": "CUSTOM-FROB",
    "category": "data-store",
    "score": 88,
    "reason": "Product matches the Frobnicate store our estate runs.",
    "check": "Manually confirm Frobnicate authentication with the owner.",
    "fix": "Require authentication and bind Frobnicate to app hosts only.",
    "ports": [9999],
    "services": ["frobnicate"],
    "product_patterns": [r"\bfrobnicate\b"],
    "protocols": ["tcp"],
}


def write_rules(tmp_path, payload, name="rules.json"):
    path = tmp_path / name
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def scan_xml(tmp_path, services):
    ports = "".join(
        f'<port protocol="tcp" portid="{port}"><state state="open"/>'
        f'<service name="{name}" product="{product}" method="probed" conf="10"/></port>'
        for port, name, product in services
    )
    path = tmp_path / "scan.xml"
    path.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        + ports
        + "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    return str(path)


def test_custom_rule_fires_on_matching_service(capsys, tmp_path):
    rules = write_rules(tmp_path, [CUSTOM_RULE])
    scan = scan_xml(tmp_path, [(9999, "frobnicate", "Frobnicate DB")])
    code = main(["--internal", "--rules", rules, "--json", scan])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    item = payload["queue"][0]
    assert item["primary_rule"] == "CUSTOM-FROB"
    assert item["category"] == "data-store"
    assert item["score"] == 93  # 88 + 5 internal sensitive-context bonus
    assert payload["rules_files"] == [rules]


def test_custom_rule_does_not_fire_on_lookalike(capsys, tmp_path):
    rules = write_rules(tmp_path, [CUSTOM_RULE])
    # Same port, probed as plain http: port-only firing is suppressed for a
    # confirmed identity, and nothing else in the rule matches http/nginx.
    scan = scan_xml(tmp_path, [(9999, "http", "nginx")])
    assert main(["--internal", "--rules", rules, "--json", scan]) == 0
    payload = json.loads(capsys.readouterr().out)
    item = payload["queue"][0]
    assert "CUSTOM-FROB" not in item["rule_ids"]
    assert item["primary_rule"] == "CL-HTTP"


def test_rule_file_replaces_builtin_by_id(capsys, tmp_path):
    replacement = {
        "id": "DS-MYSQL",
        "category": "data-store",
        "score": 10,
        "reason": "Local policy: MySQL is inventoried elsewhere.",
        "check": "Manually confirm the local MySQL inventory entry.",
        "fix": "Keep the inventory entry current.",
        "ports": [3306],
        "services": ["mysql"],
        "protocols": ["tcp"],
    }
    rules = write_rules(tmp_path, {"rules": [replacement]})
    scan = scan_xml(tmp_path, [(3306, "mysql", "MariaDB")])
    assert main(["--internal", "--rules", rules, "--json", scan]) == 0
    item = json.loads(capsys.readouterr().out)["queue"][0]
    assert item["primary_rule"] == "DS-MYSQL"
    assert item["score"] == 15  # replaced base 10 + 5 internal bonus
    assert item["priority"] == "P4"
    assert "inventoried elsewhere" in item["reason"]


def test_effective_rules_replacement_keeps_table_size(tmp_path):
    from exposure_triage.rules import RULES

    rules_path = write_rules(tmp_path, [CUSTOM_RULE, {
        "id": "DS-MYSQL", "category": "data-store", "score": 10,
        "reason": "Replacement.", "check": "Check it.", "fix": "Fix it.",
        "ports": [3306],
    }])
    merged = effective_rules(load_rules_files([rules_path]))
    assert len(merged) == len(RULES) + 1
    by_id = {rule.id: rule for rule in merged}
    assert by_id["DS-MYSQL"].base_score == 10
    assert by_id["CUSTOM-FROB"].base_score == 88


def test_list_rules_shows_builtin_and_custom(capsys, tmp_path):
    rules = write_rules(tmp_path, [CUSTOM_RULE])
    assert main(["--list-rules", "--rules", rules]) == 0
    out = capsys.readouterr().out
    assert "CUSTOM-FROB" in out
    assert "custom" in out
    assert "CP-DOCKER-API" in out
    assert "built-in" in out

    assert main(["--list-rules", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] >= 50
    by_id = {row["id"]: row for row in payload["rules"]}
    assert by_id["CP-DOCKER-API"]["source"] == "built-in"
    assert by_id["CP-DOCKER-API"]["score"] == 95
    assert by_id["CP-DOCKER-API"]["ports"] == [2375, 2376]


def test_explain_known_and_unknown_rules(capsys):
    assert main(["--explain", "cp-docker-api"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("CP-DOCKER-API (control-plane, base score 95")
    assert "Matches: ports 2375,2376" in out
    assert "Manual check:" in out
    assert "Fix: Bind the API" in out

    assert main(["--explain", "CP-DOCKER-API", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule"]["id"] == "CP-DOCKER-API"
    assert payload["rule"]["fix"].startswith("Bind the API")

    with pytest.raises(SystemExit) as excinfo:
        main(["--explain", "NO-SUCH-RULE"])
    assert excinfo.value.code == 2
    assert "unknown rule id" in capsys.readouterr().err


def test_explain_fallback_and_script_ids(capsys):
    assert main(["--explain", "TLS-SERVICE"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("TLS-SERVICE (web, base score 20")
    assert "(fallback row, matches nothing directly)" in out

    assert main(["--explain", "OTHER-SERVICE"]) == 0
    assert capsys.readouterr().out.startswith("OTHER-SERVICE (other, base score 10")

    assert main(["--explain", "TLS-SERVICE", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule"]["id"] == "TLS-SERVICE"

    assert main(["--explain", "SCRIPT-VULN-LISTED"]) == 0
    out = capsys.readouterr().out
    assert "SCRIPT-VULN-LISTED" in out
    assert "script evidence" in out

    assert main(["--explain", "SCRIPT-FTP-ANON", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rule"]["id"] == "SCRIPT-FTP-ANON"
    assert payload["rule"]["source"] == "script-evidence"
    assert "script_rule" not in payload

    for bogus in ("SCRIPT-", "SCRIPT-NONSENSE"):
        with pytest.raises(SystemExit) as excinfo:
            main(["--explain", bogus])
        assert excinfo.value.code == 2
        capsys.readouterr()


def test_list_rules_with_scan_input_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--list-rules", NMAP])
    assert excinfo.value.code == 2
    capsys.readouterr()


@pytest.mark.parametrize(
    "payload",
    [
        "{not json",
        {"rules": "not-a-list"},
        [{"id": "X-1"}],
        [{**CUSTOM_RULE, "category": "no-such"}],
        [{**CUSTOM_RULE, "score": 101}],
        [{**CUSTOM_RULE, "score": 88.5}],
        [{**CUSTOM_RULE, "score": True}],
        [{**CUSTOM_RULE, "ports": [70000]}],
        [{**CUSTOM_RULE, "ports": "9999"}],
        [{**CUSTOM_RULE, "port_ranges": [[9999, 1]]}],
        [{**CUSTOM_RULE, "product_patterns": ["(["]}],
        [{**CUSTOM_RULE, "protocols": ["icmp"]}],
        [{**CUSTOM_RULE, "skip_if_tls": "yes"}],
        [{**CUSTOM_RULE, "bogus_field": 1}],
        [{k: v for k, v in CUSTOM_RULE.items() if k != "reason"}],
        [{**CUSTOM_RULE, "ports": [], "services": [], "product_patterns": []}],
    ],
)
def test_invalid_rule_files_are_usage_errors(capsys, tmp_path, payload):
    rules = write_rules(tmp_path, payload)
    with pytest.raises(SystemExit) as excinfo:
        main(["--list-rules", "--rules", rules])
    assert excinfo.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_missing_and_duplicate_rule_files_are_usage_errors(capsys, tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main(["--list-rules", "--rules", str(tmp_path / "absent.json")])
    assert excinfo.value.code == 2
    assert "cannot read rules file" in capsys.readouterr().err

    rules = write_rules(tmp_path, [CUSTOM_RULE, dict(CUSTOM_RULE)])
    with pytest.raises(SystemExit) as excinfo:
        main(["--list-rules", "--rules", rules])
    assert excinfo.value.code == 2
    assert "duplicate rule id" in capsys.readouterr().err


def test_load_rules_files_direct_errors(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(RuleFileError):
        load_rules_files([str(path)])


def test_port_range_and_tls_skip_custom_rule(capsys, tmp_path):
    rule = {
        "id": "CUSTOM-RANGE",
        "category": "remote-management",
        "score": 70,
        "reason": "Port sits in our lab range.",
        "check": "Manually confirm the lab service owner.",
        "fix": "Document the owner or close the port.",
        "port_ranges": [[7000, 7010]],
        "skip_if_tls": True,
    }
    rules = write_rules(tmp_path, [rule])
    # No probed service identity, so the port range itself is the evidence.
    scan_path = tmp_path / "range.xml"
    scan_path.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="7005"><state state="open"/>'
        '<service name="unknown"/></port>'
        "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    scan = str(scan_path)
    assert main(["--internal", "--rules", rules, "--json", scan]) == 1
    item = json.loads(capsys.readouterr().out)["queue"][0]
    assert item["primary_rule"] == "CUSTOM-RANGE"


def test_deeply_nested_rule_value_is_a_single_rule_file_error(capsys, tmp_path):
    deep = '{"a":' * 3000 + "1" + "}" * 3000
    path = tmp_path / "deep.json"
    path.write_text(
        '[{"id": "X-1", "category": "data-store", "score": 10,'
        ' "reason": "r", "check": "c", "fix": "f", "ports": ['
        + deep
        + "]}]",
        encoding="utf-8",
    )
    with pytest.raises(RuleFileError, match="not valid JSON"):
        load_rules_files([str(path)])
    with pytest.raises(SystemExit) as excinfo:
        main(["--list-rules", "--rules", str(path)])
    assert excinfo.value.code == 2
    assert "Traceback" not in capsys.readouterr().err
