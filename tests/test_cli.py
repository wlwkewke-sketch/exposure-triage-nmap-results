"""Tests for the CLI: formats, grouping, filters, exit codes, stderr banner."""

import json
import sys
from pathlib import Path

import pytest

from exposure_triage import __version__
from exposure_triage.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
NMAP = str(FIXTURES / "nmap-scan.xml")
MASSCAN_JSON = str(FIXTURES / "masscan.json")


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_flag_lists_real_options(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--context", "--internal", "--external", "--group-by",
                 "--min-priority", "--category", "--limit", "--fail-on",
                 "--csv", "--json", "--version"):
        assert flag in out


def test_human_queue_groups_by_host_with_reasons(capsys):
    code = main([NMAP])
    captured = capsys.readouterr()
    assert code == 1  # P1/P2 items present, default --fail-on P2
    # Offline file parser: no authorized-use banner on stderr (report
    # disclaimer stays on stdout, first line of the queue).
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out
    assert "Banner-evidence queue" in captured.out
    assert "== host 198.51.100.11 (docker.example.test) ==" in captured.out
    assert "CP-DOCKER-API" in captured.out
    assert "DS-ELASTICSEARCH" in captured.out
    assert "SCRIPT-FTP-ANON" in captured.out
    assert "duplicates collapsed: 1" in captured.out
    assert "keep them out of version control" in captured.out


def test_json_output_is_pure_and_ranked(capsys):
    code = main(["--json", NMAP])
    captured = capsys.readouterr()
    assert code == 1
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out
    payload = json.loads(captured.out)
    assert payload["tool"] == "exposure-triage"
    assert payload["version"] == __version__
    assert payload["stats"]["duplicates_collapsed"] == 1
    assert payload["stats"]["hosts_down"] == 1
    queue = payload["queue"]
    assert queue[0]["rule_ids"][0] in {"CP-DOCKER-API", "DS-MYSQL", "DS-ELASTICSEARCH", "DS-REDIS"}
    scores = [row["score"] for row in queue]
    assert scores == sorted(scores, reverse=True)
    docker = next(r for r in queue if r["primary_rule"] == "CP-DOCKER-API")
    assert docker["priority"] == "P1"
    assert docker["host"] == "198.51.100.11"
    assert docker["port"] == 2375
    assert "Manually confirm" in docker["manual_check"]


def test_csv_export_has_tester_columns(capsys, tmp_path):
    csv_path = tmp_path / "queue.csv"
    code = main(["--csv", str(csv_path), MASSCAN_JSON])
    assert code == 1
    text = csv_path.read_text(encoding="utf-8")
    header = text.splitlines()[0]
    for column in ("priority", "primary_rule", "host", "port", "done",
                   "tester", "notes", "checked_date"):
        assert column in header
    assert "DS-MONGODB" in text
    assert ",," in text  # blank tick-box cells are present


def test_multiple_formats_merge_and_dedupe(capsys):
    code = main(["--json", NMAP, MASSCAN_JSON, str(FIXTURES / "masscan.xml")])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    formats = {row["format"] for row in payload["input_files"]}
    assert formats == {"nmap-xml", "masscan-json", "masscan-xml"}
    primaries = {row["primary_rule"] for row in payload["queue"]}
    assert {"CP-DOCKER-API", "DS-MONGODB", "DS-REDIS", "DS-ELASTICSEARCH"} <= primaries


def test_group_by_subnet_and_priority(capsys):
    main(["--group-by", "subnet", NMAP])
    assert "== subnet 198.51.100.0/24 ==" in capsys.readouterr().out
    main(["--group-by", "priority", NMAP])
    out = capsys.readouterr().out
    assert "== priority P1 ==" in out


def test_min_priority_and_category_filters(capsys):
    code = main(["--json", "--min-priority", "P1", "--category", "data-store", NMAP])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["queue"]
    assert all(r["priority"] == "P1" and r["category"] == "data-store"
               for r in payload["queue"])


def test_limit_caps_queue(capsys):
    main(["--json", "--limit", "2", NMAP])
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["queue"]) == 2


def test_context_shortcuts_match_context_flag(capsys):
    main(["--json", "--external", MASSCAN_JSON])
    flag_payload = json.loads(capsys.readouterr().out)
    main(["--json", "--context", "external", MASSCAN_JSON])
    ctx_payload = json.loads(capsys.readouterr().out)
    def strip(p):
        return [(r["host"], r["port"], r["score"], r["priority"]) for r in p["queue"]]
    assert strip(flag_payload) == strip(ctx_payload)
    assert flag_payload["context_setting"] == "external"


def test_exit_zero_when_nothing_at_fail_on_priority(capsys, tmp_path):
    quiet = tmp_path / "quiet.xml"
    quiet.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.44" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="nginx"/></port>'
        "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    assert main([str(quiet)]) == 0  # HTTPS only ranks P4
    assert "WEB-HTTPS" in capsys.readouterr().out


def test_fail_on_p1_ignores_p2_only_queue(capsys, tmp_path):
    p2_only = tmp_path / "p2.xml"
    p2_only.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.45" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="21"><state state="open"/>'
        '<service name="ftp" product="vsftpd"/></port>'
        "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    assert main(["--internal", "--fail-on", "P1", str(p2_only)]) == 0
    capsys.readouterr()
    assert main(["--internal", str(p2_only)]) == 1


def test_empty_queue_still_reports_stats(capsys, tmp_path):
    empty = tmp_path / "none.xml"
    empty.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.46" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="closed"/>'
        '<service name="ssh"/></port>'
        "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    assert main([str(empty)]) == 0
    out = capsys.readouterr().out
    assert "Queue is empty" in out
    assert "Open services considered: 0" in out


def test_missing_input_file_is_usage_error(capsys):
    assert main(["does-not-exist.xml"]) == 2
    assert "error" in capsys.readouterr().err


def test_garbage_input_is_single_error_no_stdout_queue(capsys, tmp_path):
    junk = tmp_path / "junk.txt"
    junk.write_text("this is not a scan file at all", encoding="utf-8")
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not valid masscan JSON" in captured.err


def test_no_inputs_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_invalid_limit_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--limit", "0", NMAP])
    assert excinfo.value.code == 2


def test_invalid_category_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--category", "no-such-category", NMAP])
    assert excinfo.value.code == 2


def test_context_and_shortcut_together_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--context", "external", "--internal", NMAP])
    assert excinfo.value.code == 2
    capsys.readouterr()


def test_csv_output_must_not_overwrite_input(capsys):
    before = Path(NMAP).read_text(encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main(["--csv", NMAP, NMAP])
    assert excinfo.value.code == 2
    assert Path(NMAP).read_text(encoding="utf-8") == before
    capsys.readouterr()


def test_naabu_jsonl_is_usage_error_not_an_empty_queue(capsys, tmp_path):
    junk = tmp_path / "naabu.jsonl"
    junk.write_text(
        '{"host": "192.0.2.50", "port": 3306, "protocol": "tcp", "method": "syn"}\n',
        encoding="utf-8",
    )
    assert main(["--json", str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not valid masscan JSON" in captured.err


def test_truncated_json_lines_is_single_error_with_no_queue(capsys, tmp_path):
    junk = tmp_path / "truncated.json"
    junk.write_text(
        '{"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": "open"}\n'
        '{"ip": "203.0.113.6", "proto": "tcp", "po',
        encoding="utf-8",
    )
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not valid masscan JSON" in captured.err


def test_unicode_product_does_not_crash_on_legacy_console_encoding(
    capsys, monkeypatch, tmp_path
):
    import io
    import sys

    target = tmp_path / "unicode.xml"
    target.write_bytes(
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<nmaprun><host><status state=\"up\"/>"
        '<address addr="192.0.2.44" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="Snowman \u2603 Server"/></port>'
        "</ports></host></nmaprun>".encode("utf-8")
    )
    raw = io.BytesIO()
    legacy_stdout = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", legacy_stdout)
    code = main([str(target)])
    legacy_stdout.flush()
    assert code in (0, 1)
    assert "Snowman \u2603 Server".encode("utf-8") in raw.getvalue()
    capsys.readouterr()


def test_huge_integer_json_is_usage_error_with_no_traceback(capsys, tmp_path):
    junk = tmp_path / "huge.json"
    junk.write_text(
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": '
        + "9" * 6000
        + ', "status": "open"}]',
        encoding="utf-8",
    )
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err


def test_deeply_nested_json_is_usage_error_with_no_traceback(capsys, tmp_path):
    junk = tmp_path / "deep.json"
    junk.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err


class _BrokenPipeStdout:
    def write(self, text):
        raise BrokenPipeError("pipe closed")

    def flush(self):
        raise BrokenPipeError("pipe closed")


def test_unknown_encoding_xml_file_is_usage_error_with_no_traceback(capsys, tmp_path):
    junk = tmp_path / "bogusenc.xml"
    junk.write_bytes(
        b'<?xml version="1.0" encoding="bogus-xyz"?>'
        b'<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        b'<ports><port protocol="tcp" portid="22"><state state="open"/></port>'
        b"</ports></host></nmaprun>"
    )
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err


def test_utf16le_entity_xml_file_is_usage_error_with_no_traceback(capsys, tmp_path):
    junk = tmp_path / "entity.xml"
    junk.write_bytes(
        (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE nmaprun [<!ENTITY xxe "expanded">]>'
            '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
            '<ports><port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>'
        ).encode("utf-16le")
    )
    assert main([str(junk)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err
    assert "entity declarations" in captured.err


def test_csv_output_uses_lf_and_survives_surrogate_rule_text(capsys, tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(
        '[{"id": "X-1", "category": "data-store", "score": 90,'
        ' "reason": "bad \\ud800 reason", "check": "c", "fix": "f", "ports": [80]}]',
        encoding="utf-8",
    )
    scan = tmp_path / "scan.json"
    scan.write_text(
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": "open"}]',
        encoding="utf-8",
    )
    csv_path = tmp_path / "queue.csv"
    assert main(["--rules", str(rules), "--csv", str(csv_path), str(scan)]) == 1
    capsys.readouterr()
    data = csv_path.read_bytes()
    assert b"\r" not in data
    assert b"\\ud800" in data


def test_broken_pipe_is_quiet_not_a_traceback(monkeypatch):
    # Piping into a reader that closes early (head, Select-Object -First)
    # used to surface as a traceback / exit 120 flush failure.
    monkeypatch.setattr(sys, "stdout", _BrokenPipeStdout())
    assert main([NMAP]) == 0
