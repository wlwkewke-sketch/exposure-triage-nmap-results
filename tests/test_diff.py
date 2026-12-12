"""--diff-against: show only queue items new or changed since a baseline."""

import json

from exposure_triage.cli import main


def write_scan(path, rows):
    ports = "".join(
        f'<port protocol="tcp" portid="{port}"><state state="open"/>'
        f'<service name="{name}" product="{product}" method="probed" conf="10"/></port>'
        for port, name, product in rows
    )
    path.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        + ports
        + "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    return str(path)


BASELINE_ROWS = [
    (22, "ssh", "OpenSSH"),
    (21, "ftp", "vsftpd"),
    (443, "https", "nginx"),
    (111, "sunrpc", "rpcbind"),
]
CURRENT_ROWS = [
    (22, "ssh", "OpenSSH"),
    (21, "ftp", "vsftpd"),
    (443, "http", "nginx"),
    (3306, "mysql", "MariaDB"),
]


def test_diff_shows_only_new_and_changed_items(capsys, tmp_path):
    baseline = write_scan(tmp_path / "base.xml", BASELINE_ROWS)
    current = write_scan(tmp_path / "cur.xml", CURRENT_ROWS)
    code = main(["--internal", "--diff-against", baseline, current])
    captured = capsys.readouterr()
    assert code == 1
    out = captured.out
    # Only the new MySQL row is at P2 or higher; the changed row is P3.
    assert out.startswith("1 item(s) need attention now")
    assert "Diff against:" in out
    assert "1 new and 1 changed, 2 unchanged hidden, 1 baseline-only" in out
    assert ":3306/tcp" in out and "new since baseline" in out
    assert ":443/tcp" in out and "changed since baseline (was P4 score=20)" in out
    # Unchanged ssh/ftp rows are hidden entirely.
    assert "192.0.2.10:22/tcp" not in out
    assert "192.0.2.10:21/tcp" not in out
    assert "192.0.2.10:111/tcp" not in out


def test_diff_json_carries_baseline_fields(capsys, tmp_path):
    baseline = write_scan(tmp_path / "base.xml", BASELINE_ROWS)
    current = write_scan(tmp_path / "cur.xml", CURRENT_ROWS)
    assert main(["--internal", "--diff-against", baseline, "--json", current]) == 1
    payload = json.loads(capsys.readouterr().out)
    info = payload["diff_against"]
    assert info["baseline_items"] == 4
    assert info["new"] == 1 and info["changed"] == 1
    assert info["unchanged_hidden"] == 2 and info["removed"] == 1
    by_port = {row["port"]: row for row in payload["queue"]}
    assert set(by_port) == {3306, 443}
    assert by_port[3306]["baseline_status"] == "new"
    assert by_port[3306]["baseline_priority"] is None
    assert by_port[443]["baseline_status"] == "changed"
    assert by_port[443]["baseline_priority"] == "P4"
    assert by_port[443]["baseline_score"] == 20


def test_diff_against_identical_scan_shows_nothing_and_exits_zero(capsys, tmp_path):
    baseline = write_scan(tmp_path / "base.xml", BASELINE_ROWS)
    current = write_scan(tmp_path / "cur.xml", BASELINE_ROWS)
    assert main(["--internal", "--diff-against", baseline, current]) == 0
    out = capsys.readouterr().out
    assert out.startswith("No queued items at P2 or higher (0 queued in total)")
    assert "4 unchanged hidden" in out


def test_diff_matches_ipv6_textual_variants(capsys, tmp_path):
    def write_v6(path, addr):
        path.write_text(
            '<nmaprun><host><status state="up"/>'
            f'<address addr="{addr}" addrtype="ipv6"/><ports>'
            '<port protocol="tcp" portid="22"><state state="open"/>'
            '<service name="ssh" product="OpenSSH" method="probed" conf="10"/></port>'
            "</ports></host></nmaprun>",
            encoding="utf-8",
        )
        return str(path)

    baseline = write_v6(tmp_path / "base6.xml", "2001:0DB8:0000:0000:0000:0000:0000:0001")
    current = write_v6(tmp_path / "cur6.xml", "2001:db8::1")
    assert main(["--internal", "--diff-against", baseline, "--json", current]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["queue"] == []
    assert payload["diff_against"]["new"] == 0
    assert payload["diff_against"]["unchanged_hidden"] == 1
    assert payload["diff_against"]["removed"] == 0


def test_diff_new_low_item_does_not_fail_gate(capsys, tmp_path):
    baseline = write_scan(tmp_path / "base.xml", [(22, "ssh", "OpenSSH")])
    current = write_scan(
        tmp_path / "cur.xml",
        [(22, "ssh", "OpenSSH"), (443, "https", "nginx")],
    )
    # The new HTTPS row ranks P4, below the default --fail-on P2.
    assert main(["--internal", "--diff-against", baseline, current]) == 0
    out = capsys.readouterr().out
    assert "new since baseline" in out


def test_diff_missing_or_garbage_baseline_is_usage_error(capsys, tmp_path):
    current = write_scan(tmp_path / "cur.xml", CURRENT_ROWS)
    assert main(["--diff-against", str(tmp_path / "absent.xml"), current]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err

    junk = tmp_path / "junk.xml"
    junk.write_text("not xml at all", encoding="utf-8")
    assert main(["--diff-against", str(junk), current]) == 2
    assert "not valid masscan JSON" in capsys.readouterr().err


def test_verdict_line_is_first_and_counts_fail_on_items(capsys):
    from pathlib import Path

    fixture = str(Path(__file__).parent / "fixtures" / "example-nmap.xml")
    assert main([fixture]) == 1
    first = capsys.readouterr().out.splitlines()[0]
    assert first == (
        "4 item(s) need attention now (at P2 or higher; 6 queued in total)."
    )
    assert main(["--fail-on", "P1", fixture]) == 1
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith("3 item(s) need attention now (at P1 or higher;")
