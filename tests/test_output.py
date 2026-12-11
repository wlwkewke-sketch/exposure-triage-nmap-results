"""Tests for table/JSON/CSV rendering helpers."""

import csv
import io
import json

from exposure_triage.output import format_csv, format_json, format_table
from exposure_triage.parse import ServiceObs
from exposure_triage.rules import build_item


def test_table_aligns_columns():
    text = format_table(["TARGET", "STATUS"], [["a.io", "IN SCOPE"], ["longer.io", "OUT"]])
    lines = text.splitlines()
    assert lines[0].startswith("TARGET")
    assert set(lines[1]) <= {"-", " "}
    assert lines[2].index("IN SCOPE") == lines[3].index("OUT")
    assert "a.io" in lines[2] and "longer.io" in lines[3]


def test_table_with_no_rows_still_renders_header():
    text = format_table(["A", "B"], [])
    assert text.splitlines()[0] == "A  B"


def test_json_round_trip():
    payload = {"tool": "exposure-triage", "n": 3}
    assert json.loads(format_json(payload)) == payload


def _item(**kw):
    base = {
        "ip": "192.0.2.10",
        "port": 2375,
        "protocol": "tcp",
        "state": "open",
        "service_name": "docker",
        "product": "Docker",
        "source_file": "in.xml",
        "source_format": "nmap-xml",
    }
    base.update(kw)
    return build_item(ServiceObs(**base), "internal")


def test_csv_header_tick_columns_and_quoting():
    item = _item(extrainfo="comma, inside field")
    text = format_csv([item])
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][-4:] == ["done", "tester", "notes", "checked_date"]
    assert rows[1][-4:] == ["", "", "", ""]
    assert "comma, inside field" in rows[1]
    assert rows[1][0] == item.priority


def test_csv_empty_queue_is_header_only():
    text = format_csv([])
    assert text.splitlines()[0].startswith("priority,score,category")
    assert len(text.splitlines()) == 1


def test_csv_neutralises_spreadsheet_formula_in_banner_fields():
    item = _item(product="=SUM(A1:A2)")
    rows = list(csv.reader(io.StringIO(format_csv([item]))))
    product_index = rows[0].index("product")
    assert rows[1][product_index] == "'=SUM(A1:A2)"


def test_csv_neutralises_formulas_after_unicode_and_control_whitespace():
    for product in ["\x0b=SUM(A1:A2)", "\u00a0=SUM(A1:A2)", "\t+SUM(A1:A2)"]:
        item = _item(product=product)
        rows = list(csv.reader(io.StringIO(format_csv([item]))))
        product_index = rows[0].index("product")
        assert rows[1][product_index] == "'" + product
