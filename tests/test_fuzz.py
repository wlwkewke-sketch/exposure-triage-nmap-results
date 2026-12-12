"""Malformed-input properties for untrusted scan and rule file input.

Every parser path is fed garbage, structured near-valid input, hostile
XML, and deeply nested JSON. A pass is a snapshot that keeps the parser
invariants, or the documented error type (ParseError / RuleFileError);
anything else escaping is a failure.
"""

import csv
import io
import ipaddress
import json
import re
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from xml.sax.saxutils import quoteattr

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from exposure_triage.cli import main
from exposure_triage.output import format_csv
from exposure_triage.parse import (
    ParseError,
    ServiceObs,
    dedupe_services,
    parse_inputs,
    parse_masscan_json,
    parse_nmap_xml,
)
from exposure_triage.rules import (
    CATEGORIES,
    RuleFileError,
    build_item,
    build_queue,
    load_rules_files,
)

_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VALID_XML = (
    b'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    b'<address addr="192.0.2.5" addrtype="ipv4"/><ports>'
    b'<port protocol="tcp" portid="22"><state state="open"/>'
    b'<service name="ssh" product="OpenSSH"/></port></ports></host></nmaprun>'
)


def _assert_snapshot(snap, allow_mac=False):
    for svc in snap.services:
        assert isinstance(svc.port, int) and not isinstance(svc.port, bool)
        assert 1 <= svc.port <= 65535
        assert svc.protocol in {"tcp", "udp", "sctp"}
        assert svc.state in {"open", "open|filtered"}
        if allow_mac and _MAC_RE.fullmatch(svc.ip):
            continue
        ipaddress.ip_address(svc.ip)


def _run_cli(args):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(args)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


def _assert_rules(rules):
    for rule in rules:
        assert _RULE_ID_RE.match(rule.id)
        assert rule.category in CATEGORIES
        assert 0 <= rule.base_score <= 100
        assert rule.reason.strip() and rule.check.strip() and rule.remediation.strip()


# --- nmap / masscan XML ----------------------------------------------------


@given(st.binary(max_size=3000))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_xml_arbitrary_bytes(data):
    try:
        snap = parse_nmap_xml(data, "fuzz.xml")
    except ParseError:
        return
    _assert_snapshot(snap, allow_mac=True)


_SAFE_TEXT = st.text(
    alphabet=st.characters(
        min_codepoint=32, max_codepoint=126, exclude_characters="<>&\"'"
    ),
    max_size=24,
)


def _xml_bytes(ip, port_text, protocol, state, service, product, script_id, output):
    text = (
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        f'<address addr={quoteattr(ip)} addrtype="ipv4"/><ports>'
        f'<port protocol={quoteattr(protocol)} portid={quoteattr(port_text)}>'
        f'<state state={quoteattr(state)}/>'
        f'<service name={quoteattr(service)} product={quoteattr(product)}>'
        f'<script id={quoteattr(script_id)} output={quoteattr(output)}/>'
        "</service></port></ports></host></nmaprun>"
    )
    return text.encode("utf-8")


_XML = st.builds(
    _xml_bytes,
    st.one_of(st.ip_addresses().map(str), _SAFE_TEXT),
    st.one_of(
        st.integers(min_value=0, max_value=70000).map(str),
        st.text(max_size=12),
        st.sampled_from(["22", "80", "abc", ""]),
    ),
    st.one_of(
        st.sampled_from(["tcp", "udp", "sctp", "TCP", ""]),
        st.text(max_size=8),
    ),
    st.one_of(
        st.sampled_from(["open", "closed", "open|filtered", "weird", ""]),
        st.text(max_size=12),
    ),
    _SAFE_TEXT,
    _SAFE_TEXT,
    _SAFE_TEXT,
    _SAFE_TEXT,
)


@given(_XML)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_xml_structured_fields(data):
    try:
        snap = parse_nmap_xml(data, "fuzz.xml")
    except ParseError:
        return
    _assert_snapshot(snap, allow_mac=True)
    for svc in snap.services:
        assert "\n" not in svc.product and "\r" not in svc.product
        assert "\n" not in svc.service_name and "\r" not in svc.service_name


_NESTED_DOCTYPE = (
    '<!DOCTYPE nmaprun [<!ENTITY e0 "xxxxxxxxxx">'
    '<!ENTITY e1 "&e0;&e0;&e0;&e0;&e0;&e0;&e0;&e0;&e0;&e0;">'
    '<!ENTITY e2 "&e1;&e1;&e1;&e1;&e1;&e1;&e1;&e1;&e1;&e1;">]>'
)
_EXTERNAL_DOCTYPE = (
    '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
)


@given(
    st.sampled_from(
        ["utf-8", "utf-16", "utf-16le", "utf-16be", "utf-32le", "utf-32be", "utf-32"]
    ),
    st.sampled_from([_NESTED_DOCTYPE, _EXTERNAL_DOCTYPE]),
)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_xml_entity_declarations_rejected_in_all_encodings(encoding, doctype):
    entity = "&e2;" if "e2" in doctype else "&xxe;"
    text = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        + doctype
        + '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        + '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        + f'<service name="http" product="{entity}"/></port></ports>'
        + "</host></nmaprun>"
    )
    with pytest.raises(ParseError):
        parse_nmap_xml(text.encode(encoding), "entity.xml")


@given(st.integers(min_value=0, max_value=2500), st.booleans())
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_xml_deep_nesting(depth, in_host):
    if in_host:
        data = (
            '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            '<address addr="192.0.2.5"/>'
            + "<x>" * depth
            + "</x>" * depth
            + '<ports><port protocol="tcp" portid="22"><state state="open"/>'
            + "</port></ports></host></nmaprun>"
        ).encode("utf-8")
    else:
        data = ("<nmaprun>" + "<x>" * depth + "</x>" * depth + "</nmaprun>").encode()
    try:
        snap = parse_nmap_xml(data, "deep.xml")
    except ParseError:
        return
    _assert_snapshot(snap, allow_mac=True)
    assert in_host
    assert [svc.port for svc in snap.services] == [22]


@given(st.integers(min_value=0, max_value=len(_VALID_XML)))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_xml_truncated_documents(length):
    try:
        snap = parse_nmap_xml(_VALID_XML[:length], "truncated.xml")
    except ParseError:
        return
    _assert_snapshot(snap, allow_mac=True)
    assert all(svc.port == 22 for svc in snap.services)


# --- masscan JSON ----------------------------------------------------------

_JSON_VALUE = st.recursive(
    st.one_of(
        st.text(max_size=12),
        st.integers(min_value=-100000, max_value=100000),
        st.booleans(),
        st.none(),
    ),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=10, min_size=1), children, max_size=4),
    ),
    max_leaves=24,
)


@given(st.one_of(st.text(max_size=1000), st.binary(max_size=1000)))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_masscan_json_arbitrary_text_and_bytes(data):
    try:
        snap = parse_masscan_json(data, "fuzz.json")
    except ParseError:
        return
    _assert_snapshot(snap)


@given(_JSON_VALUE)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_masscan_json_arbitrary_structure(value):
    try:
        snap = parse_masscan_json(json.dumps(value), "fuzz.json")
    except ParseError:
        return
    _assert_snapshot(snap)


@given(st.integers(min_value=0, max_value=2500), st.integers(min_value=0, max_value=2))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_masscan_json_deep_nesting_strings(depth, template):
    if template == 0:
        text = "[" * depth + "]" * depth
    elif template == 1:
        deep = '{"a":' * depth + "1" + "}" * depth
        text = (
            '[{"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": '
            + deep
            + "}]"
        )
    else:
        deep = "[" * depth + "]" * depth
        text = (
            '[{"ip": '
            + deep
            + ', "proto": "tcp", "port": 80, "status": "open"}]'
        )
    try:
        snap = parse_masscan_json(text, "deep.json")
    except ParseError:
        return
    _assert_snapshot(snap)


# --- files, rule files, CLI ------------------------------------------------


@given(st.binary(max_size=2000))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_parse_inputs_arbitrary_file_bytes(data):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "scan.dat"
        target.write_bytes(data)
        try:
            snap = parse_inputs([str(target)])
        except ParseError:
            return
    _assert_snapshot(snap, allow_mac=True)


_RULE_CONTENT = st.one_of(
    st.text(max_size=1000).map(lambda value: value.encode("utf-8")),
    st.binary(max_size=1000),
    _JSON_VALUE.map(lambda value: json.dumps(value).encode("utf-8")),
)


@given(_RULE_CONTENT)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_rules_file_arbitrary_content(data):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "rules.json"
        target.write_bytes(data)
        try:
            rules = load_rules_files([str(target)])
        except RuleFileError:
            return
    _assert_rules(rules)


@given(st.integers(min_value=0, max_value=2500), st.integers(min_value=0, max_value=3))
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_rules_file_deep_nesting(depth, template):
    deep_obj = '{"a":' * depth + "1" + "}" * depth
    deep_list = "[" * depth + "]" * depth
    base = (
        '"id": "X-1", "category": "data-store", "score": 10,'
        ' "reason": "r", "check": "c", "fix": "f"'
    )
    if template == 0:
        text = "[{" + base + ', "ports": [' + deep_obj + "]}]"
    elif template == 1:
        text = "[{" + base + ', "port_ranges": [[' + deep_obj + ", 80]]}]"
    elif template == 2:
        text = (
            '[{"id": "X-1", "category": '
            + deep_list
            + ', "score": 10, "reason": "r", "check": "c", "fix": "f",'
            + ' "ports": [80]}]'
        )
    else:
        text = deep_list
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "rules.json"
        target.write_text(text, encoding="utf-8", newline="\n")
        try:
            rules = load_rules_files([str(target)])
        except RuleFileError:
            return
    _assert_rules(rules)


@given(st.binary(max_size=1500), st.booleans())
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_cli_garbage_file_no_traceback(data, json_flag):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "scan.dat"
        target.write_bytes(data)
        args = (["--json"] if json_flag else []) + [str(target)]
        code, out, err = _run_cli(args)
        assert code in (0, 1, 2)
        assert "Traceback" not in err
        if code == 2:
            assert out == ""
            assert err.strip()
        elif json_flag:
            payload = json.loads(out)
            assert payload["tool"] == "exposure-triage"
            assert payload["stats"]["queued"] == len(payload["queue"])
        else:
            assert "Banner-evidence queue" in out


_RECORD = st.builds(
    lambda ip, port, proto, status: {
        "ip": ip,
        "proto": proto,
        "port": port,
        "status": status,
    },
    st.ip_addresses().map(str),
    st.integers(min_value=0, max_value=70000),
    st.sampled_from(["tcp", "udp", "sctp", "TCP", "bogus", ""]),
    st.sampled_from(["open", "closed", "open|filtered", "weird", ""]),
)
_RECORDS = st.lists(_RECORD, max_size=6)


@given(_RECORDS)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_cli_diff_against_itself_is_empty(records):
    text = json.dumps(records)
    with tempfile.TemporaryDirectory() as tmp:
        baseline = Path(tmp) / "base.json"
        current = Path(tmp) / "current.json"
        baseline.write_text(text, encoding="utf-8", newline="\n")
        current.write_text(text, encoding="utf-8", newline="\n")
        code, out, err = _run_cli(
            ["--internal", "--diff-against", str(baseline), "--json", str(current)]
        )
        assert err == ""
        assert code == 0
        payload = json.loads(out)
        assert payload["queue"] == []
        info = payload["diff_against"]
        assert info["new"] == 0 and info["changed"] == 0 and info["removed"] == 0
        assert info["unchanged_hidden"] == info["baseline_items"]


@given(_RECORDS)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_queue_sorted_and_dedupe_invariants(records):
    snap = parse_masscan_json(json.dumps(records), "records.json")
    deduped, collapsed = dedupe_services(snap.services)
    assert len(deduped) + collapsed == len(snap.services)
    keys = [(svc.ip.lower(), svc.port, svc.protocol.lower()) for svc in deduped]
    assert len(set(keys)) == len(keys)
    queue = build_queue(deduped, "auto")
    assert len(queue) == len(deduped)
    scores = [item.score for item in queue]
    assert scores == sorted(scores, reverse=True)


@given(
    st.builds(
        lambda prefix, rest: prefix + rest,
        st.sampled_from(["", "=", "+", "-", "@", "|", "%", " ", "\t", "\x0b", "\u00a0", " ="]),
        st.text(max_size=20),
    )
)
@settings(max_examples=150, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.too_slow])
def test_csv_formula_cells_are_neutralised(product):
    svc = ServiceObs(
        ip="192.0.2.10",
        port=2375,
        protocol="tcp",
        state="open",
        service_name="docker",
        product=product,
        source_file="in.xml",
        source_format="nmap-xml",
    )
    item = build_item(svc, "internal")
    rows = list(csv.reader(io.StringIO(format_csv([item]))))
    assert len(rows) == 2
    product_index = rows[0].index("product")
    cell = rows[1][product_index]
    sanitised = product.replace("\n", " ").replace("\r", " ")
    triggers = {"=", "+", "-", "@", "|", "%"}
    if sanitised.lstrip()[:1] in triggers:
        assert cell == "'" + sanitised
    else:
        assert cell == sanitised
    assert cell.lstrip()[:1] not in triggers or cell.startswith("'")
