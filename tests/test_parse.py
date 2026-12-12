"""Tests for nmap XML and masscan JSON/XML parsing on synthetic fixtures."""

from pathlib import Path

import pytest

from exposure_triage.parse import (
    ParseError,
    ServiceObs,
    dedupe_services,
    parse_inputs,
    parse_masscan_json,
    parse_nmap_xml,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_nmap_fixture_parses_hosts_services_and_scripts():
    snap = parse_inputs([str(FIXTURES / "nmap-scan.xml")])
    assert snap.input_files[0]["format"] == "nmap-xml"
    by_key = {(s.ip, s.port): s for s in snap.services}
    mysql = by_key[("198.51.100.10", 3306)]
    assert mysql.service_name == "mysql"
    assert mysql.product == "MySQL"
    assert mysql.version == "8.0.36"
    assert mysql.extrainfo == "Ubuntu"
    assert mysql.hostnames == ("db.example.test",)
    apache_port80 = by_key[("10.20.30.40", 80)]
    assert [sc.id for sc in apache_port80.scripts] == [
        "http-vuln-cve2021-41773",
        "http-title",
    ]


def test_nmap_down_host_and_closed_port_are_excluded():
    snap = parse_inputs([str(FIXTURES / "nmap-scan.xml")])
    assert snap.hosts_down == 1
    assert all(s.ip != "198.51.100.99" for s in snap.services)
    assert ("198.51.100.10", 80) not in {(s.ip, s.port) for s in snap.services}
    assert snap.non_open_ports >= 1


def test_duplicate_port_rows_collapse_to_one_service():
    snap = parse_inputs([str(FIXTURES / "nmap-scan.xml")])
    deduped, collapsed = dedupe_services(snap.services)
    assert collapsed == 1  # the repeated MySQL 3306 row in the fixture
    matches = [s for s in deduped if s.ip == "198.51.100.10" and s.port == 3306]
    assert len(matches) == 1
    assert matches[0].seen_count == 2


def test_masscan_json_fixture_maps_records_and_skips_non_open():
    snap = parse_inputs([str(FIXTURES / "masscan.json")])
    assert snap.input_files[0]["format"] == "masscan-json"
    keys = {(s.ip, s.port, s.protocol) for s in snap.services}
    assert ("203.0.113.5", 27017, "tcp") in keys
    assert ("203.0.113.5", 3389, "tcp") in keys
    assert ("203.0.113.6", 80, "tcp") not in keys  # status closed in fixture
    assert all(s.service_name == "" for s in snap.services)


def test_masscan_json_lines_format():
    text = (
        '{"ip": "203.0.113.7", "proto": "tcp", "port": 6379, "status": "open"}\n'
        '{"ip": "203.0.113.7", "proto": "udp", "port": 53, "status": "open"}\n'
    )
    snap = parse_masscan_json(text, "lines.json")
    assert {(s.port, s.protocol) for s in snap.services} == {(6379, "tcp"), (53, "udp")}


def test_dedupe_collapses_ipv6_textual_variants():
    def row(ip):
        return ServiceObs(
            ip=ip, port=443, protocol="tcp", state="open",
            service_name="https", source_file="a.xml",
        )

    deduped, collapsed = dedupe_services(
        [row("2001:0DB8:0000:0000:0000:0000:0000:0001"), row("2001:db8::1")]
    )
    assert collapsed == 1
    assert len(deduped) == 1
    assert deduped[0].ip == "2001:0DB8:0000:0000:0000:0000:0000:0001"
    assert deduped[0].seen_count == 2

    mapped, mapped_collapsed = dedupe_services(
        [row("::ffff:192.0.2.1"), row("192.0.2.1")]
    )
    assert mapped_collapsed == 1
    assert len(mapped) == 1


def test_masscan_xml_fixture_with_portid_and_number_attributes():
    snap = parse_inputs([str(FIXTURES / "masscan.xml")])
    assert snap.input_files[0]["format"] == "masscan-xml"
    keys = {(s.ip, s.port) for s in snap.services}
    assert ("203.0.113.20", 2375) in keys
    assert ("203.0.113.20", 9200) in keys
    assert ("203.0.113.21", 6379) in keys  # port carried in number= attribute


def test_malformed_port_gets_one_warning_and_other_ports_still_parse():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports>
    <port protocol="tcp" portid="notaport"><state state="open"/><service name="http"/></port>
    <port protocol="tcp" portid="22"><state state="open"/>
    <service name="ssh" product="OpenSSH"/></port>
    </ports></host></nmaprun>"""
    snap = parse_nmap_xml(xml, "bad.xml")
    assert [w.code for w in snap.warnings] == ["MALFORMED_PORT"]
    assert [(s.port, s.service_name) for s in snap.services] == [(22, "ssh")]


def test_host_without_address_gets_one_warning_and_is_skipped():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
    </host></nmaprun>"""
    snap = parse_nmap_xml(xml, "noaddr.xml")
    assert [w.code for w in snap.warnings] == ["MALFORMED_HOST"]
    assert snap.services == []
    assert snap.hosts_malformed == 1


def test_unknown_state_gets_one_warning_and_is_skipped():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.6" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="weird"/><service name="http"/></port>
    </ports></host></nmaprun>"""
    snap = parse_nmap_xml(xml, "state.xml")
    assert [w.code for w in snap.warnings] == ["UNRECOGNISED_STATE"]
    assert snap.services == []


def test_garbage_xml_is_a_single_parse_error():
    with pytest.raises(ParseError, match="not well-formed XML"):
        parse_nmap_xml(b"<nmaprun><host>", "broken.xml")


def test_xml_without_hosts_is_a_single_parse_error():
    with pytest.raises(ParseError, match="no <host> elements"):
        parse_nmap_xml(b"<?xml version='1.0'?><html><body>hi</body></html>", "web.xml")


def test_garbage_json_is_a_single_parse_error():
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json("{this is not json", "broken.json")


def test_json_record_missing_port_gets_one_warning():
    snap = parse_masscan_json(
        '[{"ip": "203.0.113.8", "proto": "tcp", "status": "open"},'
        ' {"ip": "203.0.113.8", "proto": "tcp", "port": 22, "status": "open"}]',
        "partial.json",
    )
    assert [w.code for w in snap.warnings] == ["MALFORMED_RECORD"]
    assert [s.port for s in snap.services] == [22]


def test_format_detected_by_content_not_extension(tmp_path):
    target = tmp_path / "misnamed.txt"
    target.write_bytes((FIXTURES / "masscan.json").read_bytes())
    snap = parse_inputs([str(target)])
    assert snap.input_files[0]["format"] == "masscan-json"
    assert snap.services


def test_dedupe_across_files_keeps_richest_fields(tmp_path):
    nmap_file = tmp_path / "a.xml"
    nmap_file.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.9" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="nginx" version="1.24.0"/></port>'
        "</ports></host></nmaprun>",
        encoding="utf-8",
    )
    masscan_file = tmp_path / "b.json"
    masscan_file.write_text(
        '[{"ip": "192.0.2.9", "proto": "tcp", "port": 80, "status": "open"}]',
        encoding="utf-8",
    )
    snap = parse_inputs([str(masscan_file), str(nmap_file)])
    deduped, collapsed = dedupe_services(snap.services)
    assert collapsed == 1
    assert len(deduped) == 1
    assert deduped[0].product == "nginx"  # richest row wins the empty fields
    assert len(deduped[0].extra_sources) == 1


def test_xml_entity_declaration_is_rejected():
    xml = b"""<?xml version="1.0"?>
    <!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    <nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
    <service name="http" product="&xxe;"/></port></ports></host></nmaprun>"""
    with pytest.raises(ParseError, match="entity declarations"):
        parse_nmap_xml(xml, "xxe.xml")


def test_invalid_host_address_gets_one_malformed_host_warning():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="999.1.1.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/>
    <service name="ssh"/></port></ports></host></nmaprun>"""
    snap = parse_nmap_xml(xml, "badip.xml")
    assert [w.code for w in snap.warnings] == ["MALFORMED_HOST"]
    assert snap.services == []
    assert snap.hosts_malformed == 1


def test_underscore_portid_is_malformed_not_port_22():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports>
    <port protocol="tcp" portid="2_2"><state state="open"/></port>
    <port protocol="tcp" portid="80"><state state="open"/>
    <service name="http"/></port>
    </ports></host></nmaprun>"""
    snap = parse_nmap_xml(xml, "underscore.xml")
    assert [w.code for w in snap.warnings] == ["MALFORMED_PORT"]
    assert [s.port for s in snap.services] == [80]


def test_product_newline_entity_is_collapsed_to_one_line():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
    <service name="http" product="evil&#10;INJECTED LINE"/></port></ports>
    </host></nmaprun>"""
    snap = parse_nmap_xml(xml, "newline.xml")
    assert [s.product for s in snap.services] == ["evil INJECTED LINE"]


def test_non_nmaprun_root_element_is_rejected():
    xml = b"""<?xml version="1.0"?>
    <inventory><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
    </host></inventory>"""
    with pytest.raises(ParseError, match="not <nmaprun>"):
        parse_nmap_xml(xml, "inventory.xml")


def test_crlf_xml_and_json_parse_without_warnings():
    xml = (
        b'<?xml version="1.0"?>\r\n<nmaprun><host><status state="up"/>'
        b'<address addr="192.0.2.5" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="22"><state state="open"/>'
        b'<service name="ssh"/></port></ports></host></nmaprun>\r\n'
    )
    snap = parse_nmap_xml(xml, "crlf.xml")
    assert snap.warnings == []
    assert [s.port for s in snap.services] == [22]

    jsnap = parse_masscan_json(
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": 22, "status": "open"}]\r\n',
        "crlf.json",
    )
    assert jsnap.warnings == []
    assert [s.port for s in jsnap.services] == [22]


def test_masscan_json_trailing_comma_array_is_accepted():
    text = (
        "[\n"
        ' {"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": "open"},\n'
        ' {"ip": "203.0.113.6", "proto": "tcp", "port": 22, "status": "open"},\n'
        "]\n"
    )
    snap = parse_masscan_json(text, "trailing.json")
    assert {(s.ip, s.port) for s in snap.services} == {
        ("203.0.113.5", 80),
        ("203.0.113.6", 22),
    }


def test_truncated_json_lines_record_is_a_single_error():
    text = (
        '{"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": "open"}\n'
        '{"ip": "203.0.113.6", "proto": "tcp", "po'
    )
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json(text, "truncated.json")


def test_float_json_port_is_malformed_not_truncated():
    snap = parse_masscan_json(
        '[{"ip": "203.0.113.8", "proto": "tcp", "port": 80.5, "status": "open"},'
        ' {"ip": "203.0.113.8", "proto": "tcp", "port": 22, "status": "open"}]',
        "float.json",
    )
    assert [w.code for w in snap.warnings] == ["MALFORMED_RECORD"]
    assert [s.port for s in snap.services] == [22]


def test_json_without_masscan_fields_is_a_single_error():
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json('[{"foo": 1}]', "other.json")
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json('{"results": [{"ip": "203.0.113.5", "port": 80}]}', "wrapped.json")


def test_naabu_style_json_without_status_is_a_single_parse_error():
    text = (
        '{"host": "192.0.2.50", "port": 3306, "protocol": "tcp", "method": "syn"}\n'
        '{"host": "192.0.2.50", "port": 3306, "protocol": "tcp", "method": "syn"}\n'
    )
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json(text, "naabu.jsonl")


def test_record_without_status_still_warns_when_a_valid_record_is_present():
    snap = parse_masscan_json(
        '{"host": "192.0.2.50", "port": 3306, "protocol": "tcp"}\n'
        '{"ip": "192.0.2.8", "proto": "tcp", "port": 22, "status": "open"}',
        "mixed.json",
    )
    assert [w.code for w in snap.warnings] == ["MALFORMED_RECORD"]
    assert [s.port for s in snap.services] == [22]


def test_empty_json_array_is_an_empty_scan():
    snap = parse_masscan_json("[]", "empty.json")
    assert snap.services == []
    assert snap.warnings == []
    assert snap.hosts_seen == 0


def test_json_unknown_status_warns_and_skips_only_that_record():
    snap = parse_masscan_json(
        '[{"ip": "203.0.113.8", "proto": "tcp", "port": 80, "status": "weird"},'
        ' {"ip": "203.0.113.8", "proto": "tcp", "port": 22, "status": "open"}]',
        "status.json",
    )
    assert [w.code for w in snap.warnings] == ["MALFORMED_RECORD"]
    assert [s.port for s in snap.services] == [22]


def test_json_huge_integer_port_is_single_parse_error_not_traceback():
    text = (
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": '
        + "9" * 6000
        + ', "status": "open"}]'
    )
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json(text, "huge.json")


def test_json_deeply_nested_input_is_single_parse_error_not_traceback():
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json("[" * 5000 + "]" * 5000, "deep.json")


def test_json_records_missing_proto_or_status_warn_instead_of_guessing():
    snap = parse_masscan_json(
        '[{"ip": "203.0.113.8", "port": 80, "status": "open"},'
        ' {"ip": "203.0.113.8", "proto": "tcp", "port": 443},'
        ' {"ip": "203.0.113.8", "proto": "tcp", "port": 22, "status": "open"}]',
        "partial.json",
    )
    assert [w.code for w in snap.warnings] == [
        "MALFORMED_RECORD",
        "MALFORMED_RECORD",
    ]
    assert [s.port for s in snap.services] == [22]


def test_xml_port_missing_protocol_warns_instead_of_guessing_tcp():
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports>
    <port portid="80"><state state="open"/><service name="http"/></port>
    <port protocol="tcp" portid="22"><state state="open"/>
    <service name="ssh"/></port>
    </ports></host></nmaprun>"""
    snap = parse_nmap_xml(xml, "noproto.xml")
    assert [w.code for w in snap.warnings] == ["MALFORMED_PORT"]
    assert [s.port for s in snap.services] == [22]


def test_single_masscan_json_record_object_is_accepted():
    snap = parse_masscan_json(
        '{"ip": "203.0.113.5", "proto": "tcp", "port": 22, "status": "open"}',
        "single.json",
    )
    assert [s.port for s in snap.services] == [22]


def test_huge_service_conf_digits_do_not_crash_parser():
    xml = (
        b'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        b'<address addr="192.0.2.5" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="22"><state state="open"/>'
        b'<service name="ssh" method="probed" conf="'
        + b"9" * 6000
        + b'"/></port></ports></host></nmaprun>'
    )
    snap = parse_nmap_xml(xml, "bigconf.xml")
    assert [s.port for s in snap.services] == [22]
    assert snap.services[0].service_conf == 0


def test_leading_whitespace_before_xml_declaration_is_tolerated(tmp_path):
    target = tmp_path / "spaced.xml"
    target.write_bytes(
        b"  \r\n"
        b'<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        b'<address addr="192.0.2.5" addrtype="ipv4"/><ports>'
        b'<port protocol="tcp" portid="22"><state state="open"/></port>'
        b"</ports></host></nmaprun>"
    )
    snap = parse_inputs([str(target)])
    assert [s.port for s in snap.services] == [22]


def test_utf16le_entity_declaration_is_rejected():
    xml = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE nmaprun [<!ENTITY xxe "expanded">]>'
        '<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>'
    )
    with pytest.raises(ParseError, match="entity declarations"):
        parse_nmap_xml(xml.encode("utf-16le"), "xxe16.xml")


def test_unknown_xml_encoding_is_a_single_parse_error():
    xml = (
        b'<?xml version="1.0" encoding="bogus-xyz"?>'
        b'<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        b'<ports><port protocol="tcp" portid="22"><state state="open"/></port>'
        b"</ports></host></nmaprun>"
    )
    with pytest.raises(ParseError, match="not well-formed XML"):
        parse_nmap_xml(xml, "bogusenc.xml")


def test_deeply_nested_json_status_value_is_a_single_parse_error():
    deep = '{"a":' * 3000 + "1" + "}" * 3000
    text = (
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": 80, "status": '
        + deep
        + "}]"
    )
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json(text, "deepstatus.json")


def test_parsers_accept_the_other_text_type():
    snap = parse_nmap_xml(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.5"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/></port>'
        "</ports></host></nmaprun>",
        "text.xml",
    )
    assert [s.port for s in snap.services] == [22]
    jsnap = parse_masscan_json(
        b'[{"ip": "203.0.113.5", "proto": "tcp", "port": 22, "status": "open"}]',
        "bytes.json",
    )
    assert [s.port for s in jsnap.services] == [22]
    with pytest.raises(ParseError, match="not valid masscan JSON"):
        parse_masscan_json(b"\xff\xfe garbage", "bad.json")


_ENTITY_DOCTYPES = [
    '<!DOCTYPE nmaprun [<!ENTITY xxe "expanded">]>',
    '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    "<!DOCTYPE nmaprun [<!ENTITY % pe \"<!ENTITY xxe 'expanded'>\"> %pe;]>",
    '<!DOCTYPE nmaprun [<!ENTITY % pe SYSTEM "file:///etc/passwd"> %pe;]>',
]

_UTF_ENCODINGS = [
    ("utf-8", "UTF-8"),
    ("utf-16le", "UTF-16"),
    ("utf-16be", "UTF-16"),
    ("utf-16", "UTF-16"),  # BOM + little-endian
    ("utf-32le", "UTF-32"),
    ("utf-32be", "UTF-32"),
    ("utf-32", "UTF-32"),  # BOM + little-endian
]


@pytest.mark.parametrize("encoding,declaration", _UTF_ENCODINGS)
@pytest.mark.parametrize("doctype", _ENTITY_DOCTYPES)
def test_xml_entity_declarations_rejected_in_all_utf_encodings(
    encoding, declaration, doctype
):
    xml = (
        f'<?xml version="1.0" encoding="{declaration}"?>'
        + doctype
        + '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>'
    )
    with pytest.raises(ParseError, match="entity declarations"):
        parse_nmap_xml(xml.encode(encoding), "entity.xml")


@pytest.mark.parametrize("encoding", ["utf-16le", "utf-16be", "utf-16"])
def test_parse_inputs_accepts_utf16_xml_files(tmp_path, encoding):
    xml = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        '<ports><port protocol="tcp" portid="22"><state state="open"/></port>'
        "</ports></host></nmaprun>"
    )
    target = tmp_path / "scan16.xml"
    target.write_bytes(xml.encode(encoding))
    snap = parse_inputs([str(target)])
    assert [s.port for s in snap.services] == [22]


@pytest.mark.parametrize("encoding", ["utf-16le", "utf-16be", "utf-16"])
def test_parse_inputs_rejects_utf16_entity_files_as_entity_errors(
    tmp_path, encoding
):
    xml = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE nmaprun [<!ENTITY xxe "expanded">]>'
        '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>'
    )
    target = tmp_path / "entity16.xml"
    target.write_bytes(xml.encode(encoding))
    with pytest.raises(ParseError, match="entity declarations"):
        parse_inputs([str(target)])


def test_external_dtd_is_neither_fetched_nor_expanded(tmp_path):
    # A bare SYSTEM/PUBLIC doctype is what real nmap output carries, so
    # it must keep parsing; the external subset just must not be read.
    dtd = tmp_path / "evil.dtd"
    dtd.write_text('<!ENTITY xxe "CANARY-LEAKED">', encoding="utf-8")
    xml = (
        '<?xml version="1.0"?>'
        f'<!DOCTYPE nmaprun SYSTEM "{dtd.as_uri()}">'
        '<nmaprun><host><status state="up"/><address addr="192.0.2.5"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>'
    )
    snap = parse_nmap_xml(xml.encode("utf-8"), "extdtd.xml")
    assert [s.product for s in snap.services] == [""]
    assert "CANARY-LEAKED" not in snap.services[0].product


def test_xml_nesting_over_the_limit_is_a_single_parse_error():
    for depth in (150, 5000):
        data = (
            '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            '<address addr="192.0.2.5"/>'
            + "<x>" * depth
            + "</x>" * depth
            + '<ports><port protocol="tcp" portid="22"><state state="open"/>'
            "</port></ports></host></nmaprun>"
        ).encode("utf-8")
        with pytest.raises(ParseError, match="XML nesting too deep"):
            parse_nmap_xml(data, "deep.xml")


def test_xml_nesting_within_the_limit_still_parses():
    depth = 50
    data = (
        '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.5"/>'
        + "<x>" * depth
        + "</x>" * depth
        + '<ports><port protocol="tcp" portid="22"><state state="open"/>'
        "</port></ports></host></nmaprun>"
    ).encode("utf-8")
    snap = parse_nmap_xml(data, "moderate.xml")
    assert [s.port for s in snap.services] == [22]


def test_masscan_json_many_flat_records_are_not_rejected_by_depth_limit():
    # Real masscan JSON is a flat array of shallow records; breadth must
    # not be mistaken for nesting depth.
    record = (
        '{"ip": "203.0.113.5", "timestamp": "1735689600", "proto": "tcp",'
        ' "port": 80, "status": "open", "reason": "syn-ack", "ttl": 64}'
    )
    text = "[" + ",".join([record] * 2000) + "]"
    snap = parse_masscan_json(text, "many.json")
    assert len(snap.services) == 2000
    assert snap.warnings == []


def test_masscan_json_moderately_nested_extra_field_still_parses():
    deep = "[" * 60 + "]" * 60
    text = (
        '[{"ip": "203.0.113.5", "proto": "tcp", "port": 80,'
        ' "status": "open", "extra": ' + deep + "}]"
    )
    snap = parse_masscan_json(text, "nested60.json")
    assert [s.port for s in snap.services] == [80]
