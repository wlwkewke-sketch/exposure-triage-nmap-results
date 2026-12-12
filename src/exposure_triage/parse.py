"""Parsers for nmap XML, masscan XML, and masscan JSON scan output.

Formats are detected from content, not file extension, so ``-oX`` files,
masscan XML files, and files with missing or wrong extensions all work.
Parsing is deliberately tolerant of missing optional attributes (nmap
only adds product/version when a version scan was run) but strict about
records it cannot place: a malformed port or host produces exactly one
warning and is skipped, never counted as an open service.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers import expat

__all__ = [
    "ParseError",
    "ParseWarning",
    "ScriptObs",
    "ServiceObs",
    "Snapshot",
    "canonical_host_key",
    "dedupe_services",
    "load_inputs",
    "merge_snapshots",
    "parse_inputs",
    "parse_masscan_json",
    "parse_nmap_xml",
]

# Real nmap/masscan XML nests about six levels deep (script output a
# little more). 100 is far above that and far below any depth a crafted
# file needs to stress recursive tree handling on some platform.
_XML_MAX_DEPTH = 100
_KNOWN_PROTOCOLS = {"tcp", "udp", "sctp"}
_KNOWN_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
_PORT_TEXT_RE = re.compile(r"[0-9]+")
_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")


def _queued_state(state: str, protocol: str) -> bool:
    """Only confirmed-open rows enter the queue, plus open|filtered UDP rows.

    An open|filtered TCP row is unconfirmed in the same way, but the queue
    keeps the UDP form because that is nmap's normal result for a live UDP
    service; TCP open|filtered rows are counted as non-open and skipped.
    """
    if state == "open":
        return True
    return state == "open|filtered" and protocol == "udp"


class ParseError(ValueError):
    """Raised when an input file as a whole cannot be recognised."""


@dataclass
class ScriptObs:
    id: str
    output: str = ""


@dataclass
class ServiceObs:
    ip: str
    port: int
    protocol: str
    state: str
    addresses: tuple[str, ...] = ()
    hostnames: tuple[str, ...] = ()
    service_name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    service_method: str = ""
    service_conf: int = 0
    scripts: tuple[ScriptObs, ...] = ()
    source_format: str = ""
    source_file: str = ""
    extra_sources: tuple[str, ...] = ()
    seen_count: int = 1

    def __post_init__(self) -> None:
        # Canonicalise the small enum-like fields so direct construction
        # behaves like parsed input (parsers already lower-case them).
        for name in ("protocol", "state", "service_name", "tunnel", "service_method"):
            value = getattr(self, name)
            if isinstance(value, str):
                setattr(self, name, value.strip().lower())
        if isinstance(self.ip, str):
            self.ip = self.ip.strip()

    @property
    def service_confirmed(self) -> bool:
        """True when nmap probed the service (method="probed", conf>=8)."""
        return (
            self.service_method == "probed"
            and self.service_conf >= 8
            and bool(self.service_name)
        )

    def evidence_label(self) -> str:
        bits = [f"{self.ip}:{self.port}/{self.protocol} {self.state}"]
        if self.service_name:
            bits.append(f"service={self.service_name!r}")
        if self.product:
            bits.append(f"product={self.product!r}")
        if self.version:
            bits.append(f"version={self.version!r}")
        if self.extrainfo:
            bits.append(f"extrainfo={self.extrainfo!r}")
        if self.tunnel:
            bits.append(f"tunnel={self.tunnel!r}")
        if self.service_method:
            bits.append(f"method={self.service_method!r}")
        if self.service_conf:
            bits.append(f"conf={self.service_conf}")
        if self.hostnames:
            bits.append("hostnames=" + ",".join(self.hostnames))
        bits.append(f"from {self.source_file} ({self.source_format})")
        return "; ".join(bits)


@dataclass
class ParseWarning:
    code: str
    source_file: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "source_file": self.source_file, "detail": self.detail}


@dataclass
class Snapshot:
    services: list[ServiceObs] = field(default_factory=list)
    warnings: list[ParseWarning] = field(default_factory=list)
    input_files: list[dict[str, str]] = field(default_factory=list)
    hosts_seen: int = 0
    hosts_down: int = 0
    hosts_malformed: int = 0
    ports_seen: int = 0
    non_open_ports: int = 0


def _attr(elem: ET.Element | None, name: str) -> str:
    if elem is None:
        return ""
    return (elem.get(name) or "").strip()


def _attr1(elem: ET.Element | None, name: str) -> str:
    """Single-line attribute value: banner fields never span lines.

    A product string containing a newline entity must not inject extra
    lines into the human report, so collapse all whitespace runs.
    """
    return " ".join(_attr(elem, name).split())


def _shorten(text: object, limit: int = 40) -> str:
    # Never str() an arbitrary JSON value: a deeply nested list or dict
    # (accepted by the C decoder on some platforms) recurses in repr().
    if isinstance(text, str):
        value = text
    elif text is None or isinstance(text, (int, float, bool)):
        value = str(text)
    else:
        value = f"<{type(text).__name__}>"
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _nesting_too_deep(value: object, limit: int = 100) -> bool:
    """Iterative depth check for decoded JSON (no recursion)."""
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return False


class _XmlTooDeep(Exception):
    pass


def _xml_nesting_too_deep(raw: bytes) -> bool:
    """Streaming depth check, run before a tree is built for the document.

    Counting with expat callbacks keeps a crafted file from ever becoming
    a deeply nested ElementTree (whose construction and teardown recurse
    in C on some platforms). Malformed input returns False here so the
    ElementTree parse below reports it in the usual way.
    """
    parser = expat.ParserCreate()
    depth = 0

    def _start(name: str, attrs: dict) -> None:
        nonlocal depth
        depth += 1
        if depth > _XML_MAX_DEPTH:
            raise _XmlTooDeep

    def _end(name: str) -> None:
        nonlocal depth
        depth -= 1

    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    try:
        parser.Parse(raw, True)
    except _XmlTooDeep:
        return True
    except (expat.error, LookupError, ValueError):
        return False
    return False


def _port_from_text(raw: str) -> int | None:
    if not raw or len(raw) > 5 or _PORT_TEXT_RE.fullmatch(raw) is None:
        return None
    port = int(raw)
    return port if 1 <= port <= 65535 else None


def _is_usable_host_addr(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return _MAC_RE.fullmatch(text) is not None


def _parse_conf(raw: str) -> int:
    if len(raw or "") > 3 or _PORT_TEXT_RE.fullmatch(raw or "") is None:
        return 0
    return int(raw)


def parse_nmap_xml(
    data: bytes | str | bytearray | memoryview, source_file: str
) -> Snapshot:
    """Parse nmap ``-oX`` XML; also accepts masscan's nmap-like XML."""
    if isinstance(data, str):
        try:
            raw = data.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ParseError(f"{source_file}: not well-formed XML ({exc})") from exc
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    else:
        raise ParseError(f"{source_file}: XML input must be bytes or text")
    # Real nmap/masscan XML never declares entities. Reject them up front
    # so a crafted file cannot expand an external entity or blow up
    # through nested internal entities. UTF-16/32 files interleave the
    # declaration with NUL bytes, which the XML parser still honours, so
    # check a NUL-stripped copy as well.
    upper = raw.upper()
    if b"<!ENTITY" in upper or (
        b"\x00" in upper and b"<!ENTITY" in upper.replace(b"\x00", b"")
    ):
        raise ParseError(
            f"{source_file}: XML entity declarations are not accepted"
        )
    if _xml_nesting_too_deep(raw):
        raise ParseError(
            f"{source_file}: XML nesting too deep (limit {_XML_MAX_DEPTH})"
        )
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError, LookupError, RecursionError) as exc:
        raise ParseError(f"{source_file}: not well-formed XML ({exc})") from exc

    if root.tag == "host":
        host_elems = [root]
    else:
        host_elems = root.findall(".//host")
    if not host_elems:
        raise ParseError(
            f"{source_file}: no <host> elements found; not recognised "
            "nmap XML or masscan XML output"
        )
    if root.tag not in ("nmaprun", "host"):
        raise ParseError(
            f"{source_file}: root element {_shorten(root.tag)!r} is not "
            "<nmaprun>; not recognised nmap XML or masscan XML output"
        )

    scanner = (root.get("scanner") or "").strip().lower()
    fmt = "masscan-xml" if scanner == "masscan" else "nmap-xml"
    snap = Snapshot(
        input_files=[{"file": source_file, "format": fmt}],
        hosts_seen=len(host_elems),
    )

    for host in host_elems:
        status = _attr1(host.find("status"), "state").lower()
        if status and status != "up":
            snap.hosts_down += 1
            continue

        addresses: list[str] = []
        for addr_elem in host.findall("address"):
            addr = _attr1(addr_elem, "addr")
            if addr:
                addresses.append(addr)
        if not addresses:
            snap.hosts_malformed += 1
            snap.warnings.append(
                ParseWarning(
                    "MALFORMED_HOST",
                    source_file,
                    "host element has no <address addr=...>; host skipped",
                )
            )
            continue

        primary_ip = _primary_address(host, addresses)
        if not _is_usable_host_addr(primary_ip):
            snap.hosts_malformed += 1
            snap.warnings.append(
                ParseWarning(
                    "MALFORMED_HOST",
                    source_file,
                    f"host address {_shorten(primary_ip)!r} is not a valid "
                    "IP or MAC address; host skipped",
                )
            )
            continue
        hostnames = tuple(
            _attr1(h, "name") for h in host.findall("./hostnames/hostname") if _attr1(h, "name")
        )

        for port_elem in host.findall(".//port"):
            snap.ports_seen += 1
            raw_port = _attr1(port_elem, "portid") or _attr1(port_elem, "number")
            protocol = _attr1(port_elem, "protocol").lower()
            parsed_port = _port_from_text(raw_port)
            if parsed_port is None:
                snap.warnings.append(
                    ParseWarning(
                        "MALFORMED_PORT",
                        source_file,
                        f"{primary_ip}: portid {_shorten(raw_port)!r} is not a valid port; "
                        "port skipped",
                    )
                )
                continue
            port = parsed_port
            if protocol not in _KNOWN_PROTOCOLS:
                snap.warnings.append(
                    ParseWarning(
                        "MALFORMED_PORT",
                        source_file,
                        f"{primary_ip}:{port}: protocol {_shorten(protocol)!r} not "
                        "recognised; port skipped",
                    )
                )
                continue

            state_elem = port_elem.find("state")
            state = _attr1(state_elem, "state").lower()
            if not state:
                snap.warnings.append(
                    ParseWarning(
                        "MALFORMED_PORT",
                        source_file,
                        f"{primary_ip}:{port}/{protocol}: missing <state>; port skipped",
                    )
                )
                continue
            if state not in _KNOWN_STATES:
                snap.warnings.append(
                    ParseWarning(
                        "UNRECOGNISED_STATE",
                        source_file,
                        f"{primary_ip}:{port}/{protocol}: state {_shorten(state)!r} not "
                        "recognised; port skipped",
                    )
                )
                continue
            if not _queued_state(state, protocol):
                snap.non_open_ports += 1
                continue

            service_elem = port_elem.find("service")
            scripts = tuple(
                ScriptObs(id=_attr1(s, "id"), output=_attr(s, "output"))
                for s in port_elem.findall("script")
                if _attr1(s, "id")
            )
            snap.services.append(
                ServiceObs(
                    ip=primary_ip,
                    port=port,
                    protocol=protocol,
                    state=state,
                    addresses=tuple(addresses),
                    hostnames=hostnames,
                    service_name=_attr1(service_elem, "name").lower(),
                    product=_attr1(service_elem, "product"),
                    version=_attr1(service_elem, "version"),
                    extrainfo=_attr1(service_elem, "extrainfo"),
                    tunnel=_attr1(service_elem, "tunnel").lower(),
                    service_method=_attr1(service_elem, "method").lower(),
                    service_conf=_parse_conf(_attr1(service_elem, "conf")),
                    scripts=scripts,
                    source_format=fmt,
                    source_file=source_file,
                )
            )
    return snap


def _primary_address(host: ET.Element, addresses: list[str]) -> str:
    """Prefer a valid IP (IPv4 first), then a MAC, then anything else."""
    typed: list[tuple[tuple[int, int, int], str]] = []
    for index, addr_elem in enumerate(host.findall("address")):
        addr = _attr1(addr_elem, "addr")
        addrtype = _attr1(addr_elem, "addrtype").lower()
        if not addr:
            continue
        type_rank = {"ipv4": 0, "ipv6": 1}.get(addrtype, 2)
        try:
            ipaddress.ip_address(addr)
            validity_rank = 0
        except ValueError:
            validity_rank = 1 if _MAC_RE.fullmatch(addr) else 2
        typed.append(((validity_rank, type_rank, index), addr))
    if typed:
        typed.sort(key=lambda pair: pair[0])
        return typed[0][1]
    return addresses[0]


def _json_records_from_object(obj: object, source_file: str) -> list[dict]:
    if isinstance(obj, list):
        records = [item for item in obj if isinstance(item, dict)]
        if len(records) != len(obj):
            raise ParseError(f"{source_file}: JSON array contains non-object entries")
        return records
    if isinstance(obj, dict):
        keys = {str(k).lower() for k in obj}
        if "port" in keys and ("ip" in keys or "address" in keys):
            return [obj]
    raise ParseError(
        f"{source_file}: JSON is not a masscan record list or record object"
    )


def _looks_like_masscan_record(raw: dict) -> bool:
    keys = {str(k).lower() for k in raw}
    has_ip = bool(keys & {"ip", "address", "host"})
    has_portish = bool(keys & {"port", "portid", "proto", "protocol", "status", "state"})
    return has_ip and has_portish


def _json_port(value: object) -> int | None:
    """A JSON port must be an int (or digit string); floats are rejected."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    if isinstance(value, str):
        return _port_from_text(value.strip())
    return None


def _json_line_records(stripped: str) -> list[dict] | None:
    """Fallback for JSON-lines and masscan's one-record-per-line array.

    Masscan writes a pretty array with one record per line, and files in
    the wild may carry a trailing comma after the last record. Accept
    bracket-only lines and a trailing comma, but any object line that
    does not parse (for example a truncated final record) fails the
    whole file rather than being silently dropped.
    """
    line_records: list[dict] = []
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if line.startswith("["):
            line = line[1:].strip()
        if line.endswith("]"):
            line = line[:-1].strip()
        if line.endswith(","):
            line = line[:-1].strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return None
        if not isinstance(item, dict):
            return None
        line_records.append(item)
    return line_records or None


def parse_masscan_json(
    text: str | bytes | bytearray | memoryview, source_file: str
) -> Snapshot:
    """Parse masscan ``--output-format json`` output (array or JSON lines)."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ParseError(
                f"{source_file}: not valid masscan JSON ({exc})"
            ) from exc
    elif not isinstance(text, str):
        raise ParseError(f"{source_file}: not valid masscan JSON (expected text)")
    stripped = text.strip()
    if not stripped:
        raise ParseError(f"{source_file}: empty file")
    records: list[dict]
    try:
        records = _json_records_from_object(json.loads(stripped), source_file)
    except (json.JSONDecodeError, ParseError, ValueError, RecursionError) as first_exc:
        line_records = _json_line_records(stripped)
        if not line_records:
            raise ParseError(
                f"{source_file}: not valid masscan JSON ({first_exc})"
            ) from first_exc
        records = line_records

    # The C decoder's depth limit differs by platform; reject deep input
    # here so later handling (repr, formatting) cannot recurse on it.
    if _nesting_too_deep(records):
        raise ParseError(
            f"{source_file}: not valid masscan JSON (nesting too deep)"
        )

    if records and not any(_looks_like_masscan_record(r) for r in records):
        raise ParseError(
            f"{source_file}: not valid masscan JSON (no ip/port records found)"
        )

    # Masscan records always carry status (state in other exports). A file
    # with no status field anywhere is another scanner's near-miss shape
    # (naabu JSONL uses host/port/protocol), not an empty masscan scan:
    # fail the file instead of warning every record away into a clean
    # empty queue. Mixed files keep their per-record warnings.
    if records and not any(
        {"status", "state"} & {str(k).lower() for k in record} for record in records
    ):
        raise ParseError(
            f"{source_file}: not valid masscan JSON "
            "(no status/state field in any record)"
        )

    snap = Snapshot(input_files=[{"file": source_file, "format": "masscan-json"}])
    seen_ips: set[str] = set()
    for index, raw in enumerate(records, start=1):
        rec = {str(k).lower(): v for k, v in raw.items()}
        snap.ports_seen += 1
        ip_raw = rec.get("ip", rec.get("address", rec.get("host", "")))
        ip_value = str(ip_raw).strip() if isinstance(ip_raw, str) else ""
        proto_raw = rec.get("proto", rec.get("protocol"))
        proto_value = str(proto_raw).strip().lower() if isinstance(proto_raw, str) else ""
        raw_port = rec.get("port", rec.get("portid"))
        port = _json_port(raw_port)
        try:
            if port is None:
                raise ValueError
            ipaddress.ip_address(ip_value)
            if proto_value not in _KNOWN_PROTOCOLS:
                raise ValueError
        except (TypeError, ValueError):
            snap.warnings.append(
                ParseWarning(
                    "MALFORMED_RECORD",
                    source_file,
                    f"record {index}: ip/port/protocol missing or invalid; record skipped",
                )
            )
            continue
        seen_ips.add(ip_value)
        status_raw = rec["status"] if "status" in rec else rec.get("state")
        status = str(status_raw).strip().lower() if isinstance(status_raw, str) else ""
        if status not in _KNOWN_STATES:
            snap.warnings.append(
                ParseWarning(
                    "MALFORMED_RECORD",
                    source_file,
                    f"record {index}: status {_shorten(status_raw)!r} not recognised; "
                    "record skipped",
                )
            )
            continue
        if not _queued_state(status, proto_value):
            snap.non_open_ports += 1
            continue
        snap.services.append(
            ServiceObs(
                ip=ip_value,
                port=port,
                protocol=proto_value,
                state=status,
                addresses=(ip_value,),
                source_format="masscan-json",
                source_file=source_file,
            )
        )
    snap.hosts_seen = len(seen_ips)
    return snap


# Longest first: the UTF-32LE BOM starts with the UTF-16LE BOM bytes.
_UTF32_16_BOMS = (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")


def _utf16_or_32_xml_prefix(raw: bytes) -> bool:
    """True when ``raw`` starts with ``<`` encoded as UTF-16/32.

    The ASCII check in parse_inputs misses UTF-16BE (which starts with a
    NUL byte) and every BOM'd UTF-16/32 file, so such XML was misrouted
    to the JSON parser. Entity declarations in those encodings are then
    rejected by parse_nmap_xml like any other, instead of by accident.
    """
    for bom in _UTF32_16_BOMS:
        if raw.startswith(bom):
            probe = raw[len(bom) :][:16].replace(b"\x00", b"")
            return probe.lstrip(b" \t\r\n")[:1] == b"<"
    probe = raw[:16].replace(b"\x00", b"")
    return b"\x00" in raw[:4] and probe.lstrip(b" \t\r\n")[:1] == b"<"


def parse_inputs(paths: list[str]) -> Snapshot:
    """Read and parse every input path, detecting the format by content."""
    snaps: list[Snapshot] = []
    for path_text in paths:
        path = Path(path_text)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ParseError(f"cannot read input file {path_text!r}: {exc}") from exc
        raw = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
        body = raw.lstrip(b" \t\r\n")
        if not body:
            raise ParseError(f"{path_text}: empty file")
        if _utf16_or_32_xml_prefix(raw):
            snaps.append(parse_nmap_xml(raw, str(path_text)))
        elif body[:1] == b"<":
            snaps.append(parse_nmap_xml(body, str(path_text)))
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise ParseError(f"{path_text}: not UTF-8 text or XML ({exc})") from exc
            snaps.append(parse_masscan_json(text, str(path_text)))
    return merge_snapshots(snaps)


def load_inputs(paths: list[str]) -> Snapshot:
    """Alias kept for callers that prefer a load-style name."""
    return parse_inputs(paths)


def merge_snapshots(snaps: list[Snapshot]) -> Snapshot:
    merged = Snapshot()
    for snap in snaps:
        merged.services.extend(snap.services)
        merged.warnings.extend(snap.warnings)
        merged.input_files.extend(snap.input_files)
        merged.hosts_seen += snap.hosts_seen
        merged.hosts_down += snap.hosts_down
        merged.hosts_malformed += snap.hosts_malformed
        merged.ports_seen += snap.ports_seen
        merged.non_open_ports += snap.non_open_ports
    return merged


def canonical_host_key(text: str) -> str:
    """Identity key for a host address, independent of its text form.

    Valid IPs canonicalise through ``ipaddress`` (IPv4-mapped IPv6
    unwraps to IPv4, matching classify_address/subnet_label); anything
    else (a MAC) falls back to lowercased text.
    """
    try:
        addr = ipaddress.ip_address(text)
    except (TypeError, ValueError):
        return str(text).lower()
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return str(addr)


def dedupe_services(services: list[ServiceObs]) -> tuple[list[ServiceObs], int]:
    """Collapse repeated host/port/protocol rows, keeping the richest fields."""
    by_key: dict[tuple[str, int, str], ServiceObs] = {}
    order: list[tuple[str, int, str]] = []
    collapsed = 0
    for svc in services:
        key = (canonical_host_key(svc.ip), svc.port, svc.protocol.lower())
        existing = by_key.get(key)
        if existing is None:
            # Copy so merging never mutates the caller's observations.
            by_key[key] = copy.copy(svc)
            order.append(key)
            continue
        collapsed += 1
        existing.seen_count += svc.seen_count
        merged_sources = tuple(
            dict.fromkeys([existing.source_file, *existing.extra_sources, svc.source_file])
        )
        existing.extra_sources = tuple(s for s in merged_sources if s != existing.source_file)
        if existing.state != "open" and svc.state == "open":
            existing.state = "open"
        for field_name in (
            "service_name", "product", "version", "extrainfo", "tunnel", "service_method",
        ):
            if not getattr(existing, field_name) and getattr(svc, field_name):
                setattr(existing, field_name, getattr(svc, field_name))
        if not existing.service_conf and svc.service_conf:
            existing.service_conf = svc.service_conf
        if svc.service_confirmed and not existing.service_confirmed:
            # A probed identity replaces a table guess or a port-only row.
            for field_name in (
                "service_name", "product", "version", "extrainfo", "tunnel", "service_method",
            ):
                setattr(existing, field_name, getattr(svc, field_name))
            existing.service_conf = svc.service_conf
        existing.addresses = tuple(dict.fromkeys([*existing.addresses, *svc.addresses]))
        existing.hostnames = tuple(dict.fromkeys([*existing.hostnames, *svc.hostnames]))
        scripts_by_id = {script.id: script for script in existing.scripts}
        for script in svc.scripts:
            current = scripts_by_id.get(script.id)
            if current is None or len(script.output) > len(current.output):
                scripts_by_id[script.id] = script
        existing.scripts = tuple(scripts_by_id.values())
    return [by_key[key] for key in order], collapsed
