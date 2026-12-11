"""Output rendering: plain-text tables, JSON, and CSV queue export."""

from __future__ import annotations

import csv
import io
import json
import sys
from collections.abc import Sequence
from typing import TextIO

from exposure_triage.rules import QueueItem

__all__ = [
    "CSV_COLUMNS",
    "format_csv",
    "format_json",
    "format_table",
    "print_json",
    "print_table",
]

CSV_COLUMNS = [
    "priority",
    "score",
    "category",
    "primary_rule",
    "matched_rules",
    "host",
    "hostnames",
    "subnet",
    "port",
    "protocol",
    "state",
    "service",
    "product",
    "version",
    "extrainfo",
    "tunnel",
    "context",
    "context_source",
    "reason",
    "manual_check",
    "remediation",
    "evidence",
    "sources",
    "done",
    "tester",
    "notes",
    "checked_date",
]


def _cell(value: object) -> str:
    if value is None:
        return ""
    return str(value).replace("\n", " ").replace("\r", " ")


def _csv_cell(value: object) -> object:
    """Neutralise spreadsheet formula injection from banner text.

    A product or hostname field starting with =, +, -, @, | or % can be
    executed as a formula when the CSV is opened in a spreadsheet, so
    prefix such text cells with a single quote.
    """
    if not isinstance(value, str):
        return value
    text = _cell(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@", "|", "%"):
        return "'" + text
    return text


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text."""
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def format_csv(items: Sequence[QueueItem]) -> str:
    """Render the queue as CSV with blank tester tick-box columns at the end."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for item in items:
        writer.writerow([_csv_cell(value) for value in [
            item.priority,
            item.score,
            item.category,
            item.primary_rule,
            ";".join(item.rule_ids),
            item.host,
            ";".join(item.hostnames),
            item.subnet,
            item.port,
            item.protocol,
            item.state,
            item.service_name,
            item.product,
            item.version,
            item.extrainfo,
            item.tunnel,
            item.context,
            item.context_source,
            item.reason,
            item.manual_check,
            item.remediation,
            item.evidence,
            ";".join(item.sources),
            "",
            "",
            "",
            "",
        ]])
    return buffer.getvalue()


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)
