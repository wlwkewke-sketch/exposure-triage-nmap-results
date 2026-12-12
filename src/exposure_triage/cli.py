"""Command-line interface: scan files in, ranked manual-testing queue out."""

from __future__ import annotations

import argparse
import errno
import os
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from exposure_triage import __version__
from exposure_triage.output import format_csv, format_json, format_table
from exposure_triage.parse import (
    ParseError,
    Snapshot,
    canonical_host_key,
    dedupe_services,
    parse_inputs,
)
from exposure_triage.rules import (
    CATEGORIES,
    FALLBACK_RULES,
    PRIORITIES,
    SCRIPT_RULE_IDS,
    QueueItem,
    RuleFileError,
    build_queue,
    effective_rules,
    load_rules_files,
    rule_to_dict,
)

DISCLAIMER = (
    "Banner-evidence queue: a listed service is a reason to look manually, "
    "not proof of a flaw. Confirm each item with owner-approved methods."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exposure-triage",
        description=(
            "Turn nmap XML (-oX) and masscan JSON/XML scan output into a "
            "ranked manual-testing queue. Rules use only what the scan "
            "observed (port, service, product, tunnel, NSE script output); "
            "matches are leads for manual checks, not verdicts."
        ),
        epilog=(
            "Context: --context external|internal sets the exposure context; "
            "--external and --internal are shortcuts and cannot be combined "
            "with --context. With --context auto (default) the context is "
            "assumed from the address (public = external, non-public = "
            "internal) and labelled as an assumption in every affected "
            "item. --rules FILE adds or replaces rule-table entries; "
            "--list-rules and --explain RULE-ID print the effective table. "
            "--diff-against FILE shows only items new or changed since a "
            "baseline scan. Exit codes: 0 = no queued item at or above the "
            "--fail-on priority, 1 = at least one such item, "
            "2 = usage or parse error."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        metavar="INPUT",
        default=[],
        help="nmap XML (-oX), masscan XML, or masscan JSON file. May be repeated. "
             "Not required with --list-rules or --explain.",
    )
    parser.add_argument(
        "--rules",
        dest="rules_files",
        action="append",
        metavar="FILE",
        default=[],
        help="JSON rule file to add to or replace entries in the built-in "
             "rule table (repeatable). A rule whose id matches a built-in "
             "rule replaces it; see README for the fields.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print the effective rule table (built-in plus any --rules files) and exit",
    )
    parser.add_argument(
        "--explain",
        metavar="RULE-ID",
        default=None,
        help="Explain one rule by id (for example CP-DOCKER-API) and exit",
    )
    parser.add_argument(
        "--diff-against",
        dest="diff_against",
        action="append",
        metavar="FILE",
        default=[],
        help="Baseline scan file (repeatable): only queued items that are new "
             "or changed versus the baseline queue are shown, labelled as such",
    )
    ctx = parser.add_mutually_exclusive_group()
    ctx.add_argument(
        "--internal",
        dest="context_flag",
        action="store_const",
        const="internal",
        default=None,
        help="Treat hosts as internal context (shortcut for --context internal)",
    )
    ctx.add_argument(
        "--external",
        dest="context_flag",
        action="store_const",
        const="external",
        help="Treat hosts as external context (shortcut for --context external)",
    )
    parser.add_argument(
        "--context",
        choices=("auto", "external", "internal"),
        default=None,
        help=(
            "Exposure context for ranking (default: auto, assumed from each "
            "address and labelled as an assumption)"
        ),
    )
    parser.add_argument(
        "--group-by",
        choices=("host", "subnet", "priority", "category"),
        default="host",
        help="Group the human-readable queue by host, subnet, priority, or category",
    )
    parser.add_argument(
        "--min-priority",
        choices=PRIORITIES,
        default="P4",
        metavar="{P1,P2,P3,P4}",
        help="Only queue items at this priority or higher (default: P4, all)",
    )
    parser.add_argument(
        "--category",
        action="append",
        default=None,
        metavar="CATEGORY",
        help=(
            "Only queue this category (repeatable); choices: "
            + ", ".join(CATEGORIES)
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        metavar="N",
        help="Queue at most N items after ranking (default: no limit)",
    )
    parser.add_argument(
        "--fail-on",
        choices=PRIORITIES,
        default="P2",
        metavar="{P1,P2,P3,P4}",
        help="Exit 1 if any queued item is at this priority or higher (default: P2)",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        metavar="FILE",
        default=None,
        help="Also write the queue as CSV (with done/tester/notes columns) to FILE",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human-readable queue",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _priority_rank(priority: str) -> int:
    return PRIORITIES.index(priority)


def _filter_queue(
    items: list[QueueItem],
    min_priority: str,
    categories: list[str],
    limit: int | None,
) -> list[QueueItem]:
    kept = [i for i in items if _priority_rank(i.priority) <= _priority_rank(min_priority)]
    if categories:
        wanted = set(categories)
        kept = [i for i in kept if i.category in wanted]
    if limit is not None:
        kept = kept[:limit]
    return kept


def _group_key(item: QueueItem, group_by: str) -> tuple[str, str]:
    if group_by == "subnet":
        label = item.subnet
        detail = f"subnet {label}"
        return label, detail
    if group_by == "priority":
        return item.priority, f"priority {item.priority}"
    if group_by == "category":
        return item.category, f"category {item.category}"
    names = f" ({', '.join(item.hostnames)})" if item.hostnames else ""
    return item.host, f"host {item.host}{names}"


def _render_item(item: QueueItem) -> list[str]:
    service = item.service_name or "(no service name in scan)"
    product = item.product
    if item.version:
        product = f"{product} {item.version}".strip()
    line = (
        f"{item.priority} score={item.score} {item.category} "
        f"{item.host}:{item.port}/{item.protocol} {service}"
    )
    if product:
        line += f" - {product}"
    if item.extrainfo:
        line += f" ({item.extrainfo})"
    line += f" [{item.primary_rule}]"
    lines = [line, f"  evidence: {item.evidence}"]
    if item.baseline_status == "new":
        lines.append("  diff: new since baseline")
    elif item.baseline_status == "changed":
        lines.append(
            f"  diff: changed since baseline (was {item.baseline_priority} "
            f"score={item.baseline_score})"
        )
    if item.rule_ids and len(item.rule_ids) > 1:
        lines.append(f"  matched rules: {', '.join(item.rule_ids)}")
    lines.append(f"  why: {item.reason}")
    lines.append(f"  check: {item.manual_check}")
    lines.append(f"  fix: {item.remediation}")
    return lines


def _match_summary(rule) -> str:
    bits = []
    if rule.ports:
        bits.append("ports " + ",".join(str(p) for p in sorted(rule.ports)))
    if rule.port_ranges:
        bits.append(
            "ports " + ",".join(f"{lo}-{hi}" for lo, hi in rule.port_ranges)
        )
    if rule.http_ports:
        bits.append(
            "http ports " + ",".join(str(p) for p in sorted(rule.http_ports))
        )
    if rule.services:
        bits.append("services " + ",".join(sorted(rule.services)))
    if rule.product_patterns:
        bits.append(
            "product /" + "/, /".join(p.pattern for p in rule.product_patterns) + "/"
        )
    if rule.protocols is not None:
        bits.append("protocols " + ",".join(sorted(rule.protocols)))
    if rule.skip_if_tls:
        bits.append("skips TLS-tunnelled rows")
    return "; ".join(bits) or "(fallback row, matches nothing directly)"


def _render_human(
    snap: Snapshot,
    items: list[QueueItem],
    total_items: int,
    duplicates_collapsed: int,
    group_by: str,
    fail_on: str = "P2",
    diff_info: dict | None = None,
) -> str:
    threshold = _priority_rank(fail_on)
    at_threshold = sum(1 for i in items if _priority_rank(i.priority) <= threshold)
    if at_threshold:
        verdict = (
            f"{at_threshold} item(s) need attention now "
            f"(at {fail_on} or higher; {len(items)} queued in total)."
        )
    else:
        verdict = (
            f"No queued items at {fail_on} or higher "
            f"({len(items)} queued in total)."
        )
    lines = [verdict, DISCLAIMER, ""]
    by_priority = Counter(i.priority for i in items)
    lines.append(
        "Inputs: "
        + ", ".join(f"{f['file']} ({f['format']})" for f in snap.input_files)
    )
    if diff_info:
        lines.append(
            f"Diff against: {', '.join(diff_info['files'])}; "
            f"baseline queue: {diff_info['baseline_items']} item(s); "
            f"showing {diff_info['new']} new and {diff_info['changed']} "
            f"changed, {diff_info['unchanged_hidden']} unchanged hidden, "
            f"{diff_info['removed']} baseline-only."
        )
    lines.append(
        f"Hosts seen: {snap.hosts_seen} (down: {snap.hosts_down}, "
        f"malformed: {snap.hosts_malformed})"
    )
    lines.append(
        f"Open services considered: {total_items} "
        f"(duplicates collapsed: {duplicates_collapsed}); "
        f"queued here: {len(items)}"
    )
    if by_priority:
        lines.append(
            "Queued by priority: "
            + ", ".join(f"{p}={by_priority[p]}" for p in PRIORITIES if by_priority[p])
        )
    lines.append("")

    if not items:
        lines.append("Queue is empty: no open services to triage after filters.")
    else:
        # Cluster by group key (first-appearance order follows the ranking,
        # so the group holding the top item comes first); items stay ranked
        # within their group.
        groups: dict[str, tuple[str, list[QueueItem]]] = {}
        for item in items:
            key, heading = _group_key(item, group_by)
            groups.setdefault(key, (heading, []))[1].append(item)
        for heading, group_items in groups.values():
            if lines[-1] != "":
                lines.append("")
            lines.append(f"== {heading} ==")
            for item in group_items:
                lines.extend(_render_item(item))
                lines.append("")

    if snap.warnings:
        lines.append(f"Parse warnings ({len(snap.warnings)}):")
        for warning in snap.warnings:
            lines.append(f"  [{warning.code}] {warning.source_file}: {warning.detail}")
        lines.append("")
    lines.append(
        "Scan files are sensitive client data: keep them out of version control."
    )
    return "\n".join(lines).rstrip()


def _build_payload(
    snap: Snapshot,
    items: list[QueueItem],
    total_items: int,
    duplicates_collapsed: int,
    context_setting: str,
    diff_info: dict | None = None,
    rules_files: list[str] | None = None,
) -> dict[str, object]:
    payload = {
        "tool": "exposure-triage",
        "version": __version__,
        "disclaimer": DISCLAIMER,
        "context_setting": context_setting,
        "input_files": snap.input_files,
        "stats": {
            "hosts_seen": snap.hosts_seen,
            "hosts_down": snap.hosts_down,
            "hosts_malformed": snap.hosts_malformed,
            "ports_seen": snap.ports_seen,
            "non_open_ports": snap.non_open_ports,
            "open_services_considered": total_items,
            "duplicates_collapsed": duplicates_collapsed,
            "queued": len(items),
            "by_priority": dict(sorted(Counter(i.priority for i in items).items())),
            "by_category": dict(sorted(Counter(i.category for i in items).items())),
        },
        "parse_warnings": [w.to_dict() for w in snap.warnings],
        "queue": [i.to_dict() for i in items],
    }
    if diff_info is not None:
        payload["diff_against"] = diff_info
    if rules_files:
        payload["rules_files"] = list(rules_files)
    return payload


def _utf8_streams() -> None:
    """Print UTF-8 even on legacy consoles.

    Banner text from a scan can contain characters a cp1252 console
    cannot encode; without this the CLI dies with a traceback partway
    through the queue instead of listing the service.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="backslashreplace")
        except (ValueError, OSError):
            pass


def _queue_key(item: QueueItem) -> tuple[str, int, str]:
    return (canonical_host_key(item.host), item.port, item.protocol.lower())


def _apply_diff(
    ranked: list[QueueItem], baseline: list[QueueItem], baseline_files: list[str]
) -> tuple[list[QueueItem], dict]:
    """Keep only items new or changed versus the baseline queue.

    Changed means priority, score, category or primary rule differs for the
    same host/port/protocol; the baseline priority and score are recorded
    on the item so the human line can show what it was.
    """
    baseline_by_key = {_queue_key(item): item for item in baseline}
    shown: list[QueueItem] = []
    new_count = changed_count = unchanged = 0
    current_keys = set()
    for item in ranked:
        key = _queue_key(item)
        current_keys.add(key)
        base = baseline_by_key.get(key)
        if base is None:
            item.baseline_status = "new"
            new_count += 1
            shown.append(item)
        elif (item.priority, item.score, item.category, item.primary_rule) != (
            base.priority, base.score, base.category, base.primary_rule
        ):
            item.baseline_status = "changed"
            item.baseline_priority = base.priority
            item.baseline_score = base.score
            changed_count += 1
            shown.append(item)
        else:
            unchanged += 1
    info = {
        "files": baseline_files,
        "baseline_items": len(baseline),
        "new": new_count,
        "changed": changed_count,
        "unchanged_hidden": unchanged,
        "removed": len([k for k in baseline_by_key if k not in current_keys]),
    }
    return shown, info


def _cmd_list_rules(args, rules, custom_ids) -> int:
    if args.json_output:
        payload = {
            "tool": "exposure-triage",
            "version": __version__,
            "rules_files": list(args.rules_files),
            "count": len(rules),
            "rules": [
                {
                    **rule_to_dict(rule),
                    "source": (
                        "custom" if rule.id.upper() in custom_ids else "built-in"
                    ),
                }
                for rule in rules
            ],
        }
        print(format_json(payload))
        return 0
    print(
        f"{len(rules)} rule(s) in the effective table "
        f"({len(custom_ids)} from --rules files, "
        f"{len(rules) - len(custom_ids)} built-in):"
    )
    rows = [
        [
            rule.id, rule.category, rule.base_score,
            "custom" if rule.id.upper() in custom_ids else "built-in",
        ]
        for rule in rules
    ]
    print(format_table(["ID", "CATEGORY", "SCORE", "SOURCE"], rows))
    print("Run --explain RULE-ID for what a rule matches, why, and its fix.")
    return 0


_SCRIPT_RULE_EXPLANATION = (
    "This id is added when matching NSE script evidence is present on a "
    "service; it is not a row in the rule table, so --list-rules does not "
    "list it. The script evidence behind it is shown on the queue item "
    "that carries this id."
)


def _cmd_explain(parser, args, rules, custom_ids) -> int:
    wanted = args.explain.strip().upper()
    rule = next((r for r in rules if r.id.upper() == wanted), None)
    is_fallback = False
    if rule is None:
        rule = next((r for r in FALLBACK_RULES if r.id.upper() == wanted), None)
        is_fallback = rule is not None
    if rule is None and wanted in SCRIPT_RULE_IDS:
        if args.json_output:
            # Same "rule" shape as every other --explain --json payload, so
            # consumers reading payload["rule"] need no special case; the
            # script-evidence origin is carried in reason/source.
            payload = {
                "tool": "exposure-triage",
                "version": __version__,
                "rule": {
                    "id": wanted,
                    "category": "other",
                    "score": 0,
                    "reason": _SCRIPT_RULE_EXPLANATION,
                    "check": "Manually verify the script evidence shown on "
                    "the queue item that carries this id.",
                    "fix": "Address the finding reported by that script "
                    "evidence, if it applies.",
                    "ports": [],
                    "port_ranges": [],
                    "http_ports": [],
                    "services": [],
                    "product_patterns": [],
                    "protocols": None,
                    "skip_if_tls": False,
                    "source": "script-evidence",
                },
            }
            print(format_json(payload))
            return 0
        print(f"{wanted} (script evidence, not a rule-table row)")
        print(f"Why it fires: {_SCRIPT_RULE_EXPLANATION}")
        return 0
    if rule is None:
        parser.error(
            f"unknown rule id {args.explain!r}; run --list-rules to see the "
            "effective rule table"
        )
    if rule.id.upper() in custom_ids:
        source = "custom (--rules)"
    elif is_fallback:
        source = "built-in fallback"
    else:
        source = "built-in"
    if args.json_output:
        payload = {
            "tool": "exposure-triage",
            "version": __version__,
            "rule": {**rule_to_dict(rule), "source": source},
        }
        print(format_json(payload))
        return 0
    print(f"{rule.id} ({rule.category}, base score {rule.base_score}, {source})")
    print(f"Matches: {_match_summary(rule)}")
    print(f"Why it fires: {rule.reason}")
    print(f"Manual check: {rule.check}")
    print(f"Fix: {rule.remediation}")
    print(
        "Note: a match is a reason to look manually, not proof of a flaw; "
        "the score shown on a queue item also reflects context, extra "
        "matched rules and script evidence."
    )
    return 0


def _run_main(argv: Sequence[str] | None = None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    categories = list(args.category or [])
    for category in categories:
        if category not in CATEGORIES:
            parser.error(
                f"invalid --category {category!r}; choices: {', '.join(CATEGORIES)}"
            )
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.context_flag and args.context:
        parser.error(
            "--context and --internal/--external cannot be used together"
        )
    if args.inputs and (args.list_rules or args.explain):
        parser.error("--list-rules/--explain cannot be combined with scan inputs")
    if not args.inputs and not args.list_rules and not args.explain:
        parser.error("the following arguments are required: INPUT")
    if args.csv_path:
        protected = {Path(p).resolve() for p in args.inputs}
        protected.update(Path(p).resolve() for p in args.diff_against)
        protected.update(Path(p).resolve() for p in args.rules_files)
        if Path(args.csv_path).resolve() in protected:
            parser.error("--csv output must not overwrite an input file")

    try:
        custom_rules = load_rules_files(list(args.rules_files))
    except RuleFileError as exc:
        parser.error(str(exc))
    rules = effective_rules(custom_rules)
    custom_ids = {rule.id.upper() for rule in custom_rules}

    if args.list_rules:
        return _cmd_list_rules(args, rules, custom_ids)
    if args.explain:
        return _cmd_explain(parser, args, rules, custom_ids)

    context_setting = args.context_flag or args.context or "auto"

    try:
        snap = parse_inputs(list(args.inputs))
        baseline_snap = (
            parse_inputs(list(args.diff_against)) if args.diff_against else None
        )
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, RecursionError) as exc:
        print(f"error: cannot parse input ({exc})", file=sys.stderr)
        return 2

    deduped, duplicates_collapsed = dedupe_services(snap.services)
    total_items = len(deduped)
    ranked = build_queue(deduped, context_setting, rules)

    diff_info = None
    if baseline_snap is not None:
        base_deduped, _ = dedupe_services(baseline_snap.services)
        baseline_items = build_queue(base_deduped, context_setting, rules)
        ranked, diff_info = _apply_diff(ranked, baseline_items, list(args.diff_against))

    items = _filter_queue(ranked, args.min_priority, categories, args.limit)

    if args.csv_path:
        try:
            Path(args.csv_path).write_text(
                format_csv(items),
                encoding="utf-8",
                errors="backslashreplace",
                newline="",
            )
        except (OSError, UnicodeError) as exc:
            print(f"error: cannot write CSV file: {exc}", file=sys.stderr)
            return 2

    if args.json_output:
        payload = _build_payload(
            snap, items, total_items, duplicates_collapsed, context_setting,
            diff_info=diff_info, rules_files=list(args.rules_files),
        )
        print(format_json(payload))
    else:
        print(
            _render_human(
                snap, items, total_items, duplicates_collapsed, args.group_by,
                fail_on=args.fail_on, diff_info=diff_info,
            )
        )

    threshold = _priority_rank(args.fail_on)
    if any(_priority_rank(i.priority) <= threshold for i in items):
        return 1
    return 0


def _silence_stdout() -> None:
    # Point stdout at the null device so interpreter shutdown does not
    # raise a second BrokenPipeError while flushing a closed pipe.
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.stdout.flush()
    except (AttributeError, OSError, ValueError):
        pass


def main(argv: Sequence[str] | None = None) -> int:
    try:
        code = _run_main(argv)
    except BrokenPipeError:
        _silence_stdout()
        return 0
    try:
        sys.stdout.flush()
    except OSError as exc:
        # A closed downstream pipe can surface at flush time as EINVAL
        # on Windows instead of EPIPE; both mean the reader went away.
        if exc.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        _silence_stdout()
        return 0
    return code


if __name__ == "__main__":
    raise SystemExit(main())
