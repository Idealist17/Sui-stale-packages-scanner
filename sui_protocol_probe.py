#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from sui_stale_package_scan.cli import main as cli_main
from sui_stale_package_scan.utils import read_json, short_id


LEGACY_COMMANDS = {"lineage", "extract", "recognize", "search", "interactions", "scan"}


def render_legacy_table(report: dict) -> str:
    summary = report.get("summary") or {}
    rows = []
    for item in report.get("top_findings") or []:
        rows.append([
            str(item.get("priority_rank", "")),
            item.get("vulnerability_risk") or "",
            item.get("version_gate_status") or "",
            short_id(item.get("object_id")),
            item.get("category") or "",
            item.get("tvl_priority", {}).get("band") or "",
        ])
    headers = ["rank", "risk", "gate", "object", "category", "tvl"]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) if rows else len(headers[i]) for i in range(len(headers))]

    def line(values):
        return " | ".join(values[i].ljust(widths[i]) for i in range(len(values)))

    out = [
        f"original_package_id: {summary.get('original_package_id')}",
        f"latest_package_id:   {summary.get('latest_package_id')}",
        json.dumps(summary, ensure_ascii=False),
        "",
        line(headers),
        "-+-".join("-" * w for w in widths),
    ]
    out.extend(line(row) for row in rows)
    return "\n".join(out)



def legacy_main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(argv or sys.argv[1:])
    if argv and argv[0] in LEGACY_COMMANDS:
        return cli_main(argv)

    parser = argparse.ArgumentParser(description="Legacy compatibility wrapper for the new Sui stale package scanner")
    parser.add_argument("package_id")
    parser.add_argument("--endpoint", help="Legacy GraphQL endpoint")
    parser.add_argument("--rpc-endpoint")
    parser.add_argument("--output-dir", default="artifacts")
    parser.add_argument("--cache-dir", default=".cache/sui-stale-package-scan")
    parser.add_argument("--format", choices=("json", "table"), default="json")
    parser.add_argument("--tx-limit", type=int, default=1000)
    parser.add_argument("--tx-page-size", type=int, default=50)
    parser.add_argument("--object-page-size", type=int, default=50)
    parser.add_argument("--max-objects-per-type", type=int, default=10000)
    parser.add_argument("--dynamic-depth", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--retries", type=int, default=3)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args(argv)

    new_argv = [
        "scan",
        args.package_id,
        "--output-dir",
        args.output_dir,
        "--cache-dir",
        args.cache_dir,
        "--tx-limit",
        str(args.tx_limit),
        "--tx-page-size",
        str(args.tx_page_size),
        "--object-page-size",
        str(args.object_page_size),
        "--max-objects-per-type",
        str(args.max_objects_per_type),
        "--dynamic-depth",
        str(args.dynamic_depth),
        "--timeout",
        str(args.timeout),
        "--retries",
        str(args.retries),
    ]
    if args.endpoint:
        new_argv += ["--graphql-endpoint", args.endpoint]
    if args.rpc_endpoint:
        new_argv += ["--rpc-endpoint", args.rpc_endpoint]
    if args.debug:
        new_argv.append("--debug")
    rc = cli_main(new_argv)
    report = read_json(Path(args.output_dir) / "report.json")
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False))
    else:
        print(render_legacy_table(report))
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(legacy_main())
    except KeyboardInterrupt:
        raise SystemExit(130)
