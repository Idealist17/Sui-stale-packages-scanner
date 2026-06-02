from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from .clients import DEFAULT_GRAPHQL_ENDPOINT, DEFAULT_RPC_ENDPOINT, GraphQLError, SuiGraphQL, SuiJsonRpc
from .pipeline import ArtifactPaths, build_report, load_or_run, run_extract, run_interactions, run_lineage, run_recognize, run_search
from .utils import norm_id, read_json, write_json


DEFAULT_OUTPUT_DIR = Path("artifacts")
DEFAULT_CACHE_DIR = Path(".cache/sui-stale-package-scan")


def add_common_network_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--graphql-endpoint", default=DEFAULT_GRAPHQL_ENDPOINT, help=f"Sui GraphQL endpoint (default: {DEFAULT_GRAPHQL_ENDPOINT})")
    parser.add_argument("--rpc-endpoint", default=DEFAULT_RPC_ENDPOINT, help=f"Sui JSON-RPC endpoint (default: {DEFAULT_RPC_ENDPOINT})")
    parser.add_argument("--no-fallback", action="store_true", help="Disable GraphQL fallback endpoints")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP timeout seconds")
    parser.add_argument("--retries", type=int, default=3, help="HTTP retries")
    parser.add_argument("--debug", action="store_true", help="Print retry/debug details to stderr")



def add_common_io_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help=f"Artifact output dir (default: {DEFAULT_OUTPUT_DIR})")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help=f"Extract cache dir (default: {DEFAULT_CACHE_DIR})")
    parser.add_argument("--print", dest="print_result", action="store_true", help="Print JSON result to stdout")
    parser.add_argument("--format", choices=("json", "pretty"), default="json", help="stdout format when --print is used")
    parser.add_argument("--progress", action="store_true", help="Print phase progress to stderr")



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sui stale package scanner")
    sub = parser.add_subparsers(dest="command")

    p_lineage = sub.add_parser("lineage", help="Resolve package family and versions")
    p_lineage.add_argument("package_id")
    p_lineage.add_argument("--page-size", type=int, default=50)
    add_common_network_args(p_lineage)
    add_common_io_args(p_lineage)

    p_extract = sub.add_parser("extract", help="Extract immutable package/module/function facts")
    p_extract.add_argument("--lineage-file", type=Path)
    p_extract.add_argument("package_id", nargs="?")
    p_extract.add_argument("--refresh-cache", action="store_true")
    add_common_network_args(p_extract)
    add_common_io_args(p_extract)

    p_recognize = sub.add_parser("recognize", help="Recognize object categories and initial risk")
    p_recognize.add_argument("--extract-file", type=Path)
    add_common_io_args(p_recognize)

    p_search = sub.add_parser("search", help="Search shared/owned objects and dynamic fields")
    p_search.add_argument("--lineage-file", type=Path)
    p_search.add_argument("--recognize-file", type=Path)
    p_search.add_argument("--object-page-size", type=int, default=50)
    p_search.add_argument("--max-objects-per-type", type=int, default=10000)
    p_search.add_argument("--dynamic-depth", type=int, default=3)
    add_common_network_args(p_search)
    add_common_io_args(p_search)

    p_interactions = sub.add_parser("interactions", help="Correlate transactions, old package calls, and cap paths")
    p_interactions.add_argument("--lineage-file", type=Path)
    p_interactions.add_argument("--recognize-file", type=Path)
    p_interactions.add_argument("--search-file", type=Path)
    p_interactions.add_argument("--tx-limit", type=int, default=1000)
    p_interactions.add_argument("--tx-page-size", type=int, default=50)
    add_common_network_args(p_interactions)
    add_common_io_args(p_interactions)

    p_scan = sub.add_parser("scan", help="Run full pipeline and emit report.json")
    p_scan.add_argument("package_id")
    p_scan.add_argument("--page-size", type=int, default=50)
    p_scan.add_argument("--object-page-size", type=int, default=50)
    p_scan.add_argument("--max-objects-per-type", type=int, default=10000)
    p_scan.add_argument("--dynamic-depth", type=int, default=3)
    p_scan.add_argument("--tx-limit", type=int, default=1000)
    p_scan.add_argument("--tx-page-size", type=int, default=50)
    p_scan.add_argument("--refresh-cache", action="store_true")
    add_common_network_args(p_scan)
    add_common_io_args(p_scan)

    return parser



def make_clients(args: argparse.Namespace) -> tuple[SuiGraphQL, SuiJsonRpc]:
    allow_fallback = not args.no_fallback and not getattr(args, "graphql_endpoint_explicit", False)
    graphql = SuiGraphQL(args.graphql_endpoint, timeout=args.timeout, retries=args.retries, debug=args.debug, allow_fallback=allow_fallback)
    rpc = SuiJsonRpc(args.rpc_endpoint, timeout=args.timeout, retries=args.retries, debug=args.debug)
    return graphql, rpc


def progress_printer(enabled: bool):
    if not enabled:
        return None
    return lambda message: print(message, file=sys.stderr)



def print_result(data: Dict[str, Any], fmt: str) -> None:
    if fmt == "pretty":
        print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False))
    else:
        print(json.dumps(data, ensure_ascii=False))



def _resolve_artifact(path: Optional[Path], fallback: Path) -> Path:
    return path or fallback



def _load_lineage(args: argparse.Namespace, artifacts: ArtifactPaths, graphql: SuiGraphQL, rpc: SuiJsonRpc) -> Dict[str, Any]:
    lineage_file = _resolve_artifact(getattr(args, "lineage_file", None), artifacts.lineage)
    if lineage_file.exists():
        return read_json(lineage_file)
    if getattr(args, "package_id", None):
        data = run_lineage(graphql, rpc, norm_id(args.package_id), page_size=getattr(args, "page_size", 50))
        write_json(artifacts.lineage, data)
        return data
    raise SystemExit("lineage input missing: provide --lineage-file or package_id")



def _load_extract(args: argparse.Namespace, artifacts: ArtifactPaths, rpc: SuiJsonRpc, graphql: Optional[SuiGraphQL] = None) -> Dict[str, Any]:
    extract_file = _resolve_artifact(getattr(args, "extract_file", None), artifacts.extract)
    if extract_file.exists():
        return read_json(extract_file)
    if graphql is None:
        raise SystemExit("extract input missing: provide --extract-file or generate extract.json first")
    lineage = _load_lineage(args, artifacts, graphql, rpc)
    data = run_extract(rpc, lineage, cache_dir=args.cache_dir, refresh_cache=getattr(args, "refresh_cache", False))
    write_json(artifacts.extract, data)
    return data



def _load_recognize(args: argparse.Namespace, artifacts: ArtifactPaths, rpc: Optional[SuiJsonRpc] = None, graphql: Optional[SuiGraphQL] = None) -> Dict[str, Any]:
    recognize_file = _resolve_artifact(getattr(args, "recognize_file", None), artifacts.recognize)
    if recognize_file.exists():
        return read_json(recognize_file)
    if rpc is None or graphql is None:
        raise SystemExit("recognize input missing: provide --recognize-file or generate recognize.json first")
    extract = _load_extract(args, artifacts, rpc, graphql)
    data = run_recognize(extract)
    write_json(artifacts.recognize, data)
    return data



def _load_search(args: argparse.Namespace, artifacts: ArtifactPaths, graphql: Optional[SuiGraphQL] = None, rpc: Optional[SuiJsonRpc] = None) -> Dict[str, Any]:
    search_file = _resolve_artifact(getattr(args, "search_file", None), artifacts.search)
    if search_file.exists():
        return read_json(search_file)
    if graphql is None or rpc is None:
        raise SystemExit("search input missing: provide --search-file or generate search.json first")
    lineage = _load_lineage(args, artifacts, graphql, rpc)
    recognize = _load_recognize(args, artifacts, rpc, graphql)
    data = run_search(
        graphql,
        rpc,
        lineage,
        recognize,
        object_page_size=getattr(args, "object_page_size", 50),
        max_objects_per_type=getattr(args, "max_objects_per_type", 10000),
        dynamic_depth=getattr(args, "dynamic_depth", 3),
    )
    write_json(artifacts.search, data)
    return data



def run_command(args: argparse.Namespace) -> Dict[str, Any]:
    artifacts = ArtifactPaths(args.output_dir)
    graphql = rpc = None
    if args.command in {"lineage", "extract", "search", "interactions", "scan"}:
        graphql, rpc = make_clients(args)

    if args.command == "lineage":
        data = run_lineage(graphql, rpc, norm_id(args.package_id), page_size=args.page_size)
        write_json(artifacts.lineage, data)
        return data

    if args.command == "extract":
        lineage = _load_lineage(args, artifacts, graphql, rpc)
        data = run_extract(rpc, lineage, cache_dir=args.cache_dir, refresh_cache=args.refresh_cache)
        write_json(artifacts.extract, data)
        return data

    if args.command == "recognize":
        extract = _load_extract(args, artifacts, None, None)
        data = run_recognize(extract)
        write_json(artifacts.recognize, data)
        return data

    if args.command == "search":
        lineage = _load_lineage(args, artifacts, graphql, rpc)
        recognize = _load_recognize(args, artifacts, rpc, graphql)
        data = run_search(
            graphql,
            rpc,
            lineage,
            recognize,
            object_page_size=args.object_page_size,
            max_objects_per_type=args.max_objects_per_type,
            dynamic_depth=args.dynamic_depth,
        )
        write_json(artifacts.search, data)
        return data

    if args.command == "interactions":
        lineage = _load_lineage(args, artifacts, graphql, rpc)
        recognize = _load_recognize(args, artifacts, rpc, graphql)
        search = _load_search(args, artifacts, graphql, rpc)
        data = run_interactions(
            graphql,
            lineage,
            recognize,
            search,
            tx_limit=args.tx_limit,
            tx_page_size=args.tx_page_size,
            checkpoint_path=artifacts.output_dir / "interactions.partial.json",
            progress_handler=progress_printer(args.progress or args.debug),
        )
        write_json(artifacts.interactions, data)
        return data

    if args.command == "scan":
        lineage = run_lineage(graphql, rpc, norm_id(args.package_id), page_size=args.page_size)
        write_json(artifacts.lineage, lineage)
        extract = run_extract(rpc, lineage, cache_dir=args.cache_dir, refresh_cache=args.refresh_cache)
        write_json(artifacts.extract, extract)
        recognize = run_recognize(extract)
        write_json(artifacts.recognize, recognize)
        search = run_search(
            graphql,
            rpc,
            lineage,
            recognize,
            object_page_size=args.object_page_size,
            max_objects_per_type=args.max_objects_per_type,
            dynamic_depth=args.dynamic_depth,
        )
        write_json(artifacts.search, search)
        interactions = run_interactions(
            graphql,
            lineage,
            recognize,
            search,
            tx_limit=args.tx_limit,
            tx_page_size=args.tx_page_size,
            checkpoint_path=artifacts.output_dir / "interactions.partial.json",
            progress_handler=progress_printer(args.progress or args.debug),
        )
        write_json(artifacts.interactions, interactions)
        report = build_report(lineage, recognize, search, interactions)
        write_json(artifacts.report, report)
        return report

    raise SystemExit("unknown command")



def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    argv = list(argv or sys.argv[1:])
    if not argv:
        parser.print_help(sys.stderr)
        return 2
    args = parser.parse_args(argv)
    args.graphql_endpoint_explicit = "--graphql-endpoint" in argv
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    data = run_command(args)
    if getattr(args, "print_result", False):
        print_result(data, args.format)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
