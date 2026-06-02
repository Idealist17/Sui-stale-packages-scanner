from __future__ import annotations

import hashlib
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .clients import GraphQLError, PackageVersion, SuiGraphQL, SuiJsonRpc
from .heuristics import (
    CAP_CATEGORIES,
    CORE_CATEGORIES,
    assess_gate_status,
    build_tvl_priority,
    categorize_struct,
    detect_candidate_object_args,
    extract_function_excerpt,
    flatten_fields,
    has_balance_like_fields,
    has_coin_like_fields,
    has_dynamic_field_anchor_hint,
    struct_has_uid,
    summarize_calls_by_object,
    traverse_dynamic_fields,
    type_to_str,
    walk_balance_snapshot,
    analyze_gate_signals,
)
from .utils import ensure_dir, norm_id, read_json, safe_int, write_json

EXTRACTOR_VERSION = "2026-05-10-v1"
SOURCE_MODE = "rpc-normalized+package-disassembly"


class ArtifactPaths:
    def __init__(self, output_dir: Path):
        self.output_dir = ensure_dir(output_dir)
        self.lineage = self.output_dir / "lineage.json"
        self.extract = self.output_dir / "extract.json"
        self.recognize = self.output_dir / "recognize.json"
        self.search = self.output_dir / "search.json"
        self.interactions = self.output_dir / "interactions.json"
        self.report = self.output_dir / "report.json"


class PackageCache:
    def __init__(self, cache_dir: Path):
        self.cache_dir = ensure_dir(cache_dir)

    def _key(self, chain_id: str, package_id: str, extractor_version: str = EXTRACTOR_VERSION, source_mode: str = SOURCE_MODE) -> Path:
        digest = hashlib.sha256(f"{chain_id}:{package_id}:{extractor_version}:{source_mode}".encode()).hexdigest()[:24]
        return self.cache_dir / chain_id / f"{package_id}_{digest}.json"

    def load(self, chain_id: str, package_id: str) -> Optional[Dict[str, Any]]:
        path = self._key(chain_id, package_id)
        if path.exists():
            return read_json(path)
        return None

    def save(self, chain_id: str, package_id: str, data: Dict[str, Any]) -> Path:
        path = self._key(chain_id, package_id)
        write_json(path, data)
        return path


def package_versions_to_json(versions: Sequence[PackageVersion]) -> List[Dict[str, Any]]:
    return [
        {
            "package_id": item.package_id,
            "version": item.version,
            "published_at": item.published_at,
            "publish_digest": item.publish_digest,
            "checkpoint": item.checkpoint,
            "type_origins": item.type_origins or [],
        }
        for item in versions
    ]


def runtime_metadata(graphql: Optional[SuiGraphQL] = None, rpc: Optional[SuiJsonRpc] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if graphql is not None:
        info = graphql.runtime_info()
        data["graphql"] = info
        data["graphql_endpoint"] = info["active_endpoint"]
        data["graphql_requested_endpoint"] = info["requested_endpoint"]
    if rpc is not None:
        data["rpc"] = {"active_endpoint": rpc.endpoint}
        data["rpc_endpoint"] = rpc.endpoint
    return data


def normalize_rpc_owner(owner: Any) -> Dict[str, Any]:
    if owner is None:
        return {
            "owner_kind": "Unknown",
            "owner_address": None,
            "owner_object_id": None,
            "initial_shared_version": None,
        }
    if isinstance(owner, str):
        return {
            "owner_kind": owner,
            "owner_address": None,
            "owner_object_id": None,
            "initial_shared_version": None,
        }
    if isinstance(owner, dict):
        if "Shared" in owner:
            shared = owner.get("Shared") or {}
            return {
                "owner_kind": "Shared",
                "owner_address": None,
                "owner_object_id": None,
                "initial_shared_version": safe_int(shared.get("initial_shared_version") or shared.get("initialSharedVersion")),
            }
        if "AddressOwner" in owner:
            return {
                "owner_kind": "AddressOwner",
                "owner_address": norm_id(owner.get("AddressOwner")),
                "owner_object_id": None,
                "initial_shared_version": None,
            }
        if "ObjectOwner" in owner:
            object_owner = norm_id(owner.get("ObjectOwner"))
            return {
                "owner_kind": "ObjectOwner",
                "owner_address": object_owner,
                "owner_object_id": object_owner,
                "initial_shared_version": None,
            }
        if "ConsensusV2" in owner:
            return {
                "owner_kind": "ConsensusV2",
                "owner_address": None,
                "owner_object_id": None,
                "initial_shared_version": None,
            }
    return {
        "owner_kind": "Unknown",
        "owner_address": None,
        "owner_object_id": None,
        "initial_shared_version": None,
    }


def write_interactions_partial(
    checkpoint_path: Optional[Path],
    graphql: Optional[SuiGraphQL],
    progress_state: Dict[str, Any],
    warnings: Sequence[str],
    recent_transactions: Optional[Sequence[Dict[str, Any]]] = None,
    calls_by_package_partial: Optional[Dict[str, Any]] = None,
) -> None:
    if checkpoint_path is None:
        return
    payload = {
        "partial": True,
        "graphql": graphql.runtime_info() if graphql is not None else {},
        "progress": progress_state,
        "warnings": list(warnings),
        "recent_transactions": list(recent_transactions or []),
        "calls_by_package_id_partial": calls_by_package_partial or {},
    }
    write_json(checkpoint_path, payload)


def run_lineage(graphql: SuiGraphQL, rpc: SuiJsonRpc, package_id: str, page_size: int = 50) -> Dict[str, Any]:
    package_id = norm_id(package_id)
    original_id, root_pkg = graphql.resolve_original_package_id(package_id)
    versions = graphql.fetch_package_versions(original_id, page_size=page_size)
    if not versions:
        raise GraphQLError(f"No package versions found for original package id {original_id}")
    latest = max(versions, key=lambda item: item.version)
    return {
        "input": {"queried_package_id": package_id},
        "chain_id": rpc.get_chain_identifier(),
        **runtime_metadata(graphql, rpc),
        "original_package_id": original_id,
        "latest_package_id": latest.package_id,
        "latest_version": latest.version,
        "package_versions": package_versions_to_json(versions),
        "package_ids": [item.package_id for item in versions],
        "summary": {"package_version_count": len(versions)},
    }



def _build_struct_facts(
    package_id: str,
    version: int,
    modules: Dict[str, Any],
    disassembly_map: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]], Set[str]]:
    package_id = norm_id(package_id)
    struct_facts: List[Dict[str, Any]] = []
    functions_by_struct: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    known_key_types: Set[str] = set()
    for module_name, module_info in sorted(modules.items()):
        module_disassembly = disassembly_map.get(module_name, "")
        for struct_name, struct_info in sorted((module_info.get("structs") or {}).items()):
            fields = flatten_fields(struct_info.get("fields") or [])
            abilities = (struct_info.get("abilities") or {}).get("abilities") or []
            type_tag = f"{package_id}::{module_name}::{struct_name}"
            struct_fact = {
                "package_id": package_id,
                "version": version,
                "module": module_name,
                "struct": struct_name,
                "type_tag": type_tag,
                "abilities": abilities,
                "fields": fields,
                "is_key": "Key" in abilities or "KEY" in abilities,
                "has_uid": struct_has_uid(fields),
                "has_balance_like_fields": has_balance_like_fields(fields),
                "has_coin_like_fields": has_coin_like_fields(fields),
                "has_dynamic_field_anchor_hint": has_dynamic_field_anchor_hint(module_name, struct_name, fields, module_disassembly),
            }
            struct_facts.append(struct_fact)
            if struct_fact["is_key"]:
                known_key_types.add(type_tag)
    return struct_facts, functions_by_struct, known_key_types



def _build_function_facts(
    package_id: str,
    version: int,
    modules: Dict[str, Any],
    disassembly_map: Dict[str, str],
    known_key_types: Set[str],
) -> List[Dict[str, Any]]:
    package_id = norm_id(package_id)
    function_facts: List[Dict[str, Any]] = []
    for module_name, module_info in sorted(modules.items()):
        module_disassembly = disassembly_map.get(module_name, "")
        for function_name, function_info in sorted((module_info.get("exposedFunctions") or {}).items()):
            parameters = function_info.get("parameters") or []
            returns = function_info.get("return") or []
            candidate_args = detect_candidate_object_args(parameters, known_key_types)
            writes_candidate_object = any(arg.get("is_mut") for arg in candidate_args)
            excerpt = extract_function_excerpt(module_disassembly, function_name)
            signals = analyze_gate_signals(excerpt, package_id)
            fact = {
                "package_id": package_id,
                "version": version,
                "module": module_name,
                "function": function_name,
                "visibility": function_info.get("visibility"),
                "is_entry": bool(function_info.get("isEntry")),
                "parameters": [type_to_str(item) for item in parameters],
                "returns": [type_to_str(item) for item in returns],
                "candidate_object_args": candidate_args,
                "writes_candidate_object_signals": writes_candidate_object,
                "disassembly_excerpt": excerpt,
                **signals,
            }
            fact["gate_status"] = assess_gate_status(fact)
            function_facts.append(fact)
    return function_facts



def _package_disassembly_map(package_object: Dict[str, Any]) -> Dict[str, str]:
    data = ((package_object or {}).get("data") or {})
    content = data.get("content") or package_object.get("content") or {}
    disassembled = content.get("disassembled") or {}
    if isinstance(disassembled, dict):
        return {str(name): text for name, text in disassembled.items()}
    return {}



def extract_package_facts(
    rpc: SuiJsonRpc,
    chain_id: str,
    package_version: Dict[str, Any],
    cache: PackageCache,
    refresh_cache: bool = False,
) -> Dict[str, Any]:
    package_id = norm_id(package_version["package_id"])
    if not refresh_cache:
        cached = cache.load(chain_id, package_id)
        if cached:
            cached["cache_hit"] = True
            return cached
    modules = rpc.get_normalized_modules(package_id)
    package_object = rpc.get_object(package_id)
    disassembly_map = _package_disassembly_map(package_object)
    struct_facts, _functions_by_struct, known_key_types = _build_struct_facts(package_id, package_version["version"], modules, disassembly_map)
    function_facts = _build_function_facts(package_id, package_version["version"], modules, disassembly_map, known_key_types)
    result = {
        "chain_id": chain_id,
        "extractor_version": EXTRACTOR_VERSION,
        "source_mode": SOURCE_MODE,
        "package_id": package_id,
        "version": package_version["version"],
        "module_names": sorted(modules.keys()),
        "normalized_modules": modules,
        "struct_facts": struct_facts,
        "function_facts": function_facts,
        "cache_hit": False,
    }
    cache.save(chain_id, package_id, result)
    return result



def run_extract(
    rpc: SuiJsonRpc,
    lineage: Dict[str, Any],
    cache_dir: Path,
    refresh_cache: bool = False,
) -> Dict[str, Any]:
    cache = PackageCache(cache_dir)
    packages = []
    struct_facts: List[Dict[str, Any]] = []
    function_facts: List[Dict[str, Any]] = []
    cache_hits = 0
    for pv in lineage.get("package_versions") or []:
        package_result = extract_package_facts(rpc, lineage["chain_id"], pv, cache, refresh_cache=refresh_cache)
        packages.append({k: v for k, v in package_result.items() if k != "normalized_modules"})
        struct_facts.extend(package_result.get("struct_facts") or [])
        function_facts.extend(package_result.get("function_facts") or [])
        if package_result.get("cache_hit"):
            cache_hits += 1
    return {
        "chain_id": lineage["chain_id"],
        "graphql": lineage.get("graphql") or {},
        "graphql_endpoint": lineage.get("graphql_endpoint"),
        "graphql_requested_endpoint": lineage.get("graphql_requested_endpoint"),
        "rpc": lineage.get("rpc") or {"active_endpoint": rpc.endpoint},
        "rpc_endpoint": rpc.endpoint,
        "original_package_id": lineage["original_package_id"],
        "latest_package_id": lineage["latest_package_id"],
        "latest_version": lineage["latest_version"],
        "extractor_version": EXTRACTOR_VERSION,
        "source_mode": SOURCE_MODE,
        "packages": packages,
        "struct_facts": struct_facts,
        "function_facts": function_facts,
        "summary": {
            "package_count": len(packages),
            "struct_count": len(struct_facts),
            "function_count": len(function_facts),
            "cache_hits": cache_hits,
        },
    }



def run_recognize(extract: Dict[str, Any]) -> Dict[str, Any]:
    functions_by_package_module = defaultdict(list)
    for function_fact in extract.get("function_facts") or []:
        functions_by_package_module[(function_fact["package_id"], function_fact["module"])].append(function_fact)
    recognized_by_type: Dict[str, Dict[str, Any]] = {}
    for struct_fact in extract.get("struct_facts") or []:
        module_facts = functions_by_package_module[(struct_fact["package_id"], struct_fact["module"])]
        candidate_functions = []
        for function_fact in module_facts:
            candidate_types = {arg.get("type") for arg in function_fact.get("candidate_object_args") or []}
            if struct_fact["type_tag"] in candidate_types:
                candidate_functions.append(function_fact)
        verdict = categorize_struct(struct_fact, candidate_functions)
        entry = {**struct_fact, **verdict, "candidate_functions": [
            {
                "module": fact.get("module"),
                "function": fact.get("function"),
                "gate_status": fact.get("gate_status"),
                "writes_candidate_object_signals": fact.get("writes_candidate_object_signals"),
            }
            for fact in candidate_functions
        ]}
        current = recognized_by_type.get(struct_fact["type_tag"])
        if current is None or (entry.get("version", 0), entry.get("score", 0)) > (current.get("version", 0), current.get("score", 0)):
            recognized_by_type[struct_fact["type_tag"]] = entry
    recognized = list(recognized_by_type.values())
    recognized.sort(key=lambda item: (item["priority"], item["score"], item["type_tag"]), reverse=True)
    return {
        "chain_id": extract["chain_id"],
        "graphql": extract.get("graphql") or {},
        "graphql_endpoint": extract.get("graphql_endpoint"),
        "graphql_requested_endpoint": extract.get("graphql_requested_endpoint"),
        "rpc": extract.get("rpc") or {},
        "rpc_endpoint": extract.get("rpc_endpoint"),
        "original_package_id": extract["original_package_id"],
        "latest_package_id": extract["latest_package_id"],
        "latest_version": extract["latest_version"],
        "recognized_types": recognized,
        "summary": {
            "recognized_count": len(recognized),
            "high_priority_count": sum(1 for item in recognized if item.get("priority") in {"critical", "high"}),
            "shared_search_count": sum(1 for item in recognized if item.get("search_shared")),
            "owned_search_count": sum(1 for item in recognized if item.get("search_owned")),
        },
    }



def _collect_object_state(rpc: SuiJsonRpc, object_id: str) -> Dict[str, Any]:
    result = rpc.get_object(object_id)
    data = result.get("data") or result
    owner_info = normalize_rpc_owner(data.get("owner"))
    content = data.get("content") or {}
    payload: Dict[str, Any] = dict(owner_info)
    if content.get("dataType") == "moveObject":
        fields = content.get("fields") or {}
        payload["content"] = {"type": content.get("type"), "fields": fields}
        return payload
    payload["content"] = content or {}
    return payload


def _safe_collect_object_state(rpc: SuiJsonRpc, object_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if not object_id:
        return None
    try:
        return _collect_object_state(rpc, object_id)
    except Exception:
        return None


def _safe_collect_dynamic_fields(rpc: SuiJsonRpc, parent_object_id: Optional[str], limit: int = 16) -> List[Dict[str, Any]]:
    if not parent_object_id:
        return []
    cursor = None
    remaining = max(limit, 0)
    out: List[Dict[str, Any]] = []
    try:
        while remaining != 0:
            page_size = 50 if remaining > 50 or remaining == -1 else remaining
            page = rpc.get_dynamic_fields(parent_object_id, cursor=cursor, limit=page_size)
            data = page.get("data") or []
            out.extend(data)
            if remaining > 0:
                remaining -= len(data)
                if remaining <= 0:
                    break
            if not page.get("hasNextPage"):
                break
            cursor = page.get("nextCursor")
    except Exception:
        return out
    return out


def _extract_type_arguments(type_tag: str) -> List[str]:
    if "<" not in type_tag or ">" not in type_tag:
        return []
    inner = type_tag[type_tag.find("<") + 1 : type_tag.rfind(">")]
    args: List[str] = []
    current: List[str] = []
    depth = 0
    for ch in inner:
        if ch == "<":
            depth += 1
            current.append(ch)
        elif ch == ">":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        args.append("".join(current).strip())
    return args


def _merge_adapter_balance_snapshot(balance_snapshot: Dict[str, Any], adapter_summary: Dict[str, Any]) -> Dict[str, Any]:
    merged = {
        "coin_count": balance_snapshot.get("coin_count", 0),
        "coins": list(balance_snapshot.get("coins") or []),
        "balance_count": balance_snapshot.get("balance_count", 0),
        "balances": list(balance_snapshot.get("balances") or []),
        "totals_by_asset": dict(balance_snapshot.get("totals_by_asset") or {}),
        "balance_snapshot_score": balance_snapshot.get("balance_snapshot_score", 0),
    }
    proxy_balances = adapter_summary.get("proxy_balances") or []
    for item in proxy_balances:
        asset_type = item.get("asset_type") or item.get("balance_type") or item.get("coin_type")
        amount = safe_int(item.get("amount"))
        if not asset_type or amount is None:
            continue
        merged["balances"].append(
            {
                "balance_type": asset_type,
                "amount": str(amount),
                "source_path": item.get("source_path") or "$.adapter",
                "source_kind": item.get("source_kind") or "adapter_proxy",
            }
        )
        merged["balance_count"] += 1
        merged["totals_by_asset"][asset_type] = str(int(merged["totals_by_asset"].get(asset_type, "0")) + amount)
    merged["proxy_balance_count"] = len(proxy_balances)
    merged["proxy_balance_score"] = int(adapter_summary.get("proxy_score") or 0)
    merged["effective_balance_snapshot_score"] = min(
        100,
        int(merged["balance_snapshot_score"]) + int(merged["proxy_balance_score"]),
    )
    return merged


def _score_by_digits(value: int, bands: Sequence[Tuple[int, int]]) -> int:
    if value <= 0:
        return 0
    digits = len(str(abs(int(value))))
    for threshold, score in bands:
        if digits <= threshold:
            return score
    return bands[-1][1] if bands else 0


def _weighted_score(values: Sequence[int], weights: Sequence[float], cap: int) -> int:
    if not values or cap <= 0:
        return 0
    ordered = sorted((int(value) for value in values if value > 0), reverse=True)
    total = 0.0
    for idx, value in enumerate(ordered):
        weight = weights[idx] if idx < len(weights) else weights[-1]
        total += value * weight
    return min(cap, int(round(total)))


def _analyze_tvl_adapter(
    rpc: SuiJsonRpc,
    object_id: str,
    content: Dict[str, Any],
    recognized: Dict[str, Any],
) -> Dict[str, Any]:
    fields = content.get("fields") or {}
    type_tag = content.get("type") or recognized.get("type_tag") or ""
    category = recognized.get("category")
    signals: List[str] = []
    proxy_balances: List[Dict[str, Any]] = []
    bonus = 0
    proxy_score = 0
    score_cap = 88
    downstream_mappings: List[Dict[str, Any]] = []

    def add_signal(signal: str, score: int) -> None:
        nonlocal bonus
        signals.append(signal)
        bonus += score

    manager_pool_scores: List[int] = []
    manager_pool_complexity = 0
    vault_position_scores: List[int] = []
    vault_supply_scores: List[int] = []
    vault_bag_scores: List[int] = []
    pool_reserve_scores: List[int] = []
    pool_liquidity_scores: List[int] = []

    if category in CAP_CATEGORIES:
        score_cap = 72
    elif category in {"config", "registry"}:
        score_cap = 80
    elif category in {"pool", "vault", "reserve", "position"}:
        score_cap = 90

    if "vault_to_pool_maps" in fields:
        score_cap = min(score_cap, 82)
        table = (fields.get("vault_to_pool_maps") or {}).get("fields") or {}
        map_id = norm_id(((table.get("id") or {}).get("id")))
        map_size = safe_int(table.get("size")) or 0
        if map_id and map_size > 0:
            add_signal(f"manager:vault_to_pool_maps:{map_size}", min(12, 5 + map_size))
            for entry in _safe_collect_dynamic_fields(rpc, map_id, limit=min(map_size, 8)):
                field_object_id = norm_id(entry.get("objectId"))
                field_state = _safe_collect_object_state(rpc, field_object_id)
                field_values = (((field_state or {}).get("content") or {}).get("fields")) or {}
                vault_id = norm_id(field_values.get("name") or ((entry.get("name") or {}).get("value")))
                pool_id = norm_id(field_values.get("value"))
                if vault_id and pool_id:
                    downstream_mappings.append({"vault_id": vault_id, "pool_id": pool_id})
                    pool_state = _safe_collect_object_state(rpc, pool_id)
                    pool_fields = (((pool_state or {}).get("content") or {}).get("fields")) or {}
                    pool_type = ((pool_state or {}).get("content") or {}).get("type") or ""
                    pool_liquidity = safe_int(pool_fields.get("liquidity")) or 0
                    if pool_liquidity > 0:
                        add_signal("manager:downstream_pool_liquidity", 2)
                    positions_size = safe_int(((((pool_fields.get("position_manager") or {}).get("fields") or {}).get("positions") or {}).get("fields") or {}).get("size")) or 0
                    ticks_size = safe_int(((((pool_fields.get("tick_manager") or {}).get("fields") or {}).get("ticks") or {}).get("fields") or {}).get("size")) or 0
                    rewarders = ((((pool_fields.get("rewarder_manager") or {}).get("fields") or {}).get("rewarders")) or [])
                    if positions_size > 0:
                        add_signal(f"manager:downstream_pool_positions:{positions_size}", 1)
                    if ticks_size > 0:
                        add_signal(f"manager:downstream_pool_ticks:{ticks_size}", 1)
                    if rewarders:
                        add_signal(f"manager:downstream_pool_rewarders:{len(rewarders)}", 1)
                    reserve_total = (safe_int(pool_fields.get("coin_a")) or 0) + (safe_int(pool_fields.get("coin_b")) or 0)
                    liquidity_score = _score_by_digits(
                        pool_liquidity,
                        [(9, 4), (12, 7), (15, 10), (18, 13), (21, 16), (40, 18)],
                    )
                    reserve_score = _score_by_digits(
                        reserve_total,
                        [(9, 3), (12, 5), (15, 8), (18, 10), (21, 12), (40, 14)],
                    )
                    manager_pool_scores.append(max(liquidity_score, reserve_score))
                    if positions_size > 0:
                        manager_pool_complexity += min(4, 1 + max(0, len(str(positions_size)) - 4))
                    if ticks_size > 0:
                        manager_pool_complexity += min(2, 1 + max(0, len(str(ticks_size)) - 2) // 2)
                    if rewarders:
                        manager_pool_complexity += min(2, len(rewarders))
                    type_args = _extract_type_arguments(pool_type)
                    if len(type_args) >= 2:
                        coin_a = safe_int(pool_fields.get("coin_a")) or 0
                        coin_b = safe_int(pool_fields.get("coin_b")) or 0
                        if coin_a > 0:
                            proxy_balances.append({"asset_type": type_args[0], "amount": str(coin_a), "source_kind": "manager_downstream_pool", "source_path": f"vault_to_pool_maps[{vault_id}].coin_a"})
                        if coin_b > 0:
                            proxy_balances.append({"asset_type": type_args[1], "amount": str(coin_b), "source_kind": "manager_downstream_pool", "source_path": f"vault_to_pool_maps[{vault_id}].coin_b"})
        price_oracles = (fields.get("price_oracles") or {}).get("fields") or {}
        oracle_size = safe_int(price_oracles.get("size")) or 0
        if oracle_size > 0:
            add_signal(f"manager:price_oracles:{oracle_size}", min(5, 2 + oracle_size // 2))
        acl = (((fields.get("acl") or {}).get("fields") or {}).get("permissions") or {}).get("fields") or {}
        acl_size = safe_int(acl.get("size")) or 0
        if acl_size > 0:
            add_signal(f"manager:acl_permissions:{acl_size}", min(5, 2 + acl_size // 2))

    positions = fields.get("positions") if isinstance(fields.get("positions"), list) else []
    if positions:
        score_cap = max(score_cap, 90)
        add_signal(f"vault:positions:{len(positions)}", min(10, 4 + len(positions) * 2))
        for idx, position in enumerate(positions):
            pos_fields = (position.get("fields") or {}) if isinstance(position, dict) else {}
            clmm = pos_fields.get("clmm_postion") or pos_fields.get("clmm_position") or {}
            clmm_fields = (clmm.get("fields") or {}) if isinstance(clmm, dict) else {}
            liquidity = safe_int(clmm_fields.get("liquidity")) or 0
            if liquidity > 0:
                add_signal("vault:embedded_clmm_liquidity", 2)
                vault_position_scores.append(
                    _score_by_digits(
                        liquidity,
                        [(9, 8), (12, 14), (15, 20), (18, 26), (21, 32), (40, 36)],
                    )
                )
                coin_a = clmm_fields.get("coin_type_a")
                coin_b = clmm_fields.get("coin_type_b")
                if coin_a:
                    proxy_balances.append({"asset_type": str(coin_a), "amount": str(liquidity), "source_kind": "embedded_clmm_position", "source_path": f"positions[{idx}].clmm_position.coin_type_a"})
                if coin_b:
                    proxy_balances.append({"asset_type": str(coin_b), "amount": str(liquidity), "source_kind": "embedded_clmm_position", "source_path": f"positions[{idx}].clmm_position.coin_type_b"})
            if clmm_fields.get("pool"):
                add_signal("vault:embedded_pool_reference", 3)
            if clmm_fields.get("tick_lower_index") is not None and clmm_fields.get("tick_upper_index") is not None:
                add_signal("vault:tick_range_present", 3)

    lp_treasury = (fields.get("lp_token_treasury") or {}).get("fields") or {}
    total_supply_fields = (((lp_treasury.get("total_supply") or {}).get("fields")) or {})
    lp_supply = safe_int(total_supply_fields.get("value")) or 0
    lp_supply_type = (lp_treasury.get("total_supply") or {}).get("type")
    if lp_supply > 0:
        add_signal("vault:lp_total_supply", 2)
        vault_supply_scores.append(
            _score_by_digits(
                lp_supply,
                [(9, 2), (12, 4), (15, 6), (18, 8), (21, 10), (40, 12)],
            )
        )
        proxy_balances.append({"asset_type": lp_supply_type or "lp_total_supply", "amount": str(lp_supply), "source_kind": "lp_total_supply", "source_path": "lp_token_treasury.total_supply"})

    for bag_field_name in ("harvest_assets", "protocol_fees"):
        bag_fields = (fields.get(bag_field_name) or {}).get("fields") or {}
        bag_id = norm_id(((bag_fields.get("id") or {}).get("id")))
        bag_size = safe_int(bag_fields.get("size")) or 0
        if bag_id and bag_size > 0:
            add_signal(f"vault:{bag_field_name}:{bag_size}", min(8, 3 + bag_size))
            for entry in _safe_collect_dynamic_fields(rpc, bag_id, limit=min(bag_size, 12)):
                field_object_id = norm_id(entry.get("objectId"))
                field_state = _safe_collect_object_state(rpc, field_object_id)
                field_values = (((field_state or {}).get("content") or {}).get("fields")) or {}
                amount = safe_int(field_values.get("value"))
                asset_type = entry.get("objectType") or field_values.get("name")
                if amount and amount > 0 and asset_type:
                    vault_bag_scores.append(
                        _score_by_digits(
                            amount,
                            [(6, 1), (9, 2), (12, 3), (15, 4), (18, 5), (40, 6)],
                        )
                    )
                    proxy_balances.append(
                        {
                            "asset_type": str(asset_type),
                            "amount": str(amount),
                            "source_kind": f"{bag_field_name}_bag",
                            "source_path": f"{bag_field_name}[{field_values.get('name')}]",
                        }
                    )

    if "::pool::Pool<" in type_tag:
        score_cap = max(score_cap, 94)
        type_args = _extract_type_arguments(type_tag)
        liquidity = safe_int(fields.get("liquidity")) or 0
        coin_a = safe_int(fields.get("coin_a")) or 0
        coin_b = safe_int(fields.get("coin_b")) or 0
        if liquidity > 0:
            add_signal("pool:liquidity", 2)
            pool_liquidity_scores.append(
                _score_by_digits(
                    liquidity,
                    [(9, 4), (12, 8), (15, 12), (18, 16), (21, 20), (40, 24)],
                )
            )
        if len(type_args) >= 2:
            if coin_a > 0:
                pool_reserve_scores.append(
                    _score_by_digits(
                        coin_a,
                        [(9, 3), (12, 5), (15, 8), (18, 11), (21, 14), (40, 16)],
                    )
                )
                proxy_balances.append({"asset_type": type_args[0], "amount": str(coin_a), "source_kind": "pool_reserve", "source_path": "coin_a"})
            if coin_b > 0:
                pool_reserve_scores.append(
                    _score_by_digits(
                        coin_b,
                        [(9, 3), (12, 5), (15, 8), (18, 11), (21, 14), (40, 16)],
                    )
                )
                proxy_balances.append({"asset_type": type_args[1], "amount": str(coin_b), "source_kind": "pool_reserve", "source_path": "coin_b"})
        position_manager_fields = (((fields.get("position_manager") or {}).get("fields") or {}).get("positions") or {}).get("fields") or {}
        positions_size = safe_int(position_manager_fields.get("size")) or 0
        if positions_size > 0:
            add_signal(f"pool:position_manager_size:{positions_size}", min(8, 2 + max(0, len(str(positions_size)) - 3)))
        tick_manager_fields = (((fields.get("tick_manager") or {}).get("fields") or {}).get("ticks") or {}).get("fields") or {}
        ticks_size = safe_int(tick_manager_fields.get("size")) or 0
        if ticks_size > 0:
            add_signal(f"pool:tick_manager_size:{ticks_size}", min(5, 2 + max(0, len(str(ticks_size)) - 2)))
        rewarders = ((((fields.get("rewarder_manager") or {}).get("fields") or {}).get("rewarders")) or [])
        if rewarders:
            add_signal(f"pool:rewarders:{len(rewarders)}", min(4, 2 + len(rewarders)))

    if downstream_mappings:
        proxy_score += _weighted_score(manager_pool_scores, [1.0, 0.75, 0.55, 0.4], cap=36)
        proxy_score += min(8, manager_pool_complexity)
        if len(downstream_mappings) >= 3:
            bonus += 4
    if positions:
        proxy_score += _weighted_score(vault_position_scores, [1.0, 0.7, 0.5], cap=42)
        proxy_score += min(12, sum(vault_supply_scores))
        proxy_score += min(10, sum(vault_bag_scores))
    if "::pool::Pool<" in type_tag:
        proxy_score += min(28, sum(pool_reserve_scores))
        proxy_score += min(18, sum(pool_liquidity_scores))

    return {
        "bonus_score": min(28, bonus),
        "proxy_score": min(max(score_cap - 10, 0), proxy_score),
        "score_cap": score_cap,
        "signals": signals,
        "proxy_balances": proxy_balances,
        "downstream_mappings": downstream_mappings,
    }



def run_search(
    graphql: SuiGraphQL,
    rpc: SuiJsonRpc,
    lineage: Dict[str, Any],
    recognize: Dict[str, Any],
    object_page_size: int = 50,
    max_objects_per_type: int = 10000,
    dynamic_depth: int = 3,
) -> Dict[str, Any]:
    results = []
    shared_objects_all: List[Dict[str, Any]] = []
    owned_objects_all: List[Dict[str, Any]] = []
    high_priority_hits: List[Dict[str, Any]] = []
    warnings: List[str] = []
    latest_pkg_by_version = {pv["package_id"]: pv["version"] for pv in lineage.get("package_versions") or []}

    for recognized in recognize.get("recognized_types") or []:
        if not (recognized.get("search_shared") or recognized.get("search_owned")):
            continue
        objects, truncated = graphql.fetch_objects_by_type(
            recognized["type_tag"], page_size=object_page_size, max_objects=max_objects_per_type
        )
        if truncated:
            warnings.append(f"Object scan truncated for type {recognized['type_tag']} at max_objects_per_type={max_objects_per_type}")
        shared_objects = []
        owned_objects = []
        dynamic_children = []
        dynamic_summaries = []
        object_balance_snapshots = []
        object_tvl_priorities = []
        object_tvl_adapters = []
        valuations = []

        for obj in objects:
            obj["defining_package_id"] = norm_id(recognized["package_id"])
            obj["defining_version"] = latest_pkg_by_version.get(recognized["package_id"])
            object_state = _collect_object_state(rpc, obj["object_id"])
            obj["owner_kind"] = object_state.get("owner_kind") or obj.get("owner_kind")
            obj["owner_address"] = object_state.get("owner_address")
            obj["owner_object_id"] = object_state.get("owner_object_id")
            if object_state.get("initial_shared_version") is not None:
                obj["initial_shared_version"] = object_state.get("initial_shared_version")
            content = object_state.get("content") or {}
            if obj["owner_kind"] == "Shared":
                shared_objects.append(obj)
                shared_objects_all.append({**obj, "category": recognized["category"], "priority": recognized["priority"], "type_tag": recognized["type_tag"], "version_gate_status": recognized["version_gate_status"], "vulnerability_risk": recognized["vulnerability_risk"]})
            elif obj["owner_kind"] not in {"Immutable", "Unknown"}:
                owned_objects.append(obj)
                owned_objects_all.append({**obj, "category": recognized["category"], "priority": recognized["priority"], "type_tag": recognized["type_tag"], "version_gate_status": recognized["version_gate_status"], "vulnerability_risk": recognized["vulnerability_risk"]})

            dynamic_summary = None
            children = []
            if (
                recognized.get("has_uid")
                and recognized.get("priority") in {"critical", "high"}
                and recognized.get("category") in CORE_CATEGORIES
            ):
                dynamic_summary, children = traverse_dynamic_fields(
                    rpc, obj["object_id"], recognized["category"], max_depth=dynamic_depth
                )
                dynamic_summaries.append({"object_id": obj["object_id"], **dynamic_summary})
                dynamic_children.extend(children)
            combined_content = {"root": content, "dynamic_fields": children}
            balance_snapshot = walk_balance_snapshot(combined_content)
            tvl_adapter = _analyze_tvl_adapter(rpc, obj["object_id"], content, recognized)
            balance_snapshot = _merge_adapter_balance_snapshot(balance_snapshot, tvl_adapter)
            tvl_priority = build_tvl_priority(balance_snapshot, dynamic_summary, tvl_adapter)
            object_balance_snapshots.append({"object_id": obj["object_id"], **balance_snapshot})
            object_tvl_priorities.append({"object_id": obj["object_id"], **tvl_priority})
            object_tvl_adapters.append({"object_id": obj["object_id"], **tvl_adapter})

            valuation_assets = []
            for asset_type in balance_snapshot.get("totals_by_asset", {}):
                metadata = None
                if "<" in asset_type and ">" in asset_type:
                    inner = asset_type[asset_type.find("<") + 1 : asset_type.rfind(">")]
                    metadata = rpc.get_coin_metadata(inner)
                valuation_assets.append({"asset_type": asset_type, "metadata": metadata})
            valuations.append(
                {
                    "object_id": obj["object_id"],
                    "estimated_usd_value": None,
                    "price_source": None,
                    "assets": valuation_assets,
                }
            )
            if recognized["priority"] in {"critical", "high"} or recognized["vulnerability_risk"] in {"CRITICAL", "HIGH"}:
                high_priority_hits.append(
                    {
                        "object_id": obj["object_id"],
                        "type_tag": recognized["type_tag"],
                        "category": recognized["category"],
                        "priority": recognized["priority"],
                        "vulnerability_risk": recognized["vulnerability_risk"],
                        "version_gate_status": recognized["version_gate_status"],
                        "owner_kind": obj["owner_kind"],
                        "owner_address": obj.get("owner_address"),
                        "defining_version": obj.get("defining_version"),
                        "tvl_priority": object_tvl_priorities[-1],
                        "tvl_adapter": object_tvl_adapters[-1],
                    }
                )

        results.append(
            {
                "type_tag": recognized["type_tag"],
                "package_id": recognized["package_id"],
                "category": recognized["category"],
                "priority": recognized["priority"],
                "version_gate_status": recognized["version_gate_status"],
                "vulnerability_risk": recognized["vulnerability_risk"],
                "shared_objects": shared_objects,
                "owned_objects": owned_objects,
                "dynamic_field_summary": dynamic_summaries,
                "dynamic_field_children": dynamic_children,
                "asset_container_hints_from_dynamic_fields": sorted({hint for item in dynamic_summaries for hint in item.get("asset_container_hints_from_dynamic_fields") or []}),
                "balance_snapshot": object_balance_snapshots,
                "tvl_priority": object_tvl_priorities,
                "tvl_adapter": object_tvl_adapters,
                "valuation": valuations,
            }
        )

    return {
        "chain_id": lineage["chain_id"],
        "graphql": lineage.get("graphql") or runtime_metadata(graphql).get("graphql", {}),
        "graphql_endpoint": graphql.endpoint,
        "graphql_requested_endpoint": graphql.requested_endpoint,
        "rpc": {"active_endpoint": rpc.endpoint},
        "rpc_endpoint": rpc.endpoint,
        "original_package_id": lineage["original_package_id"],
        "latest_package_id": lineage["latest_package_id"],
        "latest_version": lineage["latest_version"],
        "results": results,
        "shared_objects": shared_objects_all,
        "owned_objects": owned_objects_all,
        "high_priority_hits": sorted(
            high_priority_hits,
            key=lambda item: (
                3 if item.get("vulnerability_risk") == "CRITICAL" else 2 if item.get("vulnerability_risk") == "HIGH" else 1,
                ((item.get("tvl_priority") or {}).get("score") or 0),
            ),
            reverse=True,
        ),
        "warnings": warnings,
        "summary": {
            "recognized_type_count": len(results),
            "shared_object_count": len(shared_objects_all),
            "owned_object_count": len(owned_objects_all),
        },
    }



def _collect_transactions(
    graphql: SuiGraphQL,
    object_ids: Sequence[str],
    package_ids: Set[str],
    tx_limit: int,
    page_size: int,
    checkpoint_path: Optional[Path] = None,
    progress_handler: Optional[Callable[[str], None]] = None,
) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, Any]]:
    warnings: List[str] = []
    progress_state: Dict[str, Any] = {
        "phase": "bootstrap",
        "current_step": "initializing",
        "status": "running",
        "objects_total": len(object_ids),
        "objects_completed": 0,
        "current_object_id": None,
        "current_filter_field": None,
        "current_page_index": 0,
        "digests_collected": 0,
        "updated_at_epoch": time.time(),
        "completed": False,
        "last_error": None,
    }
    by_digest: Dict[str, Dict[str, Any]] = {}

    def emit_progress(message: str) -> None:
        if progress_handler:
            progress_handler(message)

    def snapshot_transactions() -> List[Dict[str, Any]]:
        txs = []
        for tx in by_digest.values():
            copied = dict(tx)
            object_ids = copied.get("object_ids")
            if isinstance(object_ids, set):
                copied["object_ids"] = sorted(object_ids)
            txs.append(copied)
        txs.sort(key=lambda item: (item.get("timestamp") or "", item.get("checkpoint") or 0, item.get("digest") or ""), reverse=True)
        if len(txs) > tx_limit:
            txs = txs[:tx_limit]
        return txs

    def write_partial() -> None:
        calls_by_package: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"tx_count": 0, "call_count": 0})
        txs = snapshot_transactions()
        for tx in txs:
            touched = set()
            for call in tx.get("calls") or []:
                pkg = call["package_id"]
                calls_by_package[pkg]["call_count"] += 1
                touched.add(pkg)
            for pkg in touched:
                calls_by_package[pkg]["tx_count"] += 1
        write_interactions_partial(
            checkpoint_path,
            graphql,
            progress_state,
            warnings,
            recent_transactions=txs,
            calls_by_package_partial=dict(calls_by_package),
        )

    write_partial()
    progress_state["current_step"] = "tx_filter_introspection"
    progress_state["updated_at_epoch"] = time.time()
    emit_progress("[interactions] probing transaction filter fields")
    write_partial()
    try:
        filter_fields = graphql.get_tx_filter_fields()
    except Exception as exc:
        progress_state["phase"] = "bootstrap"
        progress_state["status"] = "failed"
        progress_state["current_step"] = "tx_filter_introspection"
        progress_state["last_error"] = str(exc)
        progress_state["updated_at_epoch"] = time.time()
        warnings.append(f"Transaction filter introspection failed: {exc}")
        write_partial()
        raise

    progress_state["phase"] = "collect_transactions"
    progress_state["current_step"] = "transaction_paging"
    progress_state["updated_at_epoch"] = time.time()
    if filter_fields != ["affectedObject"]:
        warnings.append("GraphQL endpoint lacks affectedObject; using inputObject + changedObject fallback, read-only usages may be undercounted.")
    write_partial()

    for idx, object_id in enumerate(object_ids, start=1):
        progress_state["current_object_id"] = object_id
        for filter_field in filter_fields:
            progress_state["current_filter_field"] = filter_field
            try:
                graphql.fetch_transactions_for_object(
                    object_id,
                    package_ids,
                    filter_field,
                    tx_limit,
                    page_size,
                    on_page=lambda page_txs, meta: _merge_transaction_page(
                        by_digest,
                        page_txs,
                        progress_state,
                        meta,
                        emit_progress,
                        write_partial,
                    ),
                )
            except GraphQLError as exc:
                warnings.append(f"Transaction query failed for {object_id} via {filter_field}: {exc}")
                progress_state["last_error"] = str(exc)
                progress_state["updated_at_epoch"] = time.time()
                write_partial()
                continue
        progress_state["objects_completed"] = idx
        progress_state["updated_at_epoch"] = time.time()
        progress_state["digests_collected"] = len(by_digest)
        emit_progress(f"[interactions] completed object {idx}/{len(object_ids)}: {object_id} digests={len(by_digest)}")
        write_partial()
    progress_state["completed"] = True
    progress_state["status"] = "completed"
    progress_state["current_step"] = "done"
    progress_state["updated_at_epoch"] = time.time()
    txs = snapshot_transactions()
    return txs, warnings, progress_state


def _merge_transaction_page(
    by_digest: Dict[str, Dict[str, Any]],
    page_txs: List[Dict[str, Any]],
    progress_state: Dict[str, Any],
    meta: Dict[str, Any],
    emit_progress: Callable[[str], None],
    write_partial: Callable[[], None],
) -> None:
    for tx in page_txs:
        digest = tx["digest"]
        if digest not in by_digest:
            by_digest[digest] = dict(tx)
            by_digest[digest]["object_ids"] = {tx["object_id"]}
        else:
            by_digest[digest]["object_ids"].add(tx["object_id"])
            seen = {(c["package_id"], c.get("module"), c.get("function")) for c in by_digest[digest]["calls"]}
            for call in tx["calls"]:
                key = (call["package_id"], call.get("module"), call.get("function"))
                if key not in seen:
                    by_digest[digest]["calls"].append(call)
                    seen.add(key)
    progress_state["current_page_index"] = meta.get("page_index", 0)
    progress_state["current_filter_field"] = meta.get("filter_field")
    progress_state["current_object_id"] = meta.get("object_id")
    progress_state["digests_collected"] = len(by_digest)
    progress_state["updated_at_epoch"] = time.time()
    emit_progress(
        f"[interactions] object={meta.get('object_id')} filter={meta.get('filter_field')} "
        f"page={meta.get('page_index')} page_txs={meta.get('page_tx_count')} digests={len(by_digest)}"
    )
    write_partial()



def _index_search_objects(search: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    by_id: Dict[str, Dict[str, Any]] = {}
    shared_by_id: Dict[str, Dict[str, Any]] = {}
    owned_by_id: Dict[str, Dict[str, Any]] = {}
    result_by_type = {item["type_tag"]: item for item in search.get("results") or []}
    for item in search.get("shared_objects") or []:
        by_id[item["object_id"]] = item
        shared_by_id[item["object_id"]] = item
    for item in search.get("owned_objects") or []:
        by_id[item["object_id"]] = item
        owned_by_id[item["object_id"]] = item
    balance_by_object = {}
    tvl_by_object = {}
    for result in search.get("results") or []:
        for snapshot in result.get("balance_snapshot") or []:
            balance_by_object[snapshot["object_id"]] = snapshot
        for tvl in result.get("tvl_priority") or []:
            tvl_by_object[tvl["object_id"]] = tvl
    for object_id, obj in by_id.items():
        if object_id in balance_by_object:
            obj["balance_snapshot"] = balance_by_object.get(object_id)
        else:
            obj.setdefault("balance_snapshot", None)
        if object_id in tvl_by_object:
            obj["tvl_priority"] = tvl_by_object.get(object_id)
        else:
            obj.setdefault("tvl_priority", obj.get("tvl_priority"))
    return by_id, shared_by_id, owned_by_id


def _materialize_interactions_output(
    lineage: Dict[str, Any],
    search: Dict[str, Any],
    txs: Sequence[Dict[str, Any]],
    warnings: Sequence[str],
    progress_state: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    package_versions = {item["package_id"]: item["version"] for item in lineage.get("package_versions") or []}
    latest_version = lineage["latest_version"]
    object_index, shared_index, owned_index = _index_search_objects(search)
    calls_by_package_id: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"tx_count": 0, "call_count": 0, "objects": set(), "functions": Counter()})
    calls_by_object_id: Dict[str, Dict[str, Any]] = {}
    object_transactions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for tx in txs:
        touched_pkgs = set()
        for call in tx.get("calls") or []:
            pkg = call["package_id"]
            entry = calls_by_package_id[pkg]
            entry["call_count"] += 1
            entry["functions"][f"{call.get('module')}::{call.get('function')}"] += 1
            for object_id in tx.get("object_ids") or []:
                entry["objects"].add(object_id)
            touched_pkgs.add(pkg)
        for pkg in touched_pkgs:
            calls_by_package_id[pkg]["tx_count"] += 1
        for object_id in tx.get("object_ids") or []:
            object_transactions[object_id].append(tx)

    for object_id, tx_list in object_transactions.items():
        calls_by_object_id[object_id] = summarize_calls_by_object(tx_list)

    attack_paths: List[Dict[str, Any]] = []
    old_version_touching_new_object: List[Dict[str, Any]] = []
    old_cap_touching_new_shared: List[Dict[str, Any]] = []
    live_old_type_acceptance: List[Dict[str, Any]] = []

    for object_id, obj in shared_index.items():
        tx_list = object_transactions.get(object_id, [])
        call_pkgs = {call["package_id"] for tx in tx_list for call in tx.get("calls") or []}
        old_packages = [pkg for pkg in call_pkgs if package_versions.get(pkg, latest_version) < latest_version]
        latest_packages = [pkg for pkg in call_pkgs if package_versions.get(pkg, 0) == latest_version]
        is_new_object = (obj.get("defining_version") or latest_version) >= latest_version
        is_old_typed_object = (obj.get("defining_version") or latest_version) < latest_version
        if old_packages and is_new_object:
            old_version_touching_new_object.append(
                {
                    "object_id": object_id,
                    "type_tag": obj.get("type_tag"),
                    "old_package_ids": sorted(old_packages),
                    "tvl_priority": obj.get("tvl_priority"),
                }
            )
        if is_old_typed_object and latest_packages:
            live_old_type_acceptance.append(
                {
                    "object_id": object_id,
                    "type_tag": obj.get("type_tag"),
                    "defining_version": obj.get("defining_version"),
                    "latest_package_ids": sorted(latest_packages),
                    "old_package_ids": sorted(old_packages),
                    "tvl_priority": obj.get("tvl_priority"),
                    "version_gate_status": obj.get("version_gate_status"),
                }
            )
        for tx in tx_list:
            caps_in_tx = [owned_index[oid] for oid in tx.get("object_ids") or [] if oid in owned_index and owned_index[oid].get("category") in CAP_CATEGORIES]
            if not caps_in_tx:
                continue
            old_caps = [cap for cap in caps_in_tx if (cap.get("defining_version") or latest_version) < latest_version]
            if old_caps:
                old_cap_touching_new_shared.append(
                    {
                        "digest": tx.get("digest"),
                        "shared_object_id": object_id,
                        "cap_object_ids": [cap["object_id"] for cap in old_caps],
                        "module_functions": [f"{call.get('module')}::{call.get('function')}" for call in tx.get('calls') or []],
                    }
                )

        gate_status = obj.get("version_gate_status")
        tvl_band = ((obj.get("tvl_priority") or {}).get("band"))
        if old_packages and gate_status == "MISSING" and tvl_band in {"high", "critical"}:
            attack_paths.append(
                {
                    "kind": "old-package -> new-shared-object",
                    "object_id": object_id,
                    "type_tag": obj.get("type_tag"),
                    "old_package_ids": sorted(old_packages),
                    "gate_status": gate_status,
                    "tvl_priority": obj.get("tvl_priority"),
                    "vulnerability_risk": "CRITICAL",
                    "reason": "old package still touches high-TVL object without version/package gate",
                }
            )
        elif old_packages and gate_status == "WEAK":
            attack_paths.append(
                {
                    "kind": "old-package -> new-shared-object",
                    "object_id": object_id,
                    "type_tag": obj.get("type_tag"),
                    "old_package_ids": sorted(old_packages),
                    "gate_status": gate_status,
                    "tvl_priority": obj.get("tvl_priority"),
                    "vulnerability_risk": "HIGH",
                    "reason": "old package still touches object and gate is weak",
                }
            )

    attack_paths.sort(
        key=lambda item: (
            3 if item.get("vulnerability_risk") == "CRITICAL" else 2 if item.get("vulnerability_risk") == "HIGH" else 1,
            (item.get("tvl_priority") or {}).get("score", 0),
        ),
        reverse=True,
    )
    for idx, item in enumerate(attack_paths, start=1):
        item["priority_rank"] = idx

    calls_by_package_id_out = {}
    for pkg, data in calls_by_package_id.items():
        calls_by_package_id_out[pkg] = {
            "version": package_versions.get(pkg),
            "tx_count": data["tx_count"],
            "call_count": data["call_count"],
            "objects": sorted(data["objects"]),
            "functions": dict(data["functions"]),
        }

    return {
        "chain_id": lineage["chain_id"],
        "graphql": lineage.get("graphql") or {},
        "graphql_endpoint": lineage.get("graphql_endpoint"),
        "graphql_requested_endpoint": lineage.get("graphql_requested_endpoint"),
        "rpc": lineage.get("rpc") or {},
        "rpc_endpoint": lineage.get("rpc_endpoint"),
        "latest_version": latest_version,
        "calls_by_package_id": calls_by_package_id_out,
        "calls_by_object_id": calls_by_object_id,
        "old_version_touching_new_object": old_version_touching_new_object,
        "old_cap_touching_new_shared": old_cap_touching_new_shared,
        "live_old_type_acceptance": live_old_type_acceptance,
        "attack_paths": attack_paths,
        "recent_transactions": list(txs),
        "warnings": list(warnings),
        "progress": progress_state or {},
        "summary": {
            "transaction_count": len(txs),
            "attack_path_count": len(attack_paths),
            "critical_count": sum(1 for item in attack_paths if item.get("vulnerability_risk") == "CRITICAL"),
            "live_old_type_acceptance_count": len(live_old_type_acceptance),
        },
    }



def run_interactions(
    graphql: SuiGraphQL,
    lineage: Dict[str, Any],
    recognize: Dict[str, Any],
    search: Dict[str, Any],
    tx_limit: int = 1000,
    tx_page_size: int = 50,
    checkpoint_path: Optional[Path] = None,
    progress_handler: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    object_index, _shared_index, _owned_index = _index_search_objects(search)
    object_ids = list(object_index.keys())
    bootstrap_state = {
        "phase": "bootstrap",
        "current_step": "prepare_object_index",
        "status": "running",
        "objects_total": len(object_ids),
        "objects_completed": 0,
        "current_object_id": None,
        "current_filter_field": None,
        "current_page_index": 0,
        "digests_collected": 0,
        "updated_at_epoch": time.time(),
        "completed": False,
        "last_error": None,
    }
    write_interactions_partial(
        checkpoint_path,
        graphql,
        bootstrap_state,
        warnings=[],
        recent_transactions=[],
        calls_by_package_partial={},
    )
    try:
        txs, warnings, progress_state = _collect_transactions(
            graphql,
            object_ids=object_ids,
            package_ids={item["package_id"] for item in lineage.get("package_versions") or []},
            tx_limit=tx_limit,
            page_size=tx_page_size,
            checkpoint_path=checkpoint_path,
            progress_handler=progress_handler,
        )
    except Exception as exc:
        bootstrap_state["status"] = "failed"
        bootstrap_state["current_step"] = "bootstrap_or_collection_failed"
        bootstrap_state["last_error"] = str(exc)
        bootstrap_state["updated_at_epoch"] = time.time()
        existing_recent_transactions: List[Dict[str, Any]] = []
        existing_calls_by_package: Dict[str, Any] = {}
        if checkpoint_path is not None and checkpoint_path.exists():
            existing = read_json(checkpoint_path)
            existing_recent_transactions = existing.get("recent_transactions") or []
            existing_calls_by_package = existing.get("calls_by_package_id_partial") or {}
        write_interactions_partial(
            checkpoint_path,
            graphql,
            bootstrap_state,
            warnings=[f"interactions failed before completion: {exc}"],
            recent_transactions=existing_recent_transactions,
            calls_by_package_partial=existing_calls_by_package,
        )
        raise
    return _materialize_interactions_output(lineage, search, txs, warnings, progress_state=progress_state)



def build_report(lineage: Dict[str, Any], recognize: Dict[str, Any], search: Dict[str, Any], interactions: Dict[str, Any]) -> Dict[str, Any]:
    recognized_index = {item["type_tag"]: item for item in recognize.get("recognized_types") or []}
    object_index, _, _ = _index_search_objects(search)
    high_interest: List[Dict[str, Any]] = []
    finding_keys: Set[Tuple[str, str]] = set()
    for path in interactions.get("attack_paths") or []:
        obj = object_index.get(path["object_id"], {})
        type_info = recognized_index.get(obj.get("type_tag"), {})
        finding = {
            "priority_rank": path.get("priority_rank"),
            "vulnerability_risk": path.get("vulnerability_risk"),
            "attack_path": path.get("kind"),
            "finding_kind": "attack_path",
            "object_id": path.get("object_id"),
            "type_tag": path.get("type_tag"),
            "category": type_info.get("category"),
            "version_gate_status": obj.get("version_gate_status") or type_info.get("version_gate_status"),
            "tvl_priority": obj.get("tvl_priority"),
            "old_package_ids": path.get("old_package_ids") or [],
            "reason": path.get("reason"),
        }
        high_interest.append(finding)
        finding_keys.add((finding["finding_kind"], finding["object_id"]))

    latest_version = lineage["latest_version"]
    latest_package_id = lineage["latest_package_id"]
    for item in interactions.get("live_old_type_acceptance") or []:
        obj = object_index.get(item["object_id"], {})
        type_info = recognized_index.get(item.get("type_tag"), {})
        key = ("live_old_type_acceptance", item["object_id"])
        if key in finding_keys:
            continue
        old_packages = item.get("old_package_ids") or []
        if not old_packages:
            continue
        gate_status = item.get("version_gate_status") or obj.get("version_gate_status") or type_info.get("version_gate_status")
        tvl_priority = obj.get("tvl_priority")
        risk = "HIGH"
        if gate_status == "MISSING":
            risk = "CRITICAL"
        elif gate_status == "SAFE":
            risk = "MEDIUM"
        high_interest.append(
            {
                "priority_rank": None,
                "vulnerability_risk": risk,
                "attack_path": "latest-package -> live-old-typed-object",
                "finding_kind": "live_old_type_acceptance",
                "object_id": item["object_id"],
                "type_tag": item.get("type_tag"),
                "category": type_info.get("category"),
                "version_gate_status": gate_status,
                "tvl_priority": tvl_priority,
                "old_package_ids": old_packages,
                "latest_package_ids": item.get("latest_package_ids") or [latest_package_id],
                "reason": "live old-typed shared object is still accepted by latest package and stale family still appears in recent traffic",
            }
        )
        finding_keys.add(key)

    for item in search.get("high_priority_hits") or []:
        risk = item.get("vulnerability_risk")
        gate_status = item.get("version_gate_status")
        owner_kind = item.get("owner_kind")
        if risk not in {"HIGH", "CRITICAL"}:
            continue
        if gate_status not in {"MISSING", "WEAK"}:
            continue
        if owner_kind not in {"Shared", "AddressOwner", "ObjectOwner"}:
            continue
        key = ("static_high_risk_hit", item["object_id"])
        if key in finding_keys:
            continue
        type_info = recognized_index.get(item.get("type_tag"), {})
        reason = "high-risk static hit from search.high_priority_hits"
        if owner_kind == "Shared":
            reason = "high-risk shared object discovered without needing interactions correlation"
        elif type_info.get("category") in CAP_CATEGORIES or item.get("category") in CAP_CATEGORIES:
            reason = "high-risk stale capability object discovered without needing interactions correlation"
        high_interest.append(
            {
                "priority_rank": None,
                "vulnerability_risk": risk,
                "attack_path": "static-high-risk-hit",
                "finding_kind": "static_high_risk_hit",
                "object_id": item["object_id"],
                "type_tag": item.get("type_tag"),
                "category": item.get("category") or type_info.get("category"),
                "version_gate_status": gate_status,
                "tvl_priority": item.get("tvl_priority"),
                "owner_kind": owner_kind,
                "owner_address": item.get("owner_address"),
                "old_package_ids": [],
                "reason": reason,
            }
        )
        finding_keys.add(key)

    review_queue = [
        {
            "type_tag": item["type_tag"],
            "category": item["category"],
            "review_needed": item["review_needed"],
            "vulnerability_risk": item["vulnerability_risk"],
            "priority": item["priority"],
        }
        for item in recognize.get("recognized_types") or []
        if item.get("review_needed") or item.get("vulnerability_risk") in {"HIGH", "CRITICAL"}
    ]
    review_queue.sort(key=lambda item: (item["vulnerability_risk"], item["priority"], item["type_tag"]), reverse=True)
    high_interest.sort(
        key=lambda item: (
            3 if item.get("vulnerability_risk") == "CRITICAL" else 2 if item.get("vulnerability_risk") == "HIGH" else 1,
            ((item.get("tvl_priority") or {}).get("score") or 0),
            1 if item.get("finding_kind") == "attack_path" else 0,
        ),
        reverse=True,
    )
    for idx, item in enumerate(high_interest, start=1):
        if item.get("priority_rank") is None:
            item["priority_rank"] = idx
    return {
        "summary": {
            "original_package_id": lineage["original_package_id"],
            "latest_package_id": lineage["latest_package_id"],
            "latest_version": lineage["latest_version"],
            "package_version_count": len(lineage.get("package_versions") or []),
            "recognized_type_count": len(recognize.get("recognized_types") or []),
            "shared_object_count": len(search.get("shared_objects") or []),
            "owned_object_count": len(search.get("owned_objects") or []),
            "attack_path_count": len(interactions.get("attack_paths") or []),
            "top_finding_count": len(high_interest),
            "live_old_type_acceptance_count": len(interactions.get("live_old_type_acceptance") or []),
        },
        "top_findings": high_interest,
        "review_queue": review_queue,
        "runtime": {
            "graphql": interactions.get("graphql") or search.get("graphql") or lineage.get("graphql") or {},
            "rpc": interactions.get("rpc") or search.get("rpc") or lineage.get("rpc") or {},
        },
        "warnings": [*(search.get("warnings") or []), *(interactions.get("warnings") or [])],
    }



def load_or_run(path: Path, compute) -> Dict[str, Any]:
    if path.exists():
        return read_json(path)
    data = compute()
    write_json(path, data)
    return data
