from __future__ import annotations

import math
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .utils import ADDRESS_RE, norm_id, safe_int

CORE_CATEGORIES = {"pool", "vault", "reserve", "config", "registry", "position"}
CAP_CATEGORIES = {"admin_cap", "operator_cap", "treasury_cap"}
DYNAMIC_RECURSE_HINTS = ("balance", "vault", "reserve", "coin", "liquidity", "position")
BALANCE_HINTS = ("balance", "balances", "reserve", "liquidity", "treasury", "vault")
CATEGORY_ORDER = [
    "pool",
    "vault",
    "reserve",
    "position",
    "config",
    "registry",
    "admin_cap",
    "operator_cap",
    "treasury_cap",
    "receipt_or_ticket",
    "event_like",
    "other",
]


def type_to_str(type_value: Any) -> str:
    if isinstance(type_value, str):
        return type_value
    if isinstance(type_value, dict):
        if "Reference" in type_value:
            return f"&{type_to_str(type_value['Reference'])}"
        if "MutableReference" in type_value:
            return f"&mut {type_to_str(type_value['MutableReference'])}"
        if "Vector" in type_value:
            return f"vector<{type_to_str(type_value['Vector'])}>"
        if "TypeParameter" in type_value:
            return f"T{type_value['TypeParameter']}"
        if "Struct" in type_value:
            struct = type_value["Struct"]
            base = f"{norm_id(struct.get('address'))}::{struct.get('module')}::{struct.get('name')}"
            args = struct.get("typeArguments") or []
            if args:
                return f"{base}<{', '.join(type_to_str(arg) for arg in args)}>"
            return base
    return str(type_value)


def flatten_fields(fields: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{"name": field.get("name"), "type": type_to_str(field.get("type"))} for field in fields or []]


def struct_has_uid(fields: Sequence[Dict[str, Any]]) -> bool:
    return any(field.get("type", "").endswith("::object::UID") or field.get("type") == "UID" for field in fields)


def has_balance_like_fields(fields: Sequence[Dict[str, Any]]) -> bool:
    names = " ".join((field.get("name") or "").lower() for field in fields)
    types = " ".join((field.get("type") or "").lower() for field in fields)
    return any(hint in names or hint in types for hint in BALANCE_HINTS)


def has_coin_like_fields(fields: Sequence[Dict[str, Any]]) -> bool:
    types = " ".join((field.get("type") or "").lower() for field in fields)
    return "::coin::coin<" in types or "::balance::balance<" in types


def has_dynamic_field_anchor_hint(module_name: str, struct_name: str, fields: Sequence[Dict[str, Any]], disassembly: str) -> bool:
    lowered = f"{module_name} {struct_name} " + " ".join((field.get("name") or "") + " " + (field.get("type") or "") for field in fields)
    lowered = lowered.lower()
    return (
        "dynamic_field::" in disassembly.lower()
        or any(token in lowered for token in ("bag", "table", "table_vec", "linked_table", "vec_map", "vec_set", "uid", "field"))
    )


def looks_cap_like(name: str) -> Optional[str]:
    lowered = name.lower()
    if "admincap" in lowered or lowered.endswith("admin_cap") or lowered == "admincap":
        return "admin_cap"
    if "operatorcap" in lowered or lowered.endswith("operator_cap") or lowered == "operatorcap":
        return "operator_cap"
    if "treasurycap" in lowered or lowered.endswith("treasury_cap") or lowered == "treasurycap" or lowered.endswith("owner_cap"):
        return "treasury_cap"
    return None


def extract_function_excerpt(disassembly: str, function_name: str, max_lines: int = 80) -> str:
    if not disassembly:
        return ""
    marker_patterns = [
        rf"\n(?:native\s+)?(?:public\([^)]*\)\s+|public\s+|entry\s+)?{re.escape(function_name)}\([^\n]*\)\s*{{",
        rf"\n{re.escape(function_name)}\([^\n]*\)\s*{{",
    ]
    start = -1
    for pattern in marker_patterns:
        match = re.search(pattern, disassembly)
        if match:
            start = match.start() + 1
            break
    if start < 0:
        return ""
    remainder = disassembly[start:]
    next_match = re.search(r"\n(?:native\s+)?(?:public\([^)]*\)\s+|public\s+|entry\s+)?[A-Za-z_][A-Za-z0-9_<>]*\([^\n]*\)\s*{", remainder[1:])
    excerpt = remainder if not next_match else remainder[: next_match.start() + 1]
    lines = excerpt.strip().splitlines()
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines.append("... [truncated]")
    return "\n".join(lines)


def detect_candidate_object_args(parameters: Sequence[Any], known_type_tags: Set[str]) -> List[Dict[str, Any]]:
    candidates = []
    for idx, param in enumerate(parameters or []):
        type_text = type_to_str(param)
        is_ref = type_text.startswith("&")
        is_mut = type_text.startswith("&mut ")
        clean_type = type_text.replace("&mut ", "").replace("&", "")
        if clean_type in known_type_tags or clean_type.endswith("::object::UID"):
            candidates.append({"index": idx, "type": clean_type, "is_ref": is_ref, "is_mut": is_mut})
    return candidates


def analyze_gate_signals(excerpt: str, package_id: str) -> Dict[str, Any]:
    lowered = excerpt.lower()
    hardcoded_literals = sorted({norm_id(hit.group(0)) or hit.group(0) for hit in ADDRESS_RE.finditer(lowered)})
    assert_like = any(token in excerpt for token in ("Abort", "assert", "BrFalse", "BrTrue"))
    compare_like = any(token in excerpt for token in (" Eq", " Neq", " Lt", " Le", " Gt", " Ge")) or any(
        token in excerpt for token in ("Eq\n", "Neq\n", "Lt\n", "Le\n", "Gt\n", "Ge\n")
    )
    version_read = "version" in lowered
    package_literal_match = any(lit == norm_id(package_id) for lit in hardcoded_literals)
    package_identity_ops = package_literal_match or (bool(hardcoded_literals) and ("object::id" in lowered or "package" in lowered or "address" in lowered))
    version_gate_signals = {
        "reads_version": version_read,
        "has_compare": compare_like and version_read,
        "has_assert": assert_like,
    }
    package_gate_signals = {
        "has_hardcoded_literal": bool(hardcoded_literals),
        "matches_current_package": package_literal_match,
        "has_compare": compare_like and bool(hardcoded_literals),
        "has_assert": assert_like,
        "identity_hint": package_identity_ops,
    }
    return {
        "version_gate_signals": version_gate_signals,
        "package_gate_signals": package_gate_signals,
        "assert_like_signals": {"has_assert_like": assert_like, "has_compare_like": compare_like},
        "hardcoded_address_literals": hardcoded_literals,
    }


def assess_gate_status(function_fact: Dict[str, Any]) -> str:
    if not function_fact.get("writes_candidate_object_signals"):
        return "UNKNOWN"
    version_signals = function_fact.get("version_gate_signals") or {}
    package_signals = function_fact.get("package_gate_signals") or {}
    assert_signals = function_fact.get("assert_like_signals") or {}
    if (
        version_signals.get("reads_version")
        and version_signals.get("has_compare")
        and version_signals.get("has_assert")
    ) or (
        package_signals.get("identity_hint")
        and package_signals.get("has_compare")
        and package_signals.get("has_assert")
    ):
        return "SAFE"
    weak = (
        version_signals.get("reads_version")
        or package_signals.get("has_hardcoded_literal")
        or assert_signals.get("has_compare_like")
    )
    if weak and (
        assert_signals.get("has_assert_like")
        or assert_signals.get("has_compare_like")
        or version_signals.get("has_compare")
        or package_signals.get("has_compare")
    ):
        return "WEAK"
    return "MISSING"


def categorize_struct(struct_fact: Dict[str, Any], function_facts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    module = (struct_fact.get("module") or "").lower()
    name = (struct_fact.get("struct") or "").lower()
    field_blob = " ".join((field.get("name") or "") + " " + (field.get("type") or "") for field in struct_fact.get("fields") or []).lower()
    blob = f"{module} {name} {field_blob}"
    signals: List[str] = []
    score = 0
    category = "other"

    def set_category(new_category: str, plus: int, *extra: str) -> None:
        nonlocal category, score
        if plus > score:
            category = new_category
            score = plus
        signals.extend(extra)

    if any(token in blob for token in ("pool", "liquidity_pool", "amm")):
        set_category("pool", 92, "name_or_field:pool")
    if any(token in blob for token in ("vault", "treasury_vault")):
        set_category("vault", 90, "name_or_field:vault")
    if any(token in blob for token in ("reserve", "reserves")):
        set_category("reserve", 88, "name_or_field:reserve")
    if any(token in blob for token in ("position", "receipt_position")):
        set_category("position", 84, "name_or_field:position")
    if any(token in blob for token in ("config", "setting", "params", "parameter")):
        set_category("config", 76, "name_or_field:config")
    if any(token in blob for token in ("registry", "factory", "router")):
        set_category("registry", 74, "name_or_field:registry")
    cap_category = looks_cap_like(struct_fact.get("struct") or "")
    if cap_category:
        set_category(cap_category, 95, f"cap_like:{cap_category}")
    if any(token in blob for token in ("receipt", "ticket", "voucher", "claim")):
        set_category("receipt_or_ticket", 68, "name_or_field:receipt")
    if any(token in blob for token in ("event", "history", "record")) and not struct_fact.get("has_uid"):
        set_category("event_like", 50, "name_or_field:event")

    if struct_fact.get("has_balance_like_fields"):
        signals.append("has_balance_like_fields")
        score = max(score, 70 if category == "other" else score)
    if struct_fact.get("has_coin_like_fields"):
        signals.append("has_coin_like_fields")
        if category == "other":
            category = "vault"
            score = 78
    if struct_fact.get("has_uid") and category in CORE_CATEGORIES:
        signals.append("uid_core_container")
        score = max(score, 85)
    if struct_fact.get("has_dynamic_field_anchor_hint"):
        signals.append("dynamic_field_anchor_hint")
        if category == "other" and struct_fact.get("has_uid"):
            category = "registry"
            score = 64

    gate_statuses = [fact.get("gate_status") for fact in function_facts if fact.get("writes_candidate_object_signals")]
    gate_statuses = [status for status in gate_statuses if status and status != "UNKNOWN"]
    if "MISSING" in gate_statuses:
        version_gate_status = "MISSING"
    elif "WEAK" in gate_statuses:
        version_gate_status = "WEAK"
    elif "SAFE" in gate_statuses:
        version_gate_status = "SAFE"
    else:
        version_gate_status = "UNKNOWN"

    search_shared = category in CORE_CATEGORIES and (struct_fact.get("has_uid") or struct_fact.get("is_key"))
    search_owned = category in CAP_CATEGORIES and (struct_fact.get("has_uid") or struct_fact.get("is_key"))
    priority = "low"
    if category in CAP_CATEGORIES:
        priority = "high"
    if category in {"pool", "vault", "reserve"}:
        priority = "critical" if struct_fact.get("has_uid") else "high"
    elif category in {"config", "registry", "position"}:
        priority = "high" if struct_fact.get("has_uid") else "medium"

    review_needed = version_gate_status in {"WEAK", "UNKNOWN"} or (category in CORE_CATEGORIES and score < 80)
    vulnerability_risk = "LOW"
    if category in CORE_CATEGORIES and version_gate_status == "MISSING":
        vulnerability_risk = "CRITICAL"
    elif category in CORE_CATEGORIES and version_gate_status == "WEAK":
        vulnerability_risk = "HIGH"
    elif category in CORE_CATEGORIES and version_gate_status == "SAFE":
        vulnerability_risk = "MEDIUM"
    elif category in CAP_CATEGORIES and version_gate_status in {"MISSING", "WEAK"}:
        vulnerability_risk = "HIGH"

    return {
        "category": category,
        "score": min(score, 100),
        "signals": sorted(set(signals)),
        "search_shared": search_shared,
        "search_owned": search_owned,
        "priority": priority,
        "review_needed": review_needed,
        "version_gate_status": version_gate_status,
        "vulnerability_risk": vulnerability_risk,
    }


def should_recurse_dynamic(parent_category: str, child_type: str, child_name: str) -> bool:
    lowered = f"{child_type} {child_name}".lower()
    if parent_category in {"pool", "vault", "reserve"} and "moveobject" in lowered:
        return True
    return any(token in lowered for token in DYNAMIC_RECURSE_HINTS)


def traverse_dynamic_fields(client: Any, object_id: str, parent_category: str, max_depth: int = 3, visited: Optional[Set[str]] = None, depth: int = 1) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    visited = visited or set()
    if object_id in visited:
        return {"object_id": object_id, "depth": depth, "cycle_detected": True, "child_count": 0}, []
    visited.add(object_id)
    cursor = None
    children: List[Dict[str, Any]] = []
    hints: Set[str] = set()
    child_count = 0
    cycle_detected = False
    while True:
        page = client.get_dynamic_fields(object_id, cursor=cursor, limit=50)
        data = page.get("data") or []
        for item in data:
            child_count += 1
            child_object_id = norm_id(item.get("objectId") or item.get("object_id"))
            name_type = type_to_str(((item.get("name") or {}).get("type"))) if isinstance(item.get("name"), dict) else str(item.get("name"))
            name_value = (item.get("name") or {}).get("value") if isinstance(item.get("name"), dict) else item.get("name")
            object_type = item.get("objectType") or item.get("type") or ""
            node = {
                "parent_object_id": object_id,
                "object_id": child_object_id,
                "name_type": name_type,
                "name_value": name_value,
                "object_type": object_type,
                "depth": depth,
                "source": "dynamic_field",
            }
            lowered = f"{name_type} {name_value} {object_type}".lower()
            for hint in DYNAMIC_RECURSE_HINTS:
                if hint in lowered:
                    hints.add(hint)
            if child_object_id and depth < max_depth and should_recurse_dynamic(parent_category, object_type, name_type):
                summary, nested = traverse_dynamic_fields(client, child_object_id, parent_category, max_depth=max_depth, visited=visited, depth=depth + 1)
                node["nested_summary"] = summary
                cycle_detected = cycle_detected or bool(summary.get("cycle_detected"))
                children.extend(nested)
            children.append(node)
        if not page.get("hasNextPage"):
            break
        cursor = page.get("nextCursor")
    summary = {
        "object_id": object_id,
        "depth": depth,
        "child_count": child_count,
        "asset_container_hints_from_dynamic_fields": sorted(hints),
        "cycle_detected": cycle_detected,
    }
    return summary, children


def _collect_numeric(value: Any) -> Optional[int]:
    numeric = safe_int(value)
    if numeric is not None:
        return numeric
    if isinstance(value, dict):
        for key in ("value", "amount", "balance"):
            if key in value:
                numeric = safe_int(value[key])
                if numeric is not None:
                    return numeric
    return None


def walk_balance_snapshot(node: Any, path: str = "", source_kind: str = "direct_field") -> Dict[str, Any]:
    coin_objects: List[Dict[str, Any]] = []
    balance_values: List[Dict[str, Any]] = []

    def visit(current: Any, current_path: str, current_source: str) -> None:
        if isinstance(current, dict):
            type_hint = current.get("type") or current.get("dataType") or ""
            if isinstance(type_hint, str):
                lowered_type = type_hint.lower()
                if "::coin::coin<" in lowered_type:
                    amount = _collect_numeric(current.get("fields") or current.get("balance") or current)
                    if amount is not None:
                        coin_objects.append(
                            {
                                "coin_type": type_hint,
                                "amount": str(amount),
                                "source_path": current_path or "$",
                                "source_kind": current_source,
                            }
                        )
                elif "::balance::balance<" in lowered_type:
                    fields = current.get("fields") or current
                    amount = _collect_numeric(fields.get("value") if isinstance(fields, dict) else fields)
                    if amount is not None:
                        balance_values.append(
                            {
                                "balance_type": type_hint,
                                "amount": str(amount),
                                "source_path": current_path or "$",
                                "source_kind": current_source,
                            }
                        )
            for key, val in current.items():
                next_source = current_source
                if key == "dynamic_object_fields":
                    next_source = "nested_dynamic_object"
                elif key == "dynamic_fields":
                    next_source = "dynamic_field"
                visit(val, f"{current_path}.{key}" if current_path else key, next_source)
        elif isinstance(current, list):
            for idx, item in enumerate(current):
                visit(item, f"{current_path}[{idx}]" if current_path else f"[{idx}]", current_source)

    visit(node, path, source_kind)
    totals: Dict[str, int] = defaultdict(int)
    for item in coin_objects:
        totals[item["coin_type"]] += int(item["amount"])
    for item in balance_values:
        totals[item["balance_type"]] += int(item["amount"])
    score = compute_balance_snapshot_score(totals, len(coin_objects), len(balance_values))
    return {
        "coin_count": len(coin_objects),
        "coins": coin_objects,
        "balance_count": len(balance_values),
        "balances": balance_values,
        "totals_by_asset": {key: str(value) for key, value in sorted(totals.items())},
        "balance_snapshot_score": score,
    }


def compute_balance_snapshot_score(totals: Dict[str, int] | defaultdict[str, int], coin_count: int, balance_count: int) -> int:
    raw_total = sum(int(value) for value in totals.values())
    density = coin_count + balance_count
    return int(min(100, (math.log10(raw_total + 1) * 8) + (density * 6) + (len(totals) * 4))) if raw_total or density else 0


def build_tvl_priority(
    balance_snapshot: Dict[str, Any],
    dynamic_summary: Optional[Dict[str, Any]] = None,
    adapter_summary: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    dynamic_score = len((dynamic_summary or {}).get("asset_container_hints_from_dynamic_fields") or []) * 5
    adapter_score = int((adapter_summary or {}).get("bonus_score") or 0)
    proxy_score = int((adapter_summary or {}).get("proxy_score") or balance_snapshot.get("proxy_balance_score") or 0)
    score_cap = int((adapter_summary or {}).get("score_cap") or 100)
    base_score = int(balance_snapshot.get("balance_snapshot_score", 0))
    score = min(score_cap, base_score + proxy_score + dynamic_score + adapter_score)
    band = "low"
    if score >= 85:
        band = "critical"
    elif score >= 60:
        band = "high"
    elif score >= 30:
        band = "medium"
    return {
        "score": int(score),
        "band": band,
        "balance_snapshot_score": balance_snapshot.get("balance_snapshot_score", 0),
        "proxy_balance_score": proxy_score,
        "dynamic_field_density_bonus": dynamic_score,
        "adapter_bonus": adapter_score,
        "score_cap": score_cap,
        "adapter_signals": (adapter_summary or {}).get("signals") or [],
    }


def summarize_calls_by_object(transactions: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    package_counts: Dict[str, int] = defaultdict(int)
    call_samples: List[Dict[str, Any]] = []
    for tx in transactions:
        for call in tx.get("calls") or []:
            package_counts[call["package_id"]] += 1
            if len(call_samples) < 8:
                call_samples.append(
                    {
                        "digest": tx.get("digest"),
                        "timestamp": tx.get("timestamp"),
                        "module": call.get("module"),
                        "function": call.get("function"),
                        "package_id": call.get("package_id"),
                    }
                )
    return {"calls_by_package_id": dict(package_counts), "samples": call_samples}
